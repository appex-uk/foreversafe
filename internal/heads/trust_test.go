package heads

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/appexuk/foreversafe/internal/vault"
)

func TestTrustedHistoryKnowsRollbackAndFork(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 4)
	store := Store{Path: t.TempDir() + "/heads.json"}
	first := report(t, f.versions[3])
	if verdict, err := store.Observe("vault-a", first, 100, false); err != nil || verdict != New {
		t.Fatalf("first observe = %v, %v", verdict, err)
	}
	older := report(t, f.versions[1])
	if _, err := store.Observe("vault-a", older, 101, false); !errors.Is(err, vault.ErrRollback) {
		t.Fatalf("rollback = %v", err)
	}
	fork := report(t, f.diverge(1, 3))
	if _, err := store.Observe("vault-a", fork, 102, false); !errors.Is(err, vault.ErrFork) {
		t.Fatalf("fork = %v", err)
	}
}

func TestNewDeviceStartsUnverifiedUntilAcknowledged(t *testing.T) {
	t.Parallel()
	state := &TrustState{}
	status := state.ObserveObject(ObjectHead{Seq: 5, Hash: "abc"})
	if status != StatusUnverified {
		t.Fatalf("status = %q", status)
	}
	state.Acknowledge()
	status = state.ObserveObject(ObjectHead{Seq: 5, Hash: "abc"})
	if status != StatusSynced {
		t.Fatalf("acknowledged status = %q", status)
	}
	status = state.ObserveObject(ObjectHead{Seq: 4, Hash: "old"})
	if status != StatusRollback {
		t.Fatalf("rollback status = %q", status)
	}
}

func TestForkAndUnknownOwnerCannotBeShownFresh(t *testing.T) {
	t.Parallel()
	state := &TrustState{Acknowledged: true, Objects: map[string]ObjectHead{
		"item-a": {Seq: 4, Hash: "head-a"},
	}}
	if status := state.ObserveObject(ObjectHead{Seq: 4, Hash: "other"}); status != StatusFork {
		t.Fatalf("fork status = %q", status)
	}
	if status := state.ObserveObject(ObjectHead{Seq: 5, Hash: "unknown-owner"}); status != StatusSynced {
		t.Fatalf("unexpected status = %q", status)
	}
	state.UnknownOwner = true
	if status := state.ObserveObject(ObjectHead{Seq: 6, Hash: "unknown"}); status != StatusVerificationFailed {
		t.Fatalf("unknown owner status = %q", status)
	}
}

func TestTrustStatePersistenceHeadCodeAndDigest(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "trust.json")
	state := &TrustState{Acknowledged: true, Objects: map[string]ObjectHead{"item-a": {Seq: 5, Hash: "head-a"}}}
	if err := state.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("state mode = %v, %v", info, err)
	}
	loaded := &TrustState{}
	if err := loaded.Load(path); err != nil {
		t.Fatal(err)
	}
	if status := loaded.ObserveObject(ObjectHead{Seq: 5, Hash: "head-a"}); status != StatusSynced {
		t.Fatalf("loaded status = %q", status)
	}
	code := HeadCode(ObjectHead{Seq: 5, Hash: "head-a"})
	if len(code) != 12 {
		t.Fatalf("head code length = %d", len(code))
	}
	digestA := CompartmentDigest([]ObjectHead{{Seq: 1, Hash: "a"}, {Seq: 2, Hash: "b"}})
	digestB := CompartmentDigest([]ObjectHead{{Seq: 2, Hash: "b"}, {Seq: 1, Hash: "a"}})
	if digestA == digestB {
		t.Fatal("compartment digest ignored item ordering")
	}
}

func TestTrustStateTracksHeadsPerObject(t *testing.T) {
	t.Parallel()

	state := &TrustState{}
	if got := state.ObserveObjectID("item-a", ObjectHead{Seq: 3, Hash: "head-a"}); got != StatusUnverified {
		t.Fatalf("first item-a status = %q", got)
	}
	if got := state.ObserveObjectID("header-a", ObjectHead{Seq: 7, Hash: "head-h"}); got != StatusUnverified {
		t.Fatalf("first header-a status = %q", got)
	}
	state.AcknowledgeObject("item-a")
	if got := state.ObserveObjectID("item-a", ObjectHead{Seq: 3, Hash: "head-a"}); got != StatusSynced {
		t.Fatalf("acknowledged item-a status = %q", got)
	}
	if got := state.ObserveObjectID("header-a", ObjectHead{Seq: 7, Hash: "head-h"}); got != StatusUnverified {
		t.Fatalf("acknowledging item-a changed header-a status = %q", got)
	}
	if got := state.ObserveObjectID("item-a", ObjectHead{Seq: 2, Hash: "old"}); got != StatusRollback {
		t.Fatalf("item-a rollback status = %q", got)
	}
	if got := state.ObserveObjectID("item-a", ObjectHead{Seq: 3, Hash: "fork"}); got != StatusFork {
		t.Fatalf("item-a fork status = %q", got)
	}
}
