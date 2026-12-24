package heads

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/app"
	"github.com/appexuk/foreversafe/internal/vault"
)

const pass = "correct horse battery"

type fixture struct {
	t        *testing.T
	owner    []byte   // owner key file
	versions [][]byte // versions[i] holds i+1 events
}

// newFixture creates a vault and changes it n-1 times, keeping every intermediate file.
func newFixture(t *testing.T, n int) *fixture {
	t.Helper()
	var contacts []app.NewContact
	for i := 0; i < 3; i++ {
		k, err := app.GenerateContactKey([]byte(pass))
		if err != nil {
			t.Fatal(err)
		}
		contacts = append(contacts, app.NewContact{Label: string(rune('A' + i)), PublicKey: k.PublicKey})
	}
	res, err := app.CreateVault(app.CreateParams{Threshold: 2, Contacts: contacts, Passphrase: []byte(pass), Now: 1800000000})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()
	f := &fixture{t: t, owner: res.OwnerKeyFile, versions: [][]byte{res.Vault}}
	for i := 1; i < n; i++ {
		b, err := res.Session.Put(vault.ItemInput{Kind: vault.KindNote, Name: fmt.Sprint("n", i), Value: []byte("x")}, false, int64(1800000000+i))
		if err != nil {
			t.Fatal(err)
		}
		f.versions = append(f.versions, b)
	}
	return f
}

// diverge continues version i (0-based) with extra changes that differ from the main history.
func (f *fixture) diverge(i, changes int) []byte {
	f.t.Helper()
	s, err := app.Unlock(f.versions[i], f.owner, []byte(pass))
	if err != nil {
		f.t.Fatal(err)
	}
	defer s.Close()
	var b []byte
	for c := 0; c < changes; c++ {
		if b, err = s.Put(vault.ItemInput{Kind: vault.KindNote, Name: fmt.Sprint("fork", c), Value: []byte("y")}, false, int64(1900000000+c)); err != nil {
			f.t.Fatal(err)
		}
	}
	return b
}

func report(t *testing.T, data []byte) *vault.Report {
	t.Helper()
	v, err := vault.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	r, err := v.Verify(nil)
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestObserveRemembersTheHighestHead(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 4)
	r := []*vault.Report{report(t, f.versions[0]), report(t, f.versions[1]), report(t, f.versions[2]), report(t, f.versions[3])}
	s := Store{Path: filepath.Join(t.TempDir(), "state", "heads.json")}
	const vid = "vault-one"

	steps := []struct {
		rep  *vault.Report
		want Verdict
	}{{r[1], New}, {r[1], Same}, {r[3], Extends}, {r[3], Same}}
	for i, st := range steps {
		got, err := s.Observe(vid, st.rep, int64(100+i), false)
		if err != nil || got != st.want {
			t.Fatalf("step %d: %v, %v; want %v", i, got, err, st.want)
		}
	}

	// An older copy is refused, every time, and changes nothing.
	for i := 0; i < 2; i++ {
		_, err := s.Observe(vid, r[2], 200, false)
		var d *DivergedError
		if !errors.Is(err, vault.ErrRollback) || !errors.As(err, &d) || d.Seen.Seq != 3 || d.GotSeq != 2 {
			t.Fatalf("rollback: %v", err)
		}
	}
	if got, err := s.Observe(vid, r[3], 201, false); err != nil || got != Same {
		t.Fatalf("a refused rollback must not move the remembered head: %v %v", got, err)
	}

	// Accepting it makes that copy the reference from now on.
	if got, err := s.Observe(vid, r[2], 202, true); err != nil || got != Rollback {
		t.Fatalf("accept: %v %v", got, err)
	}
	if got, err := s.Observe(vid, r[2], 203, false); err != nil || got != Same {
		t.Fatalf("after accepting: %v %v", got, err)
	}
	if info, err := os.Stat(s.Path); err != nil || info.Mode().Perm() != 0o600 {
		t.Errorf("state file mode %v %v", info, err)
	}
}

func TestObserveFindsAFork(t *testing.T) {
	t.Parallel()
	f := newFixture(t, 4)
	main := report(t, f.versions[3])
	fork := report(t, f.diverge(1, 3)) // shares two events, then three different ones: as long as the main chain

	s := Store{Path: filepath.Join(t.TempDir(), "heads.json")}
	if _, err := s.Observe("v", main, 1, false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Observe("v", fork, 2, false); !errors.Is(err, vault.ErrFork) {
		t.Fatalf("fork: %v", err)
	}
	if got, err := s.Observe("v", fork, 3, true); err != nil || got != Fork {
		t.Fatalf("accepted fork: %v %v", got, err)
	}
}

func TestObserveObjectPersistsPerObject(t *testing.T) {
	t.Parallel()
	store := Store{Path: filepath.Join(t.TempDir(), "heads.json")}

	status, err := store.ObserveObject("vault-a", "item-a", ObjectHead{Seq: 3, Hash: "a"}, 100, false)
	if err != nil || status != StatusUnverified {
		t.Fatalf("first item-a = %v, %v", status, err)
	}
	status, err = store.ObserveObject("vault-a", "header-a", ObjectHead{Seq: 7, Hash: "h"}, 101, false)
	if err != nil || status != StatusUnverified {
		t.Fatalf("first header-a = %v, %v", status, err)
	}
	status, err = store.ObserveObject("vault-a", "item-a", ObjectHead{Seq: 3, Hash: "a"}, 102, true)
	if err != nil || status != StatusSynced {
		t.Fatalf("acknowledged item-a = %v, %v", status, err)
	}
	status, err = store.ObserveObject("vault-a", "header-a", ObjectHead{Seq: 7, Hash: "h"}, 103, false)
	if err != nil || status != StatusUnverified {
		t.Fatalf("item-a acknowledgement leaked to header-a = %v, %v", status, err)
	}
	status, err = store.ObserveObject("vault-a", "item-a", ObjectHead{Seq: 2, Hash: "old"}, 104, false)
	if err == nil || status != StatusRollback {
		t.Fatalf("persisted item-a rollback = %v, %v", status, err)
	}
}

func TestVaultsAreRememberedSeparately(t *testing.T) {
	t.Parallel()
	one, two := newFixture(t, 3), newFixture(t, 2)
	s := Store{Path: filepath.Join(t.TempDir(), "heads.json")}
	if v, err := s.Observe("one", report(t, one.versions[2]), 1, false); err != nil || v != New {
		t.Fatal(v, err)
	}
	if v, err := s.Observe("two", report(t, two.versions[1]), 1, false); err != nil || v != New {
		t.Fatalf("another vault must not be compared with the first: %v %v", v, err)
	}
}

func TestDamagedStateFailsClosed(t *testing.T) {
	t.Parallel()
	r := []*vault.Report{report(t, newFixture(t, 1).versions[0])}
	for name, content := range map[string]string{
		"not json":      "garbage",
		"wrong version": `{"version":2,"vaults":{}}`,
		"extra field":   `{"version":1,"vaults":{},"x":1}`,
	} {
		p := filepath.Join(t.TempDir(), "heads.json")
		os.WriteFile(p, []byte(content), 0o600)
		if _, err := (Store{Path: p}).Observe("v", r[0], 1, false); !errors.Is(err, ErrCorrupt) {
			t.Errorf("%s: %v", name, err)
		}
		if b, _ := os.ReadFile(p); string(b) != content {
			t.Errorf("%s: a damaged state file must be left as it is", name)
		}
	}
	// A bad remembered head is damage too, not a rollback.
	p := filepath.Join(t.TempDir(), "heads.json")
	os.WriteFile(p, []byte(`{"version":1,"vaults":{"v":{"seq":1,"head":"zz","seen":1}}}`), 0o600)
	if _, err := (Store{Path: p}).Observe("v", r[0], 1, false); !errors.Is(err, ErrCorrupt) || !strings.Contains(err.Error(), "invalid") {
		t.Errorf("bad head: %v", err)
	}
}

func TestDefaultPathHonoursTheEnvironment(t *testing.T) {
	t.Setenv("FOREVERSAFE_STATE", "/tmp/somewhere/heads.json")
	if p, err := DefaultPath(); err != nil || p != "/tmp/somewhere/heads.json" {
		t.Fatal(p, err)
	}
}
