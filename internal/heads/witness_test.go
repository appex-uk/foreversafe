package heads

import (
	"errors"
	"testing"
)

func TestWitnessMismatchFailsClosed(t *testing.T) {
	t.Parallel()
	witness := NewWitnessStore()
	witness.Record("vault-a", "item-a", ObjectHead{Seq: 5, Hash: "head-a"})
	if got, err := witness.Check("vault-a", "item-a", ObjectHead{Seq: 5, Hash: "head-b"}); err == nil || !errors.Is(err, ErrWitnessMismatch) {
		t.Fatalf("witness mismatch = %+v, %v", got, err)
	}
	got, err := witness.Check("vault-a", "item-a", ObjectHead{Seq: 5, Hash: "head-a"})
	if err != nil || got != StatusSynced {
		t.Fatalf("witness match = %v, %v", got, err)
	}
}

func TestWitnessUnavailableDoesNotClaimFresh(t *testing.T) {
	t.Parallel()
	witness := NewWitnessStore()
	witness.Outage = true
	if got, err := witness.Check("vault-a", "item-a", ObjectHead{Seq: 5, Hash: "head-a"}); err == nil || got != StatusUnverified {
		t.Fatalf("witness outage = %v, %v", got, err)
	}
}

func TestWitnessIsNotRequiredForLocalHeadChecks(t *testing.T) {
	t.Parallel()
	state := &TrustState{Acknowledged: true, Objects: map[string]ObjectHead{"item-a": {Seq: 4, Hash: "head-a"}}}
	if got := state.ObserveObject(ObjectHead{Seq: 5, Hash: "head-b"}); got != StatusSynced {
		t.Fatalf("local head status = %v", got)
	}
}
