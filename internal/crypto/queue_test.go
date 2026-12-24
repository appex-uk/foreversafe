package crypto

import (
	"bytes"
	"testing"
)

func TestDeriveQueueKeyIsVaultAndCompartmentScoped(t *testing.T) {
	t.Parallel()
	seed := bytes.Repeat([]byte{0x42}, 96)
	a, err := DeriveQueueKey(seed, "vault-a", "compartment-a")
	if err != nil {
		t.Fatal(err)
	}
	b, err := DeriveQueueKey(seed, "vault-a", "compartment-b")
	if err != nil {
		t.Fatal(err)
	}
	c, err := DeriveQueueKey(seed, "vault-b", "compartment-a")
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(a, b) || bytes.Equal(a, c) {
		t.Fatal("queue key did not separate vault or compartment")
	}
	again, err := DeriveQueueKey(seed, "vault-a", "compartment-a")
	if err != nil || !bytes.Equal(a, again) {
		t.Fatal("queue key derivation is not deterministic")
	}
}

func TestSealQueueEnvelopeRoundTripsAndRejectsTampering(t *testing.T) {
	t.Parallel()
	seed := bytes.Repeat([]byte{0x24}, 96)
	plain := []byte(`{"itemId":"item-a","body":"secret"}`)
	snapshot, err := SealQueueSnapshot(seed, "vault-a", "compartment-a", plain)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(snapshot, []byte("secret")) {
		t.Fatal("sealed snapshot exposed plaintext")
	}
	got, err := OpenQueueSnapshot(seed, "vault-a", "compartment-a", snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, plain) {
		t.Fatalf("opened snapshot = %q", got)
	}
	snapshot[len(snapshot)-1] ^= 1
	if _, err := OpenQueueSnapshot(seed, "vault-a", "compartment-a", snapshot); err == nil {
		t.Fatal("tampered snapshot was accepted")
	}
}
