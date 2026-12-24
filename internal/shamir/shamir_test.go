package shamir

import (
	"bytes"
	"crypto/rand"
	"testing"
)

func TestFieldArithmetic(t *testing.T) {
	t.Parallel()
	if got := mul(0x57, 0x83); got != 0xc1 { // FIPS 197 example
		t.Fatalf("mul(0x57,0x83) = %#x, want 0xc1", got)
	}
	for a := 1; a < 256; a++ {
		if got := mul(byte(a), inv(byte(a))); got != 1 {
			t.Fatalf("a*inv(a) = %d for a=%d", got, a)
		}
	}
}

func TestEveryKSubsetRecovers(t *testing.T) {
	t.Parallel()
	const n, k = 6, 3
	secret := make([]byte, 64)
	rand.Read(secret)
	shares, err := Split(secret, n, k)
	if err != nil {
		t.Fatal(err)
	}
	for mask := 0; mask < 1<<n; mask++ {
		var subset [][]byte
		for i := range n {
			if mask>>i&1 == 1 {
				subset = append(subset, shares[i])
			}
		}
		if len(subset) < k {
			continue
		}
		got, err := Combine(subset)
		if err != nil || !bytes.Equal(got, secret) {
			t.Fatalf("subset %06b: got %x, err %v", mask, got, err)
		}
	}
}

func TestBelowThresholdDoesNotRecover(t *testing.T) {
	t.Parallel()
	secret := make([]byte, 32)
	rand.Read(secret)
	shares, _ := Split(secret, 5, 4)
	got, err := Combine(shares[:3])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, secret) {
		t.Fatal("recovered secret with fewer than k shares")
	}
}

func TestMaxShares(t *testing.T) {
	t.Parallel()
	secret := []byte("max")
	shares, err := Split(secret, 255, 255)
	if err != nil {
		t.Fatal(err)
	}
	got, err := Combine(shares)
	if err != nil || !bytes.Equal(got, secret) {
		t.Fatalf("got %q, err %v", got, err)
	}
}

func TestInvalidInput(t *testing.T) {
	t.Parallel()
	s := []byte("x")
	for name, fn := range map[string]func() error{
		"empty secret": func() error { _, err := Split(nil, 3, 2); return err },
		"k<2":          func() error { _, err := Split(s, 3, 1); return err },
		"n<k":          func() error { _, err := Split(s, 2, 3); return err },
		"n>255":        func() error { _, err := Split(s, 256, 2); return err },
		"one share":    func() error { _, err := Combine([][]byte{{1, 1}}); return err },
		"duplicate":    func() error { _, err := Combine([][]byte{{1, 1}, {2, 1}}); return err },
		"x=0":          func() error { _, err := Combine([][]byte{{1, 0}, {2, 1}}); return err },
		"lengths":      func() error { _, err := Combine([][]byte{{1, 1}, {2, 3, 2}}); return err },
		"too short":    func() error { _, err := Combine([][]byte{{1}, {2}}); return err },
	} {
		if fn() == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}
