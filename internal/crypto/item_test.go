package crypto

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"testing"

	"github.com/appexuk/foreversafe/internal/recordchain"
	"golang.org/x/crypto/chacha20poly1305"
)

type itemKit struct {
	vault VaultID
	comp  CompartmentID
	item  [recordchain.ItemIDSize]byte
	dek   []byte
}

func newItemKit(t *testing.T) itemKit {
	t.Helper()
	dek, err := NewDEK()
	mustNoErr(t, err)
	return itemKit{
		vault: VaultID(bytes.Repeat([]byte{1}, 16)), comp: CompartmentID(bytes.Repeat([]byte{2}, 16)),
		item: [recordchain.ItemIDSize]byte(bytes.Repeat([]byte{3}, 16)), dek: dek,
	}
}

func TestSealItemRoundTripAndBinding(t *testing.T) {
	t.Parallel()
	k := newItemKit(t)
	plain := []byte(`{"version":"3","name":"token","kind":"text","value":"s3cret"}`)
	nonce, ct, err := SealItem(k.dek, k.vault, k.comp, k.item, 5, 2, plain)
	mustNoErr(t, err)
	if len(nonce) != 24 || len(ct) != ItemBucket+16 || bytes.Contains(ct, []byte("s3cret")) {
		t.Fatalf("nonce %d, ciphertext %d", len(nonce), len(ct))
	}
	got, err := OpenItem(k.dek, k.vault, k.comp, k.item, 5, 2, nonce, ct)
	mustNoErr(t, err)
	if !bytes.Equal(got, plain) {
		t.Fatalf("round trip changed the plaintext: %q", got)
	}

	otherItem := k.item
	otherItem[0] ^= 1
	otherDEK, err := NewDEK()
	mustNoErr(t, err)
	for name, try := range map[string]func() ([]byte, error){
		"another seq":         func() ([]byte, error) { return OpenItem(k.dek, k.vault, k.comp, k.item, 6, 2, nonce, ct) },
		"another generation":  func() ([]byte, error) { return OpenItem(k.dek, k.vault, k.comp, k.item, 5, 3, nonce, ct) },
		"another item":        func() ([]byte, error) { return OpenItem(k.dek, k.vault, k.comp, otherItem, 5, 2, nonce, ct) },
		"another compartment": func() ([]byte, error) { return OpenItem(k.dek, k.vault, CompartmentID{}, k.item, 5, 2, nonce, ct) },
		"another vault":       func() ([]byte, error) { return OpenItem(k.dek, VaultID{}, k.comp, k.item, 5, 2, nonce, ct) },
		"another DEK":         func() ([]byte, error) { return OpenItem(otherDEK, k.vault, k.comp, k.item, 5, 2, nonce, ct) },
		"a short nonce":       func() ([]byte, error) { return OpenItem(k.dek, k.vault, k.comp, k.item, 5, 2, nonce[:23], ct) },
		"a flipped bit": func() ([]byte, error) {
			bad := bytes.Clone(ct)
			bad[3] ^= 1
			return OpenItem(k.dek, k.vault, k.comp, k.item, 5, 2, nonce, bad)
		},
	} {
		if _, err := try(); !errors.Is(err, ErrContentAuth) {
			t.Errorf("%s: error = %v, want ErrContentAuth", name, err)
		}
	}
}

func TestItemPaddingAndLimits(t *testing.T) {
	t.Parallel()
	k := newItemKit(t)
	if MaxItemPlaintext != 2093052 {
		t.Fatalf("MaxItemPlaintext = %d", MaxItemPlaintext)
	}
	for _, tc := range []struct {
		size    int
		wantLen int
	}{
		{0, 4096 + 16}, {4092, 4096 + 16}, {4093, 8192 + 16}, {10000, 12288 + 16},
		{MaxItemPlaintext, 2093056 + 16},
	} {
		plain := bytes.Repeat([]byte{'x'}, tc.size)
		nonce, ct, err := SealItem(k.dek, k.vault, k.comp, k.item, 1, 1, plain)
		mustNoErr(t, err)
		if len(ct) != tc.wantLen || len(ct) > recordchain.MaxItemCiphertext {
			t.Errorf("%d bytes sealed to %d, want %d", tc.size, len(ct), tc.wantLen)
		}
		got, err := OpenItem(k.dek, k.vault, k.comp, k.item, 1, 1, nonce, ct)
		mustNoErr(t, err)
		if !bytes.Equal(got, plain) {
			t.Errorf("%d bytes did not round trip", tc.size)
		}
	}
	if _, _, err := SealItem(k.dek, k.vault, k.comp, k.item, 1, 1, make([]byte, MaxItemPlaintext+1)); !errors.Is(err, ErrLimit) {
		t.Fatalf("one byte over the limit: %v", err)
	}
	if _, _, err := SealItem(k.dek[:31], k.vault, k.comp, k.item, 1, 1, nil); !errors.Is(err, ErrShareAuth) {
		t.Fatalf("short DEK: %v", err)
	}
}

// A sealed body that is not framed exactly must not open, even though it authenticates.
func TestItemFramingIsStrict(t *testing.T) {
	t.Parallel()
	k := newItemKit(t)
	aad := recordchain.ItemAAD(k.vault, k.comp, k.item, 1, 1)
	nonce := bytes.Repeat([]byte{9}, 24)
	aead, err := chacha20poly1305.NewX(k.dek)
	mustNoErr(t, err)
	frame := func(n uint32, fill byte, size int) []byte {
		p := make([]byte, size)
		p[0], p[1], p[2], p[3] = byte(n>>24), byte(n>>16), byte(n>>8), byte(n)
		for i := 4 + int(n); i < size; i++ {
			p[i] = fill
		}
		return p
	}
	for name, padded := range map[string][]byte{
		"non-zero padding":           frame(2, 1, ItemBucket),
		"length too large":           frame(ItemBucket, 0, ItemBucket),
		"padding longer than needed": frame(2, 0, 2*ItemBucket),
		"not a whole bucket":         frame(2, 0, ItemBucket+1),
		"empty":                      {},
	} {
		ct := aead.Seal(nil, nonce, padded, aad)
		if _, err := OpenItem(k.dek, k.vault, k.comp, k.item, 1, 1, nonce, ct); !errors.Is(err, ErrContentAuth) {
			t.Errorf("%s: error = %v", name, err)
		}
	}
}

// What SealItem produces is a valid body for recordchain's item event, so the
// service-safe verifier and the crypto layer agree on sizes.
func TestSealedItemIsAValidEventBody(t *testing.T) {
	t.Parallel()
	k := newItemKit(t)
	nonce, ct, err := SealItem(k.dek, k.vault, k.comp, k.item, 1, 1, []byte(`{"name":"a"}`))
	mustNoErr(t, err)
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{7}, 32))
	mustNoErr(t, err)
	fp := CompartmentFingerprint(k.vault, k.comp, bytes.Repeat([]byte{9}, 1184), key.PublicKey().Bytes())
	sum := recordchain.ItemBodyHash(nonce, ct)
	e := &recordchain.ItemEvent{
		Format: recordchain.ItemFormat, Version: recordchain.ItemVersion, VaultID: k.vault[:], CompartmentID: k.comp[:],
		ItemID: k.item[:], Seq: 1, Time: 1, Prev: make([]byte, 32), PolicyGeneration: 1, Kind: recordchain.KindPut,
		OpIDs: []Bytes{}, BodySHA256: sum[:], Nonce: nonce, Ciphertext: ct, SignerFingerprint: fp[:],
	}
	e.Signature, err = key.SignDeterministic(e.Message(), &mldsa.Options{Context: recordchain.ItemAuditContext})
	mustNoErr(t, err)
	mustNoErr(t, e.Validate())
	mustNoErr(t, e.CheckBody())

	// The largest item the format allows also passes event validation.
	nonce, ct, err = SealItem(k.dek, k.vault, k.comp, k.item, 1, 1, make([]byte, MaxItemPlaintext))
	mustNoErr(t, err)
	e.Nonce, e.Ciphertext = nonce, ct
	big := recordchain.ItemBodyHash(nonce, ct)
	e.BodySHA256 = big[:]
	mustNoErr(t, e.Validate())
}

func TestHeaderContentSealing(t *testing.T) {
	t.Parallel()
	k := newItemKit(t)
	plain := []byte(`{"version":"3","name":"Team","description":"","policy":{},"cutovers":[]}`)
	nonce, ct, err := SealHeaderContent(k.dek, k.vault, k.comp, 4, plain)
	mustNoErr(t, err)
	got, err := OpenHeaderContent(k.dek, k.vault, k.comp, 4, nonce, ct)
	mustNoErr(t, err)
	if !bytes.Equal(got, plain) {
		t.Fatal("content changed")
	}
	if _, err := OpenHeaderContent(k.dek, k.vault, k.comp, 5, nonce, ct); !errors.Is(err, ErrContentAuth) {
		t.Fatalf("another generation: %v", err)
	}
	if _, err := OpenHeaderContent(k.dek, k.vault, CompartmentID{}, 4, nonce, ct); !errors.Is(err, ErrContentAuth) {
		t.Fatalf("another compartment: %v", err)
	}
	// An item body is not header content, and the reverse, even with the same DEK and bytes.
	itemNonce, itemCT, err := SealItem(k.dek, k.vault, k.comp, k.item, 4, 4, plain)
	mustNoErr(t, err)
	if _, err := OpenHeaderContent(k.dek, k.vault, k.comp, 4, itemNonce, itemCT); !errors.Is(err, ErrContentAuth) {
		t.Fatalf("an item opened as header content: %v", err)
	}
	if _, err := OpenItem(k.dek, k.vault, k.comp, k.item, 4, 4, nonce, ct); !errors.Is(err, ErrContentAuth) {
		t.Fatalf("header content opened as an item: %v", err)
	}
	if _, _, err := SealHeaderContent(k.dek, k.vault, k.comp, 1, make([]byte, MaxHeaderContentPlaintext+1)); !errors.Is(err, ErrLimit) {
		t.Fatalf("oversized content: %v", err)
	}
}

func TestDEKLadder(t *testing.T) {
	t.Parallel()
	k := newItemKit(t)
	deks := make([][]byte, 5) // deks[g] for g = 1..4
	for g := 1; g <= 4; g++ {
		d, err := NewDEK()
		mustNoErr(t, err)
		deks[g] = d
	}
	var ladder []recordchain.LadderEntry
	for g := uint32(1); g <= 3; g++ {
		e, err := WrapLadderEntry(deks[g+1], deks[g], k.vault, k.comp, g)
		mustNoErr(t, err)
		if len(e.Nonce) != 24 || len(e.Ciphertext) != recordchain.LadderCiphertextSize {
			t.Fatalf("entry sizes %d/%d", len(e.Nonce), len(e.Ciphertext))
		}
		ladder = append(ladder, e)
	}
	got, err := LadderDEKs(deks[4], 4, ladder, k.vault, k.comp)
	mustNoErr(t, err)
	for g := uint32(1); g <= 4; g++ {
		if !bytes.Equal(got[g], deks[g]) {
			t.Errorf("DEK %d differs", g)
		}
	}
	if _, err := DEKFor(got, 5); !errors.Is(err, ErrNoLadderEntry) {
		t.Fatalf("a future generation: %v", err)
	}

	t.Run("a holder of an older DEK cannot climb", func(t *testing.T) {
		t.Parallel()
		part, err := LadderDEKs(deks[2], 2, ladder, k.vault, k.comp)
		mustNoErr(t, err)
		if len(part) != 2 || part[3] != nil || part[4] != nil {
			t.Fatalf("an older DEK reached generations %v", len(part))
		}
	})
	t.Run("a missing entry ends the walk", func(t *testing.T) {
		t.Parallel()
		cut := []recordchain.LadderEntry{ladder[2]} // only generation 3 present
		part, err := LadderDEKs(deks[4], 4, cut, k.vault, k.comp)
		mustNoErr(t, err)
		if len(part) != 2 || !bytes.Equal(part[3], deks[3]) {
			t.Fatalf("reached %d generations", len(part))
		}
		if _, err := DEKFor(part, 1); !errors.Is(err, ErrNoLadderEntry) {
			t.Fatalf("generation 1: %v", err)
		}
	})
	t.Run("a tampered or misplaced entry is an error, not a gap", func(t *testing.T) {
		t.Parallel()
		bad := append([]recordchain.LadderEntry(nil), ladder...)
		bad[1].Ciphertext = bytes.Clone(bad[1].Ciphertext)
		bad[1].Ciphertext[0] ^= 1
		if _, err := LadderDEKs(deks[4], 4, bad, k.vault, k.comp); !errors.Is(err, ErrShareAuth) {
			t.Fatalf("tampered: %v", err)
		}
		moved := append([]recordchain.LadderEntry(nil), ladder...)
		moved[0].Generation, moved[1].Generation = 2, 1 // the entries swap their generation labels
		if _, err := LadderDEKs(deks[4], 4, moved, k.vault, k.comp); err == nil {
			t.Fatal("a misplaced entry authenticated")
		}
		if _, err := LadderDEKs(deks[4], 4, ladder, k.vault, CompartmentID{}); err == nil {
			t.Fatal("another compartment authenticated")
		}
	})
}

func TestHeaderOwnerWrap(t *testing.T) {
	t.Parallel()
	k := newItemKit(t)
	secret, err := NewSecret()
	mustNoErr(t, err)
	nonce, ct, err := WrapHeaderOwner(secret, k.vault, k.comp, 3, k.dek)
	mustNoErr(t, err)
	if len(nonce) != 24 || len(ct) != recordchain.LadderCiphertextSize {
		t.Fatalf("sizes %d/%d, the header requires 24 and 48", len(nonce), len(ct))
	}
	got, err := UnwrapHeaderOwner(secret, k.vault, k.comp, 3, nonce, ct)
	mustNoErr(t, err)
	if !bytes.Equal(got, k.dek) {
		t.Fatal("wrong DEK")
	}
	other, _ := NewSecret()
	for name, try := range map[string]func() ([]byte, error){
		"another generation":  func() ([]byte, error) { return UnwrapHeaderOwner(secret, k.vault, k.comp, 4, nonce, ct) },
		"another compartment": func() ([]byte, error) { return UnwrapHeaderOwner(secret, k.vault, CompartmentID{}, 3, nonce, ct) },
		"another vault":       func() ([]byte, error) { return UnwrapHeaderOwner(secret, VaultID{}, k.comp, 3, nonce, ct) },
		"another secret":      func() ([]byte, error) { return UnwrapHeaderOwner(other, k.vault, k.comp, 3, nonce, ct) },
		"a short nonce":       func() ([]byte, error) { return UnwrapHeaderOwner(secret, k.vault, k.comp, 3, nonce[:5], ct) },
	} {
		if _, err := try(); !errors.Is(err, ErrShareAuth) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// The v2 wrap of the same DEK does not open as a v3 wrap (different domain).
	v2n, v2ct, err := WrapCompartmentOwner(secret, k.vault, k.comp, 3, 0, k.dek)
	mustNoErr(t, err)
	if _, err := UnwrapHeaderOwner(secret, k.vault, k.comp, 3, v2n, v2ct); !errors.Is(err, ErrShareAuth) {
		t.Fatalf("v2 wrap accepted as v3: %v", err)
	}
}

// TestItemVectors pins the ciphertext and AAD of fixed inputs, so a change to the key, framing
// or associated data fails a test.
func TestItemVectors(t *testing.T) {
	t.Parallel()
	vault := VaultID(bytes.Repeat([]byte{0x11}, 16))
	comp := CompartmentID(bytes.Repeat([]byte{0x22}, 16))
	item := [recordchain.ItemIDSize]byte(bytes.Repeat([]byte{0x33}, 16))
	dek := bytes.Repeat([]byte{0x42}, SecretSize)
	nonce := bytes.Repeat([]byte{0x24}, chacha20poly1305.NonceSizeX)
	aad := recordchain.ItemAAD(vault, comp, item, 3, 2)
	ct, err := sealWithNonce(dek, nonce, []byte("secret"), aad, MaxItemPlaintext)
	mustNoErr(t, err)
	sum := sha256.Sum256(ct)
	got := map[string]string{
		"item aad":            hex.EncodeToString(aad),
		"item ciphertext sha": hex.EncodeToString(sum[:]),
	}
	for name, want := range itemVectors {
		if got[name] != want {
			t.Errorf("%s = %s, want %s", name, got[name], want)
		}
	}
	if len(itemVectors) == 0 {
		t.Fatalf("no vectors recorded: %v", got)
	}
	opened, err := openBody(dek, nonce, ct, aad, MaxItemPlaintext)
	mustNoErr(t, err)
	if string(opened) != "secret" {
		t.Fatalf("vector does not open: %q", opened)
	}
}

var itemVectors = map[string]string{
	"item aad":            "00000013666f7265766572736166652f76332f6974656d0000001011111111111111111111111111111111000000102222222222222222222222222222222200000010333333333333333333333333333333330000000800000000000000030000000400000002",
	"item ciphertext sha": "27a15990c08f0498bca3a8a0d21a490f92d6720975f55a4c2a47171771386951",
}
