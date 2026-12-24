package crypto

import (
	"bytes"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"errors"
	"go/parser"
	"go/token"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

func mustNoErr(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func TestCompartmentKeyFiles(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		wantErr bool
	}{
		{name: "round trips protected key file"},
		{name: "wrong passphrase fails closed", wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			keys, err := GenerateCompartmentKeys()
			mustNoErr(t, err)
			seed, err := keys.Seed()
			mustNoErr(t, err)
			params, err := MinKDFParams()
			mustNoErr(t, err)
			kf, err := ProtectKeyFile(KindCompartment, seed, []byte("long compartment passphrase"), params)
			mustNoErr(t, err)
			if kf.Version != 2 {
				t.Fatalf("compartment key file version = %d, want 2", kf.Version)
			}
			data, err := kf.Marshal()
			mustNoErr(t, err)
			parsed, err := ParseKeyFile(data)
			mustNoErr(t, err)

			passphrase := []byte("long compartment passphrase")
			if tt.wantErr {
				passphrase = []byte("wrong compartment passphrase")
				if _, err := parsed.Unprotect(passphrase); !errors.Is(err, ErrKeyFileAuth) {
					t.Fatalf("wrong passphrase = %v, want ErrKeyFileAuth", err)
				}
				return
			}
			got, err := parsed.Unprotect(passphrase)
			mustNoErr(t, err)
			restored, err := CompartmentKeysFromSeed(got)
			mustNoErr(t, err)
			if !bytes.Equal(restored.KEM.PublicKey().Bytes(), keys.KEM.PublicKey().Bytes()) ||
				!bytes.Equal(restored.Sig.PublicKey().Bytes(), keys.Sig.PublicKey().Bytes()) {
				t.Fatal("compartment key pair changed after key-file round trip")
			}
		})
	}
}

func TestPrivateCompartmentRecordDeterministicVector(t *testing.T) {
	t.Parallel()
	id := VaultID{0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15}
	compartmentID := CompartmentID{16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31}
	dek := bytes.Repeat([]byte{0x42}, SecretSize)
	key, err := privateRecordKey(dek, id, compartmentID, 3, 7)
	mustNoErr(t, err)
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	mustNoErr(t, err)
	nonce := bytes.Repeat([]byte{0x24}, chacha20poly1305.NonceSizeX)
	padded := make([]byte, PrivateRecordBucket)
	copy(padded, []byte{0, 0, 0, 6})
	copy(padded[4:], "secret")
	ciphertext := aead.Seal(nil, nonce, padded, privateRecordAAD(id, compartmentID, 3, 7))
	if len(ciphertext) != PrivateRecordBucket+16 {
		t.Fatalf("fixed private-record ciphertext length = %d", len(ciphertext))
	}
	if bytes.Contains(ciphertext, []byte("secret")) {
		t.Fatal("fixed private-record vector exposed plaintext")
	}
	if _, err := aead.Open(nil, nonce, ciphertext, privateRecordAAD(id, compartmentID, 4, 7)); err == nil {
		t.Fatal("fixed private-record vector accepted a generation substitution")
	}
}

func TestPrivateCompartmentRecord(t *testing.T) {
	t.Parallel()

	id, err := NewVaultID()
	mustNoErr(t, err)
	compartmentID, err := NewCompartmentID()
	mustNoErr(t, err)
	secret, err := NewSecret()
	mustNoErr(t, err)
	plain := []byte(`{"version":"2","id":"private","items":[{"name":"token","value":"secret"}]}`)

	nonce, ciphertext, dek, ownerNonce, ownerCiphertext, err := SealPrivateRecord(secret, id, compartmentID, 3, 7, plain)
	mustNoErr(t, err)

	got, err := OpenPrivateRecord(secret, id, compartmentID, 3, 7, ownerNonce, ownerCiphertext, nonce, ciphertext)
	mustNoErr(t, err)
	if !bytes.Equal(got, plain) {
		t.Fatalf("private record changed: %q", got)
	}
	otherDEK, err := UnwrapCompartmentOwner(secret, id, compartmentID, 3, 7, ownerNonce, ownerCiphertext)
	mustNoErr(t, err)
	if !bytes.Equal(otherDEK, dek) {
		t.Fatal("record DEK does not match owner wrap")
	}
	if len(ciphertext)%ContentBucket != 16 {
		// Ciphertext is a whole padded bucket plus the AEAD tag.
		t.Fatalf("ciphertext length %d is not a bucket plus tag", len(ciphertext))
	}
	bad := bytes.Clone(ciphertext)
	bad[len(bad)-1] ^= 1
	if _, err := OpenPrivateRecord(secret, id, compartmentID, 3, 7, ownerNonce, ownerCiphertext, nonce, bad); !errors.Is(err, ErrContentAuth) {
		t.Fatalf("tampered record = %v, want ErrContentAuth", err)
	}
	if _, err := OpenPrivateRecord(secret, id, CompartmentID{}, 3, 7, ownerNonce, ownerCiphertext, nonce, ciphertext); err == nil {
		t.Fatal("substituted compartment opened")
	}
}

func TestCompartmentDEKSlots(t *testing.T) {
	t.Parallel()

	id, err := NewVaultID()
	mustNoErr(t, err)
	compartmentID, err := NewCompartmentID()
	mustNoErr(t, err)
	secret, err := NewSecret()
	mustNoErr(t, err)
	dek := make([]byte, SecretSize)
	_, err = rand.Read(dek)
	mustNoErr(t, err)
	ownerNonce, ownerCiphertext, err := WrapCompartmentOwner(secret, id, compartmentID, 3, 7, dek)
	mustNoErr(t, err)

	keys, err := GenerateCompartmentKeys()
	mustNoErr(t, err)
	fingerprint := CompartmentFingerprint(id, compartmentID, keys.KEM.PublicKey().Bytes(), keys.Sig.PublicKey().Bytes())
	ctx := CompartmentSlotContext{
		VaultID: id, CompartmentID: compartmentID, Generation: 3,
		Index: 1, Fingerprint: fingerprint,
	}
	recipientWrap, err := WrapCompartmentDEK(keys.KEM.PublicKey(), ctx, dek)
	mustNoErr(t, err)

	t.Run("owner and recipient access", func(t *testing.T) {
		t.Parallel()
		gotOwner, err := UnwrapCompartmentOwner(secret, id, compartmentID, 3, 7, ownerNonce, ownerCiphertext)
		mustNoErr(t, err)
		if !bytes.Equal(gotOwner, dek) {
			t.Fatal("owner unwrap returned wrong DEK")
		}
		gotRecipient, err := UnwrapCompartmentDEK(keys.KEM, ctx, recipientWrap)
		mustNoErr(t, err)
		if !bytes.Equal(gotRecipient, dek) {
			t.Fatal("recipient unwrap returned wrong DEK")
		}
	})

	t.Run("wrong owner secret and contexts fail closed", func(t *testing.T) {
		t.Parallel()
		otherSecret, err := NewSecret()
		mustNoErr(t, err)
		if _, err := UnwrapCompartmentOwner(otherSecret, id, compartmentID, 3, 7, ownerNonce, ownerCiphertext); !errors.Is(err, ErrShareAuth) {
			t.Fatalf("wrong owner secret = %v, want ErrShareAuth", err)
		}
		if _, err := UnwrapCompartmentOwner(secret, id, compartmentID, 4, 7, ownerNonce, ownerCiphertext); !errors.Is(err, ErrShareAuth) {
			t.Fatalf("owner generation mismatch = %v, want ErrShareAuth", err)
		}
		tamperedOwner := bytes.Clone(ownerCiphertext)
		tamperedOwner[len(tamperedOwner)-1] ^= 1
		if _, err := UnwrapCompartmentOwner(secret, id, compartmentID, 3, 7, ownerNonce, tamperedOwner); !errors.Is(err, ErrShareAuth) {
			t.Fatalf("tampered owner wrap = %v, want ErrShareAuth", err)
		}
		otherCompartment, err := NewCompartmentID()
		mustNoErr(t, err)
		if _, err := UnwrapCompartmentDEK(keys.KEM, CompartmentSlotContext{VaultID: id, CompartmentID: otherCompartment, Generation: 3, Index: 1, Fingerprint: fingerprint}, recipientWrap); !errors.Is(err, ErrShareAuth) {
			t.Fatalf("cross-compartment slot = %v, want ErrShareAuth", err)
		}
		otherID, err := NewVaultID()
		mustNoErr(t, err)
		if _, err := UnwrapCompartmentDEK(keys.KEM, CompartmentSlotContext{VaultID: otherID, CompartmentID: compartmentID, Generation: 3, Index: 1, Fingerprint: fingerprint}, recipientWrap); !errors.Is(err, ErrShareAuth) {
			t.Fatalf("cross-vault slot = %v, want ErrShareAuth", err)
		}
	})

	t.Run("wrong key tamper and slot mismatch fail closed", func(t *testing.T) {
		t.Parallel()
		otherKeys, err := GenerateCompartmentKeys()
		mustNoErr(t, err)
		if _, err := UnwrapCompartmentDEK(otherKeys.KEM, ctx, recipientWrap); !errors.Is(err, ErrShareAuth) {
			t.Fatalf("wrong recipient key = %v, want ErrShareAuth", err)
		}
		tampered := bytes.Clone(recipientWrap)
		tampered[len(tampered)-1] ^= 1
		if _, err := UnwrapCompartmentDEK(keys.KEM, ctx, tampered); !errors.Is(err, ErrShareAuth) {
			t.Fatalf("tampered recipient wrap = %v, want ErrShareAuth", err)
		}
		mismatched := ctx
		mismatched.Index++
		if _, err := UnwrapCompartmentDEK(keys.KEM, mismatched, recipientWrap); !errors.Is(err, ErrShareAuth) {
			t.Fatalf("slot index mismatch = %v, want ErrShareAuth", err)
		}
	})
}

// fixture is a 3-of-5 vault with wrapped shares and sealed content.
type fixture struct {
	id       VaultID
	secret   []byte
	shares   [][]byte
	contacts []hpke.PrivateKey
	wrapped  [][]byte
	nonce    []byte
	ct       []byte
	plain    []byte
}

func ctxFor(id VaultID, i int) ShareContext {
	return ShareContext{VaultID: id, ShareSet: 1, Index: uint8(i + 1), Threshold: 3, Total: 5}
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	f := &fixture{plain: []byte(`{"items":[{"name":"github_pat","value":"ghp_secret"}]}`)}
	var err error
	f.id, err = NewVaultID()
	mustNoErr(t, err)
	f.secret, err = NewSecret()
	mustNoErr(t, err)
	f.shares, err = SplitSecret(f.secret, 5, 3)
	mustNoErr(t, err)
	for i, sh := range f.shares {
		k, err := GenerateKEMKey()
		mustNoErr(t, err)
		w, err := WrapShare(k.PublicKey(), ctxFor(f.id, i), sh)
		mustNoErr(t, err)
		f.contacts = append(f.contacts, k)
		f.wrapped = append(f.wrapped, w)
	}
	f.nonce, f.ct, err = SealContent(f.secret, f.id, f.plain)
	mustNoErr(t, err)
	return f
}

func TestRecoveryAnyKOfN(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	for a := 0; a < 5; a++ {
		for b := a + 1; b < 5; b++ {
			for c := b + 1; c < 5; c++ {
				var got [][]byte
				for _, i := range []int{a, b, c} {
					sh, err := UnwrapShare(f.contacts[i], ctxFor(f.id, i), f.wrapped[i])
					mustNoErr(t, err)
					got = append(got, sh)
				}
				s, err := CombineShares(got, 3)
				mustNoErr(t, err)
				plain, err := OpenContent(s, f.id, f.nonce, f.ct)
				mustNoErr(t, err)
				if !bytes.Equal(plain, f.plain) {
					t.Fatalf("subset %d%d%d: wrong plaintext", a, b, c)
				}
			}
		}
	}
}

func TestFailuresAreDistinct(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	_, err := CombineShares(f.shares[:2], 3)
	if !errors.Is(err, ErrInsufficientShares) {
		t.Fatalf("k-1 shares: %v", err)
	}

	bad := bytes.Clone(f.shares[0])
	bad[0] ^= 0x01
	s, err := CombineShares([][]byte{bad, f.shares[1], f.shares[2]}, 3)
	mustNoErr(t, err)
	if _, err := OpenContent(s, f.id, f.nonce, f.ct); !errors.Is(err, ErrContentAuth) {
		t.Fatalf("wrong share: %v", err)
	}

	tampered := bytes.Clone(f.wrapped[0])
	tampered[len(tampered)-1] ^= 0x01
	if _, err := UnwrapShare(f.contacts[0], ctxFor(f.id, 0), tampered); !errors.Is(err, ErrShareAuth) {
		t.Fatalf("tampered wrapped share: %v", err)
	}

	dup := [][]byte{f.shares[0], f.shares[0], f.shares[1]}
	if _, err := CombineShares(dup, 3); !errors.Is(err, ErrBadShare) {
		t.Fatalf("duplicate x: %v", err)
	}
	if _, err := CombineShares([][]byte{{1}, {2}, {3}}, 3); !errors.Is(err, ErrBadShare) {
		t.Fatalf("short shares: %v", err)
	}

	all := []error{ErrInsufficientShares, ErrBadShare, ErrShareAuth, ErrContentAuth, ErrKeyFileAuth}
	for i, a := range all {
		for j, b := range all {
			if i != j && errors.Is(a, b) {
				t.Fatalf("errors %d and %d are not distinct", i, j)
			}
		}
	}
}

func TestWrappedShareBinding(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	good := ctxFor(f.id, 0)
	otherID, err := NewVaultID()
	mustNoErr(t, err)

	mutations := map[string]func(ShareContext) ShareContext{
		"vault id":  func(c ShareContext) ShareContext { c.VaultID = otherID; return c },
		"share set": func(c ShareContext) ShareContext { c.ShareSet++; return c },
		"index":     func(c ShareContext) ShareContext { c.Index++; return c },
		"threshold": func(c ShareContext) ShareContext { c.Threshold++; return c },
		"total":     func(c ShareContext) ShareContext { c.Total++; return c },
	}
	for name, mutate := range mutations {
		if _, err := UnwrapShare(f.contacts[0], mutate(good), f.wrapped[0]); !errors.Is(err, ErrShareAuth) {
			t.Errorf("%s mismatch: %v", name, err)
		}
	}
	if _, err := UnwrapShare(f.contacts[1], good, f.wrapped[0]); !errors.Is(err, ErrShareAuth) {
		t.Errorf("wrong contact key: %v", err)
	}
	// A share moved to another slot cannot be wrapped: x must equal the index.
	if _, err := WrapShare(f.contacts[0].PublicKey(), ctxFor(f.id, 1), f.shares[0]); !errors.Is(err, ErrBadShare) {
		t.Errorf("slot mismatch: %v", err)
	}
}

func TestOwnerWrap(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	owner, err := GenerateOwnerKeys()
	mustNoErr(t, err)
	w, err := WrapOwner(owner.KEM.PublicKey(), f.id, f.secret)
	mustNoErr(t, err)
	got, err := UnwrapOwner(owner.KEM, f.id, w)
	mustNoErr(t, err)
	if !bytes.Equal(got, f.secret) {
		t.Fatal("owner unwrap returned wrong secret")
	}
	otherID, _ := NewVaultID()
	if _, err := UnwrapOwner(owner.KEM, otherID, w); !errors.Is(err, ErrShareAuth) {
		t.Fatalf("other vault: %v", err)
	}
	if _, err := UnwrapShare(owner.KEM, ctxFor(f.id, 0), w); !errors.Is(err, ErrShareAuth) {
		t.Fatalf("owner wrap accepted as share: %v", err)
	}
}

func TestShareReturn(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	rec, err := GenerateKEMKey()
	mustNoErr(t, err)
	c := ReturnContext{VaultID: f.id, ShareSet: 1, Index: 1, RequestID: [16]byte{9}}
	sealed, err := SealShareReturn(rec.PublicKey(), c, f.shares[0])
	mustNoErr(t, err)
	got, err := OpenShareReturn(rec, c, sealed)
	mustNoErr(t, err)
	if !bytes.Equal(got, f.shares[0]) {
		t.Fatal("share changed in transit")
	}

	other := c
	other.RequestID = [16]byte{8}
	if _, err := OpenShareReturn(rec, other, sealed); !errors.Is(err, ErrShareAuth) {
		t.Errorf("other request id: %v", err)
	}
	other = c
	other.ShareSet = 2
	if _, err := OpenShareReturn(rec, other, sealed); !errors.Is(err, ErrShareAuth) {
		t.Errorf("other share set: %v", err)
	}
	attacker, _ := GenerateKEMKey()
	if _, err := OpenShareReturn(attacker, c, sealed); !errors.Is(err, ErrShareAuth) {
		t.Errorf("other recoverer: %v", err)
	}
}

func TestContent(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	if len(f.ct) != ContentBucket+16 {
		t.Fatalf("ciphertext length %d, want one bucket plus tag", len(f.ct))
	}
	big := bytes.Repeat([]byte{'x'}, ContentBucket) // needs two buckets with the length prefix
	n2, c2, err := SealContent(f.secret, f.id, big)
	mustNoErr(t, err)
	if len(c2) != 2*ContentBucket+16 {
		t.Fatalf("ciphertext length %d, want two buckets plus tag", len(c2))
	}
	got, err := OpenContent(f.secret, f.id, n2, c2)
	mustNoErr(t, err)
	if !bytes.Equal(got, big) {
		t.Fatal("round trip mismatch")
	}
	empty, ec, err := SealContent(f.secret, f.id, nil)
	mustNoErr(t, err)
	if got, err := OpenContent(f.secret, f.id, empty, ec); err != nil || len(got) != 0 {
		t.Fatalf("empty content: %v %v", got, err)
	}

	n3, c3, err := SealContent(f.secret, f.id, f.plain)
	mustNoErr(t, err)
	if bytes.Equal(n3, f.nonce) || bytes.Equal(c3, f.ct) {
		t.Fatal("nonce and ciphertext must be fresh on every seal")
	}

	otherID, _ := NewVaultID()
	otherSecret, _ := NewSecret()
	flipped := bytes.Clone(f.ct)
	flipped[10] ^= 1
	for name, fn := range map[string]func() error{
		"vault id": func() error { _, err := OpenContent(f.secret, otherID, f.nonce, f.ct); return err },
		"secret":   func() error { _, err := OpenContent(otherSecret, f.id, f.nonce, f.ct); return err },
		"tamper":   func() error { _, err := OpenContent(f.secret, f.id, f.nonce, flipped); return err },
		"nonce":    func() error { _, err := OpenContent(f.secret, f.id, f.nonce[:5], f.ct); return err },
	} {
		if err := fn(); !errors.Is(err, ErrContentAuth) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, _, err := SealContent(f.secret, f.id, make([]byte, MaxContentPlaintext+1)); !errors.Is(err, ErrLimit) {
		t.Errorf("oversize: %v", err)
	}
}

func TestSplitLimits(t *testing.T) {
	t.Parallel()
	s, _ := NewSecret()
	for _, c := range [][2]int{{1, 1}, {2, 3}, {MaxShares + 1, 2}} {
		if _, err := SplitSecret(s, c[0], c[1]); err == nil {
			t.Errorf("n=%d k=%d accepted", c[0], c[1])
		}
	}
	if _, err := SplitSecret(s[:5], 3, 2); err == nil {
		t.Error("short secret accepted")
	}
	if _, err := SplitSecret(s, MaxShares, 2); err != nil {
		t.Errorf("n=%d: %v", MaxShares, err)
	}
}

func TestKeyFileRoundTrip(t *testing.T) {
	t.Parallel()
	pass := []byte("correct horse battery staple")

	owner, err := GenerateOwnerKeys()
	mustNoErr(t, err)
	seed, err := owner.Seed()
	mustNoErr(t, err)
	params, err := MinKDFParams()
	mustNoErr(t, err)
	kf, err := ProtectKeyFile(KindOwner, seed, pass, params)
	mustNoErr(t, err)
	data, err := kf.Marshal()
	mustNoErr(t, err)
	parsed, err := ParseKeyFile(data)
	mustNoErr(t, err)
	if parsed.KDF.Time != params.Time || parsed.KDF.MemoryKiB != params.MemoryKiB || !bytes.Equal(parsed.KDF.Salt, params.Salt) {
		t.Fatal("KDF parameters are not stored in the header")
	}
	got, err := parsed.Unprotect(pass)
	mustNoErr(t, err)
	restored, err := OwnerKeysFromSeed(got)
	mustNoErr(t, err)

	if !bytes.Equal(restored.KEM.PublicKey().Bytes(), owner.KEM.PublicKey().Bytes()) {
		t.Fatal("KEM key changed")
	}
	msg := []byte("audit")
	sig, err := restored.Sig.Sign(nil, msg, &mldsa.Options{Context: "foreversafe/v1/audit"})
	mustNoErr(t, err)
	mustNoErr(t, mldsa.Verify(owner.Sig.PublicKey(), msg, sig, &mldsa.Options{Context: "foreversafe/v1/audit"}))

	if _, err := parsed.Unprotect([]byte("wrong")); !errors.Is(err, ErrKeyFileAuth) {
		t.Fatalf("wrong passphrase: %v", err)
	}

	contact, err := GenerateKEMKey()
	mustNoErr(t, err)
	cseed, err := contact.Bytes()
	mustNoErr(t, err)
	ckf, err := ProtectKeyFile(KindContact, cseed, pass, params)
	mustNoErr(t, err)
	cgot, err := ckf.Unprotect(pass)
	mustNoErr(t, err)
	ck, err := KEMKeyFromSeed(cgot)
	mustNoErr(t, err)
	if !bytes.Equal(ck.PublicKey().Bytes(), contact.PublicKey().Bytes()) {
		t.Fatal("contact key changed")
	}
}

func TestKeyFileTamperAndLimits(t *testing.T) {
	t.Parallel()
	pass := []byte("pw")
	contact, _ := GenerateKEMKey()
	seed, _ := contact.Bytes()
	params, _ := MinKDFParams()
	base, err := ProtectKeyFile(KindContact, seed, pass, params)
	mustNoErr(t, err)

	clone := func() *KeyFile {
		c := *base
		c.Ciphertext = bytes.Clone(base.Ciphertext)
		c.KDF.Salt = bytes.Clone(base.KDF.Salt)
		return &c
	}
	cases := map[string]struct {
		mutate func(*KeyFile)
		want   error
	}{
		"ciphertext":  {func(k *KeyFile) { k.Ciphertext[0] ^= 1 }, ErrKeyFileAuth},
		"salt":        {func(k *KeyFile) { k.KDF.Salt[0] ^= 1 }, ErrKeyFileAuth},
		"time":        {func(k *KeyFile) { k.KDF.Time++ }, ErrKeyFileAuth},
		"memory":      {func(k *KeyFile) { k.KDF.MemoryKiB += 1024 }, ErrKeyFileAuth},
		"threads":     {func(k *KeyFile) { k.KDF.Threads++ }, ErrKeyFileAuth},
		"weak time":   {func(k *KeyFile) { k.KDF.Time = 1 }, ErrKDFParams},
		"weak memory": {func(k *KeyFile) { k.KDF.MemoryKiB = 1024 }, ErrKDFParams},
		"huge memory": {func(k *KeyFile) { k.KDF.MemoryKiB = maxKDFMemoryKiB + 1 }, ErrKDFParams},
		"alg":         {func(k *KeyFile) { k.KDF.Alg = "scrypt" }, ErrKDFParams},
		"kind":        {func(k *KeyFile) { k.Kind = KindOwner }, ErrKeyFileFormat},
		"version":     {func(k *KeyFile) { k.Version = 2 }, ErrKeyFileFormat},
		"nonce":       {func(k *KeyFile) { k.Nonce = k.Nonce[:3] }, ErrKeyFileFormat},
	}
	for name, tc := range cases {
		k := clone()
		tc.mutate(k)
		if _, err := k.Unprotect(pass); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}

	weak := params
	weak.Time = 1
	if _, err := ProtectKeyFile(KindContact, seed, pass, weak); !errors.Is(err, ErrKDFParams) {
		t.Errorf("protect with weak params: %v", err)
	}
	if _, err := ProtectKeyFile(KindOwner, seed, pass, params); !errors.Is(err, ErrKeyFileFormat) {
		t.Errorf("owner kind with contact seed: %v", err)
	}
	def, err := DefaultKDFParams()
	mustNoErr(t, err)
	mustNoErr(t, def.validate())
}

func TestKeyFileParsingIsStrict(t *testing.T) {
	t.Parallel()
	contact, _ := GenerateKEMKey()
	seed, _ := contact.Bytes()
	params, _ := MinKDFParams()
	kf, _ := ProtectKeyFile(KindContact, seed, []byte("pw"), params)
	data, _ := kf.Marshal()
	if _, err := ParseKeyFile(data); err != nil {
		t.Fatal(err)
	}
	s := string(data)
	bad := map[string]string{
		"unknown field": strings.Replace(s, `"kind"`, `"extra": 1, "kind"`, 1),
		"duplicate key": strings.Replace(s, `"kind"`, `"version": 1, "kind"`, 1),
		"padded base64": strings.Replace(s, `"nonce": "`, `"nonce": "=`, 1),
		"trailing data": s + "{}",
	}
	for name, in := range bad {
		if _, err := ParseKeyFile([]byte(in)); !errors.Is(err, ErrKeyFileFormat) {
			t.Errorf("%s accepted: %v", name, err)
		}
	}
}

func TestEncAndBytes(t *testing.T) {
	t.Parallel()
	got := Enc([]byte("ab"), nil, U8(7), U32(1))
	want := []byte{0, 0, 0, 2, 'a', 'b', 0, 0, 0, 0, 0, 0, 0, 1, 7, 0, 0, 0, 4, 0, 0, 0, 1}
	if !bytes.Equal(got, want) {
		t.Fatalf("Enc = %v, want %v", got, want)
	}
	// Field boundaries are part of the encoding, so these must differ.
	if bytes.Equal(Enc([]byte("a"), []byte("bc")), Enc([]byte("ab"), []byte("c"))) {
		t.Fatal("Enc is ambiguous")
	}

	var b Bytes
	mustNoErr(t, b.UnmarshalText([]byte("AQID")))
	if !bytes.Equal(b, []byte{1, 2, 3}) {
		t.Fatal("decode mismatch")
	}
	for _, in := range []string{"AQI=", "AQ\nID", "AQJ", "AR"} { // padded, whitespace, bad length, non-zero trailing bits
		if err := b.UnmarshalText([]byte(in)); err == nil {
			t.Errorf("accepted %q", in)
		}
	}
}

// The core must stay free of file and network access so it can run in Wasm.
func TestNoIOImports(t *testing.T) {
	t.Parallel()
	forbidden := map[string]bool{"os": true, "net": true, "net/http": true, "io/ioutil": true, "os/exec": true, "syscall": true}
	files, err := filepath.Glob("*.go")
	mustNoErr(t, err)
	for _, name := range files {
		if strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(token.NewFileSet(), name, nil, parser.ImportsOnly)
		mustNoErr(t, err)
		for _, imp := range f.Imports {
			path, _ := strconv.Unquote(imp.Path.Value)
			if forbidden[path] {
				t.Errorf("%s imports %s", name, path)
			}
		}
	}
}

func TestDec(t *testing.T) {
	t.Parallel()
	in := [][]byte{[]byte("ab"), {}, U32(7)}
	got, err := Dec(Enc(in...))
	mustNoErr(t, err)
	if len(got) != 3 || !bytes.Equal(got[0], in[0]) || len(got[1]) != 0 || !bytes.Equal(got[2], in[2]) {
		t.Fatalf("Dec = %v", got)
	}
	for name, bad := range map[string][]byte{
		"short prefix": {0, 0, 1},
		"overlong":     {0, 0, 0, 5, 1},
		"trailing":     append(Enc([]byte("a")), 9),
	} {
		if _, err := Dec(bad); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestOwnerReplacedProof(t *testing.T) {
	t.Parallel()
	id, _ := NewVaultID()
	secret, _ := NewSecret()
	other, _ := NewSecret()
	prev, key := bytes.Repeat([]byte{1}, 32), bytes.Repeat([]byte{2}, 1952)
	proof, err := OwnerReplacedProof(secret, id, prev, key)
	mustNoErr(t, err)
	if !VerifyOwnerReplacedProof(secret, id, prev, key, proof) {
		t.Fatal("valid proof rejected")
	}
	otherID, _ := NewVaultID()
	if VerifyOwnerReplacedProof(other, id, prev, key, proof) ||
		VerifyOwnerReplacedProof(secret, otherID, prev, key, proof) ||
		VerifyOwnerReplacedProof(secret, id, bytes.Repeat([]byte{3}, 32), key, proof) ||
		VerifyOwnerReplacedProof(secret, id, prev, bytes.Repeat([]byte{4}, 1952), proof) {
		t.Fatal("proof accepted for another secret, vault, event or key")
	}
}

// Every multi-byte integer in the formats is big-endian. These vectors fail on
// a little-endian or native-order implementation, and the content test builds a
// ciphertext by hand so the on-disk length prefix is pinned independently of
// SealContent.
func TestIntegersAreBigEndian(t *testing.T) {
	t.Parallel()
	for name, c := range map[string]struct{ got, want []byte }{
		"u8":              {U8(0xA5), []byte{0xA5}},
		"u32":             {U32(0x01020304), []byte{1, 2, 3, 4}},
		"u32 small":       {U32(1), []byte{0, 0, 0, 1}},
		"u64":             {U64(0x0102030405060708), []byte{1, 2, 3, 4, 5, 6, 7, 8}},
		"i64 positive":    {I64(0x0A0B), []byte{0, 0, 0, 0, 0, 0, 0x0A, 0x0B}},
		"i64 minus one":   {I64(-1), []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff}},
		"enc length 258":  {Enc(make([]byte, 258))[:4], []byte{0, 0, 1, 2}},
		"enc empty field": {Enc(nil), []byte{0, 0, 0, 0}},
	} {
		if !bytes.Equal(c.got, c.want) {
			t.Errorf("%s = %v, want %v", name, c.got, c.want)
		}
	}
	fields, err := Dec([]byte{0, 0, 1, 0, 9}) // a length of 256 must not be read as 65536 or 1
	if err == nil {
		t.Fatalf("Dec accepted a truncated field: %v", fields)
	}
}

func TestContentLengthPrefixIsBigEndian(t *testing.T) {
	t.Parallel()
	secret, _ := NewSecret()
	id, _ := NewVaultID()
	key, err := ContentKey(secret, id)
	mustNoErr(t, err)
	aead, err := chacha20poly1305.NewX(key)
	mustNoErr(t, err)
	nonce := bytes.Repeat([]byte{7}, chacha20poly1305.NonceSizeX)

	seal := func(prefix []byte) []byte {
		padded := make([]byte, ContentBucket)
		copy(padded, prefix)
		copy(padded[4:], "hello")
		return aead.Seal(nil, nonce, padded, Enc([]byte(labelContent), id[:]))
	}
	got, err := OpenContent(secret, id, nonce, seal([]byte{0, 0, 0, 5}))
	if err != nil || string(got) != "hello" {
		t.Fatalf("big-endian prefix: %q %v", got, err)
	}
	if _, err := OpenContent(secret, id, nonce, seal([]byte{5, 0, 0, 0})); !errors.Is(err, ErrContentAuth) {
		t.Fatalf("little-endian prefix must be rejected: %v", err)
	}
}
