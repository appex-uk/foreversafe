package vault

import (
	"bytes"
	"crypto/hpke"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
)

var update = flag.Bool("update", false, "regenerate testdata/golden files")

var labels = []string{"Alice", "Bob", "Charlie", "Dave", "Eve"}

func FuzzParse(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("not json"))
	f.Add([]byte(`{"format":"foreversafe","version":3}`))
	f.Add([]byte(`{"format":"foreversafe","version":3,"vault_id":"short"}`))

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}

type world struct {
	owner    *crypto.OwnerKeys
	contacts []hpke.PrivateKey
	params   CreateParams
}

func newWorld(t *testing.T, k, n int) *world {
	t.Helper()
	w := &world{owner: must(crypto.GenerateOwnerKeys())}
	w.params = CreateParams{Owner: w.owner, Threshold: k, Now: 1796999999}
	for i := 0; i < n; i++ {
		key := must(crypto.GenerateKEMKey())
		w.contacts = append(w.contacts, key)
		w.params.Contacts = append(w.params.Contacts, ContactInput{
			Label: labels[i%len(labels)] + strings.Repeat("x", i/len(labels)), KEMPublic: key.PublicKey().Bytes(),
		})
	}
	return w
}

func b64(b []byte) string { s, _ := crypto.Bytes(b).MarshalText(); return string(s) }

func TestCreateOpenRoundTrip(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 3, 5)
	u := must(Create(w.params))
	defer u.Close()

	data := must(u.Vault.Marshal())
	parsed := must(Parse(data))
	if again := must(parsed.Marshal()); !bytes.Equal(again, data) {
		t.Fatal("parse then marshal is not byte-identical")
	}

	opened := must(Open(parsed, w.owner))
	defer opened.Close()
	if !bytes.Equal(opened.Secret, u.Secret) {
		t.Fatal("owner unwrap returned a different S")
	}
	if len(opened.Contents.Contacts) != 5 || opened.Contents.Contacts[0].Label != "Alice" || len(opened.Contents.Items) != 0 {
		t.Fatalf("contents = %+v", opened.Contents)
	}

	rep, err := parsed.Verify(opened.Secret)
	if err != nil {
		t.Fatal(err)
	}
	a := parsed.Audit
	if len(a) != 1 || a[0].Type != EventVaultCreated || a[0].Time != w.params.Now || !rep.ProofsChecked {
		t.Fatalf("creation must be one signed vault_created event: %+v", a)
	}
	if rep.Threshold != 3 || rep.Total != 5 || rep.ShareSet != 1 {
		t.Fatalf("report = %+v", rep)
	}
	r := parsed.Recovery
	if r.Threshold != 3 || r.Total != 5 || r.ShareSet != 1 || len(r.Shares) != 5 {
		t.Fatalf("recovery = %+v", r)
	}
}

func TestFileContainsNoPlaintext(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 3, 5)
	u := must(Create(w.params))
	defer u.Close()
	data := string(must(u.Vault.Marshal()))

	seed := must(w.owner.Seed())
	secrets := map[string]string{
		"S (base64url)":      b64(u.Secret),
		"S (hex)":            hex.EncodeToString(u.Secret),
		"owner seed":         b64(seed),
		"owner KEM seed":     b64(seed[:64]),
		"owner signing seed": b64(seed[64:]),
	}
	for i, c := range w.params.Contacts {
		secrets["label "+c.Label] = `"` + c.Label + `"` // quoted: a short bare name can occur by chance in base64
		secrets[fmt.Sprintf("contact %d public key", i+1)] = b64(c.KEMPublic)
		priv, _ := w.contacts[i].Bytes()
		secrets[fmt.Sprintf("contact %d seed", i+1)] = b64(priv)
	}
	for name, s := range secrets {
		if strings.Contains(data, s) {
			t.Errorf("file contains %s", name)
		}
	}
	if strings.Contains(data, `"label"`) || strings.Contains(data, `"items"`) {
		t.Error("content structure is visible in the file")
	}
}

func TestRecoveryFromContactsOnly(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 3, 5)
	u := must(Create(w.params))
	parsed := must(Parse(must(u.Vault.Marshal())))

	var got [][]byte
	for _, i := range []int{4, 1, 2} { // any three, in any order, without the owner key
		ctx := crypto.ShareContext{VaultID: parsed.ID(), ShareSet: 1, Index: uint8(i + 1), Threshold: 3, Total: 5}
		got = append(got, must(crypto.UnwrapShare(w.contacts[i], ctx, parsed.Recovery.Shares[i].Wrapped)))
	}
	s := must(crypto.CombineShares(got, 3))
	rec := must(OpenWithSecret(parsed, s))
	if rec.Contents.Contacts[2].Label != "Charlie" {
		t.Fatalf("contents = %+v", rec.Contents)
	}

	wrong := got[:2]
	if _, err := crypto.CombineShares(wrong, 3); !errors.Is(err, crypto.ErrInsufficientShares) {
		t.Fatalf("two shares: %v", err)
	}
	other := must(crypto.NewSecret())
	if _, err := OpenWithSecret(parsed, other); err == nil {
		t.Fatal("wrong S opened the vault")
	}
}

func TestOpenRejectsForeignOwner(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 2, 3)
	u := must(Create(w.params))
	other := must(crypto.GenerateOwnerKeys())
	mixed := &crypto.OwnerKeys{KEM: w.owner.KEM, Sig: other.Sig}
	for name, keys := range map[string]*crypto.OwnerKeys{"other owner": other, "mixed keys": mixed} {
		if _, err := Open(u.Vault, keys); !errors.Is(err, ErrWrongOwner) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestParseRejectsMalformedFiles(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 3, 5)
	u := must(Create(w.params))
	good := must(u.Vault.Marshal())

	edit := func(f func(*Vault)) []byte {
		v := must(Parse(good))
		f(v)
		return must(v.Marshal())
	}
	str := string(good)
	tests := map[string][]byte{
		"unknown field":      []byte(strings.Replace(str, `"format"`, `"extra": 1, "format"`, 1)),
		"duplicate key":      []byte(strings.Replace(str, `"format"`, `"version": 1, "format"`, 1)),
		"trailing data":      append(bytes.Clone(good), []byte("{}")...),
		"not json":           []byte("nope"),
		"padded base64":      []byte(strings.Replace(str, `"vault_id": "`, `"vault_id": "=`, 1)),
		"wrong format":       edit(func(v *Vault) { v.Format = "other" }),
		"wrong version":      edit(func(v *Vault) { v.Version = 4 }),
		"short vault id":     edit(func(v *Vault) { v.VaultID = v.VaultID[:8] }),
		"negative created":   edit(func(v *Vault) { v.Created = -1 }),
		"short owner wrap":   edit(func(v *Vault) { v.Owner.Wrap = v.Owner.Wrap[1:] }),
		"short owner kem":    edit(func(v *Vault) { v.Owner.KEMPublic = v.Owner.KEMPublic[1:] }),
		"threshold 1":        edit(func(v *Vault) { v.Recovery.Threshold = 1 }),
		"threshold above n":  edit(func(v *Vault) { v.Recovery.Threshold = 6 }),
		"too many shares":    edit(func(v *Vault) { v.Recovery.Total = 17 }),
		"share set 0":        edit(func(v *Vault) { v.Recovery.ShareSet = 0 }),
		"missing share":      edit(func(v *Vault) { v.Recovery.Shares = v.Recovery.Shares[:4] }),
		"duplicate index":    edit(func(v *Vault) { v.Recovery.Shares[1].Index = 1 }),
		"index out of order": edit(func(v *Vault) { s := v.Recovery.Shares; s[0], s[1] = s[1], s[0] }),
		"short wrapped":      edit(func(v *Vault) { v.Recovery.Shares[0].Wrapped = v.Recovery.Shares[0].Wrapped[1:] }),
		"short fingerprint":  edit(func(v *Vault) { v.Recovery.Shares[0].Fingerprint = v.Recovery.Shares[0].Fingerprint[1:] }),
		"short nonce":        edit(func(v *Vault) { v.Content.Nonce = v.Content.Nonce[1:] }),
		"unpadded content":   edit(func(v *Vault) { v.Content.Ciphertext = v.Content.Ciphertext[1:] }),
		"empty audit":        edit(func(v *Vault) { v.Audit = nil }),
		"oversize":           make([]byte, MaxFileSize+1),
	}
	for name, data := range tests {
		if _, err := Parse(data); !errors.Is(err, ErrFormat) {
			t.Errorf("%s: got %v, want ErrFormat", name, err)
		}
	}
}

func TestVerifyDetectsFileTampering(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 3, 5)
	u := must(Create(w.params))
	data := must(u.Vault.Marshal())
	load := func() *Vault { return must(Parse(data)) }

	if _, err := load().Verify(nil); err != nil {
		t.Fatal(err)
	}
	tests := map[string]struct {
		edit func(*Vault)
		want error
	}{
		"content replaced":   {func(v *Vault) { v.Content.Ciphertext[5] ^= 1 }, ErrContentMismatch},
		"nonce replaced":     {func(v *Vault) { v.Content.Nonce[0] ^= 1 }, ErrContentMismatch},
		"owner key swapped":  {func(v *Vault) { v.Owner.SigPublic = must(crypto.GenerateOwnerKeys()).Sig.PublicKey().Bytes() }, ErrUnexpectedOwner},
		"policy changed":     {func(v *Vault) { v.Recovery.Threshold = 2 }, ErrInconsistent},
		"share set changed":  {func(v *Vault) { v.Recovery.ShareSet = 2 }, ErrInconsistent},
		"event time changed": {func(v *Vault) { v.Audit[0].Time++ }, ErrBadSignature},
		"vault id changed":   {func(v *Vault) { v.VaultID[0] ^= 1 }, ErrBadSignature},
	}
	for name, tc := range tests {
		v := load()
		tc.edit(v)
		if _, err := v.Verify(nil); !errors.Is(err, tc.want) {
			t.Errorf("%s: got %v, want %v", name, err, tc.want)
		}
	}
}

func TestOpenDetectsInconsistentContacts(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 3, 5)
	u := must(Create(w.params))
	v := must(Parse(must(u.Vault.Marshal())))
	v.Recovery.Shares[0].Fingerprint = bytes.Repeat([]byte{7}, crypto.FingerprintSize)
	if _, err := OpenWithSecret(v, u.Secret); !errors.Is(err, ErrInconsistent) {
		t.Fatalf("got %v, want ErrInconsistent", err)
	}
}

func TestCreateValidation(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 3, 5)
	with := func(f func(*CreateParams)) CreateParams {
		p := w.params
		p.Contacts = append([]ContactInput(nil), p.Contacts...)
		f(&p)
		return p
	}
	tests := map[string]CreateParams{
		"threshold 1":    with(func(p *CreateParams) { p.Threshold = 1 }),
		"threshold > n":  with(func(p *CreateParams) { p.Threshold = 6 }),
		"too many":       newWorld(t, 2, 17).params,
		"no contacts":    with(func(p *CreateParams) { p.Contacts = nil }),
		"empty label":    with(func(p *CreateParams) { p.Contacts[0].Label = "" }),
		"long label":     with(func(p *CreateParams) { p.Contacts[0].Label = strings.Repeat("a", MaxLabelLength+1) }),
		"bad utf8 label": with(func(p *CreateParams) { p.Contacts[0].Label = "\xff" }),
		"bad public key": with(func(p *CreateParams) { p.Contacts[1].KEMPublic = []byte{1, 2, 3} }),
		"duplicate key":  with(func(p *CreateParams) { p.Contacts[1].KEMPublic = p.Contacts[0].KEMPublic }),
		"negative time":  with(func(p *CreateParams) { p.Now = -1 }),
	}
	for name, p := range tests {
		if u, err := Create(p); err == nil {
			u.Close()
			t.Errorf("%s accepted", name)
		}
	}
	if u, err := Create(newWorld(t, 2, 16).params); err != nil {
		t.Errorf("16 contacts: %v", err)
	} else {
		u.Close()
	}
}

// The golden files pin format version 1: any change to the file layout, the
// encodings or the cryptographic bindings makes this test fail. Regenerate
// deliberately with `go test ./internal/vault -run Golden -update`.
const goldenPassphrase = "golden-passphrase"

func TestGoldenFormatV1(t *testing.T) {
	if *update {
		generateGolden(t)
	}
	dir := "testdata"
	data := must(os.ReadFile(filepath.Join(dir, "golden.fsv")))
	v, err := Parse(data)
	if err != nil {
		t.Fatalf("golden file no longer parses: %v", err)
	}
	if again := must(v.Marshal()); !bytes.Equal(again, data) {
		t.Fatal("golden file is not reproduced byte for byte by Marshal")
	}
	rep, err := v.Verify(nil)
	if err != nil {
		t.Fatalf("golden audit chain: %v", err)
	}
	if v.Version != 1 || rep.Threshold != 3 || rep.Total != 5 || rep.ShareSet != 1 || rep.Length != 1 ||
		v.Audit[0].Type != EventVaultCreated {
		t.Fatalf("golden policy changed: %+v", rep)
	}
	if len(v.Owner.Wrap) != 1136 || len(v.Recovery.Shares[0].Wrapped) != 1137 || len(v.Content.Ciphertext) != 3*4096+16 || // five 1184-byte contact keys need three buckets

		len(v.Audit[0].Signature) != 3309 {
		t.Fatal("golden sizes changed")
	}

	load := func(name string) []byte {
		kf := must(crypto.ParseKeyFile(must(os.ReadFile(filepath.Join(dir, name)))))
		return must(kf.Unprotect([]byte(goldenPassphrase)))
	}

	owner := must(crypto.OwnerKeysFromSeed(load("owner.key")))
	u := must(Open(v, owner))
	if len(u.Contents.Contacts) != 5 || u.Contents.Contacts[4].Label != "Eve" {
		t.Fatalf("golden contents: %+v", u.Contents)
	}

	var shares [][]byte
	for _, i := range []int{1, 3, 4} {
		key := must(crypto.KEMKeyFromSeed(load(fmt.Sprintf("contact%d.key", i+1))))
		ctx := crypto.ShareContext{VaultID: v.ID(), ShareSet: 1, Index: uint8(i + 1), Threshold: 3, Total: 5}
		shares = append(shares, must(crypto.UnwrapShare(key, ctx, v.Recovery.Shares[i].Wrapped)))
	}
	rec := must(OpenWithSecret(v, must(crypto.CombineShares(shares, 3))))
	if !bytes.Equal(rec.Secret, u.Secret) {
		t.Fatal("recovery from golden contacts produced a different S")
	}
}

func generateGolden(t *testing.T) {
	t.Helper()
	dir := "testdata"
	must(0, os.MkdirAll(dir, 0o755))
	write := func(name string, data []byte) { must(0, os.WriteFile(filepath.Join(dir, name), data, 0o644)) }
	protect := func(kind string, seed []byte) []byte {
		kf := must(crypto.ProtectKeyFile(kind, seed, []byte(goldenPassphrase), must(crypto.MinKDFParams())))
		return must(kf.Marshal())
	}

	w := newWorld(t, 3, 5)
	write("owner.key", protect(crypto.KindOwner, must(w.owner.Seed())))
	for i, c := range w.contacts {
		write(fmt.Sprintf("contact%d.key", i+1), protect(crypto.KindContact, must(c.Bytes())))
	}
	u := legacyGolden(t, w)
	write("golden.fsv", must(u.Vault.Marshal()))
	generateGoldenV3(t, w)
}

// legacyGolden builds a vault as the first release wrote it, which the migration and
// compatibility tests read as their legacy fixture: flat item content with no
// compartments, and a vault_created payload without a compartment id.
func legacyGolden(t *testing.T, w *world) *Unlocked {
	t.Helper()
	u := must(Create(w.params))
	v := u.Vault
	contents := &Contents{Contacts: u.Contents.Contacts, Items: []Item{}}
	plain := must(contents.marshal())
	nonce, ciphertext := must2(crypto.SealContent(u.Secret, v.ID(), plain))
	v.Content = Content{Nonce: nonce, Ciphertext: ciphertext}
	hash := sha256.Sum256(crypto.Enc(nonce, ciphertext))
	v.Audit = must(Append(nil, v.ID(), EventVaultCreated, w.params.Now, hash,
		crypto.Enc(crypto.U8(v.Recovery.Threshold), crypto.U8(v.Recovery.Total), crypto.U32(v.Recovery.ShareSet), v.Owner.SigPublic), w.owner.Sig))
	u.Contents = contents
	return u
}

func must2[A, B any](a A, b B, err error) (A, B) {
	if err != nil {
		panic(err)
	}
	return a, b
}
