package vault

import (
	"bytes"
	"errors"
	"slices"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
)

// recovered is a 3-of-5 vault with one stored item, as another party would
// find it: just the file bytes.
func recoveryWorld(t *testing.T) (*world, *Vault) {
	t.Helper()
	w, u := newUnlocked(t)
	must(u.PutItem(w.owner, 1800000000, ItemInput{Kind: KindPassword, Name: "github_pat", Value: []byte("ghp_xxxxxxxxxxxx")}, false))
	return w, must(Parse(must(u.Vault.Marshal())))
}

func releaseFrom(t *testing.T, w *world, v *Vault, req *Request, contacts ...int) []*ShareReturn {
	t.Helper()
	var out []*ShareReturn
	for _, i := range contacts {
		held := must(OpenContactShare(v, w.contacts[i]))
		out = append(out, must(held.Return(req)))
		held.Close()
	}
	return out
}

func TestRecoveryWithoutTheOwnerKey(t *testing.T) {
	t.Parallel()
	w, v := recoveryWorld(t)

	req, key, err := NewRequest(v, 1800000100)
	if err != nil {
		t.Fatal(err)
	}
	// The request travels as a file.
	req = must(ParseRequest(must(req.Marshal())))
	if len(req.Fingerprint()) != 8 {
		t.Fatal("request fingerprint must be 8 bytes")
	}

	var files [][]byte
	for _, r := range releaseFrom(t, w, v, req, 4, 0, 2) { // any three, any order
		files = append(files, must(r.Marshal()))
	}
	var returns []*ShareReturn
	for _, f := range files {
		returns = append(returns, must(ParseShareReturn(f)))
	}

	u, stats, err := Recover(v, req, key, returns)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	if stats.Returned != 3 || stats.Usable != 3 {
		t.Fatalf("stats = %+v", stats)
	}
	if it, ok := u.Contents.Find("github_pat"); !ok || it.Value != "ghp_xxxxxxxxxxxx" {
		t.Fatalf("recovered contents = %+v", u.Contents)
	}
	if len(u.Contents.Contacts) != 5 {
		t.Fatal("recoverer must see the contact directory")
	}
}

func TestRecoveryNeedsKShares(t *testing.T) {
	t.Parallel()
	w, v := recoveryWorld(t)
	req, key, _ := NewRequest(v, 1)
	_, _, err := Recover(v, req, key, releaseFrom(t, w, v, req, 0, 1))
	if !errors.Is(err, crypto.ErrInsufficientShares) {
		t.Fatalf("two shares: %v", err)
	}
	// The same share twice is still one share.
	r := releaseFrom(t, w, v, req, 0, 1)
	_, stats, err := Recover(v, req, key, append(r, r[0]))
	if !errors.Is(err, crypto.ErrInsufficientShares) || stats.Usable != 2 {
		t.Fatalf("duplicate: %v %+v", err, stats)
	}
}

func TestRecoverySkipsUnusableReturnsAndSurvivesABadShare(t *testing.T) {
	t.Parallel()
	w, v := recoveryWorld(t)
	req, key, _ := NewRequest(v, 1)
	good := releaseFrom(t, w, v, req, 0, 2, 3, 4)

	// Contact 2 (index 2) is malicious: a validly sealed but wrong share.
	held := must(OpenContactShare(v, w.contacts[1]))
	held.share[0] ^= 0x55
	evil := must(held.Return(req))
	held.Close()

	// With exactly three returns including the bad one, recovery fails safely.
	_, _, err := Recover(v, req, key, []*ShareReturn{good[0], evil, good[1]})
	if !errors.Is(err, ErrRecoveryFailed) {
		t.Fatalf("bad share among exactly k: %v", err)
	}
	// With extra good shares it finds a good subset and opens the vault.
	u, stats, err := Recover(v, req, key, []*ShareReturn{evil, good[0], good[1], good[2], good[3]})
	if err != nil {
		t.Fatalf("recovery with extra shares: %v", err)
	}
	u.Close()
	if stats.Usable != 5 {
		t.Fatalf("stats = %+v", stats)
	}

	// Junk the recoverer must skip: other request, other vault, other set,
	// tampered, wrong slot, and a return sealed to someone else's key.
	otherReq, _, _ := NewRequest(v, 2)
	wrongRequest := releaseFrom(t, w, v, otherReq, 1)[0]
	tampered := *good[0]
	tampered.Sealed = bytes.Clone(tampered.Sealed)
	tampered.Sealed[100] ^= 1
	wrongSlot := *good[1]
	wrongSlot.Index = 5
	otherVault := *good[2]
	otherVault.VaultID = bytes.Repeat([]byte{9}, crypto.VaultIDSize)
	otherSet := *good[3]
	otherSet.ShareSet = 2
	junk := []*ShareReturn{wrongRequest, &tampered, &wrongSlot, &otherVault, &otherSet}
	_, stats, err = Recover(v, req, key, append(junk, good[0], good[1]))
	if !errors.Is(err, crypto.ErrInsufficientShares) || stats.Returned != 7 || stats.Usable != 2 {
		t.Fatalf("junk returns: %v %+v", err, stats)
	}
	attacker, _ := crypto.GenerateKEMKey()
	if _, _, err := Recover(v, req, attacker, good); err == nil {
		t.Fatal("returns opened with the wrong recoverer key")
	}
}

func TestContactSideChecks(t *testing.T) {
	t.Parallel()
	w, v := recoveryWorld(t)

	stranger := must(crypto.GenerateKEMKey())
	if _, err := OpenContactShare(v, stranger); !errors.Is(err, ErrNotAContact) {
		t.Fatalf("stranger: %v", err)
	}

	held := must(OpenContactShare(v, w.contacts[2]))
	defer held.Close()
	if held.Index != 3 || held.Threshold != 3 || held.Total != 5 || held.ShareSet != 1 {
		t.Fatalf("held = %+v", held)
	}

	req, _, _ := NewRequest(v, 1)
	otherVaultReq := *req
	otherVaultReq.VaultID = bytes.Repeat([]byte{1}, crypto.VaultIDSize)
	if _, err := held.Return(&otherVaultReq); !errors.Is(err, ErrRequestMismatch) {
		t.Errorf("other vault: %v", err)
	}
	otherSetReq := *req
	otherSetReq.ShareSet = 2
	if _, err := held.Return(&otherSetReq); !errors.Is(err, ErrRequestMismatch) {
		t.Errorf("other set: %v", err)
	}

	// A contact refuses a vault file that does not verify.
	bad := must(Parse(must(v.Marshal())))
	bad.Content.Ciphertext[7] ^= 1
	if _, err := OpenContactShare(bad, w.contacts[2]); !errors.Is(err, ErrContentMismatch) {
		t.Errorf("tampered vault: %v", err)
	}
	// A tampered wrapped share cannot be released.
	bad = must(Parse(must(v.Marshal())))
	bad.Recovery.Shares[2].Wrapped[200] ^= 1
	if _, err := OpenContactShare(bad, w.contacts[2]); !errors.Is(err, crypto.ErrShareAuth) {
		t.Errorf("tampered share: %v", err)
	}
}

func TestMessageParsingIsStrict(t *testing.T) {
	t.Parallel()
	_, v := recoveryWorld(t)
	req, _, _ := NewRequest(v, 1)
	data := must(req.Marshal())
	if _, err := ParseRequest(data); err != nil {
		t.Fatal(err)
	}
	for name, mutate := range map[string]func(*Request){
		"format":   func(r *Request) { r.Format = "x" },
		"version":  func(r *Request) { r.Version = 2 },
		"vault id": func(r *Request) { r.VaultID = r.VaultID[1:] },
		"request":  func(r *Request) { r.RequestID = r.RequestID[1:] },
		"set":      func(r *Request) { r.ShareSet = 0 },
		"key":      func(r *Request) { r.RecovererKEMPublic = []byte{1, 2} },
		"created":  func(r *Request) { r.Created = -1 },
	} {
		c := *req
		mutate(&c)
		if _, err := ParseRequest(must(c.Marshal())); !errors.Is(err, ErrBadRecoveryFile) {
			t.Errorf("request %s: %v", name, err)
		}
	}
	if _, err := ParseRequest(append(bytes.Clone(data), '{')); !errors.Is(err, ErrBadRecoveryFile) {
		t.Errorf("trailing data: %v", err)
	}
	if _, err := ParseShareReturn([]byte(`{"format":"foreversafe-share-return","extra":1}`)); !errors.Is(err, ErrBadRecoveryFile) {
		t.Errorf("share return unknown field: %v", err)
	}
	if _, err := ParseShareReturn([]byte(`{}`)); !errors.Is(err, ErrBadRecoveryFile) {
		t.Errorf("empty share return: %v", err)
	}
}

func TestReplaceOwnerAfterRecovery(t *testing.T) {
	t.Parallel()
	w, v := recoveryWorld(t)
	req, key, _ := NewRequest(v, 1)
	u, _, err := Recover(v, req, key, releaseFrom(t, w, v, req, 1, 3, 4))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()

	newOwner := must(crypto.GenerateOwnerKeys())
	if err := u.ReplaceOwner(w.owner, 1); !errors.Is(err, ErrNothingToReplace) {
		t.Fatalf("same keys: %v", err)
	}
	chain := len(u.Vault.Audit)
	contentBefore := bytes.Clone(u.Vault.Content.Ciphertext)
	if err := u.ReplaceOwner(newOwner, 1800000200); err != nil {
		t.Fatal(err)
	}

	saved := must(Parse(must(u.Vault.Marshal())))
	if len(saved.Audit) != chain+1 || saved.Audit[chain].Type != EventOwnerReplaced || saved.Audit[chain].Time != 1800000200 {
		t.Fatalf("recovery must record one owner_replaced event: %+v", saved.Audit[chain])
	}
	if !bytes.Equal(saved.Content.Ciphertext, contentBefore) {
		t.Fatal("replacing the owner must not re-encrypt the content")
	}

	// The new owner key opens it; the lost one no longer does.
	opened := must(Open(saved, newOwner))
	if it, ok := opened.Contents.Find("github_pat"); !ok || it.Value != "ghp_xxxxxxxxxxxx" {
		t.Fatal("new owner cannot read the items")
	}
	if _, err := Open(saved, w.owner); !errors.Is(err, ErrWrongOwner) {
		t.Fatalf("old owner: %v", err)
	}

	// Public verification flags the replacement; S holders can prove it.
	pub := must(saved.Verify(nil))
	if !slices.Equal(pub.Unproven, []uint64{uint64(chain)}) {
		t.Fatalf("unproven = %v", pub.Unproven)
	}
	if rep := must(saved.Verify(opened.Secret)); !rep.ProofsChecked {
		t.Fatal("secret-holder verification must check the proof")
	}

	// The new owner can keep working, and the contacts' shares still recover it.
	if _, err := opened.PutItem(newOwner, 1800000300, ItemInput{Kind: KindNote, Name: "after", Value: []byte("x")}, false); err != nil {
		t.Fatal(err)
	}
	req2, key2, _ := NewRequest(opened.Vault, 1800000400)
	again, _, err := Recover(opened.Vault, req2, key2, releaseFrom(t, w, opened.Vault, req2, 0, 1, 2))
	if err != nil {
		t.Fatalf("second recovery: %v", err)
	}
	if _, ok := again.Contents.Find("after"); !ok {
		t.Fatal("second recovery lost the new item")
	}
}

func TestPrivateCompartmentSurvivesOwnerReplacement(t *testing.T) {
	t.Parallel()
	w, v := recoveryWorld(t)
	req, key, _ := NewRequest(v, 1)
	u, _, err := Recover(v, req, key, releaseFrom(t, w, v, req, 1, 3, 4))
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()

	compartment := Compartment{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "confidential", Created: 10,
		Items: []Item{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Kind: KindPassword,
			Name: "token", Value: "secret", Created: 10, Modified: 10}},
	}
	record, err := u.SealPrivateCompartment(w.owner, 11, compartment)
	if err != nil {
		t.Fatal(err)
	}
	u.Vault.PrivateRecords = []PrivateRecord{*record}

	keys, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}
	dek, err := u.OpenPrivateCompartmentOwnerDEK(w.owner, record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(dek)
	if err := u.AddPrivateRecipient(record, keys, 1, dek); err != nil {
		t.Fatal(err)
	}
	u.Vault.PrivateRecords = []PrivateRecord{*record}

	newOwner, err := crypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := u.ReplaceOwner(newOwner, 12); err != nil {
		t.Fatal(err)
	}
	saved := must(Parse(must(u.Vault.Marshal())))
	opened := must(Open(saved, newOwner))
	defer opened.Close()
	openedRecord := &opened.Vault.PrivateRecords[0]
	got, err := opened.OpenPrivateCompartmentOwner(newOwner, openedRecord)
	if err != nil || got.Name != "private" || got.Items[0].Value != "secret" {
		t.Fatalf("new owner private record = %+v %v", got, err)
	}
	gotRecipient, err := opened.OpenPrivateCompartmentRecipient(keys, openedRecord, 1)
	if err != nil || gotRecipient.Name != "private" {
		t.Fatalf("recipient private record = %+v %v", gotRecipient, err)
	}
}

func TestForEachSubset(t *testing.T) {
	t.Parallel()
	var got [][]int
	forEachSubset(4, 2, func(idx []int) bool { got = append(got, slices.Clone(idx)); return false })
	want := [][]int{{0, 1}, {0, 2}, {0, 3}, {1, 2}, {1, 3}, {2, 3}}
	if !slices.EqualFunc(got, want, slices.Equal[[]int]) {
		t.Fatalf("subsets = %v", got)
	}
	count := 0
	forEachSubset(16, 8, func([]int) bool { count++; return false })
	if count != 12870 {
		t.Fatalf("C(16,8) = %d", count)
	}
	stopped := 0
	forEachSubset(5, 3, func([]int) bool { stopped++; return stopped == 2 })
	if stopped != 2 {
		t.Fatal("fn returning true must stop the iteration")
	}
}
