package vault

import (
	"bytes"
	"crypto/hpke"
	"errors"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
)

func TestOwnerOnlyVaultCanEnableRecoveryLater(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 2, 2)
	p := w.params
	p.Threshold, p.Contacts = 0, nil
	u, err := Create(p)
	if err != nil {
		t.Fatal(err)
	}
	defer u.Close()
	saved := must(Parse(must(u.Vault.Marshal())))
	opened := must(Open(saved, w.owner))
	defer opened.Close()
	if saved.Recovery.Threshold != 0 || saved.Recovery.Total != 0 || len(saved.Recovery.Shares) != 0 {
		t.Fatalf("unexpected recovery policy: %+v", saved.Recovery)
	}
	malformed := *saved
	malformed.Recovery.Shares = nil
	if _, err := Parse(must(malformed.Marshal())); err == nil {
		t.Fatal("accepted null shares for an owner-only vault")
	}
	if _, _, err := NewRequest(saved, 20); err == nil {
		t.Fatal("created a recovery request without recovery contacts")
	}
	if _, _, err := Recover(saved, &Request{VaultID: saved.VaultID, ShareSet: saved.Recovery.ShareSet}, nil, nil); err == nil {
		t.Fatal("recovered a vault with no recovery contacts")
	}
	if err := u.Rotate(w.owner, 19, 0, nil); err != nil {
		t.Fatalf("rotate owner-only vault: %v", err)
	}
	saved = must(Parse(must(u.Vault.Marshal())))
	rotated := must(Open(saved, w.owner))
	rotated.Close()
	before := must(u.Vault.Marshal())
	if err := u.Reconfigure(w.owner, 20, 2, w.params.Contacts[:1]); err == nil {
		t.Fatal("accepted a single recovery contact")
	}
	if !bytes.Equal(before, must(u.Vault.Marshal())) {
		t.Fatal("failed setup changed the vault")
	}
	if err := u.Reconfigure(w.owner, 20, 2, w.params.Contacts); err != nil {
		t.Fatal(err)
	}
	saved = must(Parse(must(u.Vault.Marshal())))
	req, key, err := NewRequest(saved, 30)
	if err != nil {
		t.Fatal(err)
	}
	var returns []*ShareReturn
	for _, contact := range w.contacts {
		held := must(OpenContactShare(saved, contact))
		returns = append(returns, must(held.Return(req)))
		held.Close()
	}
	recovered, _, err := Recover(saved, req, key, returns)
	if err != nil {
		t.Fatal(err)
	}
	defer recovered.Close()
}

func TestOwnerOnlyPolicyRejectsPartialConfigurations(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 2, 2)
	for _, tc := range []struct {
		name string
		k    int
		n    int
	}{
		{"zero threshold with contact", 0, 1},
		{"nonzero threshold without contacts", 2, 0},
		{"one of one", 1, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			p := w.params
			p.Threshold, p.Contacts = tc.k, w.params.Contacts[:tc.n]
			if u, err := Create(p); err == nil {
				u.Close()
				t.Fatal("accepted incomplete recovery policy")
			}
		})
	}
}

func TestRotateRewrapsPrivateRecordsAndPreservesRecipients(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()

	compartment := Compartment{
		ID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", Name: "private",
		Description: "confidential", Created: 10,
		Items: []Item{{ID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Kind: KindPassword,
			Name: "token", Value: "secret", Created: 10, Modified: 10}},
	}
	record, err := u.SealPrivateCompartment(w.owner, 10, compartment)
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

	oldSecret := bytes.Clone(u.Secret)
	if err := u.Rotate(w.owner, 11, 0, nil); err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(u.Secret, oldSecret) {
		t.Fatal("rotation did not replace S")
	}
	rotated := &u.Vault.PrivateRecords[0]
	got, err := u.OpenPrivateCompartmentOwner(w.owner, rotated)
	if err != nil || got.Name != "private" {
		t.Fatalf("owner private record after rotate = %+v %v", got, err)
	}
	gotRecipient, err := u.OpenPrivateCompartmentRecipient(keys, rotated, 1)
	if err != nil || gotRecipient.Items[0].Value != "secret" {
		t.Fatalf("recipient private record after rotate = %+v %v", gotRecipient, err)
	}
	compartmentID, err := compartmentIDBytes(rotated.CompartmentID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.UnwrapCompartmentOwner(oldSecret, u.Vault.ID(),
		compartmentID, rotated.PolicyGeneration,
		rotated.RecordGeneration, rotated.OwnerWrap.Nonce, rotated.OwnerWrap.Ciphertext); err == nil {
		t.Fatal("old S unexpectedly opened the new owner wrap")
	}
}

func TestRotateRevokesTheRemovedContactsAndOldShares(t *testing.T) {
	t.Parallel()
	w := newWorld(t, 3, 5)
	u := must(Create(w.params))
	defer u.Close()

	if _, err := u.PutItem(w.owner, 1796999999, ItemInput{Kind: KindPassword, Name: "secret", Value: []byte("keep-after-rotation")}, false); err != nil {
		t.Fatal(err)
	}
	oldVaultBytes := must(u.Vault.Marshal())
	oldVault := must(Parse(oldVaultBytes))
	oldSecret := bytes.Clone(u.Secret)
	oldChain := len(u.Vault.Audit)
	oldWrap := bytes.Clone(u.Vault.Owner.Wrap)
	oldShares := make([][]byte, len(u.Vault.Recovery.Shares))
	for i, sh := range u.Vault.Recovery.Shares {
		oldShares[i] = bytes.Clone(sh.Wrapped)
	}

	if err := u.Rotate(w.owner, 1800000001, 3, []string{"Eve"}); err != nil {
		t.Fatal(err)
	}
	if len(u.Vault.Audit) != oldChain+1 || u.Vault.Audit[len(u.Vault.Audit)-1].Type != EventRecoveryReconfigured {
		t.Fatalf("rotation must add exactly one reconfiguration event: %+v", u.Vault.Audit)
	}
	if u.Vault.Recovery.ShareSet != 2 || u.Vault.Recovery.Threshold != 3 || u.Vault.Recovery.Total != 4 {
		t.Fatalf("policy = %+v", u.Vault.Recovery)
	}
	if len(u.Contents.Contacts) != 4 {
		t.Fatalf("contacts = %+v", u.Contents.Contacts)
	}
	for _, c := range u.Contents.Contacts {
		if c.Label == "Eve" {
			t.Fatal("removed contact is still in the encrypted directory")
		}
	}
	if bytes.Equal(oldSecret, u.Secret) {
		t.Fatal("rotation did not replace S")
	}
	if bytes.Equal(oldWrap, u.Vault.Owner.Wrap) {
		t.Fatal("the owner wrap was not replaced")
	}
	for i, sh := range u.Vault.Recovery.Shares {
		if bytes.Equal(oldShares[i], sh.Wrapped) {
			t.Fatalf("share %d was not reissued", i+1)
		}
	}
	if _, ok := u.Contents.Find("secret"); !ok {
		t.Fatal("rotation lost an item")
	}

	// The current owner key opens and verifies the rotated file.
	rotatedBytes := must(u.Vault.Marshal())
	opened := must(Open(must(Parse(rotatedBytes)), w.owner))
	defer opened.Close()
	if opened.Vault.Recovery.ShareSet != 2 {
		t.Fatalf("opened share set = %d", opened.Vault.Recovery.ShareSet)
	}

	// Eve's old key cannot find the revoked contact in the rotated vault.
	if _, err := OpenContactShare(must(Parse(rotatedBytes)), w.contacts[4]); err == nil {
		t.Fatal("revoked Eve's old key found a share in the rotated vault")
	}

	// The old file remains a valid, complete vault and still contains the item.
	oldOpened := must(Open(oldVault, w.owner))
	defer oldOpened.Close()
	if _, ok := oldOpened.Contents.Find("secret"); !ok {
		t.Fatal("rotation modified the old vault copy")
	}

	// Unknown and empty removals do not change the vault.
	before := must(u.Vault.Marshal())
	if err := u.Rotate(w.owner, 1800000002, 3, []string{"Nobody"}); !errors.Is(err, ErrInvalidItem) {
		t.Fatalf("unknown contact: %v", err)
	}
	if err := u.Rotate(w.owner, 1800000002, 1, []string{"Dave"}); err == nil {
		t.Fatal("an invalid threshold was accepted")
	}
	if !bytes.Equal(before, must(u.Vault.Marshal())) {
		t.Fatal("a refused rotation changed the vault")
	}
}

func newContact(t *testing.T, label string) (hpke.PrivateKey, ContactInput) {
	t.Helper()
	k := must(crypto.GenerateKEMKey())
	return k, ContactInput{Label: label, KEMPublic: k.PublicKey().Bytes()}
}

func TestAddContactReissuesSharesUnderANewSet(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	must(u.PutItem(w.owner, 10, ItemInput{Kind: KindPassword, Name: "token", Value: []byte("abc")}, false))
	before := u.Vault
	oldWraps := make([][]byte, 0, 5)
	for _, s := range before.Recovery.Shares {
		oldWraps = append(oldWraps, bytes.Clone(s.Wrapped))
	}
	secret := bytes.Clone(u.Secret)
	ownerWrap := bytes.Clone(before.Owner.Wrap)

	frankKey, frank := newContact(t, "Frank")
	if err := u.AddContact(w.owner, 20, frank, 0); err != nil {
		t.Fatal(err)
	}

	saved := must(Parse(must(u.Vault.Marshal())))
	r := saved.Recovery
	if r.ShareSet != 2 || r.Threshold != 3 || r.Total != 6 || len(r.Shares) != 6 {
		t.Fatalf("recovery = %d-of-%d set %d, %d shares", r.Threshold, r.Total, r.ShareSet, len(r.Shares))
	}
	for i, s := range r.Shares[:5] {
		if bytes.Equal(s.Wrapped, oldWraps[i]) {
			t.Errorf("share %d was not reissued", i+1)
		}
	}
	last := saved.Audit[len(saved.Audit)-1]
	if last.Type != EventRecoveryReconfigured || last.Time != 20 || len(saved.Audit) != 3 {
		t.Fatalf("one recovery_reconfigured event expected: %+v", last)
	}
	if rep, err := saved.Verify(secret); err != nil || rep.ShareSet != 2 || rep.Total != 6 {
		t.Fatalf("verify: %v %+v", err, rep)
	}

	// S and the owner wrap are untouched, so the owner key still works and the
	// items survive; the content is resealed only to record the new contact.
	if !bytes.Equal(saved.Owner.Wrap, ownerWrap) {
		t.Fatal("owner wrap changed")
	}
	opened := must(Open(saved, w.owner))
	if !bytes.Equal(opened.Secret, secret) {
		t.Fatal("S changed")
	}
	if it, ok := opened.Contents.Find("token"); !ok || it.Value != "abc" {
		t.Fatal("items lost")
	}
	if len(opened.Contents.Contacts) != 6 || opened.Contents.Contacts[5].Label != "Frank" || opened.Contents.Contacts[5].Index != 6 {
		t.Fatalf("contacts = %+v", opened.Contents.Contacts)
	}
	if bytes.Equal(saved.Content.Nonce, before.Content.Nonce) {
		t.Fatal("resealed content needs a fresh nonce")
	}

	// The new contact takes part in recovery together with two existing ones.
	req, key, _ := NewRequest(saved, 30)
	contacts := append(append([]hpke.PrivateKey(nil), w.contacts...), frankKey)
	var returns []*ShareReturn
	for _, i := range []int{5, 0, 3} {
		held := must(OpenContactShare(saved, contacts[i]))
		returns = append(returns, must(held.Return(req)))
		held.Close()
	}
	rec, _, err := Recover(saved, req, key, returns)
	if err != nil {
		t.Fatal(err)
	}
	if it, ok := rec.Contents.Find("token"); !ok || it.Value != "abc" {
		t.Fatal("recovery with the new contact lost the items")
	}
}

func TestSharesOfDifferentSetsNeverMix(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	oldVault := must(Parse(must(u.Vault.Marshal())))
	_, frank := newContact(t, "Frank")
	if err := u.AddContact(w.owner, 5, frank, 0); err != nil {
		t.Fatal(err)
	}
	newVault := must(Parse(must(u.Vault.Marshal())))

	// A set-1 share cannot be unwrapped as a set-2 share, or the reverse.
	oldWrapped := oldVault.Recovery.Shares[0].Wrapped
	ctx2 := crypto.ShareContext{VaultID: newVault.ID(), ShareSet: 2, Index: 1, Threshold: 3, Total: 6}
	if _, err := crypto.UnwrapShare(w.contacts[0], ctx2, oldWrapped); !errors.Is(err, crypto.ErrShareAuth) {
		t.Fatalf("old wrap under the new set: %v", err)
	}

	// Even if raw shares are mixed, the result is not S.
	oldShare := must(crypto.UnwrapShare(w.contacts[0],
		crypto.ShareContext{VaultID: oldVault.ID(), ShareSet: 1, Index: 1, Threshold: 3, Total: 5}, oldWrapped))
	var newShares [][]byte
	for _, i := range []int{1, 2} {
		ctx := crypto.ShareContext{VaultID: newVault.ID(), ShareSet: 2, Index: uint8(i + 1), Threshold: 3, Total: 6}
		newShares = append(newShares, must(crypto.UnwrapShare(w.contacts[i], ctx, newVault.Recovery.Shares[i].Wrapped)))
	}
	mixed := must(crypto.CombineShares(append([][]byte{oldShare}, newShares...), 3))
	if bytes.Equal(mixed, u.Secret) {
		t.Fatal("shares from two sets combined into S")
	}
	if _, err := crypto.OpenContent(mixed, newVault.ID(), newVault.Content.Nonce, newVault.Content.Ciphertext); !errors.Is(err, crypto.ErrContentAuth) {
		t.Fatalf("mixed shares must fail content authentication: %v", err)
	}

	// The recovery flow refuses a request or a return of the wrong set.
	reqOld, _, _ := NewRequest(oldVault, 6)
	held := must(OpenContactShare(newVault, w.contacts[0]))
	defer held.Close()
	if _, err := held.Return(reqOld); !errors.Is(err, ErrRequestMismatch) {
		t.Fatalf("set 1 request to a set 2 holder: %v", err)
	}
	reqNew, keyNew, _ := NewRequest(newVault, 7)
	heldOld := must(OpenContactShare(oldVault, w.contacts[1]))
	defer heldOld.Close()
	if _, err := heldOld.Return(reqNew); !errors.Is(err, ErrRequestMismatch) {
		t.Fatalf("set 2 request to a set 1 holder: %v", err)
	}
	staleReq := *reqOld
	staleReq.RequestID, staleReq.RecovererKEMPublic = reqNew.RequestID, reqNew.RecovererKEMPublic
	stale := must(heldOld.Return(&staleReq)) // a set-1 return built for the new request's key
	if _, stats, err := Recover(newVault, reqNew, keyNew, []*ShareReturn{stale}); err == nil || stats.Usable != 0 {
		t.Fatalf("stale return was used: %v %+v", err, stats)
	}
}

func TestReconfigurationDoesNotRevokeEarlierShares(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	oldVault := must(Parse(must(u.Vault.Marshal())))
	if err := u.Reconfigure(w.owner, 5, 2, u.ContactInputs()[:3]); err != nil { // drop contacts 4 and 5
		t.Fatal(err)
	}
	if u.Vault.Recovery.Total != 3 || u.Vault.Recovery.Threshold != 2 || u.Vault.Recovery.ShareSet != 2 {
		t.Fatalf("recovery = %+v", u.Vault.Recovery)
	}
	// A removed contact still opens the OLD file: this is documented behaviour,
	// not a bug. Real revocation needs a new S.
	if _, err := OpenContactShare(u.Vault, w.contacts[4]); !errors.Is(err, ErrNotAContact) {
		t.Fatalf("removed contact in the new file: %v", err)
	}
	req, key, _ := NewRequest(oldVault, 6)
	var returns []*ShareReturn
	for _, i := range []int{2, 3, 4} {
		held := must(OpenContactShare(oldVault, w.contacts[i]))
		returns = append(returns, must(held.Return(req)))
		held.Close()
	}
	rec, _, err := Recover(oldVault, req, key, returns)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rec.Secret, u.Secret) {
		t.Fatal("old shares recover a different S, so the threat model would be wrong")
	}
}

func TestReconfigureChangesThresholdAndChains(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	_, g := newContact(t, "Grace")
	_, h := newContact(t, "Heidi")
	if err := u.AddContact(w.owner, 1, g, 2); err != nil { // 2-of-6
		t.Fatal(err)
	}
	if err := u.AddContact(w.owner, 2, h, 5); err != nil { // 5-of-7
		t.Fatal(err)
	}
	r := u.Vault.Recovery
	if r.Threshold != 5 || r.Total != 7 || r.ShareSet != 3 {
		t.Fatalf("recovery = %d-of-%d set %d", r.Threshold, r.Total, r.ShareSet)
	}
	saved := must(Parse(must(u.Vault.Marshal())))
	if rep, err := saved.Verify(u.Secret); err != nil || rep.Length != 3 || rep.ShareSet != 3 {
		t.Fatalf("chain: %v %+v", err, rep)
	}
}

func TestReconfigureValidationLeavesVaultUntouched(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	before := must(u.Vault.Marshal())
	existing := u.ContactInputs()
	_, extra := newContact(t, "Extra")
	other := must(crypto.GenerateOwnerKeys())

	tests := map[string]func() error{
		"duplicate key": func() error {
			return u.AddContact(w.owner, 1, ContactInput{Label: "Dup", KEMPublic: existing[0].KEMPublic}, 0)
		},
		"empty label":     func() error { return u.AddContact(w.owner, 1, ContactInput{Label: "", KEMPublic: extra.KEMPublic}, 0) },
		"bad key":         func() error { return u.AddContact(w.owner, 1, ContactInput{Label: "x", KEMPublic: []byte{1}}, 0) },
		"threshold 1":     func() error { return u.Reconfigure(w.owner, 1, 1, existing) },
		"threshold above": func() error { return u.AddContact(w.owner, 1, extra, 7) },
		"no contacts":     func() error { return u.Reconfigure(w.owner, 1, 2, nil) },
		"wrong owner":     func() error { return u.AddContact(other, 1, extra, 0) },
		"negative time":   func() error { return u.AddContact(w.owner, -1, extra, 0) },
	}
	for name, fn := range tests {
		if err := fn(); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if err := u.AddContact(other, 1, extra, 0); !errors.Is(err, ErrWrongOwner) {
		t.Errorf("wrong owner: %v", err)
	}
	if after := must(u.Vault.Marshal()); !bytes.Equal(before, after) || len(u.Contents.Contacts) != 5 {
		t.Fatal("a refused change modified the vault")
	}

	// Sixteen is the limit.
	var many []ContactInput
	for i := 0; i < crypto.MaxShares+1; i++ {
		_, c := newContact(t, strings.Repeat("c", i+1))
		many = append(many, c)
	}
	if err := u.Reconfigure(w.owner, 1, 2, many); err == nil {
		t.Error("17 contacts accepted")
	}
	if err := u.Reconfigure(w.owner, 1, 2, many[:crypto.MaxShares]); err != nil {
		t.Errorf("16 contacts: %v", err)
	}
}
