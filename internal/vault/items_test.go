package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
)

func newUnlocked(t *testing.T) (*world, *Unlocked) {
	t.Helper()
	w := newWorld(t, 3, 5)
	return w, must(Create(w.params))
}

// reopen simulates a new process: serialise, parse and unlock again.
func reopen(t *testing.T, w *world, u *Unlocked) *Unlocked {
	t.Helper()
	return must(Open(must(Parse(must(u.Vault.Marshal()))), w.owner))
}

func TestEncryptedAuditDetailsSurviveChangesAndReopen(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()
	personal := u.Contents.Compartments[0]
	oldEvents := len(u.Vault.Audit)
	work := must(u.CreateCompartment(w.owner, 10, "work", ""))
	item := must(u.PutItemIn(w.owner, 11, personal.ID, ItemInput{Kind: KindPassword, Name: "service-token", Value: []byte("secret-value-one")}, false))
	must(u.PutItemIn(w.owner, 12, personal.ID, ItemInput{Kind: KindPassword, Name: "service-token", Value: []byte("secret-value-two")}, true))
	mustNoErr(t, u.RenameItemIn(w.owner, 13, personal.ID, "service-token", "renamed-token"))
	mustNoErr(t, u.MoveItem(w.owner, 14, personal.ID, work.ID, "renamed-token"))
	mustNoErr(t, u.RemoveItemIn(w.owner, 15, work.ID, "renamed-token"))
	mustNoErr(t, u.RenameCompartment(w.owner, 16, work.ID, "office"))

	data := must(u.Vault.Marshal())
	for _, private := range []string{"service-token", "renamed-token", "secret-value-one", "secret-value-two", "office"} {
		if bytes.Contains(data, []byte(private)) {
			t.Errorf("vault file exposes %q", private)
		}
	}
	opened := reopen(t, w, u)
	defer opened.Close()
	details := opened.Contents.AuditDetails
	if len(details) != 7 {
		t.Fatalf("details = %+v", details)
	}
	encoded := must(json.Marshal(details))
	if bytes.Contains(encoded, []byte("secret-value")) {
		t.Fatal("audit details contain item values")
	}
	want := []AuditDetail{
		{Seq: uint64(oldEvents), Action: "compartment_created", CompartmentID: work.ID, CompartmentName: "work"},
		{Seq: uint64(oldEvents + 1), Action: "item_created", ItemID: item.ID, ItemName: "service-token", Kind: KindPassword, CompartmentID: personal.ID, CompartmentName: personal.Name},
		{Seq: uint64(oldEvents + 2), Action: "item_updated", ItemID: item.ID, ItemName: "service-token", Kind: KindPassword, CompartmentID: personal.ID, CompartmentName: personal.Name},
		{Seq: uint64(oldEvents + 3), Action: "item_renamed", ItemID: item.ID, ItemName: "renamed-token", PreviousName: "service-token", Kind: KindPassword, CompartmentID: personal.ID, CompartmentName: personal.Name},
		{Seq: uint64(oldEvents + 4), Action: "item_moved", ItemID: item.ID, ItemName: "renamed-token", Kind: KindPassword, CompartmentID: personal.ID, CompartmentName: personal.Name, DestinationID: work.ID, DestinationName: "work"},
		{Seq: uint64(oldEvents + 5), Action: "item_removed", ItemID: item.ID, ItemName: "renamed-token", Kind: KindPassword, CompartmentID: work.ID, CompartmentName: "work"},
		{Seq: uint64(oldEvents + 6), Action: "compartment_renamed", CompartmentID: work.ID, CompartmentName: "office", PreviousName: "work"},
	}
	for i := range want {
		if details[i] != want[i] {
			t.Errorf("detail %d = %+v, want %+v", i, details[i], want[i])
		}
	}
}

func TestAuditDetailValidation(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()
	item := must(u.PutItemIn(w.owner, 10, u.Contents.Compartments[0].ID, ItemInput{Kind: KindNote, Name: "note", Value: []byte("value")}, false))
	base := u.Contents.AuditDetails[0]
	tests := []struct {
		name   string
		change func(*AuditDetail)
	}{
		{"unknown sequence", func(d *AuditDetail) { d.Seq = uint64(len(u.Vault.Audit)) }},
		{"wrong event", func(d *AuditDetail) { d.Seq = 0 }},
		{"unknown action", func(d *AuditDetail) { d.Action = "other" }},
		{"invalid item ID", func(d *AuditDetail) { d.ItemID = item.Name }},
		{"unrelated destination", func(d *AuditDetail) { d.DestinationID = u.Contents.Compartments[0].ID }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			contents := *u.Contents
			detail := base
			tt.change(&detail)
			contents.AuditDetails = []AuditDetail{detail}
			if err := contents.verifyAuditDetails(u.Vault.Audit); err == nil {
				t.Fatal("invalid audit detail accepted")
			}
		})
	}
}

func TestInvalidAuditDetailsRefuseCommit(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()
	must(u.PutItemIn(w.owner, 10, u.Contents.Compartments[0].ID, ItemInput{Kind: KindNote, Name: "note", Value: []byte("value")}, false))
	before := must(u.Vault.Marshal())
	err := u.update(w.owner, 11, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
		c.AuditDetails[0].Seq = 0
		return nil, nil, nil
	})
	if err == nil {
		t.Fatal("invalid audit detail was accepted")
	}
	if after := must(u.Vault.Marshal()); !bytes.Equal(before, after) {
		t.Fatal("refused change modified the vault")
	}
}

func TestPutItemAcrossReopens(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	chainBefore := len(u.Vault.Audit)
	nonceBefore := bytes.Clone(u.Vault.Content.Nonce)

	item, err := u.PutItem(w.owner, 1800000000, ItemInput{Kind: KindPassword, Name: "github_pat", Value: []byte("ghp_xxxxxxxxxxxx")}, false)
	if err != nil {
		t.Fatal(err)
	}
	if item.ID == "" || item.Created != 1800000000 || item.Modified != 1800000000 {
		t.Fatalf("item = %+v", item)
	}
	u = reopen(t, w, u)
	got, ok := u.Contents.Find("github_pat")
	if !ok || got.Value != "ghp_xxxxxxxxxxxx" || got.ID != item.ID {
		t.Fatalf("after reopen: %+v %v", got, ok)
	}

	// A second change in another "process" keeps the first.
	if _, err := u.PutItem(w.owner, 1800000001, ItemInput{Kind: KindNote, Name: "wifi", Value: []byte("line1\nline2")}, false); err != nil {
		t.Fatal(err)
	}
	u = reopen(t, w, u)
	if len(u.Contents.Items) != 2 {
		t.Fatalf("items = %+v", u.Contents.Items)
	}

	a := u.Vault.Audit
	if len(a) != chainBefore+2 {
		t.Fatalf("audit length %d, want %d: every change must be one event", len(a), chainBefore+2)
	}
	for i, e := range a[chainBefore:] {
		if e.Type != EventContentUpdated || len(e.Payload) != 0 || e.Time != int64(1800000000+i) {
			t.Errorf("event %d = %+v", i, e)
		}
	}
	if bytes.Equal(u.Vault.Content.Nonce, nonceBefore) || bytes.Equal(a[1].ContentSHA256, a[2].ContentSHA256) {
		t.Error("each write needs a fresh nonce and a new content hash")
	}
	if _, err := u.Vault.Verify(u.Secret); err != nil {
		t.Fatal(err)
	}
	// Recovery by contacts still works after changes: S is unchanged.
	if _, err := OpenWithSecret(u.Vault, u.Secret); err != nil {
		t.Fatal(err)
	}
}

func TestChangesStayHiddenFromFileAndAudit(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	if _, err := u.PutItem(w.owner, 1, ItemInput{Kind: KindPassword, Name: "prod-db-root", Value: []byte("hunter2-hunter2")}, false); err != nil {
		t.Fatal(err)
	}
	data := string(must(u.Vault.Marshal()))
	for _, secret := range []string{"prod-db-root", "hunter2-hunter2", b64([]byte("hunter2-hunter2"))} {
		if strings.Contains(data, secret) {
			t.Errorf("file contains %q", secret)
		}
	}
}

func TestPutItemReplace(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	first := must(u.PutItem(w.owner, 10, ItemInput{Kind: KindPassword, Name: "token", Value: []byte("old")}, false))

	chain := len(u.Vault.Audit)
	if _, err := u.PutItem(w.owner, 11, ItemInput{Kind: KindPassword, Name: "token", Value: []byte("new")}, false); !errors.Is(err, ErrItemExists) {
		t.Fatalf("duplicate: %v", err)
	}
	if it, _ := u.Contents.Find("token"); len(u.Vault.Audit) != chain || it.Value != "old" {
		t.Fatal("a rejected add changed the vault")
	}

	again := must(u.PutItem(w.owner, 12, ItemInput{Kind: KindNote, Name: "token", Value: []byte("new"), MIME: "text/plain"}, true))
	if again.ID != first.ID || again.Created != 10 || again.Modified != 12 || again.Value != "new" || again.Kind != KindNote {
		t.Fatalf("replace = %+v", again)
	}
	if len(u.Contents.Items) != 1 || len(u.Vault.Audit) != chain+1 {
		t.Fatalf("replace must keep one item and add one event")
	}
}

func TestDocumentsHoldArbitraryBytes(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	all = append(all, bytes.Repeat([]byte{0xff, 0x00}, 5000)...) // spills into a second bucket
	if _, err := u.PutItem(w.owner, 1, ItemInput{Kind: KindDocument, Name: "contract.pdf", Value: all, MIME: "application/pdf"}, false); err != nil {
		t.Fatal(err)
	}
	u = reopen(t, w, u)
	it, _ := u.Contents.Find("contract.pdf")
	got, err := it.Data()
	if err != nil || !bytes.Equal(got, all) || it.MIME != "application/pdf" {
		t.Fatalf("document round trip failed: %v", err)
	}
	if n := len(u.Vault.Content.Ciphertext); n <= 3*crypto.ContentBucket+16 {
		t.Fatalf("ciphertext length %d did not grow with the document", n)
	}

	text := must(u.PutItem(w.owner, 2, ItemInput{Kind: KindPassword, Name: "p", Value: []byte("é✓")}, false))
	if d, _ := text.Data(); string(d) != "é✓" {
		t.Fatalf("text data = %q", d)
	}
}

func TestPutItemValidation(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	chain := len(u.Vault.Audit)
	tests := map[string]ItemInput{
		"unknown kind":       {Kind: "secret", Name: "a", Value: []byte("x")},
		"empty name":         {Kind: KindNote, Name: "", Value: []byte("x")},
		"long name":          {Kind: KindNote, Name: strings.Repeat("a", MaxNameLength+1), Value: []byte("x")},
		"control in name":    {Kind: KindNote, Name: "a\nb", Value: []byte("x")},
		"invalid utf8 name":  {Kind: KindNote, Name: "\xff", Value: []byte("x")},
		"binary in password": {Kind: KindPassword, Name: "a", Value: []byte{0xff, 0xfe}},
		"binary in note":     {Kind: KindNote, Name: "a", Value: []byte{0xc3}},
		"long mime":          {Kind: KindDocument, Name: "a", MIME: strings.Repeat("m", 128)},
	}
	for name, in := range tests {
		if _, err := u.PutItem(w.owner, 1, in, false); !errors.Is(err, ErrInvalidItem) {
			t.Errorf("%s: got %v", name, err)
		}
	}
	if _, err := u.PutItem(w.owner, 1, ItemInput{Kind: KindNote, Name: "ok", Value: nil}, false); err != nil {
		t.Errorf("empty value should be allowed: %v", err)
	}
	if len(u.Vault.Audit) != chain+1 {
		t.Fatal("rejected items must not write events")
	}
	if _, err := u.PutItem(w.owner, -1, ItemInput{Kind: KindNote, Name: "t", Value: nil}, false); err == nil {
		t.Error("negative time accepted")
	}
}

func TestPutItemRequiresTheOwnersKeys(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	before := must(u.Vault.Marshal())
	other := must(crypto.GenerateOwnerKeys())
	mixed := &crypto.OwnerKeys{KEM: w.owner.KEM, Sig: other.Sig}
	for name, keys := range map[string]*crypto.OwnerKeys{"other owner": other, "mixed": mixed} {
		if _, err := u.PutItem(keys, 1, ItemInput{Kind: KindNote, Name: "x", Value: []byte("y")}, false); !errors.Is(err, ErrWrongOwner) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if after := must(u.Vault.Marshal()); !bytes.Equal(before, after) || len(u.Contents.Items) != 0 {
		t.Fatal("a refused change modified the vault")
	}
}

func TestChangesExtendTheSeenHead(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	old := u.Vault
	oldHead := must(ChainHead(old.ID(), old.Audit))
	if _, err := u.PutItem(w.owner, 1, ItemInput{Kind: KindNote, Name: "n", Value: []byte("v")}, false); err != nil {
		t.Fatal(err)
	}
	newRep := must(u.Vault.Verify(nil))
	if err := newRep.Extends(oldHead); err != nil {
		t.Fatalf("new chain must extend the old head: %v", err)
	}
	newHead := newRep.Head
	oldRep := must(old.Verify(nil))
	if err := oldRep.Extends(newHead); !errors.Is(err, ErrRollback) {
		t.Fatalf("restoring the older file must look like a rollback: %v", err)
	}
}

func TestRemoveItemIsOneEventAndGoneFromTheNextContent(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	must(u.PutItem(w.owner, 1, ItemInput{Kind: KindPassword, Name: "keep", Value: []byte("kept-value")}, false))
	must(u.PutItem(w.owner, 2, ItemInput{Kind: KindPassword, Name: "drop", Value: []byte("dropped-value")}, false))
	chain := len(u.Vault.Audit)
	oldContent := bytes.Clone(u.Vault.Content.Ciphertext)

	if err := u.RemoveItem(w.owner, 3, "drop"); err != nil {
		t.Fatal(err)
	}
	if len(u.Vault.Audit) != chain+1 || u.Vault.Audit[chain].Type != EventContentUpdated || u.Vault.Audit[chain].Time != 3 {
		t.Fatalf("removal must be exactly one content_updated event: %+v", u.Vault.Audit[chain:])
	}
	if bytes.Equal(oldContent, u.Vault.Content.Ciphertext) {
		t.Fatal("contents were not resealed")
	}
	u = reopen(t, w, u)
	if _, ok := u.Contents.Find("drop"); ok || len(u.Contents.Items) != 1 {
		t.Fatalf("after reopen: %+v", u.Contents.Items)
	}
	if kept, ok := u.Contents.Find("keep"); !ok || kept.Value != "kept-value" {
		t.Fatalf("the other item was damaged: %+v", kept)
	}

	// The removed name can be used again, as a new item.
	again := must(u.PutItem(w.owner, 4, ItemInput{Kind: KindNote, Name: "drop", Value: []byte("new")}, false))
	if again.Created != 4 {
		t.Errorf("a re-added item is a new item: %+v", again)
	}

	before := must(u.Vault.Marshal())
	if err := u.RemoveItem(w.owner, 5, "missing"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("missing: %v", err)
	}
	other := must(crypto.GenerateOwnerKeys())
	if err := u.RemoveItem(other, 5, "keep"); !errors.Is(err, ErrWrongOwner) {
		t.Fatalf("wrong owner: %v", err)
	}
	if !bytes.Equal(before, must(u.Vault.Marshal())) {
		t.Fatal("a refused removal changed the vault")
	}
}

func TestRenameItemKeepsTheItem(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	first := must(u.PutItem(w.owner, 10, ItemInput{Kind: KindDocument, Name: "scan.pdf", Value: []byte{0, 1, 2, 255}, MIME: "application/pdf"}, false))
	must(u.PutItem(w.owner, 11, ItemInput{Kind: KindPassword, Name: "taken", Value: []byte("x")}, false))
	chain := len(u.Vault.Audit)

	if err := u.RenameItem(w.owner, 12, "scan.pdf", "passport.pdf"); err != nil {
		t.Fatal(err)
	}
	if len(u.Vault.Audit) != chain+1 || u.Vault.Audit[chain].Type != EventContentUpdated {
		t.Fatalf("rename must be exactly one content_updated event")
	}
	u = reopen(t, w, u)
	got, ok := u.Contents.Find("passport.pdf")
	if _, old := u.Contents.Find("scan.pdf"); old || !ok {
		t.Fatalf("items = %+v", u.Contents.Items)
	}
	if got.ID != first.ID || got.Created != 10 || got.Modified != 12 || got.Kind != KindDocument || got.MIME != "application/pdf" || got.Value != first.Value {
		t.Fatalf("a rename must keep everything but the name: %+v", got)
	}

	before := must(u.Vault.Marshal())
	other := must(crypto.GenerateOwnerKeys())
	tests := map[string]struct {
		err  error
		call func() error
	}{
		"missing":     {ErrItemNotFound, func() error { return u.RenameItem(w.owner, 13, "nope", "x") }},
		"name taken":  {ErrItemExists, func() error { return u.RenameItem(w.owner, 13, "passport.pdf", "taken") }},
		"same name":   {ErrInvalidItem, func() error { return u.RenameItem(w.owner, 13, "taken", "taken") }},
		"empty name":  {ErrInvalidItem, func() error { return u.RenameItem(w.owner, 13, "taken", "") }},
		"control":     {ErrInvalidItem, func() error { return u.RenameItem(w.owner, 13, "taken", "a\nb") }},
		"too long":    {ErrInvalidItem, func() error { return u.RenameItem(w.owner, 13, "taken", strings.Repeat("x", MaxNameLength+1)) }},
		"wrong owner": {ErrWrongOwner, func() error { return u.RenameItem(other, 13, "taken", "other") }},
	}
	for name, tc := range tests {
		if err := tc.call(); !errors.Is(err, tc.err) {
			t.Errorf("%s: %v, want %v", name, err, tc.err)
		}
	}
	if !bytes.Equal(before, must(u.Vault.Marshal())) {
		t.Fatal("a refused rename changed the vault")
	}
}
