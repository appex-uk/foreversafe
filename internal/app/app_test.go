package app

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/vault"
)

const pass = "correct horse battery"

func TestMain(m *testing.M) {
	kdfParams = crypto.MinKDFParams // keep tests fast; production uses DefaultKDFParams
	os.Exit(m.Run())
}

func TestCreateVaultRecordsRiskAcknowledgement(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name               string
		recoveryConfigured bool
		textVersion        uint32
	}{
		{name: "with recovery", recoveryConfigured: true, textVersion: 1},
		{name: "without recovery", recoveryConfigured: false, textVersion: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			res, err := CreateVault(CreateParams{
				Passphrase:             []byte(pass),
				Now:                    100,
				RiskAcknowledged:       true,
				RiskTextVersion:        tt.textVersion,
				RiskRecoveryConfigured: tt.recoveryConfigured,
			})
			if err != nil {
				t.Fatal(err)
			}
			defer res.Session.Close()

			parsed, err := vault.Parse(res.Vault)
			if err != nil {
				t.Fatal(err)
			}
			if len(parsed.Audit) != 2 {
				t.Fatalf("audit event count = %d, want 2", len(parsed.Audit))
			}
			event := parsed.Audit[1]
			if event.Type != vault.EventRiskAcknowledged {
				t.Fatalf("audit event type = %q, want %q", event.Type, vault.EventRiskAcknowledged)
			}
			if err := vault.ValidateRiskAcknowledgedPayload(event.Payload); err != nil {
				t.Fatal(err)
			}
			fields, err := crypto.Dec(event.Payload)
			if err != nil || len(fields) != 2 {
				t.Fatalf("decode risk acknowledgement: %v", err)
			}
			if !bytes.Equal(fields[0], crypto.U32(tt.textVersion)) ||
				!bytes.Equal(fields[1], []byte{map[bool]byte{false: 0, true: 1}[tt.recoveryConfigured]}) {
				t.Fatalf("risk acknowledgement payload = %x", event.Payload)
			}
		})
	}
}

func TestRemoveRecoveryRecordsNoRecoveryAcknowledgement(t *testing.T) {
	t.Parallel()

	p := newPeople(2)
	res, err := CreateVault(CreateParams{
		Threshold: 2, Contacts: p.contacts, Passphrase: []byte(pass), Now: 1,
		RiskAcknowledged: true, RiskTextVersion: 1, RiskRecoveryConfigured: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()

	data, err := res.Session.RemoveRecovery(1, 2)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := vault.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.Audit) < 3 || parsed.Audit[len(parsed.Audit)-1].Type != vault.EventRiskAcknowledged {
		t.Fatalf("removal audit = %+v", parsed.Audit)
	}
	if err := vault.ValidateRiskAcknowledgedPayload(parsed.Audit[len(parsed.Audit)-1].Payload); err != nil {
		t.Fatal(err)
	}
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func TestPrivateCompartmentClientFlows(t *testing.T) {
	t.Parallel()
	res, err := CreateVault(CreateParams{Passphrase: []byte(pass), Now: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()

	data, compartment, err := res.Session.CreatePrivateCompartment("private", "confidential", 101)
	if err != nil {
		t.Fatal(err)
	}
	if compartment.Private != true || compartment.Name != "private" {
		t.Fatalf("private compartment metadata: %+v", compartment)
	}
	_ = data

	pair, err := GenerateCompartmentKey([]byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	if pair.KEMPublic == "" || pair.SigPublic == "" || len(pair.Fingerprint) != 64 {
		t.Fatalf("compartment key pair: %+v", pair)
	}

	// The key file is protected and can be reopened as a compartment key.
	seed, err := vaultUnprotectForTest(pair.KeyFile, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	keys, err := crypto.CompartmentKeysFromSeed(seed)
	if err != nil {
		t.Fatal(err)
	}
	_ = keys
}

func TestRecipientEnrolmentFileTransferApplicationBoundary(t *testing.T) {
	t.Parallel()

	pair, err := GenerateCompartmentKey([]byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	request, err := ExportEnrolmentRequest(pair.KeyFile, []byte(pass), "alice-laptop", 101)
	if err != nil {
		t.Fatal(err)
	}
	inspected, err := ParseEnrolmentRequest(request)
	if err != nil {
		t.Fatalf("strict request inspection: %v", err)
	}
	if inspected.ProposedName != "alice-laptop" ||
		inspected.Fingerprint != pair.Fingerprint ||
		len(inspected.CheckCode) != 12 {
		t.Fatalf("unexpected request inspection: %+v", inspected)
	}

	res, err := CreateVault(CreateParams{Passphrase: []byte(pass), Now: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()
	_, compartment, err := res.Session.CreatePrivateCompartment("team", "shared", 102)
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Session.u.MigrateToItemLayout(res.Session.owner, 102); err != nil {
		t.Fatal(err)
	}

	_, added, err := res.Session.AddNamedPrivateRecipient(compartment.ID, "alice-laptop",
		pair.KEMPublic, pair.SigPublic, 103)
	if err != nil {
		t.Fatal(err)
	}
	slot := added.Index

	bundle, err := res.Session.ExportAccessBundle(compartment.ID, slot, "https://vault.example.org/", 105)
	if err != nil {
		t.Fatal(err)
	}
	inspectedBundle, err := ParseAccessBundle(bundle)
	if err != nil {
		t.Fatalf("strict bundle inspection: %v", err)
	}
	if inspectedBundle.SlotIndex != slot ||
		inspectedBundle.CompartmentID != compartment.ID ||
		len(inspectedBundle.OwnerCheckCode) != 12 {
		t.Fatalf("unexpected bundle inspection: %+v", inspectedBundle)
	}
	if err := inspectedBundle.RequireOwnerCheckCode(inspectedBundle.OwnerCheckCode); err != nil {
		t.Fatalf("owner check code confirmation: %v", err)
	}
}

func TestUnlockScopedWithAccessBundle(t *testing.T) {
	t.Parallel()

	res, err := CreateVault(CreateParams{Passphrase: []byte(pass), Now: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()
	_, compartment, err := res.Session.CreatePrivateCompartment("team", "shared", 102)
	if err != nil {
		t.Fatal(err)
	}
	if err := res.Session.u.MigrateToItemLayout(res.Session.owner, 102); err != nil {
		t.Fatal(err)
	}

	pair, err := GenerateCompartmentKey([]byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	_, added, err := res.Session.AddNamedPrivateRecipient(compartment.ID, "alice-laptop",
		pair.KEMPublic, pair.SigPublic, 103)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := res.Session.ExportAccessBundle(compartment.ID, added.Index,
		"https://vault.example.org/", 105)
	if err != nil {
		t.Fatal(err)
	}
	inspected, err := ParseAccessBundle(bundle)
	if err != nil {
		t.Fatal(err)
	}
	vaultData, err := res.Session.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := UnlockScopedWithBundle(vaultData, pair.KeyFile, []byte(pass), bundle, "000000000000"); err == nil {
		t.Fatal("wrong owner check code unlocked the compartment")
	}
	scoped, err := UnlockScopedWithBundle(vaultData, pair.KeyFile, []byte(pass), bundle, inspected.OwnerCheckCode)
	if err != nil {
		t.Fatalf("valid bundle unlock: %v", err)
	}
	defer scoped.Close()
	if got := scoped.Compartment(); got.ID != compartment.ID || got.Name != "team" || !got.Private {
		t.Fatalf("scoped compartment = %+v", got)
	}
}

func vaultUnprotectForTest(data, passphrase []byte) ([]byte, error) {
	kf, err := crypto.ParseKeyFile(data)
	if err != nil {
		return nil, err
	}
	return kf.Unprotect(passphrase)
}

func TestPrivateRecipientRevocationAtApplicationBoundary(t *testing.T) {
	t.Parallel()
	res, err := CreateVault(CreateParams{Passphrase: []byte(pass), Now: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()

	compartment := vault.Compartment{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "private", Created: 100,
		Items: []vault.Item{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Kind: vault.KindNote,
			Name: "note", Value: "secret", Created: 100, Modified: 100}},
	}
	record, err := res.Session.u.SealPrivateCompartment(res.Session.owner, 101, compartment)
	if err != nil {
		t.Fatal(err)
	}
	removed, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}
	remaining, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}
	dek, err := res.Session.u.OpenPrivateCompartmentOwnerDEK(res.Session.owner, record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(dek)
	if err := res.Session.u.AddPrivateRecipient(record, removed, 1, dek); err != nil {
		t.Fatal(err)
	}
	if err := res.Session.u.AddPrivateRecipient(record, remaining, 2, dek); err != nil {
		t.Fatal(err)
	}
	res.Session.u.Vault.PrivateRecords = []vault.PrivateRecord{*record}

	data, err := res.Session.RevokePrivate(record.CompartmentID, 1, record.PolicyGeneration, 102)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := vault.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	opened, err := vault.Open(parsed, res.Session.owner)
	if err != nil {
		t.Fatal(err)
	}
	opened.Close()
	if len(parsed.PrivateRecords) != 1 || len(parsed.PrivateRecords[0].Slots) != 1 ||
		parsed.PrivateRecords[0].Slots[0].Index != 2 {
		t.Fatalf("revoked recipient slots: %+v", parsed.PrivateRecords)
	}
	if err := parsed.PrivateRecords[0].Verify(parsed.ID(), parsed.Owner.SigPublic); err != nil {
		t.Fatalf("revoked private audit: %v", err)
	}
}

func TestScopedApplicationSession(t *testing.T) {
	t.Parallel()
	res, err := CreateVault(CreateParams{Passphrase: []byte(pass), Now: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()

	compartment := vault.Compartment{
		ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "private", Created: 100,
		Items: []vault.Item{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Kind: vault.KindNote,
			Name: "note", Value: "secret", Created: 100, Modified: 100}},
	}
	record, err := res.Session.u.SealPrivateCompartment(res.Session.owner, 101, compartment)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}
	dek, err := res.Session.u.OpenPrivateCompartmentOwnerDEK(res.Session.owner, record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(dek)
	if err := res.Session.u.AddPrivateRecipient(record, keys, 1, dek); err != nil {
		t.Fatal(err)
	}
	res.Session.u.Vault.PrivateRecords = []vault.PrivateRecord{*record}

	seed, err := keys.Seed()
	if err != nil {
		t.Fatal(err)
	}
	defer clear(seed)
	keyFile, err := protect(crypto.KindCompartment, seed, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	vaultBytes, err := res.Session.Bytes()
	if err != nil {
		t.Fatal(err)
	}

	scoped, err := UnlockScoped(vaultBytes, keyFile, []byte(pass), record.CompartmentID, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer scoped.Close()
	if scoped.Compartment().Name != "private" {
		t.Fatal("wrong scoped compartment")
	}
	if _, err := scoped.Get("note"); err != nil {
		t.Fatal(err)
	}
	if _, err := scoped.Put("added", vault.KindNote, []byte("new-secret"), "", false, 102); err != nil {
		t.Fatal(err)
	}
	if _, err := scoped.Get("added"); err != nil {
		t.Fatal(err)
	}
	updated, err := scoped.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := vault.Parse(updated)
	if err != nil {
		t.Fatal(err)
	}
	if len(parsed.PrivateRecords) != 1 {
		t.Fatal("scoped save changed private record count")
	}
	if err := parsed.PrivateRecords[0].Verify(parsed.ID(), parsed.Owner.SigPublic); err != nil {
		t.Fatalf("scoped audit verification: %v", err)
	}
}

func TestItemLayoutMigrationIsNotDowngraded(t *testing.T) {
	t.Parallel()
	res, err := CreateVault(CreateParams{Passphrase: []byte(pass), Now: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()
	if err := res.Session.u.MigrateToV3(res.Session.owner, 101); err != nil {
		t.Fatal(err)
	}
	if err := res.Session.u.MigrateToItemLayout(res.Session.owner, 102); err != nil {
		t.Fatal(err)
	}
	before, err := res.Session.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	after, migrated, err := res.Session.MigrateCompartments(103)
	if err != nil {
		t.Fatal(err)
	}
	if migrated || after != nil {
		t.Fatal("application migration attempted to change an item-layout vault")
	}
	v, err := vault.Parse(before)
	if err != nil {
		t.Fatal(err)
	}
	if v.Version != vault.Phase3Version {
		t.Fatalf("item-layout version = %d, want %d", v.Version, vault.Phase3Version)
	}
	if _, err := res.Session.Put(vault.ItemInput{Name: "test", Kind: vault.KindNote, Value: []byte("value")}, false, 104); !errors.Is(err, ErrItemLayoutUnsupported) {
		t.Fatalf("item edit error = %v, want item-layout unsupported", err)
	}
	if code := ErrorCode(ErrItemLayoutUnsupported); code != "item_layout_unsupported" {
		t.Fatalf("item-layout error code = %q", code)
	}
}

func TestPhase2MigrationAtApplicationBoundary(t *testing.T) {
	t.Parallel()
	res, err := CreateVault(CreateParams{Passphrase: []byte(pass), Now: 100})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()

	data, migrated, err := res.Session.MigrateCompartments(101)
	if err != nil {
		t.Fatal(err)
	}
	if !migrated {
		t.Fatal("application did not report Phase 2 migration")
	}
	v, err := vault.Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if v.Version != vault.Phase2Version {
		t.Fatalf("application migration version = %d, want %d", v.Version, vault.Phase2Version)
	}
	opened, err := Unlock(data, res.OwnerKeyFile, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	defer opened.Close()
	second, migrated, err := opened.MigrateCompartments(102)
	if err != nil {
		t.Fatal(err)
	}
	if migrated || second != nil {
		t.Fatal("repeated migration changed an already migrated vault")
	}
}

func TestCompartmentKeyFileLoadsAtApplicationBoundary(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name       string
		passphrase []byte
		wantErr    bool
	}{
		{name: "correct passphrase", passphrase: []byte(pass)},
		{name: "wrong passphrase", passphrase: []byte("wrong passphrase"), wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			keys, err := crypto.GenerateCompartmentKeys()
			if err != nil {
				t.Fatal(err)
			}
			seed, err := keys.Seed()
			if err != nil {
				t.Fatal(err)
			}
			file, err := protect(crypto.KindCompartment, seed, []byte(pass))
			if err != nil {
				t.Fatal(err)
			}
			got, err := loadKeyFile(file, tt.passphrase, crypto.KindCompartment)
			if tt.wantErr {
				if !errors.Is(err, crypto.ErrKeyFileAuth) {
					t.Fatalf("wrong passphrase = %v, want ErrKeyFileAuth", err)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			restored, err := crypto.CompartmentKeysFromSeed(got)
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(restored.KEM.PublicKey().Bytes(), keys.KEM.PublicKey().Bytes()) ||
				!bytes.Equal(restored.Sig.PublicKey().Bytes(), keys.Sig.PublicKey().Bytes()) {
				t.Fatal("compartment key pair changed after application key-file load")
			}
		})
	}
}

type people struct {
	keys     []*KeyPair
	contacts []NewContact
}

func newPeople(n int) people {
	var p people
	for i := 0; i < n; i++ {
		k := must(GenerateContactKey([]byte(pass)))
		p.keys = append(p.keys, k)
		p.contacts = append(p.contacts, NewContact{Label: string(rune('A' + i)), PublicKey: k.PublicKey})
	}
	return p
}

func TestCompartmentItemsAreUnambiguous(t *testing.T) {
	t.Parallel()
	res := must(CreateVault(CreateParams{Passphrase: []byte(pass), Now: 1}))
	defer res.Session.Close()
	s := res.Session
	personal := s.Compartments()[0].ID
	_, work, err := s.CreateCompartment("work", "", 2)
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{personal, work.ID} {
		if _, err := s.PutIn(id, vault.ItemInput{Kind: vault.KindNote, Name: "shared", Value: []byte(id)}, false, 3); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := s.Get("shared"); !errors.Is(err, vault.ErrAmbiguousItem) {
		t.Fatalf("ambiguous get: %v", err)
	}
	got, err := s.GetIn(work.ID, "shared")
	if err != nil || string(got.Data) != work.ID {
		t.Fatalf("compartment get: %v %+v", err, got)
	}
}

func TestConfigureRecoveryForOwnerOnlyVault(t *testing.T) {
	t.Parallel()
	p := newPeople(2)
	res := must(CreateVault(CreateParams{Passphrase: []byte(pass), Now: 1}))
	defer res.Session.Close()
	if _, err := NewRecoveryRequest(res.Vault, []byte(pass), 2); ErrorCode(err) != "no_recovery" {
		t.Fatalf("recovery without contacts: %v", err)
	}
	if _, err := res.Session.ConfigureRecovery(p.contacts[:1], 2, 2); err == nil {
		t.Fatal("configured only one contact")
	}
	data, err := res.Session.ConfigureRecovery(p.contacts, 2, 3)
	if err != nil {
		t.Fatal(err)
	}
	reopened := must(Unlock(data, res.OwnerKeyFile, []byte(pass)))
	defer reopened.Close()
	if reopened.Policy() != (Policy{2, 2, 2}) || len(reopened.Contacts()) != 2 {
		t.Fatalf("reopened policy: %+v", reopened.Policy())
	}
	if _, err := reopened.ConfigureRecovery(p.contacts, 2, 4); err == nil {
		t.Fatal("replaced existing recovery circle")
	}
}

func TestFullOwnerCompromiseRotationInApp(t *testing.T) {
	t.Parallel()
	p := newPeople(5)
	res, err := CreateVault(CreateParams{Threshold: 3, Contacts: p.contacts, Passphrase: []byte(pass), Now: 1800000000})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()
	if err := res.Session.u.MigrateToV3(res.Session.owner, 1800000001); err != nil {
		t.Fatal(err)
	}
	compartment, err := res.Session.u.CreateItemCompartment(res.Session.owner, 1800000002, "Team", "shared")
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := compartment.WriteItem(1800000003, nil, []vault.FieldOp{{Type: vault.OpAdd, Name: vault.Strings("token"), Kind: vault.Strings(vault.KindPassword), Value: vault.Strings("secret")}}); err != nil {
		t.Fatal(err)
	}
	if err := res.Session.u.StoreItemCompartment(res.Session.owner, 1800000003, compartment); err != nil {
		t.Fatal(err)
	}
	oldBytes := must(res.Session.Bytes())

	vaultBytes, ownerKeyFile, err := res.Session.FullOwnerCompromiseRotation([]byte("a completely new passphrase"), []string{"E"}, 3, 1800000004)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Unlock(oldBytes, res.OwnerKeyFile, []byte(pass)); err != nil {
		t.Fatal(err)
	}
	rotated, err := Unlock(vaultBytes, ownerKeyFile, []byte("a completely new passphrase"))
	if err != nil {
		t.Fatalf("new owner cannot open rotated vault: %v", err)
	}
	defer rotated.Close()
	if len(rotated.Contacts()) != 4 {
		t.Fatalf("remaining recovery contacts = %d", len(rotated.Contacts()))
	}
	rotatedOwner := rotatedOwnerForTest(t, ownerKeyFile)
	id := compartment.ID()
	compartmentID := recordchain.FormatUUID(id[:])
	c, err := rotated.u.OpenItemCompartment(rotatedOwner, compartmentID)
	if err != nil {
		t.Fatal(err)
	}
	if c.Remaining() != 0 {
		t.Fatalf("compartment rotation incomplete: %d", c.Remaining())
	}
}

func rotatedOwnerForTest(t *testing.T, keyFile []byte) *crypto.OwnerKeys {
	t.Helper()
	kf := must(crypto.ParseKeyFile(keyFile))
	seed := must(kf.Unprotect([]byte("a completely new passphrase")))
	owner := must(crypto.OwnerKeysFromSeed(seed))
	clear(seed)
	return owner
}

func TestRotateInApp(t *testing.T) {
	t.Parallel()
	p := newPeople(5)
	res, err := CreateVault(CreateParams{Threshold: 3, Contacts: p.contacts, Passphrase: []byte(pass), Now: 1800000000})
	if err != nil {
		t.Fatal(err)
	}
	defer res.Session.Close()
	if _, err := res.Session.Put(vault.ItemInput{Kind: vault.KindPassword, Name: "keep", Value: []byte("before-and-after")}, false, 1800000001); err != nil {
		t.Fatal(err)
	}
	oldBytes := must(res.Session.Bytes())

	newBytes, err := res.Session.Rotate([]string{"E"}, 3, 1800000002)
	if err != nil {
		t.Fatal(err)
	}
	rep, err := VerifyVault(newBytes)
	if err != nil {
		t.Fatal(err)
	}
	if rep.Policy != (Policy{3, 4, 2}) || rep.Events != 3 {
		t.Fatalf("rotated policy/reports: %+v", rep)
	}
	if len(res.Session.Contacts()) != 4 {
		t.Fatalf("remaining contacts = %+v", res.Session.Contacts())
	}
	for _, c := range res.Session.Contacts() {
		if c.Label == "E" {
			t.Fatal("revoked contact remains")
		}
	}
	if d := must(res.Session.Get("keep")); string(d.Data) != "before-and-after" {
		t.Fatalf("item = %q", d.Data)
	}
	if _, err := res.Session.Rotate([]string{"Nobody"}, 3, 1800000003); ErrorCode(err) != "invalid_item" {
		t.Fatalf("unknown contact: %v", err)
	}

	// A copy of the old file remains valid and readable with the old owner key.
	old, err := Unlock(oldBytes, res.OwnerKeyFile, []byte(pass))
	if err != nil {
		t.Fatalf("old vault should still open: %v", err)
	}
	defer old.Close()
	if d := must(old.Get("keep")); string(d.Data) != "before-and-after" {
		t.Fatalf("old item = %q", d.Data)
	}
}

func TestWholeLifecycle(t *testing.T) {
	t.Parallel()
	p := newPeople(5)
	res, err := CreateVault(CreateParams{Threshold: 3, Contacts: p.contacts, Passphrase: []byte(pass), Now: 1800000000})
	if err != nil {
		t.Fatal(err)
	}
	s := res.Session
	defer s.Close()
	if len(res.Contacts) != 5 || res.Contacts[0].Label != "A" || s.Policy() != (Policy{3, 5, 1}) {
		t.Fatalf("created: %+v %+v", res.Contacts, s.Policy())
	}

	// Items: text and a binary document, returned vault bytes persist the change.
	vaultBytes := res.Vault
	var err2 error
	if vaultBytes, err2 = s.Put(vault.ItemInput{Kind: vault.KindPassword, Name: "github_pat", Value: []byte("ghp_xxxxxxxxxxxx")}, false, 1800000001); err2 != nil {
		t.Fatal(err2)
	}
	blob := append([]byte{0, 0xff, 0xfe}, bytes.Repeat([]byte("doc"), 4000)...)
	if vaultBytes, err2 = s.Put(vault.ItemInput{Kind: vault.KindDocument, Name: "contract.pdf", Value: blob, MIME: "application/pdf"}, false, 1800000002); err2 != nil {
		t.Fatal(err2)
	}
	if _, err := s.Put(vault.ItemInput{Kind: vault.KindNote, Name: "github_pat", Value: []byte("x")}, false, 1); ErrorCode(err) != "item_exists" {
		t.Fatalf("duplicate: %v", err)
	}
	// Rename keeps the item id and value; remove is one content event and leaves a re-added name new.
	if vaultBytes, err2 = s.Rename("github_pat", "github-renamed", 1800000101); err2 != nil {
		t.Fatal(err2)
	}
	if got, err := s.Get("github_pat"); !errors.Is(err, vault.ErrItemNotFound) || got != nil {
		t.Fatalf("old name after rename: %+v %v", got, err)
	}
	if got := must(s.Get("github-renamed")); string(got.Data) != "ghp_xxxxxxxxxxxx" {
		t.Fatalf("renamed value = %q", got.Data)
	}
	if vaultBytes, err2 = s.Remove("github-renamed", 1800000102); err2 != nil {
		t.Fatal(err2)
	}
	if got, err := s.Get("github-renamed"); !errors.Is(err, vault.ErrItemNotFound) || got != nil {
		t.Fatalf("removed item: %+v %v", got, err)
	}
	if _, err := s.Remove("missing", 1800000103); ErrorCode(err) != "item_not_found" {
		t.Fatalf("missing remove: %v", err)
	}
	if _, err := s.Rename("contract.pdf", "contract.pdf", 1800000104); ErrorCode(err) != "invalid_item" {
		t.Fatalf("same-name rename: %v", err)
	}

	// A new process: unlock again from the bytes alone.
	s2, err := Unlock(vaultBytes, res.OwnerKeyFile, []byte(pass))
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	items := s2.Items()
	if len(items) != 1 || items[0].Name != "contract.pdf" || items[0].MIME != "application/pdf" {
		t.Fatalf("items = %+v", items)
	}
	if d := must(s2.Get("contract.pdf")); !bytes.Equal(d.Data, blob) || d.Kind != vault.KindDocument {
		t.Fatal("document differs")
	}
	if d, err := s2.Get("github_pat"); !errors.Is(err, vault.ErrItemNotFound) || d != nil {
		t.Fatalf("renamed-and-removed password: %+v %v", d, err)
	}
	if _, err := s2.Get("missing"); ErrorCode(err) != "item_not_found" {
		t.Fatalf("missing: %v", err)
	}

	// Add a sixth contact.
	g := must(GenerateContactKey([]byte(pass)))
	newBytes, added, err := s2.AddContact(NewContact{Label: "Frank", PublicKey: g.PublicKey}, 0, 1800000003)
	if err != nil {
		t.Fatal(err)
	}
	if added.Index != 6 || added.Label != "Frank" || added.Fingerprint != g.Fingerprint || s2.Policy() != (Policy{3, 6, 2}) {
		t.Fatalf("added = %+v policy %+v", added, s2.Policy())
	}
	if _, _, err := s2.AddContact(NewContact{Label: "Dup", PublicKey: g.PublicKey}, 0, 1); err == nil {
		t.Fatal("duplicate contact accepted")
	}

	// Public verification, no key.
	rep, err := VerifyVault(newBytes)
	if err != nil || rep.Policy != (Policy{3, 6, 2}) || rep.Events != 6 || rep.HeadSeq != 5 || len(rep.VaultID) != 32 {
		t.Fatalf("verify: %v %+v", err, rep)
	}

	// Recovery without the owner key, using the new contact and two old ones.
	all := append(append([]*KeyPair(nil), p.keys...), g)
	rr, err := NewRecoveryRequest(newBytes, []byte(pass), 1800000004)
	if err != nil {
		t.Fatal(err)
	}
	if rr.Policy != (Policy{3, 6, 2}) || len(rr.Fingerprint) != 16 {
		t.Fatalf("request = %+v", rr)
	}
	var shares [][]byte
	for _, i := range []int{5, 1, 3} {
		offer, err := OpenShare(newBytes, all[i].KeyFile, []byte(pass), rr.Request)
		if err != nil {
			t.Fatal(err)
		}
		d := offer.Details
		if d.Index != i+1 || d.Policy != (Policy{3, 6, 2}) || d.RequestFingerprint != rr.Fingerprint || len(d.VaultID) != 16 {
			t.Fatalf("details = %+v", d)
		}
		shares = append(shares, must(offer.Release()))
		offer.Close()
	}
	rec, stats, err := Recover(RecoverParams{Vault: newBytes, Request: rr.Request, KeyFile: rr.KeyFile,
		KeyPassphrase: []byte(pass), Shares: shares, NewPassphrase: []byte("a brand new passphrase"), Now: 1800000005})
	if err != nil {
		t.Fatal(err)
	}
	defer rec.Session.Close()
	if stats.Usable != 3 || rec.Items != 1 || len(rec.Contacts) != 6 {
		t.Fatalf("recovered: %+v %+v", rec, stats)
	}
	back, err := Unlock(rec.Vault, rec.OwnerKeyFile, []byte("a brand new passphrase"))
	if err != nil {
		t.Fatal(err)
	}
	defer back.Close()
	if d := must(back.Get("contract.pdf")); d.Kind != vault.KindDocument {
		t.Fatal("recovered vault lost a document")
	}
	if _, err := Unlock(rec.Vault, res.OwnerKeyFile, []byte(pass)); ErrorCode(err) != "wrong_owner" {
		t.Fatalf("old owner key on recovered vault: %v", err)
	}
	if rep, _ := VerifyVault(rec.Vault); len(rep.Unproven) != 1 {
		t.Fatalf("recovered vault must flag the owner replacement: %+v", rep)
	}
}

func TestErrorsCarryStableCodes(t *testing.T) {
	t.Parallel()
	p := newPeople(3)
	res := must(CreateVault(CreateParams{Threshold: 2, Contacts: p.contacts, Passphrase: []byte(pass), Now: 1}))
	defer res.Session.Close()

	tamper := bytes.Clone(res.Vault)
	i := bytes.Index(tamper, []byte(`"ciphertext": "`)) + len(`"ciphertext": "`) + 3
	if tamper[i] == 'A' {
		tamper[i] = 'B'
	} else {
		tamper[i] = 'A'
	}
	rr := must(NewRecoveryRequest(res.Vault, []byte(pass), 2))
	other := must(CreateVault(CreateParams{Threshold: 2, Contacts: p.contacts, Passphrase: []byte(pass), Now: 1}))
	defer other.Session.Close()
	otherReq := must(NewRecoveryRequest(other.Vault, []byte(pass), 2))
	stranger := must(GenerateContactKey([]byte(pass)))

	_, errWrongPass := Unlock(res.Vault, res.OwnerKeyFile, []byte("not the passphrase"))
	_, errWrongOwner := Unlock(other.Vault, res.OwnerKeyFile, []byte(pass))
	_, errKindMix := Unlock(res.Vault, p.keys[0].KeyFile, []byte(pass))
	_, errNotVault := Unlock([]byte("hello"), res.OwnerKeyFile, []byte(pass))
	_, errNotKey := Unlock(res.Vault, []byte("{}"), []byte(pass))
	_, errTamper := VerifyVault(tamper)
	_, errNotAContact := OpenShare(res.Vault, stranger.KeyFile, []byte(pass), rr.Request)
	_, errMismatch := OpenShare(res.Vault, p.keys[0].KeyFile, []byte(pass), otherReq.Request)
	_, errBadRequest := OpenShare(res.Vault, p.keys[0].KeyFile, []byte(pass), []byte("junk"))
	_, errShort := GenerateContactKey([]byte("short"))
	_, errPub := CreateVault(CreateParams{Threshold: 2, Contacts: []NewContact{{Label: "x", PublicKey: "nope"}, {Label: "y", PublicKey: "nope"}}, Passphrase: []byte(pass)})
	_, _, errNoShares := Recover(RecoverParams{Vault: res.Vault, Request: rr.Request, KeyFile: rr.KeyFile,
		KeyPassphrase: []byte(pass), NewPassphrase: []byte(pass + pass)})
	_, errPolicy := CreateVault(CreateParams{Threshold: 5, Contacts: p.contacts, Passphrase: []byte(pass)})

	tests := []struct {
		name string
		err  error
		code string
	}{
		{"wrong passphrase", errWrongPass, "wrong_passphrase"},
		{"wrong owner", errWrongOwner, "wrong_owner"},
		{"key file of the wrong kind", errKindMix, "invalid_input"},
		{"not a vault", errNotVault, "bad_file"},
		{"not a key file", errNotKey, "bad_file"},
		{"tampered vault", errTamper, "verification_failed"},
		{"not a contact", errNotAContact, "not_a_contact"},
		{"request for another vault", errMismatch, "request_mismatch"},
		{"junk request", errBadRequest, "bad_recovery_file"},
		{"short passphrase", errShort, "invalid_input"},
		{"bad public key", errPub, "invalid_input"},
		{"no shares", errNoShares, "insufficient_shares"},
		{"threshold above contacts", errPolicy, "invalid_input"},
	}
	for _, tt := range tests {
		if tt.err == nil {
			t.Errorf("%s: no error", tt.name)
			continue
		}
		if got := ErrorCode(tt.err); got != tt.code {
			t.Errorf("%s: code %q, want %q (%v)", tt.name, got, tt.code, tt.err)
		}
	}
	if ErrorCode(nil) != "" {
		t.Error("nil error must have an empty code")
	}
	if !errors.Is(errWrongPass, crypto.ErrKeyFileAuth) {
		t.Error("codes must not hide the underlying error")
	}
}

// The golden vault was produced natively; the app layer must read it exactly
// as the CLI does.
func TestGoldenVaultThroughTheAppLayer(t *testing.T) {
	t.Parallel()
	dir := filepath.Join("..", "vault", "testdata")
	read := func(name string) []byte { return must(os.ReadFile(filepath.Join(dir, name))) }
	golden, gp := read("golden.fsv"), []byte("golden-passphrase")

	rep, err := VerifyVault(golden)
	if err != nil || rep.Policy != (Policy{3, 5, 1}) || rep.Events != 1 {
		t.Fatalf("verify: %v %+v", err, rep)
	}
	s, err := Unlock(golden, read("owner.key"), gp)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	c := s.Contacts()
	if len(c) != 5 || c[0].Label != "Alice" || c[4].Label != "Eve" {
		t.Fatalf("contacts = %+v", c)
	}

	rr := must(NewRecoveryRequest(golden, gp, 1))
	var shares [][]byte
	for _, n := range []string{"contact2.key", "contact4.key", "contact5.key"} {
		o := must(OpenShare(golden, read(n), gp, rr.Request))
		shares = append(shares, must(o.Release()))
		o.Close()
	}
	res, _, err := Recover(RecoverParams{Vault: golden, Request: rr.Request, KeyFile: rr.KeyFile, KeyPassphrase: gp,
		Shares: shares, NewPassphrase: []byte(strings.Repeat("n", 12)), Now: 2})
	if err != nil {
		t.Fatal(err)
	}
	res.Session.Close()
}

func TestVaultHistoryDetectsRollbackAndFork(t *testing.T) {
	t.Parallel()
	p := newPeople(3)
	res := must(CreateVault(CreateParams{Threshold: 2, Contacts: p.contacts, Passphrase: []byte(pass), Now: 1}))
	s := res.Session
	defer s.Close()
	v0 := res.Vault
	v1 := must(s.Put(vault.ItemInput{Kind: vault.KindNote, Name: "a", Value: []byte("1")}, false, 2))
	v2 := must(s.Put(vault.ItemInput{Kind: vault.KindNote, Name: "b", Value: []byte("2")}, false, 3))

	// A competing second event built from the same first change.
	alt := must(Unlock(v1, res.OwnerKeyFile, []byte(pass)))
	defer alt.Close()
	v2fork := must(alt.Put(vault.ItemInput{Kind: vault.KindNote, Name: "c", Value: []byte("3")}, false, 3))

	head := func(data []byte) *SeenHead {
		rep := must(VerifyVault(data))
		return &SeenHead{Seq: rep.HeadSeq, Hash: rep.Head}
	}
	tests := []struct {
		name string
		data []byte
		seen *SeenHead
		want History
	}{
		{"nothing seen", v1, nil, HistoryNew},
		{"same head", v1, head(v1), HistorySame},
		{"grown", v2, head(v1), HistoryExtends},
		{"grown from the first event", v2, head(v0), HistoryExtends},
		{"older copy", v1, head(v2), HistoryRollback},
		{"oldest copy", v0, head(v2), HistoryRollback},
		{"competing history", v2fork, head(v2), HistoryFork},
		{"competing history, other way", v2, head(v2fork), HistoryFork},
		{"longer but forked", must(alt.Put(vault.ItemInput{Kind: vault.KindNote, Name: "d", Value: []byte("4")}, false, 4)), head(v2), HistoryFork},
	}
	for _, tt := range tests {
		_, got, err := VerifyVaultHistory(tt.data, tt.seen)
		if err != nil || got != tt.want {
			t.Errorf("%s: %q, %v; want %q", tt.name, got, err, tt.want)
		}
	}

	if _, _, err := VerifyVaultHistory(v1, &SeenHead{Seq: 0, Hash: "not hex"}); ErrorCode(err) != "invalid_input" {
		t.Errorf("bad seen head: %v", err)
	}
	if _, _, err := VerifyVaultHistory([]byte("junk"), head(v1)); err == nil {
		t.Error("junk verified")
	}
}

func TestPublicKeyFingerprint(t *testing.T) {
	t.Parallel()
	k := must(GenerateContactKey([]byte(pass)))
	got, err := PublicKeyFingerprint(" " + k.PublicKey + "\n")
	if err != nil || got != k.Fingerprint {
		t.Fatalf("fingerprint = %q, %v; want %q", got, err, k.Fingerprint)
	}
	for _, bad := range []string{"", "nope", k.PublicKey[:100], k.PublicKey + "="} {
		if _, err := PublicKeyFingerprint(bad); ErrorCode(err) != "invalid_input" {
			t.Errorf("%.20q: %v", bad, err)
		}
	}
}

func TestVaultCreationProblemsAreInvalidInput(t *testing.T) {
	t.Parallel()
	p := newPeople(3)
	dup := append([]NewContact(nil), p.contacts...)
	dup[1].PublicKey = dup[0].PublicKey
	for name, params := range map[string]CreateParams{
		"duplicate key": {Threshold: 2, Contacts: dup, Passphrase: []byte(pass)},
		"threshold 1":   {Threshold: 1, Contacts: p.contacts, Passphrase: []byte(pass)},
		"empty label":   {Threshold: 2, Contacts: []NewContact{{Label: "", PublicKey: p.contacts[0].PublicKey}, p.contacts[1]}, Passphrase: []byte(pass)},
	} {
		if _, err := CreateVault(params); ErrorCode(err) != "invalid_input" {
			t.Errorf("%s: %v (%s)", name, err, ErrorCode(err))
		}
	}
}
