package vault

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

func TestPrivateRecordPrimitivesMatchServiceSafePackage(t *testing.T) {
	t.Parallel()

	for _, version := range []string{"2", "3"} {
		t.Run("version "+version, func(t *testing.T) {
			t.Parallel()
			w, u := newUnlocked(t)
			defer u.Close()
			c := Compartment{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
				Description: "private", Created: 10, Items: []Item{}}
			record, err := u.SealPrivateCompartment(w.owner, 11, c)
			if err != nil {
				t.Fatal(err)
			}
			record.Version = version
			record.RetiredSlots = []CompartmentSlot{{
				Index: 1, Fingerprint: make([]byte, crypto.FingerprintSize),
				KEMPublic: make([]byte, kemPublicSize), SigPublic: make([]byte, sigPublicSize),
				RetiredAt: 2,
			}}
			data, err := record.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			leaf, err := recordchain.ParsePrivateRecord(data)
			if err != nil {
				t.Fatal(err)
			}
			if leaf.RetiredSlots[0].RetiredAt != 2 {
				t.Fatal("retirement generation was lost")
			}
			encoded, err := json.MarshalIndent(leaf, "", "  ")
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(append(encoded, '\n'), data) {
				t.Fatal("leaf envelope changed serialized record")
			}
			if leaf.Audit[0].Type != recordchain.PrivateEventCreated ||
				record.Audit[0].Type != recordchain.PrivateEventCreated {
				t.Fatal("private creation event names differ")
			}
			id, err := compartmentIDBytes(c.ID)
			if err != nil {
				t.Fatal(err)
			}
			event := &record.Audit[0]
			want := crypto.Enc([]byte("foreversafe/v2/compartment-event"), id[:],
				crypto.U64(event.Seq), crypto.I64(event.Time), event.Prev,
				crypto.U32(event.PolicyGeneration), crypto.U32(event.RecordGeneration),
				event.RecordSHA256, event.Payload, event.SignerFingerprint)
			if !bytes.Equal(leaf.Audit[0].Message(id), want) || leaf.RecordHash() != record.RecordHash() {
				t.Fatal("private message or record hash differs")
			}
			wantHead, err := record.ChainHead(u.Vault.ID())
			if err != nil {
				t.Fatal(err)
			}
			head, err := leaf.ChainHead(u.Vault.ID())
			if err != nil || head.Seq != wantHead.Seq || head.Hash != wantHead.Hash {
				t.Fatalf("private head differs: %+v, %v", head, err)
			}
			if wantHash := sha256.Sum256(crypto.Enc(want, event.Signature)); head.Hash != wantHash {
				t.Fatal("private head changed the historical hash")
			}
			if err := leaf.Extends(u.Vault.ID(), head); err != nil {
				t.Fatalf("valid head rejected: %v", err)
			}
			head.Hash[0] ^= 1
			if !errors.Is(leaf.Extends(u.Vault.ID(), head), recordchain.ErrFork) ||
				!errors.Is(record.Extends(u.Vault.ID(), head), ErrFork) {
				t.Fatal("fork accepted")
			}
			head.Seq++
			if !errors.Is(leaf.Extends(u.Vault.ID(), head), recordchain.ErrRollback) ||
				!errors.Is(record.Extends(u.Vault.ID(), head), ErrRollback) {
				t.Fatal("rollback accepted")
			}
			empty := *leaf
			empty.Audit = nil
			if _, err := empty.ChainHead(u.Vault.ID()); !errors.Is(err, recordchain.ErrEmptyChain) {
				t.Fatalf("empty chain: %v", err)
			}
			badID := *leaf
			badID.CompartmentID = "bad-id"
			if _, err := badID.ChainHead(u.Vault.ID()); err == nil {
				t.Fatal("invalid compartment ID accepted")
			}

			invalid := map[string][]byte{
				"unknown field": bytes.Replace(data, []byte("{\n"), []byte("{\n  \"unknown\": true,\n"), 1),
				"duplicate field": bytes.Replace(data, []byte("\"version\": "),
					[]byte("\"version\": \"2\", \"version\": "), 1),
				"invalid envelope": []byte("{}"),
				"invalid UUID":     bytes.Replace(data, []byte(c.ID), []byte("aaaaaaaa-aaaa-1aaa-8aaa-aaaaaaaaaaaa"), 1),
				"retired slot without retirement": bytes.Replace(data, []byte("\"retired_at\": 2"),
					[]byte("\"retired_at\": 0"), 1),
			}
			for name, input := range invalid {
				t.Run(name, func(t *testing.T) {
					t.Parallel()
					if _, err := ParsePrivateRecord(input); err == nil {
						t.Fatal("vault accepted invalid record")
					}
					if _, err := recordchain.ParsePrivateRecord(input); err == nil {
						t.Fatal("leaf accepted invalid record")
					}
				})
			}
		})
	}
}

func TestPrivateVerificationMatchesServiceSafePackage(t *testing.T) {
	t.Parallel()

	w, u := newUnlocked(t)
	defer u.Close()
	c := Compartment{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "private", Created: 10, Items: []Item{}}
	record, err := u.SealPrivateCompartment(w.owner, 11, c)
	if err != nil {
		t.Fatal(err)
	}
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
	id, err := compartmentIDBytes(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	fp := crypto.CompartmentFingerprint(u.Vault.ID(), id, keys.KEM.PublicKey().Bytes(), keys.Sig.PublicKey().Bytes())
	if err := appendPrivateEvent(record, id, 12, PrivateEventItemAdded,
		crypto.Enc([]byte("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")), fp, keys.Sig); err != nil {
		t.Fatal(err)
	}
	v2 := clonePrivateRecord(record)
	u.Vault.PrivateRecords = []PrivateRecord{*record}
	if err := u.MigrateToV3(w.owner, 13); err != nil {
		t.Fatal(err)
	}
	v3 := clonePrivateRecord(&u.Vault.PrivateRecords[0])
	active, retiredSlots, err := recordchain.FoldSlots(v3.Audit)
	if err != nil || len(active) != 1 || !bytes.Equal(active[1], fp[:]) || len(retiredSlots) != 0 {
		t.Fatalf("folded slots: active=%v retired=%v err=%v", active, retiredSlots, err)
	}
	newOwner, err := crypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	historical := clonePrivateRecord(v3)
	if err := appendPrivateEvent(historical, id, 14, PrivateEventItemUpdated,
		crypto.Enc([]byte("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")),
		privateOwnerFingerprint(newOwner.Sig.PublicKey().Bytes()), newOwner.Sig); err != nil {
		t.Fatal(err)
	}
	foldMismatch := clonePrivateRecord(v3)
	if err := appendPrivateEvent(foldMismatch, id, 15, PrivateEventRecipientEnrolled,
		crypto.Enc(crypto.U32(2), make([]byte, crypto.FingerprintSize)),
		privateOwnerFingerprint(w.owner.Sig.PublicKey().Bytes()), w.owner.Sig); err != nil {
		t.Fatal(err)
	}
	u.Vault.PrivateRecords = []PrivateRecord{*v2}
	if err := u.RevokePrivateRecipient(w.owner, 16, c.ID, 1, v2.PolicyGeneration); err != nil {
		t.Fatal(err)
	}
	retired := clonePrivateRecord(&u.Vault.PrivateRecords[0])
	afterRetirement := clonePrivateRecord(retired)
	if err := appendPrivateEvent(afterRetirement, id, 17, PrivateEventItemUpdated,
		crypto.Enc([]byte("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb")), fp, keys.Sig); err != nil {
		t.Fatal(err)
	}

	originalOwner := w.owner.Sig.PublicKey().Bytes()
	for _, tc := range []struct {
		name    string
		record  *PrivateRecord
		owners  [][]byte
		mutate  func(*PrivateRecord)
		wantErr string
	}{
		{"valid v2 recipient", v2, [][]byte{originalOwner}, nil, ""},
		{"valid v3 folded slots", v3, [][]byte{originalOwner}, nil, ""},
		{"valid retired signer history", retired, [][]byte{originalOwner}, nil, ""},
		{"valid owner history", historical, [][]byte{originalOwner, newOwner.Sig.PublicKey().Bytes()}, nil, ""},
		{"missing historical owner", historical, [][]byte{originalOwner}, nil, "signer is not an authorised"},
		{"post-retirement signature", afterRetirement, [][]byte{originalOwner}, nil, "signer is not an authorised"},
		{"v3 folded slot mismatch", foldMismatch, [][]byte{originalOwner}, nil, "active recipient slot set mismatch"},
		{"malformed record", v3, [][]byte{originalOwner}, func(r *PrivateRecord) { r.Version = "9" }, "malformed private record"},
		{"future generation", v3, [][]byte{originalOwner}, func(r *PrivateRecord) {
			r.Audit[0].PolicyGeneration = r.PolicyGeneration + 1
		}, "private record audit event"},
		{"tampered ciphertext", v2, [][]byte{originalOwner}, func(r *PrivateRecord) {
			r.Record.Ciphertext[0] ^= 1
		}, "private record hash mismatch"},
		{"tampered signature", v2, [][]byte{originalOwner}, func(r *PrivateRecord) {
			r.Audit[0].Signature = bytes.Clone(r.Audit[0].Signature)
			r.Audit[0].Signature[0] ^= 1
		}, "private record signature"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			current := clonePrivateRecord(tc.record)
			if tc.mutate != nil {
				tc.mutate(current)
			}
			vaultErr := current.VerifyOwners(u.Vault.ID(), tc.owners)
			leaf := (*recordchain.PrivateRecord)(current)
			leafErr := leaf.VerifyOwners(u.Vault.ID(), tc.owners)
			if len(tc.owners) == 1 {
				singleErr := leaf.Verify(u.Vault.ID(), tc.owners[0])
				if (singleErr == nil) != (leafErr == nil) ||
					(singleErr != nil && singleErr.Error() != leafErr.Error()) {
					t.Fatalf("single-owner = %v, history = %v", singleErr, leafErr)
				}
			}
			if tc.wantErr == "" {
				if vaultErr != nil || leafErr != nil {
					t.Fatalf("vault = %v, leaf = %v", vaultErr, leafErr)
				}
				return
			}
			if !errors.Is(vaultErr, ErrFormat) || leafErr == nil ||
				!strings.Contains(vaultErr.Error(), tc.wantErr) ||
				strings.TrimPrefix(vaultErr.Error(), ErrFormat.Error()+": ") != leafErr.Error() {
				t.Fatalf("vault = %v, leaf = %v; want %q", vaultErr, leafErr, tc.wantErr)
			}
		})
	}
}

func TestPrivateRecordWireRepresentation(t *testing.T) {
	t.Parallel()

	const want = `{"version":"2","compartment_id":"aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa","policy_generation":1,"record_generation":2,"owner_wrap":{"nonce":"AQ","ciphertext":"Ag"},"slots":[{"index":1,"fingerprint":"Aw","kem_public":"BA","sig_public":"BQ","wrapped":"Bg"}],"retired_slots":[{"index":2,"fingerprint":"Bw","kem_public":"CA","sig_public":"CQ","wrapped":"","retired_at":3}],"record":{"nonce":"Cg","ciphertext":"Cw"},"audit":[{"seq":0,"time":12,"type":"private_record_created","prev":"DA","policy_generation":1,"record_generation":2,"record_sha256":"DQ","payload":"Dg","signer_fingerprint":"Dw","signature":"EA"}]}`
	record := PrivateRecord{
		Version: "2", CompartmentID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
		PolicyGeneration: 1, RecordGeneration: 2,
		OwnerWrap: PrivateOwnerWrap{Nonce: []byte{1}, Ciphertext: []byte{2}},
		Slots: []CompartmentSlot{{Index: 1, Fingerprint: []byte{3},
			KEMPublic: []byte{4}, SigPublic: []byte{5}, Wrapped: []byte{6}}},
		RetiredSlots: []CompartmentSlot{{Index: 2, Fingerprint: []byte{7},
			KEMPublic: []byte{8}, SigPublic: []byte{9}, Wrapped: []byte{}, RetiredAt: 3}},
		Record: Content{Nonce: []byte{10}, Ciphertext: []byte{11}},
		Audit: []PrivateEvent{{Seq: 0, Time: 12, Type: PrivateEventCreated, Prev: []byte{12},
			PolicyGeneration: 1, RecordGeneration: 2, RecordSHA256: []byte{13},
			Payload: []byte{14}, SignerFingerprint: []byte{15}, Signature: []byte{16}}},
	}
	for _, version := range []string{"2", "3"} {
		t.Run("version "+version, func(t *testing.T) {
			t.Parallel()
			current := record
			current.Version = version
			expected := strings.Replace(want, `"version":"2"`, `"version":"`+version+`"`, 1)
			for name, value := range map[string]any{
				"vault": &current, "leaf": (*recordchain.PrivateRecord)(&current),
			} {
				data, err := json.Marshal(value)
				if err != nil || string(data) != expected {
					t.Errorf("%s wire = %s, error = %v", name, data, err)
				}
			}
		})
	}
}

func TestPrivateCompartmentIDParsingMatchesLeaf(t *testing.T) {
	t.Parallel()

	canonical := "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	for _, input := range []string{
		canonical,
		"-" + strings.Replace(canonical, "-", "", 1),
		"not-a-uuid",
	} {
		t.Run(input, func(t *testing.T) {
			t.Parallel()
			want, wantErr := compartmentIDBytes(input)
			got, gotErr := recordchain.ParseCompartmentID(input)
			if (gotErr == nil) != (wantErr == nil) || got != want {
				t.Fatalf("leaf = %x, %v; vault = %x, %v", got, gotErr, want, wantErr)
			}
		})
	}
}

func TestCompartmentMigrationAndOperations(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()

	first, err := u.PutItem(w.owner, 10, ItemInput{Kind: KindPassword, Name: "same", Value: []byte("first-secret")}, false)
	if err != nil {
		t.Fatal(err)
	}
	if err := u.update(w.owner, 10, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
		c.Version = ""
		c.Compartments = nil
		c.AuditDetails = nil
		return nil, nil, nil
	}); err != nil {
		t.Fatal(err)
	}
	old := reopen(t, w, u)
	defer old.Close()
	if old.Contents.Version != "" || len(old.Contents.Items) != 1 || len(old.Contents.Contacts) != 5 {
		t.Fatalf("legacy content: %+v", old.Contents)
	}
	u = old
	if err := u.MigrateCompartments(w.owner, 11); err != nil {
		t.Fatal(err)
	}
	personal := u.Contents.Compartments[0]
	if personal.Name != "personal" || len(personal.Items) != 1 || personal.Items[0].ID != first.ID {
		t.Fatalf("migration lost item: %+v", personal)
	}
	work, err := u.CreateCompartment(w.owner, 12, "work", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.PutItemIn(w.owner, 13, work.ID, ItemInput{Kind: KindNote, Name: "same", Value: []byte("second-secret")}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := u.GetItemByName("same"); !errors.Is(err, ErrAmbiguousItem) {
		t.Fatalf("ambiguous name: %v", err)
	}
	if _, ok := u.Contents.Find("same"); ok {
		t.Fatal("name-only lookup returned an ambiguous item")
	}
	if err := u.RenameCompartment(w.owner, 14, work.ID, "office"); err != nil {
		t.Fatal(err)
	}
	if err := u.MoveItem(w.owner, 15, work.ID, personal.ID, "same"); !errors.Is(err, ErrItemExists) {
		t.Fatalf("duplicate destination: %v", err)
	}
	if err := u.MoveItem(w.owner, 16, personal.ID, work.ID, "same"); !errors.Is(err, ErrItemExists) {
		t.Fatalf("duplicate destination: %v", err)
	}
	if err := u.RemoveItemIn(w.owner, 17, work.ID, "same"); err != nil {
		t.Fatal(err)
	}
	if err := u.MoveItem(w.owner, 18, personal.ID, work.ID, "same"); err != nil {
		t.Fatal(err)
	}
	reopened := reopen(t, w, u)
	defer reopened.Close()
	if reopened.Contents.Version != AuditContentVersion || len(reopened.Contents.Compartments) != 2 || len(reopened.Contents.Compartments[1].Items) != 1 {
		t.Fatalf("round trip: %+v", reopened.Contents)
	}
	item := reopened.Contents.Compartments[1].Items[0]
	if item.ID != first.ID || item.Value != "first-secret" || item.Created != first.Created {
		t.Fatalf("move changed item: %+v", item)
	}
	for _, event := range reopened.Vault.Audit {
		if bytes.Contains(event.Payload, []byte("first-secret")) || bytes.Contains(event.Payload, []byte("second-secret")) {
			t.Fatal("secret in audit payload")
		}
	}
	last := reopened.Vault.Audit[len(reopened.Vault.Audit)-1]
	fields, err := crypto.Dec(last.Payload)
	if err != nil || last.Type != EventItemMoved || len(fields) != 2 || string(fields[0]) != personal.ID || string(fields[1]) != work.ID {
		t.Fatalf("move event: %q %q %v", last.Type, fields, err)
	}
	altered := *reopened.Vault
	altered.Audit = append([]Event(nil), reopened.Vault.Audit...)
	altered.Audit[len(altered.Audit)-1].Payload = crypto.Enc([]byte(work.ID), []byte(personal.ID))
	if _, err := altered.Verify(nil); !errors.Is(err, ErrBadSignature) {
		t.Fatalf("tampered move event: %v", err)
	}
}

func TestCompartmentContentValidation(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()
	personal := u.Contents.Compartments[0].ID
	work, err := u.CreateCompartment(w.owner, 1, "work", "")
	if err != nil {
		t.Fatal(err)
	}
	for _, id := range []string{personal, work.ID} {
		if _, err := u.PutItemIn(w.owner, 2, id, ItemInput{Kind: KindNote, Name: "same", Value: []byte("value")}, false); err != nil {
			t.Fatal(err)
		}
	}
	plain, err := crypto.OpenContent(u.Secret, u.Vault.ID(), u.Vault.Content.Nonce, u.Vault.Content.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { clear(plain) })
	tests := map[string]func(map[string]any){
		"unsupported version": func(doc map[string]any) { doc["version"] = "1.3" },
		"duplicate item ID": func(doc map[string]any) {
			cs := doc["compartments"].([]any)
			first := cs[0].(map[string]any)["items"].([]any)[0].(map[string]any)
			second := cs[1].(map[string]any)["items"].([]any)[0].(map[string]any)
			second["id"] = first["id"]
		},
		"item matches compartment ID": func(doc map[string]any) {
			cs := doc["compartments"].([]any)
			cs[0].(map[string]any)["items"].([]any)[0].(map[string]any)["id"] = cs[1].(map[string]any)["id"]
		},
		"invalid timestamp": func(doc map[string]any) {
			doc["compartments"].([]any)[0].(map[string]any)["created_at"] = "not-a-timestamp"
		},
		"duplicate name in compartment": func(doc map[string]any) {
			cs := doc["compartments"].([]any)
			a := cs[0].(map[string]any)
			b := cs[1].(map[string]any)
			a["items"] = append(a["items"].([]any), b["items"].([]any)[0])
			b["items"] = []any{}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var doc map[string]any
			if err := json.Unmarshal(plain, &doc); err != nil {
				t.Fatal(err)
			}
			mutate(doc)
			b, err := json.Marshal(doc)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := parseContents(b); !errors.Is(err, ErrFormat) {
				t.Fatalf("invalid content accepted: %v", err)
			}
		})
	}
}

func TestCompartmentContentRejectsDuplicateIDs(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()
	work, err := u.CreateCompartment(w.owner, 10, "work", "")
	if err != nil {
		t.Fatal(err)
	}

	plain, err := crypto.OpenContent(u.Secret, u.Vault.ID(), u.Vault.Content.Nonce, u.Vault.Content.Ciphertext)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(plain)
	bad := strings.Replace(string(plain), work.ID, u.Contents.Compartments[0].ID, 1)
	if _, err := parseContents([]byte(bad)); err == nil {
		t.Fatal("duplicate compartment ID accepted")
	}
}

func TestMigrateToV3FailureLeavesVaultUnchanged(t *testing.T) {
	t.Parallel()

	for _, version := range []int{Version, Phase2Version} {
		t.Run(fmt.Sprintf("from version %d", version), func(t *testing.T) {
			t.Parallel()
			w, u := newUnlocked(t)
			defer u.Close()
			if version == Phase2Version {
				if err := u.MigrateToV2(w.owner, 10); err != nil {
					t.Fatal(err)
				}
			}
			c := Compartment{
				ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
				Description: "private", Created: 10, Items: []Item{},
			}
			record, err := u.SealPrivateCompartment(w.owner, 11, c)
			if err != nil {
				t.Fatal(err)
			}
			u.Vault.PrivateRecords = []PrivateRecord{*record, *record}

			before, err := u.Vault.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			contentsBefore, err := u.Contents.marshal()
			if err != nil {
				t.Fatal(err)
			}
			if err := u.MigrateToV3(w.owner, 12); err == nil {
				t.Fatal("migration accepted duplicate private records")
			}
			after, err := u.Vault.Marshal()
			if err != nil {
				t.Fatal(err)
			}
			contentsAfter, err := u.Contents.marshal()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(before, after) || !bytes.Equal(contentsBefore, contentsAfter) {
				t.Fatal("failed migration changed the vault or contents")
			}
		})
	}
}

func TestMigrateToV3AddsManifestAndSignedPolicy(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()

	c := Compartment{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "private", Created: 10, Items: []Item{}}
	record, err := u.SealPrivateCompartment(w.owner, 11, c)
	if err != nil {
		t.Fatal(err)
	}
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
	if err := u.MigrateToV3(w.owner, 12); err != nil {
		t.Fatal(err)
	}
	saved := must(Parse(must(u.Vault.Marshal())))
	opened := must(Open(saved, w.owner))
	defer opened.Close()
	if opened.Vault.Version != Phase3Version {
		t.Fatalf("outer format version = %d, want %d", opened.Vault.Version, Phase3Version)
	}
	if len(opened.Contents.Manifest) != 1 {
		t.Fatalf("manifest entries = %d, want 1", len(opened.Contents.Manifest))
	}
	v3Record := &opened.Vault.PrivateRecords[0]
	if v3Record.Version != "3" {
		t.Fatalf("private record version = %q, want 3", v3Record.Version)
	}
	compartment, err := opened.OpenPrivateCompartmentOwner(w.owner, v3Record)
	if err != nil {
		t.Fatal(err)
	}
	if compartment.Policy == nil || len(compartment.Policy.Keys) != 1 {
		t.Fatalf("private policy = %+v", compartment.Policy)
	}
	v3Record.Slots = v3Record.Slots[:0]
	if _, err := opened.Vault.Verify(opened.Secret); err == nil {
		t.Fatal("v3 record with mismatched slot set passed verification")
	}
}

func TestV3ScopedUnlockRequiresTrustedOwnerPin(t *testing.T) {
	t.Parallel()

	w, u := newUnlocked(t)
	defer u.Close()
	c := Compartment{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "private", Created: 10, Items: []Item{}}
	record, err := u.SealPrivateCompartment(w.owner, 11, c)
	if err != nil {
		t.Fatal(err)
	}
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
	if err := u.MigrateToV3(w.owner, 12); err != nil {
		t.Fatal(err)
	}
	pin := ScopedOwnerPin{
		VaultID: u.Vault.ID(), CompartmentID: c.ID,
		OwnerSigPublic: bytes.Clone(u.Vault.Owner.SigPublic),
	}
	session, err := OpenScopedPinned(u.Vault, keys, pin, 1)
	if err != nil {
		t.Fatalf("valid pin: %v", err)
	}
	session.Close()

	if _, err := OpenScoped(u.Vault, keys, c.ID, 1); err == nil {
		t.Fatal("accepted format 3 scoped access without a pin")
	}
	if _, err := (&Unlocked{Vault: u.Vault}).OpenPrivateCompartmentRecipient(keys, &u.Vault.PrivateRecords[0], 1); err == nil {
		t.Fatal("accepted direct format 3 recipient access without a pin")
	}
	wrong := pin
	wrong.OwnerSigPublic = bytes.Clone(pin.OwnerSigPublic)
	wrong.OwnerSigPublic[0] ^= 1
	if _, err := OpenScopedPinned(u.Vault, keys, wrong, 1); err == nil {
		t.Fatal("accepted wrong owner pin")
	}
	wrong = pin
	wrong.VaultID[0] ^= 1
	if _, err := OpenScopedPinned(u.Vault, keys, wrong, 1); err == nil {
		t.Fatal("accepted wrong vault pin")
	}
	wrong = pin
	wrong.CompartmentID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	if _, err := OpenScopedPinned(u.Vault, keys, wrong, 1); !errors.Is(err, ErrCompartmentNotFound) {
		t.Fatalf("wrong compartment pin: %v", err)
	}
	altered := *u.Vault
	altered.Audit = append([]Event(nil), u.Vault.Audit...)
	altered.Audit[0].Signature = bytes.Clone(altered.Audit[0].Signature)
	altered.Audit[0].Signature[0] ^= 1
	if _, err := OpenScopedPinned(&altered, keys, pin, 1); err == nil {
		t.Fatal("accepted tampered root history")
	}
}

func TestMigratePhase2PreservesV1State(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()

	item, err := u.PutItem(w.owner, 10, ItemInput{Kind: KindPassword, Name: "token", Value: []byte("secret")}, false)
	if err != nil {
		t.Fatal(err)
	}
	chain := len(u.Vault.Audit)
	contactsBefore := u.Contents.Contacts
	if err := u.MigrateToV2(w.owner, 11); err != nil {
		t.Fatal(err)
	}
	if u.Vault.Version != 2 {
		t.Fatalf("outer format version = %d, want 2", u.Vault.Version)
	}
	if len(u.Vault.Audit) != chain+1 {
		t.Fatalf("migration audit length = %d, want %d", len(u.Vault.Audit), chain+1)
	}
	if len(u.Contents.Contacts) != len(contactsBefore) {
		t.Fatal("migration changed recovery contacts")
	}
	got, err := u.GetItemByName("token")
	if err != nil || got.ID != item.ID || got.Value != "secret" {
		t.Fatalf("migration lost item: %+v %v", got, err)
	}
	saved := must(Parse(must(u.Vault.Marshal())))
	opened := must(Open(saved, w.owner))
	defer opened.Close()
	if opened.Vault.Version != 2 {
		t.Fatal("migrated vault did not round trip")
	}
	if got, err := opened.GetItemByName("token"); err != nil || got.Value != "secret" {
		t.Fatalf("migrated item = %+v %v", got, err)
	}
	foreign := must(crypto.GenerateOwnerKeys())
	before := u.Vault.Version
	if err := u.MigrateToV2(foreign, 12); !errors.Is(err, ErrWrongOwner) {
		t.Fatalf("migration with foreign owner = %v", err)
	}
	if u.Vault.Version != before {
		t.Fatal("failed migration changed vault state")
	}
}

func TestRevocationPreservesHistoricalRecipientAudit(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()
	compartment := Compartment{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "private", Created: 10,
		Items: []Item{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Kind: KindNote,
			Name: "token", Value: "secret", Created: 10, Modified: 10}}}
	record, err := u.SealPrivateCompartment(w.owner, 10, compartment)
	if err != nil {
		t.Fatal(err)
	}
	recipient, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}
	dek, err := u.OpenPrivateCompartmentOwnerDEK(w.owner, record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(dek)
	if err := u.AddPrivateRecipient(record, recipient, 1, dek); err != nil {
		t.Fatal(err)
	}
	u.Vault.PrivateRecords = []PrivateRecord{*record}

	scoped, err := u.OpenScopedCompartment(recipient, record.CompartmentID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := scoped.PutItem(11, ItemInput{Kind: KindNote, Name: "changed", Value: []byte("changed-secret")}, false); err != nil {
		t.Fatal(err)
	}
	if err := u.RevokePrivateRecipient(w.owner, 12, record.CompartmentID, 1, record.PolicyGeneration); err != nil {
		t.Fatal(err)
	}
	rotated := &u.Vault.PrivateRecords[0]
	if len(rotated.RetiredSlots) != 1 {
		t.Fatalf("retired slots = %+v", rotated.RetiredSlots)
	}
	if err := rotated.Verify(u.Vault.ID(), u.Vault.Owner.SigPublic); err != nil {
		t.Fatalf("retained scoped history does not verify after revocation: %v", err)
	}
}

func TestAutomaticPrivateRecipientRevocation(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()

	compartment := Compartment{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "confidential", Created: 10,
		Items: []Item{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Kind: KindPassword,
			Name: "token", Value: "secret", Created: 10, Modified: 10}}}
	record, err := u.SealPrivateCompartment(w.owner, 10, compartment)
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
	oldDEK, err := u.OpenPrivateCompartmentOwnerDEK(w.owner, record)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(oldDEK)
	if err := u.AddPrivateRecipient(record, removed, 1, oldDEK); err != nil {
		t.Fatal(err)
	}
	if err := u.AddPrivateRecipient(record, remaining, 2, oldDEK); err != nil {
		t.Fatal(err)
	}
	u.Vault.PrivateRecords = []PrivateRecord{*record}
	oldRecord := record

	if err := u.RevokePrivateRecipient(w.owner, 11, record.CompartmentID, 1, record.PolicyGeneration); err != nil {
		t.Fatal(err)
	}
	rotated := &u.Vault.PrivateRecords[0]
	if rotated.PolicyGeneration != record.PolicyGeneration+1 || rotated.RecordGeneration != record.RecordGeneration+1 {
		t.Fatalf("revocation did not advance generations: %+v", rotated)
	}
	if len(rotated.Slots) != 1 || rotated.Slots[0].Index != 2 {
		t.Fatalf("remaining slots: %+v", rotated.Slots)
	}
	if got, err := u.OpenPrivateCompartmentOwner(w.owner, rotated); err != nil || got.Items[0].Value != "secret" {
		t.Fatalf("owner cannot open revoked record: %+v %v", got, err)
	}
	if got, err := u.OpenPrivateCompartmentRecipient(remaining, rotated, 2); err != nil || got.Items[0].Value != "secret" {
		t.Fatalf("remaining recipient cannot open revoked record: %+v %v", got, err)
	}
	if _, err := u.OpenPrivateCompartmentRecipient(removed, rotated, 1); err == nil {
		t.Fatal("revoked recipient opened the new record")
	}
	newDEK, err := u.OpenPrivateCompartmentOwnerDEK(w.owner, rotated)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(newDEK)
	if bytes.Equal(oldDEK, newDEK) {
		t.Fatal("revocation reused the old DEK")
	}
	compartmentID, err := compartmentIDBytes(rotated.CompartmentID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := crypto.OpenPrivateRecordWithDEK(oldDEK, u.Vault.ID(),
		compartmentID, rotated.PolicyGeneration, rotated.RecordGeneration,
		rotated.Record.Nonce, rotated.Record.Ciphertext); err == nil {
		t.Fatal("previously recovered DEK opened the new record")
	}

	// Old copies remain usable by the former holder and retain copied plaintext semantics.
	if got, err := u.OpenPrivateCompartmentRecipient(removed, oldRecord, 1); err != nil || got.Items[0].Value != "secret" {
		t.Fatalf("old vault copy unusable by former holder: %+v %v", got, err)
	}
	if err := u.RevokePrivateRecipient(w.owner, 12, rotated.CompartmentID, 2, record.PolicyGeneration); !errors.Is(err, ErrPrivatePolicyConflict) {
		t.Fatalf("stale policy revocation = %v, want conflict", err)
	}
	if len(u.Vault.PrivateRecords[0].Slots) != 1 {
		t.Fatal("failed conflict changed the private record")
	}
}

func TestScopedPrivateSessionCannotAccessAnotherCompartment(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()

	first := Compartment{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "one",
		Description: "one", Created: 10,
		Items: []Item{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Kind: KindPassword,
			Name: "token", Value: "one-secret", Created: 10, Modified: 10}}}
	second := Compartment{ID: "cccccccc-cccc-4ccc-8ccc-cccccccccccc", Name: "two",
		Description: "two", Created: 10,
		Items: []Item{{ID: "dddddddd-dddd-4ddd-8ddd-dddddddddddd", Kind: KindNote,
			Name: "note", Value: "two-secret", Created: 10, Modified: 10}}}

	record1, err := u.SealPrivateCompartment(w.owner, 10, first)
	if err != nil {
		t.Fatal(err)
	}
	record2, err := u.SealPrivateCompartment(w.owner, 10, second)
	if err != nil {
		t.Fatal(err)
	}
	keys, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}
	dek, err := u.OpenPrivateCompartmentOwnerDEK(w.owner, record1)
	if err != nil {
		t.Fatal(err)
	}
	defer clear(dek)
	if err := u.AddPrivateRecipient(record1, keys, 1, dek); err != nil {
		t.Fatal(err)
	}

	u.Vault.PrivateRecords = []PrivateRecord{*record1, *record2}
	scoped, err := u.OpenScopedCompartment(keys, record1.CompartmentID, 1)
	if err != nil {
		t.Fatal(err)
	}
	defer scoped.Close()
	if scoped.Compartment().Name != "one" {
		t.Fatal("scoped session opened the wrong compartment")
	}
	if _, err := scoped.GetItem("token"); err != nil {
		t.Fatal(err)
	}
	if _, err := scoped.GetItem("note"); !errors.Is(err, ErrItemNotFound) {
		t.Fatalf("scoped session read another compartment: %v", err)
	}
	if _, err := scoped.PutItem(11, ItemInput{Kind: KindNote, Name: "private-add", Value: []byte("new-secret")}, false); err != nil {
		t.Fatal(err)
	}
	if _, err := scoped.GetItem("private-add"); err != nil {
		t.Fatal(err)
	}
	if err := scoped.RemoveItem(12, "token"); err != nil {
		t.Fatal(err)
	}
	if err := scoped.Record.Verify(u.Vault.ID(), u.Vault.Owner.SigPublic); err != nil {
		t.Fatalf("scoped audit verification: %v", err)
	}
	for _, event := range scoped.Record.Audit {
		if bytes.Contains(event.Payload, []byte("token")) ||
			bytes.Contains(event.Payload, []byte("one-secret")) ||
			bytes.Contains(event.Payload, []byte("new-secret")) {
			t.Fatal("plaintext secret or private name in scoped audit payload")
		}
	}
}

func TestRetiredRecipientCannotSignAfterRetirementGeneration(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()

	c := Compartment{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "private", Created: 10, Items: []Item{}}
	record, err := u.SealPrivateCompartment(w.owner, 11, c)
	if err != nil {
		t.Fatal(err)
	}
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
	if err := u.RevokePrivateRecipient(w.owner, 13, c.ID, 1, record.PolicyGeneration); err != nil {
		t.Fatal(err)
	}
	record = &u.Vault.PrivateRecords[0]
	compartmentID, err := compartmentIDBytes(c.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := appendPrivateEvent(record, compartmentID, 12, PrivateEventItemAdded,
		crypto.Enc([]byte("00000000-0000-4000-8000-000000000000")), [crypto.FingerprintSize]byte{},
		keys.Sig); err != nil {
		t.Fatal(err)
	}
	// The real fingerprint must sign: this mutation ensures an otherwise valid
	// signature is rejected once its retired slot is considered.
	fp := crypto.CompartmentFingerprint(u.Vault.ID(), compartmentID, keys.KEM.PublicKey().Bytes(), keys.Sig.PublicKey().Bytes())
	record.Audit[len(record.Audit)-1].SignerFingerprint = fp[:]
	record.Audit[len(record.Audit)-1].Signature, err = keys.Sig.Sign(nil,
		record.Audit[len(record.Audit)-1].Message(compartmentID), &mldsa.Options{Context: privateAuditContext})
	if err != nil {
		t.Fatal(err)
	}
	if err := record.Verify(u.Vault.ID(), u.Vault.Owner.SigPublic); err == nil {
		t.Fatal("recipient event signed by a slot accepted before generation folding")
	}
}

func TestScopedSessionRejectsRecordSwapAndWrongSlot(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()
	compartment := Compartment{ID: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", Name: "private",
		Description: "private", Created: 10,
		Items: []Item{{ID: "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", Kind: KindNote,
			Name: "token", Value: "secret", Created: 10, Modified: 10}}}
	record, err := u.SealPrivateCompartment(w.owner, 10, compartment)
	if err != nil {
		t.Fatal(err)
	}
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

	if _, err := u.OpenScopedCompartment(keys, "cccccccc-cccc-4ccc-8ccc-cccccccccccc", 1); !errors.Is(err, ErrCompartmentNotFound) {
		t.Fatalf("missing compartment: %v", err)
	}
	other, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := u.OpenScopedCompartment(other, record.CompartmentID, 1); !errors.Is(err, crypto.ErrShareAuth) {
		t.Fatalf("wrong scoped key: %v", err)
	}

	swapped := *record
	swapped.CompartmentID = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	swapped.Record.Ciphertext = bytes.Clone(record.Record.Ciphertext)
	if _, err := u.OpenScopedCompartment(keys, swapped.CompartmentID, 1); !errors.Is(err, ErrCompartmentNotFound) {
		t.Fatalf("substituted record: %v", err)
	}
}

func TestPrivateCompartmentRecordRoundTrip(t *testing.T) {
	t.Parallel()
	w, u := newUnlocked(t)
	defer u.Close()

	compartment := Compartment{
		ID:          "11111111-1111-4111-8111-111111111111",
		Name:        "private",
		Description: "confidential",
		Created:     10,
		Items: []Item{{
			ID:   "22222222-2222-4222-8222-222222222222",
			Kind: KindPassword, Name: "private-token", Value: "private-secret",
			Created: 10, Modified: 11,
		}},
	}
	record, err := u.SealPrivateCompartment(w.owner, 3, compartment)
	if err != nil {
		t.Fatal(err)
	}

	opened, err := u.OpenPrivateCompartmentOwner(w.owner, record)
	if err != nil {
		t.Fatal(err)
	}
	if opened.ID != compartment.ID || opened.Name != compartment.Name ||
		len(opened.Items) != 1 || opened.Items[0].Name != compartment.Items[0].Name {
		t.Fatalf("owner private record = %+v", opened)
	}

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
	recipientOpened, err := u.OpenPrivateCompartmentRecipient(keys, record, 1)
	if err != nil {
		t.Fatal(err)
	}
	if recipientOpened.Name != compartment.Name ||
		recipientOpened.Items[0].Name != compartment.Items[0].Name {
		t.Fatal("compartment recipient cannot open its private record")
	}

	data, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParsePrivateRecord(data)
	if err != nil {
		t.Fatal(err)
	}
	ownerOpened, err := u.OpenPrivateCompartmentOwner(w.owner, parsed)
	if err != nil {
		t.Fatal(err)
	}
	if ownerOpened.Name != compartment.Name {
		t.Fatal("private record changed across parse and marshal")
	}
	tampered := *parsed
	tampered.Record.Ciphertext = bytes.Clone(parsed.Record.Ciphertext)
	tampered.Record.Ciphertext[len(tampered.Record.Ciphertext)-1] ^= 1
	if _, err := u.OpenPrivateCompartmentOwner(w.owner, &tampered); err == nil {
		t.Fatal("tampered private record opened")
	}
	outer, err := record.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(outer, []byte("private-token")) ||
		bytes.Contains(outer, []byte("private-secret")) ||
		bytes.Contains(outer, []byte("confidential")) {
		t.Fatal("private plaintext is visible in the record JSON")
	}
}

func TestNewVaultAuditsDefaultCompartment(t *testing.T) {
	t.Parallel()
	_, u := newUnlocked(t)
	defer u.Close()
	fields, err := crypto.Dec(u.Vault.Audit[0].Payload)
	if err != nil || len(fields) != 5 || string(fields[4]) != u.Contents.Compartments[0].ID {
		t.Fatalf("vault creation did not record default compartment UUID: %q, %v", fields, err)
	}
}
