package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

// layoutVault returns an unlocked item-layout vault holding two compartments, each with items.
func layoutVault(t *testing.T) (*world, *Unlocked, []string) {
	t.Helper()
	w, u := newUnlocked(t)
	mustNoErr(t, u.MigrateToV3(w.owner, 1797000000))
	var ids []string
	for i, name := range []string{"Team", "Ops"} {
		c, err := u.CreateItemCompartment(w.owner, 1797000100+int64(i), name, "d")
		mustNoErr(t, err)
		for _, field := range []string{"a", "b"} {
			_, _, err := c.WriteItem(1797000200, nil, []FieldOp{{Type: OpAdd, Name: Strings(field), Kind: Strings(KindNote), Value: Strings(name + field)}})
			mustNoErr(t, err)
		}
		mustNoErr(t, u.StoreItemCompartment(w.owner, 1797000300, c))
		id := c.ID()
		ids = append(ids, recordchain.FormatUUID(id[:]))
	}
	return w, u, ids
}

func TestFullOwnerCompromiseRotation(t *testing.T) {
	t.Parallel()
	w, u, ids := layoutVault(t)
	defer u.Close()

	oldSecret := append([]byte(nil), u.Secret...)
	newOwner := must(crypto.GenerateOwnerKeys())
	if err := u.FullOwnerCompromiseRotation(w.owner, newOwner, 1797000400, 3, nil); err != nil {
		t.Fatal(err)
	}

	saved := must(Parse(must(u.Vault.Marshal())))
	opened := must(Open(saved, newOwner))
	defer opened.Close()
	if bytes.Equal(oldSecret, opened.Secret) {
		t.Fatal("owner compromise did not replace the vault secret")
	}
	for _, id := range ids {
		c := must(opened.OpenItemCompartment(newOwner, id))
		if c.Remaining() != 0 {
			t.Fatalf("compartment %s has incomplete rotation: %d", id, c.Remaining())
		}
		for key := range c.Items() {
			plain, deleted, err := c.ReadItem(key)
			if err != nil || deleted || plain == nil || len(plain.Value) == 0 {
				t.Fatalf("compartment %s item did not survive full rotation: %+v %v", id, plain, err)
			}
		}
	}
	if _, err := Open(saved, w.owner); !errors.Is(err, ErrWrongOwner) {
		t.Fatalf("old owner still opens compromised vault: %v", err)
	}
}

func reopenLayout(t *testing.T, w *world, u *Unlocked) (*Unlocked, error) {
	t.Helper()
	data, err := u.Vault.Marshal()
	mustNoErr(t, err)
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	return Open(v, w.owner)
}

func TestItemLayoutAccessBundleExport(t *testing.T) {
	t.Parallel()
	w, u, ids := layoutVault(t)
	c := must(u.OpenItemCompartment(w.owner, ids[0]))
	keys := must(crypto.GenerateCompartmentKeys())
	index, err := c.EnrolRecipient(1797000750, "alice-laptop", keys.KEM.PublicKey().Bytes(), keys.Sig.PublicKey().Bytes())
	mustNoErr(t, err)
	if c.KeyNameAvailable("alice-laptop") {
		t.Fatal("active key name was reported available")
	}
	if c.KeyNameAvailable("ALICE-LAPTOP") {
		t.Fatal("case-insensitive duplicate was reported available")
	}
	bundle := must(c.ExportAccessBundle(index, "https://vault.example.org/", 1797000751))
	data := must(json.Marshal(bundle))
	parsed := must(ParseAccessBundle(data))
	code := parsed.OwnerCheckCode()
	mustNoErr(t, parsed.RequireOwnerCheckCode(code))
	if len(code) != 12 {
		t.Fatalf("owner check code length = %d", len(code))
	}
}

func TestItemLayoutRejectsInconsistentPolicyNames(t *testing.T) {
	t.Parallel()
	w, u, ids := layoutVault(t)
	c := must(u.OpenItemCompartment(w.owner, ids[0]))
	first := must(crypto.GenerateCompartmentKeys())
	_, err := c.EnrolRecipient(1797000750, "Alice-Laptop", first.KEM.PublicKey().Bytes(), first.Sig.PublicKey().Bytes())
	mustNoErr(t, err)
	c.policy.Keys = append(c.policy.Keys, PrivatePolicyKey{
		Index: c.header.Slots[0].Index, Fingerprint: slices.Clone(c.header.Slots[0].Fingerprint),
		Name: "alice-laptop", Role: "write", AddedGeneration: c.Generation(),
	})
	mustNoErr(t, c.writeHeader(1797000751, []pendingEvent{{
		typ: recordchain.PrivateEventCompartmentRenamed, gen: c.Generation(),
	}}, false))
	mustNoErr(t, u.StoreItemCompartment(w.owner, 1797000752, c))

	u2, err := reopenLayout(t, w, u)
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	if _, err := u2.OpenItemCompartment(w.owner, ids[0]); err == nil {
		t.Fatal("reopen accepted case-insensitive duplicate key names")
	}
}

func TestItemLayoutRoundTrip(t *testing.T) {
	t.Parallel()
	w, u, ids := layoutVault(t)
	data := must(u.Vault.Marshal())
	v := must(Parse(data))
	if again := must(v.Marshal()); !bytes.Equal(again, data) {
		t.Fatal("marshal is not byte for byte stable")
	}
	u2 := must(Open(v, w.owner))
	if got := u2.ItemCompartmentIDs(); len(got) != 2 || got[0] != ids[0] || got[1] != ids[1] {
		t.Fatalf("compartments = %v", got)
	}
	c, err := u2.OpenItemCompartment(w.owner, ids[0])
	mustNoErr(t, err)
	if c.Name() != "Team" || len(c.Items()) != 2 {
		t.Fatalf("reopened %q with %d items", c.Name(), len(c.Items()))
	}
	for k := range c.Items() {
		if _, _, err := c.ReadItem(k); err != nil {
			t.Fatalf("read: %v", err)
		}
	}
	if id := c.ID(); id[6]>>4 != 4 || id[8]>>6 != 2 {
		t.Fatalf("compartment id %x is not a version 4 UUID", id)
	}
}

func TestItemLayoutEditsDoNotTouchRoot(t *testing.T) {
	t.Parallel()
	w, u, ids := layoutVault(t)
	chain, content := len(u.Vault.Audit), bytes.Clone(u.Vault.Content.Ciphertext)
	c := must(u.OpenItemCompartment(w.owner, ids[0]))
	_, _, err := c.WriteItem(1797000400, nil, []FieldOp{{Type: OpAdd, Name: Strings("c"), Kind: Strings(KindNote), Value: Strings("v")}})
	mustNoErr(t, err)
	mustNoErr(t, u.StoreItemCompartment(w.owner, 1797000400, c))
	if len(u.Vault.Audit) != chain || !bytes.Equal(u.Vault.Content.Ciphertext, content) {
		t.Fatal("an item edit changed the root")
	}
	if u2, err := reopenLayout(t, w, u); err != nil || len(must(u2.OpenItemCompartment(w.owner, ids[0])).Items()) != 3 {
		t.Fatalf("reopen: %v", err)
	}
}

func TestItemLayoutRejectsInconsistentFiles(t *testing.T) {
	t.Parallel()
	w, u, ids := layoutVault(t)
	good := must(u.Vault.Marshal())
	mutate := func(f func(v *Vault)) error {
		v := must(Parse(good))
		f(v)
		data, err := v.Marshal()
		if err != nil {
			return err
		}
		p, err := Parse(data)
		if err != nil {
			return err
		}
		_, err = Open(p, w.owner)
		return err
	}
	cases := map[string]func(v *Vault){
		"missing compartment": func(v *Vault) { v.Compartments = v.Compartments[:1] },
		"duplicate compartment": func(v *Vault) {
			v.Compartments = append(v.Compartments, v.Compartments[0])
		},
		"item event tampered": func(v *Vault) { v.Compartments[0].Items[0].Ciphertext[0] ^= 1 },
		"item nonce tampered": func(v *Vault) { v.Compartments[0].Items[0].Nonce[0] ^= 1 },
		"item signature":      func(v *Vault) { v.Compartments[0].Items[0].Signature[0] ^= 1 },
		"header tampered":     func(v *Vault) { v.Compartments[0].Header.Content.Ciphertext[0] ^= 1 },
		"item moved to another compartment": func(v *Vault) {
			v.Compartments[0].Items[0] = v.Compartments[1].Items[0]
		},
		"header from another vault": func(v *Vault) {
			v.Compartments[0].Header.VaultID = bytes.Repeat([]byte{7}, 16)
		},
	}
	for name, f := range cases {
		if err := mutate(f); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A manifest generation that disagrees with the header is refused.
	c := must(u.OpenItemCompartment(w.owner, ids[0]))
	mustNoErr(t, c.Rotate(1797000500))
	f := must(c.File(false))
	v := must(Parse(good))
	v.Compartments[0] = *f
	if data, err := v.Marshal(); err == nil {
		if p, err := Parse(data); err == nil {
			if _, err := Open(p, w.owner); err == nil {
				t.Error("a compartment ahead of the manifest was accepted")
			}
		}
	}
}

func TestItemLayoutParseIsStrict(t *testing.T) {
	t.Parallel()
	_, u, _ := layoutVault(t)
	var raw map[string]json.RawMessage
	mustNoErr(t, json.Unmarshal(must(u.Vault.Marshal()), &raw))
	var comps []map[string]json.RawMessage
	mustNoErr(t, json.Unmarshal(raw["compartments"], &comps))
	encode := func(r map[string]json.RawMessage) []byte { return must(json.Marshal(r)) }

	comps[0]["extra"] = json.RawMessage("1")
	raw["compartments"] = must(json.Marshal(comps))
	if _, err := Parse(encode(raw)); err == nil {
		t.Error("an unknown compartment field was accepted")
	}
	delete(comps[0], "extra")
	raw["compartments"] = must(json.Marshal(comps))
	dup := bytes.Replace(encode(raw), []byte(`"compartments":`), []byte(`"compartments":[],"compartments":`), 1)
	if _, err := Parse(dup); err == nil {
		t.Error("a duplicate key was accepted")
	}
	if _, err := Parse(encode(raw)); err != nil {
		t.Errorf("the control file does not parse: %v", err)
	}
}

func TestItemLayoutSecretChangeRewrapsHeaders(t *testing.T) {
	t.Parallel()
	w, u, ids := layoutVault(t)
	mustNoErr(t, u.Rotate(w.owner, 1797000600, 3, nil))
	u2, err := reopenLayout(t, w, u)
	mustNoErr(t, err)
	c, err := u2.OpenItemCompartment(w.owner, ids[1])
	mustNoErr(t, err)
	for k := range c.Items() {
		if _, _, err := c.ReadItem(k); err != nil {
			t.Fatalf("read after a secret rotation: %v", err)
		}
	}
}

func TestItemLayoutBackupMultipartAndFreshImport(t *testing.T) {
	t.Parallel()
	w, u, ids := layoutVault(t)
	c := must(u.OpenItemCompartment(w.owner, ids[0]))
	for key := range c.Items() {
		k := key
		_, _, err := c.WriteItem(1797000750, &k, []FieldOp{{Type: OpSet, Name: Strings("a"), Kind: Strings(KindNote), Value: Strings("older-history")}})
		mustNoErr(t, err)
		if len(c.History(k)) != 2 {
			t.Fatalf("item history length = %d, want 2", len(c.History(k)))
		}
		break
	}
	historical, err := c.File(true)
	mustNoErr(t, err)
	index, ok := u.Vault.compartmentFile(ids[0])
	if !ok {
		t.Fatal("edited compartment missing")
	}
	u.Vault.Compartments[index] = *historical

	latest := must(u.ExportBackup(w.owner, false))
	history := must(u.ExportBackup(w.owner, true))
	hv := must(Parse(history))
	hasHistory := false
	for i := range hv.Compartments {
		if len(hv.Compartments[i].History) != 0 {
			hasHistory = true
		}
	}
	if !hasHistory {
		t.Fatal("backup with history contains no earlier item events")
	}
	if _, err := ImportBackup(w.owner, 1797000800, history); err == nil {
		t.Fatal("a backup with history was accepted as a fresh import")
	}

	imported := must(ImportBackup(w.owner, 1797000800, latest))
	if bytes.Equal(imported.Vault.VaultID, u.Vault.VaultID) {
		t.Fatal("fresh import reused the source vault id")
	}
	importedIDs := imported.ItemCompartmentIDs()
	if len(importedIDs) != len(ids) {
		t.Fatalf("imported compartments = %d, want %d", len(importedIDs), len(ids))
	}
	for i, id := range importedIDs {
		if id == ids[i] {
			t.Fatal("fresh import reused a source compartment id")
		}
		c := must(imported.OpenItemCompartment(w.owner, id))
		if len(c.Items()) != 2 {
			t.Fatalf("imported compartment %d has %d items, want 2", i, len(c.Items()))
		}
	}

	parts := must(u.ExportMultipart(w.owner, false, 256))
	if len(parts) < 2 {
		t.Fatal("multipart export did not split the backup")
	}
	reassembled := must(ImportMultipart(w.owner, 1797000900, parts))
	if bytes.Equal(reassembled.Vault.VaultID, u.Vault.VaultID) {
		t.Fatal("multipart import reused the source vault id")
	}
	missing := slices.Clone(parts)
	missing = missing[:len(missing)-1]
	if _, err := ImportMultipart(w.owner, 1797000900, missing); err == nil {
		t.Fatal("missing multipart part was accepted")
	}
	bad := slices.Clone(parts)
	bad[len(bad)-1].Data[0] ^= 1
	if _, err := ImportMultipart(w.owner, 1797000900, bad); err == nil {
		t.Fatal("mismatched multipart part was accepted")
	}
}

func TestHostedItemCiphertextLimit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name      string
		valueSize int
		tooLarge  bool
	}{
		{name: "item below the hosted boundary", valueSize: 2092000, tooLarge: false},
		{name: "item over the hosted boundary", valueSize: 2094000, tooLarge: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			plain := &ItemPlain{
				Version: "3", Name: "large", Kind: KindNote,
				Value:   string(bytes.Repeat([]byte{'x'}, tt.valueSize)),
				Created: 1, Modified: 1,
			}
			size, err := HostedItemCiphertextSize(plain)
			if err != nil {
				t.Fatal(err)
			}
			if got := size > recordchain.MaxItemCiphertext; got != tt.tooLarge {
				t.Fatalf("size = %d, too large = %v, want %v", size, got, tt.tooLarge)
			}
		})
	}
}

func TestItemLayoutDeleteAndForeignOwner(t *testing.T) {
	t.Parallel()
	w, u, ids := layoutVault(t)
	if _, err := u.OpenItemCompartment(must(crypto.GenerateOwnerKeys()), ids[0]); err == nil {
		t.Fatal("a foreign owner opened a compartment")
	}
	mustNoErr(t, u.DeleteItemCompartment(w.owner, 1797000700, ids[0]))
	u2, err := reopenLayout(t, w, u)
	mustNoErr(t, err)
	if got := u2.ItemCompartmentIDs(); len(got) != 1 || got[0] != ids[1] {
		t.Fatalf("after delete: %v", got)
	}
	if _, err := u2.OpenItemCompartment(w.owner, ids[0]); !errors.Is(err, ErrCompartmentNotFound) {
		t.Fatalf("open deleted = %v", err)
	}
}

// golden-v3.fsv pins the item layout: an open-less vault with two compartments, one of
// them with a recipient, a rotation and a removed item. It shares the golden owner key.
// It is regenerated together with golden.fsv by `-run Golden -update`.
func generateGoldenV3(t *testing.T, w *world) {
	t.Helper()
	u := must(Create(w.params))
	mustNoErr(t, u.MigrateToV3(w.owner, 1797000000))
	for i, name := range []string{"Team", "Ops"} {
		c := must(u.CreateItemCompartment(w.owner, 1797000100+int64(i), name, "golden"))
		if i == 0 {
			k := must(crypto.GenerateCompartmentKeys())
			must(c.EnrolRecipient(1797000150, "alice", k.KEM.PublicKey().Bytes(), k.Sig.PublicKey().Bytes()))
		}
		var keys []ItemKey
		for _, field := range []string{"a", "b"} {
			k, _, err := c.WriteItem(1797000200, nil, []FieldOp{{Type: OpAdd, Name: Strings(field), Kind: Strings(KindNote), Value: Strings(name + field)}})
			mustNoErr(t, err)
			keys = append(keys, k)
		}
		if i == 0 {
			mustNoErr(t, c.Rotate(1797000250))
			for c.Remaining() > 0 {
				_, _, err := c.ResealBatch(1797000260, 63)
				mustNoErr(t, err)
			}
			mustNoErr(t, c.FinishResealing(1797000270))
			mustNoErr(t, c.RemoveItem(1797000280, keys[1]))
		}
		mustNoErr(t, u.StoreItemCompartment(w.owner, 1797000300, c))
	}
	must(0, os.WriteFile(filepath.Join("testdata", "golden-v3.fsv"), must(u.Vault.Marshal()), 0o644))
	generateGoldenV2(t, w)
}

func TestGoldenFormatV3(t *testing.T) {
	data := must(os.ReadFile(filepath.Join("testdata", "golden-v3.fsv")))
	v, err := Parse(data)
	if err != nil {
		t.Fatalf("golden v3 file no longer parses: %v", err)
	}
	if !bytes.Equal(must(v.Marshal()), data) {
		t.Fatal("golden v3 file is not reproduced byte for byte by Marshal")
	}
	if v.Version != 3 || len(v.Compartments) != 2 || len(v.PrivateRecords) != 0 {
		t.Fatalf("golden v3 layout changed: version %d, %d compartments", v.Version, len(v.Compartments))
	}
	kf := must(crypto.ParseKeyFile(must(os.ReadFile(filepath.Join("testdata", "owner.key")))))
	owner := must(crypto.OwnerKeysFromSeed(must(kf.Unprotect([]byte(goldenPassphrase)))))
	u := must(Open(v, owner))
	c := must(u.OpenItemCompartment(owner, u.ItemCompartmentIDs()[0]))
	if c.Name() != "Team" || c.Generation() != 2 || len(c.Items()) != 2 {
		t.Fatalf("golden v3 compartment: %q generation %d, %d items", c.Name(), c.Generation(), len(c.Items()))
	}
	deleted := 0
	for k := range c.Items() {
		if _, gone, err := c.ReadItem(k); err != nil {
			t.Fatalf("golden v3 read: %v", err)
		} else if gone {
			deleted++
		}
	}
	if deleted != 1 {
		t.Fatalf("golden v3 deleted items = %d", deleted)
	}
}

func TestItemLayoutRefusesOversizeFiles(t *testing.T) {
	t.Parallel()
	_, u, _ := layoutVault(t)
	v3 := must(u.Vault.Marshal())
	if _, err := Parse(append(v3, bytes.Repeat([]byte(" "), MaxV3FileSize)...)); err == nil {
		t.Error("a file over the version 3 limit was accepted")
	}
	v1 := must(Create(newWorld(t, 3, 5).params)).Vault
	data := must(v1.Marshal())
	if _, err := Parse(append(data, bytes.Repeat([]byte(" "), MaxFileSize)...)); err == nil {
		t.Error("a version 1 file over the limit was accepted")
	}
}
