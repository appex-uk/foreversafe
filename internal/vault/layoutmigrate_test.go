package vault

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
)

const (
	legacyIDA   = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"
	legacyIDB   = "cccccccc-cccc-4ccc-8ccc-cccccccccccc"
	legacyItem1 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb1"
	legacyItem2 = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2"
)

// legacyFixture is a vault in an earlier format: record A has three recipients of
// whom the first was revoked, B has no active recipient, and the open compartment holds an item.
type legacyFixture struct {
	w                    *world
	u                    *Unlocked
	revoked, kept, extra *crypto.CompartmentKeys
}

// newLegacyFixture builds a vault of the given format: 1 (flat content, no records),
// 2 (open compartments and private records) or 3 (the draft, with signed policies).
func newLegacyFixture(t *testing.T, format int) *legacyFixture {
	t.Helper()
	w, u := newUnlocked(t)
	return buildLegacy(t, w, u, format)
}

// buildLegacy turns a fresh vault into the legacy fixture of a format.
func buildLegacy(t *testing.T, w *world, u *Unlocked, format int) *legacyFixture {
	t.Helper()
	f := &legacyFixture{w: w, u: u}
	_, err := u.PutItem(w.owner, 5, ItemInput{Kind: KindPassword, Name: "open-item", Value: []byte("open-value")}, false)
	mustNoErr(t, err)
	if format == 1 {
		mustNoErr(t, u.update(w.owner, 6, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
			c.Version, c.Compartments, c.AuditDetails = "", nil, nil
			return nil, nil, nil
		}))
		return f
	}
	f.revoked, f.kept, f.extra = must(crypto.GenerateCompartmentKeys()), must(crypto.GenerateCompartmentKeys()), must(crypto.GenerateCompartmentKeys())
	a := must(u.SealPrivateCompartment(w.owner, 10, Compartment{ID: legacyIDA, Name: "private", Description: "confidential", Created: 10,
		Items: []Item{
			{ID: legacyItem1, Kind: KindPassword, Name: "token", Value: "secret", Created: 10, Modified: 12},
			{ID: legacyItem2, Kind: KindDocument, Name: "doc", Value: "AQID", MIME: "application/pdf", Created: 11, Modified: 11},
		}}))
	b := must(u.SealPrivateCompartment(w.owner, 10, Compartment{ID: legacyIDB, Name: "empty", Created: 10, Items: []Item{}}))
	dekA, dekB := must(u.OpenPrivateCompartmentOwnerDEK(w.owner, a)), must(u.OpenPrivateCompartmentOwnerDEK(w.owner, b))
	mustNoErr(t, u.AddPrivateRecipient(a, f.revoked, 1, dekA))
	mustNoErr(t, u.AddPrivateRecipient(a, f.kept, 2, dekA))
	mustNoErr(t, u.AddPrivateRecipient(a, f.extra, 3, dekA))
	mustNoErr(t, u.AddPrivateRecipient(b, f.revoked, 1, dekB))
	u.Vault.PrivateRecords = []PrivateRecord{*a, *b}
	// As CreatePrivateCompartment does, list both in the root's compartment metadata.
	mustNoErr(t, u.update(w.owner, 10, EventContentUpdated, func(c *Contents) (func(*Vault), []byte, error) {
		c.Compartments = append(c.Compartments,
			Compartment{ID: legacyIDA, Name: "private", Created: 10, Items: []Item{}},
			Compartment{ID: legacyIDB, Name: "empty", Created: 10, Items: []Item{}})
		return nil, nil, nil
	}))
	if format == 2 {
		// The draft's own migration cannot carry a slot retired before it, so only format 2 has them.
		mustNoErr(t, u.RevokePrivateRecipient(w.owner, 11, legacyIDA, 1, a.PolicyGeneration))
		mustNoErr(t, u.RevokePrivateRecipient(w.owner, 11, legacyIDB, 1, b.PolicyGeneration))
	}
	if format == 3 {
		mustNoErr(t, u.MigrateToV3(w.owner, 13))
	} else {
		mustNoErr(t, u.MigrateToV2(w.owner, 13))
	}
	return f
}

func snapshot(t *testing.T, u *Unlocked) ([]byte, []byte) {
	t.Helper()
	data, err := u.Vault.Marshal()
	mustNoErr(t, err)
	plain, err := u.Contents.marshal()
	mustNoErr(t, err)
	return data, plain
}

func TestMigrateToItemLayout(t *testing.T) {
	t.Parallel()
	for _, format := range []int{1, 2, 3} {
		t.Run(fmt.Sprint("from format ", format), func(t *testing.T) {
			t.Parallel()
			f := newLegacyFixture(t, format)
			w, u := f.w, f.u
			mustNoErr(t, u.MigrateToItemLayout(w.owner, 100))
			if !u.IsItemLayout() || u.Vault.Version != Phase3Version || len(u.Vault.PrivateRecords) != 0 {
				t.Fatalf("not migrated: version %d", u.Vault.Version)
			}
			head := len(u.Vault.Audit)
			u2, err := reopenLayout(t, w, u)
			mustNoErr(t, err)

			open, ok := u2.Contents.Find("open-item")
			if !ok || open.Value != "open-value" {
				t.Fatalf("open content lost: %+v %v", open, ok)
			}
			if format == 1 {
				if len(u2.ItemCompartmentIDs()) != 0 || len(u2.Contents.Manifest) != 0 {
					t.Fatal("a flat vault gained compartments")
				}
				return
			}
			if got := u2.ItemCompartmentIDs(); len(got) != 2 || got[0] != legacyIDA || got[1] != legacyIDB {
				t.Fatalf("compartments = %v", got)
			}
			for _, comp := range u2.Contents.Compartments {
				if comp.ID == legacyIDA || comp.ID == legacyIDB {
					t.Fatal("a private compartment is still listed in the root")
				}
			}
			a := must(u2.OpenItemCompartment(w.owner, legacyIDA))
			retired := format == 2
			wantGen, firstActive := uint32(1), uint32(1)
			if retired {
				wantGen, firstActive = 2, 2
			}
			if a.Name() != "private" || a.Generation() != wantGen {
				t.Fatalf("A: %q generation %d", a.Name(), a.Generation())
			}
			if len(u2.Contents.Manifest) != 2 || u2.Contents.Manifest[0].PolicyGeneration != wantGen {
				t.Fatalf("manifest %+v", u2.Contents.Manifest)
			}
			h := a.Header()
			if retired {
				if len(h.RetiredSlots) != 1 || h.RetiredSlots[0].Index != 1 || len(h.Slots) != 2 {
					t.Fatalf("A slots %+v retired %+v", h.Slots, h.RetiredSlots)
				}
			} else if len(h.RetiredSlots) != 0 || len(h.Slots) != 3 {
				t.Fatalf("A slots %+v retired %+v", h.Slots, h.RetiredSlots)
			}
			if h.Slots[0].Index != firstActive || h.Slots[len(h.Slots)-1].Index != 3 {
				t.Fatalf("A slot indices changed: %+v", h.Slots)
			}
			if len(h.LegacyChain) == 0 {
				t.Fatal("the old chain was not kept")
			}
			want := map[string]ItemPlain{
				legacyItem1: {Name: "token", Kind: KindPassword, Value: "secret", Created: 10, Modified: 12},
				legacyItem2: {Name: "doc", Kind: KindDocument, MIME: "application/pdf", Value: "AQID", Created: 11, Modified: 11},
			}
			for id, w := range want {
				k := must(compartmentIDBytes(id))
				got, deleted, err := a.ReadItem(ItemKey(k))
				if err != nil || deleted || got.Name != w.Name || got.Kind != w.Kind || got.MIME != w.MIME || got.Value != w.Value ||
					got.Created != w.Created || got.Modified != w.Modified {
					t.Fatalf("item %s: %+v %v %v", id, got, deleted, err)
				}
			}
			b := must(u2.OpenItemCompartment(w.owner, legacyIDB))
			if (retired && (len(b.Header().Slots) != 0 || len(b.Header().RetiredSlots) != 1)) || len(b.Items()) != 0 {
				t.Fatalf("B: %+v", b.Header())
			}

			// Recipients keep access with the keys they hold; the revoked one does not gain it.
			ctx := must(u2.ownerContext(w.owner))
			open2 := func(keys *crypto.CompartmentKeys) error {
				_, err := OpenScopedItems(OpenScopedParams{VaultID: ctx.VaultID, Keys: keys, Header: a.Header(), Owners: ctx.owners()})
				return err
			}
			if err := open2(f.kept); err != nil {
				t.Errorf("a kept recipient lost access: %v", err)
			}
			if err := open2(f.extra); err != nil {
				t.Errorf("a kept recipient lost access: %v", err)
			}
			if err := open2(f.revoked); retired && err == nil {
				t.Error("a revoked recipient has access")
			}

			// Repeating the migration changes nothing.
			mustNoErr(t, u2.MigrateToItemLayout(w.owner, 200))
			if len(u2.Vault.Audit) != head {
				t.Fatal("a second migration appended events")
			}
		})
	}
}

func TestMigrateToItemLayoutFailuresLeaveTheVaultUnchanged(t *testing.T) {
	t.Run("wrong owner", func(t *testing.T) {
		t.Parallel()
		f := newLegacyFixture(t, 3)
		data, plain := snapshot(t, f.u)
		if err := f.u.MigrateToItemLayout(must(crypto.GenerateOwnerKeys()), 100); !errors.Is(err, ErrWrongOwner) {
			t.Fatalf("err = %v", err)
		}
		if d, p := snapshot(t, f.u); !bytes.Equal(d, data) || !bytes.Equal(p, plain) {
			t.Fatal("a refused migration changed the vault")
		}
	})
	// The fault hook is global, so these run one after another.
	for _, format := range []int{1, 3} {
		stages := []string{"content", "commit", "reopen"}
		if format == 3 {
			stages = append(stages, "open:0", "build:0", "open:1", "build:1")
		}
		for _, stage := range stages {
			t.Run(fmt.Sprintf("format %d fails at %s", format, stage), func(t *testing.T) {
				f := newLegacyFixture(t, format)
				data, plain := snapshot(t, f.u)
				boom := errors.New("injected")
				migrationFault = func(s string) error {
					if s == stage {
						return boom
					}
					return nil
				}
				err := f.u.MigrateToItemLayout(f.w.owner, 100)
				migrationFault = nil
				if !errors.Is(err, boom) {
					t.Fatalf("err = %v", err)
				}
				if d, p := snapshot(t, f.u); !bytes.Equal(d, data) || !bytes.Equal(p, plain) {
					t.Fatal("a failed migration changed the vault")
				}
				mustNoErr(t, f.u.MigrateToItemLayout(f.w.owner, 101))
				if !f.u.IsItemLayout() {
					t.Fatal("the retry did not migrate")
				}
			})
		}
	}
}

func TestMigrateToItemLayoutRefusesDuplicateRecords(t *testing.T) {
	t.Parallel()
	f := newLegacyFixture(t, 2)
	dup := f.u.Vault.PrivateRecords[0]
	f.u.Vault.PrivateRecords = append(f.u.Vault.PrivateRecords, dup)
	data, plain := snapshot(t, f.u)
	if err := f.u.MigrateToItemLayout(f.w.owner, 100); err == nil {
		t.Fatal("a duplicate record migrated")
	}
	if d, p := snapshot(t, f.u); !bytes.Equal(d, data) || !bytes.Equal(p, plain) {
		t.Fatal("a refused migration changed the vault")
	}
}

// golden-v2.fsv pins a version 2 file with two private records, one of them with a retired
// slot, as the earlier release wrote it. It is regenerated with golden.fsv.
func generateGoldenV2(t *testing.T, w *world) {
	t.Helper()
	f := buildLegacy(t, w, must(Create(w.params)), 2)
	must(0, os.WriteFile(filepath.Join("testdata", "golden-v2.fsv"), must(f.u.Vault.Marshal()), 0o644))
}

func TestGoldenFormatV2Migrates(t *testing.T) {
	data := must(os.ReadFile(filepath.Join("testdata", "golden-v2.fsv")))
	v, err := Parse(data)
	if err != nil {
		t.Fatalf("golden v2 file no longer parses: %v", err)
	}
	if !bytes.Equal(must(v.Marshal()), data) {
		t.Fatal("golden v2 file is not reproduced byte for byte by Marshal")
	}
	if v.Version != 2 || len(v.PrivateRecords) != 2 || len(v.Compartments) != 0 {
		t.Fatalf("golden v2 layout changed: version %d, %d records", v.Version, len(v.PrivateRecords))
	}
	kf := must(crypto.ParseKeyFile(must(os.ReadFile(filepath.Join("testdata", "owner.key")))))
	owner := must(crypto.OwnerKeysFromSeed(must(kf.Unprotect([]byte(goldenPassphrase)))))
	u := must(Open(v, owner))
	mustNoErr(t, u.MigrateToItemLayout(owner, 1797100000))
	u = must(Open(must(Parse(must(u.Vault.Marshal()))), owner))
	a := must(u.OpenItemCompartment(owner, legacyIDA))
	if a.Name() != "private" || len(a.Items()) != 2 || len(a.Header().RetiredSlots) != 1 || len(a.Header().LegacyChain) == 0 {
		t.Fatalf("golden v2 migration: %q, %d items, %+v", a.Name(), len(a.Items()), a.Header().RetiredSlots)
	}
}
