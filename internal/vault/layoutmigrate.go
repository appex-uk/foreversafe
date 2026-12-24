package vault

import (
	"bytes"
	"errors"
	"fmt"
	"slices"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

// Migration of v1, v2 and draft v3 vaults to the item layout (docs/format.md 15.6).

// migrationFault lets a test fail the migration at a named stage.
var migrationFault func(stage string) error

func migrationStage(stage string) error {
	if migrationFault != nil {
		return migrationFault(stage)
	}
	return nil
}

// IsItemLayout reports whether the vault is already in the item layout.
func (u *Unlocked) IsItemLayout() bool {
	return u.Vault.Version == Phase3Version && len(u.Vault.PrivateRecords) == 0 && u.Contents.IsCompartmentContent()
}

// importItem writes an existing item as its first event, keeping its id and its
// created and modified times.
func (c *OwnedCompartment) importItem(now int64, key ItemKey, plain *ItemPlain) error {
	if c.items[key] != nil {
		return fmt.Errorf("%w: duplicate item id", ErrFormat)
	}
	gen := c.header.PolicyGeneration
	dek, err := crypto.DEKFor(c.deks, gen)
	if err != nil {
		return err
	}
	opID, err := NewOpID()
	if err != nil {
		return err
	}
	e, err := BuildItemEvent(ItemWrite{
		VaultID: c.ctx.VaultID, CompartmentID: c.id, Item: key, Seq: 1, Kind: recordchain.KindPut, Plain: plain,
		Generation: gen, DEK: dek, OpIDs: [][]byte{opID}, Time: now, Signer: OwnerSigner(c.ctx.Owner, c.ctx.Epoch),
	})
	if err != nil {
		return err
	}
	auth, err := c.Authority()
	if err != nil {
		return err
	}
	if err := recordchain.CheckItemWrite(auth, nil, e); err != nil {
		return err
	}
	c.items[key] = e
	c.history[key] = []*recordchain.ItemEvent{e}
	return nil
}

// recordToCompartment converts a private record, opened as its owner, into a
// compartment of the item layout: the same id, the same recipient indices and
// fingerprints, the same retired slots, the same items, and the old chain kept as
// legacy_chain. Recipients keep their access with the keys they already hold; the DEK
// is new, so revoked recipients gain nothing.
func recordToCompartment(ctx OwnerContext, r *PrivateRecord, old *Compartment, now int64) (*OwnedCompartment, error) {
	id, err := compartmentIDBytes(r.CompartmentID)
	if err != nil {
		return nil, err
	}
	c, err := createOwnedCompartment(ctx, id, now, old.Name, old.Description)
	if err != nil {
		return nil, err
	}
	names := map[uint32]string{}
	if old.Policy != nil {
		for _, k := range old.Policy.Keys {
			names[k.Index] = k.Name
		}
	}
	slots := slices.Concat(r.Slots, r.RetiredSlots)
	slices.SortFunc(slots, func(a, b CompartmentSlot) int { return int(int64(a.Index) - int64(b.Index)) })
	for _, s := range slots {
		name := names[s.Index]
		if !validEnrolmentName(name) || c.keyNameTaken(name) {
			name = fmt.Sprintf("slot-%d", s.Index)
		}
		index, err := c.enrolRecipientAt(now, name, s.KEMPublic, s.SigPublic, s.Index)
		if err != nil {
			return nil, fmt.Errorf("slot %d: %w", s.Index, err)
		}
		if index != s.Index || !bytes.Equal(c.header.Slots[len(c.header.Slots)-1].Fingerprint, s.Fingerprint) {
			return nil, fmt.Errorf("%w: slot %d does not match its fingerprint", ErrFormat, s.Index)
		}
	}
	retired := slices.Clone(r.RetiredSlots)
	slices.SortFunc(retired, func(a, b CompartmentSlot) int {
		if a.RetiredAt != b.RetiredAt {
			return int(int64(a.RetiredAt) - int64(b.RetiredAt))
		}
		return int(int64(a.Index) - int64(b.Index))
	})
	for _, s := range retired {
		if err := c.RevokeRecipient(now, s.Index); err != nil {
			return nil, fmt.Errorf("retiring slot %d: %w", s.Index, err)
		}
	}
	for _, item := range old.Items {
		key, err := compartmentIDBytes(item.ID)
		if err != nil {
			return nil, err
		}
		plain := &ItemPlain{Version: "3", Name: item.Name, Kind: item.Kind, MIME: item.MIME, Value: item.Value,
			Created: item.Created, Modified: item.Modified}
		if err := c.importItem(now, ItemKey(key), plain); err != nil {
			return nil, fmt.Errorf("item %s: %w", item.ID, err)
		}
	}
	legacy := r.Audit
	if len(legacy) > recordchain.MaxHeaderEvents {
		// Under v3 the old chain authenticates nothing; keep the newest events within the bound.
		legacy = legacy[len(legacy)-recordchain.MaxHeaderEvents:]
	}
	c.header.LegacyChain = slices.Clone(legacy)
	return c, nil
}

// checkMigrated reads the new compartment back and compares it with the record it
// replaces, so a migration that lost anything is refused before it is committed.
func checkMigrated(ctx OwnerContext, file *CompartmentFile, r *PrivateRecord, old *Compartment) error {
	c, err := OpenOwnedCompartment(ctx, file)
	if err != nil {
		return fmt.Errorf("reopening the migrated compartment: %w", err)
	}
	h := c.Header()
	if c.Name() != old.Name || len(h.Slots) != len(r.Slots) || len(h.RetiredSlots) != len(r.RetiredSlots) || len(c.Items()) != len(old.Items) {
		return fmt.Errorf("%w: the migrated compartment %s differs from its record", ErrInconsistent, r.CompartmentID)
	}
	for i, s := range h.Slots {
		if s.Index != r.Slots[i].Index || !bytes.Equal(s.Fingerprint, r.Slots[i].Fingerprint) {
			return fmt.Errorf("%w: a recipient of %s changed", ErrInconsistent, r.CompartmentID)
		}
	}
	for _, item := range old.Items {
		key, err := compartmentIDBytes(item.ID)
		if err != nil {
			return err
		}
		plain, deleted, err := c.ReadItem(ItemKey(key))
		if err != nil || deleted || plain.Name != item.Name || plain.Kind != item.Kind || plain.MIME != item.MIME ||
			plain.Value != item.Value || plain.Created != item.Created || plain.Modified != item.Modified {
			return fmt.Errorf("%w: item %s of %s changed", ErrInconsistent, item.ID, r.CompartmentID)
		}
	}
	return nil
}

// MigrateToItemLayout upgrades a vault of any earlier format to the item layout after
// the owner has unlocked it: flat v1 content becomes the personal compartment, and each
// private record becomes a header and one item event per item. Open compartments stay
// in the root. The work is staged on a copy and replaces the vault only when the whole
// result verifies, so a wrong owner or a failure at any step leaves it unchanged, and
// repeating a completed migration does nothing.
func (u *Unlocked) MigrateToItemLayout(owner *crypto.OwnerKeys, now int64) error {
	if err := u.checkOwner(owner); err != nil {
		return err
	}
	if now < 0 {
		return errors.New("vault: negative time")
	}
	if u.IsItemLayout() {
		return nil
	}
	v := *u.Vault
	v.PrivateRecords = make([]PrivateRecord, len(u.Vault.PrivateRecords))
	for i := range u.Vault.PrivateRecords {
		v.PrivateRecords[i] = *clonePrivateRecord(&u.Vault.PrivateRecords[i])
	}
	v.Compartments = slices.Clone(u.Vault.Compartments)
	staged := &Unlocked{Vault: &v, Secret: u.Secret, Contents: u.Contents.clone()}

	if err := migrationStage("content"); err != nil {
		return err
	}
	if err := staged.MigrateCompartments(owner, now); err != nil {
		return err
	}
	ctx, err := staged.ownerContext(owner)
	if err != nil {
		return err
	}
	seen := map[string]bool{}
	files := make([]CompartmentFile, 0, len(v.PrivateRecords))
	migrated := map[string]bool{}
	manifest := make([]ManifestEntry, 0, len(v.PrivateRecords))
	for i := range v.PrivateRecords {
		record := &v.PrivateRecords[i]
		if seen[record.CompartmentID] {
			return fmt.Errorf("%w: duplicate private record %s", ErrFormat, record.CompartmentID)
		}
		seen[record.CompartmentID] = true
		if err := migrationStage(fmt.Sprintf("open:%d", i)); err != nil {
			return err
		}
		old, err := staged.OpenPrivateCompartmentOwner(owner, record)
		if err != nil {
			return fmt.Errorf("opening private record %s: %w", record.CompartmentID, err)
		}
		if err := migrationStage(fmt.Sprintf("build:%d", i)); err != nil {
			return err
		}
		c, err := recordToCompartment(ctx, record, old, now)
		if err != nil {
			return fmt.Errorf("migrating private record %s: %w", record.CompartmentID, err)
		}
		file, err := c.File(false)
		if err != nil {
			return err
		}
		if err := checkMigrated(ctx, file, record, old); err != nil {
			return err
		}
		files = append(files, *file)
		migrated[record.CompartmentID] = true
		manifest = append(manifest, ManifestEntry{CompartmentID: record.CompartmentID, PolicyGeneration: c.Generation()})
	}
	slices.SortFunc(files, func(a, b CompartmentFile) int { return bytes.Compare(a.Header.CompartmentID, b.Header.CompartmentID) })
	if err := migrationStage("commit"); err != nil {
		return err
	}
	err = staged.update(owner, now, EventFormatMigrated, func(c *Contents) (func(*Vault), []byte, error) {
		c.Manifest = manifest
		// A private compartment's name now lives in its header, not in the root.
		c.Compartments = slices.DeleteFunc(slices.Clone(c.Compartments), func(k Compartment) bool { return migrated[k.ID] })
		return func(nv *Vault) {
			nv.Version, nv.PrivateRecords, nv.Compartments = Phase3Version, nil, files
		}, nil, nil
	})
	if err != nil {
		return err
	}
	if err := migrationStage("reopen"); err != nil {
		return err
	}
	if _, err := OpenWithSecret(staged.Vault, u.Secret); err != nil {
		return fmt.Errorf("vault: the migrated vault does not reopen: %w", err)
	}
	u.Vault, u.Contents = staged.Vault, staged.Contents
	return nil
}
