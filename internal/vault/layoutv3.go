package vault

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

// The item layout of a version 3 vault file (docs/format.md 15.6 and 15.9): the
// root plus, per private compartment, its header and the latest event of each
// item, with the earlier events of an item included only in a backup with
// history.

// MaxV3FileSize bounds a version 3 vault file (docs/format.md 15.6).
const MaxV3FileSize = 512 << 20

// CompartmentFile is one compartment as stored in a vault file.
type CompartmentFile struct {
	Header *recordchain.Header `json:"header"`
	// Items are the latest events, sorted by item id.
	Items []*recordchain.ItemEvent `json:"items"`
	// History holds the earlier events of items, sorted by item id then seq. Either an
	// item has all of its earlier events here (seq 1 up to its latest) or none.
	History []*recordchain.ItemEvent `json:"history,omitempty"`
}

// BackupPart is one bounded part of a multipart item-layout backup.
type BackupPart struct {
	Format      string `json:"format"`
	Index       int    `json:"index"`
	Count       int    `json:"count"`
	Watermark   []byte `json:"watermark"`
	FirstDigest []byte `json:"first_digest"`
	Data        []byte `json:"data"`
}

// ExportBackup creates a latest-only backup or an owner-only backup with history.
// The returned snapshot is verified before it is returned.
func (u *Unlocked) ExportBackup(owner *crypto.OwnerKeys, withHistory bool) ([]byte, error) {
	if err := u.requireItemLayout(); err != nil {
		return nil, err
	}
	if err := u.checkOwner(owner); err != nil {
		return nil, err
	}
	data, err := u.Vault.Marshal()
	if err != nil {
		return nil, err
	}
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	v.Compartments = make([]CompartmentFile, 0, len(u.Vault.Compartments))
	for _, source := range u.Vault.Compartments {
		ctx, err := u.ownerContext(owner)
		if err != nil {
			return nil, err
		}
		c, err := OpenOwnedCompartment(ctx, &source)
		if err != nil {
			return nil, err
		}
		file, err := c.File(withHistory)
		if err != nil {
			return nil, err
		}
		v.Compartments = append(v.Compartments, *file)
	}
	slices.SortFunc(v.Compartments, func(a, b CompartmentFile) int {
		return bytes.Compare(a.Header.CompartmentID, b.Header.CompartmentID)
	})
	v.Compartments = slices.Clone(v.Compartments)
	out, err := v.Marshal()
	if err != nil {
		return nil, err
	}
	parsed, err := Parse(out)
	if err != nil {
		return nil, err
	}
	if _, err := Open(parsed, owner); err != nil {
		return nil, err
	}
	return out, nil
}

// ExportMultipart splits an export into bounded parts. The watermark and the
// first-part digest let receivers reject missing or substituted parts.
func (u *Unlocked) ExportMultipart(owner *crypto.OwnerKeys, withHistory bool, maxPartBytes int) ([]BackupPart, error) {
	if maxPartBytes <= 0 {
		return nil, fmt.Errorf("vault: invalid multipart size %d", maxPartBytes)
	}
	data, err := u.ExportBackup(owner, withHistory)
	if err != nil {
		return nil, err
	}
	count := (len(data) + maxPartBytes - 1) / maxPartBytes
	if count == 0 {
		count = 1
	}
	watermark := sha256.Sum256(data)
	firstEnd := min(maxPartBytes, len(data))
	first := sha256.Sum256(data[:firstEnd])
	parts := make([]BackupPart, 0, count)
	for i := 0; i < count; i++ {
		start := i * maxPartBytes
		end := min(start+maxPartBytes, len(data))
		parts = append(parts, BackupPart{
			Format: "foreversafe-backup-part", Index: i + 1, Count: count,
			Watermark: watermark[:], FirstDigest: first[:], Data: data[start:end],
		})
	}
	return parts, nil
}

// ImportMultipart verifies and reassembles bounded multipart backup parts.
func ImportMultipart(owner *crypto.OwnerKeys, now int64, parts []BackupPart) (*Unlocked, error) {
	if len(parts) == 0 {
		return nil, fmt.Errorf("%w: missing backup parts", ErrFormat)
	}
	count := parts[0].Count
	if count != len(parts) || count <= 0 {
		return nil, fmt.Errorf("%w: incomplete multipart backup", ErrFormat)
	}
	var data []byte
	for i, part := range parts {
		if part.Format != "foreversafe-backup-part" || part.Index != i+1 || part.Count != count {
			return nil, fmt.Errorf("%w: invalid or out-of-order backup part", ErrFormat)
		}
		if i == 0 {
			first := sha256.Sum256(part.Data)
			if !bytes.Equal(part.FirstDigest, first[:]) {
				return nil, fmt.Errorf("%w: mismatched first backup part", ErrFormat)
			}
		} else {
			if !bytes.Equal(part.Watermark, parts[0].Watermark) ||
				!bytes.Equal(part.FirstDigest, parts[0].FirstDigest) {
				return nil, fmt.Errorf("%w: mismatched backup part metadata", ErrFormat)
			}
		}
		data = append(data, part.Data...)
	}
	watermark := sha256.Sum256(data)
	if !bytes.Equal(parts[0].Watermark, watermark[:]) {
		return nil, fmt.Errorf("%w: mismatched multipart backup watermark", ErrFormat)
	}
	return ImportBackup(owner, now, data)
}

// ImportBackup imports a latest-only backup under a fresh vault and compartment
// identity. History is an archive and is intentionally not imported.
func ImportBackup(owner *crypto.OwnerKeys, now int64, data []byte) (*Unlocked, error) {
	v, err := Parse(data)
	if err != nil {
		return nil, err
	}
	if v.Version != Phase3Version || len(v.PrivateRecords) != 0 {
		return nil, fmt.Errorf("%w: backup is not in the item layout", ErrFormat)
	}
	for i := range v.Compartments {
		if len(v.Compartments[i].History) != 0 {
			return nil, fmt.Errorf("%w: backup history cannot be imported", ErrFormat)
		}
	}
	source, err := Open(v, owner)
	if err != nil {
		return nil, err
	}

	type importedCompartment struct {
		name, description string
		items             map[ItemKey]*ItemPlain
	}
	imported := make([]importedCompartment, 0, len(v.Compartments))
	for _, id := range source.ItemCompartmentIDs() {
		c, err := source.OpenItemCompartment(owner, id)
		if err != nil {
			return nil, err
		}
		items := make(map[ItemKey]*ItemPlain)
		for key := range c.Items() {
			plain, deleted, err := c.ReadItem(key)
			if err != nil {
				return nil, err
			}
			if !deleted {
				items[key] = plain
			}
		}
		imported = append(imported, importedCompartment{name: c.Name(), description: c.content.Description, items: items})
	}

	fresh, err := Create(CreateParams{Owner: owner, Threshold: 0, Now: now})
	if err != nil {
		return nil, err
	}
	if err := fresh.MigrateToV3(owner, now); err != nil {
		return nil, err
	}
	if err := fresh.MigrateToItemLayout(owner, now); err != nil {
		return nil, err
	}
	for _, id := range slices.Clone(fresh.ItemCompartmentIDs()) {
		if err := fresh.DeleteItemCompartment(owner, now, id); err != nil {
			return nil, err
		}
	}

	keys := make([]ItemKey, 0)
	for _, imp := range imported {
		c, err := fresh.CreateItemCompartment(owner, now, imp.name, imp.description)
		if err != nil {
			return nil, err
		}
		keys = keys[:0]
		for key := range imp.items {
			keys = append(keys, key)
		}
		slices.SortFunc(keys, func(a, b ItemKey) int {
			return bytes.Compare(a[:], b[:])
		})
		for _, key := range keys {
			if err := c.importItem(now, key, imp.items[key]); err != nil {
				return nil, err
			}
		}
		if err := fresh.StoreItemCompartment(owner, now, c); err != nil {
			return nil, err
		}
	}
	if _, err := Open(fresh.Vault, owner); err != nil {
		return nil, fmt.Errorf("vault: fresh import does not reopen: %w", err)
	}
	return fresh, nil
}

// MarshalJSON writes empty lists as [] rather than null.
func (f CompartmentFile) MarshalJSON() ([]byte, error) {
	type alias CompartmentFile
	if f.Items == nil {
		f.Items = []*recordchain.ItemEvent{}
	}
	return json.Marshal(alias(f))
}

// ID returns the compartment's UUID text.
func (f *CompartmentFile) ID() string { return recordchain.FormatUUID(f.Header.CompartmentID) }

func (f *CompartmentFile) clone() (*CompartmentFile, error) {
	data, err := json.Marshal(f)
	if err != nil {
		return nil, err
	}
	var out CompartmentFile
	if err := json.Unmarshal(data, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// validate checks structure: the header, every event, that all of them belong to
// this vault and compartment, canonical ordering, unique item ids, and that an
// item's history is complete and linked to its latest event.
func (f *CompartmentFile) validate(vaultID crypto.VaultID) error {
	bad := func(format string, a ...any) error {
		return fmt.Errorf("%w: compartment: %s", ErrFormat, fmt.Sprintf(format, a...))
	}
	if f.Header == nil {
		return bad("missing header")
	}
	if err := f.Header.Validate(); err != nil {
		return fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if !bytes.Equal(f.Header.VaultID, vaultID[:]) {
		return bad("header is for another vault")
	}
	latest := map[string]*recordchain.ItemEvent{}
	for i, e := range f.Items {
		if e == nil {
			return bad("item %d is null", i)
		}
		if err := e.Validate(); err != nil {
			return fmt.Errorf("%w: item %d: %v", ErrFormat, i, err)
		}
		if !bytes.Equal(e.VaultID, vaultID[:]) || !bytes.Equal(e.CompartmentID, f.Header.CompartmentID) {
			return bad("item %d belongs to another vault or compartment", i)
		}
		if i > 0 && bytes.Compare(f.Items[i-1].ItemID, e.ItemID) >= 0 {
			return bad("items are not sorted and unique by item id")
		}
		latest[string(e.ItemID)] = e
	}
	byItem := map[string][]*recordchain.ItemEvent{}
	var prev *recordchain.ItemEvent
	for i, e := range f.History {
		if e == nil {
			return bad("history event %d is null", i)
		}
		if err := e.Validate(); err != nil {
			return fmt.Errorf("%w: history event %d: %v", ErrFormat, i, err)
		}
		if !bytes.Equal(e.VaultID, vaultID[:]) || !bytes.Equal(e.CompartmentID, f.Header.CompartmentID) {
			return bad("history event %d belongs to another vault or compartment", i)
		}
		if prev != nil {
			if c := bytes.Compare(prev.ItemID, e.ItemID); c > 0 || (c == 0 && prev.Seq >= e.Seq) {
				return bad("history is not sorted by item id then seq")
			}
		}
		prev = e
		byItem[string(e.ItemID)] = append(byItem[string(e.ItemID)], e)
	}
	for id, events := range byItem {
		last, ok := latest[id]
		if !ok {
			return bad("history for an item that has no latest event")
		}
		chain := append(slices.Clone(events), last)
		for i, e := range chain {
			if e.Seq != uint64(i+1) {
				return bad("an item's history must be complete from seq 1")
			}
			if i > 0 {
				h := chain[i-1].Hash()
				if !bytes.Equal(e.Prev, h[:]) {
					return bad("an item's history does not link")
				}
			}
		}
	}
	return nil
}

// File returns the compartment as stored in a vault file. With withHistory it also
// includes every earlier event of every item (a backup with history).
func (c *OwnedCompartment) File(withHistory bool) (*CompartmentFile, error) {
	f := &CompartmentFile{Header: c.header}
	keys := make([]ItemKey, 0, len(c.items))
	for k := range c.items {
		keys = append(keys, k)
	}
	slices.SortFunc(keys, func(a, b ItemKey) int { return bytes.Compare(a[:], b[:]) })
	for _, k := range keys {
		hist := c.history[k]
		f.Items = append(f.Items, c.items[k])
		if withHistory && len(hist) > 1 && hist[0].Seq == 1 {
			f.History = append(f.History, hist[:len(hist)-1]...)
		}
	}
	return f.clone()
}

// OpenOwnedCompartment reopens a stored compartment as its owner: it verifies the
// header against the owner key history, recovers the DEK from the owner wrap and
// every earlier DEK from the ladder, opens the sealed content, and verifies each
// item (its whole history if the file has one, otherwise its head against the
// cutover lists).
func OpenOwnedCompartment(ctx OwnerContext, file *CompartmentFile) (*OwnedCompartment, error) {
	if ctx.Owner == nil || len(ctx.Secret) != crypto.SecretSize {
		return nil, ErrWrongOwner
	}
	f, err := file.clone()
	if err != nil {
		return nil, err
	}
	if err := f.validate(ctx.VaultID); err != nil {
		return nil, err
	}
	h := f.Header
	auth, err := h.Authority(ctx.owners(), ctx.Epoch)
	if err != nil {
		return nil, err
	}
	_, id := h.IDs()
	dek, err := crypto.UnwrapHeaderOwner(ctx.Secret, ctx.VaultID, id, h.PolicyGeneration, h.OwnerWrap.Nonce, h.OwnerWrap.Ciphertext)
	if err != nil {
		return nil, err
	}
	deks, err := crypto.LadderDEKs(dek, h.PolicyGeneration, h.Ladder, ctx.VaultID, id)
	if err != nil {
		return nil, err
	}
	plain, err := crypto.OpenHeaderContent(dek, ctx.VaultID, id, h.PolicyGeneration, h.Content.Nonce, h.Content.Ciphertext)
	if err != nil {
		return nil, err
	}
	content, err := recordchain.ParseHeaderContent(plain)
	if err != nil {
		return nil, err
	}
	if err := h.CheckCutovers(auth, content.Cutovers); err != nil {
		return nil, err
	}
	policy := &PrivatePolicy{Keys: []PrivatePolicyKey{}}
	if err := strictjson.Unmarshal(content.Policy, policy); err != nil {
		return nil, fmt.Errorf("%w: policy statement: %v", ErrFormat, err)
	}
	if err := validateItemPolicyStatement(ctx.VaultID, h, policy, ctx.owners()); err != nil {
		return nil, err
	}
	c := &OwnedCompartment{
		ctx: ctx, id: id, header: h, content: content, policy: policy, deks: deks,
		items: map[ItemKey]*recordchain.ItemEvent{}, history: map[ItemKey][]*recordchain.ItemEvent{},
	}
	for _, e := range f.Items {
		var k ItemKey
		copy(k[:], e.ItemID)
		c.items[k] = e
		c.history[k] = []*recordchain.ItemEvent{e}
	}
	for _, e := range f.History {
		var k ItemKey
		copy(k[:], e.ItemID)
		c.history[k] = append(c.history[k][:len(c.history[k])-1], e, c.items[k])
	}
	for k := range c.items {
		if _, _, err := c.ReadItem(k); err != nil {
			return nil, fmt.Errorf("item %x: %w", k[:4], err)
		}
	}
	return c, nil
}

// ownerContext builds the owner context of an unlocked vault.
func (u *Unlocked) ownerContext(owner *crypto.OwnerKeys) (OwnerContext, error) {
	if err := u.checkOwner(owner); err != nil {
		return OwnerContext{}, err
	}
	history, err := u.Vault.ownerSigningHistory()
	if err != nil {
		return OwnerContext{}, err
	}
	return OwnerContext{VaultID: u.Vault.ID(), Secret: u.Secret, Owner: owner, Epoch: uint32(len(history) - 1), History: ownerKeys(history)}, nil
}

// ownerKeys numbers the owner signing keys by epoch, in the order the audit chain introduced them.
func ownerKeys(history [][]byte) []recordchain.OwnerKey {
	out := make([]recordchain.OwnerKey, len(history))
	for i, k := range history {
		out[i] = recordchain.OwnerKey{Epoch: uint32(i), SigPublic: k}
	}
	return out
}

func (u *Unlocked) requireItemLayout() error {
	if u.Vault.Version != Phase3Version || !u.Contents.IsCompartmentContent() {
		return fmt.Errorf("%w: migrate the vault to format 3 first", ErrFormat)
	}
	if len(u.Vault.PrivateRecords) != 0 {
		return fmt.Errorf("%w: this vault still has draft private records; migrate them first", ErrFormat)
	}
	return nil
}

func (v *Vault) compartmentFile(id string) (int, bool) {
	for i := range v.Compartments {
		if v.Compartments[i].ID() == id {
			return i, true
		}
	}
	return 0, false
}

// ItemCompartmentIDs lists the item-layout compartments of the vault.
func (u *Unlocked) ItemCompartmentIDs() []string {
	ids := make([]string, len(u.Vault.Compartments))
	for i := range u.Vault.Compartments {
		ids[i] = u.Vault.Compartments[i].ID()
	}
	return ids
}

// OpenItemCompartment reopens one compartment of the vault as its owner.
func (u *Unlocked) OpenItemCompartment(owner *crypto.OwnerKeys, id string) (*OwnedCompartment, error) {
	ctx, err := u.ownerContext(owner)
	if err != nil {
		return nil, err
	}
	i, ok := u.Vault.compartmentFile(id)
	if !ok {
		return nil, ErrCompartmentNotFound
	}
	return OpenOwnedCompartment(ctx, &u.Vault.Compartments[i])
}

// CreateItemCompartment creates a private compartment in the item layout and
// records it in the root manifest. Item edits afterwards do not touch the root.
func (u *Unlocked) CreateItemCompartment(owner *crypto.OwnerKeys, now int64, name, description string) (*OwnedCompartment, error) {
	if err := u.requireItemLayout(); err != nil {
		return nil, err
	}
	ctx, err := u.ownerContext(owner)
	if err != nil {
		return nil, err
	}
	c, err := CreateOwnedCompartment(ctx, now, name, description)
	if err != nil {
		return nil, err
	}
	file, err := c.File(false)
	if err != nil {
		return nil, err
	}
	id := file.ID()
	err = u.update(owner, now, EventCompartmentCreated, func(ct *Contents) (func(*Vault), []byte, error) {
		ct.Manifest = append(slices.Clone(ct.Manifest), ManifestEntry{CompartmentID: id, PolicyGeneration: c.Generation()})
		return func(v *Vault) { v.Compartments = append(slices.Clone(v.Compartments), *file) }, crypto.Enc([]byte(id)), nil
	})
	if err != nil {
		return nil, err
	}
	return c, nil
}

// FullOwnerCompromiseRotation replaces the vault secret and owner keys and
// rotates every compartment DEK as one staged vault operation.
func (u *Unlocked) FullOwnerCompromiseRotation(oldOwner, newOwner *crypto.OwnerKeys, now int64, threshold int, removedNames []string) error {
	if oldOwner == nil || newOwner == nil {
		return ErrWrongOwner
	}
	if err := u.checkOwner(oldOwner); err != nil {
		return err
	}
	if string(oldOwner.Sig.PublicKey().Bytes()) == string(newOwner.Sig.PublicKey().Bytes()) &&
		string(oldOwner.KEM.PublicKey().Bytes()) == string(newOwner.KEM.PublicKey().Bytes()) {
		return ErrNothingToReplace
	}

	oldVault, err := u.Vault.Marshal()
	if err != nil {
		return err
	}
	oldSecret := append([]byte(nil), u.Secret...)
	oldContents := u.Contents.clone()
	committed := false
	defer func() {
		if committed {
			return
		}
		clear(u.Secret)
		v, parseErr := Parse(oldVault)
		if parseErr == nil {
			u.Vault = v
			u.Secret = oldSecret
			u.Contents = oldContents.clone()
		}
	}()

	rotated := make([]*OwnedCompartment, 0, len(u.Vault.Compartments))
	for _, id := range u.ItemCompartmentIDs() {
		c, err := u.OpenItemCompartment(oldOwner, id)
		if err != nil {
			return err
		}
		rotated = append(rotated, c)
	}

	if err := u.Rotate(oldOwner, now, threshold, removedNames); err != nil {
		return err
	}
	if err := u.ReplaceOwner(newOwner, now); err != nil {
		return err
	}
	newContext, err := u.ownerContext(newOwner)
	if err != nil {
		return err
	}
	for _, c := range rotated {
		if err := c.AdoptOwnerEpoch(newContext, now); err != nil {
			return err
		}
		if err := c.Rotate(now); err != nil {
			return err
		}
		for c.Remaining() != 0 {
			before := c.Remaining()
			if _, remaining, err := c.ResealBatch(now, MaxResealBatch); err != nil {
				return err
			} else if remaining >= before {
				return errors.New("vault: full compromise rotation made no reseal progress")
			}
		}
		if err := c.FinishResealing(now); err != nil {
			return err
		}
		if err := u.StoreItemCompartment(newOwner, now, c); err != nil {
			return err
		}
	}
	committed = true
	return nil
}

// StoreItemCompartment writes an existing compartment back into the vault file. Item
// edits and enrolments change only the compartment; a change of policy generation (a
// rotation) also updates the manifest in the root, as one signed content update. Only
// the latest event of each item is stored.
func (u *Unlocked) StoreItemCompartment(owner *crypto.OwnerKeys, now int64, c *OwnedCompartment) error {
	if err := u.requireItemLayout(); err != nil {
		return err
	}
	if err := u.checkOwner(owner); err != nil {
		return err
	}
	file, err := c.File(false)
	if err != nil {
		return err
	}
	id := file.ID()
	index, ok := u.Vault.compartmentFile(id)
	if !ok {
		return ErrCompartmentNotFound
	}
	replace := func(v *Vault) {
		v.Compartments = slices.Clone(v.Compartments)
		v.Compartments[index] = *file
	}
	var generation uint32
	for _, m := range u.Contents.Manifest {
		if m.CompartmentID == id {
			generation = m.PolicyGeneration
		}
	}
	if generation == c.Generation() {
		nv := *u.Vault
		replace(&nv)
		if _, err := nv.Verify(u.Secret); err != nil {
			return fmt.Errorf("vault: refusing to store a compartment that does not verify: %w", err)
		}
		u.Vault = &nv
		return nil
	}
	return u.update(owner, now, EventContentUpdated, func(ct *Contents) (func(*Vault), []byte, error) {
		ct.Manifest = slices.Clone(ct.Manifest)
		for i := range ct.Manifest {
			if ct.Manifest[i].CompartmentID == id {
				ct.Manifest[i].PolicyGeneration = c.Generation()
			}
		}
		return replace, nil, nil
	})
}

// DeleteItemCompartment removes a compartment and its manifest entry as one signed event.
func (u *Unlocked) DeleteItemCompartment(owner *crypto.OwnerKeys, now int64, id string) error {
	if err := u.requireItemLayout(); err != nil {
		return err
	}
	index, ok := u.Vault.compartmentFile(id)
	if !ok {
		return ErrCompartmentNotFound
	}
	return u.update(owner, now, EventCompartmentDeleted, func(ct *Contents) (func(*Vault), []byte, error) {
		ct.Manifest = slices.DeleteFunc(slices.Clone(ct.Manifest), func(m ManifestEntry) bool { return m.CompartmentID == id })
		return func(v *Vault) {
			v.Compartments = slices.Delete(slices.Clone(v.Compartments), index, index+1)
		}, crypto.Enc([]byte(id)), nil
	})
}

var errDuplicateCompartment = errors.New("duplicate compartment")
