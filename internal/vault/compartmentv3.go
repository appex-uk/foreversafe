package vault

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

// MaxResealBatch is the most items one commit may reseal (docs/hosted-api.md 5:
// 64 entries per commit, one of them the header).
const MaxResealBatch = 63

// Failures from owner compartment operations.
var (
	ErrTooManyCutovers = errors.New("vault: four cutover lists are already retained; finish resealing before another rotation")
	ErrBadKeyName      = errors.New("vault: invalid or duplicate key name")
)

// EventSigner signs item events: the owner, or a compartment recipient.
type EventSigner struct {
	Key         *mldsa.PrivateKey
	Fingerprint []byte
	Owner       bool
	OwnerEpoch  uint32
}

// OwnerSigner signs as the owner of the given epoch.
func OwnerSigner(owner *crypto.OwnerKeys, epoch uint32) EventSigner {
	fp := privateOwnerFingerprint(owner.Sig.PublicKey().Bytes())
	return EventSigner{Key: owner.Sig, Fingerprint: fp[:], Owner: true, OwnerEpoch: epoch}
}

// RecipientSigner signs as a compartment recipient. ownerEpoch is the owner
// epoch the recipient has pinned (informational in the event).
func RecipientSigner(vaultID crypto.VaultID, compartmentID crypto.CompartmentID, keys *crypto.CompartmentKeys, ownerEpoch uint32) EventSigner {
	fp := crypto.CompartmentFingerprint(vaultID, compartmentID, keys.KEM.PublicKey().Bytes(), keys.Sig.PublicKey().Bytes())
	return EventSigner{Key: keys.Sig, Fingerprint: fp[:], OwnerEpoch: ownerEpoch}
}

// ItemWrite describes one item event to build and sign.
type ItemWrite struct {
	VaultID       crypto.VaultID
	CompartmentID crypto.CompartmentID
	Item          ItemKey
	Seq           uint64
	Prev          *recordchain.ItemEvent // nil for seq 1
	BaseSeq       uint64
	Kind          string
	Plain         *ItemPlain // nil for a tombstone or an empty rekey
	Generation    uint32
	DEK           []byte
	OpIDs         [][]byte
	Time          int64
	Signer        EventSigner
}

// BuildItemEvent seals the plaintext, fills the event and signs it. It checks
// the event's structure but not its authority; verification is the caller's
// (recordchain.CheckItemWrite for a service, VerifyItemRun for a reader).
func BuildItemEvent(w ItemWrite) (*recordchain.ItemEvent, error) {
	e := &recordchain.ItemEvent{
		Format: recordchain.ItemFormat, Version: recordchain.ItemVersion,
		VaultID: w.VaultID[:], CompartmentID: w.CompartmentID[:], ItemID: w.Item[:],
		Seq: w.Seq, Time: w.Time, Prev: make([]byte, recordchain.HashSize),
		PolicyGeneration: w.Generation, OwnerEpoch: w.Signer.OwnerEpoch, BaseSeq: w.BaseSeq,
		Kind: w.Kind, OpIDs: []crypto.Bytes{}, SignerFingerprint: w.Signer.Fingerprint,
	}
	if w.Prev != nil {
		h := w.Prev.Hash()
		e.Prev = h[:]
	}
	for _, id := range w.OpIDs {
		e.OpIDs = append(e.OpIDs, slices.Clone(id))
	}
	if w.Plain != nil {
		plain, err := w.Plain.Marshal()
		if err != nil {
			return nil, err
		}
		e.Nonce, e.Ciphertext, err = crypto.SealItem(w.DEK, w.VaultID, w.CompartmentID, w.Item, w.Seq, w.Generation, plain)
		if err != nil {
			return nil, err
		}
	} else {
		e.Nonce, e.Ciphertext = crypto.Bytes{}, crypto.Bytes{}
	}
	sum := recordchain.ItemBodyHash(e.Nonce, e.Ciphertext)
	e.BodySHA256 = sum[:]
	sig, err := w.Signer.Key.Sign(nil, e.Message(), &mldsa.Options{Context: recordchain.ItemAuditContext})
	if err != nil {
		return nil, err
	}
	e.Signature = sig
	return e, e.Validate()
}

// OwnerContext is what the owner needs to write a compartment: the vault, its
// secret, the owner keys, the current owner epoch and the owner key history.
type OwnerContext struct {
	VaultID crypto.VaultID
	Secret  []byte
	Owner   *crypto.OwnerKeys
	Epoch   uint32
	// History is the owner signing keys by epoch. If empty it is the current key.
	History []recordchain.OwnerKey
}

func (c OwnerContext) owners() []recordchain.OwnerKey {
	if len(c.History) != 0 {
		return c.History
	}
	return []recordchain.OwnerKey{{Epoch: c.Epoch, SigPublic: c.Owner.Sig.PublicKey().Bytes()}}
}

// OwnedCompartment is a v3 compartment as its owner holds it: the header, its
// opened content, the DEKs reachable through the ladder, and every item's
// history. All operations are staged on a copy and applied only if every step,
// including a full re-verification of the header, succeeds.
type OwnedCompartment struct {
	ctx     OwnerContext
	id      crypto.CompartmentID
	header  *recordchain.Header
	content *recordchain.HeaderContent
	policy  *PrivatePolicy
	deks    map[uint32][]byte
	items   map[ItemKey]*recordchain.ItemEvent
	history map[ItemKey][]*recordchain.ItemEvent
}

// ID returns the compartment id.
func (c *OwnedCompartment) ID() crypto.CompartmentID { return c.id }

// Header returns the current header object. Do not modify it.
func (c *OwnedCompartment) Header() *recordchain.Header { return c.header }

// Generation returns the current policy generation.
func (c *OwnedCompartment) Generation() uint32 { return c.header.PolicyGeneration }

// Name returns the compartment name.
func (c *OwnedCompartment) Name() string { return c.content.Name }

// Cutovers returns the retained cutover lists.
func (c *OwnedCompartment) Cutovers() []recordchain.Cutover { return slices.Clone(c.content.Cutovers) }

// Items returns the latest event of every item.
func (c *OwnedCompartment) Items() map[ItemKey]*recordchain.ItemEvent {
	out := make(map[ItemKey]*recordchain.ItemEvent, len(c.items))
	for k, v := range c.items {
		out[k] = v
	}
	return out
}

// History returns every event of an item, ascending by seq.
func (c *OwnedCompartment) History(key ItemKey) []*recordchain.ItemEvent {
	return slices.Clone(c.history[key])
}

// DEKs returns the DEK of every generation the owner can reach.
func (c *OwnedCompartment) DEKs() map[uint32][]byte {
	out := make(map[uint32][]byte, len(c.deks))
	for g, d := range c.deks {
		out[g] = d
	}
	return out
}

// Authority returns the header's verified authority for checking item events.
func (c *OwnedCompartment) Authority() (*recordchain.ItemAuthority, error) {
	return c.header.Authority(c.ctx.owners(), c.ctx.Epoch)
}

// Remaining counts every item, live or deleted, still below the current
// generation (docs/item-objects.md section 7). Rotation is incomplete while it
// is non-zero.
func (c *OwnedCompartment) Remaining() int {
	n := 0
	for _, e := range c.items {
		if e.PolicyGeneration < c.header.PolicyGeneration {
			n++
		}
	}
	return n
}

func (c *OwnedCompartment) clone() (*OwnedCompartment, error) {
	data, err := json.Marshal(c.header)
	if err != nil {
		return nil, err
	}
	h, err := recordchain.ParseHeader(data)
	if err != nil {
		return nil, err
	}
	content := *c.content
	content.Cutovers = slices.Clone(c.content.Cutovers)
	policy := *c.policy
	policy.Keys = slices.Clone(c.policy.Keys)
	next := &OwnedCompartment{
		ctx: c.ctx, id: c.id, header: h, content: &content, policy: &policy,
		deks: make(map[uint32][]byte, len(c.deks)), items: make(map[ItemKey]*recordchain.ItemEvent, len(c.items)),
		history: make(map[ItemKey][]*recordchain.ItemEvent, len(c.history)),
	}
	for g, d := range c.deks {
		next.deks[g] = d
	}
	for k, e := range c.items {
		next.items[k] = e
	}
	for k, hs := range c.history {
		next.history[k] = slices.Clone(hs)
	}
	return next, nil
}

func (c *OwnedCompartment) ownerFingerprint() []byte {
	fp := privateOwnerFingerprint(c.ctx.Owner.Sig.PublicKey().Bytes())
	return fp[:]
}

// pendingEvent is an owner policy event to append in one header write.
type pendingEvent struct {
	typ     string
	gen     uint32
	payload []byte
	// payloadFn, if set, computes the payload from the preceding event (a checkpoint).
	payloadFn func(prevSeq uint64, prevHash [recordchain.HashSize]byte) []byte
}

// writeHeader re-signs the policy statement, reseals the content under the
// current DEK, appends the events, and re-verifies the whole header. The
// header's PolicyGeneration must already be the final generation of the write.
func (c *OwnedCompartment) writeHeader(now int64, events []pendingEvent, rewrapOwner bool) error {
	if now < 0 {
		return errors.New("vault: negative time")
	}
	h := c.header
	if len(h.Audit)+len(events) > recordchain.MaxHeaderEvents {
		return errors.New("vault: compartment policy chain too long")
	}
	gen := h.PolicyGeneration
	dek, err := crypto.DEKFor(c.deks, gen)
	if err != nil {
		return err
	}
	c.policy.PolicyGeneration, c.policy.OwnerEpoch = gen, c.ctx.Epoch
	if err := signPrivatePolicy(c.ctx.Owner, c.ctx.VaultID, c.id, c.policy); err != nil {
		return err
	}
	if c.policy.Keys == nil {
		c.policy.Keys = []PrivatePolicyKey{}
	}
	policyJSON, err := json.Marshal(c.policy)
	if err != nil {
		return err
	}
	c.content.Policy = policyJSON
	if c.content.Cutovers == nil {
		c.content.Cutovers = []recordchain.Cutover{}
	}
	plain, err := json.Marshal(c.content)
	if err != nil {
		return err
	}
	nonce, ct, err := crypto.SealHeaderContent(dek, c.ctx.VaultID, c.id, gen, plain)
	if err != nil {
		return err
	}
	h.Content = recordchain.Content{Nonce: nonce, Ciphertext: ct}
	if rewrapOwner {
		on, oc, err := crypto.WrapHeaderOwner(c.ctx.Secret, c.ctx.VaultID, c.id, gen, dek)
		if err != nil {
			return err
		}
		h.OwnerWrap = recordchain.PrivateOwnerWrap{Nonce: on, Ciphertext: oc}
	}
	contentHash := h.ContentHash()
	var prevHash [recordchain.HashSize]byte
	if n := len(h.Audit); n > 0 {
		prevHash = h.Audit[n-1].Hash(c.ctx.VaultID, c.id)
	}
	for _, p := range events {
		seq := uint64(len(h.Audit))
		payload := p.payload
		if p.payloadFn != nil {
			payload = p.payloadFn(seq-1, prevHash)
		}
		e := recordchain.HeaderEvent{
			Seq: seq, Time: now, Type: p.typ, Prev: slices.Clone(prevHash[:]), PolicyGeneration: p.gen,
			OwnerEpoch: c.ctx.Epoch, ContentSHA256: contentHash[:], Payload: payload, SignerFingerprint: c.ownerFingerprint(),
		}
		e.Signature, err = c.ctx.Owner.Sig.Sign(nil, e.Message(c.ctx.VaultID, c.id), &mldsa.Options{Context: recordchain.ItemAuditContext})
		if err != nil {
			return err
		}
		h.Audit = append(h.Audit, e)
		prevHash = e.Hash(c.ctx.VaultID, c.id)
	}
	h.OwnerEpoch = c.ctx.Epoch
	if _, err := h.Authority(c.ctx.owners(), c.ctx.Epoch); err != nil {
		return fmt.Errorf("vault: the new header does not verify: %w", err)
	}
	return nil
}

func (c *OwnedCompartment) slotByIndex(index uint32) (int, bool) {
	for i, s := range c.header.Slots {
		if s.Index == index {
			return i, true
		}
	}
	return 0, false
}

func (c *OwnedCompartment) nextSlotIndex() uint32 {
	var top uint32
	for _, s := range c.header.Slots {
		top = max(top, s.Index)
	}
	for _, s := range c.header.RetiredSlots {
		top = max(top, s.Index)
	}
	return top + 1
}

func (c *OwnedCompartment) keyNameTaken(name string) bool {
	for _, k := range c.policy.Keys {
		if strings.EqualFold(k.Name, name) {
			return true
		}
	}
	return false
}

// KeyNameAvailable reports whether name is valid and unused among active and
// retired keys. Owner names are immutable and unique ignoring case.
func (c *OwnedCompartment) KeyNameAvailable(name string) bool {
	return validEnrolmentName(name) && !c.keyNameTaken(name)
}

// CreateOwnedCompartment creates a v3 compartment at generation 1 with no
// recipients and no items.
func CreateOwnedCompartment(ctx OwnerContext, now int64, name, description string) (*OwnedCompartment, error) {
	if ctx.Owner == nil || len(ctx.Secret) != crypto.SecretSize {
		return nil, ErrWrongOwner
	}
	id, err := crypto.NewCompartmentID()
	if err != nil {
		return nil, err
	}
	id[6], id[8] = id[6]&0x0f|0x40, id[8]&0x3f|0x80 // a version 4 UUID, as object ids require
	return createOwnedCompartment(ctx, id, now, name, description)
}

// createOwnedCompartment creates the compartment under a given id, which a migration
// takes from the record it replaces.
func createOwnedCompartment(ctx OwnerContext, id crypto.CompartmentID, now int64, name, description string) (*OwnedCompartment, error) {
	if err := validateName(name); err != nil {
		return nil, err
	}
	dek, err := crypto.NewDEK()
	if err != nil {
		return nil, err
	}
	c := &OwnedCompartment{
		ctx: ctx, id: id,
		header: &recordchain.Header{
			Format: recordchain.HeaderFormat, Version: recordchain.HeaderVersion,
			VaultID: ctx.VaultID[:], CompartmentID: id[:], PolicyGeneration: 1, OwnerEpoch: ctx.Epoch,
			Slots: []recordchain.CompartmentSlot{}, RetiredSlots: []recordchain.CompartmentSlot{},
			Ladder: []recordchain.LadderEntry{},
		},
		content: &recordchain.HeaderContent{Version: "3", Name: name, Description: description, Cutovers: []recordchain.Cutover{}},
		policy:  &PrivatePolicy{Keys: []PrivatePolicyKey{}},
		deks:    map[uint32][]byte{1: dek},
		items:   map[ItemKey]*recordchain.ItemEvent{},
		history: map[ItemKey][]*recordchain.ItemEvent{},
	}
	// Placeholder content and wrap so the header validates; writeHeader replaces both.
	c.header.Content = recordchain.Content{Nonce: make([]byte, 24), Ciphertext: make([]byte, 4096+16)}
	c.header.OwnerWrap = recordchain.PrivateOwnerWrap{Nonce: make([]byte, 24), Ciphertext: make([]byte, 48)}
	if err := c.writeHeader(now, []pendingEvent{{typ: recordchain.PrivateEventCreated, gen: 1}}, true); err != nil {
		return nil, err
	}
	return c, nil
}

// EnrolRecipient adds a collaborator key (verified out of band) at the current
// generation: it adds a slot wrapping the current DEK and an owner-signed
// enrolment event, and touches no item.
func (c *OwnedCompartment) EnrolRecipient(now int64, name string, kemPublic, sigPublic []byte) (uint32, error) {
	return c.enrolRecipientAt(now, name, kemPublic, sigPublic, c.nextSlotIndex())
}

// ExportAccessBundle creates the signed, out-of-band access bundle for an active
// recipient slot. It does not transfer the compartment key or private key material.
func (c *OwnedCompartment) ExportAccessBundle(slotIndex uint32, locator string, now int64) (*AccessBundle, error) {
	if now < 0 {
		return nil, ErrBadAccessBundle
	}
	found := false
	for _, slot := range c.header.Slots {
		if slot.Index == slotIndex {
			found = true
			break
		}
	}
	if !found {
		return nil, ErrBadKeyName
	}
	history := c.ctx.owners()
	return NewAccessBundle(c.ctx.Owner, c.ctx.VaultID, c.id, slotIndex,
		c.header.PolicyGeneration, c.ctx.Epoch, history, locator, now)
}

// enrolRecipientAt enrols at a given slot index, which must be above every index used
// so far. A migration keeps the index a recipient already has configured.
func (c *OwnedCompartment) enrolRecipientAt(now int64, name string, kemPublic, sigPublic []byte, index uint32) (uint32, error) {
	if !validEnrolmentName(name) || c.keyNameTaken(name) || index < c.nextSlotIndex() {
		return 0, ErrBadKeyName
	}
	pub, err := crypto.ParseKEMPublicKey(kemPublic)
	if err != nil {
		return 0, err
	}
	if _, err := crypto.ParseMLDSAPublicKey(sigPublic); err != nil {
		return 0, err
	}
	next, err := c.clone()
	if err != nil {
		return 0, err
	}
	gen := next.header.PolicyGeneration
	fp := crypto.CompartmentFingerprint(c.ctx.VaultID, c.id, kemPublic, sigPublic)
	dek, err := crypto.DEKFor(next.deks, gen)
	if err != nil {
		return 0, err
	}
	wrapped, err := crypto.WrapCompartmentDEK(pub, crypto.CompartmentSlotContext{
		VaultID: c.ctx.VaultID, CompartmentID: c.id, Generation: gen, Index: index, Fingerprint: fp,
	}, dek)
	if err != nil {
		return 0, err
	}
	next.header.Slots = append(next.header.Slots, recordchain.CompartmentSlot{
		Index: index, Fingerprint: fp[:], KEMPublic: slices.Clone(kemPublic), SigPublic: slices.Clone(sigPublic), Wrapped: wrapped,
	})
	next.policy.Keys = append(next.policy.Keys, PrivatePolicyKey{
		Index: index, Fingerprint: fp[:], Name: name, Role: "write", AddedGeneration: gen,
	})
	payload := crypto.Enc(crypto.U32(index), fp[:])
	if err := next.writeHeader(now, []pendingEvent{{typ: recordchain.PrivateEventRecipientEnrolled, gen: gen, payload: payload}}, false); err != nil {
		return 0, err
	}
	*c = *next
	return index, nil
}

// RenameCompartment changes the sealed name; the policy event carries no name.
func (c *OwnedCompartment) RenameCompartment(now int64, name string) error {
	if err := validateName(name); err != nil {
		return err
	}
	next, err := c.clone()
	if err != nil {
		return err
	}
	next.content.Name = name
	if err := next.writeHeader(now, []pendingEvent{{typ: recordchain.PrivateEventCompartmentRenamed, gen: next.header.PolicyGeneration}}, false); err != nil {
		return err
	}
	*c = *next
	return nil
}

// cutoverList builds and signs the owner's list of every item at this moment.
func (c *OwnedCompartment) cutoverList(generation uint32) (recordchain.Cutover, error) {
	cut := recordchain.Cutover{Generation: generation, OwnerEpoch: c.ctx.Epoch, Entries: []recordchain.CutoverEntry{}}
	for key, e := range c.items {
		h := e.Hash()
		cut.Entries = append(cut.Entries, recordchain.CutoverEntry{ItemID: slices.Clone(key[:]), Seq: e.Seq, EventHash: h[:]})
	}
	slices.SortFunc(cut.Entries, func(a, b recordchain.CutoverEntry) int { return bytes.Compare(a.ItemID, b.ItemID) })
	sig, err := c.ctx.Owner.Sig.Sign(nil, cut.SignedBytes(c.ctx.VaultID, c.id), &mldsa.Options{Context: recordchain.CutoverContext})
	if err != nil {
		return cut, err
	}
	cut.Signature = sig
	return cut, nil
}

// rotate moves to a new generation: a new DEK, rewrapped to the owner and the
// remaining recipients, a ladder entry, the owner's cutover list, and the
// policy events. retire is the slot index being revoked, or 0 for a pure rotation.
func (c *OwnedCompartment) rotate(now int64, retire uint32) error {
	next, err := c.clone()
	if err != nil {
		return err
	}
	if len(next.content.Cutovers) >= recordchain.MaxRetainedCutovers {
		return ErrTooManyCutovers
	}
	oldGen := next.header.PolicyGeneration
	newGen := oldGen + 1
	newDEK, err := crypto.NewDEK()
	if err != nil {
		return err
	}
	oldDEK, err := crypto.DEKFor(next.deks, oldGen)
	if err != nil {
		return err
	}
	cut, err := next.cutoverList(oldGen)
	if err != nil {
		return err
	}
	entry, err := crypto.WrapLadderEntry(newDEK, oldDEK, c.ctx.VaultID, c.id, oldGen)
	if err != nil {
		return err
	}
	var events []pendingEvent
	if retire != 0 {
		i, ok := next.slotByIndex(retire)
		if !ok {
			return errors.New("vault: no such active recipient slot")
		}
		slot := next.header.Slots[i]
		next.header.Slots = slices.Delete(next.header.Slots, i, i+1)
		slot.Wrapped, slot.RetiredAt = nil, newGen
		next.header.RetiredSlots = append(next.header.RetiredSlots, slot)
		for j := range next.policy.Keys {
			if next.policy.Keys[j].Index == retire {
				g := newGen
				next.policy.Keys[j].RetiredGeneration = &g
			}
		}
		events = append(events, pendingEvent{typ: recordchain.PrivateEventRecipientRevoked, gen: newGen, payload: crypto.Enc(crypto.U32(retire))})
	}
	for i := range next.header.Slots {
		slot := &next.header.Slots[i]
		pub, err := crypto.ParseKEMPublicKey(slot.KEMPublic)
		if err != nil {
			return err
		}
		var fp [crypto.FingerprintSize]byte
		copy(fp[:], slot.Fingerprint)
		slot.Wrapped, err = crypto.WrapCompartmentDEK(pub, crypto.CompartmentSlotContext{
			VaultID: c.ctx.VaultID, CompartmentID: c.id, Generation: newGen, Index: slot.Index, Fingerprint: fp,
		}, newDEK)
		if err != nil {
			return err
		}
	}
	events = append(events, pendingEvent{typ: recordchain.PrivateEventRekeyStarted, gen: newGen, payload: cut.RekeyStartedPayload(c.ctx.VaultID, c.id)})
	next.header.PolicyGeneration = newGen
	next.header.Ladder = append(next.header.Ladder, entry)
	next.deks[newGen] = newDEK
	next.content.Cutovers = append(next.content.Cutovers, cut)
	if err := next.writeHeader(now, events, true); err != nil {
		return err
	}
	*c = *next
	return nil
}

// RevokeRecipient retires a collaborator key and rotates the DEK. Items are
// resealed afterwards with ResealBatch; until then they stay readable through
// the ladder and the old generation is closed to writes.
func (c *OwnedCompartment) RevokeRecipient(now int64, index uint32) error {
	if index == 0 {
		return errors.New("vault: slot index must be non-zero")
	}
	return c.rotate(now, index)
}

// Rotate rotates the DEK without retiring a key.
func (c *OwnedCompartment) Rotate(now int64) error { return c.rotate(now, 0) }

// AdoptOwnerEpoch rewrites the compartment policy and owner wrap under a
// replacement owner key and the replacement vault secret. It does not rotate
// the DEK or item generations a second time.
func (c *OwnedCompartment) AdoptOwnerEpoch(ctx OwnerContext, now int64) error {
	next, err := c.clone()
	if err != nil {
		return err
	}
	next.ctx = ctx
	active := map[uint32][]byte{}
	for _, slot := range next.header.Slots {
		active[slot.Index] = slot.Fingerprint
	}
	gen := next.header.PolicyGeneration
	checkpoint := pendingEvent{typ: recordchain.PrivateEventCheckpoint, gen: gen,
		payloadFn: func(prevSeq uint64, prevHash [recordchain.HashSize]byte) []byte {
			slotHash := recordchain.SlotSetHash(active)
			return crypto.Enc(binary.BigEndian.AppendUint64(nil, prevSeq), prevHash[:], crypto.U32(gen), slotHash[:])
		}}
	if err := next.writeHeader(now, []pendingEvent{checkpoint}, true); err != nil {
		return err
	}
	*c = *next
	return nil
}

// ResealBatch reseals up to limit items (at most MaxResealBatch) that are below
// the current generation: a live item as an owner rekey of its unchanged
// plaintext, a tombstone as an empty rekey. It returns the events written and
// how many items remain below the current generation.
func (c *OwnedCompartment) ResealBatch(now int64, limit int) ([]*recordchain.ItemEvent, int, error) {
	if limit <= 0 || limit > MaxResealBatch {
		limit = MaxResealBatch
	}
	gen := c.header.PolicyGeneration
	dek, err := crypto.DEKFor(c.deks, gen)
	if err != nil {
		return nil, 0, err
	}
	keys := make([]ItemKey, 0)
	for k, e := range c.items {
		if e.PolicyGeneration < gen {
			keys = append(keys, k)
		}
	}
	slices.SortFunc(keys, func(a, b ItemKey) int { return bytes.Compare(a[:], b[:]) })
	if len(keys) > limit {
		keys = keys[:limit]
	}
	signer := OwnerSigner(c.ctx.Owner, c.ctx.Epoch)
	var out []*recordchain.ItemEvent
	staged := map[ItemKey]*recordchain.ItemEvent{}
	for _, k := range keys {
		cur := c.items[k]
		w := ItemWrite{
			VaultID: c.ctx.VaultID, CompartmentID: c.id, Item: k, Seq: cur.Seq + 1, Prev: cur, BaseSeq: cur.Seq,
			Kind: recordchain.KindRekey, Generation: gen, DEK: dek, Time: now, Signer: signer,
		}
		if cur.Live() {
			plain, err := openEventPlain(c.deks, c.ctx.VaultID, cur)
			if err != nil {
				return nil, 0, err
			}
			w.Plain = plain
		}
		e, err := BuildItemEvent(w)
		if err != nil {
			return nil, 0, err
		}
		staged[k] = e
		out = append(out, e)
	}
	for k, e := range staged {
		c.items[k] = e
		c.history[k] = append(c.history[k], e)
	}
	return out, c.Remaining(), nil
}

// FinishResealing drops the retained cutover lists once no item is below the
// current generation. Dropping is a header write like any other, so it appends
// a checkpoint committing the new content (docs/format.md 15.3).
func (c *OwnedCompartment) FinishResealing(now int64) error {
	if c.Remaining() != 0 {
		return errors.New("vault: items are still below the current generation")
	}
	if len(c.content.Cutovers) == 0 {
		return nil
	}
	next, err := c.clone()
	if err != nil {
		return err
	}
	next.content.Cutovers = []recordchain.Cutover{}
	active := map[uint32][]byte{}
	for _, s := range next.header.Slots {
		active[s.Index] = s.Fingerprint
	}
	gen := next.header.PolicyGeneration
	checkpoint := pendingEvent{typ: recordchain.PrivateEventCheckpoint, gen: gen,
		payloadFn: func(prevSeq uint64, prevHash [recordchain.HashSize]byte) []byte {
			slotHash := recordchain.SlotSetHash(active)
			return crypto.Enc(binary.BigEndian.AppendUint64(nil, prevSeq), prevHash[:], crypto.U32(gen), slotHash[:])
		}}
	if err := next.writeHeader(now, []pendingEvent{checkpoint}, false); err != nil {
		return err
	}
	*c = *next
	return nil
}

// Compact folds retired recipient slots into the latest checkpoint and drops
// the policy events before it. The resulting header starts with one checkpoint.
func (c *OwnedCompartment) Compact(now int64) error {
	next, err := c.clone()
	if err != nil {
		return err
	}
	active := map[uint32][]byte{}
	for _, slot := range next.header.Slots {
		active[slot.Index] = slot.Fingerprint
	}
	gen := next.header.PolicyGeneration
	checkpoint := pendingEvent{typ: recordchain.PrivateEventCheckpoint, gen: gen,
		payloadFn: func(prevSeq uint64, prevHash [recordchain.HashSize]byte) []byte {
			slotHash := recordchain.SlotSetHash(active)
			return crypto.Enc(binary.BigEndian.AppendUint64(nil, prevSeq), prevHash[:], crypto.U32(gen), slotHash[:])
		}}
	if err := next.writeHeader(now, []pendingEvent{checkpoint}, false); err != nil {
		return err
	}
	next.header.RetiredSlots = []recordchain.CompartmentSlot{}
	next.header.Audit = next.header.Audit[len(next.header.Audit)-1:]
	if _, err := next.header.Authority(next.ctx.owners(), next.ctx.Epoch); err != nil {
		return fmt.Errorf("vault: compacted header does not verify: %w", err)
	}
	*c = *next
	return nil
}

// CompactHeader is an explicit name for Compact for service and format callers.
func (c *OwnedCompartment) CompactHeader(now int64) error { return c.Compact(now) }

// WriteItem applies operations to an item and appends the next event, as the
// owner. A nil key must start with an "add" and creates a new item; a deleted
// item is restored from its last live plaintext. It returns the item key and
// the event. Item names need not be unique (D-26).
func (c *OwnedCompartment) WriteItem(now int64, key *ItemKey, ops []FieldOp) (ItemKey, *recordchain.ItemEvent, error) {
	var k ItemKey
	var cur *recordchain.ItemEvent
	var current, base *ItemPlain
	if key == nil {
		var err error
		if k, err = NewItemKey(); err != nil {
			return k, nil, err
		}
	} else {
		k = *key
		cur = c.items[k]
		if cur == nil {
			return k, nil, ErrItemNotFound
		}
		hist := c.history[k]
		for i := len(hist) - 1; i >= 0; i-- {
			if hist[i].Live() {
				p, err := openEventPlain(c.deks, c.ctx.VaultID, hist[i])
				if err != nil {
					return k, nil, err
				}
				base = p
				break
			}
		}
		if cur.Live() {
			current = base
		}
	}
	result, _, err := ReplayOps(current, base, ops, now)
	if err != nil {
		return k, nil, err
	}
	gen := c.header.PolicyGeneration
	dek, err := crypto.DEKFor(c.deks, gen)
	if err != nil {
		return k, nil, err
	}
	opID, err := NewOpID()
	if err != nil {
		return k, nil, err
	}
	w := ItemWrite{
		VaultID: c.ctx.VaultID, CompartmentID: c.id, Item: k, Seq: 1, Prev: cur, Kind: recordchain.KindPut, Plain: result,
		Generation: gen, DEK: dek, OpIDs: [][]byte{opID}, Time: now, Signer: OwnerSigner(c.ctx.Owner, c.ctx.Epoch),
	}
	if cur != nil {
		w.Seq, w.BaseSeq = cur.Seq+1, cur.Seq
	}
	if result == nil {
		w.Kind = recordchain.KindTombstone
	}
	e, err := BuildItemEvent(w)
	if err != nil {
		return k, nil, err
	}
	auth, err := c.Authority()
	if err != nil {
		return k, nil, err
	}
	if err := recordchain.CheckItemWrite(auth, cur, e); err != nil {
		return k, nil, err
	}
	c.items[k] = e
	c.history[k] = append(c.history[k], e)
	return k, e, nil
}

// RemoveItem writes a tombstone.
func (c *OwnedCompartment) RemoveItem(now int64, key ItemKey) error {
	_, _, err := c.WriteItem(now, &key, []FieldOp{{Type: OpRemove}})
	return err
}

// ReadItem verifies an item's whole history against the header, checks that
// every rekey preserved the plaintext, and opens the latest version. deleted is
// true for a tombstone, in which case the plaintext is nil.
func (c *OwnedCompartment) ReadItem(key ItemKey) (plain *ItemPlain, deleted bool, err error) {
	hist := c.history[key]
	if len(hist) == 0 {
		return nil, false, ErrItemNotFound
	}
	auth, err := c.Authority()
	if err != nil {
		return nil, false, err
	}
	if hist[0].Seq != 1 {
		// Only the head is held (a stored compartment without history): verify it alone
		// against the header and the cutover lists. Rekeys cannot be compared.
		if _, err := recordchain.VerifyItemHead(auth, c.content.Cutovers, hist[len(hist)-1]); err != nil {
			return nil, false, err
		}
	} else {
		if _, err := recordchain.VerifyItemRun(auth, c.content.Cutovers, nil, hist); err != nil {
			return nil, false, err
		}
		for i := 1; i < len(hist); i++ {
			if hist[i].Kind == recordchain.KindRekey {
				if err := CheckRekey(c.deks, c.ctx.VaultID, hist[i-1], hist[i]); err != nil {
					return nil, false, err
				}
			}
		}
	}
	last := hist[len(hist)-1]
	if !last.Live() {
		return nil, true, nil
	}
	p, err := openEventPlain(c.deks, c.ctx.VaultID, last)
	return p, false, err
}
