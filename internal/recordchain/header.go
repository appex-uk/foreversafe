package recordchain

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

// The compartment header of docs/format.md 15.1, 15.3 and 15.9: the old
// private record with its items taken out. It holds the slots, the owner
// wrap, the DEK ladder, the sealed content and the owner-only policy chain.
// Nothing here decrypts anything.

const (
	HeaderFormat       = "foreversafe-compartment"
	HeaderVersion      = 3
	HeaderEventLabel   = "foreversafe/v3/header-event"
	HeaderContentLabel = "foreversafe/v3/header"
	LadderLabel        = "foreversafe/v3/ladder"

	PrivateEventRekeyStarted = "rekey_started"
	PrivateEventCheckpoint   = "private_checkpoint"

	// LadderCiphertextSize is a 32-byte DEK and its 16-byte tag.
	LadderCiphertextSize = enc.SecretSize + ItemTagSize
	// MaxLadderEntries and MaxHeaderEvents are sanity bounds of the format; the service
	// advertises its own, lower, limits.
	MaxLadderEntries = 1024
	MaxHeaderEvents  = 256
	headerBucket     = 4096
)

var (
	ErrInvalidHeader = errors.New("recordchain: malformed compartment header")
	ErrHeaderChain   = errors.New("recordchain: invalid owner policy chain")
)

// LadderEntry is DEK_g sealed under DEK_{g+1} (docs/format.md 15.3).
type LadderEntry struct {
	Generation uint32    `json:"generation"`
	Nonce      enc.Bytes `json:"nonce"`
	Ciphertext enc.Bytes `json:"ciphertext"`
}

// HeaderEvent is an owner policy event. Only the owner signs the header chain.
// The sealed content at the time of the event is committed by ContentSHA256.
type HeaderEvent struct {
	Seq               uint64    `json:"seq"`
	Time              int64     `json:"time"`
	Type              string    `json:"type"`
	Prev              enc.Bytes `json:"prev"`
	PolicyGeneration  uint32    `json:"policy_generation"`
	OwnerEpoch        uint32    `json:"owner_epoch"`
	ContentSHA256     enc.Bytes `json:"content_sha256"`
	Payload           enc.Bytes `json:"payload"`
	SignerFingerprint enc.Bytes `json:"signer_fingerprint"`
	Signature         enc.Bytes `json:"signature"`
}

// Message returns the signed bytes: every field and the event type are
// authenticated, including the vault and compartment.
func (e *HeaderEvent) Message(vaultID enc.VaultID, compartmentID enc.CompartmentID) []byte {
	return enc.Enc([]byte(HeaderEventLabel), vaultID[:], compartmentID[:], enc.U64(e.Seq), enc.I64(e.Time),
		e.Prev, []byte(e.Type), enc.U32(e.PolicyGeneration), enc.U32(e.OwnerEpoch), e.ContentSHA256,
		e.Payload, e.SignerFingerprint)
}

// Hash is SHA-256(enc(message, signature)).
func (e *HeaderEvent) Hash(vaultID enc.VaultID, compartmentID enc.CompartmentID) [HashSize]byte {
	return sha256.Sum256(enc.Enc(e.Message(vaultID, compartmentID), e.Signature))
}

// Header is the body of a compartment.<compartment> object.
type Header struct {
	Format           string            `json:"format"`
	Version          int               `json:"version"`
	VaultID          enc.Bytes         `json:"vault_id"`
	CompartmentID    enc.Bytes         `json:"compartment_id"`
	PolicyGeneration uint32            `json:"policy_generation"`
	OwnerEpoch       uint32            `json:"owner_epoch"`
	Slots            []CompartmentSlot `json:"slots"`
	RetiredSlots     []CompartmentSlot `json:"retired_slots"`
	OwnerWrap        PrivateOwnerWrap  `json:"owner_wrap"`
	Ladder           []LadderEntry     `json:"ladder"`
	Content          Content           `json:"content"`
	Audit            []HeaderEvent     `json:"audit"`
	// LegacyChain is the old compartment chain of a migrated record, kept
	// verbatim. It authenticates nothing under v3 and the service never reads it.
	LegacyChain []PrivateEvent `json:"legacy_chain,omitempty"`
}

// ParseHeader strictly parses and validates a header object body.
func ParseHeader(data []byte) (*Header, error) {
	var h Header
	if err := strictjson.Unmarshal(data, &h); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidHeader, err)
	}
	if err := h.Validate(); err != nil {
		return nil, err
	}
	return &h, nil
}

// MarshalJSON writes empty lists as [] rather than null.
func (h *Header) MarshalJSON() ([]byte, error) {
	type alias Header
	c := alias(*h)
	if c.Slots == nil {
		c.Slots = []CompartmentSlot{}
	}
	if c.RetiredSlots == nil {
		c.RetiredSlots = []CompartmentSlot{}
	}
	if c.Ladder == nil {
		c.Ladder = []LadderEntry{}
	}
	if c.Audit == nil {
		c.Audit = []HeaderEvent{}
	}
	return json.Marshal(&c)
}

// IDs returns the typed vault and compartment ids.
func (h *Header) IDs() (enc.VaultID, enc.CompartmentID) {
	var v enc.VaultID
	var c enc.CompartmentID
	copy(v[:], h.VaultID)
	copy(c[:], h.CompartmentID)
	return v, c
}

// Validate checks structure only: sizes, uniqueness and ordering. The owner
// policy chain is checked by VerifyPolicyChain.
func (h *Header) Validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidHeader, fmt.Sprintf(format, args...))
	}
	if h.Format != HeaderFormat || h.Version != HeaderVersion {
		return bad("format %q version %d", h.Format, h.Version)
	}
	if len(h.VaultID) != enc.VaultIDSize || len(h.CompartmentID) != enc.VaultIDSize {
		return bad("vault or compartment id has the wrong size")
	}
	if h.PolicyGeneration == 0 {
		return bad("policy_generation must be at least 1")
	}
	if err := validSlotLists(h.Slots, h.RetiredSlots); err != nil {
		return bad("%v", err)
	}
	if len(h.OwnerWrap.Nonce) != ItemNonceSize || len(h.OwnerWrap.Ciphertext) != LadderCiphertextSize {
		return bad("owner wrap is not a 24-byte nonce and a sealed 32-byte key")
	}
	if len(h.Ladder) > MaxLadderEntries {
		return bad("%d ladder entries", len(h.Ladder))
	}
	for i, l := range h.Ladder {
		if l.Generation == 0 || l.Generation >= h.PolicyGeneration ||
			(i > 0 && l.Generation <= h.Ladder[i-1].Generation) ||
			len(l.Nonce) != ItemNonceSize || len(l.Ciphertext) != LadderCiphertextSize {
			return bad("ladder entry %d", i)
		}
	}
	body := len(h.Content.Ciphertext) - ItemTagSize
	if len(h.Content.Nonce) != ItemNonceSize || body < headerBucket || body%headerBucket != 0 {
		return bad("content is not a 24-byte nonce and a 4 KiB bucket plus tag")
	}
	if len(h.Audit) == 0 || len(h.Audit) > MaxHeaderEvents || len(h.LegacyChain) > MaxHeaderEvents {
		return bad("%d policy events", len(h.Audit))
	}
	return nil
}

// ContentHash is SHA-256(nonce || ciphertext) of the sealed content, the value
// the latest policy event commits to.
func (h *Header) ContentHash() [HashSize]byte {
	return ItemBodyHash(h.Content.Nonce, h.Content.Ciphertext)
}

// HeaderContentAAD is the associated data of the sealed content.
func HeaderContentAAD(vaultID enc.VaultID, compartmentID enc.CompartmentID, generation uint32) []byte {
	return enc.Enc([]byte(HeaderContentLabel), vaultID[:], compartmentID[:], enc.U32(generation))
}

// LadderAAD is the associated data of ladder[g].
func LadderAAD(vaultID enc.VaultID, compartmentID enc.CompartmentID, generation uint32) []byte {
	return enc.Enc([]byte(LadderLabel), vaultID[:], compartmentID[:], enc.U32(generation))
}

// SlotSetHash is SHA-256(enc(u32(index), fingerprint, ...)) over the active
// slots in index order, the value a checkpoint commits to (docs/format.md 14.2).
func SlotSetHash(active map[uint32][]byte) [HashSize]byte {
	indices := make([]uint32, 0, len(active))
	for i := range active {
		indices = append(indices, i)
	}
	slices.Sort(indices)
	var fields [][]byte
	for _, i := range indices {
		fields = append(fields, enc.U32(i), active[i])
	}
	return sha256.Sum256(enc.Enc(fields...))
}

func (h *Header) ownerFor(e *HeaderEvent, owners []OwnerKey) (*mldsa.PublicKey, error) {
	for _, o := range owners {
		fp := privateOwnerFingerprint(o.SigPublic)
		if !bytes.Equal(e.SignerFingerprint, fp[:]) {
			continue
		}
		if o.Epoch != e.OwnerEpoch {
			return nil, fmt.Errorf("%w: owner key belongs to epoch %d, event says %d", ErrHeaderChain, o.Epoch, e.OwnerEpoch)
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), o.SigPublic)
		if err != nil {
			return nil, fmt.Errorf("%w: owner key", ErrHeaderChain)
		}
		return pub, nil
	}
	return nil, fmt.Errorf("%w: signer is not an owner key", ErrHeaderChain)
}

// VerifyPolicyChain verifies the owner policy chain against the owner key
// history, and that the header's slots, generation, owner epoch and sealed
// content agree with it. A chain that begins with a checkpoint (compaction) is
// not supported here; that is TASK-070.
//
// Generation rules: the chain starts with private_record_created. An
// enrolment keeps the generation. A generation raise is always paired with a
// rekey_started that names the generation left: either rekey_started alone
// (a rotation without retiring a key) raises it by one, or a
// private_recipient_revoked raises it by one and is immediately followed by a
// rekey_started at the same generation. rekey_started is what binds the owner's
// cutover list (CheckCutovers).
func (h *Header) VerifyPolicyChain(owners []OwnerKey) error {
	if err := h.Validate(); err != nil {
		return err
	}
	vaultID, compartmentID := h.IDs()
	var prevHash [HashSize]byte
	var gen, epoch uint32
	pendingRekey := false
	active := map[uint32][]byte{}
	compacted := len(h.Audit) > 0 && h.Audit[0].Type == PrivateEventCheckpoint
	if compacted {
		for _, slot := range h.Slots {
			active[slot.Index] = slices.Clone(slot.Fingerprint)
		}
	}
	bad := func(i int, format string, args ...any) error {
		return fmt.Errorf("%w: event %d: %s", ErrHeaderChain, i, fmt.Sprintf(format, args...))
	}
	for i := range h.Audit {
		e := &h.Audit[i]
		expectedSeq := uint64(i)
		if compacted {
			expectedSeq = h.Audit[0].Seq + uint64(i)
		}
		if e.Seq != expectedSeq || e.Time < 0 || e.Time > MaxItemSeq || len(e.Prev) != HashSize ||
			len(e.ContentSHA256) != HashSize || len(e.SignerFingerprint) != enc.FingerprintSize ||
			len(e.Signature) != ItemSignatureSize || len(e.Payload) > 8192 {
			return bad(i, "malformed")
		}
		if i > 0 && !bytes.Equal(e.Prev, prevHash[:]) {
			return bad(i, "does not link to its predecessor")
		}
		if i > 0 && e.OwnerEpoch < epoch {
			return bad(i, "owner epoch decreases")
		}
		fields, err := enc.Dec(e.Payload)
		if err != nil {
			return bad(i, "payload: %v", err)
		}
		if i == 0 && compacted {
			if len(fields) != 4 || len(fields[0]) != 8 || len(fields[1]) != HashSize ||
				len(fields[2]) != 4 || len(fields[3]) != HashSize {
				return bad(i, "checkpoint payload")
			}
			coveredSeq := binary.BigEndian.Uint64(fields[0])
			slotHash := SlotSetHash(active)
			if e.Seq != coveredSeq+1 || !bytes.Equal(e.Prev, fields[1]) ||
				binary.BigEndian.Uint32(fields[2]) != h.PolicyGeneration ||
				!bytes.Equal(fields[3], slotHash[:]) {
				return bad(i, "checkpoint does not describe the compacted header")
			}
			gen, epoch = h.PolicyGeneration, h.OwnerEpoch
			prevHash = e.Hash(vaultID, compartmentID)
		}
		if pendingRekey && e.Type != PrivateEventRekeyStarted {
			return bad(i, "a revocation must be followed by rekey_started")
		}
		if !compacted && (e.Type == PrivateEventCreated) != (i == 0) {
			return bad(i, "private_record_created is required first and only first")
		}
		switch e.Type {
		case PrivateEventCreated:
			if len(fields) != 0 || e.PolicyGeneration == 0 {
				return bad(i, "creation takes no payload and starts at generation 1 or above")
			}
			gen = e.PolicyGeneration
		case PrivateEventRecipientEnrolled:
			if len(fields) != 2 || len(fields[0]) != 4 || len(fields[1]) != enc.FingerprintSize || e.PolicyGeneration != gen {
				return bad(i, "enrolment payload or generation")
			}
			index := binary.BigEndian.Uint32(fields[0])
			if _, dup := active[index]; dup {
				return bad(i, "duplicate slot index")
			}
			active[index] = slices.Clone(fields[1])
		case PrivateEventRecipientRevoked:
			if len(fields) != 1 || len(fields[0]) != 4 || e.PolicyGeneration != gen+1 {
				return bad(i, "revocation payload, or it does not raise the generation by one")
			}
			index := binary.BigEndian.Uint32(fields[0])
			if _, ok := active[index]; !ok {
				return bad(i, "revoked slot was not active")
			}
			delete(active, index)
			gen = e.PolicyGeneration
			pendingRekey = true
		case PrivateEventCompartmentRenamed:
			if len(fields) != 0 || e.PolicyGeneration != gen {
				return bad(i, "a rename takes no payload (the name is in the sealed content) and keeps the generation")
			}
		case PrivateEventRekeyStarted:
			if len(fields) != 2 || len(fields[0]) != 4 || len(fields[1]) != HashSize {
				return bad(i, "rekey_started payload")
			}
			from := binary.BigEndian.Uint32(fields[0])
			switch {
			case pendingRekey && e.PolicyGeneration == gen && from == gen-1:
				pendingRekey = false
			case !pendingRekey && e.PolicyGeneration == gen+1 && from == gen:
				gen = e.PolicyGeneration
			default:
				return bad(i, "rekey_started does not pair with a generation raise")
			}
		case PrivateEventCheckpoint:
			if len(fields) != 4 || len(fields[0]) != 8 || len(fields[1]) != HashSize || len(fields[2]) != 4 ||
				len(fields[3]) != HashSize || e.PolicyGeneration != gen {
				return bad(i, "checkpoint payload or generation")
			}
			slotHash := SlotSetHash(active)
			if binary.BigEndian.Uint64(fields[0]) != e.Seq-1 || !bytes.Equal(fields[1], e.Prev) ||
				binary.BigEndian.Uint32(fields[2]) != gen || !bytes.Equal(fields[3], slotHash[:]) {
				return bad(i, "checkpoint does not describe the chain before it")
			}
		default:
			return bad(i, "unknown event type %q", e.Type)
		}
		pub, err := h.ownerFor(e, owners)
		if err != nil {
			return bad(i, "%v", err)
		}
		if err := mldsa.Verify(pub, e.Message(vaultID, compartmentID), e.Signature,
			&mldsa.Options{Context: ItemAuditContext}); err != nil {
			return bad(i, "signature does not verify")
		}
		epoch = e.OwnerEpoch
		prevHash = e.Hash(vaultID, compartmentID)
	}
	last := &h.Audit[len(h.Audit)-1]
	content := h.ContentHash()
	switch {
	case pendingRekey:
		return fmt.Errorf("%w: chain ends in a revocation without rekey_started", ErrHeaderChain)
	case last.PolicyGeneration != h.PolicyGeneration || gen != h.PolicyGeneration:
		return fmt.Errorf("%w: header generation %d, chain %d", ErrHeaderChain, h.PolicyGeneration, last.PolicyGeneration)
	case last.OwnerEpoch != h.OwnerEpoch:
		return fmt.Errorf("%w: header owner epoch %d, chain %d", ErrHeaderChain, h.OwnerEpoch, last.OwnerEpoch)
	case !bytes.Equal(last.ContentSHA256, content[:]):
		return fmt.Errorf("%w: sealed content does not match the latest event", ErrHeaderChain)
	}
	return nil
}

// Authority verifies the policy chain and returns the ItemAuthority item events
// are checked against. owners is the owner key history; currentEpoch is the
// owner epoch the verifier trusts (the service's, or the client's confirmed
// one) and may not be below the header's.
func (h *Header) Authority(owners []OwnerKey, currentEpoch uint32) (*ItemAuthority, error) {
	if err := h.VerifyPolicyChain(owners); err != nil {
		return nil, err
	}
	if currentEpoch < h.OwnerEpoch {
		return nil, fmt.Errorf("%w: header owner epoch %d is above the current %d", ErrItemOwnerEpoch, h.OwnerEpoch, currentEpoch)
	}
	vaultID, compartmentID := h.IDs()
	events := make([]PrivateEvent, len(h.Audit))
	for i, e := range h.Audit {
		events[i] = PrivateEvent{Type: e.Type, PolicyGeneration: e.PolicyGeneration, Payload: e.Payload}
	}
	if len(events) > 0 && events[0].Type == PrivateEventCheckpoint {
		base := make([]PrivateEvent, 0, len(h.Slots)+len(events)-1)
		for _, slot := range h.Slots {
			base = append(base, PrivateEvent{
				Type: PrivateEventRecipientEnrolled, PolicyGeneration: 1,
				Payload: enc.Enc(enc.U32(slot.Index), slot.Fingerprint),
			})
		}
		base = append(base, events[1:]...)
		events = base
	}
	keys, err := FoldSlotKeys(vaultID, compartmentID, events, h.Slots, h.RetiredSlots)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHeaderChain, err)
	}
	return &ItemAuthority{
		VaultID: vaultID, CompartmentID: compartmentID, Generation: h.PolicyGeneration,
		OwnerEpoch: currentEpoch, Owners: slices.Clone(owners), Slots: keys,
	}, nil
}

// CheckCutovers verifies each retained cutover list and that the chain's
// rekey_started event for the generation it leaves names exactly that list
// (docs/format.md 15.3). A header may keep fewer lists than the chain has
// rotations, because a list is dropped once resealing completes.
func (h *Header) CheckCutovers(a *ItemAuthority, cutovers []Cutover) error {
	if len(cutovers) > MaxRetainedCutovers {
		return fmt.Errorf("%w: %d cutover lists, at most %d", ErrCutover, len(cutovers), MaxRetainedCutovers)
	}
	vaultID, compartmentID := h.IDs()
	for i := range cutovers {
		c := &cutovers[i]
		if i > 0 && c.Generation <= cutovers[i-1].Generation {
			return fmt.Errorf("%w: cutover generations are not strictly ascending", ErrCutover)
		}
		if err := c.Verify(a); err != nil {
			return err
		}
		want := c.RekeyStartedPayload(vaultID, compartmentID)
		bound := false
		for _, e := range h.Audit {
			if e.Type == PrivateEventRekeyStarted && bytes.Equal(e.Payload, want) {
				bound = true
				break
			}
		}
		if !bound {
			return fmt.Errorf("%w: no rekey_started event binds the list for generation %d", ErrCutover, c.Generation)
		}
	}
	return nil
}

// HeaderHead is the highest accepted policy event of a compartment header.
type HeaderHead struct {
	Seq  uint64
	Hash [HashSize]byte
}

// Head returns the head of the policy chain.
func (h *Header) Head() HeaderHead {
	vaultID, compartmentID := h.IDs()
	last := &h.Audit[len(h.Audit)-1]
	return HeaderHead{Seq: last.Seq, Hash: last.Hash(vaultID, compartmentID)}
}

// CompareHead compares the (already verified) header with a saved head, so a
// replayed older header is a rollback and a different history a fork
// (docs/format.md 15.4 step 2).
func (h *Header) CompareHead(saved *HeaderHead) Verdict {
	if saved == nil {
		return VerdictNew
	}
	if saved.Seq >= uint64(len(h.Audit)) {
		return VerdictRollback
	}
	vaultID, compartmentID := h.IDs()
	if h.Audit[saved.Seq].Hash(vaultID, compartmentID) != saved.Hash {
		return VerdictFork
	}
	if saved.Seq == uint64(len(h.Audit))-1 {
		return VerdictSame
	}
	return VerdictExtends
}

// HeaderContent is the plaintext of the header's sealed content.
type HeaderContent struct {
	Version     string          `json:"version"`
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Policy      json.RawMessage `json:"policy"`
	Cutovers    []Cutover       `json:"cutovers"`
}

// ParseHeaderContent strictly parses the unpadded sealed content plaintext.
// The policy statement is validated by its own owner (docs/format.md 12.4).
func ParseHeaderContent(plaintext []byte) (*HeaderContent, error) {
	var c HeaderContent
	if err := strictjson.Unmarshal(plaintext, &c); err != nil {
		return nil, fmt.Errorf("%w: content: %v", ErrInvalidHeader, err)
	}
	if c.Version != "3" || c.Name == "" || len(c.Policy) == 0 || string(c.Policy) == "null" {
		return nil, fmt.Errorf("%w: content needs version 3, a name and a policy", ErrInvalidHeader)
	}
	if len(c.Cutovers) > MaxRetainedCutovers {
		return nil, fmt.Errorf("%w: %d cutover lists", ErrCutover, len(c.Cutovers))
	}
	for i := range c.Cutovers {
		if err := c.Cutovers[i].Validate(); err != nil {
			return nil, err
		}
		if i > 0 && c.Cutovers[i].Generation <= c.Cutovers[i-1].Generation {
			return nil, fmt.Errorf("%w: cutover generations are not strictly ascending", ErrCutover)
		}
	}
	return &c, nil
}
