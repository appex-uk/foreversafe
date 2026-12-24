package recordchain

import (
	"bytes"
	"crypto/mldsa"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/appexuk/foreversafe/internal/enc"
)

// SlotKey is a recipient signing key with the policy generations over which
// it was authorised: AddedGeneration <= g < RetiredGeneration (0 while active).
type SlotKey struct {
	Fingerprint       []byte
	SigPublic         []byte
	AddedGeneration   uint32
	RetiredGeneration uint32
}

// ActiveAt reports whether the key was an authorised signer at generation g.
func (k SlotKey) ActiveAt(g uint32) bool {
	return k.AddedGeneration <= g && (k.RetiredGeneration == 0 || g < k.RetiredGeneration)
}

// OwnerKey is one owner signing key of the owner history, by epoch.
type OwnerKey struct {
	Epoch     uint32
	SigPublic []byte
}

// ItemAuthority is what an item event is verified against: the compartment
// header's current generation, its folded slot keys, and the owner key history.
// The caller must already have verified the header and its owner policy chain
// (the slot fold is derived, not authenticated, here).
type ItemAuthority struct {
	VaultID       enc.VaultID
	CompartmentID enc.CompartmentID
	// Generation is the header's current policy generation.
	Generation uint32
	// OwnerEpoch is the current owner epoch: the service's for the vault, or
	// the one the client has confirmed.
	OwnerEpoch uint32
	Owners     []OwnerKey
	Slots      []SlotKey
}

// FoldSlotKeys derives each recipient's authorised generation range from the
// owner policy chain. An enrolment event's policy generation is the
// generation the key starts being valid at; a revocation event's is the
// generation at which it stops. Public keys come from the header's active and
// retired slots, whose fingerprints are checked against the compartment
// binding, and the folded set must equal them exactly. The chain's signatures
// must already have been verified (VerifyOwners or its v3 successor).
func FoldSlotKeys(vaultID enc.VaultID, compartmentID enc.CompartmentID, audit []PrivateEvent, slots, retired []CompartmentSlot) ([]SlotKey, error) {
	type entry struct {
		fingerprint []byte
		added       uint32
		retired     uint32
	}
	byIndex := map[uint32]*entry{}
	for _, e := range audit {
		fields, err := enc.Dec(e.Payload)
		if err != nil {
			return nil, errors.New("slot event payload")
		}
		switch e.Type {
		case PrivateEventRecipientEnrolled:
			if len(fields) != 2 || len(fields[0]) != 4 || len(fields[1]) != enc.FingerprintSize {
				return nil, errors.New("recipient enrolment payload")
			}
			index := binary.BigEndian.Uint32(fields[0])
			if byIndex[index] != nil {
				return nil, errors.New("duplicate enrolled recipient slot")
			}
			byIndex[index] = &entry{fingerprint: slices.Clone(fields[1]), added: e.PolicyGeneration}
		case PrivateEventRecipientRevoked:
			if len(fields) != 1 || len(fields[0]) != 4 {
				return nil, errors.New("recipient revocation payload")
			}
			ent := byIndex[binary.BigEndian.Uint32(fields[0])]
			if ent == nil || ent.retired != 0 {
				return nil, errors.New("revoked recipient slot was not active")
			}
			if e.PolicyGeneration <= ent.added {
				return nil, errors.New("revocation does not raise the generation")
			}
			ent.retired = e.PolicyGeneration
		}
	}
	keys := make([]SlotKey, 0, len(byIndex))
	seen := 0
	for _, group := range []struct {
		slots   []CompartmentSlot
		retired bool
	}{{slots, false}, {retired, true}} {
		for _, slot := range group.slots {
			ent := byIndex[slot.Index]
			if ent == nil || (ent.retired != 0) != group.retired || !bytes.Equal(ent.fingerprint, slot.Fingerprint) {
				return nil, errors.New("slot set does not match the owner policy chain")
			}
			if group.retired && slot.RetiredAt != ent.retired {
				return nil, errors.New("retired slot generation does not match the owner policy chain")
			}
			want := CompartmentFingerprint(vaultID, compartmentID, slot.KEMPublic, slot.SigPublic)
			if !bytes.Equal(slot.Fingerprint, want[:]) {
				return nil, errors.New("compartment slot fingerprint mismatch")
			}
			keys = append(keys, SlotKey{
				Fingerprint: slices.Clone(slot.Fingerprint), SigPublic: slices.Clone(slot.SigPublic),
				AddedGeneration: ent.added, RetiredGeneration: ent.retired,
			})
			seen++
		}
	}
	if seen != len(byIndex) {
		return nil, errors.New("slot set does not match the owner policy chain")
	}
	return keys, nil
}

// itemSigner is who signed an item event.
type itemSigner struct {
	owner bool
	pub   []byte
}

// signer finds the key that may sign e: an owner key of e.OwnerEpoch whose
// fingerprint matches, or a slot key active at e's generation. It enforces the
// epoch bounds and that rekey is owner-only, but not the signature.
func (a *ItemAuthority) signer(e *ItemEvent) (itemSigner, error) {
	if e.OwnerEpoch > a.OwnerEpoch {
		return itemSigner{}, fmt.Errorf("%w: epoch %d is above the current %d", ErrItemOwnerEpoch, e.OwnerEpoch, a.OwnerEpoch)
	}
	if e.PolicyGeneration > a.Generation {
		return itemSigner{}, fmt.Errorf("%w: generation %d is above the header's %d", ErrStalePolicy, e.PolicyGeneration, a.Generation)
	}
	for _, o := range a.Owners {
		fp := privateOwnerFingerprint(o.SigPublic)
		if bytes.Equal(e.SignerFingerprint, fp[:]) {
			if o.Epoch != e.OwnerEpoch {
				return itemSigner{}, fmt.Errorf("%w: owner key belongs to epoch %d, event says %d", ErrItemOwnerEpoch, o.Epoch, e.OwnerEpoch)
			}
			return itemSigner{owner: true, pub: o.SigPublic}, nil
		}
	}
	if e.Kind == KindRekey {
		return itemSigner{}, fmt.Errorf("%w: rekey is owner-only", ErrUnauthorisedItem)
	}
	for _, k := range a.Slots {
		if bytes.Equal(e.SignerFingerprint, k.Fingerprint) && k.ActiveAt(e.PolicyGeneration) {
			return itemSigner{pub: k.SigPublic}, nil
		}
	}
	return itemSigner{}, fmt.Errorf("%w: no key active at generation %d", ErrUnauthorisedItem, e.PolicyGeneration)
}

// verifySignature checks the ids, the signer's authority at the event's own
// generation, and the signature. It does not judge freshness: whether an
// event at an old generation or an old owner epoch may be accepted as a new
// head is decided by the cutover rules in cutover.go.
func (a *ItemAuthority) verifySignature(e *ItemEvent) (itemSigner, error) {
	if err := e.Validate(); err != nil {
		return itemSigner{}, err
	}
	if err := e.CheckBody(); err != nil {
		return itemSigner{}, err
	}
	if !bytes.Equal(e.VaultID, a.VaultID[:]) || !bytes.Equal(e.CompartmentID, a.CompartmentID[:]) {
		return itemSigner{}, fmt.Errorf("%w: vault or compartment id differs", ErrInvalidItem)
	}
	s, err := a.signer(e)
	if err != nil {
		return itemSigner{}, err
	}
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), s.pub)
	if err != nil {
		return itemSigner{}, fmt.Errorf("%w: signing key", ErrUnauthorisedItem)
	}
	if err := mldsa.Verify(pub, e.Message(), e.Signature, &mldsa.Options{Context: ItemAuditContext}); err != nil {
		return itemSigner{}, ErrItemSignature
	}
	return s, nil
}

// VerifyEvent checks an item event's structure, body hash, ids, signer authority at the
// event's own generation, and signature. It does not judge freshness: whether an event
// below the current generation is acceptable needs the cutover lists, which a public
// verifier that cannot decrypt the header does not have.
func (a *ItemAuthority) VerifyEvent(e *ItemEvent) error {
	_, err := a.verifySignature(e)
	return err
}

// CheckItemWrite is the public-field check the service runs on an item write
// (docs/format.md 15.5) after authorisation and the If-Match test. stored is
// the object's current event, or nil for a create. It decrypts nothing.
//
// The service's rules are stricter than a client's: the event must be at the
// header's current generation, and an owner-signed event must carry the
// current owner epoch.
func CheckItemWrite(a *ItemAuthority, stored, next *ItemEvent) error {
	if err := next.Validate(); err != nil {
		return err
	}
	if err := next.CheckBody(); err != nil {
		return err
	}
	if !bytes.Equal(next.VaultID, a.VaultID[:]) || !bytes.Equal(next.CompartmentID, a.CompartmentID[:]) {
		return fmt.Errorf("%w: vault or compartment id differs", ErrInvalidItem)
	}
	if stored == nil {
		if next.Seq != 1 {
			return fmt.Errorf("%w: a create must have seq 1", ErrItemNotExtension)
		}
	} else {
		if !bytes.Equal(next.ItemID, stored.ItemID) {
			return fmt.Errorf("%w: item id differs", ErrInvalidItem)
		}
		head := stored.Head()
		if next.Seq != head.Seq+1 || !bytes.Equal(next.Prev, head.Hash[:]) {
			return ErrItemNotExtension
		}
	}
	if next.PolicyGeneration != a.Generation {
		return fmt.Errorf("%w: event %d, header %d", ErrStalePolicy, next.PolicyGeneration, a.Generation)
	}
	s, err := a.verifySignature(next)
	if err != nil {
		return err
	}
	if s.owner && next.OwnerEpoch != a.OwnerEpoch {
		return fmt.Errorf("%w: owner-signed event has epoch %d, current is %d", ErrItemOwnerEpoch, next.OwnerEpoch, a.OwnerEpoch)
	}
	if !ValidTransition(stored, next) {
		return ErrInvalidTransition
	}
	return nil
}
