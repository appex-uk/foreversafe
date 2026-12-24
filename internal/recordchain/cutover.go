package recordchain

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"errors"
	"fmt"
	"slices"

	"github.com/appexuk/foreversafe/internal/enc"
)

const (
	CutoverLabel   = "foreversafe/v3/cutover"
	CutoverContext = "foreversafe/v3/policy"
	// MaxRetainedCutovers bounds the cutover lists a header keeps (docs/format.md 15.3).
	MaxRetainedCutovers = 4
)

// ErrCutover is returned for a malformed or unverifiable cutover list.
var ErrCutover = errors.New("recordchain: invalid cutover list")

// CutoverEntry records one item as the owner saw it when rotating out of a generation.
type CutoverEntry struct {
	ItemID            enc.Bytes `json:"item_id"`
	Seq               uint64    `json:"seq"`
	EventHash         enc.Bytes `json:"event_hash"`
	NotPreviouslySeen uint8     `json:"flag"`
}

// Cutover is the owner-signed list of every item (tombstones included) at the
// moment of the rotation out of Generation (docs/format.md 15.3).
type Cutover struct {
	Generation uint32         `json:"generation"`
	OwnerEpoch uint32         `json:"owner_epoch"`
	Entries    []CutoverEntry `json:"entries"`
	Signature  enc.Bytes      `json:"signature"`
}

func (e CutoverEntry) encoded() []byte {
	return enc.Enc(e.ItemID, enc.U64(e.Seq), e.EventHash, enc.U8(e.NotPreviouslySeen))
}

// SignedBytes returns the bytes the owner signs. The flag is covered, so a
// forged not_previously_seen fails the signature.
func (c *Cutover) SignedBytes(vaultID enc.VaultID, compartmentID enc.CompartmentID) []byte {
	entries := make([][]byte, len(c.Entries))
	for i, e := range c.Entries {
		entries[i] = e.encoded()
	}
	return enc.Enc([]byte(CutoverLabel), vaultID[:], compartmentID[:], enc.U32(c.Generation),
		enc.U32(c.OwnerEpoch), enc.Enc(entries...))
}

// RekeyStartedPayload is the payload of the owner's rekey_started event:
// enc(u32(from_generation), SHA-256(signed cutover bytes)).
func (c *Cutover) RekeyStartedPayload(vaultID enc.VaultID, compartmentID enc.CompartmentID) []byte {
	sum := sha256.Sum256(c.SignedBytes(vaultID, compartmentID))
	return enc.Enc(enc.U32(c.Generation), sum[:])
}

// Validate checks structure: sorted unique 16-byte item ids, 32-byte hashes,
// flag 0 or 1, seq within range.
func (c *Cutover) Validate() error {
	for i, e := range c.Entries {
		if len(e.ItemID) != ItemIDSize || len(e.EventHash) != HashSize || e.NotPreviouslySeen > 1 ||
			e.Seq == 0 || e.Seq > MaxItemSeq {
			return fmt.Errorf("%w: entry %d", ErrCutover, i)
		}
		if i > 0 && bytes.Compare(c.Entries[i-1].ItemID, e.ItemID) >= 0 {
			return fmt.Errorf("%w: entries are not sorted and unique by item id", ErrCutover)
		}
	}
	if len(c.Signature) != ItemSignatureSize {
		return fmt.Errorf("%w: signature has %d bytes", ErrCutover, len(c.Signature))
	}
	return nil
}

// Verify checks the structure and the owner signature of the list against the
// owner key of its epoch.
func (c *Cutover) Verify(a *ItemAuthority) error {
	if err := c.Validate(); err != nil {
		return err
	}
	if c.OwnerEpoch > a.OwnerEpoch || c.Generation >= a.Generation {
		return fmt.Errorf("%w: generation %d epoch %d", ErrCutover, c.Generation, c.OwnerEpoch)
	}
	for _, o := range a.Owners {
		if o.Epoch != c.OwnerEpoch {
			continue
		}
		pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), o.SigPublic)
		if err != nil {
			return fmt.Errorf("%w: owner key", ErrCutover)
		}
		if err := mldsa.Verify(pub, c.SignedBytes(a.VaultID, a.CompartmentID), c.Signature,
			&mldsa.Options{Context: CutoverContext}); err != nil {
			return fmt.Errorf("%w: signature", ErrCutover)
		}
		return nil
	}
	return fmt.Errorf("%w: no owner key for epoch %d", ErrCutover, c.OwnerEpoch)
}

// lists reports whether the cutover lists exactly this event.
func (c *Cutover) lists(e *ItemEvent) bool {
	i, found := slices.BinarySearchFunc(c.Entries, []byte(e.ItemID), func(entry CutoverEntry, id []byte) int {
		return bytes.Compare(entry.ItemID, id)
	})
	if !found {
		return false
	}
	h := e.Hash()
	return c.Entries[i].Seq == e.Seq && bytes.Equal(c.Entries[i].EventHash, h[:])
}

// VerifyItemRun verifies consecutive events of one item, ascending by seq,
// against the header authority and its retained cutover lists, and returns the
// head the run ends at (docs/format.md 15.4 steps 1 to 5).
//
// anchor is the head the client has saved, which the first event must extend;
// with a nil anchor the run must start at seq 1. Every event is verified at its
// own generation. An event below the header's generation, or an owner-signed
// event at an older owner epoch, is accepted as the **new head** only if it is
// vouched for: listed by a verified cutover, or an ancestor (by prev links) of
// a listed entry or of an owner-signed rekey valid at the current generation.
// An ancestor of a collaborator's current-generation event is not enough, so an
// active collaborator cannot launder an event signed by a removed key.
func VerifyItemRun(a *ItemAuthority, cutovers []Cutover, anchor *ItemHead, run []*ItemEvent) (ItemHead, error) {
	if len(run) == 0 {
		return ItemHead{}, fmt.Errorf("%w: empty run", ErrInvalidItem)
	}
	for i := range cutovers {
		if err := cutovers[i].Verify(a); err != nil {
			return ItemHead{}, err
		}
	}
	signers := make([]itemSigner, len(run))
	var prev *ItemEvent
	for i, e := range run {
		s, err := a.verifySignature(e)
		if err != nil {
			return ItemHead{}, fmt.Errorf("event seq %d: %w", e.Seq, err)
		}
		signers[i] = s
		switch {
		case i == 0 && anchor == nil:
			if e.Seq != 1 {
				return ItemHead{}, fmt.Errorf("%w: an unanchored run must start at seq 1", ErrItemNotExtension)
			}
		case i == 0:
			switch CompareHead(anchor, e) {
			case VerdictExtends:
			case VerdictRollback:
				return ItemHead{}, ErrItemRollback
			case VerdictSame:
				return ItemHead{}, fmt.Errorf("%w: run repeats the saved head", ErrItemNotExtension)
			default:
				return ItemHead{}, ErrItemFork
			}
		default:
			h := prev.Hash()
			if !bytes.Equal(e.ItemID, prev.ItemID) || e.Seq != prev.Seq+1 || !bytes.Equal(e.Prev, h[:]) {
				return ItemHead{}, fmt.Errorf("%w: event %d does not follow its predecessor", ErrItemNotExtension, e.Seq)
			}
			if e.PolicyGeneration < prev.PolicyGeneration {
				return ItemHead{}, fmt.Errorf("%w: generation decreases at seq %d", ErrStalePolicy, e.Seq)
			}
		}
		var before *ItemEvent
		if i > 0 {
			before = prev
		}
		if i > 0 || anchor == nil {
			if !ValidTransition(before, e) {
				return ItemHead{}, fmt.Errorf("seq %d: %w", e.Seq, ErrInvalidTransition)
			}
		}
		prev = e
	}

	// vouched is the highest index whose event, and every earlier one, is
	// vouched for by an owner-authenticated anchor.
	vouched := -1
	for i, e := range run {
		for j := range cutovers {
			if cutovers[j].lists(e) {
				vouched = max(vouched, i)
			}
		}
		if signers[i].owner && e.Kind == KindRekey && e.PolicyGeneration == a.Generation &&
			e.OwnerEpoch == a.OwnerEpoch {
			vouched = max(vouched, i)
		}
	}
	last := len(run) - 1
	tail := run[last]
	if last > vouched && signers[last].owner && tail.OwnerEpoch < a.OwnerEpoch {
		return ItemHead{}, fmt.Errorf("seq %d: %w: owner epoch %d is below %d", tail.Seq, ErrOldGeneration, tail.OwnerEpoch, a.OwnerEpoch)
	}
	// Any older-generation event after the last vouched one is a new event at
	// an older generation, whatever its position in the run.
	for i := vouched + 1; i < len(run); i++ {
		if run[i].PolicyGeneration < a.Generation {
			return ItemHead{}, fmt.Errorf("seq %d: %w", run[i].Seq, ErrOldGeneration)
		}
	}
	return tail.Head(), nil
}

// VerifyItemHead verifies a lone event when no intermediate versions are
// available (a new device, or pruned history). It checks the event at its own
// generation and, for an old generation or owner epoch, that a cutover lists
// it. The caller records an event with seq above 1, or one that jumps over its
// saved head, as an unverified jump until the user acknowledges it.
func VerifyItemHead(a *ItemAuthority, cutovers []Cutover, e *ItemEvent) (ItemHead, error) {
	for i := range cutovers {
		if err := cutovers[i].Verify(a); err != nil {
			return ItemHead{}, err
		}
	}
	s, err := a.verifySignature(e)
	if err != nil {
		return ItemHead{}, err
	}
	if e.PolicyGeneration < a.Generation || (s.owner && e.OwnerEpoch < a.OwnerEpoch) {
		for j := range cutovers {
			if cutovers[j].lists(e) {
				return e.Head(), nil
			}
		}
		if e.Kind == KindRekey && s.owner && e.PolicyGeneration == a.Generation && e.OwnerEpoch == a.OwnerEpoch {
			return e.Head(), nil
		}
		return ItemHead{}, ErrOldGeneration
	}
	return e.Head(), nil
}
