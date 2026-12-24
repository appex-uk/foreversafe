package vault

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

// The plaintext of a per-item object and the field operations that edit it
// (docs/format.md 15.2 and docs/item-objects.md section 5).

// ItemKey identifies an item in its compartment.
type ItemKey = [recordchain.ItemIDSize]byte

var (
	// ErrNoBase means an operation on a deleted item has no plaintext to start from.
	ErrNoBase = errors.New("vault: the item is deleted and no earlier plaintext is available to restore it from")
	// ErrRekeyChanged means an owner rekey did not preserve the plaintext.
	ErrRekeyChanged = errors.New("vault: a rekey changed the item's plaintext")
)

// ItemPlain is the plaintext sealed in an item event. Names are not unique
// within a compartment (D-26), so identity is the item id, not the name.
type ItemPlain struct {
	Version  string `json:"version"`
	Name     string `json:"name"`
	Kind     string `json:"kind"`
	MIME     string `json:"mime,omitempty"`
	Value    string `json:"value"`
	Created  int64  `json:"created"`
	Modified int64  `json:"modified"`
}

// NewItemKey returns a fresh random item id.
func NewItemKey() (ItemKey, error) {
	var k ItemKey
	_, err := rand.Read(k[:])
	return k, err
}

// NewOpID returns a fresh random operation id.
func NewOpID() ([]byte, error) {
	id := make([]byte, recordchain.OpIDSize)
	_, err := rand.Read(id)
	return id, err
}

func (p *ItemPlain) input() ItemInput {
	in := ItemInput{Kind: p.Kind, Name: p.Name, MIME: p.MIME}
	if v, err := (&Item{Kind: p.Kind, Value: p.Value}).Data(); err == nil {
		in.Value = v
	} else {
		in.Value = []byte(p.Value)
	}
	return in
}

// Validate applies the item rules of Phase 2 (kind, name, UTF-8, MIME length).
func (p *ItemPlain) Validate() error {
	if p.Version != "3" || p.Created < 0 || p.Modified < p.Created {
		return invalidItem("version, created or modified is wrong")
	}
	if _, err := (&Item{Kind: p.Kind, Value: p.Value}).Data(); err != nil {
		return invalidItem("document value is not base64url")
	}
	return p.input().validate()
}

// Marshal returns the strict JSON of the plaintext.
func (p *ItemPlain) Marshal() ([]byte, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(p)
}

// HostedItemCiphertextSize estimates the exact item-event ciphertext size
// before a local item is uploaded to the hosted 2 MiB item limit.
func HostedItemCiphertextSize(p *ItemPlain) (int, error) {
	raw, err := p.Marshal()
	if err != nil {
		return 0, err
	}
	padded := (4 + len(raw) + crypto.ItemBucket - 1) / crypto.ItemBucket * crypto.ItemBucket
	return padded + recordchain.ItemTagSize, nil
}

// ParseItemPlain strictly parses and validates an opened item body.
func ParseItemPlain(data []byte) (*ItemPlain, error) {
	var p ItemPlain
	if err := strictjson.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrFormat, err)
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// FieldOp is one field-level edit queued by a client (docs/sync.md 3.2). It is
// applied to whatever the item is when it is flushed, not to a snapshot, so two
// writers changing different fields both survive.
type FieldOp struct {
	// Type is "add", "set" or "remove".
	Type string
	// For "add" and "set": the fields to write. A nil pointer leaves a field alone.
	Name  *string
	Kind  *string
	MIME  *string
	Value *string
}

// Strings is a convenience for building FieldOp fields.
func Strings(s string) *string { return &s }

// Operation types.
const (
	OpAdd    = "add"
	OpSet    = "set"
	OpRemove = "remove"
)

// ReplayOps applies operations in order. current is the item's present
// plaintext, or nil if it is deleted; base is the plaintext the writer last
// saw, used to restore a deleted item. An "add" starts from nothing, a "set" on
// a deleted item restores from base and fails with ErrNoBase without one. The
// result is nil when the final operation is a removal. The second result
// reports fields a "set" changed that the writer's base disagreed with the
// current plaintext on, so a client can flag an overwrite.
func ReplayOps(current, base *ItemPlain, ops []FieldOp, now int64) (result *ItemPlain, overwrote []string, err error) {
	var work *ItemPlain
	if current != nil {
		c := *current
		work = &c
	}
	for _, op := range ops {
		switch op.Type {
		case OpAdd:
			if work != nil {
				return nil, nil, invalidItem("an add needs a new item")
			}
			work = &ItemPlain{Version: "3", Created: now, Modified: now}
			applyFields(work, op)
		case OpSet:
			if work == nil {
				if base == nil {
					return nil, nil, ErrNoBase
				}
				c := *base
				work = &c
			}
			overwrote = append(overwrote, changedFields(base, work, op)...)
			applyFields(work, op)
			work.Modified = max(now, work.Created)
		case OpRemove:
			work = nil
		default:
			return nil, nil, invalidItem("unknown operation %q", op.Type)
		}
	}
	if work != nil {
		if err := work.Validate(); err != nil {
			return nil, nil, err
		}
	}
	return work, overwrote, nil
}

func applyFields(p *ItemPlain, op FieldOp) {
	if op.Name != nil {
		p.Name = *op.Name
	}
	if op.Kind != nil {
		p.Kind = *op.Kind
	}
	if op.MIME != nil {
		p.MIME = *op.MIME
	}
	if op.Value != nil {
		p.Value = *op.Value
	}
}

// changedFields lists the fields op sets whose present value differs from what
// the writer's base had, which is where a later write replaces another's.
func changedFields(base, now *ItemPlain, op FieldOp) []string {
	if base == nil {
		return nil
	}
	var out []string
	if op.Name != nil && now.Name != base.Name {
		out = append(out, "name")
	}
	if op.Kind != nil && now.Kind != base.Kind {
		out = append(out, "kind")
	}
	if op.MIME != nil && now.MIME != base.MIME {
		out = append(out, "mime")
	}
	if op.Value != nil && now.Value != base.Value {
		out = append(out, "value")
	}
	return out
}

// CheckRekey verifies that an owner rekey resealed the same plaintext as its
// predecessor (docs/format.md 15.4 step 6). deks must reach both generations.
func CheckRekey(deks map[uint32][]byte, vaultID crypto.VaultID, prev, rekey *recordchain.ItemEvent) error {
	if rekey.Kind != recordchain.KindRekey {
		return errors.New("vault: not a rekey")
	}
	if !prev.HasBody() && !rekey.HasBody() {
		return nil
	}
	if prev.HasBody() != rekey.HasBody() {
		return ErrRekeyChanged
	}
	a, err := openEventPlain(deks, vaultID, prev)
	if err != nil {
		return err
	}
	b, err := openEventPlain(deks, vaultID, rekey)
	if err != nil {
		return err
	}
	am, _ := a.Marshal()
	bm, _ := b.Marshal()
	if !bytes.Equal(am, bm) {
		return ErrRekeyChanged
	}
	return nil
}

// openEventPlain decrypts the body of a live event with the DEK of its generation.
func openEventPlain(deks map[uint32][]byte, vaultID crypto.VaultID, e *recordchain.ItemEvent) (*ItemPlain, error) {
	dek, err := crypto.DEKFor(deks, e.PolicyGeneration)
	if err != nil {
		return nil, err
	}
	var comp crypto.CompartmentID
	var item ItemKey
	copy(comp[:], e.CompartmentID)
	copy(item[:], e.ItemID)
	plain, err := crypto.OpenItem(dek, vaultID, comp, item, e.Seq, e.PolicyGeneration, e.Nonce, e.Ciphertext)
	if err != nil {
		return nil, err
	}
	return ParseItemPlain(plain)
}
