package recordchain

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

// The item event of docs/format.md section 15.2. An item object holds one
// signed event; earlier events are earlier service versions. Nothing here
// decrypts anything: the package verifies public fields and signatures only.

const (
	ItemFormat       = "foreversafe-item"
	ItemVersion      = 3
	ItemEventLabel   = "foreversafe/v3/item-event"
	ItemAuditContext = "foreversafe/v3/audit"

	KindPut       = "put"
	KindTombstone = "tombstone"
	KindRekey     = "rekey"

	ItemIDSize        = 16
	OpIDSize          = 16
	MaxOpIDs          = 32
	ItemNonceSize     = 24
	ItemTagSize       = 16
	ItemBucket        = 4096
	MaxItemCiphertext = 2 << 20
	ItemSignatureSize = 3309
	// MaxItemSeq is the largest JSON integer (docs/format.md section 2).
	MaxItemSeq = enc.MaxJSONInteger
)

// Errors for item verification. ItemErrorCode maps each to the problem code
// of docs/hosted-api.md section 9.
var (
	ErrInvalidItem       = errors.New("recordchain: malformed item event")
	ErrBodyHash          = errors.New("recordchain: item body does not match body_sha256")
	ErrItemNotExtension  = errors.New("recordchain: item event does not extend the stored event")
	ErrStalePolicy       = errors.New("recordchain: item event is at a different policy generation than the header")
	ErrUnauthorisedItem  = errors.New("recordchain: item signer is not authorised")
	ErrItemOwnerEpoch    = errors.New("recordchain: owner epoch is stale")
	ErrInvalidTransition = errors.New("recordchain: invalid item kind transition")
	ErrItemSignature     = errors.New("recordchain: item signature does not verify")
	ErrOldGeneration     = errors.New("recordchain: new item event at an older generation outside every cutover")
	ErrItemFork          = errors.New("recordchain: item chain fork")
	ErrItemRollback      = errors.New("recordchain: item chain rollback")
)

// ItemEvent is the body of an item.<compartment>.<item> object.
type ItemEvent struct {
	Format            string      `json:"format"`
	Version           int         `json:"version"`
	VaultID           enc.Bytes   `json:"vault_id"`
	CompartmentID     enc.Bytes   `json:"compartment_id"`
	ItemID            enc.Bytes   `json:"item_id"`
	Seq               uint64      `json:"seq"`
	Time              int64       `json:"time"`
	Prev              enc.Bytes   `json:"prev"`
	PolicyGeneration  uint32      `json:"policy_generation"`
	OwnerEpoch        uint32      `json:"owner_epoch"`
	BaseSeq           uint64      `json:"base_seq"`
	Kind              string      `json:"kind"`
	OpIDs             []enc.Bytes `json:"op_ids"`
	BodySHA256        enc.Bytes   `json:"body_sha256"`
	Nonce             enc.Bytes   `json:"nonce"`
	Ciphertext        enc.Bytes   `json:"ciphertext"`
	SignerFingerprint enc.Bytes   `json:"signer_fingerprint"`
	Signature         enc.Bytes   `json:"signature"`
}

// ParseItemEvent strictly parses and validates an item object body.
func ParseItemEvent(data []byte) (*ItemEvent, error) {
	var e ItemEvent
	if err := strictjson.Unmarshal(data, &e); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrInvalidItem, err)
	}
	if err := e.Validate(); err != nil {
		return nil, err
	}
	return &e, nil
}

// MarshalJSON writes op_ids as an empty array rather than null.
func (e *ItemEvent) MarshalJSON() ([]byte, error) {
	type alias ItemEvent
	c := alias(*e)
	if c.OpIDs == nil {
		c.OpIDs = []enc.Bytes{}
	}
	return json.Marshal(&c)
}

// HasBody reports whether the event carries a nonce and ciphertext.
func (e *ItemEvent) HasBody() bool { return len(e.Nonce) != 0 || len(e.Ciphertext) != 0 }

// Live reports whether the event leaves the item present: a put, or a rekey
// that resealed a body.
func (e *ItemEvent) Live() bool {
	return e.Kind == KindPut || (e.Kind == KindRekey && e.HasBody())
}

// Deleted reports whether the event leaves the item removed: a tombstone, or
// an empty rekey that carries a tombstone to a newer generation.
func (e *ItemEvent) Deleted() bool { return !e.Live() }

// Validate checks every structural rule of docs/format.md 15.2. It does not
// check the signature or the body hash.
func (e *ItemEvent) Validate() error {
	bad := func(format string, args ...any) error {
		return fmt.Errorf("%w: %s", ErrInvalidItem, fmt.Sprintf(format, args...))
	}
	if e.Format != ItemFormat || e.Version != ItemVersion {
		return bad("format %q version %d", e.Format, e.Version)
	}
	for name, field := range map[string]struct {
		b    []byte
		size int
	}{
		"vault_id":           {e.VaultID, enc.VaultIDSize},
		"compartment_id":     {e.CompartmentID, enc.VaultIDSize},
		"item_id":            {e.ItemID, ItemIDSize},
		"prev":               {e.Prev, HashSize},
		"body_sha256":        {e.BodySHA256, HashSize},
		"signer_fingerprint": {e.SignerFingerprint, enc.FingerprintSize},
		"signature":          {e.Signature, ItemSignatureSize},
	} {
		if len(field.b) != field.size {
			return bad("%s has %d bytes, want %d", name, len(field.b), field.size)
		}
	}
	if e.Seq == 0 || e.Seq > MaxItemSeq || e.BaseSeq >= e.Seq || e.Time < 0 || e.Time > MaxItemSeq {
		return bad("seq %d, base_seq %d or time %d out of range", e.Seq, e.BaseSeq, e.Time)
	}
	zeroPrev := bytes.Equal(e.Prev, make([]byte, HashSize))
	if (e.Seq == 1) != zeroPrev {
		return bad("prev must be zero exactly for seq 1")
	}
	if len(e.OpIDs) > MaxOpIDs {
		return bad("%d op_ids, at most %d", len(e.OpIDs), MaxOpIDs)
	}
	for i, id := range e.OpIDs {
		if len(id) != OpIDSize {
			return bad("op_id %d has %d bytes", i, len(id))
		}
		for _, other := range e.OpIDs[:i] {
			if bytes.Equal(id, other) {
				return bad("repeated op_id")
			}
		}
	}
	switch e.Kind {
	case KindPut:
		if err := e.validBody(true); err != nil {
			return err
		}
	case KindTombstone:
		if e.HasBody() {
			return bad("a tombstone carries no body")
		}
	case KindRekey:
		if err := e.validBody(e.HasBody()); err != nil {
			return err
		}
	default:
		return bad("unknown kind %q", e.Kind)
	}
	return nil
}

func (e *ItemEvent) validBody(want bool) error {
	if !want {
		if e.HasBody() {
			return fmt.Errorf("%w: unexpected body", ErrInvalidItem)
		}
		return nil
	}
	body := len(e.Ciphertext) - ItemTagSize
	if len(e.Nonce) != ItemNonceSize || len(e.Ciphertext) > MaxItemCiphertext ||
		body < ItemBucket || body%ItemBucket != 0 {
		return fmt.Errorf("%w: body is not a 24-byte nonce and a 4 KiB bucket plus tag within 2 MiB", ErrInvalidItem)
	}
	return nil
}

// ItemAAD is the associated data of an item body (docs/format.md 15.2). Binding
// seq and generation stops a valid ciphertext being replayed as another version.
func ItemAAD(vaultID enc.VaultID, compartmentID enc.CompartmentID, itemID [ItemIDSize]byte, seq uint64, generation uint32) []byte {
	return enc.Enc([]byte("foreversafe/v3/item"), vaultID[:], compartmentID[:], itemID[:], enc.U64(seq), enc.U32(generation))
}

// ItemBodyHash is SHA-256(nonce || ciphertext), the value of body_sha256.
func ItemBodyHash(nonce, ciphertext []byte) [HashSize]byte {
	h := sha256.New()
	h.Write(nonce)
	h.Write(ciphertext)
	var out [HashSize]byte
	copy(out[:], h.Sum(nil))
	return out
}

// CheckBody verifies body_sha256 against the nonce and ciphertext supplied.
func (e *ItemEvent) CheckBody() error {
	want := ItemBodyHash(e.Nonce, e.Ciphertext)
	if !bytes.Equal(e.BodySHA256, want[:]) {
		return ErrBodyHash
	}
	return nil
}

// Message returns the canonical signed bytes (docs/format.md 15.2). The kind
// and every other field are authenticated; the body is covered by body_sha256.
func (e *ItemEvent) Message() []byte {
	opIDs := make([][]byte, len(e.OpIDs))
	for i, id := range e.OpIDs {
		opIDs[i] = id
	}
	return enc.Enc([]byte(ItemEventLabel), e.VaultID, e.CompartmentID, e.ItemID, enc.U64(e.Seq),
		enc.I64(e.Time), e.Prev, enc.U32(e.PolicyGeneration), enc.U32(e.OwnerEpoch),
		enc.U64(e.BaseSeq), []byte(e.Kind), enc.Enc(opIDs...), e.BodySHA256, e.SignerFingerprint)
}

// Hash is SHA-256(enc(message, signature)), the event hash linked by the next event.
func (e *ItemEvent) Hash() [HashSize]byte {
	return sha256.Sum256(enc.Enc(e.Message(), e.Signature))
}

// ItemHead is the highest accepted event of one item.
type ItemHead struct {
	Seq  uint64
	Hash [HashSize]byte
}

// Head returns the head this event would become.
func (e *ItemEvent) Head() ItemHead { return ItemHead{Seq: e.Seq, Hash: e.Hash()} }

// Verdict is the result of comparing an event with a saved head.
type Verdict int

const (
	// VerdictNew means there is no saved head.
	VerdictNew Verdict = iota
	// VerdictSame means the event is the saved head.
	VerdictSame
	// VerdictExtends means the event directly follows the saved head.
	VerdictExtends
	// VerdictJump means the event is further ahead; ancestry must be proved.
	VerdictJump
	// VerdictRollback means the event is older than the saved head.
	VerdictRollback
	// VerdictFork means a different event at a saved position.
	VerdictFork
)

func (v Verdict) String() string {
	return [...]string{"new", "same", "extends", "jump", "rollback", "fork"}[v]
}

// CompareHead compares an event with a saved head (docs/format.md 15.4 step 5).
func CompareHead(saved *ItemHead, e *ItemEvent) Verdict {
	switch {
	case saved == nil:
		return VerdictNew
	case e.Seq < saved.Seq:
		return VerdictRollback
	case e.Seq == saved.Seq:
		if e.Hash() == saved.Hash {
			return VerdictSame
		}
		return VerdictFork
	case e.Seq == saved.Seq+1:
		if bytes.Equal(e.Prev, saved.Hash[:]) {
			return VerdictExtends
		}
		return VerdictFork
	default:
		return VerdictJump
	}
}

// ValidTransition reports whether next may follow prev (nil for a first event).
// A first event is a put; an empty rekey follows only a tombstone or another
// empty rekey; a rekey with a body follows only a put or another such rekey.
// A put may follow anything.
func ValidTransition(prev, next *ItemEvent) bool {
	if prev == nil {
		return next.Kind == KindPut
	}
	if next.Kind == KindRekey {
		if next.HasBody() {
			return prev.Live()
		}
		return prev.Deleted()
	}
	return true
}

// FormatUUID renders 16 bytes as the lowercase UUID text of an object id.
func FormatUUID(id []byte) string {
	h := hex.EncodeToString(id)
	return h[0:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:32]
}

// ItemObjectID is the API object id of an item: item.<compartment uuid>.<32 hex>.
func ItemObjectID(compartment enc.CompartmentID, item [ItemIDSize]byte) string {
	return "item." + FormatUUID(compartment[:]) + "." + hex.EncodeToString(item[:])
}

// ObjectID returns this event's API object id.
func (e *ItemEvent) ObjectID() string {
	var c enc.CompartmentID
	var i [ItemIDSize]byte
	copy(c[:], e.CompartmentID)
	copy(i[:], e.ItemID)
	return ItemObjectID(c, i)
}

// ItemErrorCode maps an item verification error to its hosted-api.md problem code.
func ItemErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrBodyHash):
		return "body_hash_mismatch"
	case errors.Is(err, ErrItemNotExtension):
		return "chain_not_extension"
	case errors.Is(err, ErrStalePolicy):
		return "stale_policy"
	case errors.Is(err, ErrItemOwnerEpoch):
		return "owner_epoch_stale"
	case errors.Is(err, ErrInvalidTransition):
		return "invalid_transition"
	case errors.Is(err, ErrUnauthorisedItem), errors.Is(err, ErrItemSignature):
		return "unauthorised_signer"
	case errors.Is(err, ErrInvalidItem):
		return "invalid_object"
	default:
		return "invalid_object"
	}
}
