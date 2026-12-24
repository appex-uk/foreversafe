// Package recordchain verifies ForeverSafe audit chains without decryption.
package recordchain

import (
	"bytes"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

const (
	HashSize            = sha256.Size
	KEMPublicSize       = 1184
	MaxAuditPayload     = 8192
	PrivateAuditContext = "foreversafe/v2/audit"
	AuditContext        = "foreversafe/v1/audit"
)

var (
	ErrEmptyChain      = errors.New("recordchain: chain is empty")
	ErrBadEvent        = errors.New("recordchain: malformed event")
	ErrBadSequence     = errors.New("recordchain: sequence numbers are not consecutive")
	ErrBrokenLink      = errors.New("recordchain: event does not link to its predecessor")
	ErrBadSignature    = errors.New("recordchain: signature does not verify")
	ErrBadPayload      = errors.New("recordchain: invalid payload")
	ErrBadProof        = errors.New("recordchain: owner replacement proof does not verify")
	ErrUnexpectedOwner = errors.New("recordchain: final signer is not the vault owner")
	ErrContentMismatch = errors.New("recordchain: content hash mismatch")
	ErrRollback        = errors.New("recordchain: chain rollback")
	ErrFork            = errors.New("recordchain: chain fork")
)

const (
	EventVaultCreated         = "vault_created"
	EventContentUpdated       = "content_updated"
	EventRecoveryReconfigured = "recovery_reconfigured"
	EventOwnerReplaced        = "owner_replaced"
	EventRiskAcknowledged     = "risk_acknowledged"
	EventCompartmentCreated   = "compartment_created"
	EventCompartmentRenamed   = "compartment_renamed"
	EventCompartmentDeleted   = "compartment_deleted"
	EventItemMoved            = "item_moved"
	EventFormatMigrated       = "format_migrated"
	EventPrivateCheckpoint    = "private_checkpoint"
)

type TimeProof struct {
	Service string    `json:"service"`
	Proof   enc.Bytes `json:"proof"`
}

type Event struct {
	Seq           uint64     `json:"seq"`
	Time          int64      `json:"time"`
	Type          string     `json:"type"`
	Prev          enc.Bytes  `json:"prev"`
	ContentSHA256 enc.Bytes  `json:"content_sha256"`
	Payload       enc.Bytes  `json:"payload"`
	Signature     enc.Bytes  `json:"signature"`
	TimeProof     *TimeProof `json:"time_proof,omitempty"`
}

func (e *Event) message(id enc.VaultID) []byte {
	return enc.Enc([]byte("foreversafe/v1/audit-event"), id[:], enc.U64(e.Seq), enc.I64(e.Time),
		[]byte(e.Type), e.Prev, e.ContentSHA256, e.Payload)
}

// Message returns the canonical bytes signed for an audit event.
func (e *Event) Message(id enc.VaultID) []byte { return e.message(id) }

func (e *Event) Hash(id enc.VaultID) [HashSize]byte {
	return sha256.Sum256(enc.Enc(e.message(id), e.Signature))
}

type Head struct {
	Seq  uint64
	Hash [HashSize]byte
}

// VerifyOptions supplies the expected owner, content hash and optional proof checker.
type VerifyOptions struct {
	OwnerSigPublic []byte
	ContentSHA256  [HashSize]byte
	// VerifyOwnerProof must authenticate the proof using the vault secret. Hosted callers leave it nil.
	// If nil, replacements remain unproven.
	VerifyOwnerProof func(id enc.VaultID, prev, newSigPublic, proof []byte) bool
}

type Report struct {
	Length        int
	Head          Head
	Threshold     uint8
	Total         uint8
	ShareSet      uint32
	Unproven      []uint64
	ProofsChecked bool
	hashes        [][HashSize]byte
}

func (r *Report) Extends(seen Head) error {
	if seen.Seq >= uint64(len(r.hashes)) {
		return ErrRollback
	}
	if r.hashes[seen.Seq] != seen.Hash {
		return ErrFork
	}
	return nil
}

func ChainHead(id enc.VaultID, chain []Event) (Head, error) {
	if len(chain) == 0 {
		return Head{}, ErrEmptyChain
	}
	last := &chain[len(chain)-1]
	return Head{Seq: last.Seq, Hash: last.Hash(id)}, nil
}

func ParseEnvelope(data []byte, v any) error {
	if err := strictjson.Unmarshal(data, v); err != nil {
		return fmt.Errorf("recordchain: strict JSON: %w", err)
	}
	return nil
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if s[i] != '-' {
				return false
			}
		} else if s[i] < '0' || s[i] > 'f' ||
			(s[i] > '9' && s[i] < 'a') {
			return false
		}
	}
	return true
}

func validPolicy(threshold, total uint8, shareSet uint32) bool {
	return shareSet != 0 && ((threshold == 0 && total == 0) ||
		(threshold >= 2 && total >= threshold && total <= enc.MaxShares))
}

func parsePolicy(fields [][]byte) (threshold, total uint8, shareSet uint32, err error) {
	if len(fields) < 3 || len(fields[0]) != 1 || len(fields[1]) != 1 || len(fields[2]) != 4 {
		return 0, 0, 0, ErrBadPayload
	}
	threshold, total = fields[0][0], fields[1][0]
	shareSet = binary.BigEndian.Uint32(fields[2])
	if !validPolicy(threshold, total, shareSet) {
		return 0, 0, 0, fmt.Errorf("%w: policy %d-of-%d set %d", ErrBadPayload, threshold, total, shareSet)
	}
	return threshold, total, shareSet, nil
}

func parseSigPublic(b []byte) (*mldsa.PublicKey, error) {
	pub, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
	if err != nil {
		return nil, fmt.Errorf("%w: signing key: %v", ErrBadPayload, err)
	}
	return pub, nil
}

func validateAuditEventFields(e *Event, i int) error {
	if !(i == 0 && e.Type == EventPrivateCheckpoint) && e.Seq != uint64(i) {
		return fmt.Errorf("%w: event %d has seq %d", ErrBadSequence, i, e.Seq)
	}
	if len(e.Prev) != HashSize || len(e.ContentSHA256) != HashSize ||
		len(e.Payload) > MaxAuditPayload || e.Time < 0 || len(e.Signature) == 0 {
		return fmt.Errorf("%w: event %d", ErrBadEvent, i)
	}
	return nil
}

func validateAuditEventType(e *Event, i int) error {
	if i == 0 && e.Type != EventVaultCreated && e.Type != EventPrivateCheckpoint {
		return fmt.Errorf("%w: first event must be %s or %s", ErrBadEvent, EventVaultCreated, EventPrivateCheckpoint)
	}
	if i > 0 && (e.Type == EventVaultCreated || e.Type == EventPrivateCheckpoint) {
		return fmt.Errorf("%w: %s only allowed first", ErrBadEvent, EventVaultCreated)
	}
	switch e.Type {
	case EventVaultCreated, EventContentUpdated, EventRecoveryReconfigured, EventOwnerReplaced,
		EventRiskAcknowledged, EventCompartmentCreated, EventCompartmentRenamed, EventCompartmentDeleted,
		EventItemMoved, EventFormatMigrated, EventPrivateCheckpoint:
		return nil
	default:
		return fmt.Errorf("%w: unknown type %q", ErrBadEvent, e.Type)
	}
}

type auditPayloadState struct {
	threshold, total uint8
	shareSet         uint32
	signer           *mldsa.PublicKey
	signerBytes      []byte
}

func (s *auditPayloadState) apply(e *Event, fields [][]byte) error {
	switch e.Type {
	case EventPrivateCheckpoint:
		if len(fields) != 4 || len(fields[0]) != 8 || len(fields[1]) != HashSize ||
			len(fields[2]) != 4 || len(fields[3]) != HashSize {
			return fmt.Errorf("%w: private_checkpoint needs covered sequence, head, generation and slot hash", ErrBadPayload)
		}
	case EventVaultCreated:
		threshold, total, shareSet, err := parsePolicy(fields)
		if err != nil {
			return err
		}
		if (len(fields) != 4 && len(fields) != 5) || shareSet != 1 ||
			(len(fields) == 5 && !validUUID(string(fields[4]))) {
			return fmt.Errorf("%w: vault_created needs policy, signing key and optional compartment UUID", ErrBadPayload)
		}
		s.signer, err = parseSigPublic(fields[3])
		if err != nil {
			return err
		}
		s.signerBytes = fields[3]
		s.threshold, s.total, s.shareSet = threshold, total, shareSet
	case EventContentUpdated, EventFormatMigrated:
		if len(e.Payload) != 0 {
			return fmt.Errorf("%w: %s has no payload", ErrBadPayload, e.Type)
		}
	case EventCompartmentCreated, EventCompartmentRenamed, EventCompartmentDeleted:
		if len(fields) != 1 || !validUUID(string(fields[0])) {
			return fmt.Errorf("%w: compartment event requires one UUID", ErrBadPayload)
		}
	case EventItemMoved:
		if len(fields) != 2 || !validUUID(string(fields[0])) || !validUUID(string(fields[1])) ||
			bytes.Equal(fields[0], fields[1]) {
			return fmt.Errorf("%w: item move requires two distinct UUIDs", ErrBadPayload)
		}
	case EventRecoveryReconfigured:
		threshold, total, shareSet, err := parsePolicy(fields)
		if err != nil {
			return err
		}
		if len(fields) != 3 || shareSet != s.shareSet+1 || (threshold == 0 && s.total != 0) {
			return fmt.Errorf("%w: share set must increase by exactly one", ErrBadPayload)
		}
		s.threshold, s.total, s.shareSet = threshold, total, shareSet
	case EventOwnerReplaced:
		if len(fields) != 3 || len(fields[1]) != KEMPublicSize || len(fields[2]) != HashSize {
			return fmt.Errorf("%w: owner_replaced needs signing key, KEM key and proof", ErrBadPayload)
		}
		var err error
		s.signer, err = parseSigPublic(fields[0])
		if err != nil {
			return err
		}
		s.signerBytes = fields[0]
	case EventRiskAcknowledged:
		if len(fields) != 2 || len(fields[0]) != 4 || len(fields[1]) != 1 ||
			(fields[1][0] != 0 && fields[1][0] != 1) {
			return fmt.Errorf("%w: risk_acknowledged needs text version and recovery configuration", ErrBadPayload)
		}
	default:
		return fmt.Errorf("%w: unknown type %q", ErrBadEvent, e.Type)
	}
	return nil
}

// CompactRootCheckpoint appends an owner-signed checkpoint and returns a compacted
// chain beginning at that checkpoint. It does not mutate the input chain.
func CompactRootCheckpoint(id enc.VaultID, chain []Event, at int64, contentSHA256 [HashSize]byte,
	signer *mldsa.PrivateKey) ([]Event, error) {
	if len(chain) == 0 {
		return nil, ErrEmptyChain
	}
	covered := &chain[len(chain)-1]
	coveredHead := covered.Hash(id)
	payload := enc.Enc(enc.U64(covered.Seq), coveredHead[:], enc.U32(0), make([]byte, HashSize))
	e := Event{
		Seq: covered.Seq + 1, Time: at, Type: EventPrivateCheckpoint, Prev: coveredHead[:],
		ContentSHA256: contentSHA256[:], Payload: payload,
	}
	var err error
	e.Signature, err = signer.Sign(nil, e.message(id), &mldsa.Options{Context: AuditContext})
	if err != nil {
		return nil, fmt.Errorf("%w: signing checkpoint: %v", ErrBadSignature, err)
	}
	out := []Event{e}
	return out, nil
}

// Verify checks a root audit chain, using the optional trusted owner-proof verifier.
func Verify(id enc.VaultID, chain []Event, opts VerifyOptions) (*Report, error) {
	if len(chain) == 0 {
		return nil, ErrEmptyChain
	}
	rep := &Report{Length: len(chain), ProofsChecked: opts.VerifyOwnerProof != nil}
	var state auditPayloadState
	var prevHash [HashSize]byte

	for i := range chain {
		e := &chain[i]
		if err := validateAuditEventFields(e, i); err != nil {
			return nil, err
		}
		if i == 0 && e.Type == EventPrivateCheckpoint {
			fields, err := enc.Dec(e.Payload)
			if err != nil || len(fields) != 4 || len(fields[0]) != 8 || len(fields[1]) != HashSize ||
				len(fields[2]) != 4 || len(fields[3]) != HashSize {
				return nil, fmt.Errorf("%w: invalid private_checkpoint payload", ErrBadPayload)
			}
			if e.Seq != binary.BigEndian.Uint64(fields[0])+1 || !bytes.Equal(e.Prev, fields[1]) {
				return nil, fmt.Errorf("%w: checkpoint sequence or covered head", ErrBadPayload)
			}
			if len(opts.OwnerSigPublic) != 0 {
				state.signer, err = parseSigPublic(opts.OwnerSigPublic)
				if err != nil {
					return nil, err
				}
				state.signerBytes = opts.OwnerSigPublic
			}
			prevHash = e.Hash(id)
		} else if i == 0 && !bytes.Equal(e.Prev, prevHash[:]) {
			return nil, fmt.Errorf("%w: event %d", ErrBrokenLink, i)
		} else if i > 0 {
			if chain[0].Type == EventPrivateCheckpoint && e.Seq != chain[0].Seq+uint64(i) {
				return nil, fmt.Errorf("%w: event %d", ErrBadSequence, i)
			}
			if !bytes.Equal(e.Prev, prevHash[:]) {
				return nil, fmt.Errorf("%w: event %d", ErrBrokenLink, i)
			}
		}
		fields, err := enc.Dec(e.Payload)
		if err != nil {
			return nil, fmt.Errorf("%w: event %d: %v", ErrBadPayload, i, err)
		}
		if err := validateAuditEventType(e, i); err != nil {
			return nil, err
		}

		if err := state.apply(e, fields); err != nil {
			return nil, err
		}
		if e.Type == EventOwnerReplaced {
			if opts.VerifyOwnerProof != nil {
				if !opts.VerifyOwnerProof(id, e.Prev, fields[0], fields[2]) {
					return nil, fmt.Errorf("%w: event %d", ErrBadProof, i)
				}
			} else {
				rep.Unproven = append(rep.Unproven, e.Seq)
			}
		}

		if err := mldsa.Verify(state.signer, e.message(id), e.Signature, &mldsa.Options{Context: AuditContext}); err != nil {
			return nil, fmt.Errorf("%w: event %d", ErrBadSignature, i)
		}
		prevHash = e.Hash(id)
		rep.hashes = append(rep.hashes, prevHash)
	}

	last := &chain[len(chain)-1]
	if !bytes.Equal(state.signerBytes, opts.OwnerSigPublic) {
		return nil, ErrUnexpectedOwner
	}
	if !bytes.Equal(last.ContentSHA256, opts.ContentSHA256[:]) {
		return nil, ErrContentMismatch
	}
	rep.Threshold, rep.Total, rep.ShareSet = state.threshold, state.total, state.shareSet
	rep.Head = Head{Seq: last.Seq, Hash: prevHash}
	return rep, nil
}

// PrivateEvent and PrivateRecord are the public envelope types for hosted
// verification. Their ciphertext fields remain opaque.
type PrivateEvent struct {
	Seq               uint64    `json:"seq"`
	Time              int64     `json:"time"`
	Type              string    `json:"type"`
	Prev              enc.Bytes `json:"prev"`
	PolicyGeneration  uint32    `json:"policy_generation"`
	RecordGeneration  uint32    `json:"record_generation"`
	RecordSHA256      enc.Bytes `json:"record_sha256"`
	Payload           enc.Bytes `json:"payload"`
	SignerFingerprint enc.Bytes `json:"signer_fingerprint"`
	Signature         enc.Bytes `json:"signature"`
}

type PrivateOwnerWrap struct {
	Nonce      enc.Bytes `json:"nonce"`
	Ciphertext enc.Bytes `json:"ciphertext"`
}

type CompartmentSlot struct {
	Index       uint32    `json:"index"`
	Fingerprint enc.Bytes `json:"fingerprint"`
	KEMPublic   enc.Bytes `json:"kem_public"`
	SigPublic   enc.Bytes `json:"sig_public"`
	Wrapped     enc.Bytes `json:"wrapped"`
	RetiredAt   uint32    `json:"retired_at,omitempty"`
}

// Content is an opaque encrypted body.
type Content struct {
	Nonce      enc.Bytes `json:"nonce"`
	Ciphertext enc.Bytes `json:"ciphertext"`
}

type PrivateRecord struct {
	Version          string            `json:"version"`
	CompartmentID    string            `json:"compartment_id"`
	PolicyGeneration uint32            `json:"policy_generation"`
	RecordGeneration uint32            `json:"record_generation"`
	OwnerWrap        PrivateOwnerWrap  `json:"owner_wrap"`
	Slots            []CompartmentSlot `json:"slots"`
	RetiredSlots     []CompartmentSlot `json:"retired_slots,omitempty"`
	Record           Content           `json:"record"`
	Audit            []PrivateEvent    `json:"audit"`
}

type PrivateHead struct {
	Seq  uint64
	Hash [HashSize]byte
}

// FoldSlots derives slot fingerprints from events without authenticating them.
// VerifyOwners must succeed before the result is trusted.
func FoldSlots(audit []PrivateEvent) (map[uint32][]byte, map[uint32][]byte, error) {
	active := map[uint32][]byte{}
	retired := map[uint32][]byte{}
	for _, event := range audit {
		fields, err := enc.Dec(event.Payload)
		if err != nil {
			return nil, nil, errors.New("private slot event payload")
		}
		switch event.Type {
		case PrivateEventRecipientEnrolled:
			if len(fields) != 2 || len(fields[0]) != 4 || len(fields[1]) != enc.FingerprintSize {
				return nil, nil, errors.New("private recipient enrolment payload")
			}
			index := binary.BigEndian.Uint32(fields[0])
			if _, exists := active[index]; exists {
				return nil, nil, errors.New("duplicate enrolled recipient slot")
			}
			active[index] = slices.Clone(fields[1])
		case PrivateEventRecipientRevoked:
			if len(fields) != 1 || len(fields[0]) != 4 {
				return nil, nil, errors.New("private recipient revocation payload")
			}
			index := binary.BigEndian.Uint32(fields[0])
			fingerprint, exists := active[index]
			if !exists {
				return nil, nil, errors.New("revoked recipient slot was not active")
			}
			delete(active, index)
			retired[index] = fingerprint
		}
	}
	return active, retired, nil
}

// Message returns the existing canonical signed bytes for a private event.
func (e *PrivateEvent) Message(compartmentID enc.CompartmentID) []byte {
	return enc.Enc([]byte("foreversafe/v2/compartment-event"), compartmentID[:], enc.U64(e.Seq),
		enc.I64(e.Time), e.Prev, enc.U32(e.PolicyGeneration), enc.U32(e.RecordGeneration),
		e.RecordSHA256, e.Payload, e.SignerFingerprint)
}

func (r *PrivateRecord) RecordHash() [HashSize]byte {
	return sha256.Sum256(enc.Enc(r.Record.Nonce, r.Record.Ciphertext))
}

func ParsePrivateRecord(data []byte) (*PrivateRecord, error) {
	var r PrivateRecord
	if err := strictjson.Unmarshal(data, &r); err != nil {
		return nil, fmt.Errorf("private record: %w", err)
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return &r, nil
}

// Validate checks the structural constraints of a private record.
func (r *PrivateRecord) Validate() error {
	const (
		nonceSize           = 24
		tagSize             = 16
		privateRecordBucket = 4096
	)
	if (r.Version != "2" && r.Version != "3") || !validPrivateUUID(r.CompartmentID) ||
		len(r.OwnerWrap.Nonce) != nonceSize || len(r.OwnerWrap.Ciphertext) == 0 ||
		len(r.Record.Nonce) != nonceSize {
		return errors.New("malformed private record")
	}
	if len(r.OwnerWrap.Ciphertext) != enc.SecretSize+tagSize {
		return errors.New("malformed private owner wrap")
	}
	body := len(r.Record.Ciphertext) - tagSize
	if body < privateRecordBucket || body%privateRecordBucket != 0 {
		return errors.New("private record ciphertext is not a 4 KiB bucket plus tag")
	}
	if err := validSlotLists(r.Slots, r.RetiredSlots); err != nil {
		return err
	}
	return nil
}

// validSlotLists checks the structure of the active and retired slot lists:
// non-zero unique indices across both, bound fingerprints sizes, key sizes,
// and a wrapped DEK on active slots only.
func validSlotLists(slots, retired []CompartmentSlot) error {
	const signingKeySize = 1952
	if len(slots)+len(retired) > 64 {
		return errors.New("compartment slot count exceeds 64")
	}
	indices := map[uint32]bool{}
	for _, slot := range slots {
		if slot.Index == 0 || indices[slot.Index] ||
			len(slot.Fingerprint) != enc.FingerprintSize ||
			len(slot.KEMPublic) != KEMPublicSize || len(slot.SigPublic) != signingKeySize ||
			len(slot.Wrapped) == 0 {
			return errors.New("malformed compartment slot")
		}
		indices[slot.Index] = true
	}
	for _, slot := range retired {
		if slot.Index == 0 || indices[slot.Index] ||
			len(slot.Fingerprint) != enc.FingerprintSize ||
			len(slot.KEMPublic) != KEMPublicSize || len(slot.SigPublic) != signingKeySize ||
			len(slot.Wrapped) != 0 || slot.RetiredAt == 0 {
			return errors.New("malformed retired compartment slot")
		}
		indices[slot.Index] = true
	}
	return nil
}

func validPrivateUUID(id string) bool {
	return validUUID(id) && id[14] == '4' && strings.ContainsRune("89ab", rune(id[19]))
}

// ParseCompartmentID decodes the compartment ID used in private chain messages.
func ParseCompartmentID(id string) (enc.CompartmentID, error) {
	var out enc.CompartmentID
	if len(id) != 36 {
		return out, errors.New("invalid compartment id")
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(id, "-", ""))
	if err != nil || len(raw) != len(out) {
		return out, errors.New("invalid compartment id")
	}
	copy(out[:], raw)
	return out, nil
}

// ChainHead returns the latest private event's sequence and hash.
func (r *PrivateRecord) ChainHead(_ enc.VaultID) (PrivateHead, error) {
	id, err := ParseCompartmentID(r.CompartmentID)
	if err != nil {
		return PrivateHead{}, err
	}
	if len(r.Audit) == 0 {
		return PrivateHead{}, ErrEmptyChain
	}
	last := &r.Audit[len(r.Audit)-1]
	hash := sha256.Sum256(enc.Enc(last.Message(id), last.Signature))
	return PrivateHead{Seq: last.Seq, Hash: hash}, nil
}

// Extends checks a previously accepted private event head.
func (r *PrivateRecord) Extends(_ enc.VaultID, seen PrivateHead) error {
	id, err := ParseCompartmentID(r.CompartmentID)
	if err != nil {
		return err
	}
	if seen.Seq >= uint64(len(r.Audit)) {
		return ErrRollback
	}
	event := &r.Audit[seen.Seq]
	if sha256.Sum256(enc.Enc(event.Message(id), event.Signature)) != seen.Hash {
		return ErrFork
	}
	return nil
}

// MarshalJSON uses the standard JSON representation of the record envelope.
func (r *PrivateRecord) MarshalJSON() ([]byte, error) {
	type alias PrivateRecord
	return json.Marshal((*alias)(r))
}

const (
	PrivateEventCreated            = "private_record_created"
	PrivateEventRecipientRevoked   = "private_recipient_revoked"
	PrivateEventCompartmentRenamed = "private_compartment_renamed"
	PrivateEventItemAdded          = "private_item_added"
	PrivateEventItemUpdated        = "private_item_updated"
	PrivateEventItemRemoved        = "private_item_removed"
	PrivateEventItemRenamed        = "private_item_renamed"
	PrivateEventRecipientEnrolled  = "private_recipient_enrolled"
)

// privateOwnerFingerprint mirrors the owner-slot fingerprint without importing crypto.
func privateOwnerFingerprint(pub []byte) [enc.FingerprintSize]byte {
	sum := sha256.Sum256(enc.Enc([]byte("foreversafe/v2/owner"), pub))
	var out [enc.FingerprintSize]byte
	copy(out[:], sum[:enc.FingerprintSize])
	return out
}

// CompartmentFingerprint verifies the binding from a slot to a compartment.
func CompartmentFingerprint(vaultID enc.VaultID, compartmentID enc.CompartmentID, kemPublic, sigPublic []byte) [enc.FingerprintSize]byte {
	sum := sha256.Sum256(enc.Enc([]byte("foreversafe/v2/recipient"), vaultID[:],
		compartmentID[:], kemPublic, sigPublic))
	var out [enc.FingerprintSize]byte
	copy(out[:], sum[:enc.FingerprintSize])
	return out
}

// Verify validates a private record against one owner signing key.
func (r *PrivateRecord) Verify(vaultID enc.VaultID, ownerSigPublic []byte) error {
	return r.VerifyOwners(vaultID, [][]byte{ownerSigPublic})
}

// VerifyOwners validates a private record against an owner signing-key history.
func (r *PrivateRecord) VerifyOwners(vaultID enc.VaultID, ownerSigPublics [][]byte) error {
	if err := r.Validate(); err != nil {
		return err
	}
	compartmentID, err := ParseCompartmentID(r.CompartmentID)
	if err != nil {
		return err
	}
	var prev [HashSize]byte
	for i := range r.Audit {
		e := &r.Audit[i]
		if e.Seq != uint64(i) || e.Time < 0 || e.PolicyGeneration > r.PolicyGeneration ||
			e.RecordGeneration > r.RecordGeneration || len(e.Prev) != HashSize ||
			len(e.RecordSHA256) != HashSize || len(e.SignerFingerprint) != enc.FingerprintSize ||
			len(e.Signature) == 0 || !bytes.Equal(e.Prev, prev[:]) {
			return fmt.Errorf("private record audit event %d", i)
		}
		recordHash := r.RecordHash()
		if i == len(r.Audit)-1 && !bytes.Equal(e.RecordSHA256, recordHash[:]) {
			return errors.New("private record hash mismatch")
		}
		fields, err := enc.Dec(e.Payload)
		if err != nil {
			return fmt.Errorf("private audit payload: %v", err)
		}
		switch e.Type {
		case PrivateEventCreated:
			if len(fields) != 0 {
				return errors.New("private creation payload")
			}
		case PrivateEventRecipientEnrolled:
			if len(fields) != 2 || len(fields[0]) != 4 || len(fields[1]) != enc.FingerprintSize {
				return errors.New("private recipient enrolment payload")
			}
		case PrivateEventRecipientRevoked:
			if len(fields) != 1 || len(fields[0]) != 4 {
				return errors.New("private recipient revocation payload")
			}
		case PrivateEventCompartmentRenamed:
			if len(fields) != 1 || len(fields[0]) == 0 {
				return errors.New("private compartment rename payload")
			}
		case PrivateEventItemAdded, PrivateEventItemUpdated, PrivateEventItemRemoved, PrivateEventItemRenamed:
			if len(fields) != 1 || !validPrivateUUID(string(fields[0])) {
				return errors.New("private item payload")
			}
		default:
			return fmt.Errorf("unknown private audit event %q", e.Type)
		}

		var pub *mldsa.PublicKey
		ownerMatched := false
		for _, ownerSigPublic := range ownerSigPublics {
			ownerFP := privateOwnerFingerprint(ownerSigPublic)
			if bytes.Equal(e.SignerFingerprint, ownerFP[:]) {
				pub, err = mldsa.NewPublicKey(mldsa.MLDSA65(), ownerSigPublic)
				if err != nil {
					return errors.New("owner signing key")
				}
				ownerMatched = true
				break
			}
		}
		if !ownerMatched {
			matched := false
			for _, slot := range r.Slots {
				if bytes.Equal(e.SignerFingerprint, slot.Fingerprint) {
					want := CompartmentFingerprint(vaultID, compartmentID, slot.KEMPublic, slot.SigPublic)
					if !bytes.Equal(slot.Fingerprint, want[:]) {
						return errors.New("compartment slot fingerprint mismatch")
					}
					if e.PolicyGeneration > r.PolicyGeneration {
						return errors.New("event uses a future policy generation")
					}
					matched = true
					pub, err = mldsa.NewPublicKey(mldsa.MLDSA65(), slot.SigPublic)
					if err != nil {
						return errors.New("recipient signing key")
					}
					break
				}
			}
			if !matched {
				for _, slot := range r.RetiredSlots {
					if bytes.Equal(e.SignerFingerprint, slot.Fingerprint) && slot.RetiredAt > e.PolicyGeneration {
						want := CompartmentFingerprint(vaultID, compartmentID, slot.KEMPublic, slot.SigPublic)
						if !bytes.Equal(slot.Fingerprint, want[:]) {
							return errors.New("compartment slot fingerprint mismatch")
						}
						matched = true
						pub, err = mldsa.NewPublicKey(mldsa.MLDSA65(), slot.SigPublic)
						if err != nil {
							return errors.New("recipient signing key")
						}
						break
					}
				}
			}
			if !matched {
				return errors.New("signer is not an authorised private recipient")
			}
		}
		if (e.Type == PrivateEventRecipientEnrolled || e.Type == PrivateEventRecipientRevoked) && !ownerMatched {
			return errors.New("owner-only private event signed by recipient")
		}
		message := e.Message(compartmentID)
		if err := mldsa.Verify(pub, message, e.Signature, &mldsa.Options{Context: PrivateAuditContext}); err != nil {
			return errors.New("private record signature")
		}
		prev = sha256.Sum256(enc.Enc(message, e.Signature))
	}
	if len(r.Audit) == 0 || r.Version != "3" {
		return nil
	}
	active, retired, err := FoldSlots(r.Audit)
	if err != nil {
		return err
	}
	if len(active) != len(r.Slots) {
		return errors.New("active recipient slot set mismatch")
	}
	for _, slot := range r.Slots {
		fingerprint, exists := active[slot.Index]
		if !exists || !bytes.Equal(fingerprint, slot.Fingerprint) {
			return errors.New("active recipient slot mismatch")
		}
	}
	if len(retired) != len(r.RetiredSlots) {
		return errors.New("retired recipient slot set mismatch")
	}
	return nil
}
