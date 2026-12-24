package recordchain

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/strictjson"
)

const (
	RootFormat   = "foreversafe-vault"
	RootVersion1 = 1
	RootVersion2 = 2
	RootVersion3 = 3

	RootKEMPublicSize = 1184
	RootSigPublicSize = 1952
	RootOwnerWrapSize = 1088 + enc.SecretSize + 16
	RootShareWrapSize = 1088 + enc.ShareSize + 16
	RootContentBucket = 4096
)

var (
	ErrInvalidRoot            = errors.New("recordchain: invalid root")
	ErrUnsupportedRootVersion = fmt.Errorf("%w: unsupported version", ErrInvalidRoot)
)

// RootOwner holds the public owner keys and encrypted owner wrap.
type RootOwner struct {
	KEMPublic enc.Bytes `json:"kem_public"`
	SigPublic enc.Bytes `json:"sig_public"`
	Wrap      enc.Bytes `json:"wrap"`
}

// Validate checks the lengths of the owner fields.
func (o *RootOwner) Validate() error {
	if len(o.KEMPublic) != RootKEMPublicSize || len(o.SigPublic) != RootSigPublicSize || len(o.Wrap) != RootOwnerWrapSize {
		return fmt.Errorf("%w: owner key or wrap has the wrong length", ErrInvalidRoot)
	}
	return nil
}

// RootRecovery holds the public recovery policy and encrypted shares.
type RootRecovery struct {
	Threshold uint8       `json:"threshold"`
	Total     uint8       `json:"total"`
	ShareSet  uint32      `json:"share_set"`
	Shares    []RootShare `json:"shares"`
}

// RootShare is a recovery slot and its encrypted share.
type RootShare struct {
	Index       uint8     `json:"index"`
	Fingerprint enc.Bytes `json:"fingerprint"`
	Wrapped     enc.Bytes `json:"wrapped"`
}

// Validate checks recovery policy consistency, indices and field lengths.
func (r *RootRecovery) Validate() error {
	if !validPolicy(r.Threshold, r.Total, r.ShareSet) {
		return fmt.Errorf("%w: invalid recovery policy %d-of-%d set %d", ErrInvalidRoot, r.Threshold, r.Total, r.ShareSet)
	}
	if r.Shares == nil || len(r.Shares) != int(r.Total) {
		return fmt.Errorf("%w: %d shares for total %d", ErrInvalidRoot, len(r.Shares), r.Total)
	}
	for i, share := range r.Shares {
		if int(share.Index) != i+1 {
			return fmt.Errorf("%w: share %d has index %d", ErrInvalidRoot, i+1, share.Index)
		}
		if len(share.Fingerprint) != enc.FingerprintSize || len(share.Wrapped) != RootShareWrapSize {
			return fmt.Errorf("%w: share %d has the wrong length", ErrInvalidRoot, i+1)
		}
	}
	return nil
}

// ValidateRootContent checks the sealed root content envelope, not its authenticity.
func ValidateRootContent(content Content) error {
	if len(content.Nonce) != ItemNonceSize {
		return fmt.Errorf("%w: content nonce must be %d bytes", ErrInvalidRoot, ItemNonceSize)
	}
	body := len(content.Ciphertext) - ItemTagSize
	if body < RootContentBucket || body%RootContentBucket != 0 {
		return fmt.Errorf("%w: content ciphertext must contain whole %d-byte buckets plus tag", ErrInvalidRoot, RootContentBucket)
	}
	return nil
}

// ValidateRootAuditStructure checks event envelopes without verifying their contents, links or signatures.
func ValidateRootAuditStructure(audit []Event) error {
	if len(audit) == 0 {
		return fmt.Errorf("%w: audit is empty", ErrInvalidRoot)
	}
	if len(audit) > 256 {
		return fmt.Errorf("%w: audit exceeds 256 events", ErrInvalidRoot)
	}
	for i := range audit {
		if err := validateAuditEventFields(&audit[i], i); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidRoot, err)
		}
		if err := validateAuditEventType(&audit[i], i); err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidRoot, err)
		}
	}
	return nil
}

func validateRootAuditContents(id enc.VaultID, audit []Event) error {
	var prevHash [HashSize]byte
	var state auditPayloadState
	for i := range audit {
		event := &audit[i]
		if i == 0 && event.Type == EventPrivateCheckpoint {
			fields, err := enc.Dec(event.Payload)
			if err != nil || len(fields) != 4 || len(fields[0]) != 8 ||
				len(fields[1]) != HashSize || len(fields[2]) != 4 || len(fields[3]) != HashSize ||
				event.Seq != binary.BigEndian.Uint64(fields[0])+1 ||
				!bytes.Equal(event.Prev, fields[1]) {
				return fmt.Errorf("%w: audit event %d invalid private_checkpoint", ErrInvalidRoot, i)
			}
			prevHash = event.Hash(id)
		} else if i == 0 && !bytes.Equal(event.Prev, prevHash[:]) {
			return fmt.Errorf("%w: audit event %d does not link to the initial head", ErrInvalidRoot, i)
		} else if i > 0 && audit[0].Type == EventPrivateCheckpoint &&
			event.Seq != audit[0].Seq+uint64(i) {
			return fmt.Errorf("%w: audit event %d has a non-consecutive compacted sequence", ErrInvalidRoot, i)
		} else if i > 0 && !bytes.Equal(event.Prev, prevHash[:]) {
			return fmt.Errorf("%w: audit event %d does not link to its predecessor", ErrInvalidRoot, i)
		}
		fields, err := enc.Dec(event.Payload)
		if err != nil {
			return fmt.Errorf("%w: audit event %d payload: %v", ErrInvalidRoot, i, err)
		}
		if err := state.apply(event, fields); err != nil {
			return fmt.Errorf("%w: audit event %d payload: %v", ErrInvalidRoot, i, err)
		}
		prevHash = event.Hash(id)
	}
	return nil
}

// ParseRootPublicFields checks root envelope structure, not the complete root.
func ParseRootPublicFields(data []byte) (enc.VaultID, error) {
	var id enc.VaultID
	var fields map[string]json.RawMessage
	if err := strictjson.Unmarshal(data, &fields); err != nil {
		return id, fmt.Errorf("%w: invalid JSON: %v", ErrInvalidRoot, err)
	}
	for key := range fields {
		for _, canonical := range []string{"format", "version", "vault_id", "created", "owner", "recovery", "content", "private_records", "compartments", "audit"} {
			if key != canonical && strings.EqualFold(key, canonical) {
				return id, fmt.Errorf("%w: non-canonical root field %q", ErrInvalidRoot, key)
			}
		}
	}
	var encodedID enc.Bytes
	if err := json.Unmarshal(fields["vault_id"], &encodedID); err != nil || len(encodedID) != len(id) {
		return id, fmt.Errorf("%w: vault ID", ErrInvalidRoot)
	}
	copy(id[:], encodedID)
	var format *string
	if err := json.Unmarshal(fields["format"], &format); err != nil || format == nil || *format != RootFormat {
		return id, fmt.Errorf("%w: format", ErrInvalidRoot)
	}
	var version *int64
	if err := json.Unmarshal(fields["version"], &version); err != nil || version == nil {
		return id, fmt.Errorf("%w: version", ErrInvalidRoot)
	}
	if *version != RootVersion1 && *version != RootVersion2 && *version != RootVersion3 {
		return id, ErrUnsupportedRootVersion
	}
	var created *int64
	if err := json.Unmarshal(fields["created"], &created); err != nil || created == nil || *created < 0 || *created > enc.MaxJSONInteger {
		return id, fmt.Errorf("%w: creation time", ErrInvalidRoot)
	}
	var owner *RootOwner
	if err := strictjson.Unmarshal(fields["owner"], &owner); err != nil || owner == nil {
		return id, fmt.Errorf("%w: owner", ErrInvalidRoot)
	}
	if err := owner.Validate(); err != nil {
		return id, err
	}
	var recovery *RootRecovery
	if err := strictjson.Unmarshal(fields["recovery"], &recovery); err != nil || recovery == nil {
		return id, fmt.Errorf("%w: recovery", ErrInvalidRoot)
	}
	if err := recovery.Validate(); err != nil {
		return id, err
	}
	var content *Content
	if err := strictjson.Unmarshal(fields["content"], &content); err != nil || content == nil {
		return id, fmt.Errorf("%w: content", ErrInvalidRoot)
	}
	if err := ValidateRootContent(*content); err != nil {
		return id, err
	}
	var audit []Event
	if err := strictjson.Unmarshal(fields["audit"], &audit); err != nil {
		return id, fmt.Errorf("%w: audit", ErrInvalidRoot)
	}
	if err := ValidateRootAuditStructure(audit); err != nil {
		return id, err
	}
	if err := validateRootAuditContents(id, audit); err != nil {
		return id, err
	}
	return id, nil
}
