// Package vault implements the ForeverSafe vault model on top of the crypto
// core. This file holds the signed, hash-chained audit log (docs/format.md
// section 6).
package vault

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"slices"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

// Event types.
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
)

const (
	auditMessageLabel = "foreversafe/v1/audit-event"
	auditContext      = "foreversafe/v1/audit"
	maxPayload        = recordchain.MaxAuditPayload
	hashSize          = sha256.Size
	kemPublicSize     = recordchain.RootKEMPublicSize
)

// Verification failures.
var (
	ErrEmptyChain      = errors.New("audit: chain is empty")
	ErrBadEvent        = errors.New("audit: malformed event")
	ErrBadSequence     = errors.New("audit: sequence numbers are not consecutive from 0")
	ErrBrokenLink      = errors.New("audit: event does not link to its predecessor")
	ErrBadSignature    = errors.New("audit: signature does not verify under the signer in force")
	ErrBadPayload      = errors.New("audit: invalid payload for event type")
	ErrBadProof        = errors.New("audit: owner replacement proof does not verify")
	ErrUnexpectedOwner = errors.New("audit: final signer is not the vault's current owner key")
	ErrContentMismatch = errors.New("audit: last event does not match the stored content")
	ErrRollback        = errors.New("audit: chain is shorter than a previously seen head")
	ErrFork            = errors.New("audit: chain diverges from a previously seen head")
)

// TimeProof is the reserved slot for an external timestamp proof (phase 2). It is
// not covered by the signature or the event hash, so it can be added after the
// fact. Version 1 writers never emit it and verifiers do not interpret it.
type TimeProof = recordchain.TimeProof

// Event is one entry of the audit chain.
type Event = recordchain.Event

// Head identifies the newest event of a chain.
type Head = recordchain.Head

// ChainHead returns the head of a non-empty chain.
func ChainHead(id crypto.VaultID, chain []Event) (Head, error) {
	return recordchain.ChainHead(id, chain)
}

// Payload builders.

func policyFields(threshold, total uint8, shareSet uint32) [][]byte {
	return [][]byte{crypto.U8(threshold), crypto.U8(total), crypto.U32(shareSet)}
}

// CreatedPayload is the payload of vault_created.
func CreatedPayload(threshold, total uint8, shareSet uint32, ownerSigPublic []byte) []byte {
	return crypto.Enc(append(policyFields(threshold, total, shareSet), ownerSigPublic)...)
}

// ReconfiguredPayload is the payload of recovery_reconfigured.
func ReconfiguredPayload(threshold, total uint8, shareSet uint32) []byte {
	return crypto.Enc(policyFields(threshold, total, shareSet)...)
}

// OwnerReplacedPayload is the payload of owner_replaced.
func OwnerReplacedPayload(newSigPublic, newKEMPublic, proof []byte) []byte {
	return crypto.Enc(newSigPublic, newKEMPublic, proof)
}

type policy struct {
	threshold, total uint8
	shareSet         uint32
}

func validPolicy(threshold, total uint8, shareSet uint32) bool {
	return shareSet != 0 && ((threshold == 0 && total == 0) ||
		(threshold >= 2 && total >= threshold && total <= crypto.MaxShares))
}

func parsePolicy(fields [][]byte) (policy, error) {
	if len(fields) < 3 || len(fields[0]) != 1 || len(fields[1]) != 1 || len(fields[2]) != 4 {
		return policy{}, ErrBadPayload
	}
	p := policy{
		threshold: fields[0][0],
		total:     fields[1][0],
		shareSet:  binary.BigEndian.Uint32(fields[2]),
	}
	if !validPolicy(p.threshold, p.total, p.shareSet) {
		return policy{}, fmt.Errorf("%w: policy %d-of-%d set %d", ErrBadPayload, p.threshold, p.total, p.shareSet)
	}
	return p, nil
}

func parseSigPublic(b []byte) (*mldsa.PublicKey, error) {
	pk, err := mldsa.NewPublicKey(mldsa.MLDSA65(), b)
	if err != nil {
		return nil, fmt.Errorf("%w: signing key: %v", ErrBadPayload, err)
	}
	return pk, nil
}

func sign(key *mldsa.PrivateKey, message []byte) ([]byte, error) {
	return key.Sign(nil, message, &mldsa.Options{Context: auditContext})
}

// Append signs a new event and returns the chain extended by it; the input
// slice is not modified. The first event must be vault_created. For
// owner_replaced, signer must be the new owner's key (see ReplaceOwner).
func Append(chain []Event, id crypto.VaultID, typ string, at int64, contentSHA256 [hashSize]byte,
	payload []byte, signer *mldsa.PrivateKey) ([]Event, error) {
	if len(payload) > maxPayload {
		return nil, fmt.Errorf("%w: payload is %d bytes", ErrBadEvent, len(payload))
	}
	e := Event{
		Seq:           uint64(len(chain)),
		Time:          at,
		Type:          typ,
		Prev:          make([]byte, hashSize),
		ContentSHA256: contentSHA256[:],
		Payload:       payload,
	}
	if len(chain) > 0 {
		h := chain[len(chain)-1].Hash(id)
		e.Prev = h[:]
	}
	sig, err := sign(signer, e.Message(id))
	if err != nil {
		return nil, err
	}
	e.Signature = sig
	return append(slices.Clone(chain), e), nil
}

// ReplaceOwner appends owner_replaced after a recovery: the new keys sign the
// event and secret proves the author knows S. The caller must also switch the
// vault's owner keys and wrap.
func ReplaceOwner(chain []Event, id crypto.VaultID, at int64, contentSHA256 [hashSize]byte,
	secret []byte, newKeys *crypto.OwnerKeys) ([]Event, error) {
	head, err := ChainHead(id, chain)
	if err != nil {
		return nil, err
	}
	newSig := newKeys.Sig.PublicKey().Bytes()
	proof, err := crypto.OwnerReplacedProof(secret, id, head.Hash[:], newSig)
	if err != nil {
		return nil, err
	}
	payload := OwnerReplacedPayload(newSig, newKeys.KEM.PublicKey().Bytes(), proof)
	return Append(chain, id, EventOwnerReplaced, at, contentSHA256, payload, newKeys.Sig)
}

// VerifyOptions describes what the chain is checked against.
type VerifyOptions struct {
	OwnerSigPublic []byte
	ContentSHA256  [hashSize]byte
	Secret         []byte
}

// Report is the result of a successful verification.
type Report struct {
	Length    int
	Head      Head
	Threshold uint8
	Total     uint8
	ShareSet  uint32
	// Unproven lists owner_replaced events whose proof was not checked because
	// no secret was supplied (public level only).
	Unproven      []uint64
	ProofsChecked bool
	hashes        [][hashSize]byte
}

// Extends reports whether the chain is consistent with a head seen earlier:
// ErrRollback if it is shorter, ErrFork if that position holds another event.
func (r *Report) Extends(seen Head) error {
	if seen.Seq >= uint64(len(r.hashes)) {
		return ErrRollback
	}
	if r.hashes[seen.Seq] != seen.Hash {
		return ErrFork
	}
	return nil
}

// Verify checks the chain at the public level, or at the secret-holder level
// when opts.Secret is set. It detects edits, deletions, reordering, events
// signed by a foreign key and content that does not match the last event. It
// cannot detect rollback to an older complete file; use Report.Extends with a
// remembered head for that.
func Verify(id crypto.VaultID, chain []Event, opts VerifyOptions) (*Report, error) {
	if len(chain) == 0 {
		return nil, ErrEmptyChain
	}
	rep := &Report{Length: len(chain), ProofsChecked: opts.Secret != nil}
	var signer *mldsa.PublicKey
	var signerBytes []byte
	var prevHash [hashSize]byte

	for i := range chain {
		e := &chain[i]
		if e.Seq != uint64(i) {
			return nil, fmt.Errorf("%w: event %d has seq %d", ErrBadSequence, i, e.Seq)
		}
		if len(e.Prev) != hashSize || len(e.ContentSHA256) != hashSize || len(e.Payload) > maxPayload ||
			e.Time < 0 || len(e.Signature) == 0 {
			return nil, fmt.Errorf("%w: event %d", ErrBadEvent, i)
		}
		if string(e.Prev) != string(prevHash[:]) {
			return nil, fmt.Errorf("%w: event %d", ErrBrokenLink, i)
		}
		fields, err := crypto.Dec(e.Payload)
		if err != nil {
			return nil, fmt.Errorf("%w: event %d: %v", ErrBadPayload, i, err)
		}

		switch {
		case i == 0 && e.Type != EventVaultCreated:
			return nil, fmt.Errorf("%w: first event must be %s", ErrBadEvent, EventVaultCreated)
		case i > 0 && e.Type == EventVaultCreated:
			return nil, fmt.Errorf("%w: %s only allowed first", ErrBadEvent, EventVaultCreated)
		}

		switch e.Type {
		case EventVaultCreated:
			p, err := parsePolicy(fields)
			if err != nil {
				return nil, err
			}
			if (len(fields) != 4 && len(fields) != 5) || p.shareSet != 1 || (len(fields) == 5 && !validUUID(string(fields[4]))) {
				return nil, fmt.Errorf("%w: vault_created needs policy, signing key and optional compartment UUID", ErrBadPayload)
			}
			if signer, err = parseSigPublic(fields[3]); err != nil {
				return nil, err
			}
			signerBytes = fields[3]
			rep.Threshold, rep.Total, rep.ShareSet = p.threshold, p.total, p.shareSet
		case EventContentUpdated:
			if len(e.Payload) != 0 {
				return nil, fmt.Errorf("%w: content_updated has no payload", ErrBadPayload)
			}
		case EventFormatMigrated:
			if len(e.Payload) != 0 {
				return nil, fmt.Errorf("%w: format_migrated has no payload", ErrBadPayload)
			}
		case EventCompartmentCreated, EventCompartmentRenamed, EventCompartmentDeleted:
			if len(fields) != 1 || !validUUID(string(fields[0])) {
				return nil, fmt.Errorf("%w: compartment event requires one UUID", ErrBadPayload)
			}
		case EventItemMoved:
			if len(fields) != 2 || !validUUID(string(fields[0])) || !validUUID(string(fields[1])) || string(fields[0]) == string(fields[1]) {
				return nil, fmt.Errorf("%w: item move requires two distinct UUIDs", ErrBadPayload)
			}
		case EventRecoveryReconfigured:
			p, err := parsePolicy(fields)
			if err != nil {
				return nil, err
			}
			if len(fields) != 3 || p.shareSet != rep.ShareSet+1 {
				return nil, fmt.Errorf("%w: share set must increase by exactly one", ErrBadPayload)
			}
			rep.Threshold, rep.Total, rep.ShareSet = p.threshold, p.total, p.shareSet
		case EventOwnerReplaced:
			if len(fields) != 3 || len(fields[1]) != kemPublicSize || len(fields[2]) != hashSize {
				return nil, fmt.Errorf("%w: owner_replaced needs signing key, KEM key and proof", ErrBadPayload)
			}
			if signer, err = parseSigPublic(fields[0]); err != nil {
				return nil, err
			}
			signerBytes = fields[0]
			if opts.Secret != nil {
				if !crypto.VerifyOwnerReplacedProof(opts.Secret, id, e.Prev, fields[0], fields[2]) {
					return nil, fmt.Errorf("%w: event %d", ErrBadProof, i)
				}
			} else {
				rep.Unproven = append(rep.Unproven, e.Seq)
			}
		case EventRiskAcknowledged:
			if err := ValidateRiskAcknowledgedPayload(e.Payload); err != nil {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("%w: unknown type %q", ErrBadEvent, e.Type)
		}

		if err := mldsa.Verify(signer, e.Message(id), e.Signature, &mldsa.Options{Context: auditContext}); err != nil {
			return nil, fmt.Errorf("%w: event %d", ErrBadSignature, i)
		}
		prevHash = e.Hash(id)
		rep.hashes = append(rep.hashes, prevHash)
	}

	last := &chain[len(chain)-1]
	if string(signerBytes) != string(opts.OwnerSigPublic) {
		return nil, ErrUnexpectedOwner
	}
	if string(last.ContentSHA256) != string(opts.ContentSHA256[:]) {
		return nil, ErrContentMismatch
	}
	rep.Head = Head{Seq: last.Seq, Hash: prevHash}
	return rep, nil
}
