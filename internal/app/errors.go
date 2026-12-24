package app

import (
	"errors"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/vault"
)

// ErrorCode maps an error to a stable, machine-readable code for clients.
func ErrorCode(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrItemLayoutUnsupported):
		return "item_layout_unsupported"
	case errors.Is(err, crypto.ErrKeyFileAuth):
		return "wrong_passphrase"
	case errors.Is(err, vault.ErrWrongOwner):
		return "wrong_owner"
	case errors.Is(err, vault.ErrItemNotFound):
		return "item_not_found"
	case errors.Is(err, vault.ErrItemExists):
		return "item_exists"
	case errors.Is(err, vault.ErrAmbiguousItem):
		return "ambiguous_item"
	case errors.Is(err, vault.ErrCompartmentNotFound):
		return "compartment_not_found"
	case errors.Is(err, vault.ErrCompartmentExists):
		return "compartment_exists"
	case errors.Is(err, vault.ErrInvalidItem):
		return "invalid_item"
	case errors.Is(err, crypto.ErrInsufficientShares):
		return "insufficient_shares"
	case errors.Is(err, vault.ErrNoRecovery):
		return "no_recovery"
	case errors.Is(err, vault.ErrRecoveryFailed):
		return "recovery_failed"
	case errors.Is(err, vault.ErrNotAContact):
		return "not_a_contact"
	case errors.Is(err, vault.ErrRequestMismatch):
		return "request_mismatch"
	case errors.Is(err, vault.ErrBadRecoveryFile):
		return "bad_recovery_file"
	case errors.Is(err, vault.ErrFormat), errors.Is(err, crypto.ErrKeyFileFormat), errors.Is(err, crypto.ErrKDFParams):
		return "bad_file"
	case errors.Is(err, vault.ErrBadSignature), errors.Is(err, vault.ErrBrokenLink), errors.Is(err, vault.ErrBadSequence),
		errors.Is(err, vault.ErrContentMismatch), errors.Is(err, vault.ErrUnexpectedOwner),
		errors.Is(err, vault.ErrInconsistent), errors.Is(err, vault.ErrBadEvent), errors.Is(err, vault.ErrBadPayload),
		errors.Is(err, vault.ErrBadProof), errors.Is(err, vault.ErrEmptyChain):
		return "verification_failed"
	case errors.Is(err, crypto.ErrLimit):
		return "too_large"
	case errors.Is(err, ErrInvalidInput):
		return "invalid_input"
	}
	return "internal"
}
