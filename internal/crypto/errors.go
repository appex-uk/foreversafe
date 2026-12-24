package crypto

import "errors"

// Distinct failure modes so callers can tell them apart.
var (
	ErrInsufficientShares = errors.New("crypto: fewer shares than the threshold")
	ErrBadShare           = errors.New("crypto: malformed share")
	ErrShareAuth          = errors.New("crypto: wrapped share failed authentication (wrong key, tampered, or wrong vault, set or slot)")
	ErrContentAuth        = errors.New("crypto: content failed authentication (wrong or tampered shares, wrong key, or tampered content)")
	ErrKeyFileAuth        = errors.New("crypto: key file failed authentication (wrong passphrase or tampered file)")
	ErrKeyFileFormat      = errors.New("crypto: invalid key file")
	ErrKDFParams          = errors.New("crypto: key derivation parameters outside the allowed range")
	ErrLimit              = errors.New("crypto: size or count limit exceeded")
)
