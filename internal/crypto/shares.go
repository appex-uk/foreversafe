package crypto

import (
	"crypto/hpke"
	"crypto/sha256"
	"fmt"

	"github.com/appexuk/foreversafe/internal/shamir"
)

// ShareContext binds a wrapped share to its vault, share set, slot and policy.
type ShareContext struct {
	VaultID   VaultID
	ShareSet  uint32
	Index     uint8
	Threshold uint8
	Total     uint8
}

func (c ShareContext) info() []byte {
	return Enc([]byte(labelShareWrap), c.VaultID[:], U32(c.ShareSet),
		U8(c.Index), U8(c.Threshold), U8(c.Total))
}

// SplitSecret divides S into n shares, any k of which recover it.
func SplitSecret(secret []byte, n, k int) ([][]byte, error) {
	if len(secret) != SecretSize {
		return nil, fmt.Errorf("crypto: secret must be %d bytes", SecretSize)
	}
	if k < 2 || n < k || n > MaxShares {
		return nil, fmt.Errorf("%w: need 2 <= k <= n <= %d", ErrLimit, MaxShares)
	}
	return shamir.Split(secret, n, k)
}

// CombineShares recovers S from the first threshold shares. It cannot tell
// whether the result is right; callers must verify it by opening the content.
func CombineShares(shares [][]byte, threshold int) ([]byte, error) {
	if threshold < 2 || threshold > MaxShares {
		return nil, fmt.Errorf("%w: threshold %d", ErrLimit, threshold)
	}
	if len(shares) < threshold {
		return nil, ErrInsufficientShares
	}
	use := shares[:threshold]
	seen := map[byte]bool{}
	for _, s := range use {
		if err := checkShare(s); err != nil {
			return nil, err
		}
		x := s[ShareSize-1]
		if seen[x] {
			return nil, fmt.Errorf("%w: duplicate x-coordinate %d", ErrBadShare, x)
		}
		seen[x] = true
	}
	return shamir.Combine(use)
}

func checkShare(s []byte) error {
	if len(s) != ShareSize {
		return fmt.Errorf("%w: length %d", ErrBadShare, len(s))
	}
	if s[ShareSize-1] == 0 {
		return fmt.Errorf("%w: x-coordinate 0", ErrBadShare)
	}
	return nil
}

func seal(pub hpke.PublicKey, info, plaintext []byte) ([]byte, error) {
	return hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, plaintext)
}

func open(priv hpke.PrivateKey, info, sealed []byte) ([]byte, error) {
	return hpke.Open(priv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), info, sealed)
}

// WrapShare seals one Shamir share to a contact's ML-KEM public key.
func WrapShare(pub hpke.PublicKey, c ShareContext, share []byte) ([]byte, error) {
	if err := checkShare(share); err != nil {
		return nil, err
	}
	if share[ShareSize-1] != c.Index {
		return nil, fmt.Errorf("%w: x-coordinate does not match slot index", ErrBadShare)
	}
	return seal(pub, c.info(), share)
}

// UnwrapShare opens a wrapped share. Any context mismatch fails with ErrShareAuth.
func UnwrapShare(priv hpke.PrivateKey, c ShareContext, wrapped []byte) ([]byte, error) {
	share, err := open(priv, c.info(), wrapped)
	if err != nil {
		return nil, ErrShareAuth
	}
	if err := checkShare(share); err != nil {
		return nil, err
	}
	if share[ShareSize-1] != c.Index {
		return nil, fmt.Errorf("%w: x-coordinate does not match slot index", ErrBadShare)
	}
	return share, nil
}

func ownerInfo(id VaultID) []byte { return Enc([]byte(labelOwnerWrap), id[:]) }

// WrapOwner seals S to the owner's ML-KEM public key.
func WrapOwner(pub hpke.PublicKey, id VaultID, secret []byte) ([]byte, error) {
	if len(secret) != SecretSize {
		return nil, fmt.Errorf("crypto: secret must be %d bytes", SecretSize)
	}
	return seal(pub, ownerInfo(id), secret)
}

// UnwrapOwner recovers S with the owner's ML-KEM private key.
func UnwrapOwner(priv hpke.PrivateKey, id VaultID, wrapped []byte) ([]byte, error) {
	secret, err := open(priv, ownerInfo(id), wrapped)
	if err != nil {
		return nil, ErrShareAuth
	}
	if len(secret) != SecretSize {
		return nil, ErrShareAuth
	}
	return secret, nil
}

// ReturnContext binds a share-return message to one recovery request.
type ReturnContext struct {
	VaultID   VaultID
	ShareSet  uint32
	Index     uint8
	RequestID [16]byte
}

func (c ReturnContext) info(recoverer hpke.PublicKey) []byte {
	pkHash := sha256.Sum256(recoverer.Bytes())
	return Enc([]byte(labelShareReturn), c.VaultID[:], U32(c.ShareSet), U8(c.Index),
		c.RequestID[:], pkHash[:])
}

// SealShareReturn encrypts an unwrapped share to the recoverer's ephemeral key.
func SealShareReturn(recoverer hpke.PublicKey, c ReturnContext, share []byte) ([]byte, error) {
	if err := checkShare(share); err != nil {
		return nil, err
	}
	if share[ShareSize-1] != c.Index {
		return nil, fmt.Errorf("%w: x-coordinate does not match slot index", ErrBadShare)
	}
	return seal(recoverer, c.info(recoverer), share)
}

// OpenShareReturn decrypts a returned share with the recoverer's private key.
func OpenShareReturn(recoverer hpke.PrivateKey, c ReturnContext, sealed []byte) ([]byte, error) {
	share, err := open(recoverer, c.info(recoverer.PublicKey()), sealed)
	if err != nil {
		return nil, ErrShareAuth
	}
	if err := checkShare(share); err != nil {
		return nil, err
	}
	if share[ShareSize-1] != c.Index {
		return nil, fmt.Errorf("%w: x-coordinate does not match slot index", ErrBadShare)
	}
	return share, nil
}
