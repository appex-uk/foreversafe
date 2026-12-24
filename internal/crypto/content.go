package crypto

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"fmt"

	"github.com/appexuk/foreversafe/internal/recordchain"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// ContentBucket is the padding granularity of sealed content.
	ContentBucket = recordchain.RootContentBucket
	// MaxContentPlaintext bounds a vault's plaintext size.
	MaxContentPlaintext = 32 << 20
)

func contentAAD(id VaultID) []byte { return Enc([]byte(labelContent), id[:]) }

// SealContent pads plaintext to a 4 KiB multiple and seals it with
// XChaCha20-Poly1305 under K_content and a fresh random nonce.
func SealContent(secret []byte, id VaultID, plaintext []byte) (nonce, ciphertext []byte, err error) {
	if len(plaintext) > MaxContentPlaintext {
		return nil, nil, fmt.Errorf("%w: content is %d bytes", ErrLimit, len(plaintext))
	}
	key, err := ContentKey(secret, id)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	padded := make([]byte, roundUp(4+len(plaintext), ContentBucket))
	binary.BigEndian.PutUint32(padded, uint32(len(plaintext)))
	copy(padded[4:], plaintext)
	nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, aead.Seal(nil, nonce, padded, contentAAD(id)), nil
}

// OpenContent authenticates and unpads sealed content. A wrong S, as from a
// wrong share combination, fails with ErrContentAuth.
func OpenContent(secret []byte, id VaultID, nonce, ciphertext []byte) ([]byte, error) {
	key, err := ContentKey(secret, id)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	if len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, ErrContentAuth
	}
	padded, err := aead.Open(nil, nonce, ciphertext, contentAAD(id))
	if err != nil {
		return nil, ErrContentAuth
	}
	if len(padded) < 4 || len(padded)%ContentBucket != 0 {
		return nil, ErrContentAuth
	}
	n := int(binary.BigEndian.Uint32(padded))
	if n > len(padded)-4 || n > MaxContentPlaintext ||
		roundUp(4+n, ContentBucket) != len(padded) ||
		!bytes.Equal(padded[4+n:], make([]byte, len(padded)-4-n)) {
		return nil, ErrContentAuth
	}
	return padded[4 : 4+n], nil
}

func roundUp(n, bucket int) int { return (n + bucket - 1) / bucket * bucket }
