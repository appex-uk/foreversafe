package crypto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"

	"github.com/appexuk/foreversafe/internal/recordchain"
	"golang.org/x/crypto/chacha20poly1305"
)

// Sealing for per-item objects and the compartment header (docs/format.md
// section 15). Item bodies, the header's sealed content and the DEK ladder are
// all sealed with XChaCha20-Poly1305 directly under a compartment DEK, with a
// fresh random nonce and an associated-data string that binds each to its use.

const (
	// ItemBucket is the padding bucket of an item body and of the header content.
	ItemBucket = 4096
	// MaxItemPlaintext is the largest item plaintext whose padded, sealed body still
	// fits in recordchain.MaxItemCiphertext (2 MiB minus one bucket, less the 4-byte length).
	MaxItemPlaintext = (recordchain.MaxItemCiphertext-chacha20poly1305.Overhead)/ItemBucket*ItemBucket - 4
	// MaxHeaderContentPlaintext bounds the header's sealed content (docs/hosted-api.md 5).
	MaxHeaderContentPlaintext = 6 << 20

	ownerHeaderLabel = "foreversafe/v3/owner-compartment"
)

// ErrNoLadderEntry means a generation's DEK cannot be reached through the ladder.
var ErrNoLadderEntry = errors.New("crypto: no DEK ladder entry for that generation")

// NewDEK returns a fresh 32-byte compartment DEK.
func NewDEK() ([]byte, error) {
	dek := make([]byte, SecretSize)
	if _, err := rand.Read(dek); err != nil {
		return nil, err
	}
	return dek, nil
}

// padBucket frames plaintext as u32(length) || plaintext || zeros up to a whole
// number of buckets, as for every sealed body (docs/format.md section 5).
func padBucket(plaintext []byte, limit int) ([]byte, error) {
	if len(plaintext) > limit {
		return nil, ErrLimit
	}
	padded := make([]byte, (4+len(plaintext)+ItemBucket-1)/ItemBucket*ItemBucket)
	binary.BigEndian.PutUint32(padded, uint32(len(plaintext)))
	copy(padded[4:], plaintext)
	return padded, nil
}

// unpadBucket checks the framing strictly: a whole number of buckets, a length
// that is the smallest that fits, and zero padding.
func unpadBucket(padded []byte, limit int) ([]byte, error) {
	if len(padded) < ItemBucket || len(padded)%ItemBucket != 0 {
		return nil, ErrContentAuth
	}
	n := int(binary.BigEndian.Uint32(padded))
	if n > len(padded)-4 || n > limit || (4+n+ItemBucket-1)/ItemBucket*ItemBucket != len(padded) ||
		!bytes.Equal(padded[4+n:], make([]byte, len(padded)-4-n)) {
		return nil, ErrContentAuth
	}
	return padded[4 : 4+n], nil
}

func sealWithNonce(dek, nonce, plaintext, aad []byte, limit int) ([]byte, error) {
	if len(dek) != SecretSize {
		return nil, ErrShareAuth
	}
	padded, err := padBucket(plaintext, limit)
	if err != nil {
		return nil, err
	}
	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, padded, aad), nil
}

func sealBody(dek, plaintext, aad []byte, limit int) (nonce, ciphertext []byte, err error) {
	nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ciphertext, err = sealWithNonce(dek, nonce, plaintext, aad, limit)
	if err != nil {
		return nil, nil, err
	}
	return nonce, ciphertext, nil
}

func openBody(dek, nonce, ciphertext, aad []byte, limit int) ([]byte, error) {
	if len(dek) != SecretSize || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, ErrContentAuth
	}
	aead, err := chacha20poly1305.NewX(dek)
	if err != nil {
		return nil, err
	}
	padded, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, ErrContentAuth
	}
	return unpadBucket(padded, limit)
}

// SealItem seals an item plaintext under the DEK of the event's generation. The
// result is the nonce and ciphertext of an item event body; the AAD binds the
// vault, compartment, item, seq and generation.
func SealItem(dek []byte, vaultID VaultID, compartmentID CompartmentID, itemID [recordchain.ItemIDSize]byte, seq uint64, generation uint32, plaintext []byte) (nonce, ciphertext []byte, err error) {
	return sealBody(dek, plaintext, recordchain.ItemAAD(vaultID, compartmentID, itemID, seq, generation), MaxItemPlaintext)
}

// OpenItem opens an item body sealed by SealItem.
func OpenItem(dek []byte, vaultID VaultID, compartmentID CompartmentID, itemID [recordchain.ItemIDSize]byte, seq uint64, generation uint32, nonce, ciphertext []byte) ([]byte, error) {
	return openBody(dek, nonce, ciphertext, recordchain.ItemAAD(vaultID, compartmentID, itemID, seq, generation), MaxItemPlaintext)
}

// SealHeaderContent seals the header's content (name, policy, cutover lists)
// under the current DEK.
func SealHeaderContent(dek []byte, vaultID VaultID, compartmentID CompartmentID, generation uint32, plaintext []byte) (nonce, ciphertext []byte, err error) {
	return sealBody(dek, plaintext, recordchain.HeaderContentAAD(vaultID, compartmentID, generation), MaxHeaderContentPlaintext)
}

// OpenHeaderContent opens the header's sealed content.
func OpenHeaderContent(dek []byte, vaultID VaultID, compartmentID CompartmentID, generation uint32, nonce, ciphertext []byte) ([]byte, error) {
	return openBody(dek, nonce, ciphertext, recordchain.HeaderContentAAD(vaultID, compartmentID, generation), MaxHeaderContentPlaintext)
}

// WrapLadderEntry seals DEK_g under DEK_{g+1}: the ladder entry for generation g.
func WrapLadderEntry(newerDEK, olderDEK []byte, vaultID VaultID, compartmentID CompartmentID, generation uint32) (recordchain.LadderEntry, error) {
	if len(newerDEK) != SecretSize || len(olderDEK) != SecretSize {
		return recordchain.LadderEntry{}, ErrShareAuth
	}
	aead, err := chacha20poly1305.NewX(newerDEK)
	if err != nil {
		return recordchain.LadderEntry{}, err
	}
	nonce := make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return recordchain.LadderEntry{}, err
	}
	return recordchain.LadderEntry{
		Generation: generation, Nonce: nonce,
		Ciphertext: aead.Seal(nil, nonce, olderDEK, recordchain.LadderAAD(vaultID, compartmentID, generation)),
	}, nil
}

// UnwrapLadderEntry recovers DEK_g from its ladder entry with DEK_{g+1}.
func UnwrapLadderEntry(newerDEK []byte, entry recordchain.LadderEntry, vaultID VaultID, compartmentID CompartmentID) ([]byte, error) {
	if len(newerDEK) != SecretSize || len(entry.Nonce) != chacha20poly1305.NonceSizeX {
		return nil, ErrShareAuth
	}
	aead, err := chacha20poly1305.NewX(newerDEK)
	if err != nil {
		return nil, err
	}
	dek, err := aead.Open(nil, entry.Nonce, entry.Ciphertext, recordchain.LadderAAD(vaultID, compartmentID, entry.Generation))
	if err != nil || len(dek) != SecretSize {
		clear(dek)
		return nil, ErrShareAuth
	}
	return dek, nil
}

// LadderDEKs derives every earlier DEK reachable from the current one. The
// result holds currentGeneration and each generation whose entry chains
// contiguously down from it; a generation with no entry ends the walk. An entry
// that fails to authenticate is an error, never skipped.
func LadderDEKs(currentDEK []byte, currentGeneration uint32, ladder []recordchain.LadderEntry, vaultID VaultID, compartmentID CompartmentID) (map[uint32][]byte, error) {
	byGen := make(map[uint32]recordchain.LadderEntry, len(ladder))
	for _, e := range ladder {
		byGen[e.Generation] = e
	}
	deks := map[uint32][]byte{currentGeneration: bytes.Clone(currentDEK)}
	for g := currentGeneration; g > 1; g-- {
		entry, ok := byGen[g-1]
		if !ok {
			break
		}
		dek, err := UnwrapLadderEntry(deks[g], entry, vaultID, compartmentID)
		if err != nil {
			return nil, fmt.Errorf("ladder entry for generation %d: %w", g-1, err)
		}
		deks[g-1] = dek
	}
	return deks, nil
}

// DEKFor returns the DEK of one generation from a LadderDEKs result.
func DEKFor(deks map[uint32][]byte, generation uint32) ([]byte, error) {
	dek, ok := deks[generation]
	if !ok {
		return nil, fmt.Errorf("%w: generation %d", ErrNoLadderEntry, generation)
	}
	return dek, nil
}

func ownerHeaderInfo(vaultID VaultID, compartmentID CompartmentID, generation uint32) []byte {
	return Enc([]byte(ownerHeaderLabel), vaultID[:], compartmentID[:], U32(generation))
}

// WrapHeaderOwner seals the current DEK for owner access. The key is derived
// from the vault secret, and the vault, compartment and generation are bound.
func WrapHeaderOwner(secret []byte, vaultID VaultID, compartmentID CompartmentID, generation uint32, dek []byte) (nonce, ciphertext []byte, err error) {
	if len(secret) != SecretSize || len(dek) != SecretSize {
		return nil, nil, ErrShareAuth
	}
	info := ownerHeaderInfo(vaultID, compartmentID, generation)
	key, err := hkdf.Key(sha256.New, secret, vaultID[:], string(info), 32)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	return nonce, aead.Seal(nil, nonce, dek, info), nil
}

// UnwrapHeaderOwner recovers the current DEK for owner access.
func UnwrapHeaderOwner(secret []byte, vaultID VaultID, compartmentID CompartmentID, generation uint32, nonce, ciphertext []byte) ([]byte, error) {
	if len(secret) != SecretSize || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, ErrShareAuth
	}
	info := ownerHeaderInfo(vaultID, compartmentID, generation)
	key, err := hkdf.Key(sha256.New, secret, vaultID[:], string(info), 32)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	dek, err := aead.Open(nil, nonce, ciphertext, info)
	if err != nil || len(dek) != SecretSize {
		clear(dek)
		return nil, ErrShareAuth
	}
	return dek, nil
}
