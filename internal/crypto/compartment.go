package crypto

import (
	"bytes"
	"crypto/hkdf"
	"crypto/hpke"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"

	"github.com/appexuk/foreversafe/internal/recordchain"
	"golang.org/x/crypto/chacha20poly1305"
)

const compartmentOwnerLabel = "foreversafe/v2/owner-compartment"
const compartmentDEKLabel = "foreversafe/v2/compartment-dek"
const privateRecordLabel = "foreversafe/v2/record"
const PrivateRecordBucket = 4096
const MaxPrivateRecordPlaintext = 32 << 20

// CompartmentSlotContext binds a compartment DEK wrap to its vault,
// compartment, owner policy generation, slot and recipient credential.
type CompartmentSlotContext struct {
	VaultID       VaultID
	CompartmentID CompartmentID
	Generation    uint32
	Index         uint32
	Fingerprint   [FingerprintSize]byte
}

// CompartmentFingerprint binds a recipient's ML-KEM and ML-DSA public keys
// to one vault and compartment.
func CompartmentFingerprint(vaultID VaultID, compartmentID CompartmentID, kemPublic, sigPublic []byte) [FingerprintSize]byte {
	return recordchain.CompartmentFingerprint(vaultID, compartmentID, kemPublic, sigPublic)
}

func compartmentOwnerKey(secret []byte, vaultID VaultID, compartmentID CompartmentID, generation, recordGeneration uint32) ([]byte, error) {
	info := Enc([]byte(compartmentOwnerLabel), vaultID[:], compartmentID[:], U32(generation), U32(recordGeneration))
	return hkdf.Key(sha256.New, secret, vaultID[:], string(info), 32)
}

// WrapCompartmentOwner seals a compartment DEK for owner access.
func WrapCompartmentOwner(secret []byte, vaultID VaultID, compartmentID CompartmentID, generation, recordGeneration uint32, dek []byte) (nonce, ciphertext []byte, err error) {
	if len(secret) != SecretSize || len(dek) != SecretSize {
		return nil, nil, ErrShareAuth
	}
	key, err := compartmentOwnerKey(secret, vaultID, compartmentID, generation, recordGeneration)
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
	aad := Enc([]byte(compartmentOwnerLabel), vaultID[:], compartmentID[:], U32(generation), U32(recordGeneration))
	return nonce, aead.Seal(nil, nonce, dek, aad), nil
}

// UnwrapCompartmentOwner recovers a compartment DEK for owner access.
func UnwrapCompartmentOwner(secret []byte, vaultID VaultID, compartmentID CompartmentID, generation, recordGeneration uint32, nonce, ciphertext []byte) ([]byte, error) {
	if len(secret) != SecretSize || len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, ErrShareAuth
	}
	key, err := compartmentOwnerKey(secret, vaultID, compartmentID, generation, recordGeneration)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	aad := Enc([]byte(compartmentOwnerLabel), vaultID[:], compartmentID[:], U32(generation), U32(recordGeneration))
	dek, err := aead.Open(nil, nonce, ciphertext, aad)
	if err != nil || len(dek) != SecretSize {
		clear(dek)
		return nil, ErrShareAuth
	}
	return dek, nil
}

func (c CompartmentSlotContext) recipientInfo() []byte {
	return Enc([]byte(compartmentDEKLabel), c.VaultID[:], c.CompartmentID[:],
		U32(c.Generation), U32(c.Index), c.Fingerprint[:])
}

// WrapCompartmentDEK seals a DEK to a compartment recipient slot.
func WrapCompartmentDEK(pub hpke.PublicKey, c CompartmentSlotContext, dek []byte) ([]byte, error) {
	if len(dek) != SecretSize {
		return nil, ErrLimit
	}
	return hpke.Seal(pub, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), c.recipientInfo(), dek)
}

// UnwrapCompartmentDEK recovers a DEK through an authenticated recipient slot.
func UnwrapCompartmentDEK(priv hpke.PrivateKey, c CompartmentSlotContext, wrapped []byte) ([]byte, error) {
	dek, err := hpke.Open(priv, hpke.HKDFSHA256(), hpke.ChaCha20Poly1305(), c.recipientInfo(), wrapped)
	if err != nil || len(dek) != SecretSize {
		clear(dek)
		return nil, ErrShareAuth
	}
	return dek, nil
}

func privateRecordAAD(vaultID VaultID, compartmentID CompartmentID, generation, recordGeneration uint32) []byte {
	return Enc([]byte(privateRecordLabel), vaultID[:], compartmentID[:], U32(generation), U32(recordGeneration))
}

func privateRecordKey(dek []byte, vaultID VaultID, compartmentID CompartmentID, generation, recordGeneration uint32) ([]byte, error) {
	if len(dek) != SecretSize {
		return nil, ErrShareAuth
	}
	info := Enc([]byte(privateRecordLabel), vaultID[:], compartmentID[:], U32(generation), U32(recordGeneration))
	return hkdf.Key(sha256.New, dek, vaultID[:], string(info), 32)
}

func roundUpPrivate(n int) int {
	return (n + PrivateRecordBucket - 1) / PrivateRecordBucket * PrivateRecordBucket
}

// SealPrivateRecord creates a fresh DEK, wraps it for the owner and seals a
// private compartment plaintext to 4 KiB buckets.
func SealPrivateRecord(secret []byte, vaultID VaultID, compartmentID CompartmentID, generation, recordGeneration uint32, plaintext []byte) (
	nonce, ciphertext, dek, ownerNonce, ownerCiphertext []byte, err error,
) {
	if len(plaintext) > MaxPrivateRecordPlaintext {
		return nil, nil, nil, nil, nil, ErrLimit
	}
	dek = make([]byte, SecretSize)
	if _, err := rand.Read(dek); err != nil {
		return nil, nil, nil, nil, nil, err
	}
	ownerNonce, ownerCiphertext, err = WrapCompartmentOwner(secret, vaultID, compartmentID, generation, recordGeneration, dek)
	if err != nil {
		clear(dek)
		return nil, nil, nil, nil, nil, err
	}
	key, err := privateRecordKey(dek, vaultID, compartmentID, generation, recordGeneration)
	if err != nil {
		clear(dek)
		return nil, nil, nil, nil, nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		clear(dek)
		return nil, nil, nil, nil, nil, err
	}
	padded := make([]byte, roundUpPrivate(4+len(plaintext)))
	binary.BigEndian.PutUint32(padded, uint32(len(plaintext)))
	copy(padded[4:], plaintext)
	nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		clear(dek)
		return nil, nil, nil, nil, nil, err
	}
	ciphertext = aead.Seal(nil, nonce, padded, privateRecordAAD(vaultID, compartmentID, generation, recordGeneration))
	return nonce, ciphertext, dek, ownerNonce, ownerCiphertext, nil
}

// SealPrivateRecordWithDEK reseals plaintext under an existing compartment DEK.
func SealPrivateRecordWithDEK(dek []byte, vaultID VaultID, compartmentID CompartmentID, generation, recordGeneration uint32, plaintext []byte) (nonce, ciphertext []byte, err error) {
	if len(plaintext) > MaxPrivateRecordPlaintext {
		return nil, nil, ErrLimit
	}
	key, err := privateRecordKey(dek, vaultID, compartmentID, generation, recordGeneration)
	if err != nil {
		return nil, nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, nil, err
	}
	padded := make([]byte, roundUpPrivate(4+len(plaintext)))
	binary.BigEndian.PutUint32(padded, uint32(len(plaintext)))
	copy(padded[4:], plaintext)
	nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(nonce); err != nil {
		return nil, nil, err
	}
	ciphertext = aead.Seal(nil, nonce, padded, privateRecordAAD(vaultID, compartmentID, generation, recordGeneration))
	return nonce, ciphertext, nil
}

// OpenPrivateRecordWithDEK opens a private record with an already recovered DEK.
func OpenPrivateRecordWithDEK(dek []byte, vaultID VaultID, compartmentID CompartmentID, generation, recordGeneration uint32, nonce, ciphertext []byte) ([]byte, error) {
	if len(nonce) != chacha20poly1305.NonceSizeX {
		return nil, ErrContentAuth
	}
	key, err := privateRecordKey(dek, vaultID, compartmentID, generation, recordGeneration)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	padded, err := aead.Open(nil, nonce, ciphertext, privateRecordAAD(vaultID, compartmentID, generation, recordGeneration))
	if err != nil {
		return nil, ErrContentAuth
	}
	if len(padded) < 4 || len(padded)%PrivateRecordBucket != 0 {
		return nil, ErrContentAuth
	}
	n := int(binary.BigEndian.Uint32(padded))
	if n > len(padded)-4 || n > MaxPrivateRecordPlaintext ||
		roundUpPrivate(4+n) != len(padded) ||
		!bytes.Equal(padded[4+n:], make([]byte, len(padded)-4-n)) {
		return nil, ErrContentAuth
	}
	return padded[4 : 4+n], nil
}

// OpenPrivateRecord unwraps the owner-wrapped DEK and opens the private record.
func OpenPrivateRecord(secret []byte, vaultID VaultID, compartmentID CompartmentID, generation, recordGeneration uint32, ownerNonce, ownerCiphertext, nonce, ciphertext []byte) ([]byte, error) {
	dek, err := UnwrapCompartmentOwner(secret, vaultID, compartmentID, generation, recordGeneration, ownerNonce, ownerCiphertext)
	if err != nil {
		return nil, err
	}
	defer clear(dek)
	return OpenPrivateRecordWithDEK(dek, vaultID, compartmentID, generation, recordGeneration, nonce, ciphertext)
}
