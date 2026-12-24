package crypto

import (
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/hpke"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
)

const (
	kemSeedSize = 64
	sigSeedSize = mldsa.PrivateKeySize
)

// Domain-separation labels (docs/format.md section 3).
const (
	labelContent     = "foreversafe/v1/content"
	labelAuditProof  = "foreversafe/v1/audit-proof"
	labelOwnerWrap   = "foreversafe/v1/owner-wrap"
	labelShareWrap   = "foreversafe/v1/share-wrap"
	labelShareReturn = "foreversafe/v1/share-return"
	labelKeyFile     = "foreversafe/v1/keyfile"
	labelOwnerSwap   = "foreversafe/v1/owner-replaced"
)

func NewVaultID() (VaultID, error) {
	var id VaultID
	_, err := rand.Read(id[:])
	return id, err
}

func NewCompartmentID() (CompartmentID, error) {
	var id CompartmentID
	_, err := rand.Read(id[:])
	return id, err
}

// NewSecret returns a fresh 32-byte vault secret S.
func NewSecret() ([]byte, error) {
	s := make([]byte, SecretSize)
	_, err := rand.Read(s)
	return s, err
}

func deriveKey(secret []byte, id VaultID, label string) ([]byte, error) {
	if len(secret) != SecretSize {
		return nil, fmt.Errorf("crypto: secret must be %d bytes", SecretSize)
	}
	return hkdf.Key(sha256.New, secret, id[:], label, 32)
}

// ContentKey derives K_content from S.
func ContentKey(secret []byte, id VaultID) ([]byte, error) {
	return deriveKey(secret, id, labelContent)
}

// AuditKey derives K_audit from S, used for owner-replaced proofs.
func AuditKey(secret []byte, id VaultID) ([]byte, error) {
	return deriveKey(secret, id, labelAuditProof)
}

// OwnerReplacedProof proves knowledge of S when the owner keys are replaced
// after a recovery. Only a holder of S can compute or check it.
func OwnerReplacedProof(secret []byte, id VaultID, prev, newSigPublic []byte) ([]byte, error) {
	key, err := AuditKey(secret, id)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	mac := hmac.New(sha256.New, key)
	mac.Write(Enc([]byte(labelOwnerSwap), prev, newSigPublic))
	return mac.Sum(nil), nil
}

// VerifyOwnerReplacedProof checks a proof in constant time.
func VerifyOwnerReplacedProof(secret []byte, id VaultID, prev, newSigPublic, proof []byte) bool {
	want, err := OwnerReplacedProof(secret, id, prev, newSigPublic)
	return err == nil && hmac.Equal(want, proof)
}

var kem = hpke.MLKEM768()

// GenerateKEMKey creates a fresh ML-KEM-768 key pair.
func GenerateKEMKey() (hpke.PrivateKey, error) { return kem.GenerateKey() }

// KEMKeyFromSeed restores an ML-KEM-768 private key from its 64-byte seed.
func KEMKeyFromSeed(seed []byte) (hpke.PrivateKey, error) {
	if len(seed) != kemSeedSize {
		return nil, fmt.Errorf("crypto: ML-KEM seed must be %d bytes", kemSeedSize)
	}
	return kem.NewPrivateKey(seed)
}

// ParseKEMPublicKey validates and parses an ML-KEM-768 public key.
func ParseKEMPublicKey(b []byte) (hpke.PublicKey, error) { return kem.NewPublicKey(b) }

// ParseMLDSAPublicKey validates an ML-DSA-65 public key.
func ParseMLDSAPublicKey(b []byte) (*mldsa.PublicKey, error) {
	return mldsa.NewPublicKey(mldsa.MLDSA65(), b)
}

// Fingerprint identifies a contact by the first 16 bytes of SHA-256 of their
// ML-KEM public key.
func Fingerprint(pub hpke.PublicKey) [FingerprintSize]byte {
	sum := sha256.Sum256(pub.Bytes())
	var fp [FingerprintSize]byte
	copy(fp[:], sum[:])
	return fp
}

// OwnerKeys is the owner's key pair set: ML-KEM-768 to unwrap S and ML-DSA-65
// to sign audit events.
type OwnerKeys struct {
	KEM hpke.PrivateKey
	Sig *mldsa.PrivateKey
}

func GenerateOwnerKeys() (*OwnerKeys, error) {
	k, err := GenerateKEMKey()
	if err != nil {
		return nil, err
	}
	s, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return &OwnerKeys{KEM: k, Sig: s}, nil
}

// Seed returns the 96-byte key file plaintext: KEM seed then signing seed.
func (o *OwnerKeys) Seed() ([]byte, error) {
	kemSeed, err := o.KEM.Bytes()
	if err != nil {
		return nil, err
	}
	if len(kemSeed) != kemSeedSize {
		return nil, errors.New("crypto: unexpected ML-KEM private key encoding")
	}
	return append(kemSeed, o.Sig.Bytes()...), nil
}

func OwnerKeysFromSeed(seed []byte) (*OwnerKeys, error) {
	if len(seed) != kemSeedSize+sigSeedSize {
		return nil, fmt.Errorf("crypto: owner seed must be %d bytes", kemSeedSize+sigSeedSize)
	}
	k, err := KEMKeyFromSeed(seed[:kemSeedSize])
	if err != nil {
		return nil, err
	}
	s, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[kemSeedSize:])
	if err != nil {
		return nil, err
	}
	return &OwnerKeys{KEM: k, Sig: s}, nil
}

// CompartmentKeys is a compartment recipient's ML-KEM encryption key and
// ML-DSA signing key.
type CompartmentKeys struct {
	KEM hpke.PrivateKey
	Sig *mldsa.PrivateKey
}

func GenerateCompartmentKeys() (*CompartmentKeys, error) {
	k, err := GenerateKEMKey()
	if err != nil {
		return nil, err
	}
	s, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}
	return &CompartmentKeys{KEM: k, Sig: s}, nil
}

func (k *CompartmentKeys) Seed() ([]byte, error) {
	kemSeed, err := k.KEM.Bytes()
	if err != nil {
		return nil, err
	}
	if len(kemSeed) != kemSeedSize {
		return nil, errors.New("crypto: unexpected ML-KEM private key encoding")
	}
	return append(kemSeed, k.Sig.Bytes()...), nil
}

func CompartmentKeysFromSeed(seed []byte) (*CompartmentKeys, error) {
	if len(seed) != kemSeedSize+sigSeedSize {
		return nil, fmt.Errorf("crypto: compartment seed must be %d bytes", kemSeedSize+sigSeedSize)
	}
	k, err := KEMKeyFromSeed(seed[:kemSeedSize])
	if err != nil {
		return nil, err
	}
	s, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), seed[kemSeedSize:])
	if err != nil {
		return nil, err
	}
	return &CompartmentKeys{KEM: k, Sig: s}, nil
}
