package crypto

import (
	"crypto/rand"
	"encoding/json"
	"fmt"

	"github.com/appexuk/foreversafe/internal/strictjson"
	"golang.org/x/crypto/argon2"
	"golang.org/x/crypto/chacha20poly1305"
)

const (
	keyFileFormat  = "foreversafe-keyfile"
	keyFileVersion = 1

	KindOwner       = "owner"
	KindContact     = "contact"
	KindCompartment = "compartment"

	minKDFTime      = 2
	minKDFMemoryKiB = 19456
	maxKDFMemoryKiB = 1 << 20
	maxKDFThreads   = 16
	kdfSaltSize     = 16
)

// KDFParams are the Argon2id parameters stored in a key file header.
type KDFParams struct {
	Alg       string `json:"alg"`
	Time      uint32 `json:"time"`
	MemoryKiB uint32 `json:"memory_kib"`
	Threads   uint8  `json:"threads"`
	Salt      Bytes  `json:"salt"`
}

// DefaultKDFParams returns the recommended parameters with a fresh salt.
func DefaultKDFParams() (KDFParams, error) { return newParams(3, 64*1024, 4) }

// MinKDFParams returns the weakest parameters readers accept, with a fresh salt.
func MinKDFParams() (KDFParams, error) { return newParams(minKDFTime, minKDFMemoryKiB, 1) }

func newParams(time, mem uint32, threads uint8) (KDFParams, error) {
	salt := make([]byte, kdfSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return KDFParams{}, err
	}
	return KDFParams{Alg: "argon2id", Time: time, MemoryKiB: mem, Threads: threads, Salt: salt}, nil
}

func (p KDFParams) validate() error {
	if p.Alg != "argon2id" || p.Time < minKDFTime || p.MemoryKiB < minKDFMemoryKiB ||
		p.MemoryKiB > maxKDFMemoryKiB || p.Threads < 1 || p.Threads > maxKDFThreads ||
		len(p.Salt) != kdfSaltSize {
		return ErrKDFParams
	}
	return nil
}

// KeyFile is a passphrase-protected private key container (docs/format.md
// section 7).
type KeyFile struct {
	Format     string    `json:"format"`
	Version    int       `json:"version"`
	Kind       string    `json:"kind"`
	KDF        KDFParams `json:"kdf"`
	Nonce      Bytes     `json:"nonce"`
	Ciphertext Bytes     `json:"ciphertext"`
}

func seedSize(kind string) (int, error) {
	switch kind {
	case KindOwner:
		return kemSeedSize + sigSeedSize, nil
	case KindContact:
		return kemSeedSize, nil
	case KindCompartment:
		return kemSeedSize + sigSeedSize, nil
	}
	return 0, ErrKeyFileFormat
}

func (kf *KeyFile) aad() []byte {
	p := kf.KDF
	fields := [][]byte{[]byte(labelKeyFile), []byte(kf.Kind)}
	if kf.Kind == KindCompartment {
		fields = append(fields, U32(uint32(kf.Version)))
	}
	fields = append(fields, []byte(p.Alg), U32(p.Time), U32(p.MemoryKiB), U8(p.Threads), p.Salt)
	return Enc(fields...)
}

func (kf *KeyFile) key(passphrase []byte) ([]byte, error) {
	if err := kf.KDF.validate(); err != nil {
		return nil, err
	}
	p := kf.KDF
	return argon2.IDKey(passphrase, p.Salt, p.Time, p.MemoryKiB, p.Threads, 32), nil
}

// ProtectKeyFile encrypts seed (96 bytes for owner, 64 for contact) under a key
// derived from passphrase.
func ProtectKeyFile(kind string, seed, passphrase []byte, params KDFParams) (*KeyFile, error) {
	want, err := seedSize(kind)
	if err != nil {
		return nil, err
	}
	if len(seed) != want {
		return nil, fmt.Errorf("%w: seed must be %d bytes for %s", ErrKeyFileFormat, want, kind)
	}
	version := keyFileVersion
	if kind == KindCompartment {
		version = 2
	}
	kf := &KeyFile{Format: keyFileFormat, Version: version, Kind: kind, KDF: params}
	key, err := kf.key(passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	kf.Nonce = make([]byte, chacha20poly1305.NonceSizeX)
	if _, err := rand.Read(kf.Nonce); err != nil {
		return nil, err
	}
	kf.Ciphertext = aead.Seal(nil, kf.Nonce, seed, kf.aad())
	return kf, nil
}

// Unprotect returns the seed. A wrong passphrase or any modified field,
// including the KDF parameters, fails with ErrKeyFileAuth.
func (kf *KeyFile) Unprotect(passphrase []byte) ([]byte, error) {
	wantVersion := keyFileVersion
	if kf.Kind == KindCompartment {
		wantVersion = 2
	}
	if kf.Format != keyFileFormat || kf.Version != wantVersion {
		return nil, ErrKeyFileFormat
	}
	want, err := seedSize(kf.Kind)
	if err != nil {
		return nil, err
	}
	if len(kf.Nonce) != chacha20poly1305.NonceSizeX ||
		len(kf.Ciphertext) != want+chacha20poly1305.Overhead {
		return nil, ErrKeyFileFormat
	}
	key, err := kf.key(passphrase)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		return nil, err
	}
	seed, err := aead.Open(nil, kf.Nonce, kf.Ciphertext, kf.aad())
	if err != nil {
		return nil, ErrKeyFileAuth
	}
	return seed, nil
}

func (kf *KeyFile) Marshal() ([]byte, error) { return json.MarshalIndent(kf, "", "  ") }

// ParseKeyFile strictly parses a key file.
func ParseKeyFile(data []byte) (*KeyFile, error) {
	var kf KeyFile
	if err := strictjson.Unmarshal(data, &kf); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrKeyFileFormat, err)
	}
	return &kf, nil
}
