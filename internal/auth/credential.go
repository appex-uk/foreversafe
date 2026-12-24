package auth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/argon2"
)

var ErrInvalidCredential = errors.New("auth: invalid credential")

type PasswordHash struct {
	Algorithm string
	Time      uint32
	Memory    uint32
	Threads   uint8
	Salt      []byte
	Hash      []byte
}

func (h *PasswordHash) String() string {
	return fmt.Sprintf("%s$t=%d,m=%d,p=%d$%s$%s",
		h.Algorithm, h.Time, h.Memory, h.Threads,
		base64.RawStdEncoding.EncodeToString(h.Salt),
		base64.RawStdEncoding.EncodeToString(h.Hash))
}

func ParsePasswordHash(encoded string) (*PasswordHash, error) {
	parts := strings.Split(encoded, "$")
	if len(parts) != 4 || parts[0] != "argon2id" {
		return nil, ErrInvalidCredential
	}
	var timeCost, memory uint32
	var threads uint8
	if _, err := fmt.Sscanf(parts[1], "t=%d,m=%d,p=%d", &timeCost, &memory, &threads); err != nil {
		return nil, ErrInvalidCredential
	}
	salt, err := base64.RawStdEncoding.DecodeString(parts[2])
	hash, hashErr := base64.RawStdEncoding.DecodeString(parts[3])
	if err != nil || hashErr != nil || len(salt) < 16 || len(hash) != 32 {
		return nil, ErrInvalidCredential
	}
	return &PasswordHash{Algorithm: "argon2id", Time: timeCost, Memory: memory, Threads: threads, Salt: salt, Hash: hash}, nil
}

func HashPassword(password []byte) (string, error) {
	if len(password) < 12 {
		return "", ErrInvalidCredential
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return "", err
	}
	h := &PasswordHash{
		Algorithm: "argon2id", Time: 3, Memory: 64 * 1024, Threads: 4, Salt: salt,
		Hash: argon2.IDKey(password, salt, 3, 64*1024, 4, 32),
	}
	return h.String(), nil
}

func VerifyPassword(encoded string, password []byte) error {
	h, err := ParsePasswordHash(encoded)
	if err != nil {
		return err
	}
	if h.Time == 0 || h.Memory == 0 || h.Threads == 0 {
		return ErrInvalidCredential
	}
	got := argon2.IDKey(password, h.Salt, h.Time, h.Memory, h.Threads, uint32(len(h.Hash)))
	if subtle.ConstantTimeCompare(got, h.Hash) != 1 {
		return ErrInvalidCredential
	}
	return nil
}
