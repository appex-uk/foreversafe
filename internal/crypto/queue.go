package crypto

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"io"

	"github.com/appexuk/foreversafe/internal/strictjson"
	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/hkdf"
)

var ErrQueueAuth = errors.New("crypto: pending queue authentication failed")

const QuantumNonceSize = chacha20poly1305.NonceSizeX

// DeriveQueueKey derives a compartment-scoped pending-queue key from the
// key-file seed, as defined by docs/sync.md section 3.2.
func DeriveQueueKey(seed []byte, vaultID, compartmentID string) ([]byte, error) {
	if len(seed) == 0 {
		return nil, errors.New("crypto: queue key seed is empty")
	}
	if vaultID == "" || compartmentID == "" {
		return nil, errors.New("crypto: queue key scope is empty")
	}
	salt := Enc([]byte(vaultID), []byte(compartmentID))
	reader := hkdf.New(sha256.New, seed, salt, []byte("foreversafe/v3/pending-queue"))
	key := make([]byte, 32)
	if _, err := io.ReadFull(reader, key); err != nil {
		return nil, err
	}
	return key, nil
}

type QueueEnvelope struct {
	Format     string `json:"format"`
	Version    int    `json:"version"`
	Nonce      []byte `json:"nonce"`
	Ciphertext []byte `json:"ciphertext"`
}

// SealQueueSnapshot creates the strict, authenticated envelope stored for a browser prepared request.
func SealQueueSnapshot(seed []byte, vaultID, compartmentID string, plaintext []byte) ([]byte, error) {
	key, err := DeriveQueueKey(seed, vaultID, compartmentID)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, QuantumNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext, err := SealQueue(key, nonce, plaintext)
	if err != nil {
		return nil, err
	}
	return json.Marshal(QueueEnvelope{
		Format: "foreversafe-pending-queue", Version: 1, Nonce: nonce, Ciphertext: ciphertext,
	})
}

// OpenQueueSnapshot authenticates and opens a browser prepared-request envelope.
func OpenQueueSnapshot(seed []byte, vaultID, compartmentID string, snapshot []byte) ([]byte, error) {
	var envelope QueueEnvelope
	if err := strictjson.Unmarshal(snapshot, &envelope); err != nil {
		return nil, ErrQueueAuth
	}
	if envelope.Format != "foreversafe-pending-queue" || envelope.Version != 1 {
		return nil, ErrQueueAuth
	}
	key, err := DeriveQueueKey(seed, vaultID, compartmentID)
	if err != nil {
		return nil, err
	}
	return OpenQueue(key, envelope.Nonce, envelope.Ciphertext)
}

func deriveQueueKey(key []byte) [32]byte {
	var out [32]byte
	copy(out[:], key)
	return out
}

func SealQueue(key, nonce, plaintext []byte) ([]byte, error) {
	if len(nonce) != QuantumNonceSize {
		return nil, ErrQueueAuth
	}
	aead, err := chacha20poly1305.NewX(key[:32])
	if err != nil {
		return nil, err
	}
	return aead.Seal(nil, nonce, plaintext, []byte("foreversafe/v3/pending-queue")), nil
}

func OpenQueue(key, nonce, ciphertext []byte) ([]byte, error) {
	if len(nonce) != QuantumNonceSize {
		return nil, ErrQueueAuth
	}
	derived := deriveQueueKey(key)
	aead, err := chacha20poly1305.NewX(derived[:])
	if err != nil {
		return nil, err
	}
	plain, err := aead.Open(nil, nonce, ciphertext, []byte("foreversafe/v3/pending-queue"))
	if err != nil {
		return nil, ErrQueueAuth
	}
	return plain, nil
}
