// Package crypto implements the ForeverSafe v1 cryptographic core described in
// docs/format.md. It performs no file or network I/O so it can be compiled to
// Wasm unchanged.
package crypto

import (
	"github.com/appexuk/foreversafe/internal/enc"
)

// Re-export the service-safe encoding primitives for compatibility.
const (
	SecretSize      = enc.SecretSize
	VaultIDSize     = enc.VaultIDSize
	ShareSize       = enc.ShareSize
	FingerprintSize = enc.FingerprintSize
	MaxShares       = enc.MaxShares
)

type Bytes = enc.Bytes
type VaultID = enc.VaultID
type CompartmentID = enc.CompartmentID

func Enc(fields ...[]byte) []byte       { return enc.Enc(fields...) }
func Dec(data []byte) ([][]byte, error) { return enc.Dec(data) }
func U8(v uint8) []byte                 { return enc.U8(v) }
func U32(v uint32) []byte               { return enc.U32(v) }
func U64(v uint64) []byte               { return enc.U64(v) }
func I64(v int64) []byte                { return enc.I64(v) }
