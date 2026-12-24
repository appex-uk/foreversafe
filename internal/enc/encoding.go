// Package enc contains the encoding primitives shared by the vault format.
package enc

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"errors"
)

const (
	SecretSize      = 32
	VaultIDSize     = 16
	ShareSize       = SecretSize + 1
	FingerprintSize = 16
	MaxShares       = 16
	MaxJSONInteger  = 1<<53 - 1
)

type VaultID [VaultIDSize]byte
type CompartmentID [VaultIDSize]byte

// Enc builds the length-prefixed byte string used for authenticated inputs.
func Enc(fields ...[]byte) []byte {
	var out []byte
	for _, f := range fields {
		out = binary.BigEndian.AppendUint32(out, uint32(len(f)))
		out = append(out, f...)
	}
	return out
}

// Dec splits Enc output back into fields. It rejects truncated or trailing data.
func Dec(data []byte) ([][]byte, error) {
	var fields [][]byte
	for len(data) > 0 {
		if len(data) < 4 {
			return nil, errors.New("enc: truncated length prefix")
		}
		n := binary.BigEndian.Uint32(data)
		data = data[4:]
		if uint64(n) > uint64(len(data)) {
			return nil, errors.New("enc: field exceeds input")
		}
		fields = append(fields, data[:n:n])
		data = data[n:]
	}
	return fields, nil
}

func U8(v uint8) []byte   { return []byte{v} }
func U32(v uint32) []byte { return binary.BigEndian.AppendUint32(nil, v) }
func U64(v uint64) []byte { return binary.BigEndian.AppendUint64(nil, v) }
func I64(v int64) []byte  { return U64(uint64(v)) }

// Bytes marshals as unpadded base64url and rejects non-canonical encodings.
type Bytes []byte

func (b Bytes) MarshalText() ([]byte, error) {
	return []byte(base64.RawURLEncoding.EncodeToString(b)), nil
}

func (b *Bytes) UnmarshalText(text []byte) error {
	if bytes.ContainsAny(text, "\r\n=") {
		return errors.New("enc: base64url must be unpadded without whitespace")
	}
	out, err := base64.RawURLEncoding.Strict().DecodeString(string(text))
	if err != nil {
		return err
	}
	*b = out
	return nil
}
