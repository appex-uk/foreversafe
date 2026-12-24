package enc

import (
	"bytes"
	"testing"
)

func TestEncAndDec(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		fields [][]byte
	}{
		{name: "empty", fields: nil},
		{name: "mixed", fields: [][]byte{[]byte("ab"), {}, U32(7)}},
	}

	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			decoded, err := Dec(Enc(tt.fields...))
			if err != nil {
				t.Fatal(err)
			}
			if len(decoded) != len(tt.fields) {
				t.Fatalf("got %d fields, want %d", len(decoded), len(tt.fields))
			}
			for i := range decoded {
				if !bytes.Equal(decoded[i], tt.fields[i]) {
					t.Fatalf("field %d = %x, want %x", i, decoded[i], tt.fields[i])
				}
			}
		})
	}
}

func TestDecRejectsMalformedFields(t *testing.T) {
	t.Parallel()

	for name, data := range map[string][]byte{
		"short prefix": {0, 0, 1},
		"overlong":     {0, 0, 0, 5, 1},
		"trailing":     append(Enc([]byte("a")), 9),
	} {
		name, data := name, data
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			_, err := Dec(data)
			if err == nil {
				t.Fatal("Dec accepted malformed data")
			}
		})
	}
}

func TestBytesBase64URL(t *testing.T) {
	t.Parallel()

	in := Bytes{0xfb, 0xff}
	text, err := in.MarshalText()
	if err != nil {
		t.Fatal(err)
	}
	if string(text) != "-_8" {
		t.Fatalf("MarshalText = %q", text)
	}

	var out Bytes
	if err := out.UnmarshalText(text); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(in, out) {
		t.Fatalf("round trip = %x, want %x", out, in)
	}

	for _, bad := range [][]byte{[]byte("-_8="), []byte("-_\n"), []byte("***")} {
		if err := (&out).UnmarshalText(bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
}
