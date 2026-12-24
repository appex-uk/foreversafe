package recordchain

import (
	"bytes"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/enc"
)

func TestFoldSlots(t *testing.T) {
	t.Parallel()

	first := bytes.Repeat([]byte{1}, enc.FingerprintSize)
	second := bytes.Repeat([]byte{2}, enc.FingerprintSize)
	enrol := func(index uint32, fingerprint []byte) PrivateEvent {
		return PrivateEvent{Type: PrivateEventRecipientEnrolled, Payload: enc.Enc(enc.U32(index), fingerprint)}
	}
	revoke := func(index uint32) PrivateEvent {
		return PrivateEvent{Type: PrivateEventRecipientRevoked, Payload: enc.Enc(enc.U32(index))}
	}
	for _, tc := range []struct {
		name        string
		audit       []PrivateEvent
		active      map[uint32][]byte
		retired     map[uint32][]byte
		wantErrText string
	}{
		{"active and retired slots", []PrivateEvent{enrol(1, first), enrol(2, second), revoke(1)},
			map[uint32][]byte{2: second}, map[uint32][]byte{1: first}, ""},
		{"duplicate enrolment", []PrivateEvent{enrol(1, first), enrol(1, first)},
			nil, nil, "duplicate enrolled"},
		{"revoke unknown slot", []PrivateEvent{revoke(1)}, nil, nil, "not active"},
		{"truncated payload", []PrivateEvent{{Type: PrivateEventRecipientEnrolled, Payload: []byte{1}}},
			nil, nil, "slot event payload"},
		{"malformed enrolment", []PrivateEvent{{Type: PrivateEventRecipientEnrolled, Payload: enc.Enc(enc.U32(1))}},
			nil, nil, "enrolment payload"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			active, retired, err := FoldSlots(tc.audit)
			if tc.wantErrText != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErrText) {
					t.Fatalf("error = %v, want %q", err, tc.wantErrText)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(active) != len(tc.active) || len(retired) != len(tc.retired) {
				t.Fatalf("active = %v, retired = %v", active, retired)
			}
			for index, want := range tc.active {
				if !bytes.Equal(active[index], want) {
					t.Errorf("active slot %d = %x, want %x", index, active[index], want)
				}
			}
			for index, want := range tc.retired {
				if !bytes.Equal(retired[index], want) {
					t.Errorf("retired slot %d = %x, want %x", index, retired[index], want)
				}
			}
		})
	}
}
