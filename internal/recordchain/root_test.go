package recordchain

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/appexuk/foreversafe/internal/enc"
)

func TestRootOwnerAndRecoveryStructure(t *testing.T) {
	t.Parallel()
	b64 := func(n int) string { return base64.RawURLEncoding.EncodeToString(make([]byte, n)) }
	createdPayload := base64.RawURLEncoding.EncodeToString(enc.Enc(enc.U8(0), enc.U8(0), enc.U32(1), make([]byte, RootSigPublicSize)))
	fields := func() map[string]any {
		return map[string]any{
			"format": "foreversafe-vault", "version": 3, "created": 0, "vault_id": b64(16),
			"owner":    map[string]any{"kem_public": b64(1184), "sig_public": b64(1952), "wrap": b64(1136)},
			"recovery": map[string]any{"threshold": 0, "total": 0, "share_set": 1, "shares": []any{}},
			"content":  map[string]any{"nonce": b64(24), "ciphertext": b64(4096 + 16)},
			"audit": []any{map[string]any{"seq": 0, "time": 0, "type": "vault_created",
				"prev": b64(32), "content_sha256": b64(32), "payload": createdPayload, "signature": b64(1)}},
		}

	}
	shares := func(n int) []any {
		out := make([]any, n)
		for i := range out {
			out[i] = map[string]any{"index": i + 1, "fingerprint": b64(16), "wrapped": b64(1137)}
		}
		return out
	}
	tests := []struct {
		name   string
		change func(map[string]any)
		valid  bool
	}{
		{name: "owner only", valid: true},
		{name: "owner only omitted zero policy", valid: true, change: func(m map[string]any) {
			m["recovery"] = map[string]any{"share_set": 1, "shares": []any{}}
		}},
		{name: "minimum recovery", valid: true, change: func(m map[string]any) {
			m["recovery"] = map[string]any{"threshold": 2, "total": 2, "share_set": 1, "shares": shares(2)}
		}},
		{name: "maximum recovery", valid: true, change: func(m map[string]any) {
			m["recovery"] = map[string]any{"threshold": 16, "total": 16, "share_set": 2, "shares": shares(16)}
		}},
		{name: "missing owner", change: func(m map[string]any) { delete(m, "owner") }},
		{name: "null owner", change: func(m map[string]any) { m["owner"] = nil }},
		{name: "short public key", change: func(m map[string]any) { m["owner"].(map[string]any)["kem_public"] = b64(1183) }},
		{name: "long signing key", change: func(m map[string]any) { m["owner"].(map[string]any)["sig_public"] = b64(1953) }},
		{name: "short owner wrap", change: func(m map[string]any) { m["owner"].(map[string]any)["wrap"] = b64(1135) }},
		{name: "padded public key", change: func(m map[string]any) { m["owner"].(map[string]any)["kem_public"] = b64(1184) + "=" }},
		{name: "unknown owner field", change: func(m map[string]any) { m["owner"].(map[string]any)["other"] = true }},
		{name: "case alias for owner", change: func(m map[string]any) { m["Owner"] = m["owner"] }},
		{name: "case alias for audit", change: func(m map[string]any) { m["AUDIT"] = m["audit"] }},
		{name: "missing recovery", change: func(m map[string]any) { delete(m, "recovery") }},
		{name: "null recovery", change: func(m map[string]any) { m["recovery"] = nil }},
		{name: "null shares", change: func(m map[string]any) { m["recovery"].(map[string]any)["shares"] = nil }},
		{name: "zero share set", change: func(m map[string]any) { m["recovery"].(map[string]any)["share_set"] = 0 }},
		{name: "threshold one", change: func(m map[string]any) {
			m["recovery"] = map[string]any{"threshold": 1, "total": 2, "share_set": 1, "shares": shares(2)}
		}},
		{name: "threshold exceeds total", change: func(m map[string]any) {
			m["recovery"] = map[string]any{"threshold": 3, "total": 2, "share_set": 1, "shares": shares(2)}
		}},
		{name: "total exceeds maximum", change: func(m map[string]any) {
			m["recovery"] = map[string]any{"threshold": 2, "total": 17, "share_set": 1, "shares": shares(17)}
		}},
		{name: "wrong number of shares", change: func(m map[string]any) {
			m["recovery"] = map[string]any{"threshold": 2, "total": 2, "share_set": 1, "shares": shares(1)}
		}},
		{name: "wrong share index", change: func(m map[string]any) {
			s := shares(2)
			s[1].(map[string]any)["index"] = 1
			m["recovery"] = map[string]any{"threshold": 2, "total": 2, "share_set": 1, "shares": s}
		}},
		{name: "wrong fingerprint size", change: func(m map[string]any) {
			s := shares(2)
			s[0].(map[string]any)["fingerprint"] = b64(15)
			m["recovery"] = map[string]any{"threshold": 2, "total": 2, "share_set": 1, "shares": s}
		}},
		{name: "wrong wrapped size", change: func(m map[string]any) {
			s := shares(2)
			s[0].(map[string]any)["wrapped"] = b64(1138)
			m["recovery"] = map[string]any{"threshold": 2, "total": 2, "share_set": 1, "shares": s}
		}},
		{name: "unknown recovery field", change: func(m map[string]any) { m["recovery"].(map[string]any)["other"] = true }},
		{name: "unknown share field", change: func(m map[string]any) {
			s := shares(2)
			s[0].(map[string]any)["other"] = true
			m["recovery"] = map[string]any{"threshold": 2, "total": 2, "share_set": 1, "shares": s}
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			m := fields()
			if tt.change != nil {
				tt.change(m)
			}
			body, err := json.Marshal(m)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ParseRootPublicFields(body)
			if tt.valid && err != nil {
				t.Fatalf("valid root = %v", err)
			}
			if !tt.valid && !errors.Is(err, ErrInvalidRoot) {
				t.Fatalf("invalid root = %v", err)
			}
		})
	}
}

func TestRootContentStructure(t *testing.T) {
	t.Parallel()
	b64 := func(n int) string { return base64.RawURLEncoding.EncodeToString(make([]byte, n)) }
	createdPayload := base64.RawURLEncoding.EncodeToString(enc.Enc(enc.U8(0), enc.U8(0), enc.U32(1), make([]byte, RootSigPublicSize)))
	tests := []struct {
		name    string
		content any
		omit    bool
		valid   bool
	}{
		{"minimum bucket", map[string]any{"nonce": b64(24), "ciphertext": b64(4096 + 16)}, false, true},
		{"multiple buckets", map[string]any{"nonce": b64(24), "ciphertext": b64(2*4096 + 16)}, false, true},
		{"missing content", nil, true, false},
		{"null content", nil, false, false},
		{"missing nonce", map[string]any{"ciphertext": b64(4096 + 16)}, false, false},
		{"short nonce", map[string]any{"nonce": b64(23), "ciphertext": b64(4096 + 16)}, false, false},
		{"long nonce", map[string]any{"nonce": b64(25), "ciphertext": b64(4096 + 16)}, false, false},
		{"short ciphertext", map[string]any{"nonce": b64(24), "ciphertext": b64(4096 + 15)}, false, false},
		{"unaligned ciphertext", map[string]any{"nonce": b64(24), "ciphertext": b64(4096 + 17)}, false, false},
		{"missing ciphertext", map[string]any{"nonce": b64(24)}, false, false},
		{"invalid encoding", map[string]any{"nonce": b64(24), "ciphertext": b64(4096+16) + "="}, false, false},
		{"unknown field", map[string]any{"nonce": b64(24), "ciphertext": b64(4096 + 16), "other": true}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fields := map[string]any{
				"format": "foreversafe-vault", "version": 3, "created": 0, "vault_id": b64(16),
				"owner":    map[string]any{"kem_public": b64(1184), "sig_public": b64(1952), "wrap": b64(1136)},
				"recovery": map[string]any{"share_set": 1, "shares": []any{}},
				"audit": []any{map[string]any{"seq": 0, "time": 0, "type": "vault_created",
					"prev": b64(32), "content_sha256": b64(32), "payload": createdPayload, "signature": b64(1)}},
			}
			if !tt.omit {
				fields["content"] = tt.content
			}
			body, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ParseRootPublicFields(body)
			if tt.valid && err != nil {
				t.Fatalf("valid content = %v", err)
			}
			if !tt.valid && !errors.Is(err, ErrInvalidRoot) {
				t.Fatalf("invalid content = %v", err)
			}
		})
	}
}

func TestRootAuditChainLimit(t *testing.T) {
	t.Parallel()
	audit := make([]Event, 257)
	for i := range audit {
		audit[i] = Event{Seq: uint64(i), Time: int64(i), Type: EventContentUpdated,
			Prev: make([]byte, HashSize), ContentSHA256: make([]byte, HashSize),
			Payload: nil, Signature: []byte{1}}
	}
	if err := ValidateRootAuditStructure(audit); !errors.Is(err, ErrInvalidRoot) {
		t.Fatalf("257-event root chain: %v", err)
	}
}

func TestRootAuditStructure(t *testing.T) {
	t.Parallel()
	b64 := func(n int) string { return base64.RawURLEncoding.EncodeToString(make([]byte, n)) }
	payload := enc.Enc(enc.U8(0), enc.U8(0), enc.U32(1), make([]byte, RootSigPublicSize))
	first := Event{Type: EventVaultCreated, Prev: make([]byte, HashSize), ContentSHA256: make([]byte, HashSize),
		Payload: payload, Signature: []byte{0}}
	hash := first.Hash(enc.VaultID{})
	event := func(seq int, typ string) map[string]any {
		prev, encodedPayload := b64(32), ""
		if seq > 0 {
			prev = base64.RawURLEncoding.EncodeToString(hash[:])
		}
		if typ == EventVaultCreated {
			encodedPayload = base64.RawURLEncoding.EncodeToString(payload)
		}
		return map[string]any{"seq": seq, "time": 0, "type": typ, "prev": prev, "content_sha256": b64(32),
			"payload": encodedPayload, "signature": b64(1)}
	}
	stamped := event(0, EventVaultCreated)
	stamped["time_proof"] = map[string]any{"service": "test", "proof": b64(1)}

	tests := []struct {
		name  string
		audit any
		omit  bool
		valid bool
	}{
		{"one event", []any{event(0, "vault_created")}, false, true},
		{"multiple events", []any{event(0, "vault_created"), event(1, "content_updated")}, false, true},
		{"timestamp proof", []any{stamped}, false, true},
		{"missing", nil, true, false},
		{"null", nil, false, false},
		{"empty", []any{}, false, false},
		{"null event", []any{nil}, false, false},
		{"first sequence", []any{event(1, "vault_created")}, false, false},
		{"sequence gap", []any{event(0, "vault_created"), event(2, "content_updated")}, false, false},
		{"incorrect first type", []any{event(0, "content_updated")}, false, false},
		{"duplicate creation", []any{event(0, "vault_created"), event(1, "vault_created")}, false, false},
		{"unknown type", []any{event(0, "vault_created"), event(1, "unknown")}, false, false},
		{"negative time", []any{map[string]any{"seq": 0, "time": -1, "type": "vault_created", "prev": b64(32), "content_sha256": b64(32), "payload": "", "signature": b64(1)}}, false, false},
		{"short prev", []any{map[string]any{"seq": 0, "type": "vault_created", "prev": b64(31), "content_sha256": b64(32), "payload": "", "signature": b64(1)}}, false, false},
		{"short content hash", []any{map[string]any{"seq": 0, "type": "vault_created", "prev": b64(32), "content_sha256": b64(31), "payload": "", "signature": b64(1)}}, false, false},
		{"empty signature", []any{map[string]any{"seq": 0, "type": "vault_created", "prev": b64(32), "content_sha256": b64(32), "payload": "", "signature": ""}}, false, false},
		{"oversize payload", []any{map[string]any{"seq": 0, "type": "vault_created", "prev": b64(32), "content_sha256": b64(32), "payload": b64(8193), "signature": b64(1)}}, false, false},
		{"invalid encoding", []any{map[string]any{"seq": 0, "type": "vault_created", "prev": b64(32), "content_sha256": b64(32), "payload": "", "signature": b64(1) + "="}}, false, false},
		{"unknown field", []any{map[string]any{"seq": 0, "type": "vault_created", "prev": b64(32), "content_sha256": b64(32), "payload": "", "signature": b64(1), "extra": true}}, false, false},
		{"unknown timestamp field", []any{map[string]any{"seq": 0, "type": "vault_created", "prev": b64(32), "content_sha256": b64(32), "payload": "", "signature": b64(1), "time_proof": map[string]any{"service": "test", "proof": b64(1), "extra": true}}}, false, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fields := map[string]any{
				"format": "foreversafe-vault", "version": 3, "created": 0, "vault_id": b64(16),
				"owner":    map[string]any{"kem_public": b64(1184), "sig_public": b64(1952), "wrap": b64(1136)},
				"recovery": map[string]any{"share_set": 1, "shares": []any{}},
				"content":  map[string]any{"nonce": b64(24), "ciphertext": b64(4096 + 16)},
			}
			if !tt.omit {
				fields["audit"] = tt.audit
			}
			body, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ParseRootPublicFields(body)
			if tt.valid && err != nil {
				t.Fatalf("valid audit = %v", err)
			}
			if !tt.valid && !errors.Is(err, ErrInvalidRoot) {
				t.Fatalf("invalid audit = %v", err)
			}
		})
	}
}

func TestRootAuditPayloadsAndLinks(t *testing.T) {
	t.Parallel()
	b64 := func(n int) string { return base64.RawURLEncoding.EncodeToString(make([]byte, n)) }
	var id enc.VaultID
	createdPayload := enc.Enc(enc.U8(0), enc.U8(0), enc.U32(1), make([]byte, RootSigPublicSize))
	uuid := []byte("00000000-0000-0000-0000-000000000001")
	replacement := enc.Enc(make([]byte, RootSigPublicSize), make([]byte, RootKEMPublicSize), make([]byte, HashSize))
	makeChain := func(typ string, payload []byte) []Event {
		first := Event{Type: EventVaultCreated, Prev: make([]byte, HashSize), ContentSHA256: make([]byte, HashSize),
			Payload: createdPayload, Signature: []byte{1}}
		prev := first.Hash(id)
		return []Event{first, {Seq: 1, Type: typ, Prev: prev[:], ContentSHA256: make([]byte, HashSize),
			Payload: payload, Signature: []byte{1}}}
	}
	tests := []struct {
		name   string
		chain  []Event
		change func([]Event)
		valid  bool
	}{
		{"linked update", makeChain(EventContentUpdated, nil), nil, true},
		{"recovery reconfigured", makeChain(EventRecoveryReconfigured, enc.Enc(enc.U8(2), enc.U8(2), enc.U32(2))), nil, true},
		{"compartment created", makeChain(EventCompartmentCreated, enc.Enc(uuid)), nil, true},
		{"owner replacement envelope", makeChain(EventOwnerReplaced, replacement), nil, true},
		{"invalid genesis link", makeChain(EventContentUpdated, nil), func(c []Event) { c[0].Prev[0] = 1 }, false},
		{"invalid successor link", makeChain(EventContentUpdated, nil), func(c []Event) { c[1].Prev[0] ^= 1 }, false},
		{"missing creation payload", makeChain(EventContentUpdated, nil), func(c []Event) { c[0].Payload = nil }, false},
		{"truncated payload", makeChain(EventContentUpdated, []byte{0, 0, 0, 2, 1}), nil, false},
		{"payload on update", makeChain(EventContentUpdated, enc.Enc([]byte("unexpected"))), nil, false},
		{"bad compartment UUID", makeChain(EventCompartmentCreated, enc.Enc([]byte("invalid"))), nil, false},
		{"move to same compartment", makeChain(EventItemMoved, enc.Enc(uuid, uuid)), nil, false},
		{"skipped share set", makeChain(EventRecoveryReconfigured, enc.Enc(enc.U8(2), enc.U8(2), enc.U32(3))), nil, false},
		{"bad owner replacement", makeChain(EventOwnerReplaced, enc.Enc([]byte("invalid"))), nil, false},
		{"bad replacement signing key", makeChain(EventOwnerReplaced, enc.Enc(make([]byte, RootSigPublicSize-1), make([]byte, RootKEMPublicSize), make([]byte, HashSize))), nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if tt.change != nil {
				tt.change(tt.chain)
			}
			fields := map[string]any{
				"format": "foreversafe-vault", "version": 3, "created": 0, "vault_id": b64(16),
				"owner":    map[string]any{"kem_public": b64(1184), "sig_public": b64(1952), "wrap": b64(1136)},
				"recovery": map[string]any{"share_set": 1, "shares": []any{}},
				"content":  map[string]any{"nonce": b64(24), "ciphertext": b64(4096 + 16)},
				"audit":    tt.chain,
			}
			body, err := json.Marshal(fields)
			if err != nil {
				t.Fatal(err)
			}
			_, err = ParseRootPublicFields(body)
			if tt.valid && err != nil {
				t.Fatalf("valid audit = %v", err)
			}
			if !tt.valid && !errors.Is(err, ErrInvalidRoot) {
				t.Fatalf("invalid audit = %v", err)
			}
		})
	}
}

func TestRootAuditPayloadSizeBoundary(t *testing.T) {
	t.Parallel()
	event := Event{Type: EventVaultCreated, Prev: make([]byte, HashSize), ContentSHA256: make([]byte, HashSize),
		Payload: make([]byte, MaxAuditPayload), Signature: []byte{1}}
	if err := ValidateRootAuditStructure([]Event{event}); err != nil {
		t.Fatalf("maximum-sized payload = %v", err)
	}
	event.Payload = append(event.Payload, 0)
	if err := ValidateRootAuditStructure([]Event{event}); !errors.Is(err, ErrInvalidRoot) {
		t.Fatalf("oversized payload = %v", err)
	}
}
