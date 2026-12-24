package vault

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

func TestOwnerReplacementCancelRoundTripAndVaultBinding(t *testing.T) {
	t.Parallel()

	owner, err := crypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	vaultID := crypto.VaultID{1, 2, 3}
	pendingHash := [32]byte{}
	copy(pendingHash[:], bytes.Repeat([]byte{9}, 32))

	cancel, err := NewOwnerReplacementCancel(owner, 4, vaultID, pendingHash)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(cancel)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseOwnerReplacementCancel(data)
	if err != nil {
		t.Fatalf("valid cancellation: %v", err)
	}
	if err := parsed.Verify(owner.Sig.PublicKey().Bytes(), vaultID, pendingHash); err != nil {
		t.Fatalf("valid cancellation verification: %v", err)
	}

	otherVault := crypto.VaultID{8}
	if err := parsed.Verify(owner.Sig.PublicKey().Bytes(), otherVault, pendingHash); err == nil {
		t.Fatal("cancel statement accepted for another vault")
	}
	otherHash := pendingHash
	otherHash[0] ^= 1
	if err := parsed.Verify(owner.Sig.PublicKey().Bytes(), vaultID, otherHash); err == nil {
		t.Fatal("cancel statement accepted for another held replacement")
	}

	tests := map[string]func(*OwnerReplacementCancel){
		"vault":     func(c *OwnerReplacementCancel) { c.VaultID[0] ^= 1 },
		"hash":      func(c *OwnerReplacementCancel) { c.PendingHash[0] ^= 1 },
		"epoch":     func(c *OwnerReplacementCancel) { c.OwnerEpoch++ },
		"signature": func(c *OwnerReplacementCancel) { c.Signature[0] ^= 1 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var altered OwnerReplacementCancel
			if err := json.Unmarshal(data, &altered); err != nil {
				t.Fatal(err)
			}
			mutate(&altered)
			encoded, err := json.Marshal(altered)
			if err != nil {
				t.Fatal(err)
			}
			parsedAltered, err := ParseOwnerReplacementCancel(encoded)
			if err != nil {
				t.Fatal(err)
			}
			if err := parsedAltered.Verify(owner.Sig.PublicKey().Bytes(), vaultID, pendingHash); err == nil {
				t.Fatal("accepted altered cancellation")
			}
		})
	}
}

func TestRiskAcknowledgedPayload(t *testing.T) {
	t.Parallel()

	payload := RiskAcknowledgedPayload(3, true)
	if !bytes.Equal(payload, crypto.Enc(crypto.U32(3), []byte{1})) {
		t.Fatal("risk acknowledgement payload differs from the normative encoding")
	}
	if err := ValidateRiskAcknowledgedPayload(payload); err != nil {
		t.Fatalf("valid risk acknowledgement: %v", err)
	}
	for _, altered := range [][]byte{
		crypto.Enc(crypto.U32(3), []byte{2}),
		crypto.Enc(crypto.U32(3)),
		crypto.Enc(),
	} {
		if err := ValidateRiskAcknowledgedPayload(altered); err == nil {
			t.Fatal("accepted invalid risk acknowledgement payload")
		}
	}
}

func TestEnrolmentRequestRoundTripAndTampering(t *testing.T) {
	t.Parallel()

	keys, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewEnrolmentRequest(keys, "Élodie-laptop", 123)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseEnrolmentRequest(data); err != nil {
		t.Fatalf("valid request: %v", err)
	}

	tests := map[string]func(*EnrolmentRequest){
		"name":          func(r *EnrolmentRequest) { r.ProposedName = "another" },
		"time":          func(r *EnrolmentRequest) { r.Created++ },
		"negative time": func(r *EnrolmentRequest) { r.Created = -1 },
		"kem key":       func(r *EnrolmentRequest) { r.KEMPublic[0] ^= 1 },
		"short KEM key": func(r *EnrolmentRequest) { r.KEMPublic = r.KEMPublic[:1] },
		"signing key":   func(r *EnrolmentRequest) { r.SigPublic[0] ^= 1 },
		"signature":     func(r *EnrolmentRequest) { r.Signature[0] ^= 1 },
		"format":        func(r *EnrolmentRequest) { r.Format = "other" },
		"version":       func(r *EnrolmentRequest) { r.Version++ },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var altered EnrolmentRequest
			if err := json.Unmarshal(data, &altered); err != nil {
				t.Fatal(err)
			}
			mutate(&altered)
			encoded, err := json.Marshal(altered)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseEnrolmentRequest(encoded); err == nil {
				t.Fatal("accepted altered request")
			}
		})
	}
	for name, bad := range map[string][]byte{
		"unknown field":   append(bytes.Clone(bytes.TrimSuffix(data, []byte("}"))), []byte(`,"extra":1}`)...),
		"duplicate field": append(bytes.Clone(bytes.TrimSuffix(data, []byte("}"))), []byte(`,"version":1}`)...),
		"trailing value":  append(bytes.Clone(data), []byte(` {}`)...),
		"missing created": bytes.Replace(data, []byte(`,"created":123`), nil, 1),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseEnrolmentRequest(bad); err == nil {
				t.Fatal("accepted non-strict JSON")
			}
		})
	}
}

func TestEnrolmentRequestRejectsInvalidNames(t *testing.T) {
	t.Parallel()
	keys, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}

	for name, input := range map[string]string{
		"empty": "", "reserved": "OwNeR", "leading space": " alice",
		"trailing space": "alice ", "control": "alice\n", "punctuation": "alice!",
		"non-NFC": "e\u0301", "too long": strings.Repeat("x", 65),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := NewEnrolmentRequest(keys, input, 1); err == nil {
				t.Fatalf("accepted name %q", input)
			}
		})
	}
	if _, err := NewEnrolmentRequest(keys, "alice", -1); err == nil {
		t.Fatal("accepted negative creation time")
	}
	if _, err := NewEnrolmentRequest(nil, "alice", 1); err == nil {
		t.Fatal("accepted missing keys")
	}
	if _, err := NewEnrolmentRequest(keys, strings.Repeat("é", 64), 1); err != nil {
		t.Fatalf("rejected 64-character Unicode name: %v", err)
	}
}

func TestEnrolmentRequestRequiresCreatedField(t *testing.T) {
	t.Parallel()
	keys, err := crypto.GenerateCompartmentKeys()
	if err != nil {
		t.Fatal(err)
	}
	request, err := NewEnrolmentRequest(keys, "alice", 0)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	data = bytes.Replace(data, []byte(`,"created":0`), nil, 1)
	if _, err := ParseEnrolmentRequest(data); err == nil {
		t.Fatal("accepted request without created field")
	}
}

func TestAccessBundleRoundTripCheckCodeAndTampering(t *testing.T) {
	t.Parallel()
	owner, err := crypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	vaultID := crypto.VaultID{}
	compartmentID := crypto.CompartmentID{}
	history := []recordchain.OwnerKey{{Epoch: 0, SigPublic: owner.Sig.PublicKey().Bytes()}}
	bundle, err := NewAccessBundle(owner, vaultID, compartmentID, 3, 2, 0, history, "https://vault.example.org/", 123)
	if err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(bundle)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseAccessBundle(data)
	if err != nil {
		t.Fatalf("valid bundle: %v", err)
	}
	code := parsed.OwnerCheckCode()
	if err := parsed.RequireOwnerCheckCode(code); err != nil {
		t.Fatalf("valid owner check code: %v", err)
	}
	if err := parsed.RequireOwnerCheckCode("000000000000"); err == nil {
		t.Fatal("wrong owner check code accepted")
	}

	tests := map[string]func(*AccessBundle){
		"vault":      func(b *AccessBundle) { b.VaultID[0] ^= 1 },
		"slot":       func(b *AccessBundle) { b.SlotIndex++ },
		"generation": func(b *AccessBundle) { b.PolicyGeneration++ },
		"epoch":      func(b *AccessBundle) { b.OwnerEpoch++ },
		"locator":    func(b *AccessBundle) { b.Locator = "https://evil.example/" },
		"signature":  func(b *AccessBundle) { b.Signature[0] ^= 1 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			var altered AccessBundle
			if err := json.Unmarshal(data, &altered); err != nil {
				t.Fatal(err)
			}
			mutate(&altered)
			encoded, err := json.Marshal(altered)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ParseAccessBundle(encoded); err == nil {
				t.Fatal("accepted altered access bundle")
			}
		})
	}
	for name, bad := range map[string][]byte{
		"unknown field":   append(bytes.Clone(bytes.TrimSuffix(data, []byte("}"))), []byte(`,"extra":1}`)...),
		"duplicate field": append(bytes.Clone(bytes.TrimSuffix(data, []byte("}"))), []byte(`,"version":1}`)...),
		"trailing value":  append(bytes.Clone(data), []byte(` {}`)...),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			if _, err := ParseAccessBundle(bad); err == nil {
				t.Fatal("accepted non-strict access bundle")
			}
		})
	}
}
