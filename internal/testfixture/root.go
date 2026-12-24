// Package testfixture provides deterministic, public test data.
package testfixture

import (
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

var signingKey = func() *mldsa.PrivateKey {
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), make([]byte, mldsa.PrivateKeySize))
	if err != nil {
		panic(err)
	}
	return key
}()

var AuditPayload = base64.RawURLEncoding.EncodeToString(enc.Enc(
	enc.U8(0), enc.U8(0), enc.U32(1), signingKey.PublicKey().Bytes()))

// SignRootEvent signs a fixture event with the deterministic test key.
func SignRootEvent(t *testing.T, id enc.VaultID, event *recordchain.Event) {
	t.Helper()
	signature, err := signingKey.SignDeterministic(event.Message(id), &mldsa.Options{Context: recordchain.AuditContext})
	if err != nil {
		t.Fatal(err)
	}
	event.Signature = signature
}

// SignCancel signs a held owner replacement cancellation for a fixture vault.
func SignCancel(t *testing.T, id enc.VaultID, pendingHash []byte) []byte {
	t.Helper()
	message := enc.Enc([]byte("foreversafe/v3/cancel-replacement"), id[:], pendingHash)
	signature, err := signingKey.SignDeterministic(message, &mldsa.Options{Context: "foreversafe/v3/cancel"})
	if err != nil {
		t.Fatal(err)
	}
	return signature
}

// RootWithPolicy adds a signed root policy to a JSON fixture with a vault_id.
func RootWithPolicy(body string) string {
	var metadata struct {
		VaultID enc.Bytes `json:"vault_id"`
	}
	if err := json.Unmarshal([]byte(body), &metadata); err != nil || len(metadata.VaultID) != len(enc.VaultID{}) {
		panic(fmt.Sprintf("test root vault ID: %v", err))
	}
	var id enc.VaultID
	copy(id[:], metadata.VaultID)
	nonce := make([]byte, recordchain.ItemNonceSize)
	ciphertext := make([]byte, recordchain.RootContentBucket+recordchain.ItemTagSize)
	contentHash := sha256.Sum256(enc.Enc(nonce, ciphertext))
	payload, err := base64.RawURLEncoding.DecodeString(AuditPayload)
	if err != nil {
		panic(err)
	}
	event := recordchain.Event{Type: recordchain.EventVaultCreated, Prev: make([]byte, recordchain.HashSize),
		ContentSHA256: contentHash[:], Payload: payload}
	event.Signature, err = signingKey.SignDeterministic(event.Message(id), &mldsa.Options{Context: recordchain.AuditContext})
	if err != nil {
		panic(err)
	}
	audit, err := json.Marshal([]recordchain.Event{event})
	if err != nil {
		panic(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	policy := fmt.Sprintf(`,"owner":{"kem_public":%q,"sig_public":%q,"wrap":%q},"recovery":{"threshold":0,"total":0,"share_set":1,"shares":[]},"content":{"nonce":%q,"ciphertext":%q},"audit":%s`,
		b64(make([]byte, recordchain.RootKEMPublicSize)), b64(signingKey.PublicKey().Bytes()),
		b64(make([]byte, recordchain.RootOwnerWrapSize)), b64(nonce), b64(ciphertext), audit)
	return strings.TrimSuffix(body, "}") + policy + "}"
}

// SigningPublic returns the fixture owner's public signing key.
func SigningPublic() []byte { return signingKey.PublicKey().Bytes() }

// MutateRoot rewrites one root field in a fixture.
func MutateRoot(t *testing.T, body []byte, name string, value any) []byte {
	t.Helper()
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		t.Fatal(err)
	}
	field, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	root[name] = field
	result, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

// CorruptRootSignature changes the final audit signature without changing its shape.
func CorruptRootSignature(t *testing.T, body []byte) []byte {
	t.Helper()
	var root struct {
		Audit []recordchain.Event `json:"audit"`
	}
	if err := json.Unmarshal(body, &root); err != nil || len(root.Audit) == 0 {
		t.Fatalf("audit fixture: %v", err)
	}
	root.Audit[len(root.Audit)-1].Signature[0] ^= 1
	return MutateRoot(t, body, "audit", root.Audit)
}

// CorruptRootContent changes a nonce without changing its shape.
func CorruptRootContent(t *testing.T, body []byte) []byte {
	t.Helper()
	var root struct {
		Content recordchain.Content `json:"content"`
	}
	if err := json.Unmarshal(body, &root); err != nil {
		t.Fatal(err)
	}
	root.Content.Nonce[0] ^= 1
	return MutateRoot(t, body, "content", root.Content)
}

// RootRecoveryMismatch changes the policy without changing its structure.
func RootRecoveryMismatch(t *testing.T, body []byte) []byte {
	t.Helper()
	var root struct {
		Recovery recordchain.RootRecovery `json:"recovery"`
	}
	if err := json.Unmarshal(body, &root); err != nil {
		t.Fatal(err)
	}
	root.Recovery.ShareSet++
	return MutateRoot(t, body, "recovery", root.Recovery)
}

// ForkRoot changes and re-signs a fixture's genesis event.
func ForkRoot(t *testing.T, body []byte) []byte {
	t.Helper()
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		t.Fatal(err)
	}
	var audit []recordchain.Event
	if err := json.Unmarshal(root["audit"], &audit); err != nil || len(audit) != 1 {
		t.Fatalf("genesis fixture: %v", err)
	}
	var idBytes enc.Bytes
	if err := json.Unmarshal(root["vault_id"], &idBytes); err != nil || len(idBytes) != len(enc.VaultID{}) {
		t.Fatalf("vault ID fixture: %v", err)
	}
	var id enc.VaultID
	copy(id[:], idBytes)
	audit[0].Time++
	SignRootEvent(t, id, &audit[0])
	var err error
	root["audit"], err = json.Marshal(audit)
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return result
}
