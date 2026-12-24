package hosted

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/appexuk/foreversafe/internal/authz"
	fscrypto "github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/testfixture"
	"github.com/appexuk/foreversafe/internal/vault"
)

const testCommitVaultID = "03030303030303030303030303030303"

var testAuditPayload = testfixture.AuditPayload

func testRootWithPolicy(body string) string {
	return testfixture.RootWithPolicy(body)
}

func invalidRootOwner(body []byte) []byte {
	return bytes.Replace(body, []byte(`"kem_public":"`), []byte(`"kem_public":"!`), 1)
}

func invalidRootRecovery(body []byte) []byte {
	return bytes.Replace(body, []byte(`"share_set":1`), []byte(`"share_set":0`), 1)
}

func invalidRootContent(body []byte) []byte {
	return bytes.Replace(body, []byte(`"content":{"nonce":"`+strings.Repeat("A", 32)+`"`), []byte(`"content":{"nonce":""`), 1)
}

func invalidRootAudit(body []byte) []byte {
	return bytes.Replace(body, []byte(`"audit":[{"seq":0`), []byte(`"audit":[{"seq":1`), 1)
}

func invalidRootAuditPayload(body []byte) []byte {
	return bytes.Replace(body, []byte(`"payload":"`+testAuditPayload+`"`), []byte(`"payload":"AA"`), 1)
}

func invalidRootAuditLink(body []byte) []byte {
	return bytes.Replace(body, []byte(`"prev":"`+strings.Repeat("A", 43)+`"`), []byte(`"prev":"AQ`+strings.Repeat("A", 41)+`"`), 1)
}

func TestRootPublicMetadata(t *testing.T) {
	t.Parallel()
	const id = `"AwMDAwMDAwMDAwMDAwMDAw"`
	tests := []struct {
		name string
		body string
		ok   bool
	}{
		{"version 1", `{"format":"foreversafe-vault","version":1,"created":0,"vault_id":` + id + `}`, true},
		{"version 2", `{"format":"foreversafe-vault","version":2,"created":0,"vault_id":` + id + `}`, true},
		{"version 3 and maximum time", `{"format":"foreversafe-vault","version":3,"created":9007199254740991,"vault_id":` + id + `}`, true},
		{"missing format", `{"version":3,"created":0,"vault_id":` + id + `}`, false},
		{"wrong format", `{"format":"other","version":3,"created":0,"vault_id":` + id + `}`, false},
		{"missing version", `{"format":"foreversafe-vault","created":0,"vault_id":` + id + `}`, false},
		{"null version", `{"format":"foreversafe-vault","version":null,"created":0,"vault_id":` + id + `}`, false},
		{"fractional version", `{"format":"foreversafe-vault","version":3.5,"created":0,"vault_id":` + id + `}`, false},
		{"unsupported version", `{"format":"foreversafe-vault","version":4,"created":0,"vault_id":` + id + `}`, false},
		{"missing created", `{"format":"foreversafe-vault","version":3,"vault_id":` + id + `}`, false},
		{"null created", `{"format":"foreversafe-vault","version":3,"created":null,"vault_id":` + id + `}`, false},
		{"negative created", `{"format":"foreversafe-vault","version":3,"created":-1,"vault_id":` + id + `}`, false},
		{"created above maximum", `{"format":"foreversafe-vault","version":3,"created":9007199254740992,"vault_id":` + id + `}`, false},
		{"fractional created", `{"format":"foreversafe-vault","version":3,"created":1.5,"vault_id":` + id + `}`, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateObject(testCommitVaultID, "root", []byte(testRootWithPolicy(tt.body)))
			if tt.ok && err != nil {
				t.Fatalf("valid metadata = %v", err)
			}
			if !tt.ok && !errors.Is(err, ErrInvalidObject) {
				t.Fatalf("invalid metadata = %v", err)
			}
		})
	}
}

func TestObjectVaultIDMatchesCanonicalPath(t *testing.T) {
	t.Parallel()

	vaultID := bytes.Repeat([]byte{0xab}, 16)
	compartmentID := testCommitCompartmentID()
	itemID, itemBody := testCommitItem(t, 1)
	var event recordchain.ItemEvent
	if err := json.Unmarshal(itemBody, &event); err != nil {
		t.Fatal(err)
	}
	event.VaultID = vaultID
	itemBody, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	headerID, headerBody := testHostedHeader(t, vaultID, compartmentID)
	canonical := hex.EncodeToString(vaultID)
	tests := []struct {
		name     string
		vaultID  string
		objectID string
		body     []byte
		wantErr  bool
	}{
		{name: "matching item", vaultID: canonical, objectID: itemID, body: itemBody},
		{name: "matching header", vaultID: canonical, objectID: headerID, body: headerBody},
		{name: "item from another vault", vaultID: strings.Repeat("cd", 16), objectID: itemID, body: itemBody, wantErr: true},
		{name: "header from another vault", vaultID: strings.Repeat("cd", 16), objectID: headerID, body: headerBody, wantErr: true},
		{name: "uppercase is not canonical", vaultID: strings.ToUpper(canonical), objectID: itemID, body: itemBody, wantErr: true},
		{name: "UUID text is not a vault id", vaultID: recordchain.FormatUUID(vaultID), objectID: itemID, body: itemBody, wantErr: true},
		{name: "raw header id is not a vault id", vaultID: string(vaultID), objectID: headerID, body: headerBody, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			err := validateObject(tt.vaultID, tt.objectID, tt.body)
			if tt.wantErr && (!errors.Is(err, ErrVaultIDMismatch) || !errors.Is(err, ErrInvalidObject)) {
				t.Fatalf("validation = %v, want vault id mismatch", err)
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("validation = %v", err)
			}
		})
	}
}

func testHostedHeader(t *testing.T, vaultID, compartmentID []byte) (string, []byte) {
	t.Helper()
	header := &recordchain.Header{
		Format: recordchain.HeaderFormat, Version: recordchain.HeaderVersion,
		VaultID: vaultID, CompartmentID: compartmentID, PolicyGeneration: 1,
		OwnerWrap: recordchain.PrivateOwnerWrap{
			Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.LadderCiphertextSize),
		},
		Content: recordchain.Content{
			Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.ItemBucket+recordchain.ItemTagSize),
		},
		Audit: []recordchain.HeaderEvent{{Type: recordchain.PrivateEventCreated, PolicyGeneration: 1}},
	}
	headerBody, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	return "compartment." + recordchain.FormatUUID(compartmentID), headerBody
}

type vaultBindingStore interface {
	PutObjectContext(context.Context, string, string, string, string, []byte, uint64, bool) (WriteResult, error)
	CommitObjects(context.Context, string, string, string, []CommitEntry) ([]WriteResult, error)
	GetObjectContext(context.Context, string, string, string) (Object, error)
	CancelOwnerReplacementContext(context.Context, string, string, string, []byte) error
	GetVaultContext(context.Context, string, string) (VaultInfo, []ObjectInfo, error)
	ListObjectVersionsContext(context.Context, string, string, string, int, int) ([]ObjectVersionInfo, int64, error)
}

func testCorruptRootSignature(t *testing.T, body []byte) []byte {
	t.Helper()
	return testfixture.CorruptRootSignature(t, body)
}

func testCorruptRootContent(t *testing.T, body []byte) []byte {
	t.Helper()
	return testfixture.CorruptRootContent(t, body)
}

func testRootRecoveryMismatch(t *testing.T, body []byte) []byte {
	t.Helper()
	return testfixture.RootRecoveryMismatch(t, body)
}

type rootAuthenticationStore interface {
	vaultBindingStore
	atomicVaultCreator
}

func checkRootPublicAuthentication(t *testing.T, store rootAuthenticationStore) {
	t.Helper()
	owner, err := fscrypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	unlocked, err := vault.Create(vault.CreateParams{Owner: owner, Now: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Close()
	if err := unlocked.MigrateToV2(owner, 2); err != nil {
		t.Fatal(err)
	}
	if err := unlocked.MigrateToV3(owner, 3); err != nil {
		t.Fatal(err)
	}
	good, err := unlocked.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	vaultID := hex.EncodeToString(unlocked.Vault.VaultID)
	ctx := context.Background()
	badSignature := testCorruptRootSignature(t, good)
	if _, err := store.CreateVaultAtomic(ctx, "owner", "auth-create", vaultID, false,
		[]CommitEntry{{ObjectID: "root", Body: badSignature}}); !errors.Is(err, ErrUnauthorizedSigner) {
		t.Fatalf("invalid signature creation = %v", err)
	}
	if _, err := store.CreateVaultAtomic(ctx, "owner", "auth-create", vaultID, false,
		[]CommitEntry{{ObjectID: "root", Body: good}}); err != nil {
		t.Fatalf("valid creation reusing key = %v", err)
	}
	before, _, err := store.GetVaultContext(ctx, "owner", vaultID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name string
		body []byte
		want error
	}{
		{"signature", badSignature, ErrUnauthorizedSigner},
		{"content", testCorruptRootContent(t, good), ErrBodyHashMismatch},
		{"recovery", testRootRecoveryMismatch(t, good), ErrInvalidObject},
		{"owner", testChangedRootOwner(t, good, true), ErrInvalidObject},
	} {
		if _, err := store.PutObjectContext(ctx, "owner", "auth-put-"+tc.name, vaultID, "root", tc.body, 1, false); !errors.Is(err, tc.want) {
			t.Errorf("%s put = %v, want %v", tc.name, err, tc.want)
		}
		if _, err := store.CommitObjects(ctx, "owner", "auth-commit-"+tc.name, vaultID,
			[]CommitEntry{{ObjectID: "root", Body: tc.body, ExpectedVersion: 1}}); !errors.Is(err, tc.want) {
			t.Errorf("%s commit = %v, want %v", tc.name, err, tc.want)
		}
	}
	root, err := store.GetObjectContext(ctx, "owner", vaultID, "root")
	if err != nil || root.Version != 1 || !bytes.Equal(root.Body, good) {
		t.Fatalf("root after invalid writes: version %d, %v", root.Version, err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", vaultID, "root", 0, 20)
	if err != nil || len(versions) != 1 {
		t.Fatalf("versions after invalid writes = %d, %v", len(versions), err)
	}
	after, _, err := store.GetVaultContext(ctx, "owner", vaultID)
	if err != nil || after.StorageBytes != before.StorageBytes {
		t.Fatalf("quota after invalid writes = %d, %v", after.StorageBytes, err)
	}
	if result, err := store.PutObjectContext(ctx, "owner", "auth-put-signature", vaultID, "root", good, 1, false); err != nil || result.Version != 2 {
		t.Fatalf("valid put reusing key = %+v, %v", result, err)
	}
	if result, err := store.CommitObjects(ctx, "owner", "auth-commit-signature", vaultID,
		[]CommitEntry{{ObjectID: "root", Body: good, ExpectedVersion: 2}}); err != nil || len(result) != 1 || result[0].Version != 3 {
		t.Fatalf("valid commit reusing key = %+v, %v", result, err)
	}
}

func TestMemoryOwnerReplacementHoldCancel(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	now := time.Unix(2_000_000_000, 0)
	store.SetNow(func() time.Time { return now })
	request := []byte("pending-owner-replacement")
	if err := store.HoldOwnerReplacement(testCommitVaultID, "owner", request, now); err != nil {
		t.Fatal(err)
	}
	if err := store.HoldOwnerReplacement(testCommitVaultID, "owner", request, now); err == nil {
		t.Fatal("second hold succeeded")
	}
	if err := store.CancelOwnerReplacement(testCommitVaultID, "owner", false); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("invalid cancel = %v", err)
	}
	if err := store.CancelOwnerReplacement(testCommitVaultID, "owner", true); err != nil {
		t.Fatalf("valid cancel = %v", err)
	}
	if err := store.CancelOwnerReplacement(testCommitVaultID, "owner", true); err == nil {
		t.Fatal("second cancel succeeded")
	}
}

func TestMemoryOwnerReplacementExpiryAndRollback(t *testing.T) {
	t.Parallel()

	t.Run("expired hold is not cancellable", func(t *testing.T) {
		t.Parallel()
		store := NewStore()
		store.CreateVault(testCommitVaultID, "owner")
		base := time.Unix(2_000_000_000, 0)
		store.SetNow(func() time.Time { return base })
		if _, err := store.PutObjectContext(context.Background(), "owner", "expired-root", testCommitVaultID, "root", testCreationRoot(t, testCommitVaultID), 0, true); err != nil {
			t.Fatal(err)
		}
		request := []byte(`{"replacement":true}`)
		if err := store.HoldOwnerReplacement(testCommitVaultID, "owner", request, base); err != nil {
			t.Fatal(err)
		}
		store.SetNow(func() time.Time { return base.Add(24 * time.Hour) })
		hash := sha256.Sum256(request)
		if err := store.CancelOwnerReplacementContext(context.Background(), "owner", testCommitVaultID, fmt.Sprintf("%x", hash), make([]byte, recordchain.ItemSignatureSize)); !errors.Is(err, ErrNotFound) {
			t.Fatalf("expired cancel = %v", err)
		}
	})

	t.Run("failed cancellation keeps the hold", func(t *testing.T) {
		t.Parallel()
		store := NewStore()
		store.CreateVault(testCommitVaultID, "owner")
		base := time.Unix(2_000_000_000, 0)
		store.SetNow(func() time.Time { return base })
		request := []byte(`{"replacement":true}`)
		if err := store.HoldOwnerReplacement(testCommitVaultID, "owner", request, base); err != nil {
			t.Fatal(err)
		}
		if err := store.CancelOwnerReplacementContext(context.Background(), "owner", testCommitVaultID, strings.Repeat("0", 64), make([]byte, recordchain.ItemSignatureSize)); !errors.Is(err, ErrInvalidObject) {
			t.Fatalf("wrong hash cancel = %v", err)
		}
		if len(store.vaults[testCommitVaultID].PendingReplacement) == 0 {
			t.Fatal("wrong hash cancellation cleared the hold")
		}
	})
}

func TestMemoryRootPublicAuthentication(t *testing.T) {
	t.Parallel()
	checkRootPublicAuthentication(t, NewStore())
}

func testAppendRootEvent(t *testing.T, body []byte, eventType string) []byte {
	t.Helper()
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		t.Fatal(err)
	}
	var audit []recordchain.Event
	if err := json.Unmarshal(root["audit"], &audit); err != nil || len(audit) == 0 {
		t.Fatalf("audit fixture: %v", err)
	}
	var idBytes enc.Bytes
	if err := json.Unmarshal(root["vault_id"], &idBytes); err != nil || len(idBytes) != len(enc.VaultID{}) {
		t.Fatalf("vault ID fixture: %v", err)
	}
	var id enc.VaultID
	copy(id[:], idBytes)
	prev := audit[len(audit)-1].Hash(id)
	event := recordchain.Event{
		Seq: uint64(len(audit)), Type: eventType, Prev: prev[:],
		ContentSHA256: bytes.Clone(audit[len(audit)-1].ContentSHA256),
	}
	if eventType == recordchain.EventOwnerReplaced {
		event.Payload = enc.Enc(testfixture.SigningPublic(),
			make([]byte, recordchain.RootKEMPublicSize), make([]byte, recordchain.HashSize))
	}
	testfixture.SignRootEvent(t, id, &event)
	audit = append(audit, event)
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

func testChangedRootOwner(t *testing.T, body []byte, signing bool) []byte {
	t.Helper()
	var root map[string]json.RawMessage
	if err := json.Unmarshal(body, &root); err != nil {
		t.Fatal(err)
	}
	var owner recordchain.RootOwner
	if err := json.Unmarshal(root["owner"], &owner); err != nil {
		t.Fatal(err)
	}
	if signing {
		owner.SigPublic[0] ^= 1
	} else {
		owner.KEMPublic[0] ^= 1
	}
	var err error
	root["owner"], err = json.Marshal(owner)
	if err != nil {
		t.Fatal(err)
	}
	result, err := json.Marshal(root)
	if err != nil {
		t.Fatal(err)
	}
	return result
}

func checkRootWriteTransitions(t *testing.T, store vaultBindingStore) {
	t.Helper()
	ctx := context.Background()
	base := testCreationRoot(t, testCommitVaultID)
	historical := testAppendRootEvent(t, base, recordchain.EventOwnerReplaced)
	if _, err := store.PutObjectContext(ctx, "owner", "import", testCommitVaultID, "root", historical, 0, true); err != nil {
		t.Fatalf("import historical replacement: %v", err)
	}
	updated := testAppendRootEvent(t, historical, recordchain.EventContentUpdated)
	first, err := store.PutObjectContext(ctx, "owner", "advance", testCommitVaultID, "root", updated, 1, false)
	if err != nil || first.Version != 2 {
		t.Fatalf("extend historical chain = %+v, %v", first, err)
	}
	forkBase := testfixture.ForkRoot(t, base)
	fork := testAppendRootEvent(t, testAppendRootEvent(t, forkBase, recordchain.EventOwnerReplaced), recordchain.EventContentUpdated)
	replacement := testAppendRootEvent(t, updated, recordchain.EventOwnerReplaced)
	changedOwner := testChangedRootOwner(t, updated, true)
	var changedFields map[string]json.RawMessage
	if err := json.Unmarshal(changedOwner, &changedFields); err != nil {
		t.Fatal(err)
	}
	alias := append(bytes.Clone(updated[:len(updated)-1]), []byte(`,"Owner":`)...)
	alias = append(alias, changedFields["owner"]...)
	alias = append(alias, '}')
	before, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObjectContext(ctx, "owner", "stale", testCommitVaultID, "root", replacement, 1, false); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale replacement = %v, want version conflict", err)
	}
	for _, tc := range []struct {
		name string
		body []byte
		want error
	}{
		{"rollback", historical, ErrChainNotExtension},
		{"fork", fork, ErrChainNotExtension},
		{"changed signing key without event", testChangedRootOwner(t, updated, true), ErrInvalidObject},
		{"changed KEM key without event", testChangedRootOwner(t, updated, false), ErrInvalidObject},
		{"case-aliased owner", alias, ErrInvalidObject},
	} {
		if _, err := store.PutObjectContext(ctx, "owner", tc.name, testCommitVaultID, "root", tc.body, 2, false); !errors.Is(err, tc.want) {
			t.Fatalf("%s = %v, want %v", tc.name, err, tc.want)
		}
	}
	var heldSHA256 string
	if _, err := store.PutObjectContext(ctx, "owner", "new replacement", testCommitVaultID, "root", replacement, 2, false); err == nil {
		t.Fatal("new replacement was not held")
	} else {
		var pending *OwnerReplacementPendingError
		if !errors.As(err, &pending) || pending.PendingSHA256 == "" {
			t.Fatalf("new replacement = %v", err)
		}
		heldSHA256 = pending.PendingSHA256
	}
	itemID, item := testCommitItem(t, 12)
	entries := []CommitEntry{
		{ObjectID: itemID, Body: item},
		{ObjectID: "root", ExpectedVersion: 2, Body: replacement},
	}
	if _, err := store.CommitObjects(ctx, "owner", "batch", testCommitVaultID, entries); !errors.Is(err, ErrReplacementPending) {
		t.Errorf("replacement commit = %v", err)
	}
	id, err := hex.DecodeString(testCommitVaultID)
	if err != nil {
		t.Fatal(err)
	}
	var vaultID enc.VaultID
	copy(vaultID[:], id)
	pendingHash, err := hex.DecodeString(heldSHA256)
	if err != nil {
		t.Fatal(err)
	}
	signature := testfixture.SignCancel(t, vaultID, pendingHash)
	if err := store.CancelOwnerReplacementContext(ctx, "owner", testCommitVaultID, heldSHA256, signature); err != nil {
		t.Fatalf("cancel held replacement = %v", err)
	}
	root, err := store.GetObjectContext(ctx, "owner", testCommitVaultID, "root")
	if err != nil || root.Version != 2 || !bytes.Equal(root.Body, updated) {
		t.Fatalf("root after rejected writes: version %d, %v", root.Version, err)
	}
	if _, err := store.GetObjectContext(ctx, "owner", testCommitVaultID, itemID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("item after rejected commit = %v", err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 2 {
		t.Fatalf("root versions after rejection = %+v, %v", versions, err)
	}
	after, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
	if err != nil || after.StorageBytes != before.StorageBytes {
		t.Fatalf("storage after rejection = %d, %v", after.StorageBytes, err)
	}
	entries[1].Body = testAppendRootEvent(t, updated, recordchain.EventContentUpdated)
	results, err := store.CommitObjects(ctx, "owner", "batch-after-cancel", testCommitVaultID, entries)
	if err != nil || len(results) != 2 || results[1].Version != 3 {
		t.Fatalf("reuse rejected key = %+v, %v", results, err)
	}
	next := testAppendRootEvent(t, entries[1].Body, recordchain.EventContentUpdated)
	if result, err := store.PutObjectContext(ctx, "owner", "post-cancel-put", testCommitVaultID, "root", next, 3, false); err != nil || result.Version != 4 {
		t.Fatalf("reuse rejected PUT key = %+v, %v", result, err)
	}
	if replay, err := store.PutObjectContext(ctx, "owner", "advance", testCommitVaultID, "root", updated, 1, false); err != nil || replay != first {
		t.Fatalf("replay after later update = %+v, %v", replay, err)
	}
	if replay, err := store.CommitObjects(ctx, "owner", "batch-after-cancel", testCommitVaultID, entries); err != nil || len(replay) != 2 || replay[0] != results[0] || replay[1] != results[1] {
		t.Fatalf("commit replay after later update = %+v, %v", replay, err)
	}
	normal := testAppendRootEvent(t, next, recordchain.EventContentUpdated)
	replacement = testAppendRootEvent(t, next, recordchain.EventOwnerReplaced)
	type concurrentResult struct {
		replacement bool
		err         error
	}
	start := make(chan struct{})
	completed := make(chan concurrentResult, 2)
	go func() {
		<-start
		_, err := store.PutObjectContext(ctx, "owner", "racing-replacement", testCommitVaultID, "root", replacement, 4, false)
		completed <- concurrentResult{replacement: true, err: err}
	}()
	go func() {
		<-start
		_, err := store.CommitObjects(ctx, "owner", "racing-update", testCommitVaultID,
			[]CommitEntry{{ObjectID: "root", Body: normal, ExpectedVersion: 4}})
		completed <- concurrentResult{err: err}
	}()
	close(start)
	for range 2 {
		result := <-completed
		if result.replacement {
			var pending *OwnerReplacementPendingError
			if !errors.As(result.err, &pending) && !errors.Is(result.err, ErrReplacementPending) && !errors.Is(result.err, ErrVersionConflict) {
				t.Errorf("racing replacement = %v", result.err)
			}
		}
		if !result.replacement && result.err != nil {
			if !errors.Is(result.err, ErrReplacementPending) {
				t.Errorf("racing normal update = %v", result.err)
			}
		}
	}
	root, err = store.GetObjectContext(ctx, "owner", testCommitVaultID, "root")
	if err != nil {
		t.Fatalf("root after racing writes: %+v, %v", root, err)
	}
}

func TestMemoryRootWriteTransitions(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	checkRootWriteTransitions(t, store)
}

func checkCorruptStoredRoot(t *testing.T, store vaultBindingStore, corrupt func([]byte)) {
	t.Helper()
	ctx := context.Background()
	good := testCreationRoot(t, testCommitVaultID)
	if _, err := store.PutObjectContext(ctx, "owner", "initial", testCommitVaultID, "root", good, 0, true); err != nil {
		t.Fatal(err)
	}
	before, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
	if err != nil {
		t.Fatal(err)
	}
	corrupt(good)
	if _, err := store.PutObjectContext(ctx, "owner", "update", testCommitVaultID, "root", good, 1, false); !errors.Is(err, ErrStorage) {
		t.Fatalf("write with corrupt stored root = %v, want storage error", err)
	}
	after, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
	if err != nil || after.StorageBytes != before.StorageBytes {
		t.Fatalf("storage after corrupt root = %d, %v", after.StorageBytes, err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 1 {
		t.Fatalf("versions after corrupt root = %d, %v", len(versions), err)
	}
}

func TestMemoryCorruptStoredRoot(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body func(*testing.T, []byte) []byte
	}{
		{"invalid JSON", func(_ *testing.T, _ []byte) []byte { return []byte(`invalid`) }},
		{"invalid signature", testCorruptRootSignature},
		{"invalid content hash", testCorruptRootContent},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := NewStore()
			store.CreateVault(testCommitVaultID, "owner")
			checkCorruptStoredRoot(t, store, func(good []byte) {
				store.objects[objectKey(testCommitVaultID, "root")].Body = tc.body(t, good)
			})
		})
	}
}

func checkRootWriteBinding(t *testing.T, store vaultBindingStore) {
	t.Helper()
	ctx := context.Background()
	good := testCreationRoot(t, testCommitVaultID)
	wrong := testCreationRoot(t, "ffffffffffffffffffffffffffffffff")
	unsupported := bytes.Replace(good, []byte(`"version":3`), []byte(`"version":4`), 1)
	negativeTime := bytes.Replace(good, []byte(`"created":0`), []byte(`"created":-1`), 1)
	if _, err := store.PutObjectContext(ctx, "owner", "root", testCommitVaultID, "root", good, 0, true); err != nil {
		t.Fatal(err)
	}
	before, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		key  string
		body []byte
		want error
	}{
		{"wrong", wrong, ErrVaultIDMismatch},
		{"missing", []byte(`{"v":1}`), ErrInvalidObject},
		{"duplicate", []byte(`{"vault_id":"AAAAAAAAAAAAAAAAAAAAAA","vault_id":"AAAAAAAAAAAAAAAAAAAAAA"}`), ErrInvalidObject},
		{"unsupported", unsupported, ErrUnsupportedVersion},
		{"negative-time", negativeTime, ErrInvalidObject},
		{"owner", invalidRootOwner(good), ErrInvalidObject},
		{"recovery", invalidRootRecovery(good), ErrInvalidObject},
		{"content", invalidRootContent(good), ErrInvalidObject},
		{"audit", invalidRootAudit(good), ErrInvalidObject},
		{"audit-payload", invalidRootAuditPayload(good), ErrInvalidObject},
		{"audit-link", invalidRootAuditLink(good), ErrInvalidObject},
	} {
		if _, err := store.PutObjectContext(ctx, "owner", tc.key, testCommitVaultID, "root", tc.body, 1, false); !errors.Is(err, tc.want) {
			t.Errorf("%s put = %v, want %v", tc.key, err, tc.want)
		}
	}
	itemID, item := testCommitItem(t, 12)
	entries := []CommitEntry{{ObjectID: itemID, Body: item}, {ObjectID: "root", ExpectedVersion: 1, Body: wrong}}
	if _, err := store.CommitObjects(ctx, "owner", "commit-root", testCommitVaultID, entries); !errors.Is(err, ErrVaultIDMismatch) {
		t.Errorf("mismatched commit = %v", err)
	}
	entries[1].Body = unsupported
	if _, err := store.CommitObjects(ctx, "owner", "commit-version", testCommitVaultID, entries); !errors.Is(err, ErrUnsupportedVersion) {
		t.Errorf("unsupported commit = %v", err)
	}
	for _, invalid := range []struct {
		key  string
		body []byte
		want error
	}{
		{"commit-owner", invalidRootOwner(good), ErrInvalidObject},
		{"commit-recovery", invalidRootRecovery(good), ErrInvalidObject},
		{"commit-content", invalidRootContent(good), ErrInvalidObject},
		{"commit-audit", invalidRootAudit(good), ErrInvalidObject},
		{"commit-payload", invalidRootAuditPayload(good), ErrInvalidObject},
		{"commit-link", invalidRootAuditLink(good), ErrInvalidObject},
		{"commit-signature", testCorruptRootSignature(t, good), ErrUnauthorizedSigner},
		{"commit-content-hash", testCorruptRootContent(t, good), ErrBodyHashMismatch},
		{"commit-policy-mismatch", testRootRecoveryMismatch(t, good), ErrInvalidObject},
	} {
		entries[1].Body = invalid.body
		if _, err := store.CommitObjects(ctx, "owner", invalid.key, testCommitVaultID, entries); !errors.Is(err, invalid.want) {
			t.Errorf("%s = %v, want %v", invalid.key, err, invalid.want)
		}
	}
	root, err := store.GetObjectContext(ctx, "owner", testCommitVaultID, "root")
	if err != nil || root.Version != 1 || !bytes.Equal(root.Body, good) {
		t.Fatalf("root after rejected writes = %+v, %v", root, err)
	}
	if _, err := store.GetObjectContext(ctx, "owner", testCommitVaultID, itemID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("item after rejected commit = %v", err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 1 {
		t.Fatalf("versions after rejected writes = %+v, %v", versions, err)
	}
	after, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
	if err != nil || before.StorageBytes != after.StorageBytes {
		t.Fatalf("storage after rejected writes = %d, want %d, %v", after.StorageBytes, before.StorageBytes, err)
	}
	entries[1].Body = good
	if _, err := store.CommitObjects(ctx, "owner", "commit-root", testCommitVaultID, entries); err != nil {
		t.Fatalf("valid commit reusing rejected key = %v", err)
	}
	if _, err := store.PutObjectContext(ctx, "owner", "wrong", testCommitVaultID, "root", good, 2, false); err != nil {
		t.Fatalf("valid put reusing rejected key = %v", err)
	}
	if _, err := store.CommitObjects(ctx, "owner", "commit-version", testCommitVaultID,
		[]CommitEntry{{ObjectID: "root", Body: good, ExpectedVersion: 3}}); err != nil {
		t.Fatalf("valid commit reusing rejected version key = %v", err)
	}
	version := uint64(4)
	for _, key := range []string{"commit-owner", "commit-recovery", "commit-content", "commit-audit", "commit-payload", "commit-link"} {
		if _, err := store.CommitObjects(ctx, "owner", key, testCommitVaultID,
			[]CommitEntry{{ObjectID: "root", Body: good, ExpectedVersion: version}}); err != nil {
			t.Fatalf("valid commit reusing %s = %v", key, err)
		}
		version++
	}
	for _, key := range []string{"audit", "content", "audit-payload", "audit-link"} {
		if _, err := store.PutObjectContext(ctx, "owner", key, testCommitVaultID, "root", good, version, false); err != nil {
			t.Fatalf("valid put reusing %s key = %v", key, err)
		}
		version++
	}
}

func TestMemoryRootWriteBinding(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	checkRootWriteBinding(t, store)
}

func TestMemoryRootWriteReplayRevalidatesID(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	good := testCreationRoot(t, testCommitVaultID)
	for _, tt := range []struct {
		name string
		body []byte
		want error
	}{
		{"mismatch", testCreationRoot(t, "ffffffffffffffffffffffffffffffff"), ErrVaultIDMismatch},
		{"unsupported", bytes.Replace(good, []byte(`"version":3`), []byte(`"version":4`), 1), ErrUnsupportedVersion},
		{"owner", invalidRootOwner(good), ErrInvalidObject},
		{"recovery", invalidRootRecovery(good), ErrInvalidObject},
		{"content", invalidRootContent(good), ErrInvalidObject},
		{"audit", invalidRootAudit(good), ErrInvalidObject},
		{"audit-payload", invalidRootAuditPayload(good), ErrInvalidObject},
		{"audit-link", invalidRootAuditLink(good), ErrInvalidObject},
		{"signature", testCorruptRootSignature(t, good), ErrUnauthorizedSigner},
		{"content-hash", testCorruptRootContent(t, good), ErrBodyHashMismatch},
		{"policy-mismatch", testRootRecoveryMismatch(t, good), ErrInvalidObject},
	} {
		result := WriteResult{Version: 1, BodySHA256: sha256.Sum256(tt.body)}
		putKey, commitKey := "put-"+tt.name, "commit-"+tt.name
		store.idempotency["owner/"+putKey] = idempotencyRecord{
			requestHash: requestHash("owner", testCommitVaultID, "root", tt.body, 0, true),
			result:      result,
			expires:     time.Now().Add(time.Hour),
		}
		entries := []CommitEntry{{ObjectID: "root", Body: tt.body}}
		hash, err := commitRequestHash(testCommitVaultID, entries)
		if err != nil {
			t.Fatal(err)
		}
		store.idempotency["owner/"+commitKey] = idempotencyRecord{
			requestHash: hash, commit: true, results: []WriteResult{result}, expires: time.Now().Add(time.Hour),
		}
		if _, err := store.PutObject("owner", putKey, testCommitVaultID, "root", tt.body, 0, true); !errors.Is(err, tt.want) {
			t.Fatalf("%s put replay = %v", tt.name, err)
		}
		if _, err := store.CommitObjects(context.Background(), "owner", commitKey, testCommitVaultID, entries); !errors.Is(err, tt.want) {
			t.Fatalf("%s commit replay = %v", tt.name, err)
		}
	}
}

func testItemFromDifferentVault(t *testing.T, itemByte byte) (string, []byte, []byte) {
	t.Helper()
	itemID, body := testCommitItem(t, itemByte)
	var event recordchain.ItemEvent
	if err := json.Unmarshal(body, &event); err != nil {
		t.Fatal(err)
	}
	event.VaultID[0] ^= 1
	mismatched, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return itemID, body, mismatched
}

func assertVaultBindingRollback(t *testing.T, store vaultBindingStore) {
	t.Helper()
	ctx := context.Background()
	itemID, valid, mismatched := testItemFromDifferentVault(t, 1)
	if _, err := store.PutObjectContext(ctx, "owner", "put", testCommitVaultID, itemID, mismatched, 0, true); !errors.Is(err, ErrVaultIDMismatch) {
		t.Fatalf("mismatched put = %v", err)
	}
	if _, err := store.PutObjectContext(ctx, "owner", "put", testCommitVaultID, itemID, valid, 0, true); err != nil {
		t.Fatalf("valid put using rejected key = %v", err)
	}
	initial := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
	if _, err := store.PutObjectContext(ctx, "owner", "root", testCommitVaultID, "root", initial, 0, true); err != nil {
		t.Fatal(err)
	}
	before, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
	if err != nil {
		t.Fatal(err)
	}
	nextID, nextBody, wrongBody := testItemFromDifferentVault(t, 2)
	entries := []CommitEntry{
		{ObjectID: "root", ExpectedVersion: 1, Body: []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))},
		{ObjectID: nextID, Body: wrongBody},
	}
	if _, err := store.CommitObjects(ctx, "owner", "commit", testCommitVaultID, entries); !errors.Is(err, ErrVaultIDMismatch) {
		t.Fatalf("mismatched commit = %v", err)
	}
	root, err := store.GetObjectContext(ctx, "owner", testCommitVaultID, "root")
	if err != nil || root.Version != 1 || !bytes.Equal(root.Body, initial) {
		t.Fatalf("root after rejected commit = %+v, %v", root, err)
	}
	if _, err := store.GetObjectContext(ctx, "owner", testCommitVaultID, nextID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("item after rejected commit = %v", err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 1 {
		t.Fatalf("versions after rejected commit = %+v, %v", versions, err)
	}
	after, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
	if err != nil || after.StorageBytes != before.StorageBytes {
		t.Fatalf("storage after rejected commit = %d, want %d, %v", after.StorageBytes, before.StorageBytes, err)
	}
	entries[1].Body = nextBody
	if _, err := store.CommitObjects(ctx, "owner", "commit", testCommitVaultID, entries); err != nil {
		t.Fatalf("valid commit using rejected key = %v", err)
	}
	compartmentID := bytes.Repeat([]byte{2}, 16)
	compartmentID[6], compartmentID[8] = 0x42, 0x82
	headerID, validHeader := testHostedHeader(t, bytes.Repeat([]byte{3}, 16), compartmentID)
	_, wrongHeader := testHostedHeader(t, bytes.Repeat([]byte{4}, 16), compartmentID)
	if _, err := store.PutObjectContext(ctx, "owner", "header", testCommitVaultID, headerID, wrongHeader, 0, true); !errors.Is(err, ErrVaultIDMismatch) {
		t.Fatalf("mismatched header = %v", err)
	}
	if _, err := store.GetObjectContext(ctx, "owner", testCommitVaultID, headerID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("header after rejected put = %v", err)
	}
	if _, err := store.PutObjectContext(ctx, "owner", "header", testCommitVaultID, headerID, validHeader, 0, true); err != nil {
		t.Fatalf("valid header using rejected key = %v", err)
	}
}

func TestMemoryVaultBindingRollback(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	assertVaultBindingRollback(t, store)
}

func TestMemoryRejectsPreviouslyStoredMismatchedReplay(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	itemID, _, wrongBody := testItemFromDifferentVault(t, 1)
	result := WriteResult{Version: 1, BodySHA256: sha256.Sum256(wrongBody)}
	store.idempotency["owner/put"] = idempotencyRecord{
		requestHash: requestHash("owner", testCommitVaultID, itemID, wrongBody, 0, true),
		result:      result,
		expires:     time.Now().Add(time.Hour),
	}
	if _, err := store.PutObject("owner", "put", testCommitVaultID, itemID, wrongBody, 0, true); !errors.Is(err, ErrVaultIDMismatch) {
		t.Fatalf("mismatched put replay = %v", err)
	}
	entries := []CommitEntry{{ObjectID: itemID, Body: wrongBody}}
	hash, err := commitRequestHash(testCommitVaultID, entries)
	if err != nil {
		t.Fatal(err)
	}
	store.idempotency["owner/commit"] = idempotencyRecord{
		requestHash: hash, commit: true, results: []WriteResult{result}, expires: time.Now().Add(time.Hour),
	}
	if _, err := store.CommitObjects(context.Background(), "owner", "commit", testCommitVaultID, entries); !errors.Is(err, ErrVaultIDMismatch) {
		t.Fatalf("mismatched commit replay = %v", err)
	}
}

func TestR12ItemAndCompartmentLimits(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")

	if err := validateHeaderLimits(&recordchain.Header{Audit: make([]recordchain.HeaderEvent, 257)}); !errors.Is(err, ErrChainTooLong) {
		t.Fatalf("header chain limit = %v", err)
	}

	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	objectID, _ := testCommitItem(t, 2)
	oversize := make([]byte, 3<<20+1)
	if _, err := store.PutObject("owner", "oversize", "01010101010101010101010101010101", objectID, oversize, 0, true); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversize item = %v", err)
	}

	for i := 0; i < 10000; i++ {
		id := fmt.Sprintf("item.%s.%032x", compartmentID, i)
		store.objects[objectKey(testCommitVaultID, id)] = &Object{Version: 1}
	}
	store.CreateVault(testCommitVaultID, "owner")
	next, body := testCommitItem(t, 0xff)
	if _, err := store.PutObject("owner", "limit", testCommitVaultID, next, body, 0, true); !errors.Is(err, ErrLimitReached) {
		t.Fatalf("item limit = %v", err)
	}
}

func testTombstoneSuccessor(t *testing.T, body []byte) []byte {
	t.Helper()
	event, err := recordchain.ParseItemEvent(body)
	if err != nil {
		t.Fatal(err)
	}
	head := event.Head()
	event.Seq = 2
	event.Prev = head.Hash[:]
	event.Kind = recordchain.KindTombstone
	event.Nonce, event.Ciphertext = nil, nil
	hash := recordchain.ItemBodyHash(nil, nil)
	event.BodySHA256 = hash[:]
	tombstone, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return tombstone
}

func seedMemoryItemLimit(t *testing.T) *Store {
	t.Helper()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	itemID, body := testCommitItem(t, 0xfd)
	if _, err := store.PutObject("owner", "seed-item", testCommitVaultID, itemID, body, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject("owner", "seed-tombstone", testCommitVaultID, itemID, testTombstoneSuccessor(t, body), 1, false); err != nil {
		t.Fatal(err)
	}
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	for i := 1; i <= 9998; i++ {
		id := fmt.Sprintf("item.%s.%032x", compartment, i)
		store.objects[objectKey(testCommitVaultID, id)] = &Object{Version: 1, Deleted: i == 1}
	}
	store.objects[objectKey(testCommitVaultID, "item.other-compartment.other-item")] = &Object{Version: 1}
	store.objects[objectKey("other-vault", "item."+compartment+".other-item")] = &Object{Version: 1}
	return store
}

func TestMemoryItemLimitBoundaryAndIsolation(t *testing.T) {
	t.Parallel()

	store := seedMemoryItemLimit(t)
	itemID, body := testCommitItem(t, 0xfe)
	created, err := store.PutObject("owner", "at-limit", testCommitVaultID, itemID, body, 0, true)
	if err != nil {
		t.Fatalf("10,000th item = %v", err)
	}
	replayed, err := store.PutObject("owner", "at-limit", testCommitVaultID, itemID, body, 0, true)
	if err != nil || replayed != created {
		t.Fatalf("replay at limit = %+v, %v", replayed, err)
	}
	before := store.vaults[testCommitVaultID].StorageBytes
	if _, err := store.PutObject("owner", "duplicate", testCommitVaultID, itemID, body, 0, true); !errors.Is(err, ErrVersionConflict) {
		t.Errorf("duplicate at limit = %v, want version conflict", err)
	}
	overID, overBody := testCommitItem(t, 0xff)
	if _, err := store.PutObject("owner", "over-limit", testCommitVaultID, overID, overBody, 0, true); !errors.Is(err, ErrLimitReached) {
		t.Errorf("10,001st item = %v, want limit reached", err)
	}
	if _, err := store.PutObject("owner", "invalid-at-limit", testCommitVaultID, overID, []byte(`{}`), 0, true); !errors.Is(err, ErrInvalidObject) {
		t.Errorf("invalid item at limit = %v, want invalid object", err)
	}
	if _, exists := store.objects[objectKey(testCommitVaultID, overID)]; exists {
		t.Error("rejected item was stored")
	}
	if _, exists := store.idempotency["owner/duplicate"]; exists {
		t.Error("duplicate stored an idempotency record")
	}
	if _, exists := store.idempotency["owner/over-limit"]; exists {
		t.Error("over-limit create stored an idempotency record")
	}
	if got := store.vaults[testCommitVaultID].StorageBytes; got != before {
		t.Errorf("storage after rejected creates = %d, want %d", got, before)
	}
	if got := len(store.versions[objectKey(testCommitVaultID, itemID)]); got != 1 {
		t.Errorf("versions after rejected duplicate = %d, want 1", got)
	}
	if _, err := store.PutObject("owner", "update-at-limit", testCommitVaultID, itemID, testTombstoneSuccessor(t, body), 1, false); err != nil {
		t.Fatalf("update at item limit = %v", err)
	}
	if _, err := store.PutObject("owner", "over-limit", testCommitVaultID, "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`)), 0, true); err != nil {
		t.Fatalf("reuse rejected key = %v", err)
	}
}

func TestMemoryItemLimitCommitRollsBack(t *testing.T) {
	t.Parallel()

	store := seedMemoryItemLimit(t)
	initial := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
	if _, err := store.PutObject("owner", "root", testCommitVaultID, "root", initial, 0, true); err != nil {
		t.Fatal(err)
	}
	before := store.vaults[testCommitVaultID].StorageBytes
	id1, body1 := testCommitItem(t, 0xfe)
	id2, body2 := testCommitItem(t, 0xff)
	entries := []CommitEntry{
		{ObjectID: "root", Body: []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`)), ExpectedVersion: 1},
		{ObjectID: id1, Body: body1},
		{ObjectID: id2, Body: body2},
	}
	if _, err := store.CommitObjects(context.Background(), "owner", "batch-over-limit", testCommitVaultID, entries); !errors.Is(err, ErrLimitReached) {
		t.Fatalf("over-limit batch = %v", err)
	}
	root, err := store.GetObject("owner", testCommitVaultID, "root")
	if err != nil || root.Version != 1 || !bytes.Equal(root.Body, initial) || len(store.versions[objectKey(testCommitVaultID, "root")]) != 1 {
		t.Fatalf("root after rejected batch = %+v, %v", root, err)
	}
	for _, id := range []string{id1, id2} {
		if _, ok := store.objects[objectKey(testCommitVaultID, id)]; ok || len(store.versions[objectKey(testCommitVaultID, id)]) != 0 {
			t.Errorf("rejected batch stored item %s", id)
		}
	}
	if _, ok := store.idempotency["owner/batch-over-limit"]; ok || store.vaults[testCommitVaultID].StorageBytes != before {
		t.Fatal("rejected batch changed idempotency or quota")
	}
}

func TestMemoryItemLimitConcurrentPutAndCommit(t *testing.T) {
	t.Parallel()

	store := seedMemoryItemLimit(t)
	initial, next := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`)), []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))
	if _, err := store.PutObject("owner", "root", testCommitVaultID, "root", initial, 0, true); err != nil {
		t.Fatal(err)
	}
	before := store.vaults[testCommitVaultID].StorageBytes
	putID, putBody := testCommitItem(t, 0xfe)
	commitID, commitBody := testCommitItem(t, 0xff)
	type outcome struct {
		kind string
		err  error
	}
	outcomes := make(chan outcome, 2)
	start := make(chan struct{})
	go func() {
		<-start
		_, err := store.PutObject("owner", "racing-put", testCommitVaultID, putID, putBody, 0, true)
		outcomes <- outcome{kind: "put", err: err}
	}()
	go func() {
		<-start
		_, err := store.CommitObjects(context.Background(), "owner", "racing-commit", testCommitVaultID, []CommitEntry{
			{ObjectID: "root", Body: next, ExpectedVersion: 1},
			{ObjectID: commitID, Body: commitBody},
		})
		outcomes <- outcome{kind: "commit", err: err}
	}()
	close(start)
	var winner, loser string
	for range 2 {
		result := <-outcomes
		switch {
		case result.err == nil:
			winner = result.kind
		case errors.Is(result.err, ErrLimitReached):
			loser = result.kind
		default:
			t.Fatalf("concurrent %s = %v", result.kind, result.err)
		}
	}
	if winner == "" || loser == "" || winner == loser {
		t.Fatalf("concurrent outcomes winner=%s loser=%s", winner, loser)
	}
	expectedID, missingID := putID, commitID
	expectedBody, rootBody := putBody, initial
	expectedVersion := uint64(1)
	expectedStorage := before + int64(len(putBody))
	if winner == "commit" {
		expectedID, missingID = commitID, putID
		expectedBody, rootBody = commitBody, next
		expectedVersion = 2
		expectedStorage = before + int64(len(commitBody)+len(next))
	}
	item, err := store.GetObject("owner", testCommitVaultID, expectedID)
	if err != nil || item.Version != 1 || !bytes.Equal(item.Body, expectedBody) {
		t.Fatalf("winning item = %+v, %v", item, err)
	}
	if _, err := store.GetObject("owner", testCommitVaultID, missingID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("losing item = %v", err)
	}
	root, err := store.GetObject("owner", testCommitVaultID, "root")
	if err != nil || root.Version != expectedVersion || !bytes.Equal(root.Body, rootBody) ||
		len(store.versions[objectKey(testCommitVaultID, "root")]) != int(expectedVersion) {
		t.Fatalf("root after race = %+v, %v", root, err)
	}
	if store.vaults[testCommitVaultID].StorageBytes != expectedStorage {
		t.Fatalf("storage after race = %d, want %d", store.vaults[testCommitVaultID].StorageBytes, expectedStorage)
	}
	prefix := objectKey(testCommitVaultID, "item."+recordchain.FormatUUID(testCommitCompartmentID())+".")
	count := 0
	for id := range store.objects {
		if strings.HasPrefix(id, prefix) {
			count++
		}
	}
	if count != 10000 {
		t.Fatalf("item count after race = %d, want 10000", count)
	}
	if _, ok := store.idempotency["owner/racing-"+winner]; !ok {
		t.Fatal("winning key not recorded")
	}
	if _, ok := store.idempotency["owner/racing-"+loser]; ok {
		t.Fatal("losing key was recorded")
	}
}

func TestLegacyHTTPMemoryItemLimit(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		over bool
		code string
	}{
		{name: "duplicate", code: "version_conflict"},
		{name: "new item over limit", over: true, code: "limit_reached"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := seedMemoryItemLimit(t)
			itemID, body := testCommitItem(t, 0xfe)
			if _, err := store.PutObject("owner", "at-limit", testCommitVaultID, itemID, body, 0, true); err != nil {
				t.Fatal(err)
			}
			if tt.over {
				itemID, body = testCommitItem(t, 0xff)
			}
			req := httptest.NewRequest(http.MethodPut, "/api/v1/vaults/"+testCommitVaultID+"/objects/"+itemID, bytes.NewReader(body))
			req.Header.Set("X-Foreversafe-Account", "owner")
			req.Header.Set("Idempotency-Key", "rejected")
			req.Header.Set("If-None-Match", "*")
			response := httptest.NewRecorder()
			NewHTTPServer(store).ServeHTTP(response, req)
			var problem struct {
				Code string `json:"code"`
			}
			if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
				t.Fatal(err)
			}
			if response.Code != http.StatusConflict || problem.Code != tt.code ||
				response.Header().Get("Content-Type") != "application/problem+json" {
				t.Fatalf("legacy conflict = %d, %s", response.Code, response.Body.String())
			}
		})
	}
}

func TestObjectValidationRejectsOversizeAsTooLarge(t *testing.T) {
	t.Parallel()

	for _, objectID := range []string{"root", "compartment.example", "item.example.example"} {
		t.Run(objectID, func(t *testing.T) {
			t.Parallel()
			if err := validateObject(testCommitVaultID, objectID, make([]byte, 8<<20+1)); !errors.Is(err, ErrTooLarge) {
				t.Fatalf("oversized object = %v", err)
			}
		})
	}
}

func TestWriteRequiresPreconditionAndStaleUpdateReturnsConflict(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	store.PutObject("owner", "create", "01010101010101010101010101010101", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)), 0, true)

	if _, err := store.GetObject("owner", "01010101010101010101010101010101", "root"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject("owner", "stale", "01010101010101010101010101010101", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":2}`)), 99, false); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("stale update = %v", err)
	}
	got, err := store.GetObject("owner", "01010101010101010101010101010101", "root")
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != 1 {
		t.Fatalf("stale update changed stored version = %d", got.Version)
	}
}

type conflictSnapshotStore interface {
	PutObjectContext(context.Context, string, string, string, string, []byte, uint64, bool) (WriteResult, error)
	CommitObjects(context.Context, string, string, string, []CommitEntry) ([]WriteResult, error)
}

func checkConflictSnapshots(t *testing.T, store conflictSnapshotStore, vaultID string) {
	t.Helper()
	ctx := context.Background()
	body := testCreationRoot(t, vaultID)
	for _, write := range []struct {
		key      string
		expected uint64
		create   bool
	}{{"create", 0, true}, {"update", 1, false}} {
		if _, err := store.PutObjectContext(ctx, "owner", write.key, vaultID, "root", body, write.expected, write.create); err != nil {
			t.Fatal(err)
		}
	}
	var snapshots []*VersionConflictError
	for _, tc := range []struct {
		name     string
		expected uint64
		create   bool
		commit   bool
	}{
		{"duplicate-put", 0, true, false},
		{"stale-put", 1, false, false},
		{"duplicate-commit", 0, true, true},
		{"stale-commit", 1, false, true},
	} {
		var err error
		if tc.commit {
			_, err = store.CommitObjects(ctx, "owner", tc.name, vaultID, []CommitEntry{{ObjectID: "root", Body: body, ExpectedVersion: tc.expected}})
		} else {
			_, err = store.PutObjectContext(ctx, "owner", tc.name, vaultID, "root", body, tc.expected, tc.create)
		}
		var snapshot *VersionConflictError
		if !errors.Is(err, ErrVersionConflict) || !errors.As(err, &snapshot) || snapshot.CurrentVersion != 2 {
			t.Fatalf("%s conflict = %v, snapshot = %v", tc.name, err, snapshot)
		}
		snapshots = append(snapshots, snapshot)
	}
	if _, err := store.PutObjectContext(ctx, "owner", "stale-put", vaultID, "root", body, 2, false); err != nil {
		t.Fatalf("retry after rejected write: %v", err)
	}
	for _, snapshot := range snapshots {
		if snapshot.CurrentVersion != 2 {
			t.Fatalf("conflict snapshot changed after a later write: %d", snapshot.CurrentVersion)
		}
	}
	if _, err := store.CommitObjects(ctx, "owner", "stale-commit", vaultID, []CommitEntry{{ObjectID: "root", Body: body, ExpectedVersion: 3}}); err != nil {
		t.Fatalf("retry after rejected commit: %v", err)
	}
}

func TestMemoryConflictSnapshots(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	checkConflictSnapshots(t, store, "01010101010101010101010101010101")
}

type atomicVaultCreator interface {
	CreateVaultAtomic(context.Context, string, string, string, bool, []CommitEntry) ([]WriteResult, error)
	PutObjectContext(context.Context, string, string, string, string, []byte, uint64, bool) (WriteResult, error)
	CommitObjects(context.Context, string, string, string, []CommitEntry) ([]WriteResult, error)
	GetVaultContext(context.Context, string, string) (VaultInfo, []ObjectInfo, error)
	SetAuthorization(*authz.Store)
}

type authorizationOrderingStore interface {
	atomicVaultCreator
	SetNow(func() time.Time)
}

func checkWriteAuthorizationOrdering(t *testing.T, newStore func(*testing.T) authorizationOrderingStore) {
	t.Helper()
	for _, operation := range []string{"put", "commit", "create"} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			store := newStore(t)
			vaultID := testCommitVaultID
			if operation == "create" {
				vaultID = testAtomicVaultID
			}
			policy := authz.NewStore()
			policy.SetAccount("owner", authz.AccountActive)
			policy.CreateVault(vaultID, "owner")
			store.SetAuthorization(policy)
			body := testCreationRoot(t, vaultID)
			entries := []CommitEntry{{ObjectID: "root", Body: body}}
			started := make(chan struct{})
			release := make(chan struct{})
			var releaseOnce, clockOnce sync.Once
			t.Cleanup(func() { releaseOnce.Do(func() { close(release) }) })
			store.SetNow(func() time.Time {
				clockOnce.Do(func() {
					close(started)
					<-release
				})
				return time.Now()
			})
			write := func() error {
				switch operation {
				case "put":
					_, err := store.PutObjectContext(context.Background(), "owner", "key", vaultID, "root", body, 0, true)
					return err
				case "commit":
					_, err := store.CommitObjects(context.Background(), "owner", "key", vaultID, entries)
					return err
				default:
					_, err := store.CreateVaultAtomic(context.Background(), "owner", "key", vaultID, false, entries)
					return err
				}
			}
			writeDone := make(chan error, 1)
			go func() { writeDone <- write() }()
			select {
			case <-started:
			case <-time.After(5 * time.Second):
				t.Fatal("write did not reach the transaction")
			}
			revoked := make(chan struct{})
			go func() {
				policy.SetAccount("owner", authz.AccountSuspended)
				close(revoked)
			}()
			select {
			case <-revoked:
				t.Error("revocation completed before the authorized write")
			case <-time.After(100 * time.Millisecond):
			}
			releaseOnce.Do(func() { close(release) })
			select {
			case err := <-writeDone:
				if err != nil {
					t.Fatalf("authorized write: %v", err)
				}
			case <-time.After(5 * time.Second):
				t.Fatal("write did not complete")
			}
			select {
			case <-revoked:
			case <-time.After(5 * time.Second):
				t.Fatal("revocation did not complete")
			}
			if err := write(); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("retry after revocation = %v, want unauthorized", err)
			}
		})
	}
}

func TestMemoryWriteAuthorizationOrdering(t *testing.T) {
	t.Parallel()
	checkWriteAuthorizationOrdering(t, func(t *testing.T) authorizationOrderingStore {
		store := NewStore()
		store.CreateVault(testCommitVaultID, "owner")
		return store
	})
}

func checkAuthorizationFailureReleasesPolicy(t *testing.T, store authorizationOrderingStore) {
	t.Helper()
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.CreateVault(testCommitVaultID, "owner")
	store.SetAuthorization(policy)
	ctx := context.Background()
	body := testCreationRoot(t, testCommitVaultID)
	batch := []CommitEntry{
		{ObjectID: "root", Body: body},
		{ObjectID: "item.missing.item", Body: []byte("{}")},
	}
	if _, err := store.CommitObjects(ctx, "owner", "denied", testCommitVaultID, batch); !errors.Is(err, ErrNotFound) {
		t.Fatalf("partially unauthorized batch = %v", err)
	}
	if _, err := store.CommitObjects(ctx, "owner", "invalid", testCommitVaultID,
		[]CommitEntry{{ObjectID: "root", Body: []byte("{}")}}); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("invalid batch = %v", err)
	}
	updated := make(chan struct{})
	go func() {
		policy.SetAccount("owner", authz.AccountSuspended)
		close(updated)
	}()
	select {
	case <-updated:
	case <-time.After(5 * time.Second):
		t.Fatal("authorization lock not released on failure")
	}
	policy.SetAccount("owner", authz.AccountActive)
	if _, err := store.CommitObjects(ctx, "owner", "denied", testCommitVaultID,
		[]CommitEntry{{ObjectID: "root", Body: body}}); err != nil {
		t.Fatalf("retry after rejected batches: %v", err)
	}
}

func TestMemoryAuthorizationFailureReleasesPolicy(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	checkAuthorizationFailureReleasesPolicy(t, store)
}

const testAtomicVaultID = "00000000000000000000000000000001"

func checkHistoricalReplacementImport(t *testing.T, store atomicVaultCreator) {
	t.Helper()
	ctx := context.Background()
	root := testAppendRootEvent(t, testCreationRoot(t, testAtomicVaultID), recordchain.EventOwnerReplaced)
	entries := []CommitEntry{{ObjectID: "root", Body: root}}
	results, err := store.CreateVaultAtomic(ctx, "owner", "historical-import", testAtomicVaultID, true, entries)
	if err != nil || len(results) != 1 || results[0].Version != 1 {
		t.Fatalf("historical import = %+v, %v", results, err)
	}
	next := testAppendRootEvent(t, root, recordchain.EventContentUpdated)
	if result, err := store.PutObjectContext(ctx, "owner", "historical-update", testAtomicVaultID, "root", next, 1, false); err != nil || result.Version != 2 {
		t.Fatalf("historical import update = %+v, %v", result, err)
	}
}

func testCreationRoot(t *testing.T, vaultID string) []byte {
	t.Helper()
	id, err := hex.DecodeString(vaultID)
	if err != nil || len(id) != 16 {
		t.Fatalf("invalid fixture vault ID %q: %v", vaultID, err)
	}
	return []byte(testRootWithPolicy(fmt.Sprintf(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":%q}`, base64.RawURLEncoding.EncodeToString(id))))
}

func checkCreationRootBinding(t *testing.T, store atomicVaultCreator) {
	t.Helper()
	ctx := context.Background()
	for i, tc := range []struct {
		name string
		body func(string) []byte
		want error
	}{
		{"mismatch", func(string) []byte { return testCreationRoot(t, "ffffffffffffffffffffffffffffffff") }, ErrVaultIDMismatch},
		{"unsupported version", func(id string) []byte {
			return bytes.Replace(testCreationRoot(t, id), []byte(`"version":3`), []byte(`"version":4`), 1)
		}, ErrUnsupportedVersion},
		{"negative time", func(id string) []byte {
			return bytes.Replace(testCreationRoot(t, id), []byte(`"created":0`), []byte(`"created":-1`), 1)
		}, ErrInvalidObject},
		{"owner", func(id string) []byte { return invalidRootOwner(testCreationRoot(t, id)) }, ErrInvalidObject},
		{"recovery", func(id string) []byte { return invalidRootRecovery(testCreationRoot(t, id)) }, ErrInvalidObject},
		{"content", func(id string) []byte { return invalidRootContent(testCreationRoot(t, id)) }, ErrInvalidObject},
		{"audit", func(id string) []byte { return invalidRootAudit(testCreationRoot(t, id)) }, ErrInvalidObject},
		{"audit payload", func(id string) []byte { return invalidRootAuditPayload(testCreationRoot(t, id)) }, ErrInvalidObject},
		{"audit link", func(id string) []byte { return invalidRootAuditLink(testCreationRoot(t, id)) }, ErrInvalidObject},
		{"missing", func(string) []byte { return []byte(`{"other":true}`) }, ErrInvalidObject},
		{"null", func(string) []byte { return []byte(`{"vault_id":null}`) }, ErrInvalidObject},
		{"non-object root", func(string) []byte { return []byte(`[]`) }, ErrInvalidObject},
		{"wrong length", func(string) []byte { return []byte(`{"vault_id":"AQ"}`) }, ErrInvalidObject},
		{"padded encoding", func(string) []byte { return []byte(`{"vault_id":"AAAAAAAAAAAAAAAAAAAAAA=="}`) }, ErrInvalidObject},
		{"duplicate key", func(string) []byte {
			return []byte(`{"vault_id":"AAAAAAAAAAAAAAAAAAAAAA","vault_id":"AAAAAAAAAAAAAAAAAAAAAA"}`)
		}, ErrInvalidObject},
		{"escaped duplicate key", func(string) []byte {
			return []byte(`{"vault_id":"AAAAAAAAAAAAAAAAAAAAAA","\u0076ault_id":"AAAAAAAAAAAAAAAAAAAAAA"}`)
		}, ErrInvalidObject},
		{"malformed", func(string) []byte { return []byte(`{"vault_id":`) }, ErrInvalidObject},
		{"trailing data", func(id string) []byte { return append(testCreationRoot(t, id), []byte(` {}`)...) }, ErrInvalidObject},
	} {
		vaultID := fmt.Sprintf("%032x", i+100)
		key := "binding-" + tc.name
		_, err := store.CreateVaultAtomic(ctx, "owner", key, vaultID, false, []CommitEntry{{ObjectID: "root", Body: tc.body(vaultID)}})
		if !errors.Is(err, tc.want) {
			t.Fatalf("%s error = %v, want %v", tc.name, err, tc.want)
		}
		if _, _, err := store.GetVaultContext(ctx, "owner", vaultID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s left a vault: %v", tc.name, err)
		}
		if _, err := store.CreateVaultAtomic(ctx, "owner", key, vaultID, false, []CommitEntry{{ObjectID: "root", Body: testCreationRoot(t, vaultID)}}); err != nil {
			t.Fatalf("%s rejected retry: %v", tc.name, err)
		}
	}
	canonical := "abcdefabcdefabcdefabcdefabcdefab"
	if _, err := store.CreateVaultAtomic(ctx, "owner", "uppercase-path", strings.ToUpper(canonical), false,
		[]CommitEntry{{ObjectID: "root", Body: testCreationRoot(t, canonical)}}); !errors.Is(err, ErrVaultIDMismatch) {
		t.Fatalf("uppercase vault path = %v", err)
	}
}

func checkRealCreationRoot(t *testing.T, store atomicVaultCreator, recovery bool) {
	t.Helper()
	owner, err := fscrypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	params := vault.CreateParams{Owner: owner, Now: 1}
	suffix := "owner-only"
	if recovery {
		suffix = "recovery"
		params.Threshold = 2
		for _, label := range []string{"Alice", "Bob"} {
			key, err := fscrypto.GenerateKEMKey()
			if err != nil {
				t.Fatal(err)
			}
			params.Contacts = append(params.Contacts, vault.ContactInput{Label: label, KEMPublic: key.PublicKey().Bytes()})
		}
	}
	unlocked, err := vault.Create(params)
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Close()
	for version := 1; version <= 2; version++ {
		if version == 2 {
			if err := unlocked.MigrateToV2(owner, 2); err != nil {
				t.Fatal(err)
			}
		}
		if unlocked.Vault.Version != version {
			t.Fatalf("real root version = %d, want %d", unlocked.Vault.Version, version)
		}
		body, err := unlocked.Vault.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		if _, err := recordchain.ParseRootPublicFields(body); err != nil {
			t.Fatalf("real version-%d root = %v", version, err)
		}
	}
	if err := unlocked.MigrateToV3(owner, 2); err != nil {
		t.Fatal(err)
	}
	body, err := unlocked.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	vaultID := hex.EncodeToString(unlocked.Vault.VaultID)
	result, err := store.CreateVaultAtomic(context.Background(), "owner", "real-root-"+suffix, vaultID, false,
		[]CommitEntry{{ObjectID: "root", Body: body}})
	if err != nil || len(result) != 1 || result[0].Version != 1 {
		t.Fatalf("real root creation = %+v, %v", result, err)
	}
	put, err := store.PutObjectContext(context.Background(), "owner", "real-put-"+suffix, vaultID, "root", body, 1, false)
	if err != nil || put.Version != 2 {
		t.Fatalf("real root put = %+v, %v", put, err)
	}
	result, err = store.CommitObjects(context.Background(), "owner", "real-commit-"+suffix, vaultID,
		[]CommitEntry{{ObjectID: "root", Body: body, ExpectedVersion: 2}})
	if err != nil || len(result) != 1 || result[0].Version != 3 {
		t.Fatalf("real root commit = %+v, %v", result, err)
	}
	contacts := unlocked.ContactInputs()
	if !recovery {
		for _, label := range []string{"Alice", "Bob"} {
			key, err := fscrypto.GenerateKEMKey()
			if err != nil {
				t.Fatal(err)
			}
			contacts = append(contacts, vault.ContactInput{Label: label, KEMPublic: key.PublicKey().Bytes()})
		}
	}
	if err := unlocked.Reconfigure(owner, 3, 2, contacts); err != nil {
		t.Fatal(err)
	}
	body, err = unlocked.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if put, err := store.PutObjectContext(context.Background(), "owner", "real-reconfigure-"+suffix, vaultID, "root", body, 3, false); err != nil || put.Version != 4 {
		t.Fatalf("real reconfiguration = %+v, %v", put, err)
	}
	if err := unlocked.Rotate(owner, 4, 2, nil); err != nil {
		t.Fatal(err)
	}
	body, err = unlocked.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	result, err = store.CommitObjects(context.Background(), "owner", "real-rotate-"+suffix, vaultID,
		[]CommitEntry{{ObjectID: "root", Body: body, ExpectedVersion: 4}})
	if err != nil || len(result) != 1 || result[0].Version != 5 {
		t.Fatalf("real rotation = %+v, %v", result, err)
	}
	replacementOwner, err := fscrypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := unlocked.ReplaceOwner(replacementOwner, 5); err != nil {
		t.Fatal(err)
	}
	body, err = unlocked.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObjectContext(context.Background(), "owner", "real-replace-"+suffix, vaultID, "root", body, 5, false); err == nil {
		t.Fatal("real owner replacement was not held")
	} else {
		var pending *OwnerReplacementPendingError
		if !errors.As(err, &pending) {
			t.Fatalf("real owner replacement = %v", err)
		}
	}
}

func checkRealHistoricalReplacementImport(t *testing.T, store atomicVaultCreator) {
	t.Helper()
	owner, err := fscrypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	unlocked, err := vault.Create(vault.CreateParams{Owner: owner, Now: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Close()
	if err := unlocked.MigrateToV2(owner, 2); err != nil {
		t.Fatal(err)
	}
	if err := unlocked.MigrateToV3(owner, 2); err != nil {
		t.Fatal(err)
	}
	replacementOwner, err := fscrypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	if err := unlocked.ReplaceOwner(replacementOwner, 3); err != nil {
		t.Fatal(err)
	}
	root, err := unlocked.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	vaultID := hex.EncodeToString(unlocked.Vault.VaultID)
	var parsed struct {
		Owner recordchain.RootOwner `json:"owner"`
	}
	if err := json.Unmarshal(root, &parsed); err != nil {
		t.Fatal(err)
	}
	parsed.Owner.KEMPublic[0] ^= 1
	wrongKEM := testfixture.MutateRoot(t, root, "owner", parsed.Owner)
	if _, err := store.CreateVaultAtomic(context.Background(), "owner", "real-historical-import", vaultID, true,
		[]CommitEntry{{ObjectID: "root", Body: wrongKEM}}); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("historical import with changed owner key = %v", err)
	}
	result, err := store.CreateVaultAtomic(context.Background(), "owner", "real-historical-import", vaultID, true,
		[]CommitEntry{{ObjectID: "root", Body: root}})
	if err != nil || len(result) != 1 || result[0].Version != 1 {
		t.Fatalf("real historical import = %+v, %v", result, err)
	}
	var contacts []vault.ContactInput
	for _, label := range []string{"Alice", "Bob"} {
		key, err := fscrypto.GenerateKEMKey()
		if err != nil {
			t.Fatal(err)
		}
		contacts = append(contacts, vault.ContactInput{Label: label, KEMPublic: key.PublicKey().Bytes()})
	}
	if err := unlocked.Reconfigure(replacementOwner, 4, 2, contacts); err != nil {
		t.Fatal(err)
	}
	root, err = unlocked.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	if result, err := store.PutObjectContext(context.Background(), "owner", "real-historical-update", vaultID, "root", root, 1, false); err != nil || result.Version != 2 {
		t.Fatalf("real historical update = %+v, %v", result, err)
	}
}

func checkRealLegacyRootImports(t *testing.T, store atomicVaultCreator) {
	t.Helper()
	for version := 1; version <= 2; version++ {
		owner, err := fscrypto.GenerateOwnerKeys()
		if err != nil {
			t.Fatal(err)
		}
		unlocked, err := vault.Create(vault.CreateParams{Owner: owner, Now: 1})
		if err != nil {
			t.Fatal(err)
		}
		if version == 2 {
			if err := unlocked.MigrateToV2(owner, 2); err != nil {
				unlocked.Close()
				t.Fatal(err)
			}
		}
		body, err := unlocked.Vault.Marshal()
		id := hex.EncodeToString(unlocked.Vault.VaultID)
		unlocked.Close()
		if err != nil {
			t.Fatal(err)
		}
		result, err := store.CreateVaultAtomic(context.Background(), "owner", fmt.Sprintf("legacy-import-%d", version), id, true,
			[]CommitEntry{{ObjectID: "root", Body: body}})
		if err != nil || len(result) != 1 || result[0].Version != 1 {
			t.Fatalf("real v%d import = %+v, %v", version, result, err)
		}
	}
}

func TestMemoryCreationRootBinding(t *testing.T) {
	t.Parallel()
	checkCreationRootBinding(t, NewStore())
}

func TestMemoryRealCreationRoot(t *testing.T) {
	t.Parallel()
	store := NewStore()
	checkRealCreationRoot(t, store, false)
	checkRealCreationRoot(t, store, true)
	checkRealHistoricalReplacementImport(t, store)
	checkRealLegacyRootImports(t, store)
}

func TestMemoryCreationReplayRevalidatesRoot(t *testing.T) {
	t.Parallel()
	store := NewStore()
	good := testCreationRoot(t, testAtomicVaultID)
	for _, tt := range []struct {
		key  string
		body []byte
		want error
	}{
		{"old-mismatch", testCreationRoot(t, "ffffffffffffffffffffffffffffffff"), ErrVaultIDMismatch},
		{"old-version", bytes.Replace(good, []byte(`"version":3`), []byte(`"version":4`), 1), ErrUnsupportedVersion},
		{"old-owner", invalidRootOwner(good), ErrInvalidObject},
		{"old-recovery", invalidRootRecovery(good), ErrInvalidObject},
		{"old-content", invalidRootContent(good), ErrInvalidObject},
		{"old-audit", invalidRootAudit(good), ErrInvalidObject},
		{"old-payload", invalidRootAuditPayload(good), ErrInvalidObject},
		{"old-link", invalidRootAuditLink(good), ErrInvalidObject},
		{"old-signature", testCorruptRootSignature(t, good), ErrUnauthorizedSigner},
		{"old-content-hash", testCorruptRootContent(t, good), ErrBodyHashMismatch},
		{"old-policy-mismatch", testRootRecoveryMismatch(t, good), ErrInvalidObject},
	} {
		entries := []CommitEntry{{ObjectID: "root", Body: tt.body}}
		hash, err := createVaultRequestHash(testAtomicVaultID, false, entries)
		if err != nil {
			t.Fatal(err)
		}
		store.idempotency["owner/"+tt.key] = idempotencyRecord{
			requestHash: hash, commit: true, results: []WriteResult{{Version: 1, BodySHA256: sha256.Sum256(tt.body)}},
			expires: time.Now().Add(time.Hour),
		}
		if _, err := store.CreateVaultAtomic(context.Background(), "owner", tt.key, testAtomicVaultID, false, entries); !errors.Is(err, tt.want) {
			t.Fatalf("%s cached root = %v", tt.key, err)
		}
	}
}

func checkAtomicVaultAuthorization(t *testing.T, store atomicVaultCreator) {
	t.Helper()
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	store.SetAuthorization(policy)
	ctx := context.Background()
	vaultID := "00000000000000000000000000000009"
	entries := []CommitEntry{{ObjectID: "root", Body: testCreationRoot(t, vaultID)}}
	if _, err := store.CreateVaultAtomic(ctx, "owner", "create", vaultID, false, entries); !errors.Is(err, ErrNotFound) {
		t.Fatalf("creation without policy vault = %v", err)
	}
	if _, _, err := store.GetVaultContext(ctx, "owner", vaultID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unauthorized creation left vault: %v", err)
	}
	policy.CreateVault(vaultID, "owner")
	if _, err := store.CreateVaultAtomic(ctx, "owner", "create", vaultID, false, entries); err != nil {
		t.Fatalf("creation with owner policy = %v", err)
	}
}

func checkAtomicVaultCreation(t *testing.T, candidate any) {
	t.Helper()
	store, ok := candidate.(atomicVaultCreator)
	if !ok {
		t.Fatal("store does not support atomic vault creation")
	}
	ctx := context.Background()
	entriesFor := func(vaultID string) []CommitEntry {
		return []CommitEntry{{ObjectID: "root", Body: testCreationRoot(t, vaultID)}}
	}
	entries := entriesFor(testAtomicVaultID)
	result, err := store.CreateVaultAtomic(ctx, "owner", "create-key", testAtomicVaultID, true, entries)
	if err != nil || len(result) != 1 || result[0].Version != 1 {
		t.Fatalf("create = %+v, %v", result, err)
	}
	replay, err := store.CreateVaultAtomic(ctx, "owner", "create-key", testAtomicVaultID, true, entries)
	if err != nil || len(replay) != 1 || replay[0] != result[0] {
		t.Fatalf("replay = %+v, %v", replay, err)
	}
	if _, err := store.CreateVaultAtomic(ctx, "owner", "create-key", testAtomicVaultID, false, entries); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("changed pending flag = %v", err)
	}
	if _, err := store.CreateVaultAtomic(ctx, "owner", "other-key", testAtomicVaultID, true, entries); !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("different key duplicate = %v", err)
	}
	otherVaultID := "00000000000000000000000000000002"
	if _, err := store.CreateVaultAtomic(ctx, "owner", "other-key", otherVaultID, false, entriesFor(otherVaultID)); err != nil {
		t.Fatalf("duplicate vault reserved the key: %v", err)
	}
	if _, err := store.CommitObjects(ctx, "owner", "create-key", testAtomicVaultID, entries); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("create key reused for commit = %v", err)
	}
	otherOwnerVaultID := "00000000000000000000000000000003"
	if _, err := store.CreateVaultAtomic(ctx, "other-owner", "create-key", otherOwnerVaultID, false, entriesFor(otherOwnerVaultID)); err != nil {
		t.Fatalf("another account could not use the same key: %v", err)
	}
	large := []CommitEntry{{ObjectID: "root", Body: make([]byte, (8<<20)+1)}}
	retryVaultID := "00000000000000000000000000000004"
	if _, err := store.CreateVaultAtomic(ctx, "owner", "retry-key", retryVaultID, false, large); !errors.Is(err, ErrTooLarge) {
		t.Fatalf("oversized root = %v", err)
	}
	if _, err := store.CreateVaultAtomic(ctx, "owner", "retry-key", retryVaultID, false, entriesFor(retryVaultID)); err != nil {
		t.Fatalf("retry after failed creation = %v", err)
	}

	for _, sameKey := range []bool{true, false} {
		vaultID := "00000000000000000000000000000005"
		if sameKey {
			vaultID = "00000000000000000000000000000006"
		}
		raceEntries := entriesFor(vaultID)
		start := make(chan struct{})
		outcomes := make(chan error, 2)
		for i := 0; i < 2; i++ {
			key := fmt.Sprintf("race-%s-%d", vaultID, i)
			if sameKey {
				key = "race-shared"
			}
			go func() {
				<-start
				_, err := store.CreateVaultAtomic(ctx, "owner", key, vaultID, false, raceEntries)
				outcomes <- err
			}()
		}
		close(start)
		success, conflicts := 0, 0
		for range 2 {
			switch err := <-outcomes; {
			case err == nil:
				success++
			case errors.Is(err, ErrVersionConflict):
				conflicts++
			default:
				t.Fatalf("concurrent creation: %v", err)
			}
		}
		if (sameKey && (success != 2 || conflicts != 0)) || (!sameKey && (success != 1 || conflicts != 1)) {
			t.Fatalf("same key %t: %d successes, %d conflicts", sameKey, success, conflicts)
		}
	}
	start := make(chan struct{})
	outcomes := make(chan error, 2)
	differentVaultIDs := []string{"00000000000000000000000000000007", "00000000000000000000000000000008"}
	for _, vaultID := range differentVaultIDs {
		raceEntries := entriesFor(vaultID)
		go func() {
			<-start
			_, err := store.CreateVaultAtomic(ctx, "owner", "shared-different-request", vaultID, false, raceEntries)
			outcomes <- err
		}()
	}
	close(start)
	success, mismatches := 0, 0
	for range 2 {
		switch err := <-outcomes; {
		case err == nil:
			success++
		case errors.Is(err, ErrIdempotencyMismatch):
			mismatches++
		default:
			t.Fatalf("concurrent different requests: %v", err)
		}
	}
	if success != 1 || mismatches != 1 {
		t.Fatalf("different requests: %d successes, %d mismatches", success, mismatches)
	}
	missing := 0
	for _, vaultID := range differentVaultIDs {
		if _, _, err := store.GetVaultContext(ctx, "owner", vaultID); errors.Is(err, ErrNotFound) {
			missing++
		} else if err != nil {
			t.Fatal(err)
		}
	}
	if missing != 1 {
		t.Fatalf("concurrent different requests left %d missing vaults, want 1", missing)
	}
}

func TestMemoryAtomicVaultCreation(t *testing.T) {
	t.Parallel()
	store := NewStore()
	checkAtomicVaultCreation(t, store)
	info, objects, err := store.GetVaultContext(context.Background(), "owner", testAtomicVaultID)
	if err != nil || !info.Pending || info.StorageBytes != int64(len(testCreationRoot(t, testAtomicVaultID))) || len(objects) != 1 || objects[0].Version != 1 {
		t.Fatalf("pending vault = %+v, objects %+v, %v", info, objects, err)
	}
}

func TestMemoryHistoricalReplacementImport(t *testing.T) {
	t.Parallel()
	checkHistoricalReplacementImport(t, NewStore())
}

func TestMemoryAtomicVaultCreationStorageFailure(t *testing.T) {
	t.Parallel()
	store := NewStore()
	ctx := context.Background()
	entries := []CommitEntry{{ObjectID: "root", Body: testCreationRoot(t, testAtomicVaultID)}}
	store.FailStorage()
	if _, err := store.CreateVaultAtomic(ctx, "owner", "create", testAtomicVaultID, true, entries); !errors.Is(err, ErrStorage) {
		t.Fatalf("storage failure = %v", err)
	}
	store.ResumeStorage()
	if _, _, err := store.GetVaultContext(ctx, "owner", testAtomicVaultID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("failed creation left a vault: %v", err)
	}
	if _, err := store.CreateVaultAtomic(ctx, "owner", "create", testAtomicVaultID, true, entries); err != nil {
		t.Fatalf("retry after storage failure = %v", err)
	}
}

func TestMemoryAtomicVaultCreationAuthorization(t *testing.T) {
	t.Parallel()
	checkAtomicVaultAuthorization(t, NewStore())
}

func TestOpaqueObjectVersionAndIdempotency(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	body := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"first"}`))
	result, err := store.PutObject("owner", "account-key", "01010101010101010101010101010101", "root", body, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if result.Version != 1 {
		t.Fatalf("version = %d, want 1", result.Version)
	}
	got, err := store.GetObject("owner", "01010101010101010101010101010101", "root")
	if err != nil || !bytes.Equal(got.Body, body) {
		t.Fatalf("get = %+v, %v", got, err)
	}
	repeat, err := store.PutObject("owner", "account-key", "01010101010101010101010101010101", "root", body, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if repeat.Version != 1 {
		t.Fatalf("repeat changed version = %d", repeat.Version)
	}
	_, err = store.PutObject("owner", "account-key", "01010101010101010101010101010101", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"second"}`)), 1, false)
	if err == nil {
		t.Fatal("a stale repeat without If-Match was accepted")
	}
	updated, err := store.PutObject("owner", "update-key", "01010101010101010101010101010101", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"second"}`)), 1, false)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Version != 2 {
		t.Fatalf("updated version = %d, want 2", updated.Version)
	}
}

func TestMemoryCommitAtomicity(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name         string
		itemVersion  uint64
		quotaLimited bool
		wantErr      error
	}{
		{name: "stale final entry rolls back", itemVersion: 2, wantErr: ErrVersionConflict},
		{name: "final entry exceeds quota and rolls back", quotaLimited: true, wantErr: ErrQuotaExceeded},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			store := NewStore()
			store.CreateVault(testCommitVaultID, "owner")
			initial := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
			if _, err := store.PutObject("owner", "initial", testCommitVaultID, "root", initial, 0, true); err != nil {
				t.Fatal(err)
			}
			itemID, body := testCommitItem(t, 1)
			if tt.itemVersion != 0 {
				if _, err := store.PutObject("owner", "initial-item", testCommitVaultID, itemID, body, 0, true); err != nil {
					t.Fatal(err)
				}
			}
			next := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))
			if tt.quotaLimited {
				store.SetQuota("owner", int64(len(initial)+len(next)))
			}
			before, _, err := store.GetVaultContext(context.Background(), "owner", testCommitVaultID)
			if err != nil {
				t.Fatal(err)
			}
			entries := []CommitEntry{
				{ObjectID: "root", ExpectedVersion: 1, Body: next},
				{ObjectID: itemID, ExpectedVersion: tt.itemVersion, Body: body},
			}
			if _, err := store.CommitObjects(context.Background(), "owner", "batch", testCommitVaultID, entries); !errors.Is(err, tt.wantErr) {
				t.Fatalf("commit error = %v, want %v", err, tt.wantErr)
			}
			object, err := store.GetObject("owner", testCommitVaultID, "root")
			if err != nil || object.Version != 1 || !bytes.Equal(object.Body, initial) {
				t.Fatalf("root after failure = %+v, %v", object, err)
			}
			item, err := store.GetObject("owner", testCommitVaultID, itemID)
			if tt.itemVersion == 0 && !errors.Is(err, ErrNotFound) {
				t.Fatalf("new item after failure = %+v, %v", item, err)
			}
			if tt.itemVersion != 0 && (err != nil || item.Version != 1 || !bytes.Equal(item.Body, body)) {
				t.Fatalf("existing item after failure = %+v, %v", item, err)
			}
			versions, _, err := store.ListObjectVersionsContext(context.Background(), "owner", testCommitVaultID, "root", 0, 20)
			if err != nil || len(versions) != 1 {
				t.Fatalf("versions after failure = %+v, %v", versions, err)
			}
			info, _, err := store.GetVaultContext(context.Background(), "owner", testCommitVaultID)
			if err != nil || info.StorageBytes != before.StorageBytes {
				t.Fatalf("storage after failure = %d, %v", info.StorageBytes, err)
			}
			if _, ok := store.idempotency["owner/batch"]; ok {
				t.Fatal("failed commit stored an idempotency record")
			}
		})
	}
}

func TestRotationGraceBoundary(t *testing.T) {
	t.Parallel()
	start := time.Unix(2_000_000_000, 0)
	tests := []struct {
		name string
		now  time.Time
		want bool
	}{
		{"before grace", start.Add(7*24*time.Hour - time.Nanosecond), false},
		{"at grace", start.Add(7 * 24 * time.Hour), true},
		{"after grace", start.Add(8 * 24 * time.Hour), true},
	}
	for _, tt := range tests {
		tt := tt
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			if got := rotationOverdue(tt.now, start); got != tt.want {
				t.Fatalf("rotationOverdue = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestAccountDirectoryLookupAtHostedBoundary(t *testing.T) {
	t.Parallel()

	store := NewStore()
	policy := authz.NewStore()
	policy.SetAccountDirectory("11111111-1111-1111-1111-111111111111", "alice@example.org", "Alice")
	store.SetAuthorization(policy)

	id, display, err := store.LookupAccountContext(context.Background(), "owner", "alice@example.org")
	if err != nil || id != "11111111-1111-1111-1111-111111111111" || display != "Alice" {
		t.Fatalf("exact lookup = %q %q %v", id, display, err)
	}
	if _, _, err := store.LookupAccountContext(context.Background(), "owner", "alice"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("partial lookup error = %v", err)
	}
	if _, _, err := store.LookupAccountContext(context.Background(), "", "alice@example.org"); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("unauthenticated lookup error = %v", err)
	}
}

func TestMemoryRotationGraceAndOverdue(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	store.CreateCompartment(testCommitVaultID, compartmentID)
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.SetAccount("collaborator", authz.AccountActive)
	policy.CreateVault(testCommitVaultID, "owner")
	policy.CreateCompartment(testCommitVaultID, compartmentID)
	policy.AddCollaborator(compartmentID, "collaborator")
	store.SetAuthorization(policy)
	if err := store.AddCollaboratorContext(context.Background(), "owner", testCommitVaultID, compartmentID, "collaborator", true); err != nil {
		t.Fatal(err)
	}
	now := time.Unix(2_000_000_000, 0)
	store.SetNow(func() time.Time { return now })
	if err := store.RemoveCollaboratorContext(context.Background(), "owner", testCommitVaultID, compartmentID, "collaborator", true); err != nil {
		t.Fatal(err)
	}

	itemID, _ := testCommitItem(t, 1)
	compartment := store.compartments[testCommitVaultID+"/"+compartmentID]
	if !compartment.RotationPending || compartment.RotationPendingSince.IsZero() {
		t.Fatal("removal did not start rotation grace")
	}

	now = now.Add(6 * 24 * time.Hour)
	vault := store.vaults[testCommitVaultID]
	if err := store.checkRotationOverdueLocked("collaborator", testCommitVaultID, itemID, vault); err != nil {
		t.Fatalf("within-grace write = %v", err)
	}

	now = now.Add(2 * 24 * time.Hour)
	if err := store.checkRotationOverdueLocked("collaborator", testCommitVaultID, itemID, vault); !errors.Is(err, ErrRotationOverdue) {
		t.Fatalf("after-grace write = %v, want rotation overdue", err)
	}
}

func TestMemoryRepairRequiresReviewedRemovals(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	store.CreateCompartment(testCommitVaultID, compartmentID)
	if err := store.AddCollaboratorContext(context.Background(), "owner", testCommitVaultID, compartmentID, "11111111-1111-1111-1111-111111111111", true); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveCollaboratorContext(context.Background(), "owner", testCommitVaultID, compartmentID, "11111111-1111-1111-1111-111111111111", true); err != nil {
		t.Fatal(err)
	}
	compartment := store.compartments[testCommitVaultID+"/"+compartmentID]
	compartment.RestoreFence = true

	headerID, headerBody := testHostedHeader(t, bytes.Repeat([]byte{3}, 16), testCommitCompartmentID())
	if _, err := store.PutObject("owner", "initial-header", testCommitVaultID, headerID, headerBody, 0, true); err != nil {
		t.Fatal(err)
	}
	reviewed := uint64(1)
	_, err := store.CommitObjects(context.Background(), "owner", "repair-insufficient", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Body: headerBody, Operation: CommitPut, ExpectedVersion: 1, ReviewedAuditSeq: &reviewed,
	}})
	if !errors.Is(err, ErrRestoreFence) {
		t.Fatalf("insufficient repair = %v, want restore fence", err)
	}
	if !store.compartments[testCommitVaultID+"/"+compartmentID].RestoreFence {
		t.Fatal("insufficient repair cleared restore fence")
	}
}

func TestMemoryCutoverFinishRequiresZeroRemaining(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	compartmentID := testCommitCompartmentID()
	compartmentUUID := recordchain.FormatUUID(compartmentID)
	store.CreateCompartment(testCommitVaultID, compartmentUUID)
	compartment := store.compartments[testCommitVaultID+"/"+compartmentUUID]
	compartment.ResealRemaining = 1

	headerID, initialHeader := testHostedHeader(t, bytes.Repeat([]byte{3}, 16), compartmentID)
	if _, err := store.PutObject("owner", "header", testCommitVaultID, headerID, initialHeader, 0, true); err != nil {
		t.Fatal(err)
	}
	var header recordchain.Header
	if err := json.Unmarshal(initialHeader, &header); err != nil {
		t.Fatal(err)
	}
	header.Audit = append(header.Audit, recordchain.HeaderEvent{
		Type: recordchain.PrivateEventCheckpoint, PolicyGeneration: header.PolicyGeneration,
	})
	checkpointBody, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitObjects(context.Background(), "owner", "finish-incomplete", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Body: checkpointBody, Operation: CommitPut, ExpectedVersion: 1,
	}}); !errors.Is(err, ErrResealIncomplete) {
		t.Fatalf("finish while incomplete = %v, want reseal incomplete", err)
	}

	compartment.ResealRemaining = 0
	if _, err := store.CommitObjects(context.Background(), "owner", "finish", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Body: checkpointBody, Operation: CommitPut, ExpectedVersion: 1,
	}}); err != nil {
		t.Fatalf("finish resealing: %v", err)
	}
}

func TestMemoryResealBatchLimitAndRemaining(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	compartmentID := testCommitCompartmentID()
	compartmentUUID := recordchain.FormatUUID(compartmentID)
	store.CreateCompartment(testCommitVaultID, compartmentUUID)
	compartment := store.compartments[testCommitVaultID+"/"+compartmentUUID]
	compartment.PolicyGeneration = 2
	compartment.ResealRemaining = 2

	itemID, putBody := testCommitItem(t, 1)
	if _, err := store.PutObject("owner", "put", testCommitVaultID, itemID, putBody, 0, true); err != nil {
		t.Fatalf("put item: %v", err)
	}
	var put recordchain.ItemEvent
	if err := json.Unmarshal(putBody, &put); err != nil {
		t.Fatal(err)
	}
	putHash := put.Hash()
	rekey := put
	rekey.Seq = 2
	rekey.BaseSeq = 1
	rekey.Prev = putHash[:]
	rekey.Kind = recordchain.KindRekey
	rekey.PolicyGeneration = 2
	rekeyBody, err := json.Marshal(&rekey)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitObjects(context.Background(), "owner", "rekey", testCommitVaultID, []CommitEntry{{
		ObjectID: itemID, Body: rekeyBody, Operation: CommitPut, ExpectedVersion: 1,
	}}); err != nil {
		t.Fatalf("rekey commit: %v", err)
	}
	if compartment := store.compartments[testCommitVaultID+"/"+compartmentUUID]; compartment.ResealRemaining != 1 {
		t.Fatalf("reseal remaining = %d, want 1", compartment.ResealRemaining)
	}

	entries := make([]CommitEntry, 64)
	for i := range entries {
		entries[i] = CommitEntry{ObjectID: fmt.Sprintf("item.%s.%032x", compartmentUUID, i+1), Body: rekeyBody, Operation: CommitPut, ExpectedVersion: 2}
	}
	if _, err := store.CommitObjects(context.Background(), "owner", "too-many-rekeys", testCommitVaultID, entries); !errors.Is(err, ErrTooManyResealEntries) {
		t.Fatalf("64-rekey commit = %v, want too many reseal entries", err)
	}
}

func TestMemoryChangeFeedLatestAndCursor(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	store.CreateCompartment(testCommitVaultID, compartmentID)

	itemID, itemBody := testCommitItem(t, 1)
	if _, err := store.PutObject("owner", "item-one", testCommitVaultID, itemID, itemBody, 0, true); err != nil {
		t.Fatalf("put item: %v", err)
	}
	page, err := store.ListChangesContext(context.Background(), "owner", testCommitVaultID, compartmentID, 0, 100, nil)
	if err != nil {
		t.Fatalf("list changes: %v", err)
	}
	if len(page.Entries) != 1 || page.Entries[0].ObjectID != itemID || page.Entries[0].ChangeSeq != 1 {
		t.Fatalf("change page = %+v", page)
	}
	if page.NextCursor != 1 || page.HeadChangeSeq != 1 || page.RestoreEpoch < 1 {
		t.Fatalf("change cursors = %+v", page)
	}

	epoch := page.RestoreEpoch
	if _, err := store.ListChangesContext(context.Background(), "owner", testCommitVaultID, compartmentID, 2, 100, &epoch); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("after beyond head = %v", err)
	}
}

func TestMemoryRelationshipAndAuditOperations(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	store.CreateCompartment(testCommitVaultID, compartmentID)
	ctx := context.Background()

	if err := store.AddCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, "collaborator-a", true); err != nil {
		t.Fatalf("add collaborator: %v", err)
	}
	relationships, total, err := store.ListCollaboratorsContext(ctx, "owner", testCommitVaultID, compartmentID, 0, 20)
	if err != nil || total != 1 || len(relationships) != 1 || relationships[0].AccountID != "collaborator-a" {
		t.Fatalf("list collaborators = %+v, %d, %v", relationships, total, err)
	}
	audit, next, err := store.ListCompartmentAuditContext(ctx, "owner", testCommitVaultID, compartmentID, 0)
	if err != nil || next != 1 || len(audit) != 1 || audit[0].Type != "relationship_added" || audit[0].AccountID == nil || *audit[0].AccountID != "collaborator-a" {
		t.Fatalf("audit after add = %+v, %d, %v", audit, next, err)
	}

	if err := store.RemoveCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, "collaborator-a", true); err != nil {
		t.Fatalf("remove collaborator: %v", err)
	}
	relationships, total, err = store.ListCollaboratorsContext(ctx, "owner", testCommitVaultID, compartmentID, 0, 20)
	if err != nil || total != 0 || len(relationships) != 0 {
		t.Fatalf("list after remove = %+v, %d, %v", relationships, total, err)
	}
	audit, next, err = store.ListCompartmentAuditContext(ctx, "owner", testCommitVaultID, compartmentID, 0)
	if err != nil || next != 2 || len(audit) != 2 || audit[1].Type != "relationship_removed" {
		t.Fatalf("audit after remove = %+v, %d, %v", audit, next, err)
	}

	if err := store.AddCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, "collaborator-b", false); !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("add without step-up = %v", err)
	}
}

func TestMemoryCommitRotationRequiresPreconditions(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	compartmentID := testCommitCompartmentID()
	headerID, headerBody := testHostedHeader(t, bytes.Repeat([]byte{3}, 16), compartmentID)
	store.CreateCompartment(testCommitVaultID, recordchain.FormatUUID(compartmentID))
	if _, err := store.PutObject("owner", "initial-header", testCommitVaultID, headerID, headerBody, 0, true); err != nil {
		t.Fatalf("create header: %v", err)
	}

	var header recordchain.Header
	if err := json.Unmarshal(headerBody, &header); err != nil {
		t.Fatal(err)
	}
	header.PolicyGeneration = 2
	rotated, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}

	_, err = store.CommitObjects(context.Background(), "owner", "rotation-missing", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Body: rotated, Operation: CommitPut, ExpectedVersion: 1,
	}})
	if !errors.Is(err, ErrPreconditionMissing) {
		t.Fatalf("missing rotation preconditions = %v, want precondition_missing", err)
	}

	changeSeq := uint64(0)
	epoch := int64(2)
	_, err = store.CommitObjects(context.Background(), "owner", "rotation-stale", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Body: rotated, Operation: CommitPut, ExpectedVersion: 1,
		ExpectedChangeSeq: &changeSeq, ExpectedEpoch: &epoch,
	}})
	if !errors.Is(err, ErrEpochChanged) && !errors.Is(err, ErrPreconditionMissing) {
		t.Fatalf("stale rotation = %v", err)
	}
}

func TestMemoryCommitDeletesCompartmentAtomically(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	compartmentID := testCommitCompartmentID()
	headerID, headerBody := testHostedHeader(t, bytes.Repeat([]byte{3}, 16), compartmentID)
	if _, err := store.PutObject("owner", "initial-header", testCommitVaultID, headerID, headerBody, 0, true); err != nil {
		t.Fatalf("create header: %v", err)
	}

	_, err := store.CommitObjects(context.Background(), "owner", "delete-stale", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Operation: CommitDelete, ExpectedVersion: 99,
	}})
	var conflict *VersionConflictError
	if !errors.As(err, &conflict) || conflict.CurrentVersion != 1 {
		t.Fatalf("stale delete = %v, want version conflict with current 1", err)
	}
	if _, err := store.GetObject("owner", testCommitVaultID, headerID); err != nil {
		t.Fatalf("stale delete changed header: %v", err)
	}

	results, err := store.CommitObjects(context.Background(), "owner", "delete", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Operation: CommitDelete, ExpectedVersion: 1,
	}})
	if err != nil {
		t.Fatalf("delete commit: %v", err)
	}
	if len(results) != 1 || results[0].Version != 2 {
		t.Fatalf("delete result = %+v", results)
	}
	if _, err := store.GetObject("owner", testCommitVaultID, headerID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted header read = %v, want not found", err)
	}
	versions, _, err := store.ListObjectVersionsContext(context.Background(), "owner", testCommitVaultID, headerID, 0, 20)
	if err != nil || len(versions) != 2 || versions[0].Operation != "delete" {
		t.Fatalf("deleted header versions = %+v, %v", versions, err)
	}
}

func TestMemoryCommitReplay(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	itemID, itemBody := testCommitItem(t, 1)
	entries := []CommitEntry{
		{ObjectID: "root", Body: []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))},
		{ObjectID: itemID, Body: itemBody},
	}
	first, err := store.CommitObjects(context.Background(), "owner", "batch", testCommitVaultID, entries)
	if err != nil {
		t.Fatal(err)
	}
	replayed, err := store.CommitObjects(context.Background(), "owner", "batch", testCommitVaultID, entries)
	if err != nil || len(replayed) != 2 || replayed[0] != first[0] || replayed[1] != first[1] {
		t.Fatalf("replayed commit = %+v, %v", replayed, err)
	}
	changed := []CommitEntry{entries[0]}
	if _, err := store.CommitObjects(context.Background(), "owner", "batch", testCommitVaultID, changed); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("changed commit = %v, want idempotency mismatch", err)
	}
	store.CreateVault("02020202020202020202020202020202", "owner")
	if _, err := store.CommitObjects(context.Background(), "owner", "batch", "02020202020202020202020202020202", entries); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("commit key reused in another vault = %v", err)
	}
	versions, _, err := store.ListObjectVersionsContext(context.Background(), "owner", testCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 1 {
		t.Fatalf("versions after replay = %+v, %v", versions, err)
	}
	if _, err := store.PutObject("owner", "batch", testCommitVaultID, "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`)), 1, false); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("commit key reused by put = %v", err)
	}
}

func TestMemoryCommitKeyExpiryAndVaultScope(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	store.CreateVault("02020202020202020202020202020202", "owner")
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store.SetNow(func() time.Time { return now })
	if _, err := store.PutObject("owner", "key", "01010101010101010101010101010101", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)), 0, true); err != nil {
		t.Fatal(err)
	}
	entries := []CommitEntry{{ObjectID: "root", ExpectedVersion: 1, Body: []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":2}`))}}
	if _, err := store.CommitObjects(context.Background(), "owner", "key", "01010101010101010101010101010101", entries); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("put key reused by commit = %v", err)
	}
	if _, err := store.PutObject("owner", "key", "02020202020202020202020202020202", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)), 0, true); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("put key reused in another vault = %v", err)
	}
	now = now.Add(8 * 24 * time.Hour)
	if _, err := store.CommitObjects(context.Background(), "owner", "key", "01010101010101010101010101010101", entries); err != nil {
		t.Fatalf("expired key reuse = %v", err)
	}
}

func testCommitItem(t *testing.T, itemByte byte) (string, []byte) {
	t.Helper()
	nonce := make([]byte, recordchain.ItemNonceSize)
	ciphertext := make([]byte, recordchain.ItemBucket+recordchain.ItemTagSize)
	hash := recordchain.ItemBodyHash(nonce, ciphertext)
	event := &recordchain.ItemEvent{
		Format: recordchain.ItemFormat, Version: recordchain.ItemVersion,
		VaultID: bytes.Repeat([]byte{3}, 16), CompartmentID: testCommitCompartmentID(),
		ItemID: bytes.Repeat([]byte{itemByte}, 16), Seq: 1,
		Prev: make([]byte, recordchain.HashSize), Kind: recordchain.KindPut,
		PolicyGeneration: 1, BodySHA256: hash[:], Nonce: nonce, Ciphertext: ciphertext, SignerFingerprint: make([]byte, 16),
		Signature: make([]byte, recordchain.ItemSignatureSize),
	}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	return event.ObjectID(), body
}

func testCommitCompartmentID() []byte {
	id := bytes.Repeat([]byte{1}, 16)
	id[6], id[8] = 0x41, 0x81
	return id
}

func TestItemVersionConflictAndPublicObjectValidation(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	store.CreateCompartment("01010101010101010101010101010101", "compartment-a")
	_, err := store.PutObject("owner", "key", "01010101010101010101010101010101", "item.compartment-a.item-a", []byte(`{"format":"foreversafe-item","version":3}`), 0, true)
	if err == nil {
		t.Fatal("malformed item body was accepted")
	}
}

func TestMemoryRelationshipAndAuthorizationStayBound(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := NewStore()
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.SetAccount("collaborator", authz.AccountActive)
	policy.CreateVault(testCommitVaultID, "owner")
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	policy.CreateCompartment(testCommitVaultID, compartmentID)
	store.SetAuthorization(policy)
	store.CreateVault(testCommitVaultID, "owner")
	store.CreateCompartment(testCommitVaultID, compartmentID)

	if err := store.AddCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, "collaborator", true); err != nil {
		t.Fatal(err)
	}
	allowed := policy.Authorize("collaborator", authz.Target{
		Kind: authz.Compartment, VaultID: testCommitVaultID, CompartmentID: compartmentID,
	}, authz.PermissionRecordAppend)
	if allowed.Status != authz.StatusAllow {
		t.Fatalf("authorization after add = %+v", allowed)
	}

	if err := store.RemoveCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, "collaborator", true); err != nil {
		t.Fatal(err)
	}
	removed := policy.Authorize("collaborator", authz.Target{
		Kind: authz.Compartment, VaultID: testCommitVaultID, CompartmentID: compartmentID,
	}, authz.PermissionRecordAppend)
	if removed.Status != authz.StatusNotFound {
		t.Fatalf("authorization after removal = %+v", removed)
	}
}

func TestObjectReadsRespectRelationships(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	store.CreateCompartment("01010101010101010101010101010101", "compartment-a")
	store.CreateCompartment("01010101010101010101010101010101", "compartment-b")
	store.PutObject("owner", "root-key", "01010101010101010101010101010101", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","root":true}`)), 0, true)
	store.objects[objectKey("01010101010101010101010101010101", "item.compartment-a.item-a")] = &Object{
		Body: []byte(`opaque-a`), Size: 8, Version: 1,
	}

	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.SetAccount("collaborator", authz.AccountActive)
	policy.SetAccount("other", authz.AccountActive)
	policy.CreateVault("01010101010101010101010101010101", "owner")
	policy.CreateCompartment("01010101010101010101010101010101", "compartment-a")
	policy.CreateCompartment("01010101010101010101010101010101", "compartment-b")
	policy.AddCollaborator("compartment-a", "collaborator")
	store.SetAuthorization(policy)

	if _, err := store.GetObject("collaborator", "01010101010101010101010101010101", "root"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("collaborator root read = %v", err)
	}
	if _, err := store.GetObject("collaborator", "01010101010101010101010101010101", "item.compartment-b.item-b"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("collaborator cross-compartment read = %v", err)
	}
	if _, err := store.GetObject("other", "01010101010101010101010101010101", "item.compartment-a.item-a"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("unrelated account read = %v", err)
	}
	if _, err := store.GetObject("collaborator", "01010101010101010101010101010101", "item.compartment-a.item-a"); err != nil {
		t.Fatalf("related collaborator read = %v", err)
	}
}

func TestObjectVersionListAndRead(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	store.PutObject("owner", "key-1", "01010101010101010101010101010101", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`)), 0, true)
	store.PutObject("owner", "key-2", "01010101010101010101010101010101", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":2}`)), 1, false)

	versions, _, err := store.ListObjectVersionsContext(context.Background(), "owner", "01010101010101010101010101010101", "root", 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0].Version != 2 || versions[1].Version != 1 {
		t.Fatalf("versions = %+v", versions)
	}
	body, err := store.GetObjectVersionContext(context.Background(), "owner", "01010101010101010101010101010101", "root", 1)
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","v":1}`) {
		t.Fatalf("version body = %q", body)
	}
	if _, err := store.GetObjectVersionContext(context.Background(), "owner", "01010101010101010101010101010101", "root", 99); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing version = %v", err)
	}
}

func checkVersionPagination(t *testing.T, store vaultBindingStore) {
	t.Helper()
	ctx := context.Background()
	body := testCreationRoot(t, testCommitVaultID)
	for i := uint64(0); i < 3; i++ {
		if _, err := store.PutObjectContext(ctx, "owner", fmt.Sprintf("page-%d", i), testCommitVaultID, "root", body, i, i == 0); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name        string
		page, size  int
		wantVersion []uint64
	}{
		{"first", 0, 2, []uint64{3, 2}},
		{"last", 1, 2, []uint64{1}},
		{"past end", 2, 2, []uint64{}},
		{"large offset", 30000000, 100, []uint64{}},
		{"maximum page", int(^uint(0) >> 1), 1000, []uint64{}},
		{"default size", 0, 0, []uint64{3, 2, 1}},
		{"negative page", -1, 2, []uint64{3, 2}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			versions, total, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", tc.page, tc.size)
			if err != nil || total != 3 || versions == nil || len(versions) != len(tc.wantVersion) {
				t.Fatalf("versions = %+v, total = %d, err = %v", versions, total, err)
			}
			for i, want := range tc.wantVersion {
				if versions[i].Version != want {
					t.Fatalf("version[%d] = %d, want %d", i, versions[i].Version, want)
				}
			}
		})
	}
}

func TestMemoryVersionPagination(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	checkVersionPagination(t, store)
}

type historyAuthorizationStore interface {
	vaultBindingStore
	SetAuthorization(*authz.Store)
	GetObjectVersionContext(context.Context, string, string, string, uint64) ([]byte, error)
}

func checkHistoryAuthorization(t *testing.T, store historyAuthorizationStore) {
	t.Helper()
	ctx := context.Background()
	root := testCreationRoot(t, testCommitVaultID)
	itemID, item := testCommitItem(t, 1)
	if _, err := store.PutObjectContext(ctx, "owner", "root", testCommitVaultID, "root", root, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObjectContext(ctx, "owner", "item", testCommitVaultID, itemID, item, 0, true); err != nil {
		t.Fatal(err)
	}
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	policy := authz.NewStore()
	for _, account := range []string{"owner", "collaborator", "other"} {
		policy.SetAccount(account, authz.AccountActive)
	}
	policy.CreateVault(testCommitVaultID, "owner")
	policy.CreateCompartment(testCommitVaultID, compartmentID)
	if err := policy.AddCollaborator(compartmentID, "collaborator"); err != nil {
		t.Fatal(err)
	}
	store.SetAuthorization(policy)
	if _, err := store.GetObjectContext(ctx, "collaborator", testCommitVaultID, itemID); err != nil {
		t.Fatalf("collaborator latest item: %v", err)
	}
	for _, tc := range []struct {
		name, account, objectID string
		want                    error
	}{
		{"owner root", "owner", "root", nil},
		{"owner item", "owner", itemID, nil},
		{"collaborator item", "collaborator", itemID, ErrForbidden},
		{"collaborator header", "collaborator", "compartment." + compartmentID, ErrForbidden},
		{"collaborator root", "collaborator", "root", ErrNotFound},
		{"unrelated item", "other", itemID, ErrNotFound},
	} {
		t.Run(tc.name, func(t *testing.T) {
			versions, _, err := store.ListObjectVersionsContext(ctx, tc.account, testCommitVaultID, tc.objectID, 0, 20)
			if !errors.Is(err, tc.want) || (tc.want == nil && len(versions) != 1) {
				t.Fatalf("list versions = %+v, %v; want %v", versions, err, tc.want)
			}
			_, err = store.GetObjectVersionContext(ctx, tc.account, testCommitVaultID, tc.objectID, 1)
			if !errors.Is(err, tc.want) {
				t.Fatalf("get version = %v; want %v", err, tc.want)
			}
		})
	}
	missing := "item." + compartmentID + ".missing"
	if _, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, missing, 0, 20); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing object history = %v", err)
	}
	if _, err := store.GetObjectVersionContext(ctx, "owner", testCommitVaultID, missing, 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing object version = %v", err)
	}
	policy.CreateVault(testCommitVaultID, "other")
	if _, err := store.GetObjectContext(ctx, "other", testCommitVaultID, "root"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("policy owner differs from stored owner root read: %v", err)
	}
	if _, err := store.PutObjectContext(ctx, "other", "other-root", testCommitVaultID, "root", root, 1, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("policy owner differs from stored owner root write: %v", err)
	}
	headerID, header := testHostedHeader(t, bytes.Repeat([]byte{3}, 16), testCommitCompartmentID())
	if _, err := store.PutObjectContext(ctx, "other", "other-header", testCommitVaultID, headerID, header, 1, false); !errors.Is(err, ErrNotFound) {
		t.Fatalf("policy owner differs from stored owner header write: %v", err)
	}
	if _, _, err := store.ListObjectVersionsContext(ctx, "other", testCommitVaultID, "root", 0, 20); !errors.Is(err, ErrNotFound) {
		t.Fatalf("policy owner differs from stored owner list: %v", err)
	}
	if _, err := store.GetObjectVersionContext(ctx, "other", testCommitVaultID, "root", 1); !errors.Is(err, ErrNotFound) {
		t.Fatalf("policy owner differs from stored owner get: %v", err)
	}
	policy.CreateVault(testCommitVaultID, "owner")
	policy.SetAccount("owner", authz.AccountSuspended)
	if _, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("suspended owner list = %v", err)
	}
	if _, err := store.GetObjectVersionContext(ctx, "owner", testCommitVaultID, missing, 1); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("suspended owner get = %v", err)
	}
	policy.SetAccount("owner", authz.AccountActive)
	policy.FailPolicyChecks()
	if _, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20); !errors.Is(err, ErrStorage) {
		t.Fatalf("unavailable policy list = %v", err)
	}
	if _, err := store.GetObjectVersionContext(ctx, "owner", testCommitVaultID, itemID, 1); !errors.Is(err, ErrStorage) {
		t.Fatalf("unavailable policy get = %v", err)
	}
}

func TestMemoryHistoryAuthorization(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	checkHistoryAuthorization(t, store)
}

func TestCollaboratorItemWriteWithoutActiveHeaderSignerIsRejected(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	store.CreateCompartment(testCommitVaultID, "compartment-a")
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.SetAccount("collaborator", authz.AccountActive)
	policy.CreateVault(testCommitVaultID, "owner")
	compartmentUUID := recordchain.FormatUUID([]byte(strings.Repeat("\x01", 16)))
	policy.CreateCompartment(testCommitVaultID, compartmentUUID)
	policy.AddCollaborator(compartmentUUID, "collaborator")
	store.SetAuthorization(policy)

	emptyHash := sha256.Sum256(nil)
	event := &recordchain.ItemEvent{
		Format: recordchain.ItemFormat, Version: recordchain.ItemVersion,
		VaultID: []byte(strings.Repeat("\x03", 16)), CompartmentID: []byte(strings.Repeat("\x01", 16)),
		ItemID: []byte(strings.Repeat("\x02", 16)), Seq: 1,
		Prev: make([]byte, recordchain.HashSize), Kind: recordchain.KindTombstone,
		PolicyGeneration: 1, OwnerEpoch: 0, BaseSeq: 0,
		BodySHA256:        emptyHash[:],
		SignerFingerprint: make([]byte, 16),
		Signature:         make([]byte, recordchain.ItemSignatureSize),
	}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	objectID := "item." + recordchain.FormatUUID([]byte(strings.Repeat("\x01", 16))) + "." + hex.EncodeToString([]byte(strings.Repeat("\x02", 16)))
	if _, err := store.PutObject("collaborator", "key", testCommitVaultID, objectID, body, 0, true); !errors.Is(err, ErrUnauthorizedSigner) {
		t.Fatalf("unknown signer = %v", err)
	}
}

func TestItemCreateChainAndBodyHashConformance(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	store.CreateCompartment(testCommitVaultID, "compartment-a")

	compartmentID := []byte(strings.Repeat("\x01", 16))
	itemID := []byte(strings.Repeat("\x02", 16))
	objectID := "item." + recordchain.FormatUUID(compartmentID) + "." + hex.EncodeToString(itemID)
	bodyHash := recordchain.ItemBodyHash(nil, nil)
	event := &recordchain.ItemEvent{
		Format: recordchain.ItemFormat, Version: recordchain.ItemVersion,
		VaultID: []byte(strings.Repeat("\x03", 16)), CompartmentID: compartmentID,
		ItemID: itemID, Seq: 2, Prev: bytes.Repeat([]byte{0x44}, recordchain.HashSize),
		Kind: recordchain.KindTombstone, PolicyGeneration: 1, OwnerEpoch: 0,
		BodySHA256: bodyHash[:], SignerFingerprint: make([]byte, 16),
		Signature: make([]byte, recordchain.ItemSignatureSize),
	}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject("owner", "chain", testCommitVaultID, objectID, body, 0, true); !errors.Is(err, ErrChainNotExtension) {
		t.Fatalf("create chain error = %v", err)
	}

	event.Seq = 1
	event.Prev = make([]byte, recordchain.HashSize)
	event.BodySHA256 = make([]byte, recordchain.HashSize)
	body, err = json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject("owner", "hash", testCommitVaultID, objectID, body, 0, true); !errors.Is(err, ErrBodyHashMismatch) {
		t.Fatalf("body hash error = %v", err)
	}
}

func TestCollaboratorCannotWriteCompartmentHeader(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	store.CreateCompartment("01010101010101010101010101010101", "compartment-a")
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.SetAccount("collaborator", authz.AccountActive)
	policy.CreateVault("01010101010101010101010101010101", "owner")
	compartmentUUID := recordchain.FormatUUID([]byte(strings.Repeat("\x01", 16)))
	policy.CreateCompartment("01010101010101010101010101010101", compartmentUUID)
	policy.AddCollaborator(compartmentUUID, "collaborator")
	store.SetAuthorization(policy)

	objectID := "compartment." + recordchain.FormatUUID([]byte(strings.Repeat("\x01", 16)))
	if _, err := store.PutObject("collaborator", "key", "01010101010101010101010101010101", objectID, []byte(`{}`), 0, true); !errors.Is(err, ErrForbidden) {
		t.Fatalf("collaborator header write = %v", err)
	}
}

func TestItemBodyHashMustMatchOpaqueBody(t *testing.T) {
	t.Parallel()

	vaultID := make([]byte, 16)
	compartmentID := make([]byte, 16)
	itemID := make([]byte, 16)
	emptyHash := sha256.Sum256(nil)
	event := &recordchain.ItemEvent{
		Format: recordchain.ItemFormat, Version: recordchain.ItemVersion,
		VaultID: vaultID, CompartmentID: compartmentID, ItemID: itemID,
		Seq: 1, Kind: recordchain.KindTombstone,
		Prev:              make([]byte, recordchain.HashSize),
		BodySHA256:        emptyHash[:],
		SignerFingerprint: make([]byte, 16),
		Signature:         make([]byte, recordchain.ItemSignatureSize),
	}
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	objectID := event.ObjectID()
	if err := validateObject(hex.EncodeToString(vaultID), objectID, body); err != nil {
		t.Fatal(err)
	}

	event.BodySHA256 = make([]byte, recordchain.HashSize)
	body, err = json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateObject(hex.EncodeToString(vaultID), objectID, body); !errors.Is(err, ErrBodyHashMismatch) {
		t.Fatalf("body hash mismatch error = %v", err)
	}
}

func TestQuotaFailureDoesNotStore(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	store.SetQuota("owner", 3)
	if _, err := store.PutObject("owner", "key", "01010101010101010101010101010101", "root", testCreationRoot(t, "01010101010101010101010101010101"), 0, true); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("quota error = %v", err)
	}
	if _, err := store.GetObject("owner", "01010101010101010101010101010101", "root"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("object after quota failure = %v", err)
	}
}

func TestPendingVaultExpiresAfterSeventyTwoHours(t *testing.T) {
	t.Parallel()
	store := NewStore()
	base := time.Unix(2_000_000_000, 0)
	store.SetNow(func() time.Time { return base })
	if _, err := store.CreateVaultContext(context.Background(), "07070707070707070707070707070707", "owner", true); err != nil {
		t.Fatal(err)
	}
	store.SetNow(func() time.Time { return base.Add(72 * time.Hour) })
	if err := store.ActivateVaultContext(context.Background(), "07070707070707070707070707070707", "owner"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired pending activation = %v", err)
	}
	if infos, err := store.ListVaultsContext(context.Background(), "owner"); err != nil || len(infos) != 0 {
		t.Fatalf("expired pending listing = %+v, %v", infos, err)
	}
}

func TestPruneBeforeVersionAndRetentionFloor(t *testing.T) {
	t.Parallel()

	t.Run("before current is greater", func(t *testing.T) {
		t.Parallel()
		store := NewStore()
		store.CreateVault("01010101010101010101010101010101", "owner")
		if _, err := store.PutObject("owner", "prune-root", "01010101010101010101010101010101", "root",
			testCreationRoot(t, "01010101010101010101010101010101"), 0, true); err != nil {
			t.Fatal(err)
		}
		if err := store.Prune(context.Background(), "owner", "01010101010101010101010101010101", "root", 99, 0); !errors.Is(err, ErrInvalidObject) {
			t.Fatalf("before greater than current = %v", err)
		}
	})

	t.Run("latest and retention floor", func(t *testing.T) {
		t.Parallel()
		store := NewStore()
		store.CreateVault("01010101010101010101010101010101", "owner")
		if _, err := store.PutObject("owner", "prune-root", "01010101010101010101010101010101", "root",
			testCreationRoot(t, "01010101010101010101010101010101"), 0, true); err != nil {
			t.Fatal(err)
		}
		if err := store.Prune(context.Background(), "owner", "01010101010101010101010101010101", "root", 1, 0); !errors.Is(err, ErrRetentionFloor) {
			t.Fatalf("latest prune = %v", err)
		}
	})
}

func TestRestoreReadOnlyBlocksWritesUntilAuditReplayCompletes(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")

	if err := store.BeginRestore(context.Background()); err != nil {
		t.Fatal(err)
	}
	readOnly, reason := store.RecoveryStatus()
	if !readOnly || reason == "" {
		t.Fatalf("recovery status = readOnly %v reason %q", readOnly, reason)
	}
	if _, err := store.PutObject("owner", "key", "01010101010101010101010101010101", "root",
		testCreationRoot(t, "01010101010101010101010101010101"), 0, true); !errors.Is(err, ErrRestoreReadOnly) {
		t.Fatalf("write during restore = %v", err)
	}
	if err := store.CompleteRestore(context.Background()); err != nil {
		t.Fatal(err)
	}
	readOnly, reason = store.RecoveryStatus()
	if readOnly || reason != "" {
		t.Fatalf("completed recovery status = readOnly %v reason %q", readOnly, reason)
	}
	if _, err := store.PutObject("owner", "key", "01010101010101010101010101010101", "root",
		testCreationRoot(t, "01010101010101010101010101010101"), 0, true); err != nil {
		t.Fatalf("write after restore = %v", err)
	}
}

func TestRestoreReadOnlyFailsClosedOnIncompleteAudit(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.audits["vault-a/compartment-a"] = []AuditEntryInfo{{AuditSeq: 1}, {AuditSeq: 3}}
	if err := store.BeginRestore(context.Background()); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteRestore(context.Background()); !errors.Is(err, ErrStorage) {
		t.Fatalf("complete incomplete audit = %v", err)
	}
	readOnly, reason := store.RecoveryStatus()
	if !readOnly || reason == "" {
		t.Fatalf("failed recovery status = readOnly %v reason %q", readOnly, reason)
	}
}

func TestSoftDeleteAndPruneFloor(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	store.PutObject("owner", "key", "01010101010101010101010101010101", "root", testCreationRoot(t, "01010101010101010101010101010101"), 0, true)
	if err := store.SoftDeleteVault(context.Background(), "01010101010101010101010101010101", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetObject("owner", "01010101010101010101010101010101", "root"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("soft-deleted vault read = %v", err)
	}
	store.RestoreVault(context.Background(), "01010101010101010101010101010101", "owner")
	if _, err := store.GetObject("owner", "01010101010101010101010101010101", "root"); err != nil {
		t.Fatal(err)
	}
	store.PutObject("owner", "key-2", "01010101010101010101010101010101", "root", testCreationRoot(t, "01010101010101010101010101010101"), 1, false)
	if err := store.Prune(context.Background(), "owner", "01010101010101010101010101010101", "root", 2, 0); !errors.Is(err, ErrRetentionFloor) {
		t.Fatalf("prune error = %v", err)
	}
}

func TestHTTPRestoreReadOnlyResponse(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	if err := store.BeginRestore(context.Background()); err != nil {
		t.Fatal(err)
	}
	live := httptest.NewRecorder()
	NewHTTPServer(store).ServeHTTP(live, httptest.NewRequest(http.MethodGet, "/live", nil))
	if live.Code != http.StatusOK {
		t.Fatalf("/live during restore = %d", live.Code)
	}
	ready := httptest.NewRecorder()
	NewHTTPServer(store).ServeHTTP(ready, httptest.NewRequest(http.MethodGet, "/ready", nil))
	if ready.Code != http.StatusServiceUnavailable {
		t.Fatalf("/ready during restore = %d %s", ready.Code, ready.Body.String())
	}
	req := httptest.NewRequest(http.MethodPut, "/api/v1/vaults/01010101010101010101010101010101/objects/root", bytes.NewReader(testCreationRoot(t, "01010101010101010101010101010101")))
	req.Header.Set("X-Foreversafe-Account", "owner")
	req.Header.Set("Idempotency-Key", "restore-key")
	req.Header.Set("If-None-Match", "*")
	response := httptest.NewRecorder()
	NewHTTPServer(store).ServeHTTP(response, req)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("restore read-only status = %d %s", response.Code, response.Body.String())
	}
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil || problem.Code != "restore_read_only" {
		t.Fatalf("restore read-only problem = %v %s", err, response.Body.String())
	}
}

func TestHTTPObjectContract(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault("01010101010101010101010101010101", "owner")
	server := NewHTTPServer(store)

	req := httptest.NewRequest(http.MethodPut, "/api/v1/vaults/01010101010101010101010101010101/objects/root", strings.NewReader(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"ok"}`)))
	req.Header.Set("X-Foreversafe-Account", "owner")
	req.Header.Set("Idempotency-Key", "key-1")
	req.Header.Set("If-None-Match", "*")
	resp := httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusCreated {
		t.Fatalf("create status = %d, body = %s", resp.Code, resp.Body.String())
	}

	req = httptest.NewRequest(http.MethodGet, "/api/v1/vaults/01010101010101010101010101010101/objects/root", nil)
	req.Header.Set("X-Foreversafe-Account", "owner")
	resp = httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusOK || resp.Header().Get("ETag") == "" ||
		resp.Header().Get("Foreversafe-Body-Sha256") == "" || resp.Body.String() != testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"ok"}`) {
		t.Fatalf("get status = %d headers = %v body = %q", resp.Code, resp.Header(), resp.Body.String())
	}
	req = httptest.NewRequest(http.MethodGet, "/api/v1/vaults/01010101010101010101010101010101/objects/root", nil)
	resp = httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated status = %d", resp.Code)
	}
}

func TestLegacyHTTPRejectsMismatchedVaultID(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.CreateVault(testCommitVaultID, "owner")
	itemID, _, wrongBody := testItemFromDifferentVault(t, 1)
	req := httptest.NewRequest(http.MethodPut, "/api/v1/vaults/"+testCommitVaultID+"/objects/"+itemID, bytes.NewReader(wrongBody))
	req.Header.Set("X-Foreversafe-Account", "owner")
	req.Header.Set("Idempotency-Key", "mismatched")
	req.Header.Set("If-None-Match", "*")
	response := httptest.NewRecorder()
	NewHTTPServer(store).ServeHTTP(response, req)
	var problem struct {
		Code string `json:"code"`
	}
	if err := json.Unmarshal(response.Body.Bytes(), &problem); err != nil {
		t.Fatal(err)
	}
	if response.Code != http.StatusUnprocessableEntity || problem.Code != "vault_id_mismatch" {
		t.Fatalf("mismatch response = %d, %s", response.Code, response.Body.String())
	}
}
