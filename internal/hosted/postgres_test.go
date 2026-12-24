package hosted

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/appexuk/foreversafe/internal/authz"
	fscrypto "github.com/appexuk/foreversafe/internal/crypto"
	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/hosted/migrations"
	"github.com/appexuk/foreversafe/internal/recordchain"
	"github.com/appexuk/foreversafe/internal/vault"
	_ "github.com/jackc/pgx/v5/stdlib"
)

var commitSchemaCounter atomic.Uint64

func newCommitPostgres(t *testing.T) *PostgresStore {
	t.Helper()
	dsn := os.Getenv("FOREVERSAFE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=/tmp port=5432 user=vanilla dbname=postgres sslmode=disable"
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close() })
	ctx := context.Background()
	if err := admin.PingContext(ctx); err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	schema := fmt.Sprintf("hosted_commit_%d_%d", os.Getpid(), commitSchemaCounter.Add(1))
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if _, err := admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE"); err != nil {
			t.Errorf("drop schema: %v", err)
		}
	})
	store, err := OpenPostgres(dsn + " search_path=" + schema)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVault(ctx, testCommitVaultID, "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	headerID := "compartment." + compartmentID
	if _, err := store.db.ExecContext(ctx,
		`INSERT INTO hosted_compartments(vault_id, compartment_id) VALUES ($1, $2)`,
		testCommitVaultID, compartmentID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO hosted_objects(vault_id, object_id, current_version, state, body_hash, size_bytes, kind, updated_at)
		VALUES ($1, $2, 1, 'active', 'fixture', 0, 'compartment', NOW())`, testCommitVaultID, headerID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO hosted_object_versions(vault_id, object_id, version, body, body_hash, size_bytes, operation, created_at)
		VALUES ($1, $2, 1, ''::bytea, 'fixture', 0, 'put', NOW())`, testCommitVaultID, headerID); err != nil {
		t.Fatal(err)
	}
	return store
}

func TestPostgresCommitDeletesCompartmentAtomically(t *testing.T) {
	t.Parallel()

	store := newCommitPostgres(t)
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	headerID := "compartment." + compartmentID
	ctx := context.Background()

	_, err := store.CommitObjects(ctx, "owner", "delete-stale", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Operation: CommitDelete, ExpectedVersion: 99,
	}})
	var conflict *VersionConflictError
	if !errors.As(err, &conflict) || conflict.CurrentVersion != 1 {
		t.Fatalf("stale delete = %v, want version conflict with current 1", err)
	}

	results, err := store.CommitObjects(ctx, "owner", "delete", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Operation: CommitDelete, ExpectedVersion: 1,
	}})
	if err != nil {
		t.Fatalf("delete commit: %v", err)
	}
	if len(results) != 1 || results[0].Version != 2 {
		t.Fatalf("delete result = %+v", results)
	}
	replay, err := store.CommitObjects(ctx, "owner", "delete", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Operation: CommitDelete, ExpectedVersion: 1,
	}})
	if err != nil || len(replay) != 1 || replay[0].Version != 2 {
		t.Fatalf("delete replay = %+v, %v", replay, err)
	}
	if _, err := store.GetObject(ctx, "owner", testCommitVaultID, headerID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted header read = %v, want not found", err)
	}
	var state, operation string
	var version int64
	if err := store.db.QueryRowContext(ctx,
		`SELECT state FROM hosted_objects WHERE vault_id=$1 AND object_id=$2`,
		testCommitVaultID, headerID).Scan(&state); err != nil {
		t.Fatalf("read deleted object state: %v", err)
	}
	if err := store.db.QueryRowContext(ctx,
		`SELECT version, operation FROM hosted_object_versions WHERE vault_id=$1 AND object_id=$2 ORDER BY version DESC LIMIT 1`,
		testCommitVaultID, headerID).Scan(&version, &operation); err != nil {
		t.Fatalf("read deleted object version: %v", err)
	}
	if state != "deleted" || version != 2 || operation != "delete" {
		t.Fatalf("deleted state = %q, version = %d, operation = %q", state, version, operation)
	}
}

func TestPostgresRepairRequiresReviewedRemovals(t *testing.T) {
	t.Parallel()

	store := newCommitPostgres(t)
	ctx := context.Background()
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	headerID := "compartment." + compartmentID
	accountID := "collaborator"
	if err := store.AddCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, accountID, true); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, accountID, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx,
		`UPDATE hosted_compartments SET restore_fence=TRUE WHERE vault_id=$1 AND compartment_id=$2`,
		testCommitVaultID, compartmentID); err != nil {
		t.Fatal(err)
	}

	header := &recordchain.Header{
		Format: recordchain.HeaderFormat, Version: recordchain.HeaderVersion,
		VaultID: bytes.Repeat([]byte{3}, 16), CompartmentID: testCommitCompartmentID(), PolicyGeneration: 1,
		OwnerWrap: recordchain.PrivateOwnerWrap{Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.LadderCiphertextSize)},
		Content:   recordchain.Content{Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.ItemBucket+recordchain.ItemTagSize)},
		Audit:     []recordchain.HeaderEvent{{Type: recordchain.PrivateEventCreated, PolicyGeneration: 1}},
	}
	body, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx,
		`UPDATE hosted_objects SET body_hash=$3,size_bytes=$4 WHERE vault_id=$1 AND object_id=$2`,
		testCommitVaultID, headerID, fmt.Sprintf("%x", sha256.Sum256(body)), len(body)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx,
		`UPDATE hosted_object_versions SET body=$3,body_hash=$4,size_bytes=$5 WHERE vault_id=$1 AND object_id=$2 AND version=1`,
		testCommitVaultID, headerID, body, fmt.Sprintf("%x", sha256.Sum256(body)), len(body)); err != nil {
		t.Fatal(err)
	}

	reviewed := uint64(1)
	if _, err := store.CommitObjects(ctx, "owner", "repair-insufficient", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Body: body, Operation: CommitPut, ExpectedVersion: 1, ReviewedAuditSeq: &reviewed,
	}}); !errors.Is(err, ErrRestoreFence) {
		t.Fatalf("insufficient repair = %v, want restore fence", err)
	}
	reviewed = 2
	if _, err := store.CommitObjects(ctx, "owner", "repair-sufficient", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Body: body, Operation: CommitPut, ExpectedVersion: 1, ReviewedAuditSeq: &reviewed,
	}}); err != nil {
		t.Fatalf("sufficient repair: %v", err)
	}
	var fenced bool
	if err := store.db.QueryRowContext(ctx,
		`SELECT restore_fence FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2`,
		testCommitVaultID, compartmentID).Scan(&fenced); err != nil {
		t.Fatal(err)
	}
	if fenced {
		t.Fatal("sufficient repair left restore fence set")
	}
}

func TestPostgresRotationGraceAndOverdue(t *testing.T) {
	t.Parallel()

	store := newCommitPostgres(t)
	ctx := context.Background()
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	itemID, body := testPostgresCollaborator(t, store)
	insertTestRelationship(t, store)
	now := time.Unix(2_000_000_000, 0)
	if _, err := store.db.ExecContext(ctx,
		`UPDATE hosted_compartments SET rotation_pending_since=$3 WHERE vault_id=$1 AND compartment_id=$2`,
		testCommitVaultID, compartmentID, now); err != nil {
		t.Fatal(err)
	}
	store.SetNow(func() time.Time { return now.Add(6 * 24 * time.Hour) })
	if _, err := store.PutObject(ctx, "collaborator", "within-grace", testCommitVaultID, itemID, body, 0, true); err != nil {
		t.Fatalf("within-grace write = %v", err)
	}
	store.SetNow(func() time.Time { return now.Add(8 * 24 * time.Hour) })
	if _, err := store.PutObject(ctx, "collaborator", "after-grace", testCommitVaultID, itemID, body, 0, true); !errors.Is(err, ErrRotationOverdue) {
		t.Fatalf("after-grace write = %v", err)
	}
}

func TestPostgresResealCountAndDecrement(t *testing.T) {
	t.Parallel()

	store := newCommitPostgres(t)
	ctx := context.Background()
	compartmentID := testCommitCompartmentID()
	compartment := recordchain.FormatUUID(compartmentID)
	headerID := "compartment." + compartment

	header := &recordchain.Header{
		Format: recordchain.HeaderFormat, Version: recordchain.HeaderVersion,
		VaultID: bytes.Repeat([]byte{3}, 16), CompartmentID: compartmentID, PolicyGeneration: 1,
		OwnerWrap: recordchain.PrivateOwnerWrap{Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.LadderCiphertextSize)},
		Content:   recordchain.Content{Nonce: make([]byte, recordchain.ItemNonceSize), Ciphertext: make([]byte, recordchain.ItemBucket+recordchain.ItemTagSize)},
		Audit:     []recordchain.HeaderEvent{{Type: recordchain.PrivateEventCreated, PolicyGeneration: 1}},
	}
	headerBody, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	headerHash := fmt.Sprintf("%x", sha256.Sum256(headerBody))
	if _, err := store.db.ExecContext(ctx,
		`UPDATE hosted_objects SET body_hash=$3,size_bytes=$4,state='active' WHERE vault_id=$1 AND object_id=$2`,
		testCommitVaultID, headerID, headerHash, len(headerBody)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx,
		`UPDATE hosted_object_versions SET body=$3,body_hash=$4,size_bytes=$5 WHERE vault_id=$1 AND object_id=$2 AND version=1`,
		testCommitVaultID, headerID, headerBody, headerHash, len(headerBody)); err != nil {
		t.Fatal(err)
	}

	itemID, putBody := testCommitItem(t, 70)
	if _, err := store.PutObject(ctx, "owner", "put-live", testCommitVaultID, itemID, putBody, 0, true); err != nil {
		t.Fatalf("put live item: %v", err)
	}

	header.PolicyGeneration = 2
	rotatedBody, err := json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	changeSeq := uint64(1)
	epoch := int64(0)
	if _, err := store.CommitObjects(ctx, "owner", "rotate-reseal", testCommitVaultID, []CommitEntry{{
		ObjectID: headerID, Body: rotatedBody, Operation: CommitPut, ExpectedVersion: 1,
		ExpectedChangeSeq: &changeSeq, ExpectedEpoch: &epoch,
	}}); err != nil {
		var conflict *VersionConflictError
		if errors.As(err, &conflict) {
			t.Fatalf("rotate header: %v currentVersion=%d", err, conflict.CurrentVersion)
		}
		t.Fatalf("rotate header: %v", err)
	}
	var remaining int32
	if err := store.db.QueryRowContext(ctx,
		`SELECT reseal_remaining FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2`,
		testCommitVaultID, compartment).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 1 {
		t.Fatalf("reseal remaining after rotation = %d, want 1", remaining)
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
	if _, err := store.CommitObjects(ctx, "owner", "publish-rekey", testCommitVaultID, []CommitEntry{{
		ObjectID: itemID, Body: rekeyBody, Operation: CommitPut, ExpectedVersion: 1,
	}}); err != nil {
		t.Fatalf("publish rekey: %v", err)
	}
	if err := store.db.QueryRowContext(ctx,
		`SELECT reseal_remaining FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2`,
		testCommitVaultID, compartment).Scan(&remaining); err != nil {
		t.Fatal(err)
	}
	if remaining != 0 {
		t.Fatalf("reseal remaining after rekey = %d, want 0", remaining)
	}
}

func TestPostgresSecurityEventRetention(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	for _, recordedAt := range []time.Time{now.Add(-366 * 24 * time.Hour), now.Add(-30 * 24 * time.Hour)} {
		if _, err := store.db.ExecContext(ctx, `
			INSERT INTO hosted_security_events(recorded_at,event_type,account_id,vault_id,object_id,action,outcome)
			VALUES ($1,'accepted_write','owner',$2,'root','put','accepted')`,
			recordedAt, testCommitVaultID); err != nil {
			t.Fatal(err)
		}
	}
	if err := store.PurgeSecurityEvents(ctx, now.Add(-365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := store.db.QueryRowContext(ctx,
		`SELECT COUNT(*) FROM hosted_security_events WHERE vault_id=$1`, testCommitVaultID).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("security event count after purge = %d, want 1", count)
	}
}

func TestPostgresAcceptedWriteSecurityEvent(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	body := testCreationRoot(t, testCommitVaultID)
	result, err := store.PutObject(ctx, "owner", "accepted-write-event", testCommitVaultID, "root", body, 0, true)
	if err != nil {
		t.Fatal(err)
	}
	events, err := store.ListSecurityEventsContext(ctx, testCommitVaultID, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("security events = %+v", events)
	}
	event := events[0]
	if event.Type != SecurityEventAcceptedWrite || event.AccountID != "owner" ||
		event.ObjectID != "root" || event.Action != "put" || event.Outcome != "accepted" ||
		event.Version != result.Version || event.BodySHA256 != fmt.Sprintf("%x", result.BodySHA256) {
		t.Fatalf("security event = %+v", event)
	}
	limited, err := store.ListSecurityEventsContext(ctx, testCommitVaultID, 1)
	if err != nil {
		t.Fatal(err)
	}
	if len(limited) != 1 {
		t.Fatalf("bounded security events = %+v", limited)
	}
}

func TestPostgresRelationshipEventsAndKeyEvents(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	accountID := "11111111-1111-1111-1111-111111111111"
	if err := store.AddCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, accountID, true); err != nil {
		t.Fatal(err)
	}
	events, err := store.ListSecurityEventsContext(ctx, testCommitVaultID, 100)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Type == SecurityEventRelationship && event.Action == "add" &&
			event.Outcome == "accepted" && event.AccountID == "owner" {
			found = true
		}
	}
	if !found {
		t.Fatalf("relationship add event missing: %+v", events)
	}
	if err := store.RemoveCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, accountID, true); err != nil {
		t.Fatal(err)
	}
	events, err = store.ListSecurityEventsContext(ctx, testCommitVaultID, 100)
	if err != nil {
		t.Fatal(err)
	}
	found = false
	for _, event := range events {
		if event.Type == SecurityEventRelationship && event.Action == "remove" &&
			event.Outcome == "accepted" && event.AccountID == "owner" {
			found = true
		}
	}
	if !found {
		t.Fatalf("relationship remove event missing: %+v", events)
	}
}

func TestPostgresRelationshipRemovalRollsBackWhenAuditUnavailable(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())
	insertTestRelationship(t, store)
	if _, err := store.db.ExecContext(ctx, `
		CREATE FUNCTION reject_compartment_audit() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'audit unavailable'; END $$;
		CREATE TRIGGER reject_compartment_audit BEFORE INSERT ON hosted_compartment_audit
		FOR EACH ROW EXECUTE FUNCTION reject_compartment_audit()`); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, "collaborator", true); err == nil {
		t.Fatal("removal with unavailable audit succeeded")
	}
	var removedAt sql.NullTime
	var pending sql.NullTime
	if err := store.db.QueryRowContext(ctx,
		`SELECT removed_at FROM hosted_relationships WHERE vault_id=$1 AND compartment_id=$2 AND account_id='collaborator'`,
		testCommitVaultID, compartmentID).Scan(&removedAt); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx,
		`SELECT rotation_pending_since FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2`,
		testCommitVaultID, compartmentID).Scan(&pending); err != nil {
		t.Fatal(err)
	}
	if removedAt.Valid || pending.Valid {
		t.Fatalf("failed removal changed state: removed=%v pending=%v", removedAt, pending)
	}
}

func TestPostgresRelationshipAndAuditOperations(t *testing.T) {
	t.Parallel()

	store := newCommitPostgres(t)
	ctx := context.Background()
	compartmentID := recordchain.FormatUUID(testCommitCompartmentID())

	if err := store.AddCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, "11111111-1111-1111-1111-111111111111", true); err != nil {
		t.Fatalf("add collaborator: %v", err)
	}
	relationships, total, err := store.ListCollaboratorsContext(ctx, "owner", testCommitVaultID, compartmentID, 0, 20)
	if err != nil || total != 1 || len(relationships) != 1 {
		t.Fatalf("list collaborators = %+v, %d, %v", relationships, total, err)
	}
	audit, next, err := store.ListCompartmentAuditContext(ctx, "owner", testCommitVaultID, compartmentID, 0)
	if err != nil || next != 1 || len(audit) != 1 || audit[0].Type != "relationship_added" {
		t.Fatalf("audit after add = %+v, %d, %v", audit, next, err)
	}

	if err := store.RemoveCollaboratorContext(ctx, "owner", testCommitVaultID, compartmentID, "11111111-1111-1111-1111-111111111111", true); err != nil {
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
	headerID := "compartment." + compartmentID
	object, err := store.GetObject(ctx, "owner", testCommitVaultID, headerID)
	if err != nil {
		t.Fatalf("get pending header: %v", err)
	}
	if !object.RotationPending {
		t.Fatal("pending header flag was not returned")
	}
	_, objects, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
	if err != nil {
		t.Fatalf("list pending objects: %v", err)
	}
	found := false
	for _, object := range objects {
		if object.ObjectID == headerID {
			found = true
			if !object.RotationPending || object.RotationPendingSince.IsZero() {
				t.Fatalf("pending header summary = %+v", object)
			}
		}
	}
	if !found {
		t.Fatal("pending header missing from object summary")
	}
}

func TestPostgresConflictSnapshots(t *testing.T) {
	t.Parallel()
	checkConflictSnapshots(t, newCommitPostgres(t), testCommitVaultID)
}

func TestPostgresWriteAuthorizationOrdering(t *testing.T) {
	t.Parallel()
	checkWriteAuthorizationOrdering(t, func(t *testing.T) authorizationOrderingStore {
		return newCommitPostgres(t)
	})
}

func TestPostgresAuthorizationFailureReleasesPolicy(t *testing.T) {
	t.Parallel()
	checkAuthorizationFailureReleasesPolicy(t, newCommitPostgres(t))
}

func TestPostgresHistoryAuthorization(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	insertTestRelationship(t, store)
	checkHistoryAuthorization(t, store)
}

func insertTestRelationship(t *testing.T, store *PostgresStore) {
	t.Helper()
	_, err := store.db.ExecContext(context.Background(), `INSERT INTO hosted_relationships
		(vault_id, compartment_id, account_id, added_by, added_at) VALUES ($1, $2, 'collaborator', 'owner', NOW())`,
		testCommitVaultID, recordchain.FormatUUID(testCommitCompartmentID()))
	if err != nil {
		t.Fatal(err)
	}
}

func testPostgresCollaborator(t *testing.T, store *PostgresStore) (string, []byte) {
	t.Helper()
	key, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), bytes.Repeat([]byte{7}, 32))
	if err != nil {
		t.Fatal(err)
	}
	vaultID := enc.VaultID(bytes.Repeat([]byte{3}, 16))
	compartmentID := enc.CompartmentID(testCommitCompartmentID())
	kem := make([]byte, recordchain.KEMPublicSize)
	public := key.PublicKey().Bytes()
	fingerprint := recordchain.CompartmentFingerprint(vaultID, compartmentID, kem, public)
	headerID, raw := testHostedHeader(t, vaultID[:], compartmentID[:])
	var header recordchain.Header
	if err := json.Unmarshal(raw, &header); err != nil {
		t.Fatal(err)
	}
	header.Slots = []recordchain.CompartmentSlot{{
		Index: 1, Fingerprint: fingerprint[:], KEMPublic: kem, SigPublic: public, Wrapped: []byte{1},
	}}
	header.Audit = []recordchain.HeaderEvent{{
		Type: recordchain.PrivateEventRecipientEnrolled, PolicyGeneration: 1,
		Payload: enc.Enc(enc.U32(1), fingerprint[:]),
	}}
	raw, err = json.Marshal(header)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(context.Background(), `UPDATE hosted_object_versions SET body=$1 WHERE vault_id=$2 AND object_id=$3 AND version=1`, raw, testCommitVaultID, headerID); err != nil {
		t.Fatal(err)
	}
	itemID, raw := testCommitItem(t, 11)
	var event recordchain.ItemEvent
	if err := json.Unmarshal(raw, &event); err != nil {
		t.Fatal(err)
	}
	event.SignerFingerprint = fingerprint[:]
	event.Signature, err = key.SignDeterministic(event.Message(), &mldsa.Options{Context: recordchain.ItemAuditContext})
	if err != nil {
		t.Fatal(err)
	}
	raw, err = json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.SetAccount("collaborator", authz.AccountActive)
	policy.CreateVault(testCommitVaultID, "owner")
	compartment := recordchain.FormatUUID(compartmentID[:])
	policy.CreateCompartment(testCommitVaultID, compartment)
	if err := policy.AddCollaborator(compartment, "collaborator"); err != nil {
		t.Fatal(err)
	}
	store.SetAuthorization(policy)
	return itemID, raw
}

func TestPostgresCollaboratorRequiresDurableRelationship(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	itemID, body := testPostgresCollaborator(t, store)
	other := &PostgresStore{db: store.db, txq: store.txq, now: time.Now}
	testPostgresCollaborator(t, other)
	ctx := context.Background()
	headerID := "compartment." + recordchain.FormatUUID(testCommitCompartmentID())
	if _, err := store.GetObject(ctx, "collaborator", testCommitVaultID, headerID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("read without relationship = %v", err)
	}
	if _, err := store.PutObject(ctx, "collaborator", "write", testCommitVaultID, itemID, body, 0, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("write without relationship = %v", err)
	}
	insertTestRelationship(t, store)
	if _, err := store.PutObject(ctx, "collaborator", "write", testCommitVaultID, itemID, body, 0, true); err != nil {
		t.Fatalf("active relationship write: %v", err)
	}
	if _, err := store.GetObject(ctx, "collaborator", testCommitVaultID, itemID); err != nil {
		t.Fatalf("active relationship read: %v", err)
	}
	if _, err := other.GetObject(ctx, "collaborator", testCommitVaultID, itemID); err != nil {
		t.Fatalf("second instance read: %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE hosted_relationships SET removed_at=NOW() WHERE vault_id=$1`, testCommitVaultID); err != nil {
		t.Fatal(err)
	}
	for _, instance := range []*PostgresStore{store, other} {
		if _, err := instance.GetObject(ctx, "collaborator", testCommitVaultID, itemID); !errors.Is(err, ErrNotFound) {
			t.Fatalf("read after removal = %v", err)
		}
	}
	if _, err := store.PutObject(ctx, "collaborator", "write", testCommitVaultID, itemID, body, 0, true); !errors.Is(err, ErrNotFound) {
		t.Fatalf("replay after removal = %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `ALTER TABLE hosted_relationships RENAME TO unavailable_relationships`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetObject(ctx, "collaborator", testCommitVaultID, itemID); err == nil || errors.Is(err, ErrNotFound) {
		t.Fatalf("unavailable relationship store must return a storage error: %v", err)
	}
}

func waitForPostgresBlock(t *testing.T, ctx context.Context, db *sql.DB, query string, pid int) {
	t.Helper()
	for {
		var blocked bool
		if err := db.QueryRowContext(ctx, query, pid).Scan(&blocked); err != nil {
			t.Fatal(err)
		}
		if blocked {
			return
		}
		select {
		case <-ctx.Done():
			t.Fatal("PostgreSQL operation did not block")
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestPostgresCollaboratorRevocationOrdering(t *testing.T) {
	t.Parallel()
	for _, order := range []string{"write-first", "revoke-first"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			store := newCommitPostgres(t)
			itemID, body := testPostgresCollaborator(t, store)
			insertTestRelationship(t, store)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			conn, err := store.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var pid int
			if err := conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			write := func() <-chan error {
				done := make(chan error, 1)
				go func() {
					_, err := store.PutObject(ctx, "collaborator", "ordered", testCommitVaultID, itemID, body, 0, true)
					done <- err
				}()
				return done
			}
			if order == "revoke-first" {
				tx, err := conn.BeginTx(ctx, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer tx.Rollback()
				if _, err := tx.ExecContext(ctx, `UPDATE hosted_relationships SET removed_at=NOW() WHERE vault_id=$1`, testCommitVaultID); err != nil {
					t.Fatal(err)
				}
				done := write()
				waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid)
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				if err := <-done; !errors.Is(err, ErrNotFound) {
					t.Fatalf("write after committed removal = %v", err)
				}
				var count int
				if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_idempotency WHERE account_id='collaborator'`).Scan(&count); err != nil || count != 0 {
					t.Fatalf("rolled-back idempotency rows = %d, %v", count, err)
				}
				if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_objects WHERE vault_id=$1 AND object_id=$2`, testCommitVaultID, itemID).Scan(&count); err != nil || count != 0 {
					t.Fatalf("rolled-back objects = %d, %v", count, err)
				}
				return
			}
			if _, err := store.db.ExecContext(ctx, `CREATE FUNCTION block_relationship_commit() RETURNS trigger
				LANGUAGE plpgsql AS $$ BEGIN
				PERFORM pg_advisory_xact_lock(hashtextextended(current_schema(), 0));
				RETURN NEW;
				END $$`); err != nil {
				t.Fatal(err)
			}
			if _, err := store.db.ExecContext(ctx, `CREATE CONSTRAINT TRIGGER block_relationship_commit
				AFTER INSERT ON hosted_object_versions DEFERRABLE INITIALLY DEFERRED
				FOR EACH ROW EXECUTE FUNCTION block_relationship_commit()`); err != nil {
				t.Fatal(err)
			}
			if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended(current_schema(), 0))`); err != nil {
				t.Fatal(err)
			}
			locked := true
			defer func() {
				if locked {
					_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(hashtextextended(current_schema(), 0))`)
				}
			}()
			done := write()
			waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid)
			revoker, err := store.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer revoker.Close()
			var revokerPID int
			if err := revoker.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&revokerPID); err != nil {
				t.Fatal(err)
			}
			revoked := make(chan error, 1)
			go func() {
				_, err := revoker.ExecContext(ctx, `UPDATE hosted_relationships SET removed_at=NOW() WHERE vault_id=$1`, testCommitVaultID)
				revoked <- err
			}()
			waitForPostgresBlock(t, ctx, store.db, `SELECT cardinality(pg_blocking_pids($1)) > 0`, revokerPID)
			if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(hashtextextended(current_schema(), 0))`); err != nil {
				t.Fatal(err)
			}
			locked = false
			if err := <-done; err != nil {
				t.Fatalf("in-flight write: %v", err)
			}
			if err := <-revoked; err != nil {
				t.Fatalf("revocation: %v", err)
			}
			if _, err := store.PutObject(ctx, "collaborator", "ordered", testCommitVaultID, itemID, body, 0, true); !errors.Is(err, ErrNotFound) {
				t.Fatalf("replay after revocation = %v", err)
			}
		})
	}
}

func TestPostgresVersionPagination(t *testing.T) {
	t.Parallel()
	checkVersionPagination(t, newCommitPostgres(t))
}

func TestPostgresItemWritesAdvanceChangeFeedAtomically(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	itemID, body := testCommitItem(t, 31)
	first, err := store.PutObject(ctx, "owner", "item", testCommitVaultID, itemID, body, 0, true)
	if err != nil || first.ChangeSeq != 1 {
		t.Fatalf("first item = %+v, %v", first, err)
	}
	replayed, err := store.PutObject(ctx, "owner", "item", testCommitVaultID, itemID, body, 0, true)
	if err != nil || replayed != first {
		t.Fatalf("replayed put = %+v, %v", replayed, err)
	}
	successor := testTombstoneSuccessor(t, body)
	otherID, otherBody := testCommitItem(t, 32)
	entries := []CommitEntry{
		{ObjectID: itemID, Body: successor, ExpectedVersion: 1},
		{ObjectID: otherID, Body: otherBody},
	}
	results, err := store.CommitObjects(ctx, "owner", "batch", testCommitVaultID, entries)
	if err != nil || len(results) != 2 || results[0].ChangeSeq != 2 || results[1].ChangeSeq != 3 {
		t.Fatalf("commit = %+v, %v", results, err)
	}
	if replayed, err := store.CommitObjects(ctx, "owner", "batch", testCommitVaultID, entries); err != nil || len(replayed) != 2 || replayed[0] != results[0] || replayed[1] != results[1] {
		t.Fatalf("replayed commit = %+v, %v", replayed, err)
	}
	event, err := recordchain.ParseItemEvent(successor)
	if err != nil {
		t.Fatal(err)
	}
	eventHash := event.Hash()
	var seq int64
	var hash, kind string
	if err := store.db.QueryRowContext(ctx, `SELECT change_seq, event_hash, event_kind FROM hosted_objects WHERE vault_id=$1 AND object_id=$2`,
		testCommitVaultID, itemID).Scan(&seq, &hash, &kind); err != nil {
		t.Fatal(err)
	}
	if seq != 2 || hash != fmt.Sprintf("%x", eventHash) || kind != recordchain.KindTombstone {
		t.Fatalf("latest item metadata = %d, %s, %s", seq, hash, kind)
	}
	rows, err := store.db.QueryContext(ctx, `SELECT change_seq, object_id, object_version, kind FROM hosted_change_entries
		WHERE vault_id=$1 AND compartment_id=$2 ORDER BY change_seq`, testCommitVaultID, compartment)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for _, want := range []struct {
		seq     int64
		id      string
		version int
		kind    string
	}{{1, itemID, 1, recordchain.KindPut}, {2, itemID, 2, recordchain.KindTombstone}, {3, otherID, 1, recordchain.KindPut}} {
		if !rows.Next() {
			t.Fatalf("missing feed entry %+v: %v", want, rows.Err())
		}
		var got struct {
			seq     int64
			id      string
			version int
			kind    string
		}
		if err := rows.Scan(&got.seq, &got.id, &got.version, &got.kind); err != nil || got != want {
			t.Fatalf("feed entry = %+v, %v; want %+v", got, err, want)
		}
	}
	if rows.Next() || rows.Err() != nil {
		t.Fatalf("unexpected extra feed entries: %v", rows.Err())
	}
	if err := rows.Close(); err != nil {
		t.Fatal(err)
	}
	thirdID, thirdBody := testCommitItem(t, 33)
	_, err = store.CommitObjects(ctx, "owner", "rollback", testCommitVaultID, []CommitEntry{
		{ObjectID: thirdID, Body: thirdBody},
		{ObjectID: otherID, Body: otherBody, ExpectedVersion: 9},
	})
	if !errors.Is(err, ErrVersionConflict) {
		t.Fatalf("failed commit = %v", err)
	}
	var count int
	if err := store.db.QueryRowContext(ctx, `SELECT change_seq FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2`,
		testCommitVaultID, compartment).Scan(&seq); err != nil || seq != 3 {
		t.Fatalf("sequence after rollback = %d, %v", seq, err)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_change_entries WHERE vault_id=$1`, testCommitVaultID).Scan(&count); err != nil || count != 3 {
		t.Fatalf("feed entries after rollback = %d, %v", count, err)
	}
	if _, err := store.GetObject(ctx, "owner", testCommitVaultID, thirdID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("rolled-back item = %v", err)
	}
}

func TestPostgresItemWritesRespectCompartmentFenceAndGeneration(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name       string
		fence      bool
		generation int
		want       error
	}{
		{"restore fence", true, 1, ErrRestoreFence},
		{"stale generation", false, 2, ErrStalePolicy},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newCommitPostgres(t)
			ctx := context.Background()
			if _, err := store.db.ExecContext(ctx, `UPDATE hosted_compartments SET restore_fence=$1, policy_generation=$2 WHERE vault_id=$3`, tc.fence, tc.generation, testCommitVaultID); err != nil {
				t.Fatal(err)
			}
			itemID, body := testCommitItem(t, 34)
			_, err := store.PutObject(ctx, "owner", "blocked", testCommitVaultID, itemID, body, 0, true)
			if !errors.Is(err, tc.want) {
				t.Fatalf("blocked item write = %v; want %v", err, tc.want)
			}
			if errors.Is(err, ErrStalePolicy) {
				var stale *StalePolicyError
				if !errors.As(err, &stale) || stale.CurrentGeneration != 2 {
					t.Fatalf("stale policy snapshot = %v", err)
				}
			}
			var seq int
			if err := store.db.QueryRowContext(ctx, `SELECT change_seq FROM hosted_compartments WHERE vault_id=$1`, testCommitVaultID).Scan(&seq); err != nil || seq != 0 {
				t.Fatalf("sequence after blocked write = %d, %v", seq, err)
			}
			var count int
			if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_idempotency WHERE account_id='owner'`).Scan(&count); err != nil || count != 0 {
				t.Fatalf("idempotency after blocked write = %d, %v", count, err)
			}
		})
	}
}

func TestPostgresConcurrentItemChangeSequences(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	type outcome struct {
		result WriteResult
		err    error
	}
	done := make(chan outcome, 8)
	for i := 1; i <= cap(done); i++ {
		id, body := testCommitItem(t, byte(i))
		go func() {
			result, err := store.PutObject(ctx, "owner", id, testCommitVaultID, id, body, 0, true)
			done <- outcome{result, err}
		}()
	}
	seen := make(map[int64]bool)
	for range cap(done) {
		result := <-done
		if result.err != nil || result.result.ChangeSeq < 1 || result.result.ChangeSeq > int64(cap(done)) || seen[result.result.ChangeSeq] {
			t.Fatalf("concurrent write = %+v, %v", result.result, result.err)
		}
		seen[result.result.ChangeSeq] = true
	}
	var count int
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_change_entries WHERE vault_id=$1`, testCommitVaultID).Scan(&count); err != nil || count != cap(done) {
		t.Fatalf("feed entries = %d, %v", count, err)
	}
}

func TestPostgresCollaboratorStaleGenerationIsReportedBeforeSignerCheck(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	id, body := testPostgresCollaborator(t, store)
	insertTestRelationship(t, store)
	var event recordchain.ItemEvent
	if err := json.Unmarshal(body, &event); err != nil {
		t.Fatal(err)
	}
	event.PolicyGeneration = 2
	body, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	_, err = store.PutObject(context.Background(), "collaborator", "stale", testCommitVaultID, id, body, 0, true)
	var stale *StalePolicyError
	if !errors.As(err, &stale) || stale.CurrentGeneration != 1 {
		t.Fatalf("stale generation = %v", err)
	}
}

func TestPostgresLegacyItemReplayWithoutChangeSequenceFailsClosed(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	id, body := testCommitItem(t, 35)
	entries := []CommitEntry{{ObjectID: id, Body: body}}
	commitHash, err := commitRequestHash(testCommitVaultID, entries)
	if err != nil {
		t.Fatal(err)
	}
	old := WriteResult{Version: 1, BodySHA256: sha256.Sum256(body)}
	for _, tc := range []struct {
		key    string
		hash   [32]byte
		result any
	}{
		{"old-put", requestHash("owner", testCommitVaultID, id, body, 0, true), old},
		{"old-commit", commitHash, []WriteResult{old}},
	} {
		raw, err := json.Marshal(tc.result)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.db.ExecContext(ctx, `INSERT INTO hosted_idempotency(account_id,key_hash,request_hash,stored_result,expires_at)
			VALUES ('owner',$1,$2,$3,NOW()+INTERVAL '1 hour')`, hexHash([]byte(tc.key)), fmt.Sprintf("%x", tc.hash), raw); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.PutObject(ctx, "owner", "old-put", testCommitVaultID, id, body, 0, true); !errors.Is(err, ErrStorage) {
		t.Fatalf("old put replay = %v", err)
	}
	if _, err := store.CommitObjects(ctx, "owner", "old-commit", testCommitVaultID, entries); !errors.Is(err, ErrStorage) {
		t.Fatalf("old commit replay = %v", err)
	}
}

func TestPostgresObjectReadAuthorizationOrdering(t *testing.T) {
	t.Parallel()
	for _, operation := range []string{"object", "versions", "version"} {
		t.Run(operation, func(t *testing.T) {
			t.Parallel()
			store := newCommitPostgres(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			body := testCreationRoot(t, testCommitVaultID)
			if _, err := store.PutObject(ctx, "owner", "initial", testCommitVaultID, "root", body, 0, true); err != nil {
				t.Fatal(err)
			}
			policy := authz.NewStore()
			policy.SetAccount("owner", authz.AccountActive)
			policy.CreateVault(testCommitVaultID, "owner")
			store.SetAuthorization(policy)
			locker, err := store.db.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer locker.Rollback()
			var pid int
			if err := locker.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			var id string
			if err := locker.QueryRowContext(ctx, `SELECT vault_id FROM hosted_vaults WHERE vault_id=$1 FOR UPDATE`, testCommitVaultID).Scan(&id); err != nil {
				t.Fatal(err)
			}
			read := func() error {
				switch operation {
				case "object":
					_, err := store.GetObject(ctx, "owner", testCommitVaultID, "root")
					return err
				case "versions":
					_, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
					return err
				default:
					_, err := store.GetObjectVersionContext(ctx, "owner", testCommitVaultID, "root", 1)
					return err
				}
			}
			done := make(chan error, 1)
			go func() { done <- read() }()
			for {
				var waiting bool
				if err := store.db.QueryRowContext(ctx, `SELECT EXISTS (
					SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
				)`, pid).Scan(&waiting); err != nil {
					t.Fatal(err)
				}
				if waiting {
					break
				}
				select {
				case err := <-done:
					t.Fatalf("read returned before reaching the vault lock: %v", err)
				case <-ctx.Done():
					t.Fatal("read did not reach the vault lock")
				case <-time.After(10 * time.Millisecond):
				}
			}
			revoked := make(chan struct{})
			go func() {
				policy.SetAccount("owner", authz.AccountSuspended)
				close(revoked)
			}()
			select {
			case <-revoked:
				t.Error("revocation completed before the in-flight read")
			case <-time.After(100 * time.Millisecond):
			}
			if err := locker.Rollback(); err != nil {
				t.Fatal(err)
			}
			select {
			case err := <-done:
				if err != nil {
					t.Fatalf("read: %v", err)
				}
			case <-ctx.Done():
				t.Fatal("read did not finish")
			}
			select {
			case <-revoked:
			case <-ctx.Done():
				t.Fatal("revocation did not finish")
			}
			if err := read(); !errors.Is(err, ErrUnauthorized) {
				t.Fatalf("read after revocation = %v", err)
			}
		})
	}
}

func TestPostgresAuthorizationHeldThroughCommit(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	policy := authz.NewStore()
	policy.SetAccount("owner", authz.AccountActive)
	policy.CreateVault(testCommitVaultID, "owner")
	store.SetAuthorization(policy)
	if _, err := store.db.ExecContext(ctx, `CREATE FUNCTION block_test_commit() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
		PERFORM pg_advisory_xact_lock(hashtextextended(current_schema(), 0));
		RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `CREATE CONSTRAINT TRIGGER block_test_commit
		AFTER INSERT ON hosted_object_versions DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW EXECUTE FUNCTION block_test_commit()`); err != nil {
		t.Fatal(err)
	}
	conn, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended(current_schema(), 0))`); err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(hashtextextended(current_schema(), 0))`)
		}
	}()
	body := testCreationRoot(t, testCommitVaultID)
	done := make(chan error, 1)
	go func() {
		_, err := store.CommitObjects(ctx, "owner", "commit", testCommitVaultID,
			[]CommitEntry{{ObjectID: "root", Body: body}})
		done <- err
	}()
	for {
		var waiting bool
		err := conn.QueryRowContext(ctx, `SELECT EXISTS (
			SELECT 1 FROM pg_locks held JOIN pg_locks waiter
			USING (locktype, database, classid, objid, objsubid)
			WHERE held.pid = pg_backend_pid() AND held.granted AND NOT waiter.granted
		)`).Scan(&waiting)
		if err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("commit returned before reaching deferred trigger: %v", err)
		case <-ctx.Done():
			t.Fatal("commit did not reach deferred trigger")
		case <-time.After(10 * time.Millisecond):
		}
	}
	revoked := make(chan struct{})
	go func() {
		policy.SetAccount("owner", authz.AccountSuspended)
		close(revoked)
	}()
	select {
	case <-revoked:
		t.Error("revocation completed while the database commit was blocked")
	case <-time.After(100 * time.Millisecond):
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(hashtextextended(current_schema(), 0))`); err != nil {
		t.Fatal(err)
	}
	locked = false
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("commit: %v", err)
		}
	case <-ctx.Done():
		t.Fatal("commit did not finish")
	}
	select {
	case <-revoked:
	case <-ctx.Done():
		t.Fatal("revocation did not finish")
	}
}

func TestPostgresOwnerReplacementExpiryAndRollback(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	owner, err := fscrypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	unlocked, err := vault.Create(vault.CreateParams{Owner: owner, Now: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Close()
	root, err := unlocked.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	vaultIDValue := unlocked.Vault.ID()
	vaultID := hex.EncodeToString(vaultIDValue[:])
	if err := store.CreateVault(ctx, vaultID, "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject(ctx, "owner", "expiry-root", vaultID, "root", root, 0, true); err != nil {
		t.Fatal(err)
	}
	request := []byte(`{"replacement":true}`)
	base := time.Unix(2_000_000_000, 0)
	store.now = func() time.Time { return base }
	if err := store.HoldOwnerReplacement(ctx, "owner", vaultID, request, base); err != nil {
		t.Fatal(err)
	}
	pendingHash := sha256.Sum256(request)
	store.now = func() time.Time { return base.Add(24 * time.Hour) }
	if err := store.CancelOwnerReplacementContext(ctx, "owner", vaultID, fmt.Sprintf("%x", pendingHash), make([]byte, recordchain.ItemSignatureSize)); !errors.Is(err, ErrNotFound) {
		t.Fatalf("expired cancellation = %v", err)
	}

	store.now = func() time.Time { return base }
	if err := store.CancelOwnerReplacementContext(ctx, "owner", vaultID, strings.Repeat("0", 64), make([]byte, recordchain.ItemSignatureSize)); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("wrong hash cancellation = %v", err)
	}
	var pendingValid bool
	if err := store.db.QueryRowContext(ctx,
		`SELECT pending_owner_replacement IS NOT NULL FROM hosted_vaults WHERE vault_id=$1`, vaultID).Scan(&pendingValid); err != nil {
		t.Fatal(err)
	}
	if !pendingValid {
		t.Fatal("failed cancellation cleared pending replacement")
	}
}

func TestPostgresOwnerReplacementHoldCancel(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	owner, err := fscrypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	unlocked, err := vault.Create(vault.CreateParams{Owner: owner, Now: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer unlocked.Close()
	root, err := unlocked.Vault.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	vaultIDValue := unlocked.Vault.ID()
	vaultID := hex.EncodeToString(vaultIDValue[:])
	if err := store.CreateVault(ctx, vaultID, "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject(ctx, "owner", "hold-root", vaultID, "root", root, 0, true); err != nil {
		t.Fatal(err)
	}
	request := []byte(`{"replacement":true}`)
	if err := store.HoldOwnerReplacement(ctx, "owner", vaultID, request, time.Now()); err != nil {
		t.Fatal(err)
	}
	canonicalRequest, err := canonicalPendingReplacement(request)
	if err != nil {
		t.Fatal(err)
	}
	pendingHash := sha256.Sum256(canonicalRequest)
	pendingSHA256 := fmt.Sprintf("%x", pendingHash)
	var storedPending json.RawMessage
	if err := store.db.QueryRowContext(ctx,
		`SELECT pending_owner_replacement FROM hosted_vaults WHERE vault_id=$1`, vaultID).Scan(&storedPending); err != nil {
		t.Fatal(err)
	}
	canonicalStored, err := canonicalPendingReplacement(storedPending)
	if err != nil {
		t.Fatal(err)
	}
	storedHash := sha256.Sum256(canonicalStored)
	if pendingSHA256 != fmt.Sprintf("%x", storedHash) {
		t.Fatalf("pending hash mismatch: request=%s stored=%s storedJSON=%q", pendingSHA256, fmt.Sprintf("%x", storedHash), storedPending)
	}
	if err := store.CancelOwnerReplacementContext(ctx, "owner", vaultID, strings.Repeat("0", 64), make([]byte, recordchain.ItemSignatureSize)); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("cancel with wrong hash = %v", err)
	}
	vaultIDBytes, err := hex.DecodeString(vaultID)
	if err != nil {
		t.Fatal(err)
	}
	message := enc.Enc([]byte("foreversafe/v3/cancel-replacement"), vaultIDBytes, pendingHash[:])
	wrongOwner, err := fscrypto.GenerateOwnerKeys()
	if err != nil {
		t.Fatal(err)
	}
	wrongSignature, err := wrongOwner.Sig.SignDeterministic(message, &mldsa.Options{Context: "foreversafe/v3/cancel"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CancelOwnerReplacementContext(ctx, "owner", vaultID, pendingSHA256, wrongSignature); !errors.Is(err, ErrUnauthorizedSigner) {
		t.Fatalf("cancel with wrong owner = %v", err)
	}
	validSignature, err := owner.Sig.SignDeterministic(message, &mldsa.Options{Context: "foreversafe/v3/cancel"})
	if err != nil {
		t.Fatal(err)
	}
	if err := store.CancelOwnerReplacementContext(ctx, "owner", vaultID, pendingSHA256, validSignature); err != nil {
		t.Fatalf("valid cancel = %v", err)
	}
	if err := store.CancelOwnerReplacementContext(ctx, "owner", vaultID, pendingSHA256, validSignature); !errors.Is(err, ErrNotFound) {
		t.Fatalf("cancel replay = %v", err)
	}
}

func TestPostgresAtomicRootAndHeaderVaultCreation(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	vaultID := testAtomicVaultID
	root := testCreationRoot(t, vaultID)
	compartmentID := testCommitCompartmentID()
	rawVaultID, err := hex.DecodeString(vaultID)
	if err != nil {
		t.Fatal(err)
	}
	headerID, headerBody := testHostedHeader(t, rawVaultID, compartmentID)
	results, err := store.CreateVaultAtomic(ctx, "owner", "create-root-header", vaultID, false, []CommitEntry{
		{ObjectID: "root", Body: root},
		{ObjectID: headerID, Body: headerBody},
	})
	if err != nil {
		t.Fatalf("create root+header: %v", err)
	}
	if len(results) != 2 {
		t.Fatalf("create results = %+v", results)
	}
	info, objects, err := store.GetVaultContext(ctx, "owner", vaultID)
	if err != nil || info.State != "active" || len(objects) != 2 {
		t.Fatalf("created vault = %+v, objects %+v, %v", info, objects, err)
	}
	for _, objectID := range []string{"root", headerID} {
		if _, err := store.GetObject(ctx, "owner", vaultID, objectID); err != nil {
			t.Fatalf("get created %s: %v", objectID, err)
		}
	}
	replayed, err := store.CreateVaultAtomic(ctx, "owner", "create-root-header", vaultID, false, []CommitEntry{
		{ObjectID: "root", Body: root},
		{ObjectID: headerID, Body: headerBody},
	})
	if err != nil || len(replayed) != 2 {
		t.Fatalf("replay root+header = %+v, %v", replayed, err)
	}
}

func TestPostgresAtomicVaultCreation(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	checkAtomicVaultCreation(t, store)
	info, objects, err := store.GetVaultContext(context.Background(), "owner", testAtomicVaultID)
	if err != nil || !info.Pending || info.StorageBytes != int64(len(testCreationRoot(t, testAtomicVaultID))) || len(objects) != 1 || objects[0].Version != 1 {
		t.Fatalf("pending vault = %+v, objects %+v, %v", info, objects, err)
	}
	var expires sql.NullTime
	if err := store.db.QueryRowContext(context.Background(), `SELECT pending_expires_at FROM hosted_vaults WHERE vault_id=$1`, testAtomicVaultID).Scan(&expires); err != nil || !expires.Valid {
		t.Fatalf("pending expiry = %+v, %v", expires, err)
	}
}

func TestPostgresHistoricalReplacementImport(t *testing.T) {
	t.Parallel()
	checkHistoricalReplacementImport(t, newCommitPostgres(t))
}

func TestPostgresCreationRootBinding(t *testing.T) {
	t.Parallel()
	checkCreationRootBinding(t, newCommitPostgres(t))
}

func TestPostgresRealCreationRoot(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	checkRealCreationRoot(t, store, false)
	checkRealCreationRoot(t, store, true)
	checkRealHistoricalReplacementImport(t, store)
	checkRealLegacyRootImports(t, store)
}

func TestPostgresCreationReplayRevalidatesRoot(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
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
		result, err := json.Marshal([]WriteResult{{Version: 1, BodySHA256: sha256.Sum256(tt.body)}})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.db.ExecContext(ctx, `INSERT INTO hosted_idempotency(account_id,key_hash,request_hash,stored_result,expires_at)
			VALUES ($1,$2,$3,$4,$5)`, "owner", hexHash([]byte(tt.key)), fmt.Sprintf("%x", hash), result, time.Now().Add(time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := store.CreateVaultAtomic(ctx, "owner", tt.key, testAtomicVaultID, false, entries); !errors.Is(err, tt.want) {
			t.Fatalf("%s cached root = %v", tt.key, err)
		}
	}
}

func TestPostgresAtomicVaultCreationRollback(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	creator, ok := any(store).(atomicVaultCreator)
	if !ok {
		t.Fatal("store does not support atomic vault creation")
	}
	ctx := context.Background()
	if _, err := store.db.ExecContext(ctx, `
		CREATE FUNCTION reject_create_root() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN RAISE EXCEPTION 'injected create failure'; END $$;
		CREATE TRIGGER reject_create_root BEFORE INSERT ON hosted_object_versions
		FOR EACH ROW EXECUTE FUNCTION reject_create_root()`); err != nil {
		t.Fatal(err)
	}
	entries := []CommitEntry{{ObjectID: "root", Body: testCreationRoot(t, testAtomicVaultID)}}
	if _, err := creator.CreateVaultAtomic(ctx, "owner", "failed-create", testAtomicVaultID, true, entries); err == nil || !strings.Contains(err.Error(), "injected create failure") {
		t.Fatalf("injected failure = %v", err)
	}
	var vaults, keys int
	if err := store.db.QueryRowContext(ctx, `SELECT count(*) FROM hosted_vaults WHERE vault_id=$1`, testAtomicVaultID).Scan(&vaults); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT count(*) FROM hosted_idempotency WHERE account_id=$1 AND key_hash=$2`, "owner", hexHash([]byte("failed-create"))).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	if vaults != 0 || keys != 0 {
		t.Fatalf("failed creation left %d vaults and %d idempotency records", vaults, keys)
	}
	if _, err := store.db.ExecContext(ctx, `DROP TRIGGER reject_create_root ON hosted_object_versions`); err != nil {
		t.Fatal(err)
	}
	if _, err := creator.CreateVaultAtomic(ctx, "owner", "failed-create", testAtomicVaultID, true, entries); err != nil {
		t.Fatalf("retry after rollback = %v", err)
	}
}

func TestPostgresAtomicVaultCreationAuthorization(t *testing.T) {
	t.Parallel()
	checkAtomicVaultAuthorization(t, newCommitPostgres(t))
}

func seedPostgresItemLimit(t *testing.T, store *PostgresStore) {
	t.Helper()
	ctx := context.Background()
	itemID, body := testCommitItem(t, 0xfd)
	if _, err := store.PutObject(ctx, "owner", "seed-item", testCommitVaultID, itemID, body, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject(ctx, "owner", "seed-tombstone", testCommitVaultID, itemID, testTombstoneSuccessor(t, body), 1, false); err != nil {
		t.Fatal(err)
	}
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO hosted_objects(vault_id, object_id, current_version, state, body_hash, size_bytes, kind, updated_at)
		SELECT $1, 'item.' || $2 || '.' || lpad(to_hex(n), 32, '0'), 1,
		       CASE WHEN n = 1 THEN 'deleted' ELSE 'active' END, 'fixture', 0, 'item', NOW()
		FROM generate_series(1, 9998) AS n`, testCommitVaultID, compartment); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresItemLimitBoundaryAndIsolation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newCommitPostgres(t)
	seedPostgresItemLimit(t, store)
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	if err := store.CreateVault(ctx, "other-vault", "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `
		INSERT INTO hosted_objects(vault_id, object_id, current_version, state, body_hash, size_bytes, kind, updated_at)
		VALUES ($1, $2, 1, 'active', 'fixture', 0, 'item', NOW()),
		       ($3, $4, 1, 'active', 'fixture', 0, 'item', NOW())`,
		testCommitVaultID, "item.other-compartment.other-item",
		"other-vault", "item."+compartment+".other-item"); err != nil {
		t.Fatal(err)
	}
	itemID, body := testCommitItem(t, 0xfe)
	created, err := store.PutObject(ctx, "owner", "at-limit", testCommitVaultID, itemID, body, 0, true)
	if err != nil {
		t.Fatalf("10,000th item = %v", err)
	}
	replayed, err := store.PutObject(ctx, "owner", "at-limit", testCommitVaultID, itemID, body, 0, true)
	if err != nil || replayed != created {
		t.Fatalf("replay at limit = %+v, %v", replayed, err)
	}
	var before int64
	if err := store.db.QueryRowContext(ctx, `SELECT storage_bytes FROM hosted_vaults WHERE vault_id=$1`, testCommitVaultID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	overID, overBody := testCommitItem(t, 0xff)
	if _, err := store.PutObject(ctx, "owner", "over-limit", testCommitVaultID, overID, overBody, 0, true); !errors.Is(err, ErrLimitReached) {
		t.Fatalf("10,001st item = %v", err)
	}
	var count, versions, keys int
	var after int64
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_objects WHERE vault_id=$1 AND kind='item' AND object_id LIKE $2`,
		testCommitVaultID, "item."+compartment+".%").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_object_versions WHERE vault_id=$1 AND object_id=$2`,
		testCommitVaultID, overID).Scan(&versions); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_idempotency WHERE account_id=$1 AND key_hash=$2`,
		"owner", hexHash([]byte("over-limit"))).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT storage_bytes FROM hosted_vaults WHERE vault_id=$1`, testCommitVaultID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if count != 10000 || versions != 0 || keys != 0 || before != after {
		t.Fatalf("after rejected create: count=%d versions=%d keys=%d storage=%d->%d", count, versions, keys, before, after)
	}
	event, err := recordchain.ParseItemEvent(body)
	if err != nil {
		t.Fatal(err)
	}
	head := event.Head()
	event.Seq = 2
	event.Prev = head.Hash[:]
	update, err := json.Marshal(event)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject(ctx, "owner", "update-at-limit", testCommitVaultID, itemID, update, 1, false); err != nil {
		t.Fatalf("update at item limit = %v", err)
	}
	if _, err := store.PutObject(ctx, "owner", "over-limit", testCommitVaultID, "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`)), 0, true); err != nil {
		t.Fatalf("reuse rejected key = %v", err)
	}
}

func TestPostgresItemLimitBatchRollsBack(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newCommitPostgres(t)
	seedPostgresItemLimit(t, store)
	root := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
	if _, err := store.PutObject(ctx, "owner", "root", testCommitVaultID, "root", root, 0, true); err != nil {
		t.Fatal(err)
	}
	id1, body1 := testCommitItem(t, 0xfe)
	id2, body2 := testCommitItem(t, 0xff)
	var before int64
	if err := store.db.QueryRowContext(ctx, `SELECT storage_bytes FROM hosted_vaults WHERE vault_id=$1`, testCommitVaultID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	entries := []CommitEntry{
		{ObjectID: "root", Body: []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`)), ExpectedVersion: 1},
		{ObjectID: id1, Body: body1},
		{ObjectID: id2, Body: body2},
	}
	if _, err := store.CommitObjects(ctx, "owner", "batch-over-limit", testCommitVaultID, entries); !errors.Is(err, ErrLimitReached) {
		t.Fatalf("over-limit batch = %v", err)
	}
	object, err := store.GetObject(ctx, "owner", testCommitVaultID, "root")
	if err != nil || object.Version != 1 || !bytes.Equal(object.Body, root) {
		t.Fatalf("root after rejected batch = %+v, %v", object, err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 1 {
		t.Fatalf("root versions after rejected batch = %+v, %v", versions, err)
	}
	for _, id := range []string{id1, id2} {
		if _, err := store.GetObject(ctx, "owner", testCommitVaultID, id); !errors.Is(err, ErrNotFound) {
			t.Fatalf("item after rejected batch = %v", err)
		}
	}
	var after int64
	var keys int
	if err := store.db.QueryRowContext(ctx, `SELECT storage_bytes FROM hosted_vaults WHERE vault_id=$1`, testCommitVaultID).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_idempotency WHERE account_id=$1 AND key_hash=$2`,
		"owner", hexHash([]byte("batch-over-limit"))).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	if before != after || keys != 0 {
		t.Fatalf("rejected batch storage=%d->%d keys=%d", before, after, keys)
	}
}

func TestPostgresItemLimitConcurrentPutAndCommit(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	store := newCommitPostgres(t)
	seedPostgresItemLimit(t, store)
	initial := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
	next := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))
	if _, err := store.PutObject(ctx, "owner", "root", testCommitVaultID, "root", initial, 0, true); err != nil {
		t.Fatal(err)
	}
	var before int64
	if err := store.db.QueryRowContext(ctx, `SELECT storage_bytes FROM hosted_vaults WHERE vault_id=$1`, testCommitVaultID).Scan(&before); err != nil {
		t.Fatal(err)
	}
	putID, putBody := testCommitItem(t, 0xfe)
	commitID, commitBody := testCommitItem(t, 0xff)
	blocker, err := store.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = blocker.Rollback() }()
	var blockerPID int
	if err := blocker.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&blockerPID); err != nil {
		t.Fatal(err)
	}
	if _, err := blocker.ExecContext(ctx, `SELECT 1 FROM hosted_vaults WHERE vault_id=$1 FOR UPDATE`, testCommitVaultID); err != nil {
		t.Fatal(err)
	}
	type outcome struct {
		kind string
		err  error
	}
	outcomes := make(chan outcome, 2)
	start := make(chan struct{})
	go func() {
		<-start
		_, err := store.PutObject(ctx, "owner", "racing-put", testCommitVaultID, putID, putBody, 0, true)
		outcomes <- outcome{kind: "put", err: err}
	}()
	go func() {
		<-start
		_, err := store.CommitObjects(ctx, "owner", "racing-commit", testCommitVaultID, []CommitEntry{
			{ObjectID: "root", Body: next, ExpectedVersion: 1},
			{ObjectID: commitID, Body: commitBody},
		})
		outcomes <- outcome{kind: "commit", err: err}
	}()
	close(start)
	deadline := time.Now().Add(5 * time.Second)
	for {
		var waiting int
		if err := store.db.QueryRowContext(ctx, `
			WITH RECURSIVE blocked(pid) AS (
				SELECT pid FROM pg_stat_activity WHERE $1=ANY(pg_blocking_pids(pid))
				UNION
				SELECT activity.pid FROM pg_stat_activity activity JOIN blocked
				ON blocked.pid=ANY(pg_blocking_pids(activity.pid))
			)
			SELECT COUNT(*) FROM blocked`, blockerPID).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting == 2 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("expected two concurrent writes waiting for vault lock, got %d", waiting)
		}
		time.Sleep(10 * time.Millisecond)
	}
	if err := blocker.Commit(); err != nil {
		t.Fatal(err)
	}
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
	expectedID, missingID, key := putID, commitID, "racing-put"
	expectedBody, rootBody := putBody, initial
	expectedVersion := uint64(1)
	expectedStorage := before + int64(len(putBody))
	if winner == "commit" {
		expectedID, missingID, key = commitID, putID, "racing-commit"
		expectedBody, rootBody = commitBody, next
		expectedVersion = 2
		expectedStorage = before + int64(len(commitBody)+len(next))
	}
	item, err := store.GetObject(ctx, "owner", testCommitVaultID, expectedID)
	if err != nil || item.Version != 1 || !bytes.Equal(item.Body, expectedBody) {
		t.Fatalf("winning item = %+v, %v", item, err)
	}
	if _, err := store.GetObject(ctx, "owner", testCommitVaultID, missingID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("losing item = %v", err)
	}
	root, err := store.GetObject(ctx, "owner", testCommitVaultID, "root")
	if err != nil || root.Version != expectedVersion || !bytes.Equal(root.Body, rootBody) {
		t.Fatalf("root after race = %+v, %v", root, err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != int(expectedVersion) {
		t.Fatalf("root versions after race = %+v, %v", versions, err)
	}
	var count, keys, losingKeys int
	var storage int64
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_objects WHERE vault_id=$1 AND kind='item' AND object_id LIKE $2`,
		testCommitVaultID, "item."+compartment+".%").Scan(&count); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_idempotency WHERE account_id=$1 AND key_hash=$2`,
		"owner", hexHash([]byte(key))).Scan(&keys); err != nil {
		t.Fatal(err)
	}
	losingKey := "racing-commit"
	if winner == "commit" {
		losingKey = "racing-put"
	}
	if err := store.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM hosted_idempotency WHERE account_id=$1 AND key_hash=$2`,
		"owner", hexHash([]byte(losingKey))).Scan(&losingKeys); err != nil {
		t.Fatal(err)
	}
	if err := store.db.QueryRowContext(ctx, `SELECT storage_bytes FROM hosted_vaults WHERE vault_id=$1`, testCommitVaultID).Scan(&storage); err != nil {
		t.Fatal(err)
	}
	if count != 10000 || keys != 1 || losingKeys != 0 || storage != expectedStorage {
		t.Fatalf("after race count=%d winner keys=%d loser keys=%d storage=%d want=%d", count, keys, losingKeys, storage, expectedStorage)
	}
}

func TestPostgresVaultBindingRollback(t *testing.T) {
	t.Parallel()
	assertVaultBindingRollback(t, newCommitPostgres(t))
}

func TestPostgresRootWriteBinding(t *testing.T) {
	t.Parallel()
	checkRootWriteBinding(t, newCommitPostgres(t))
}

func TestPostgresRootWriteTransitions(t *testing.T) {
	t.Parallel()
	checkRootWriteTransitions(t, newCommitPostgres(t))
}

func TestPostgresRootPublicAuthentication(t *testing.T) {
	t.Parallel()
	checkRootPublicAuthentication(t, newCommitPostgres(t))
}

func TestPostgresCorruptStoredRoot(t *testing.T) {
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
			store := newCommitPostgres(t)
			checkCorruptStoredRoot(t, store, func(good []byte) {
				_, err := store.db.ExecContext(context.Background(),
					`UPDATE hosted_object_versions SET body = $1 WHERE vault_id = $2 AND object_id = 'root' AND version = 1`,
					tc.body(t, good), testCommitVaultID)
				if err != nil {
					t.Fatal(err)
				}
			})
		})
	}
}

func TestPostgresRootWriteReplayRevalidatesID(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := newCommitPostgres(t)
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
		result := WriteResult{Version: 1, BodySHA256: sha256Sum(tt.body)}
		entries := []CommitEntry{{ObjectID: "root", Body: tt.body}}
		commitHash, err := commitRequestHash(testCommitVaultID, entries)
		if err != nil {
			t.Fatal(err)
		}
		putKey, commitKey := "put-"+tt.name, "commit-"+tt.name
		for _, record := range []struct {
			key    string
			hash   [32]byte
			result any
		}{
			{putKey, requestHash("owner", testCommitVaultID, "root", tt.body, 0, true), result},
			{commitKey, commitHash, []WriteResult{result}},
		} {
			stored, err := json.Marshal(record.result)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := store.db.ExecContext(ctx, `
			INSERT INTO hosted_idempotency(account_id,key_hash,request_hash,stored_result,expires_at)
			VALUES ($1,$2,$3,$4,NOW()+INTERVAL '1 hour')`,
				"owner", hexHash([]byte(record.key)), fmt.Sprintf("%x", record.hash), stored); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := store.PutObject(ctx, "owner", putKey, testCommitVaultID, "root", tt.body, 0, true); !errors.Is(err, tt.want) {
			t.Fatalf("%s put replay = %v", tt.name, err)
		}
		if _, err := store.CommitObjects(ctx, "owner", commitKey, testCommitVaultID, entries); !errors.Is(err, tt.want) {
			t.Fatalf("%s commit replay = %v", tt.name, err)
		}
	}
}

func TestPostgresRejectsPreviouslyStoredMismatchedReplay(t *testing.T) {
	t.Parallel()
	ctx := context.Background()
	store := newCommitPostgres(t)
	itemID, _, wrongBody := testItemFromDifferentVault(t, 1)
	result := WriteResult{Version: 1, BodySHA256: sha256Sum(wrongBody)}
	entries := []CommitEntry{{ObjectID: itemID, Body: wrongBody}}
	commitHash, err := commitRequestHash(testCommitVaultID, entries)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		key    string
		hash   [32]byte
		result any
	}{
		{key: "put", hash: requestHash("owner", testCommitVaultID, itemID, wrongBody, 0, true), result: result},
		{key: "commit", hash: commitHash, result: []WriteResult{result}},
	}
	for _, tt := range tests {
		stored, err := json.Marshal(tt.result)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := store.db.ExecContext(ctx, `
			INSERT INTO hosted_idempotency(account_id,key_hash,request_hash,stored_result,expires_at)
			VALUES ($1,$2,$3,$4,NOW()+INTERVAL '1 hour')`,
			"owner", hexHash([]byte(tt.key)), fmt.Sprintf("%x", tt.hash), stored); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := store.PutObject(ctx, "owner", "put", testCommitVaultID, itemID, wrongBody, 0, true); !errors.Is(err, ErrVaultIDMismatch) {
		t.Fatalf("mismatched put replay = %v", err)
	}
	if _, err := store.CommitObjects(ctx, "owner", "commit", testCommitVaultID, entries); !errors.Is(err, ErrVaultIDMismatch) {
		t.Fatalf("mismatched commit replay = %v", err)
	}
}

func TestPostgresCommitRollsBackOnStaleEntryAndStorageFailure(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		stale   bool
		wantErr error
	}{
		{name: "stale final entry", stale: true, wantErr: ErrVersionConflict},
		{name: "injected failure on final insert"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			ctx := context.Background()
			store := newCommitPostgres(t)
			itemID, itemBody := testCommitItem(t, 1)
			root := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))
			if _, err := store.PutObject(ctx, "owner", "initial-root", testCommitVaultID, "root", root, 0, true); err != nil {
				t.Fatal(err)
			}
			expected := uint64(0)
			if tt.stale {
				if _, err := store.PutObject(ctx, "owner", "initial-item", testCommitVaultID, itemID, itemBody, 0, true); err != nil {
					t.Fatal(err)
				}
				expected = 2
			} else if _, err := store.db.ExecContext(ctx, `
				CREATE FUNCTION reject_item_version() RETURNS trigger LANGUAGE plpgsql AS $$
				BEGIN
					IF NEW.object_id LIKE 'item.%' THEN
						IF NOT EXISTS (SELECT 1 FROM hosted_objects WHERE object_id='root' AND current_version=2) THEN
							RAISE EXCEPTION 'first write was not staged';
						END IF;
						RAISE EXCEPTION 'injected failure';
					END IF;
					RETURN NEW;
				END $$;
				CREATE TRIGGER reject_item_version BEFORE INSERT ON hosted_object_versions
				FOR EACH ROW EXECUTE FUNCTION reject_item_version()`); err != nil {
				t.Fatal(err)
			}
			before, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
			if err != nil {
				t.Fatal(err)
			}
			entries := []CommitEntry{
				{ObjectID: "root", ExpectedVersion: 1, Body: []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))},
				{ObjectID: itemID, ExpectedVersion: expected, Body: itemBody},
			}
			_, err = store.CommitObjects(ctx, "owner", "batch", testCommitVaultID, entries)
			if err == nil || (tt.wantErr != nil && !errors.Is(err, tt.wantErr)) {
				t.Fatalf("commit error = %v, want %v", err, tt.wantErr)
			}
			if !tt.stale && !strings.Contains(err.Error(), "injected failure") {
				t.Fatalf("commit did not reach the injected final-entry failure: %v", err)
			}
			object, err := store.GetObject(ctx, "owner", testCommitVaultID, "root")
			if err != nil || object.Version != 1 || !bytes.Equal(object.Body, root) {
				t.Fatalf("root after failure = %+v, %v", object, err)
			}
			versions, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
			if err != nil || len(versions) != 1 {
				t.Fatalf("versions after failure = %+v, %v", versions, err)
			}
			item, err := store.GetObject(ctx, "owner", testCommitVaultID, itemID)
			if tt.stale && (err != nil || item.Version != 1 || !bytes.Equal(item.Body, itemBody)) {
				t.Fatalf("existing item after failure = %+v, %v", item, err)
			}
			if !tt.stale && !errors.Is(err, ErrNotFound) {
				t.Fatalf("new item after failure = %+v, %v", item, err)
			}
			after, _, err := store.GetVaultContext(ctx, "owner", testCommitVaultID)
			if err != nil || after.StorageBytes != before.StorageBytes {
				t.Fatalf("storage after failure = %d, want %d, %v", after.StorageBytes, before.StorageBytes, err)
			}
			var count int
			if err := store.db.QueryRowContext(ctx, `SELECT count(*) FROM hosted_idempotency WHERE account_id='owner' AND key_hash=$1`, hexHash([]byte("batch"))).Scan(&count); err != nil || count != 0 {
				t.Fatalf("idempotency rows after failure = %d, %v", count, err)
			}
		})
	}
}

func TestPostgresConcurrentCommitReplay(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store := newCommitPostgres(t)
	itemID, itemBody := testCommitItem(t, 1)
	entries := []CommitEntry{
		{ObjectID: "root", Body: []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`))},
		{ObjectID: itemID, Body: itemBody},
	}
	type outcome struct {
		results []WriteResult
		err     error
	}
	results := make(chan outcome, 2)
	for range 2 {
		go func() {
			writes, err := store.CommitObjects(ctx, "owner", "batch", testCommitVaultID, entries)
			results <- outcome{writes, err}
		}()
	}
	first, second := <-results, <-results
	if first.err != nil || second.err != nil || len(first.results) != 2 || len(second.results) != 2 ||
		first.results[0] != second.results[0] || first.results[1] != second.results[1] {
		t.Fatalf("concurrent commits = %+v, %+v", first, second)
	}
	if _, err := store.CommitObjects(ctx, "owner", "batch", testCommitVaultID, entries[:1]); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("changed retry = %v", err)
	}
	if err := store.CreateVault(ctx, "02020202020202020202020202020202", "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitObjects(ctx, "owner", "batch", "02020202020202020202020202020202", entries); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("commit key reused in another vault = %v", err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 1 {
		t.Fatalf("versions after replay = %+v, %v", versions, err)
	}
	if _, err := store.PutObject(ctx, "owner", "batch", testCommitVaultID, "root", []byte(strings.Repeat("x", 3)), 1, false); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("commit key reused by put = %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE hosted_idempotency SET stored_result='[{"Version":1},{"Version":1}]'::jsonb WHERE account_id=$1 AND key_hash=$2`,
		"owner", hexHash([]byte("batch"))); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CommitObjects(ctx, "owner", "batch", testCommitVaultID, entries); err == nil {
		t.Fatal("corrupt stored commit result was accepted")
	}
}

func TestPostgresCommitRacesSingleWrite(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	store := newCommitPostgres(t)
	if _, err := store.PutObject(ctx, "owner", "initial", testCommitVaultID, "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`)), 0, true); err != nil {
		t.Fatal(err)
	}
	itemID, itemBody := testCommitItem(t, 1)
	entries := []CommitEntry{
		{ObjectID: "root", ExpectedVersion: 1, Body: []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))},
		{ObjectID: itemID, Body: itemBody},
	}
	results := make(chan error, 2)
	go func() {
		_, err := store.CommitObjects(ctx, "owner", "batch", testCommitVaultID, entries)
		results <- err
	}()
	go func() {
		_, err := store.PutObject(ctx, "owner", "single", testCommitVaultID, "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":3}`)), 1, false)
		results <- err
	}()
	var success, conflict int
	for range 2 {
		err := <-results
		switch {
		case err == nil:
			success++
		case errors.Is(err, ErrVersionConflict):
			var snapshot *VersionConflictError
			if !errors.As(err, &snapshot) || snapshot.CurrentVersion != 2 {
				t.Fatalf("concurrent write conflict snapshot = %v", err)
			}
			conflict++
		default:
			t.Fatalf("concurrent write error = %v", err)
		}
	}
	if success != 1 || conflict != 1 {
		t.Fatalf("concurrent outcomes = %d success, %d conflict", success, conflict)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", testCommitVaultID, "root", 0, 20)
	if err != nil || len(versions) != 2 {
		t.Fatalf("root versions after race = %+v, %v", versions, err)
	}
	root, err := store.GetObject(ctx, "owner", testCommitVaultID, "root")
	if err != nil {
		t.Fatal(err)
	}
	item, itemErr := store.GetObject(ctx, "owner", testCommitVaultID, itemID)
	switch string(root.Body) {
	case testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`):
		if itemErr != nil || item.Version != 1 || !bytes.Equal(item.Body, itemBody) {
			t.Fatalf("winning commit did not include item: %+v, %v", item, itemErr)
		}
	case testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":3}`):
		if !errors.Is(itemErr, ErrNotFound) {
			t.Fatalf("losing commit left an item: %+v, %v", item, itemErr)
		}
	default:
		t.Fatalf("unexpected winning root: %q", root.Body)
	}
}

func TestPostgresCommitKeyExpiryAndVaultScope(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	store := newCommitPostgres(t)
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	store.SetNow(func() time.Time { return now })
	if _, err := store.PutObject(ctx, "owner", "key", testCommitVaultID, "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`)), 0, true); err != nil {
		t.Fatal(err)
	}
	entries := []CommitEntry{{ObjectID: "root", ExpectedVersion: 1, Body: []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":2}`))}}
	if _, err := store.CommitObjects(ctx, "owner", "key", testCommitVaultID, entries); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("put key reused by commit = %v", err)
	}
	if err := store.CreateVault(ctx, "02020202020202020202020202020202", "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject(ctx, "owner", "key", "02020202020202020202020202020202", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AwMDAwMDAwMDAwMDAwMDAw","v":1}`)), 0, true); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("put key reused in another vault = %v", err)
	}
	now = now.Add(8 * 24 * time.Hour)
	if _, err := store.CommitObjects(ctx, "owner", "key", testCommitVaultID, entries); err != nil {
		t.Fatalf("expired key reuse = %v", err)
	}
}

func TestPostgresMigrationAndAppendOnlyObjectWrite(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv("FOREVERSAFE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=/tmp port=5432 user=vanilla dbname=postgres sslmode=disable"
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	ctx := context.Background()
	if err := db.PingContext(ctx); err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	schema := fmt.Sprintf("hosted_test_%d", os.Getpid())
	if _, err := db.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer db.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
	if _, err := db.ExecContext(ctx, "SET search_path TO "+schema+", public"); err != nil {
		t.Fatal(err)
	}
	sqlText, err := migrations.Migrations.ReadFile("001_hosted_objects.up.sql")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, string(sqlText)); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO hosted_vaults(vault_id, owner_account_id, state, created_at, quota_bytes)
		VALUES ('01010101010101010101010101010101','owner','active',NOW(),5368709120)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO hosted_objects(vault_id, object_id, current_version, state, body_hash, size_bytes, kind, updated_at)
		VALUES ('01010101010101010101010101010101','root',0,'active','',0,'root',NOW())`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ExecContext(ctx, `
		INSERT INTO hosted_object_versions(
			vault_id, object_id, version, body, body_hash, size_bytes, operation, created_at
		) VALUES ('01010101010101010101010101010101','root',1,$1,'hash',4,'put',NOW())`, []byte("root")); err != nil {
		t.Fatal(err)
	}
	var count int
	if err := db.QueryRowContext(ctx, `
		SELECT count(*) FROM hosted_object_versions
		WHERE vault_id='01010101010101010101010101010101' AND object_id='root'`).Scan(&count); err != nil {
		t.Fatal(err)
	}
	if count != 1 {
		t.Fatalf("append-only version count = %d, want 1", count)
	}
}

func TestPostgresStoreRoundTrip(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv("FOREVERSAFE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=/tmp port=5432 user=vanilla dbname=postgres sslmode=disable"
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	ctx := context.Background()
	schema := fmt.Sprintf("hosted_store_test_%d", os.Getpid())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
	store, err := OpenPostgres(dsn + " search_path=" + schema)
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatalf("repeated migration: %v", err)
	}
	if err := store.CreateVault(ctx, "02020202020202020202020202020202", "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	result, err := store.PutObject(ctx, "owner", "roundtrip-key", "02020202020202020202020202020202", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AgICAgICAgICAgICAgICAg","opaque":"pg"}`)), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	got, err := store.GetObject(ctx, "owner", "02020202020202020202020202020202", "root")
	if err != nil {
		t.Fatal(err)
	}
	if got.Version != result.Version || string(got.Body) != testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AgICAgICAgICAgICAgICAg","opaque":"pg"}`) {
		t.Fatalf("round trip = %+v, want version %d", got, result.Version)
	}
	repeat, err := store.PutObject(ctx, "owner", "roundtrip-key", "02020202020202020202020202020202", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AgICAgICAgICAgICAgICAg","opaque":"pg"}`)), 0, true)
	if err != nil {
		t.Fatal(err)
	}
	if repeat.Version != result.Version {
		t.Fatalf("idempotent repeat version = %d, want %d", repeat.Version, result.Version)
	}
	if _, err := store.PutObject(ctx, "owner", "roundtrip-key", "02020202020202020202020202020202", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AgICAgICAgICAgICAgICAg","opaque":"different"}`)), 0, true); !errors.Is(err, ErrIdempotencyMismatch) {
		t.Fatalf("idempotency mismatch = %v", err)
	}
	if _, err := store.PutObject(ctx, "owner", "roundtrip-key-2", "02020202020202020202020202020202", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AgICAgICAgICAgICAgICAg","opaque":"pg2"}`)), 1, false); err != nil {
		t.Fatal(err)
	}
	versions, _, err := store.ListObjectVersionsContext(ctx, "owner", "02020202020202020202020202020202", "root", 0, 20)
	if err != nil {
		t.Fatal(err)
	}
	if len(versions) != 2 || versions[0].Version != 2 || versions[1].Version != 1 {
		t.Fatalf("postgres versions = %+v", versions)
	}
	versionBody, err := store.GetObjectVersionContext(ctx, "owner", "02020202020202020202020202020202", "root", 1)
	if err != nil {
		t.Fatal(err)
	}
	if string(versionBody) != testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AgICAgICAgICAgICAgICAg","opaque":"pg"}`) {
		t.Fatalf("postgres version body = %q", versionBody)
	}
}

func TestPostgresConcurrentUpdateUsesVersionPrecondition(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv("FOREVERSAFE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=/tmp port=5432 user=vanilla dbname=postgres sslmode=disable"
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	ctx := context.Background()
	schema := fmt.Sprintf("hosted_concurrency_test_%d", os.Getpid())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
	store, err := OpenPostgres(dsn + " search_path=" + schema)
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVault(ctx, "04040404040404040404040404040404", "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject(ctx, "owner", "create-c", "04040404040404040404040404040404", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"BAQEBAQEBAQEBAQEBAQEBA","first":true}`)), 0, true); err != nil {
		t.Fatal(err)
	}

	results := make(chan error, 2)
	go func() {
		_, err := store.PutObject(ctx, "owner", "concurrent-a", "04040404040404040404040404040404", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"BAQEBAQEBAQEBAQEBAQEBA","writer":"a"}`)), 1, false)
		results <- err
	}()
	go func() {
		_, err := store.PutObject(ctx, "owner", "concurrent-b", "04040404040404040404040404040404", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"BAQEBAQEBAQEBAQEBAQEBA","writer":"b"}`)), 1, false)
		results <- err
	}()
	var successes, conflicts int
	for range 2 {
		err := <-results
		if err == nil {
			successes++
		} else if errors.Is(err, ErrVersionConflict) {
			var snapshot *VersionConflictError
			if !errors.As(err, &snapshot) || snapshot.CurrentVersion != 2 {
				t.Fatalf("concurrent update conflict snapshot = %v", err)
			}
			conflicts++
		} else {
			t.Fatalf("concurrent update: %v", err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("successes=%d conflicts=%d", successes, conflicts)
	}
}

func TestPostgresSoftDeleteRestoreAndPruneFloor(t *testing.T) {
	t.Parallel()
	dsn := os.Getenv("FOREVERSAFE_TEST_POSTGRES_DSN")
	if dsn == "" {
		dsn = "host=/tmp port=5432 user=vanilla dbname=postgres sslmode=disable"
	}
	admin, err := sql.Open("pgx", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	ctx := context.Background()
	schema := fmt.Sprintf("hosted_lifecycle_test_%d", os.Getpid())
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
	store, err := OpenPostgres(dsn + " search_path=" + schema)
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer store.Close()
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVault(ctx, "06060606060606060606060606060606", "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject(ctx, "owner", "lifecycle-create", "06060606060606060606060606060606", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"BgYGBgYGBgYGBgYGBgYGBg","first":true}`)), 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject(ctx, "owner", "lifecycle-update", "06060606060606060606060606060606", "root", []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"BgYGBgYGBgYGBgYGBgYGBg","second":true}`)), 1, false); err != nil {
		t.Fatal(err)
	}
	if err := store.SoftDeleteVault(ctx, "06060606060606060606060606060606", "owner"); err != nil {
		t.Fatal(err)
	}
	if _, err := store.GetObject(ctx, "owner", "06060606060606060606060606060606", "root"); !errors.Is(err, ErrNotFound) {
		t.Fatalf("soft-deleted read = %v", err)
	}
	if err := store.RestoreVault(ctx, "06060606060606060606060606060606", "owner"); err != nil {
		t.Fatal(err)
	}
	if err := store.Prune(ctx, "owner", "06060606060606060606060606060606", "root", 2, 30*24*60*60); !errors.Is(err, ErrRetentionFloor) {
		t.Fatalf("prune latest/floor = %v", err)
	}
}

func TestPostgresChangeFeedRoundTrip(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	firstID, first := testCommitItem(t, 41)
	secondID, second := testCommitItem(t, 42)
	if _, err := store.PutObject(ctx, "owner", "first", testCommitVaultID, firstID, first, 0, true); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutObject(ctx, "owner", "second", testCommitVaultID, secondID, second, 0, true); err != nil {
		t.Fatal(err)
	}
	tombstone := testTombstoneSuccessor(t, first)
	if _, err := store.PutObject(ctx, "owner", "updated", testCommitVaultID, firstID, tombstone, 1, false); err != nil {
		t.Fatal(err)
	}
	page, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 1, nil)
	if err != nil || len(page.Entries) != 1 || page.Entries[0].ObjectID != secondID ||
		page.Entries[0].ChangeSeq != 2 || page.HeadChangeSeq != 3 || page.NextCursor != 2 || !page.HasMore {
		t.Fatalf("first page = %+v, %v", page, err)
	}
	epoch := page.RestoreEpoch
	page, err = store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, page.NextCursor, 1, &epoch)
	event, parseErr := recordchain.ParseItemEvent(tombstone)
	if parseErr != nil {
		t.Fatal(parseErr)
	}
	wantHash := event.Hash()
	if err != nil || len(page.Entries) != 1 || page.Entries[0].ObjectID != firstID ||
		page.Entries[0].ChangeSeq != 3 || page.Entries[0].Version != 2 || page.Entries[0].Kind != recordchain.KindTombstone ||
		page.Entries[0].EventHash != fmt.Sprintf("%x", wantHash) || page.Entries[0].Size != len(tombstone) ||
		page.HeadChangeSeq != 3 || page.NextCursor != 3 || page.HasMore {
		t.Fatalf("last page = %+v, %v", page, err)
	}
	page, err = store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 2, nil)
	if err != nil || len(page.Entries) != 2 || page.HasMore {
		t.Fatalf("exact page = %+v, %v", page, err)
	}
	page, err = store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 3, 5, &epoch)
	if err != nil || len(page.Entries) != 0 || page.NextCursor != 3 || page.HeadChangeSeq != 3 || page.HasMore {
		t.Fatalf("empty page = %+v, %v", page, err)
	}
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 4, 5, &epoch); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("cursor beyond head = %v", err)
	}
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 2, 1, nil); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("cursor without epoch = %v", err)
	}
	if _, err := store.Restore(ctx, testCommitVaultID, compartment); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, &epoch); !errors.Is(err, ErrEpochChanged) {
		t.Fatalf("old epoch = %v", err)
	}
	page, err = store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, nil)
	if err != nil || page.RestoreEpoch != epoch+1 || len(page.Entries) != 2 {
		t.Fatalf("fresh scan after restore = %+v, %v", page, err)
	}
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, "missing", 0, 10, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing compartment = %v", err)
	}
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, -1, 10, nil); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("negative cursor = %v", err)
	}
	invalidEpoch := int64(-1)
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, &invalidEpoch); !errors.Is(err, ErrInvalidObject) {
		t.Fatalf("negative epoch = %v", err)
	}
}

func TestPostgresChangeFeedFailsClosedForUnreconciledItems(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"missing sequence", `UPDATE hosted_objects SET change_seq=NULL WHERE object_id=$1`},
		{"missing event hash", `UPDATE hosted_objects SET event_hash=NULL WHERE object_id=$1`},
		{"malformed event hash", `UPDATE hosted_objects SET event_hash='bad' WHERE object_id=$1`},
		{"invalid event kind", `UPDATE hosted_objects SET event_kind='invalid' WHERE object_id=$1`},
		{"missing version hash", `UPDATE hosted_object_versions SET event_hash=NULL WHERE object_id=$1`},
		{"version size mismatch", `UPDATE hosted_object_versions SET size_bytes=size_bytes+1 WHERE object_id=$1`},
		{"missing change entry", `DELETE FROM hosted_change_entries WHERE object_id=$1`},
		{"wrong change kind", `UPDATE hosted_change_entries SET kind='rekey' WHERE object_id=$1`},
		{"future sequence", `UPDATE hosted_objects SET change_seq=999 WHERE object_id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newCommitPostgres(t)
			ctx := context.Background()
			id, body := testCommitItem(t, 43)
			if _, err := store.PutObject(ctx, "owner", "item", testCommitVaultID, id, body, 0, true); err != nil {
				t.Fatal(err)
			}
			if _, err := store.db.ExecContext(ctx, tc.sql, id); err != nil {
				t.Fatal(err)
			}
			compartment := recordchain.FormatUUID(testCommitCompartmentID())
			epoch := int64(0)
			if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 1, 10, &epoch); !errors.Is(err, ErrStorage) {
				t.Fatalf("unreconciled feed = %v", err)
			}
		})
	}
}

func makeLegacyItem(t *testing.T, store *PostgresStore, objectID string) {
	t.Helper()
	ctx := context.Background()
	if _, err := store.db.ExecContext(ctx, `DELETE FROM hosted_change_entries WHERE vault_id=$1 AND object_id=$2`, testCommitVaultID, objectID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE hosted_objects SET change_seq=NULL, event_hash=NULL, event_kind=NULL WHERE vault_id=$1 AND object_id=$2`, testCommitVaultID, objectID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE hosted_object_versions SET event_hash=NULL WHERE vault_id=$1 AND object_id=$2`, testCommitVaultID, objectID); err != nil {
		t.Fatal(err)
	}
}

func TestPostgresReconcileLegacyItemChanges(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	legacyID, legacyBody := testCommitItem(t, 51)
	indexedID, indexedBody := testCommitItem(t, 52)
	for _, entry := range []struct {
		id   string
		body []byte
	}{{legacyID, legacyBody}, {indexedID, indexedBody}} {
		if _, err := store.PutObject(ctx, "owner", entry.id, testCommitVaultID, entry.id, entry.body, 0, true); err != nil {
			t.Fatal(err)
		}
	}
	tombstone := testTombstoneSuccessor(t, legacyBody)
	if _, err := store.PutObject(ctx, "owner", "tombstone", testCommitVaultID, legacyID, tombstone, 1, false); err != nil {
		t.Fatal(err)
	}
	makeLegacyItem(t, store, legacyID)
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, nil); !errors.Is(err, ErrStorage) {
		t.Fatalf("unreconciled feed = %v", err)
	}
	count, err := store.ReconcileLegacyItemChanges(ctx, "owner", testCommitVaultID, compartment)
	if err != nil || count != 1 {
		t.Fatalf("reconcile = %d, %v", count, err)
	}
	page, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, nil)
	if err != nil || page.HeadChangeSeq != 4 || len(page.Entries) != 2 ||
		page.Entries[0].ObjectID != indexedID || page.Entries[1].ObjectID != legacyID ||
		page.Entries[1].Version != 2 || page.Entries[1].Kind != "tombstone" {
		t.Fatalf("reconciled page = %+v, %v", page, err)
	}
	count, err = store.ReconcileLegacyItemChanges(ctx, "owner", testCommitVaultID, compartment)
	if err != nil || count != 0 {
		t.Fatalf("repeated reconcile = %d, %v", count, err)
	}
}

func TestPostgresReconcileLegacyItemsFromEmptyIndex(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	firstID, firstBody := testCommitItem(t, 61)
	secondID, secondBody := testCommitItem(t, 62)
	for _, entry := range []struct {
		id   string
		body []byte
	}{{secondID, secondBody}, {firstID, firstBody}} {
		if _, err := store.PutObject(ctx, "owner", entry.id, testCommitVaultID, entry.id, entry.body, 0, true); err != nil {
			t.Fatal(err)
		}
		makeLegacyItem(t, store, entry.id)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE hosted_compartments SET change_seq=0 WHERE vault_id=$1`, testCommitVaultID); err != nil {
		t.Fatal(err)
	}
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	count, err := store.ReconcileLegacyItemChanges(ctx, "owner", testCommitVaultID, compartment)
	if err != nil || count != 2 {
		t.Fatalf("reconcile = %d, %v", count, err)
	}
	page, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, nil)
	if err != nil || page.HeadChangeSeq != 2 || len(page.Entries) != 2 ||
		page.Entries[0].ObjectID != firstID || page.Entries[0].ChangeSeq != 1 ||
		page.Entries[1].ObjectID != secondID || page.Entries[1].ChangeSeq != 2 {
		t.Fatalf("reconciled page = %+v, %v", page, err)
	}
}

func TestPostgresReconcileLegacyItemsFailsClosed(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		sql  string
	}{
		{"partial object metadata", `UPDATE hosted_objects SET event_kind='put' WHERE object_id=$1`},
		{"partial version metadata", `UPDATE hosted_object_versions SET event_hash='partial' WHERE object_id=$1`},
		{"orphan change entry", `INSERT INTO hosted_change_entries(vault_id,compartment_id,change_seq,object_id,object_version,kind,restore_epoch) SELECT vault_id,split_part(object_id,'.',2),99,object_id,current_version,'put',0 FROM hosted_objects WHERE object_id=$1`},
		{"incorrect body hash", `UPDATE hosted_object_versions SET body_hash='bad' WHERE object_id=$1`},
		{"incorrect body size", `UPDATE hosted_object_versions SET size_bytes=size_bytes+1 WHERE object_id=$1`},
		{"invalid body", `UPDATE hosted_object_versions SET body='bad'::bytea WHERE object_id=$1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newCommitPostgres(t)
			ctx := context.Background()
			compartment := recordchain.FormatUUID(testCommitCompartmentID())
			firstID, firstBody := testCommitItem(t, 53)
			badID, badBody := testCommitItem(t, 54)
			for _, entry := range []struct {
				id   string
				body []byte
			}{{firstID, firstBody}, {badID, badBody}} {
				if _, err := store.PutObject(ctx, "owner", entry.id, testCommitVaultID, entry.id, entry.body, 0, true); err != nil {
					t.Fatal(err)
				}
				makeLegacyItem(t, store, entry.id)
			}
			if _, err := store.db.ExecContext(ctx, tc.sql, badID); err != nil {
				t.Fatal(err)
			}
			if _, err := store.ReconcileLegacyItemChanges(ctx, "owner", testCommitVaultID, compartment); !errors.Is(err, ErrStorage) {
				t.Fatalf("reconcile corrupt item = %v", err)
			}
			var seq sql.NullInt64
			if err := store.db.QueryRowContext(ctx, `SELECT change_seq FROM hosted_objects WHERE vault_id=$1 AND object_id=$2`, testCommitVaultID, firstID).Scan(&seq); err != nil {
				t.Fatal(err)
			}
			if seq.Valid {
				t.Fatalf("valid item was partially reconciled: %v", seq)
			}
		})
	}
}

func TestPostgresReconcileLegacyItemGuards(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		account string
		setup   func(*testing.T, *PostgresStore)
		want    error
	}{
		{"non-owner", "other", func(t *testing.T, s *PostgresStore) {}, ErrNotFound},
		{"collaborator", "collaborator", func(t *testing.T, s *PostgresStore) {
			testPostgresCollaborator(t, s)
			insertTestRelationship(t, s)
		}, ErrForbidden},
		{"restore fence", "owner", func(t *testing.T, s *PostgresStore) {
			t.Helper()
			if _, err := s.db.ExecContext(context.Background(), `UPDATE hosted_compartments SET restore_fence=TRUE`); err != nil {
				t.Fatal(err)
			}
		}, ErrRestoreFence},
		{"deleted header", "owner", func(t *testing.T, s *PostgresStore) {
			t.Helper()
			if _, err := s.db.ExecContext(context.Background(), `UPDATE hosted_objects SET state='deleted' WHERE kind='compartment'`); err != nil {
				t.Fatal(err)
			}
		}, ErrNotFound},
		{"exhausted sequence", "owner", func(t *testing.T, s *PostgresStore) {
			t.Helper()
			if _, err := s.db.ExecContext(context.Background(), `UPDATE hosted_compartments SET change_seq=9223372036854775807`); err != nil {
				t.Fatal(err)
			}
		}, ErrStorage},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newCommitPostgres(t)
			ctx := context.Background()
			id, body := testCommitItem(t, 55)
			if _, err := store.PutObject(ctx, "owner", "item", testCommitVaultID, id, body, 0, true); err != nil {
				t.Fatal(err)
			}
			makeLegacyItem(t, store, id)
			tc.setup(t, store)
			compartment := recordchain.FormatUUID(testCommitCompartmentID())
			if _, err := store.ReconcileLegacyItemChanges(ctx, tc.account, testCommitVaultID, compartment); !errors.Is(err, tc.want) {
				t.Fatalf("reconcile = %v, want %v", err, tc.want)
			}
			var seq sql.NullInt64
			if err := store.db.QueryRowContext(ctx, `SELECT change_seq FROM hosted_objects WHERE object_id=$1`, id).Scan(&seq); err != nil {
				t.Fatal(err)
			}
			if seq.Valid {
				t.Fatalf("guard failure indexed item: %v", seq)
			}
		})
	}
}

func TestPostgresReconcileLegacyRejectsInvalidConsistentBody(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		body func(*testing.T, []byte) []byte
	}{
		{"invalid JSON structure", func(t *testing.T, _ []byte) []byte {
			return []byte("{}")
		}},
		{"wrong item identity", func(t *testing.T, _ []byte) []byte {
			_, body := testCommitItem(t, 58)
			return body
		}},
		{"body hash mismatch", func(t *testing.T, body []byte) []byte {
			t.Helper()
			var event recordchain.ItemEvent
			if err := json.Unmarshal(body, &event); err != nil {
				t.Fatal(err)
			}
			event.Ciphertext[0] ^= 1
			body, err := json.Marshal(event)
			if err != nil {
				t.Fatal(err)
			}
			return body
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			store := newCommitPostgres(t)
			ctx := context.Background()
			id, body := testCommitItem(t, 57)
			if _, err := store.PutObject(ctx, "owner", "item", testCommitVaultID, id, body, 0, true); err != nil {
				t.Fatal(err)
			}
			makeLegacyItem(t, store, id)
			body = tc.body(t, body)
			hash := hexHash(body)
			if _, err := store.db.ExecContext(ctx, `UPDATE hosted_object_versions SET body=$2,body_hash=$3,size_bytes=$4 WHERE object_id=$1`, id, body, hash, len(body)); err != nil {
				t.Fatal(err)
			}
			if _, err := store.db.ExecContext(ctx, `UPDATE hosted_objects SET body_hash=$2,size_bytes=$3 WHERE object_id=$1`, id, hash, len(body)); err != nil {
				t.Fatal(err)
			}
			compartment := recordchain.FormatUUID(testCommitCompartmentID())
			if _, err := store.ReconcileLegacyItemChanges(ctx, "owner", testCommitVaultID, compartment); !errors.Is(err, ErrStorage) {
				t.Fatalf("reconcile invalid body = %v", err)
			}
		})
	}
}

func TestPostgresReconcileLegacyRollsBackForIndexedCorruption(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	legacyID, legacyBody := testCommitItem(t, 59)
	indexedID, indexedBody := testCommitItem(t, 60)
	for _, entry := range []struct {
		id   string
		body []byte
	}{{legacyID, legacyBody}, {indexedID, indexedBody}} {
		if _, err := store.PutObject(ctx, "owner", entry.id, testCommitVaultID, entry.id, entry.body, 0, true); err != nil {
			t.Fatal(err)
		}
	}
	makeLegacyItem(t, store, legacyID)
	if _, err := store.db.ExecContext(ctx, `UPDATE hosted_object_versions SET event_hash=NULL WHERE object_id=$1`, indexedID); err != nil {
		t.Fatal(err)
	}
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	if _, err := store.ReconcileLegacyItemChanges(ctx, "owner", testCommitVaultID, compartment); !errors.Is(err, ErrStorage) {
		t.Fatalf("reconcile with corrupt indexed item = %v", err)
	}
	var seq sql.NullInt64
	if err := store.db.QueryRowContext(ctx, `SELECT change_seq FROM hosted_objects WHERE object_id=$1`, legacyID).Scan(&seq); err != nil {
		t.Fatal(err)
	}
	if seq.Valid {
		t.Fatalf("legacy item was partially indexed: %v", seq)
	}
}

func TestPostgresReconcileLegacyItemOrdersAgainstWrite(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	id, body := testCommitItem(t, 56)
	if _, err := store.PutObject(ctx, "owner", "initial", testCommitVaultID, id, body, 0, true); err != nil {
		t.Fatal(err)
	}
	makeLegacyItem(t, store, id)
	conn, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var pid int
	if err := conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	locker, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Rollback()
	if _, err := locker.ExecContext(ctx, `SELECT 1 FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2 FOR UPDATE`, testCommitVaultID, compartment); err != nil {
		t.Fatal(err)
	}
	reconciled := make(chan error, 1)
	go func() {
		_, err := store.ReconcileLegacyItemChanges(ctx, "owner", testCommitVaultID, compartment)
		reconciled <- err
	}()
	waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid)
	var reconcilePID int
	if err := store.db.QueryRowContext(ctx, `SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&reconcilePID); err != nil {
		t.Fatal(err)
	}
	successor := testTombstoneSuccessor(t, body)
	written := make(chan error, 1)
	go func() {
		_, err := store.PutObject(ctx, "owner", "successor", testCommitVaultID, id, successor, 1, false)
		written <- err
	}()
	waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, reconcilePID)
	if err := locker.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-reconciled; err != nil {
		t.Fatal(err)
	}
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	page, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, nil)
	if err != nil || page.HeadChangeSeq != 3 || len(page.Entries) != 1 ||
		page.Entries[0].Version != 2 || page.Entries[0].Kind != "tombstone" || page.Entries[0].ChangeSeq != 3 {
		t.Fatalf("page after write = %+v, %v", page, err)
	}
}

func TestPostgresReconcileLegacyItemOrdersAgainstRestore(t *testing.T) {
	t.Parallel()
	for _, order := range []string{"reconcile-first", "restore-first"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			store := newCommitPostgres(t)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			compartment := recordchain.FormatUUID(testCommitCompartmentID())
			id, body := testCommitItem(t, 63)
			if _, err := store.PutObject(ctx, "owner", "initial", testCommitVaultID, id, body, 0, true); err != nil {
				t.Fatal(err)
			}
			makeLegacyItem(t, store, id)
			conn, err := store.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var pid int
			if err := conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			locker, err := conn.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer locker.Rollback()
			if _, err := locker.ExecContext(ctx, `SELECT 1 FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2 FOR UPDATE`, testCommitVaultID, compartment); err != nil {
				t.Fatal(err)
			}
			reconciled := make(chan error, 1)
			reconcile := func() {
				go func() {
					_, err := store.ReconcileLegacyItemChanges(ctx, "owner", testCommitVaultID, compartment)
					reconciled <- err
				}()
			}
			restored := make(chan error, 1)
			restore := func() {
				go func() {
					_, err := store.Restore(ctx, testCommitVaultID, compartment)
					restored <- err
				}()
			}
			if order == "restore-first" {
				restore()
			} else {
				reconcile()
			}
			waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid)
			var firstPID int
			if err := store.db.QueryRowContext(ctx, `SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&firstPID); err != nil {
				t.Fatal(err)
			}
			if order == "restore-first" {
				reconcile()
			} else {
				restore()
			}
			waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, firstPID)
			if err := locker.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-restored; err != nil {
				t.Fatalf("restore = %v", err)
			}
			err = <-reconciled
			if order == "restore-first" && !errors.Is(err, ErrRestoreFence) {
				t.Fatalf("reconcile after restore = %v", err)
			}
			if order == "reconcile-first" && err != nil {
				t.Fatalf("reconcile before restore = %v", err)
			}
			var seq sql.NullInt64
			if err := store.db.QueryRowContext(ctx, `SELECT change_seq FROM hosted_objects WHERE object_id=$1`, id).Scan(&seq); err != nil {
				t.Fatal(err)
			}
			if seq.Valid != (order == "reconcile-first") {
				t.Fatalf("indexed after %s = %v", order, seq)
			}
		})
	}
}

func TestPostgresChangeFeedAuthorization(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx := context.Background()
	id, body := testCommitItem(t, 45)
	if _, err := store.PutObject(ctx, "owner", "item", testCommitVaultID, id, body, 0, true); err != nil {
		t.Fatal(err)
	}
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	testPostgresCollaborator(t, store)
	other := &PostgresStore{db: store.db, txq: store.txq, now: time.Now}
	testPostgresCollaborator(t, other)
	insertTestRelationship(t, store)
	for _, account := range []string{"owner", "collaborator"} {
		page, err := store.ListChangesContext(ctx, account, testCommitVaultID, compartment, 0, 10, nil)
		if err != nil || len(page.Entries) != 1 || page.Entries[0].ObjectID != id {
			t.Fatalf("%s feed = %+v, %v", account, page, err)
		}
	}
	if _, err := store.ListChangesContext(ctx, "other", testCommitVaultID, compartment, 0, 10, nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("inactive account = %v", err)
	}
	if _, err := store.db.ExecContext(ctx, `UPDATE hosted_relationships SET removed_at=NOW() WHERE vault_id=$1`, testCommitVaultID); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListChangesContext(ctx, "collaborator", testCommitVaultID, compartment, 0, 10, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed collaborator = %v", err)
	}
	if _, err := other.ListChangesContext(ctx, "collaborator", testCommitVaultID, compartment, 0, 10, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("removed collaborator on second instance = %v", err)
	}
	store.authorization.SetAccount("owner", authz.AccountSuspended)
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, nil); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("suspended owner = %v", err)
	}
	store.authorization.SetAccount("owner", authz.AccountActive)
	store.authorization.FailPolicyChecks()
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, nil); !errors.Is(err, ErrStorage) {
		t.Fatalf("unavailable policy = %v", err)
	}
	store.authorization.ResumePolicyChecks()
	if _, err := store.db.ExecContext(ctx, `UPDATE hosted_objects SET state='deleted' WHERE vault_id=$1 AND object_id=$2`,
		testCommitVaultID, "compartment."+compartment); err != nil {
		t.Fatal(err)
	}
	if _, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, nil); !errors.Is(err, ErrNotFound) {
		t.Fatalf("deleted compartment header = %v", err)
	}
}

func TestPostgresChangeFeedRevocationOrdering(t *testing.T) {
	t.Parallel()
	for _, order := range []string{"read-first", "revoke-first"} {
		t.Run(order, func(t *testing.T) {
			t.Parallel()
			store := newCommitPostgres(t)
			testPostgresCollaborator(t, store)
			insertTestRelationship(t, store)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			compartment := recordchain.FormatUUID(testCommitCompartmentID())
			conn, err := store.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			var pid int
			if err := conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
				t.Fatal(err)
			}
			tx, err := conn.BeginTx(ctx, nil)
			if err != nil {
				t.Fatal(err)
			}
			defer tx.Rollback()
			if order == "revoke-first" {
				_, err = tx.ExecContext(ctx, `UPDATE hosted_relationships SET removed_at=NOW() WHERE vault_id=$1`, testCommitVaultID)
			} else {
				_, err = tx.ExecContext(ctx, `SELECT 1 FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2 FOR UPDATE`, testCommitVaultID, compartment)
			}
			if err != nil {
				t.Fatal(err)
			}
			read := make(chan error, 1)
			go func() {
				_, err := store.ListChangesContext(ctx, "collaborator", testCommitVaultID, compartment, 0, 10, nil)
				read <- err
			}()
			waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid)
			if order == "revoke-first" {
				if err := tx.Commit(); err != nil {
					t.Fatal(err)
				}
				if err := <-read; !errors.Is(err, ErrNotFound) {
					t.Fatalf("read after committed revocation = %v", err)
				}
				return
			}
			revoker, err := store.db.Conn(ctx)
			if err != nil {
				t.Fatal(err)
			}
			defer revoker.Close()
			var revokerPID int
			if err := revoker.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&revokerPID); err != nil {
				t.Fatal(err)
			}
			revoked := make(chan error, 1)
			go func() {
				_, err := revoker.ExecContext(ctx, `UPDATE hosted_relationships SET removed_at=NOW() WHERE vault_id=$1`, testCommitVaultID)
				revoked <- err
			}()
			waitForPostgresBlock(t, ctx, store.db, `SELECT cardinality(pg_blocking_pids($1)) > 0`, revokerPID)
			if err := tx.Commit(); err != nil {
				t.Fatal(err)
			}
			if err := <-read; err != nil {
				t.Fatalf("in-flight read = %v", err)
			}
			if err := <-revoked; err != nil {
				t.Fatalf("revocation = %v", err)
			}
			if _, err := store.ListChangesContext(ctx, "collaborator", testCommitVaultID, compartment, 0, 10, nil); !errors.Is(err, ErrNotFound) {
				t.Fatalf("read after revocation = %v", err)
			}
		})
	}
}

func TestPostgresChangeFeedWaitsForWriteCommit(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if _, err := store.db.ExecContext(ctx, `CREATE FUNCTION block_feed_commit() RETURNS trigger
		LANGUAGE plpgsql AS $$ BEGIN
		PERFORM pg_advisory_xact_lock(hashtextextended(current_schema(), 0));
		RETURN NEW;
		END $$`); err != nil {
		t.Fatal(err)
	}
	if _, err := store.db.ExecContext(ctx, `CREATE CONSTRAINT TRIGGER block_feed_commit
		AFTER INSERT ON hosted_object_versions DEFERRABLE INITIALLY DEFERRED
		FOR EACH ROW EXECUTE FUNCTION block_feed_commit()`); err != nil {
		t.Fatal(err)
	}
	conn, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var pid int
	if err := conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_lock(hashtextextended(current_schema(), 0))`); err != nil {
		t.Fatal(err)
	}
	locked := true
	defer func() {
		if locked {
			_, _ = conn.ExecContext(context.Background(), `SELECT pg_advisory_unlock(hashtextextended(current_schema(), 0))`)
		}
	}()
	id, body := testCommitItem(t, 44)
	written := make(chan error, 1)
	go func() {
		_, err := store.PutObject(ctx, "owner", "write", testCommitVaultID, id, body, 0, true)
		written <- err
	}()
	waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid)
	var writerPID int
	if err := store.db.QueryRowContext(ctx, `SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&writerPID); err != nil {
		t.Fatal(err)
	}
	type result struct {
		page ChangePage
		err  error
	}
	read := make(chan result, 1)
	go func() {
		page, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, recordchain.FormatUUID(testCommitCompartmentID()), 0, 10, nil)
		read <- result{page, err}
	}()
	waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, writerPID)
	if _, err := conn.ExecContext(ctx, `SELECT pg_advisory_unlock(hashtextextended(current_schema(), 0))`); err != nil {
		t.Fatal(err)
	}
	locked = false
	if err := <-written; err != nil {
		t.Fatal(err)
	}
	got := <-read
	if got.err != nil || got.page.HeadChangeSeq != 1 || len(got.page.Entries) != 1 || got.page.Entries[0].ObjectID != id {
		t.Fatalf("page after write = %+v, %v", got.page, got.err)
	}
}

func TestPostgresChangeFeedOrdersAgainstRestore(t *testing.T) {
	t.Parallel()
	store := newCommitPostgres(t)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	compartment := recordchain.FormatUUID(testCommitCompartmentID())
	conn, err := store.db.Conn(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	var pid int
	if err := conn.QueryRowContext(ctx, `SELECT pg_backend_pid()`).Scan(&pid); err != nil {
		t.Fatal(err)
	}
	locker, err := conn.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer locker.Rollback()
	if _, err := locker.ExecContext(ctx, `SELECT 1 FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2 FOR UPDATE`, testCommitVaultID, compartment); err != nil {
		t.Fatal(err)
	}
	restored := make(chan error, 1)
	go func() {
		_, err := store.Restore(ctx, testCommitVaultID, compartment)
		restored <- err
	}()
	waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, pid)
	var restorePID int
	if err := store.db.QueryRowContext(ctx, `SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))`, pid).Scan(&restorePID); err != nil {
		t.Fatal(err)
	}
	read := make(chan error, 1)
	go func() {
		epoch := int64(0)
		_, err := store.ListChangesContext(ctx, "owner", testCommitVaultID, compartment, 0, 10, &epoch)
		read <- err
	}()
	waitForPostgresBlock(t, ctx, store.db, `SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid)))`, restorePID)
	if err := locker.Commit(); err != nil {
		t.Fatal(err)
	}
	if err := <-restored; err != nil {
		t.Fatal(err)
	}
	err = <-read
	var changed *EpochChangedError
	if !errors.As(err, &changed) || changed.CurrentEpoch != 1 {
		t.Fatalf("read against restore = %v", err)
	}
}
