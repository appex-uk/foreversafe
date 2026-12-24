package hosted

import (
	"errors"
	"fmt"
	"math/rand"
	"testing"
)

func TestChangeSeqAndCursorAdvance(t *testing.T) {
	t.Parallel()
	feed := NewChangeFeed()
	feed.CreateCompartment("vault-a", "compartment-a")
	first, err := feed.Append("vault-a", "compartment-a", "item.vault-a.item-a", 1)
	if err != nil || first.ChangeSeq != 1 {
		t.Fatalf("first append = %+v, %v", first, err)
	}
	second, err := feed.Append("vault-a", "compartment-a", "item.vault-a.item-a", 2)
	if err != nil || second.ChangeSeq != 2 {
		t.Fatalf("second append = %+v, %v", second, err)
	}
	page, err := feed.List("vault-a", "compartment-a", 0, 1, 0)
	if err != nil || len(page.Entries) != 1 || page.Entries[0].ChangeSeq != 1 {
		t.Fatalf("first page = %+v, %v", page, err)
	}
	next, err := feed.List("vault-a", "compartment-a", page.NextCursor, 10, 0)
	if err != nil || len(next.Entries) != 1 || next.Entries[0].ChangeSeq != 2 {
		t.Fatalf("second page = %+v, %v", next, err)
	}
}

func TestOldCursorGetsEpochChanged(t *testing.T) {
	t.Parallel()
	feed := NewChangeFeed()
	feed.CreateCompartment("vault-a", "compartment-a")
	feed.Restore("vault-a", "compartment-a")
	if _, err := feed.List("vault-a", "compartment-a", 0, 100, 1); !errors.Is(err, ErrEpochChanged) {
		t.Fatalf("old cursor error = %v", err)
	}
	page, err := feed.List("vault-a", "compartment-a", 0, 100, feed.RestoreEpoch())
	if err != nil || page.RestoreEpoch != feed.RestoreEpoch() {
		t.Fatalf("fresh cursor = %+v, %v", page, err)
	}
}

func TestRestoreFenceBlocksWritesUntilRepair(t *testing.T) {
	t.Parallel()
	feed := NewChangeFeed()
	feed.CreateCompartment("vault-a", "compartment-a")
	feed.Restore("vault-a", "compartment-a")
	if _, err := feed.Append("vault-a", "compartment-a", "item.vault-a.item-a", 1); !errors.Is(err, ErrRestoreFence) {
		t.Fatalf("fenced write = %v", err)
	}
	if err := feed.Repair("vault-a", "compartment-a", 1); err != nil {
		t.Fatal(err)
	}
	if _, err := feed.Append("vault-a", "compartment-a", "item.vault-a.item-a", 1); err != nil {
		t.Fatalf("repaired write = %v", err)
	}
}

func TestRecoveryExerciseCoversEpochFenceAndRepeatedRestore(t *testing.T) {
	t.Parallel()

	feed := NewChangeFeed()
	feed.CreateCompartment("vault-a", "compartment-a")

	before, err := feed.Append("vault-a", "compartment-a", "item.vault-a.item-a", 3)
	if err != nil {
		t.Fatal(err)
	}
	oldEpoch := feed.RestoreEpoch()

	firstEpoch, err := func() (int64, error) {
		feed.Restore("vault-a", "compartment-a")
		return feed.RestoreEpoch(), nil
	}()
	if err != nil {
		t.Fatal(err)
	}
	if _, err := feed.List("vault-a", "compartment-a", before.ChangeSeq, 100, oldEpoch); !errors.Is(err, ErrEpochChanged) {
		t.Fatalf("old epoch must be rejected: %v", err)
	}
	if _, err := feed.Append("vault-a", "compartment-a", "item.vault-a.item-a", 4); !errors.Is(err, ErrRestoreFence) {
		t.Fatalf("restored compartment must be fenced: %v", err)
	}

	if err := feed.Repair("vault-a", "compartment-a", before.ChangeSeq); err != nil {
		t.Fatal(err)
	}
	after, err := feed.Append("vault-a", "compartment-a", "item.vault-a.item-a", 4)
	if err != nil {
		t.Fatalf("repaired compartment must accept writes: %v", err)
	}
	if after.ChangeSeq < before.ChangeSeq {
		t.Fatalf("re-published write regressed: before=%d after=%d", before.ChangeSeq, after.ChangeSeq)
	}

	feed.Restore("vault-a", "compartment-a")
	secondEpoch := feed.RestoreEpoch()
	if secondEpoch <= firstEpoch {
		t.Fatalf("repeated restore reused epoch: first=%d second=%d", firstEpoch, secondEpoch)
	}
}

func TestStalePolicyAndDifferentItemsDoNotContend(t *testing.T) {
	t.Parallel()
	feed := NewChangeFeed()
	feed.CreateCompartment("vault-a", "compartment-a")
	feed.SetGeneration("vault-a", "compartment-a", 2)
	if _, err := feed.AppendAtGeneration("vault-a", "compartment-a", "item.vault-a.item-a", 1, 1); !errors.Is(err, ErrStalePolicy) {
		t.Fatalf("stale policy = %v", err)
	}
	if _, err := feed.AppendAtGeneration("vault-a", "compartment-a", "item.vault-a.item-a", 1, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := feed.AppendAtGeneration("vault-a", "compartment-a", "item.vault-a.item-b", 1, 2); err != nil {
		t.Fatalf("different item contended: %v", err)
	}
}

func TestPostgresRestoreAndRepair(t *testing.T) {
	t.Parallel()
	dsn := "host=/tmp port=5432 user=vanilla dbname=postgres sslmode=disable"
	store, err := OpenPostgres(dsn)
	if err != nil {
		t.Skipf("PostgreSQL unavailable: %v", err)
	}
	defer store.Close()
	ctx := t.Context()
	admin := store.db
	schema := fmt.Sprintf("hosted_restore_test_%d", rand.Intn(1<<30))
	if _, err := admin.ExecContext(ctx, "DROP SCHEMA IF EXISTS "+schema+" CASCADE"); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, "CREATE SCHEMA "+schema); err != nil {
		t.Fatal(err)
	}
	defer admin.ExecContext(ctx, "DROP SCHEMA "+schema+" CASCADE")
	if _, err := admin.ExecContext(ctx, "SET search_path TO "+schema+", public"); err != nil {
		t.Fatal(err)
	}
	if err := store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if err := store.CreateVault(ctx, "vault-r", "owner", 1<<20); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.ExecContext(ctx, `
		INSERT INTO hosted_compartments(vault_id, compartment_id)
		VALUES ('vault-r','compartment-a')`); err != nil {
		t.Fatal(err)
	}
	epoch, err := store.Restore(ctx, "vault-r", "compartment-a")
	if err != nil {
		t.Fatal(err)
	}
	if epoch < 1 {
		t.Fatalf("restore epoch = %d", epoch)
	}
	readOnly, reason, err := store.RecoveryStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if !readOnly || reason == "" {
		t.Fatalf("restore status = readOnly %v reason %q", readOnly, reason)
	}
	secondEpoch, err := store.Restore(ctx, "vault-r", "compartment-a")
	if err != nil {
		t.Fatalf("second restore: %v", err)
	}
	if secondEpoch <= epoch {
		t.Fatalf("restores reused epoch: first=%d second=%d", epoch, secondEpoch)
	}
	var auditType string
	var auditEpoch int64
	if err := admin.QueryRowContext(ctx, `
		SELECT audit_type, restore_epoch
		FROM hosted_compartment_audit
		WHERE vault_id='vault-r' AND compartment_id='compartment-a' AND audit_seq=1`,
	).Scan(&auditType, &auditEpoch); err != nil {
		t.Fatalf("restore audit: %v", err)
	}
	if auditType != "restore" || auditEpoch != epoch {
		t.Fatalf("restore audit = %q/%d, want restore/%d", auditType, auditEpoch, epoch)
	}
	if err := store.AppendChange(ctx, "vault-r", "compartment-a", "item.vault-r.item-a", 1, 1); !errors.Is(err, ErrRestoreFence) {
		t.Fatalf("fenced append = %v", err)
	}
	if err := store.Repair(ctx, "vault-r", "compartment-a", 1); err != nil {
		t.Fatal(err)
	}
	if err := store.CompleteRestore(ctx); err != nil {
		t.Fatal(err)
	}
	readOnly, reason, err = store.RecoveryStatus(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if readOnly || reason != "" {
		t.Fatalf("completed restore status = readOnly %v reason %q", readOnly, reason)
	}
	if err := store.AppendChange(ctx, "vault-r", "compartment-a", "item.vault-r.item-a", 1, 1); err != nil {
		t.Fatalf("append after repair = %v", err)
	}
}
