package sync

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
)

func TestQueueSealsAndRestoresOperations(t *testing.T) {
	t.Parallel()
	queue, err := NewQueue([]byte("queue-key-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{
		OpID: "op-1", VaultID: "vault-a", CompartmentID: "compartment-a",
		ItemID: "item-a", BaseSeq: 3, Type: "set",
		Set: FieldSet{Name: "renamed"},
	}
	if err := queue.Enqueue(op); err != nil {
		t.Fatal(err)
	}
	snapshot, err := queue.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(snapshot, []byte("renamed")) {
		t.Fatal("sealed snapshot contains plaintext")
	}
	restored, err := LoadQueue([]byte("queue-key-must-be-at-least-32-bytes"), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	got, err := restored.Drain()
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].OpID != "op-1" || got[0].Set.Name != "renamed" {
		t.Fatalf("restored operations = %+v", got)
	}
}

func TestPreparedRequestResendsSameBytes(t *testing.T) {
	t.Parallel()
	queue, err := NewQueue([]byte("queue-key-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	request := PreparedRequest{
		OperationID: "op-1", IdempotencyKey: "idem-1",
		Method: "PUT", URL: "/api/v1/item", Body: []byte(`{"seq":4}`),
	}
	if err := queue.Prepare(request); err != nil {
		t.Fatal(err)
	}
	snapshot, err := queue.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := LoadQueue([]byte("queue-key-must-be-at-least-32-bytes"), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	got, err := restored.Prepared("op-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.IdempotencyKey != "idem-1" || got.Method != "PUT" ||
		!bytes.Equal(got.Body, []byte(`{"seq":4}`)) {
		t.Fatalf("prepared request changed: %+v", got)
	}
}

func TestRebaseStopsAtFiveAndKeepsContendedWork(t *testing.T) {
	t.Parallel()
	flush := NewRebaseFlusher()
	for try := 1; try <= 5; try++ {
		result := flush.Try("op-1", ErrVersionConflict)
		if try < 5 && result != ResultRetry {
			t.Fatalf("try %d = %v", try, result)
		}
		if try == 5 && result != ResultContended {
			t.Fatalf("try 5 = %v", result)
		}
	}
	if !flush.Contended("op-1") {
		t.Fatal("contended operation was dropped")
	}
}

func TestTamperedSnapshotFailsAuthentication(t *testing.T) {
	t.Parallel()
	queue, err := NewQueue([]byte("queue-key-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(Operation{OpID: "op-1", VaultID: "vault-a", ItemID: "item-a", Type: "set"}); err != nil {
		t.Fatal(err)
	}
	snapshot, err := queue.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	snapshot[0] ^= 1
	if _, err := LoadQueue([]byte("queue-key-must-be-at-least-32-bytes"), snapshot); !errors.Is(err, ErrQueueTampered) {
		t.Fatalf("tampered snapshot error = %v", err)
	}
}

func TestSnapshotDoesNotExposeOperationPlaintext(t *testing.T) {
	t.Parallel()
	queue, err := NewQueue([]byte("queue-key-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{OpID: "op-1", VaultID: "vault-a", ItemID: "item-a", Type: "set", Set: FieldSet{Value: "secret-value"}}
	if err := queue.Enqueue(op); err != nil {
		t.Fatal(err)
	}
	snapshot, err := queue.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(snapshot, []byte("secret-value")) {
		t.Fatal("snapshot contains operation plaintext")
	}
	var envelope map[string]json.RawMessage
	if err := json.Unmarshal(snapshot, &envelope); err != nil {
		t.Fatal(err)
	}
}

func TestCursorPersistsRestoreEpochAndChangeSeq(t *testing.T) {
	t.Parallel()
	cursors := NewCursorStore()
	cursors.Set("vault-a", "compartment-a", Cursor{RestoreEpoch: 3, ChangeSeq: 42})
	cursor, ok := cursors.Get("vault-a", "compartment-a")
	if !ok || cursor.RestoreEpoch != 3 || cursor.ChangeSeq != 42 {
		t.Fatalf("cursor = %+v, %v", cursor, ok)
	}
	cursors.ApplyRestoreEpoch("vault-a", "compartment-a", 4)
	cursor, ok = cursors.Get("vault-a", "compartment-a")
	if !ok || cursor.RestoreEpoch != 4 || cursor.ChangeSeq != 0 {
		t.Fatalf("restored cursor = %+v, %v", cursor, ok)
	}
}

func TestRevocationOrphansWithoutDiscarding(t *testing.T) {
	t.Parallel()
	queue, err := NewQueue([]byte("queue-key-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{OpID: "op-1", VaultID: "vault-a", CompartmentID: "compartment-a", ItemID: "item-a", Type: "set"}
	queue.Orphan(op)
	snapshot, err := queue.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := LoadQueue([]byte("queue-key-must-be-at-least-32-bytes"), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if len(restored.orphaned) != 1 || restored.orphaned[0].OpID != "op-1" {
		t.Fatalf("orphaned work = %+v", restored.orphaned)
	}
}

func TestAppliedOperationsAreRemovedAndPreparedRequestCleared(t *testing.T) {
	t.Parallel()
	queue, err := NewQueue([]byte("queue-key-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{OpID: "op-1", VaultID: "vault-a", CompartmentID: "compartment-a", ItemID: "item-a", Type: "set"}
	if err := queue.Enqueue(op); err != nil {
		t.Fatal(err)
	}
	if err := queue.Prepare(PreparedRequest{OperationID: "op-1", IdempotencyKey: "idem-1", Method: "PUT", URL: "/item", Body: []byte("{}")}); err != nil {
		t.Fatal(err)
	}
	if err := queue.MarkApplied("op-1"); err != nil {
		t.Fatal(err)
	}
	if queue.Unsynced() != 0 {
		t.Fatalf("unsynced count = %d, want 0", queue.Unsynced())
	}
	if _, err := queue.Prepared("op-1"); err == nil {
		t.Fatal("prepared request survived applied operation")
	}
}

func TestOrphanMovesQueuedWorkAndExportIsSealed(t *testing.T) {
	t.Parallel()
	queue, err := NewQueue([]byte("queue-key-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	op := Operation{OpID: "op-1", VaultID: "vault-a", CompartmentID: "compartment-a", ItemID: "item-a", Type: "set", Set: FieldSet{Value: "secret-value"}}
	if err := queue.Enqueue(op); err != nil {
		t.Fatal(err)
	}
	if err := queue.OrphanID("op-1"); err != nil {
		t.Fatal(err)
	}
	if queue.Unsynced() != 0 {
		t.Fatalf("unsynced count = %d, want 0", queue.Unsynced())
	}
	snapshot, err := queue.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(snapshot, []byte("secret-value")) {
		t.Fatal("orphan export contains plaintext")
	}
	restored, err := LoadQueue([]byte("queue-key-must-be-at-least-32-bytes"), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	if got := restored.Orphaned(); len(got) != 1 || got[0].OpID != "op-1" {
		t.Fatalf("orphaned work = %+v", got)
	}
}

func TestQueueCapsPerItemAndPreparedResends(t *testing.T) {
	t.Parallel()
	queue, err := NewQueue([]byte("queue-key-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	queue.SetLimits(2, 4096)
	if err := queue.Enqueue(Operation{OpID: "op-1", VaultID: "vault-a", CompartmentID: "compartment-a", ItemID: "item-a", Type: "set"}); err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(Operation{OpID: "op-2", VaultID: "vault-a", CompartmentID: "compartment-a", ItemID: "item-a", Type: "set"}); err != nil {
		t.Fatal(err)
	}
	if err := queue.Enqueue(Operation{OpID: "op-3", VaultID: "vault-a", CompartmentID: "compartment-a", ItemID: "item-a", Type: "set"}); !errors.Is(err, ErrQueueLimit) {
		t.Fatalf("queue limit error = %v", err)
	}
	request := PreparedRequest{OperationID: "op-1", IdempotencyKey: "idem-1", Method: "PUT", URL: "/item", Body: []byte(`{"seq":4}`)}
	if err := queue.Prepare(request); err != nil {
		t.Fatal(err)
	}
	snapshot, err := queue.Snapshot()
	if err != nil {
		t.Fatal(err)
	}
	restored, err := LoadQueue([]byte("queue-key-must-be-at-least-32-bytes"), snapshot)
	if err != nil {
		t.Fatal(err)
	}
	got, err := restored.Prepared("op-1")
	if err != nil {
		t.Fatal(err)
	}
	if got.OperationID != "op-1" || got.IdempotencyKey != "idem-1" || !bytes.Equal(got.Body, request.Body) {
		t.Fatalf("prepared resend changed: %+v", got)
	}
}

func TestPerItemDrainAndStatus(t *testing.T) {
	t.Parallel()
	queue, err := NewQueue([]byte("queue-key-must-be-at-least-32-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	for _, op := range []Operation{
		{OpID: "op-1", VaultID: "vault-a", CompartmentID: "compartment-a", ItemID: "item-a", Type: "set"},
		{OpID: "op-2", VaultID: "vault-a", CompartmentID: "compartment-a", ItemID: "item-b", Type: "set"},
	} {
		if err := queue.Enqueue(op); err != nil {
			t.Fatal(err)
		}
	}
	itemA, err := queue.DrainItem("vault-a", "compartment-a", "item-a")
	if err != nil {
		t.Fatal(err)
	}
	if len(itemA) != 1 || itemA[0].ItemID != "item-a" {
		t.Fatalf("item-a operations = %+v", itemA)
	}
	if got := queue.Status("item-b"); got != StatusWaiting {
		t.Fatalf("item-b status = %q", got)
	}
}
