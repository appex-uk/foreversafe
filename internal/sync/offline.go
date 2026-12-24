package sync

import (
	"crypto/rand"
	"encoding/json"
	"errors"
	"slices"
	"sync"

	"github.com/appexuk/foreversafe/internal/crypto"
)

var (
	ErrQueueTampered   = errors.New("sync: queued operation failed authentication")
	ErrVersionConflict = errors.New("sync: item version conflict")
	ErrQueueLimit      = errors.New("sync: queued operation limit reached")
)

type QueueStatus string

const (
	StatusWaiting     QueueStatus = "waiting"
	StatusContended   QueueStatus = "contended"
	StatusNeedsExport QueueStatus = "needs_attention"
	StatusSynced      QueueStatus = "synced"
)

type FieldSet struct {
	Name  string `json:"name,omitempty"`
	Kind  string `json:"kind,omitempty"`
	MIME  string `json:"mime,omitempty"`
	Value string `json:"value,omitempty"`
}

type Operation struct {
	OpID          string   `json:"op_id"`
	VaultID       string   `json:"vault_id"`
	CompartmentID string   `json:"compartment_id"`
	ItemID        string   `json:"item_id"`
	BaseSeq       uint64   `json:"base_seq"`
	Type          string   `json:"type"`
	Set           FieldSet `json:"set"`
	ClientTime    int64    `json:"client_time"`
}

type PreparedRequest struct {
	OperationID    string `json:"operation_id"`
	IdempotencyKey string `json:"idempotency_key"`
	Method         string `json:"method"`
	URL            string `json:"url"`
	Body           []byte `json:"body"`
}

type QueueEnvelope struct {
	Format  string `json:"format"`
	Version int    `json:"version"`
	Nonce   []byte `json:"nonce"`
	Body    []byte `json:"body"`
}

type Queue struct {
	mu            sync.Mutex
	key           []byte
	operations    []Operation
	prepared      map[string]PreparedRequest
	orphaned      []Operation
	contended     map[string]bool
	maxOperations int
	maxBytes      int
}

func NewQueue(key []byte) (*Queue, error) {
	if len(key) < 32 {
		return nil, errors.New("sync: queue key is too short")
	}
	return &Queue{
		key: append([]byte(nil), key...), operations: []Operation{},
		prepared: map[string]PreparedRequest{}, contended: map[string]bool{},
	}, nil
}

func (q *Queue) Enqueue(op Operation) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.maxOperations > 0 && len(q.operations)+1 > q.maxOperations {
		return ErrQueueLimit
	}
	if q.maxBytes > 0 {
		size := 0
		for _, existing := range q.operations {
			raw, err := json.Marshal(existing)
			if err == nil {
				size += len(raw)
			}
		}
		raw, err := json.Marshal(op)
		if err != nil {
			return err
		}
		if size+len(raw) > q.maxBytes {
			return ErrQueueLimit
		}
	}
	q.operations = append(q.operations, op)
	return nil
}

func (q *Queue) SetLimits(maxOperations, maxBytes int) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.maxOperations = maxOperations
	q.maxBytes = maxBytes
}

func (q *Queue) DrainItem(vaultID, compartmentID, itemID string) ([]Operation, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	out := []Operation{}
	for _, op := range q.operations {
		if op.VaultID == vaultID && op.CompartmentID == compartmentID && op.ItemID == itemID {
			out = append(out, op)
		}
	}
	return out, nil
}

func (q *Queue) Status(itemID string) QueueStatus {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, op := range q.operations {
		if op.ItemID == itemID {
			if q.contended[op.OpID] {
				return StatusContended
			}
			return StatusWaiting
		}
	}
	for _, op := range q.orphaned {
		if op.ItemID == itemID {
			return StatusNeedsExport
		}
	}
	return StatusSynced
}

func (q *Queue) Prepare(request PreparedRequest) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.prepared[request.OperationID] = request
	return nil
}

func (q *Queue) Prepared(operationID string) (PreparedRequest, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	request, ok := q.prepared[operationID]
	if !ok {
		return PreparedRequest{}, errors.New("sync: prepared request not found")
	}
	return request, nil
}

func (q *Queue) Drain() ([]Operation, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.operations), nil
}

func (q *Queue) Snapshot() ([]byte, error) {
	q.mu.Lock()
	defer q.mu.Unlock()
	payload, err := json.Marshal(struct {
		Operations []Operation                `json:"operations"`
		Prepared   map[string]PreparedRequest `json:"prepared"`
		Orphaned   []Operation                `json:"orphaned"`
		Contended  map[string]bool            `json:"contended"`
	}{
		Operations: q.operations, Prepared: q.prepared,
		Orphaned: q.orphaned, Contended: q.contended,
	})
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, crypto.QuantumNonceSize)
	if _, err := rand.Read(nonce); err != nil {
		return nil, err
	}
	ciphertext, err := crypto.SealQueue(q.key, nonce, payload)
	if err != nil {
		return nil, err
	}
	envelope := QueueEnvelope{Format: "foreversafe-pending-queue", Version: 1, Nonce: nonce, Body: ciphertext}
	return json.Marshal(envelope)
}

func LoadQueue(key, snapshot []byte) (*Queue, error) {
	if len(key) < 32 {
		return nil, errors.New("sync: queue key is too short")
	}
	var envelope QueueEnvelope
	if err := json.Unmarshal(snapshot, &envelope); err != nil {
		return nil, ErrQueueTampered
	}
	if envelope.Format != "foreversafe-pending-queue" || envelope.Version != 1 {
		return nil, ErrQueueTampered
	}
	payload, err := crypto.OpenQueue(key, envelope.Nonce, envelope.Body)
	if err != nil {
		return nil, ErrQueueTampered
	}
	var state struct {
		Operations []Operation                `json:"operations"`
		Prepared   map[string]PreparedRequest `json:"prepared"`
		Orphaned   []Operation                `json:"orphaned"`
		Contended  map[string]bool            `json:"contended"`
	}
	if err := json.Unmarshal(payload, &state); err != nil {
		return nil, ErrQueueTampered
	}
	if state.Prepared == nil {
		state.Prepared = map[string]PreparedRequest{}
	}
	if state.Contended == nil {
		state.Contended = map[string]bool{}
	}
	return &Queue{
		key: append([]byte(nil), key...), operations: state.Operations,
		prepared: state.Prepared, orphaned: state.Orphaned, contended: state.Contended,
	}, nil
}

type RebaseResult string

const (
	ResultRetry     RebaseResult = "retry"
	ResultContended RebaseResult = "contended"
	ResultApplied   RebaseResult = "applied"
	ResultRevoked   RebaseResult = "revoked"
)

type RebaseFlusher struct {
	mu        sync.Mutex
	tries     map[string]int
	contended map[string]bool
}

func NewRebaseFlusher() *RebaseFlusher {
	return &RebaseFlusher{tries: map[string]int{}, contended: map[string]bool{}}
}

func (f *RebaseFlusher) Try(operationID string, err error) RebaseResult {
	f.mu.Lock()
	defer f.mu.Unlock()
	if errors.Is(err, ErrVersionConflict) {
		f.tries[operationID]++
		if f.tries[operationID] >= 5 {
			f.contended[operationID] = true
			return ResultContended
		}
		return ResultRetry
	}
	if err == nil {
		delete(f.tries, operationID)
		return ResultApplied
	}
	return ResultRevoked
}

func (f *RebaseFlusher) Contended(operationID string) bool {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.contended[operationID]
}

func (q *Queue) Orphan(operation Operation) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.orphaned = append(q.orphaned, operation)
}

func (q *Queue) Unsynced() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.operations)
}

// MarkApplied removes a successfully sent operation and its prepared request.
func (q *Queue) MarkApplied(operationID string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	found := false
	kept := q.operations[:0]
	for _, op := range q.operations {
		if op.OpID == operationID {
			found = true
			continue
		}
		kept = append(kept, op)
	}
	q.operations = kept
	delete(q.prepared, operationID)
	delete(q.contended, operationID)
	if !found {
		return errors.New("sync: queued operation not found")
	}
	return nil
}

// OrphanID moves a queued operation to the sealed orphan export and removes
// any prepared request, so revocation never silently submits or discards work.
func (q *Queue) OrphanID(operationID string) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	kept := q.operations[:0]
	found := false
	for _, op := range q.operations {
		if op.OpID == operationID {
			found = true
			q.orphaned = append(q.orphaned, op)
			continue
		}
		kept = append(kept, op)
	}
	q.operations = kept
	delete(q.prepared, operationID)
	delete(q.contended, operationID)
	if !found {
		return errors.New("sync: queued operation not found")
	}
	return nil
}

// Orphaned returns a snapshot of recoverable work removed from the active queue.
func (q *Queue) Orphaned() []Operation {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.orphaned)
}

type Cursor struct {
	RestoreEpoch int64 `json:"restore_epoch"`
	ChangeSeq    int64 `json:"change_seq"`
}

type CursorStore struct {
	mu      sync.Mutex
	cursors map[string]Cursor
}

func NewCursorStore() *CursorStore {
	return &CursorStore{cursors: map[string]Cursor{}}
}

func cursorKey(vaultID, compartmentID string) string {
	return vaultID + "/" + compartmentID
}

func (s *CursorStore) Set(vaultID, compartmentID string, cursor Cursor) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cursors[cursorKey(vaultID, compartmentID)] = cursor
}

func (s *CursorStore) Get(vaultID, compartmentID string) (Cursor, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cursor, ok := s.cursors[cursorKey(vaultID, compartmentID)]
	return cursor, ok
}

func (s *CursorStore) ApplyRestoreEpoch(vaultID, compartmentID string, epoch int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.cursors[cursorKey(vaultID, compartmentID)] = Cursor{RestoreEpoch: epoch, ChangeSeq: 0}
}
