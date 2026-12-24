package heads

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"sync"
)

type TrustStatus string

const (
	StatusSynced             TrustStatus = "synced"
	StatusUnverified         TrustStatus = "unverified"
	StatusRollback           TrustStatus = "rollback"
	StatusFork               TrustStatus = "fork"
	StatusVerificationFailed TrustStatus = "verification_failed"
)

type ObjectHead struct {
	Seq  uint64
	Hash string
}

type TrustState struct {
	mu               sync.Mutex
	Acknowledged     bool
	UnknownOwner     bool
	Objects          map[string]ObjectHead
	Acknowledgements map[string]bool
}

func (s *TrustState) ObserveObject(head ObjectHead) TrustStatus {
	return s.ObserveObjectID("item-a", head)
}

func (s *TrustState) ObserveObjectID(objectID string, head ObjectHead) TrustStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.UnknownOwner {
		return StatusVerificationFailed
	}
	if s.Objects == nil {
		s.Objects = map[string]ObjectHead{}
	}
	saved, ok := s.Objects[objectID]
	if !ok {
		s.Objects[objectID] = head
		if s.Acknowledged || s.Acknowledgements[objectID] {
			return StatusSynced
		}
		return StatusUnverified
	}
	if saved.Seq == head.Seq {
		if saved.Hash == head.Hash {
			if s.Acknowledged || s.Acknowledgements[objectID] {
				return StatusSynced
			}
			return StatusUnverified
		}
		return StatusFork
	}
	if head.Seq < saved.Seq {
		return StatusRollback
	}
	s.Objects[objectID] = head
	if s.Acknowledged || s.Acknowledgements[objectID] {
		return StatusSynced
	}
	return StatusUnverified
}

func (s *TrustState) Acknowledge() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Acknowledged = true
}

func (s *TrustState) AcknowledgeObject(objectID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.Acknowledgements == nil {
		s.Acknowledgements = map[string]bool{}
	}
	s.Acknowledgements[objectID] = true
}

func (s *TrustState) MarkUnknownOwner() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.UnknownOwner = true
}

func CompareObjectHeads(saved, got ObjectHead) TrustStatus {
	switch {
	case got.Seq < saved.Seq:
		return StatusRollback
	case got.Seq == saved.Seq && got.Hash != saved.Hash:
		return StatusFork
	case got.Seq == saved.Seq:
		return StatusSynced
	default:
		return StatusSynced
	}
}

func EqualHeadBytes(a, b []byte) bool {
	return bytes.Equal(a, b)
}

type trustSnapshot struct {
	Acknowledged     bool                  `json:"acknowledged"`
	Objects          map[string]ObjectHead `json:"objects"`
	Acknowledgements map[string]bool       `json:"acknowledgements,omitempty"`
}

func (s *TrustState) Save(path string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	data, err := json.Marshal(trustSnapshot{
		Acknowledged:     s.Acknowledged,
		Objects:          s.Objects,
		Acknowledgements: s.Acknowledgements,
	})
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "foreversafe-trust-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func (s *TrustState) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var snapshot trustSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.Acknowledged = snapshot.Acknowledged
	s.Objects = snapshot.Objects
	if s.Objects == nil {
		s.Objects = map[string]ObjectHead{}
	}
	s.Acknowledgements = snapshot.Acknowledgements
	if s.Acknowledgements == nil {
		s.Acknowledgements = map[string]bool{}
	}
	return nil
}

func HeadCode(head ObjectHead) string {
	sum := sha256.Sum256([]byte(head.Hash))
	hexHash := hex.EncodeToString(sum[:])
	if len(hexHash) < 12 {
		return hexHash
	}
	return hexHash[:12]
}

func CompartmentDigest(entries []ObjectHead) string {
	var data []byte
	for _, entry := range entries {
		data = append(data, []byte(entry.Hash)...)
		data = append(data, byte(entry.Seq))
	}
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

var (
	ErrWitnessMismatch = &witnessMismatchError{}
	ErrWitnessOutage   = &witnessOutageError{}
)

type witnessMismatchError struct{}

func (e *witnessMismatchError) Error() string { return "heads: witness disagrees with the served head" }
func (e *witnessMismatchError) Is(target error) bool {
	_, ok := target.(*witnessMismatchError)
	return ok
}

type witnessOutageError struct{}

func (e *witnessOutageError) Error() string { return "heads: witness is unavailable" }
func (e *witnessOutageError) Is(target error) bool {
	_, ok := target.(*witnessOutageError)
	return ok
}

type WitnessStore struct {
	heads  map[string]ObjectHead
	Outage bool
}

func NewWitnessStore() *WitnessStore {
	return &WitnessStore{heads: map[string]ObjectHead{}}
}

func witnessKey(vaultID, objectID string) string {
	return vaultID + "/" + objectID
}

func (w *WitnessStore) Record(vaultID, objectID string, head ObjectHead) {
	w.heads[witnessKey(vaultID, objectID)] = head
}

func (w *WitnessStore) Check(vaultID, objectID string, head ObjectHead) (TrustStatus, error) {
	if w.Outage {
		return StatusUnverified, ErrWitnessOutage
	}
	known, ok := w.heads[witnessKey(vaultID, objectID)]
	if !ok {
		w.Record(vaultID, objectID, head)
		return StatusUnverified, nil
	}
	status := CompareObjectHeads(known, head)
	if status == StatusFork || status == StatusRollback {
		return status, ErrWitnessMismatch
	}
	return StatusSynced, nil
}
