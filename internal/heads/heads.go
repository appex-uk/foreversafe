// Package heads remembers, per vault, the highest audit-log head a machine has accepted.
//
// A vault's signed hash chain proves that nothing inside it was edited, but it cannot show that a
// complete older copy was swapped in for the current one (threat T-13). A machine that remembers
// the head it last saw can: a copy that ends earlier is a rollback, and one that holds a different
// event where the remembered head was is a fork. The browser client keeps the same record in
// IndexedDB; this is the command-line equivalent, a small JSON file.
package heads

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/appexuk/foreversafe/internal/storage"
	"github.com/appexuk/foreversafe/internal/vault"
)

// Verdict says how a vault's head compares with the one remembered for it.
type Verdict string

const (
	New      Verdict = "new"      // nothing was remembered; this head is now
	Same     Verdict = "same"     // the remembered head
	Extends  Verdict = "extends"  // newer history that continues the remembered one
	Rollback Verdict = "rollback" // ends before the remembered head
	Fork     Verdict = "fork"     // holds a different event where the remembered head was
)

// Entry is what is remembered for one vault.
type Entry struct {
	Seq  uint64 `json:"seq"`
	Head string `json:"head"` // hex of the head event hash
	Seen int64  `json:"seen"` // Unix seconds when it was last updated
}

type state struct {
	Version int              `json:"version"`
	Vaults  map[string]Entry `json:"vaults"`
}

// DivergedError is returned for a rollback or fork that was not accepted. It matches
// vault.ErrRollback or vault.ErrFork with errors.Is.
type DivergedError struct {
	Verdict Verdict
	Seen    Entry
	GotSeq  uint64
}

func (e *DivergedError) Error() string {
	if e.Verdict == Rollback {
		return fmt.Sprintf("this copy is older than one already seen: it ends at event %d, but event %d was seen before", e.GotSeq, e.Seen.Seq)
	}
	return fmt.Sprintf("this copy has a different history than one already seen: event %d is not the one seen before", e.Seen.Seq)
}

func (e *DivergedError) Is(target error) bool {
	return (e.Verdict == Rollback && target == vault.ErrRollback) || (e.Verdict == Fork && target == vault.ErrFork)
}

// ErrCorrupt means the state file exists but cannot be read.
var ErrCorrupt = errors.New("heads: the state file is damaged")

// Store is a state file. The zero value is not usable; set Path.
type Store struct {
	Path string
}

type ObjectState struct {
	Heads        map[string]ObjectHead `json:"heads"`
	Acknowledged bool                  `json:"acknowledged"`
}

func (s Store) ObserveObject(vaultID, objectID string, head ObjectHead, now int64, acknowledge bool) (TrustStatus, error) {
	trustPath := s.Path + ".objects"
	trust := &TrustState{}
	if err := trust.Load(trustPath); err != nil && !os.IsNotExist(err) {
		return StatusVerificationFailed, err
	}
	key := witnessKey(vaultID, objectID)
	if acknowledge {
		trust.AcknowledgeObject(key)
	}
	status := trust.ObserveObjectID(key, head)
	if err := trust.Save(trustPath); err != nil {
		return StatusVerificationFailed, err
	}
	if status == StatusRollback || status == StatusFork {
		return status, &DivergedError{Verdict: Verdict(status), Seen: Entry{Seq: head.Seq, Head: head.Hash, Seen: now}, GotSeq: head.Seq}
	}
	return status, nil
}

// DefaultPath returns $FOREVERSAFE_STATE, or heads.json in the user's config directory.
func DefaultPath() (string, error) {
	if p := os.Getenv("FOREVERSAFE_STATE"); p != "" {
		return p, nil
	}
	dir, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "foreversafe", "heads.json"), nil
}

func decode(data []byte) (*state, error) {
	var s state
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&s); err != nil || s.Version != 1 {
		return nil, fmt.Errorf("%w (delete it to start remembering again, which forgets what was seen)", ErrCorrupt)
	}
	if s.Vaults == nil {
		s.Vaults = map[string]Entry{}
	}
	return &s, nil
}

// Observe compares the head of a verified vault with the one remembered for vaultID and
// remembers the highest. A rollback or fork returns a *DivergedError and changes nothing,
// unless accept is set, in which case the given head replaces the remembered one: the person
// has decided to trust that copy from now on.
func (s Store) Observe(vaultID string, rep *vault.Report, now int64, accept bool) (Verdict, error) {
	got := Entry{Seq: rep.Head.Seq, Head: hex.EncodeToString(rep.Head.Hash[:]), Seen: now}
	var verdict Verdict

	apply := func(current []byte) ([]byte, error) {
		st := &state{Version: 1, Vaults: map[string]Entry{}}
		if len(bytes.TrimSpace(current)) > 0 {
			var err error
			if st, err = decode(current); err != nil {
				return nil, err
			}
		}
		seen, ok := st.Vaults[vaultID]
		switch {
		case !ok:
			verdict = New
		case seen.Seq == got.Seq && seen.Head == got.Head:
			verdict = Same
			return nil, nil
		default:
			seenHead, err := hex.DecodeString(seen.Head)
			if err != nil || len(seenHead) != len(rep.Head.Hash) {
				return nil, fmt.Errorf("%w: the remembered head for %s is invalid", ErrCorrupt, vaultID)
			}
			var h vault.Head
			h.Seq = seen.Seq
			copy(h.Hash[:], seenHead)
			switch err := rep.Extends(h); {
			case err == nil:
				verdict = Extends
			case errors.Is(err, vault.ErrRollback):
				verdict = Rollback
			default:
				verdict = Fork
			}
			if (verdict == Rollback || verdict == Fork) && !accept {
				return nil, &DivergedError{Verdict: verdict, Seen: seen, GotSeq: got.Seq}
			}
		}
		st.Vaults[vaultID] = got
		return json.MarshalIndent(st, "", "  ")
	}

	if err := s.update(apply); err != nil {
		return "", err
	}
	return verdict, nil
}

// update is an exclusive read-modify-write of the state file, creating it (and its directory) first.
func (s Store) update(fn func(current []byte) ([]byte, error)) error {
	if err := os.MkdirAll(filepath.Dir(s.Path), 0o700); err != nil {
		return err
	}
	f := storage.File{Path: s.Path}
	if err := f.Create([]byte("{\"version\":1,\"vaults\":{}}\n")); err != nil && !errors.Is(err, storage.ErrExists) {
		return err
	}
	err := f.Update(fn)
	if errors.Is(err, storage.ErrLockUnsupported) { // no file locking here: a best-effort read-modify-write
		cur, rerr := f.Read()
		if rerr != nil {
			return rerr
		}
		out, ferr := fn(cur)
		if ferr != nil || out == nil {
			return ferr
		}
		return f.Write(out)
	}
	return err
}
