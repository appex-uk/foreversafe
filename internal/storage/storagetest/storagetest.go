// Package storagetest is the contract every storage.Storage backend must pass.
package storagetest

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/appexuk/foreversafe/internal/storage"
)

// Run runs the contract against fresh, empty stores made by newStore.
func Run(t *testing.T, newStore func(t *testing.T) storage.Storage) {
	t.Helper()
	cases := []struct {
		name string
		fn   func(t *testing.T, s storage.Storage)
	}{
		{"empty store reports not found", emptyStore},
		{"bytes round trip exactly", exactBytes},
		{"no aliasing of caller memory", noAliasing},
		{"create never overwrites", createNoClobber},
		{"write creates or replaces", writeReplaces},
		{"update is an exclusive read-modify-write", updateSemantics},
		{"concurrent updates lose nothing", concurrentUpdates},
		{"size limit is enforced", sizeLimit},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) { c.fn(t, newStore(t)) })
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func emptyStore(t *testing.T, s storage.Storage) {
	if _, err := s.Read(); !errors.Is(err, storage.ErrNotFound) || !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Read: %v", err)
	}
	if err := s.Update(func([]byte) ([]byte, error) { return []byte("x"), nil }); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("Update: %v", err)
	}
	if _, err := s.Read(); !errors.Is(err, storage.ErrNotFound) {
		t.Fatal("a failed Update created the vault")
	}
}

func exactBytes(t *testing.T, s storage.Storage) {
	all := make([]byte, 256)
	for i := range all {
		all[i] = byte(i)
	}
	for _, data := range [][]byte{
		all,
		[]byte("{\n  \"a\": 1\r\n}\n"),
		{0},
		bytes.Repeat([]byte{0xff, 0x00}, 100_000),
	} {
		must(t, s.Write(data))
		got, err := s.Read()
		if err != nil || !bytes.Equal(got, data) {
			t.Fatalf("round trip of %d bytes: %v", len(data), err)
		}
	}
}

func noAliasing(t *testing.T, s storage.Storage) {
	in := []byte("original")
	must(t, s.Create(in))
	copy(in, "MODIFIED")
	got, _ := s.Read()
	if string(got) != "original" {
		t.Fatalf("stored bytes changed when the caller reused its buffer: %q", got)
	}
	copy(got, "XXXXXXXX")
	if again, _ := s.Read(); string(again) != "original" {
		t.Fatalf("stored bytes changed when the caller edited a read result: %q", again)
	}
	var seen []byte
	must(t, s.Update(func(cur []byte) ([]byte, error) { seen = cur; return nil, nil }))
	copy(seen, "YYYYYYYY")
	if again, _ := s.Read(); string(again) != "original" {
		t.Fatalf("stored bytes changed through the Update argument: %q", again)
	}
}

func createNoClobber(t *testing.T, s storage.Storage) {
	must(t, s.Create([]byte("first")))
	if err := s.Create([]byte("second")); !errors.Is(err, storage.ErrExists) {
		t.Fatalf("second Create: %v", err)
	}
	if got, _ := s.Read(); string(got) != "first" {
		t.Fatalf("existing vault was changed: %q", got)
	}
	must(t, s.Write([]byte("third")))
	if err := s.Create([]byte("fourth")); !errors.Is(err, storage.ErrExists) {
		t.Fatalf("Create after Write: %v", err)
	}
}

func writeReplaces(t *testing.T, s storage.Storage) {
	must(t, s.Write([]byte("one"))) // creates
	must(t, s.Write([]byte("two"))) // replaces
	if got, _ := s.Read(); string(got) != "two" {
		t.Fatalf("got %q", got)
	}
	must(t, s.Write([]byte("")))
	if got, err := s.Read(); err != nil || len(got) != 0 {
		t.Fatalf("empty write: %q %v", got, err)
	}
}

func updateSemantics(t *testing.T, s storage.Storage) {
	must(t, s.Create([]byte("keep")))
	boom := errors.New("boom")
	if err := s.Update(func([]byte) ([]byte, error) { return []byte("changed"), boom }); !errors.Is(err, boom) {
		t.Fatalf("error from fn: %v", err)
	}
	must(t, s.Update(func([]byte) ([]byte, error) { return nil, nil }))
	if got, _ := s.Read(); string(got) != "keep" {
		t.Fatalf("error or nil result changed the vault: %q", got)
	}
	must(t, s.Update(func(cur []byte) ([]byte, error) { return append(cur, " more"...), nil }))
	if got, _ := s.Read(); string(got) != "keep more" {
		t.Fatalf("got %q", got)
	}
	big := make([]byte, storage.MaxSize+1)
	if err := s.Update(func([]byte) ([]byte, error) { return big, nil }); !errors.Is(err, storage.ErrTooLarge) {
		t.Fatalf("oversize update: %v", err)
	}
}

func concurrentUpdates(t *testing.T, s storage.Storage) {
	must(t, s.Create([]byte("start\n")))
	const writers = 12
	var wg sync.WaitGroup
	errs := make(chan error, writers)
	for i := 0; i < writers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			errs <- s.Update(func(cur []byte) ([]byte, error) {
				time.Sleep(3 * time.Millisecond) // widen the race window
				return append(cur, fmt.Sprintf("writer %d\n", i)...), nil
			})
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		must(t, err)
	}
	got, _ := s.Read()
	if lines := strings.Count(string(got), "\n"); lines != writers+1 {
		t.Fatalf("lost updates: %d lines, want %d", lines, writers+1)
	}
}

func sizeLimit(t *testing.T, s storage.Storage) {
	big := make([]byte, storage.MaxSize+1)
	if err := s.Create(big); !errors.Is(err, storage.ErrTooLarge) {
		t.Fatalf("Create: %v", err)
	}
	if err := s.Write(big); !errors.Is(err, storage.ErrTooLarge) {
		t.Fatalf("Write: %v", err)
	}
	if _, err := s.Read(); !errors.Is(err, storage.ErrNotFound) {
		t.Fatalf("a refused oversize write stored something: %v", err)
	}
	max := make([]byte, storage.MaxSize)
	must(t, s.Write(max))
	if got, err := s.Read(); err != nil || len(got) != storage.MaxSize {
		t.Fatalf("a vault of exactly MaxSize must be accepted: %v", err)
	}
}
