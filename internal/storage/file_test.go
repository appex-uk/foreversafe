package storage_test

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/appexuk/foreversafe/internal/storage"
	"github.com/appexuk/foreversafe/internal/storage/storagetest"
)

func TestFileContract(t *testing.T) {
	t.Parallel()
	storagetest.Run(t, func(t *testing.T) storage.Storage {
		return storage.File{Path: filepath.Join(t.TempDir(), "v.fsv")}
	})
}

func TestMemoryContract(t *testing.T) {
	t.Parallel()
	storagetest.Run(t, func(*testing.T) storage.Storage { return &storage.Memory{} })
}

// The tests below cover what only a file backend has: permissions, temp files,
// directories and oversize files created outside the program.

func TestFilePermissionsAndNoTempFiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	f := storage.File{Path: filepath.Join(dir, "v.fsv")}
	if err := f.Create([]byte("a")); err != nil {
		t.Fatal(err)
	}
	if err := f.Write([]byte("b")); err != nil {
		t.Fatal(err)
	}
	info, _ := os.Stat(f.Path)
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", info.Mode().Perm())
	}
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if e.Name() != "v.fsv" && e.Name() != "v.fsv.lock" {
			t.Errorf("unexpected file left behind: %s", e.Name())
		}
	}
}

func TestFileReadRefusesOversizeFileCreatedElsewhere(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "big")
	h, _ := os.Create(path)
	if err := h.Truncate(storage.MaxSize + 1); err != nil {
		t.Skip("cannot create sparse file:", err)
	}
	h.Close()
	if _, err := (storage.File{Path: path}).Read(); !errors.Is(err, storage.ErrTooLarge) {
		t.Fatalf("oversize file: %v", err)
	}
}

func TestFileCreateLeavesExistingFileByteIdentical(t *testing.T) {
	t.Parallel()
	f := storage.File{Path: filepath.Join(t.TempDir(), "v.fsv")}
	if err := os.WriteFile(f.Path, []byte("hand-made"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := f.Create([]byte("new")); !errors.Is(err, storage.ErrExists) {
		t.Fatalf("got %v", err)
	}
	if got, _ := os.ReadFile(f.Path); !bytes.Equal(got, []byte("hand-made")) {
		t.Fatalf("file changed: %q", got)
	}
}
