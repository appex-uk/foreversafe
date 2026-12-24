package storage

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// File stores a vault as a local file with mode 0600.
type File struct{ Path string }

var _ Storage = File{}

// Read returns the file contents, refusing files above MaxSize. A missing file
// is reported as ErrNotFound.
func (f File) Read() ([]byte, error) {
	h, err := os.Open(f.Path)
	if err != nil {
		return nil, err
	}
	defer h.Close()
	data, err := io.ReadAll(io.LimitReader(h, MaxSize+1))
	if err != nil {
		return nil, err
	}
	if len(data) > MaxSize {
		return nil, fmt.Errorf("%w: %s", ErrTooLarge, f.Path)
	}
	return data, nil
}

// Write atomically replaces the file: write a temporary file in the same
// directory, sync it, then rename over the target.
func (f File) Write(data []byte) error {
	if len(data) > MaxSize {
		return ErrTooLarge
	}
	tmp, err := f.writeTemp(data)
	if err != nil {
		return err
	}
	if err := os.Rename(tmp, f.Path); err != nil {
		os.Remove(tmp)
		return err
	}
	return syncDir(filepath.Dir(f.Path))
}

// Update performs a read-modify-write under an exclusive lock so concurrent
// writers cannot lose each other's changes. fn receives the current bytes and
// returns the replacement; returning nil bytes leaves the file untouched. A
// "<path>.lock" file is left next to the data file.
func (f File) Update(fn func(current []byte) ([]byte, error)) error {
	unlock, err := lock(f.Path)
	if err != nil {
		return err
	}
	defer unlock()
	current, err := f.Read()
	if err != nil {
		return err
	}
	next, err := fn(current)
	if err != nil || next == nil {
		return err
	}
	return f.Write(next)
}

// Create writes a new file and fails with ErrExists if one is already there.
func (f File) Create(data []byte) error {
	if len(data) > MaxSize {
		return ErrTooLarge
	}
	tmp, err := f.writeTemp(data)
	if err != nil {
		return err
	}
	defer os.Remove(tmp)
	// A hard link fails if the target exists, so an existing file is never clobbered.
	if err := os.Link(tmp, f.Path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%w: %s", ErrExists, f.Path)
		}
		return err
	}
	return syncDir(filepath.Dir(f.Path))
}

func (f File) writeTemp(data []byte) (string, error) {
	tmp, err := os.CreateTemp(filepath.Dir(f.Path), "."+filepath.Base(f.Path)+".tmp-*")
	if err != nil {
		return "", err
	}
	name := tmp.Name()
	fail := func(err error) (string, error) {
		tmp.Close()
		os.Remove(name)
		return "", err
	}
	if err := tmp.Chmod(0o600); err != nil {
		return fail(err)
	}
	if _, err := tmp.Write(data); err != nil {
		return fail(err)
	}
	if err := tmp.Sync(); err != nil {
		return fail(err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

func syncDir(dir string) error {
	d, err := os.Open(dir)
	if err != nil {
		return err
	}
	defer d.Close()
	// Some filesystems do not support syncing a directory; that is not fatal.
	_ = d.Sync()
	return nil
}
