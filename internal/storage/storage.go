// Package storage holds vault storage backends. A backend stores one opaque
// vault and must return exactly the bytes it was given; the vault format
// itself is independent of where it is kept.
package storage

import (
	"errors"
	"io/fs"
	"time"
)

// MaxSize matches vault.MaxFileSize (docs/format.md section 2).
const MaxSize = 64 << 20

// LockTimeout is how long File.Update waits for another writer.
const LockTimeout = 10 * time.Second

var (
	// ErrNotFound means nothing is stored. It is fs.ErrNotExist, so
	// errors.Is(err, os.ErrNotExist) also holds.
	ErrNotFound = fs.ErrNotExist
	// ErrExists is returned by Create when something is already stored.
	ErrExists = errors.New("storage: already exists")
	// ErrTooLarge is returned for data above MaxSize.
	ErrTooLarge = errors.New("storage: vault exceeds the size limit")
	// ErrLockTimeout is returned when another writer holds the lock too long.
	ErrLockTimeout = errors.New("storage: timed out waiting for another writer")
	// ErrLockUnsupported is returned by File.Update on platforms without file locking.
	ErrLockUnsupported = errors.New("storage: file locking is not supported on this platform")
)

// Storage keeps one vault. Implementations must make every method safe for
// concurrent use and must not alias caller memory: bytes passed in or returned
// are copies.
type Storage interface {
	// Read returns the stored bytes, or ErrNotFound.
	Read() ([]byte, error)
	// Create stores data only if nothing is stored yet; otherwise ErrExists.
	Create(data []byte) error
	// Write stores data, replacing any previous contents atomically: readers
	// see the old or the new bytes, never a mix.
	Write(data []byte) error
	// Update is an exclusive read-modify-write. fn receives the current bytes
	// and returns the replacement; returning nil bytes or an error leaves the
	// stored vault untouched. It returns ErrNotFound if nothing is stored.
	Update(fn func(current []byte) ([]byte, error)) error
}
