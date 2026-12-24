//go:build windows

package storage

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestWindowsLockIsExclusive(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "v.fsv")

	unlock1, err := lock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock1()

	done := make(chan error, 1)
	go func() {
		unlock2, err := lock(path)
		if err == nil {
			unlock2()
		}
		done <- err
	}()

	time.Sleep(100 * time.Millisecond)
	unlock1()
	unlock1 = func() {}
	if err := <-done; err != nil {
		t.Fatalf("the second lock should succeed after the first is released: %v", err)
	}
}

func TestWindowsLockTimesOut(t *testing.T) {
	t.Parallel()
	path := filepath.Join(t.TempDir(), "v.fsv")
	unlock, err := lock(path)
	if err != nil {
		t.Fatal(err)
	}
	defer unlock()

	start := time.Now()
	if _, err := lock(path); !errors.Is(err, ErrLockTimeout) {
		t.Fatalf("second lock: %v", err)
	}
	if elapsed := time.Since(start); elapsed < LockTimeout/2 {
		t.Fatalf("lock timeout returned too quickly: %v", elapsed)
	}
}
