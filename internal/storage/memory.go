package storage

import (
	"bytes"
	"sync"
)

// Memory keeps a vault in process memory. It exists to prove the Storage
// interface and for tests; nothing survives the process.
type Memory struct {
	mu     sync.Mutex
	data   []byte
	stored bool
}

var _ Storage = (*Memory)(nil)

func (m *Memory) Read() ([]byte, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.stored {
		return nil, ErrNotFound
	}
	return bytes.Clone(m.data), nil
}

func (m *Memory) Create(data []byte) error {
	if len(data) > MaxSize {
		return ErrTooLarge
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.stored {
		return ErrExists
	}
	m.data, m.stored = bytes.Clone(data), true
	return nil
}

func (m *Memory) Write(data []byte) error {
	if len(data) > MaxSize {
		return ErrTooLarge
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data, m.stored = bytes.Clone(data), true
	return nil
}

func (m *Memory) Update(fn func(current []byte) ([]byte, error)) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if !m.stored {
		return ErrNotFound
	}
	next, err := fn(bytes.Clone(m.data))
	if err != nil || next == nil {
		return err
	}
	if len(next) > MaxSize {
		return ErrTooLarge
	}
	m.data = bytes.Clone(next)
	return nil
}
