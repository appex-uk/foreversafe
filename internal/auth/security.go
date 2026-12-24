package auth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
)

type SecurityEvent struct {
	Type      string `json:"type"`
	AccountID string `json:"accountID"`
	Action    string `json:"action"`
	Outcome   string `json:"outcome"`
	At        string `json:"at"`
}

var ErrInvalidSecurityEvent = errors.New("auth: invalid security event")

type SecurityEventLog struct {
	mu     sync.RWMutex
	events []SecurityEvent
}

func NewSecurityEventLog() *SecurityEventLog {
	return &SecurityEventLog{events: []SecurityEvent{}}
}

func (l *SecurityEventLog) Append(ctx context.Context, event SecurityEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if event.Type == "" || event.AccountID == "" || event.Action == "" || event.Outcome == "" {
		return ErrInvalidSecurityEvent
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	l.events = append(l.events, event)
	return nil
}

func (l *SecurityEventLog) List(ctx context.Context) ([]SecurityEvent, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	l.mu.RLock()
	defer l.mu.RUnlock()
	out := make([]SecurityEvent, len(l.events))
	copy(out, l.events)
	return out, nil
}

func (l *SecurityEventLog) ExportJSONLines(ctx context.Context, writer io.Writer) error {
	events, err := l.List(ctx)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(writer)
	for _, event := range events {
		if err := encoder.Encode(event); err != nil {
			return err
		}
	}
	return nil
}

func (l *SecurityEventLog) ExportJSONLinesFile(ctx context.Context, path string) error {
	file, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		return err
	}
	defer file.Close()
	return l.ExportJSONLines(ctx, file)
}
