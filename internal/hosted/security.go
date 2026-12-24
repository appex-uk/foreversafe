package hosted

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"sync"
	"time"
)

const (
	SecurityEventAcceptedWrite = "accepted_write"
	SecurityEventDeniedAction  = "denied_action"
	SecurityEventSignIn        = "sign_in"
	SecurityEventRelationship  = "relationship"
	SecurityEventKey           = "key"
	SecurityEventAdmin         = "admin"
)

var ErrInvalidSecurityEvent = errors.New("hosted: invalid security event")

type SecurityEvent struct {
	RecordedAt time.Time `json:"recordedAt,omitempty"`
	Type       string    `json:"type"`
	AccountID  string    `json:"accountID"`
	VaultID    string    `json:"vaultID,omitempty"`
	ObjectID   string    `json:"objectID,omitempty"`
	Action     string    `json:"action,omitempty"`
	Outcome    string    `json:"outcome,omitempty"`
	Version    uint64    `json:"version,omitempty"`
	BodySHA256 string    `json:"bodySha256,omitempty"`
	TraceID    string    `json:"traceID,omitempty"`
	Body       []byte    `json:"-"`
}

type SecurityEventLog struct {
	mu     sync.RWMutex
	events []SecurityEvent
	now    func() time.Time
}

func NewSecurityEventLog() *SecurityEventLog {
	return &SecurityEventLog{events: []SecurityEvent{}, now: time.Now}
}

func validateSecurityEvent(event SecurityEvent) error {
	switch event.Type {
	case SecurityEventAcceptedWrite, SecurityEventDeniedAction, SecurityEventSignIn,
		SecurityEventRelationship, SecurityEventKey, SecurityEventAdmin:
	default:
		return ErrInvalidSecurityEvent
	}
	if event.AccountID == "" || len(event.Body) != 0 {
		return ErrInvalidSecurityEvent
	}
	if event.BodySHA256 != "" {
		decoded, err := hex.DecodeString(event.BodySHA256)
		if err != nil || len(decoded) != 32 {
			return ErrInvalidSecurityEvent
		}
	}
	return nil
}

func (l *SecurityEventLog) Append(ctx context.Context, event SecurityEvent) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := validateSecurityEvent(event); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	copyOf := event
	copyOf.Body = nil
	if copyOf.RecordedAt.IsZero() {
		copyOf.RecordedAt = l.now()
	}
	l.events = append(l.events, copyOf)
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

func (l *SecurityEventLog) Prune(ctx context.Context, olderThan time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.events[:0]
	for _, event := range l.events {
		if event.RecordedAt.After(olderThan) {
			kept = append(kept, event)
		}
	}
	l.events = kept
	return nil
}

func (l *SecurityEventLog) ExportJSONLines(ctx context.Context, writer io.Writer) error {
	events, err := l.List(ctx)
	if err != nil {
		return err
	}
	encoder := json.NewEncoder(writer)
	for _, event := range events {
		if event.Body != nil {
			return ErrInvalidSecurityEvent
		}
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
