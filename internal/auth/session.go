package auth

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

var (
	ErrSessionNotFound = errors.New("auth: session not found")
	ErrSessionExpired  = errors.New("auth: session expired")
	ErrSessionRevoked  = errors.New("auth: session revoked")
	ErrStepUpRequired  = errors.New("auth: recent authentication required")
)

type Session struct {
	ID        string
	CSRF      string
	AccountID string
	Client    string
	LastAuth  time.Time
	LastSeen  time.Time
	CreatedAt time.Time
	ExpiresAt time.Time
	Revoked   bool
}

type SessionManager struct {
	store            *MemoryStore
	mu               sync.RWMutex
	sessions         map[string]*Session
	securityEvents   *SecurityEventLog
	idleTimeout      time.Duration
	absoluteLifetime time.Duration
	nextID           uint64
}

func (m *SessionManager) SetSecurityEventLog(log *SecurityEventLog) {
	m.securityEvents = log
}

func randomToken(bytes int) (string, error) {
	raw := make([]byte, bytes)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

func NewSessionManager(store *MemoryStore, idleTimeout, absoluteLifetime time.Duration) *SessionManager {
	return &SessionManager{
		store: store, sessions: map[string]*Session{},
		idleTimeout: idleTimeout, absoluteLifetime: absoluteLifetime,
	}
}

func (m *SessionManager) Create(accountID, client string, now time.Time, lastAuthUnix int64) (*Session, error) {
	account, err := m.store.Get(accountID)
	if err != nil {
		return nil, err
	}
	if account.State != AccountActive {
		return nil, ErrInactiveAccount
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.nextID++
	id, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	csrf, err := randomToken(32)
	if err != nil {
		return nil, err
	}
	lastAuth := time.Unix(lastAuthUnix, 0)
	if lastAuthUnix == 0 {
		lastAuth = now
	}
	session := &Session{
		ID: id, CSRF: csrf, AccountID: accountID, Client: client,
		LastAuth: lastAuth, LastSeen: now, CreatedAt: now, ExpiresAt: now.Add(m.absoluteLifetime),
	}
	m.sessions[session.ID] = session
	copySession := *session
	if m.securityEvents != nil {
		_ = m.securityEvents.Append(context.Background(), SecurityEvent{
			Type: "sign_in", AccountID: accountID, Action: "create", Outcome: "accepted",
			At: now.UTC().Format(time.RFC3339Nano),
		})
	}
	return &copySession, nil
}

func (m *SessionManager) Resolve(_ context.Context, id string, now time.Time) (*Account, error) {
	m.mu.Lock()
	session, ok := m.sessions[id]
	var sessionCopy Session
	if ok {
		sessionCopy = *session
	}
	m.mu.Unlock()
	if !ok {
		return nil, ErrSessionNotFound
	}
	if sessionCopy.Revoked {
		return nil, ErrSessionRevoked
	}
	if !now.Before(sessionCopy.ExpiresAt) {
		return nil, ErrSessionExpired
	}
	account, err := m.store.Get(sessionCopy.AccountID)
	if err != nil {
		return nil, err
	}
	if account.State != AccountActive {
		m.RevokeSession(id)
		return nil, ErrInactiveAccount
	}
	if sessionCopy.LastSeen.Add(m.idleTimeout).Before(now) {
		return nil, ErrSessionExpired
	}
	m.mu.Lock()
	session.LastSeen = now
	m.mu.Unlock()
	return account, nil
}

func (m *SessionManager) ResolveSession(ctx context.Context, id string, now time.Time) (*Session, *Account, error) {
	account, err := m.Resolve(ctx, id, now)
	if err != nil {
		return nil, nil, err
	}
	m.mu.RLock()
	session, ok := m.sessions[id]
	if !ok {
		m.mu.RUnlock()
		return nil, nil, ErrSessionNotFound
	}
	copySession := *session
	m.mu.RUnlock()
	return &copySession, account, nil
}

func (m *SessionManager) RevokeSession(id string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if session, ok := m.sessions[id]; ok {
		session.Revoked = true
	}
}

func (m *SessionManager) Session(id string) *Session {
	m.mu.RLock()
	defer m.mu.RUnlock()
	session, ok := m.sessions[id]
	if !ok {
		return nil
	}
	copySession := *session
	return &copySession
}

func (m *SessionManager) RevokeAccount(accountID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	for _, session := range m.sessions {
		if session.AccountID == accountID {
			session.Revoked = true
		}
	}
}

func (m *SessionManager) SuspendAccount(accountID string, now time.Time) error {
	if err := m.store.Suspend(accountID, now); err != nil {
		return err
	}
	m.RevokeAccount(accountID)
	if m.securityEvents != nil {
		_ = m.securityEvents.Append(context.Background(), SecurityEvent{
			Type: "account_state", AccountID: accountID, Action: "suspend", Outcome: "accepted",
			At: now.UTC().Format(time.RFC3339Nano),
		})
	}
	return nil
}

func (m *SessionManager) DeprovisionAccount(accountID string, now time.Time) error {
	if err := m.store.Deprovision(accountID, now); err != nil {
		return err
	}
	m.RevokeAccount(accountID)
	if m.securityEvents != nil {
		_ = m.securityEvents.Append(context.Background(), SecurityEvent{
			Type: "account_state", AccountID: accountID, Action: "deprovision", Outcome: "accepted",
			At: now.UTC().Format(time.RFC3339Nano),
		})
	}
	return nil
}

func (m *SessionManager) Save(path string) error {
	m.mu.RLock()
	defer m.mu.RUnlock()
	data, err := json.Marshal(m.sessions)
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".tmp-*")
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

func (m *SessionManager) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	sessions := map[string]*Session{}
	if err := json.Unmarshal(data, &sessions); err != nil {
		return err
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions = sessions
	return nil
}

func (m *SessionManager) RequireStepUp(ctx context.Context, id string, now time.Time, maxAge time.Duration) error {
	account, err := m.Resolve(ctx, id, now)
	if err != nil {
		return err
	}
	m.mu.RLock()
	session, ok := m.sessions[id]
	m.mu.RUnlock()
	if !ok {
		return ErrSessionNotFound
	}
	if account.AuthMethod.MFA && account.AuthMethod.Type == AuthMethodLocal {
		if !session.LastAuth.Add(maxAge).After(now) {
			return ErrStepUpRequired
		}
	} else if !session.LastAuth.Add(maxAge).After(now) {
		return ErrStepUpRequired
	}
	return nil
}
