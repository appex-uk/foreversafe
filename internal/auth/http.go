package auth

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type HTTPServer struct {
	store          *MemoryStore
	sessions       *SessionManager
	securityEvents *SecurityEventLog
	now            func() time.Time
	mu             sync.Mutex
	failures       map[string]failedAttempt
	accountPath    string
	sessionPath    string
}

type failedAttempt struct {
	count       int
	lockedUntil time.Time
}

func NewHTTPServer(store *MemoryStore, sessions *SessionManager, now time.Time) *HTTPServer {
	return &HTTPServer{
		store: store, sessions: sessions,
		now:      func() time.Time { return now },
		failures: map[string]failedAttempt{},
	}
}

func (s *HTTPServer) SetNow(now func() time.Time) { s.now = now }

func (s *HTTPServer) SetSecurityEventLog(log *SecurityEventLog) {
	s.securityEvents = log
	s.sessions.SetSecurityEventLog(log)
}

func (s *HTTPServer) EnablePersistence(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	s.accountPath = filepath.Join(dir, "accounts.json")
	s.sessionPath = filepath.Join(dir, "sessions.json")
	if _, err := os.Stat(s.accountPath); err == nil {
		if err := s.store.Load(s.accountPath); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, err := os.Stat(s.sessionPath); err == nil {
		if err := s.sessions.Load(s.sessionPath); err != nil {
			return err
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func (s *HTTPServer) persist() error {
	if s.accountPath == "" {
		return nil
	}
	if err := s.store.Save(s.accountPath); err != nil {
		return err
	}
	return s.sessions.Save(s.sessionPath)
}

func problem(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{
		"type": "about:blank", "title": http.StatusText(status),
		"status": status, "code": code, "detail": detail,
	})
}

func (s *HTTPServer) persistOrServiceUnavailable(w http.ResponseWriter) bool {
	if err := s.persist(); err != nil {
		problem(w, http.StatusServiceUnavailable, "service_unavailable", "authentication state could not be persisted")
		return false
	}
	return true
}

func (s *HTTPServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/sessions":
		s.idpSession(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/local/sessions":
		s.localSession(w, r)
	case r.Method == http.MethodPost && strings.HasPrefix(r.URL.Path, "/api/v1/auth/invitations/") &&
		strings.HasSuffix(r.URL.Path, "/accept"):
		s.acceptInvitation(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/step-up-check":
		s.stepUpCheck(w, r)
	case r.Method == http.MethodPost && r.URL.Path == "/api/v1/auth/passkeys/options":
		problem(w, http.StatusNotImplemented, "passkey_unavailable", "passkey authentication is not configured")
	case r.Method == http.MethodDelete && strings.HasPrefix(r.URL.Path, "/api/v1/auth/sessions/"):
		s.logout(w, r)
	default:
		problem(w, http.StatusNotFound, "not_found", "authentication route not found")
	}
}

func (s *HTTPServer) idpSession(w http.ResponseWriter, r *http.Request) {
	var input struct {
		Issuer   string `json:"issuer"`
		Subject  string `json:"subject"`
		AuthTime int64  `json:"auth_time"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.Issuer == "" || input.Subject == "" {
		problem(w, http.StatusBadRequest, "invalid_input", "issuer and subject are required")
		return
	}
	now := s.now()
	var account *Account
	s.store.mu.RLock()
	for _, candidate := range s.store.accounts {
		if candidate.State == AccountActive && candidate.AuthMethod.Type == AuthMethodIDP &&
			candidate.AuthMethod.Issuer == input.Issuer && candidate.AuthMethod.Subject == input.Subject {
			copyCandidate := *candidate
			account = &copyCandidate
			break
		}
	}
	s.store.mu.RUnlock()
	if account == nil {
		problem(w, http.StatusUnauthorized, "unauthenticated", "identity is not bound to an active account")
		return
	}
	session, err := s.sessions.Create(account.ID, "browser", now, input.AuthTime)
	if err != nil {
		status := http.StatusUnauthorized
		problem(w, status, "unauthenticated", err.Error())
		return
	}
	if !s.persistOrServiceUnavailable(w) {
		return
	}
	s.setSessionCookie(w, session)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"session": session.ID, "account_id": account.ID})
}

func (s *HTTPServer) acceptInvitation(w http.ResponseWriter, r *http.Request) {
	token := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/api/v1/auth/invitations/"), "/accept")
	accountID, err := s.store.ConsumeInvitation(token, s.now())
	if err != nil {
		problem(w, http.StatusUnauthorized, "invitation_invalid", "invitation is invalid, reused or expired")
		return
	}
	if !s.persistOrServiceUnavailable(w) {
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"account_id": accountID})
}

func (s *HTTPServer) localSession(w http.ResponseWriter, r *http.Request) {
	var input struct {
		AccountID string `json:"account_id"`
		Password  string `json:"password"`
	}
	if err := json.NewDecoder(r.Body).Decode(&input); err != nil || input.AccountID == "" || input.Password == "" {
		problem(w, http.StatusBadRequest, "invalid_input", "account_id and password are required")
		return
	}
	now := s.now()
	s.mu.Lock()
	attempt := s.failures[input.AccountID]
	if !attempt.lockedUntil.IsZero() && now.Before(attempt.lockedUntil) {
		s.mu.Unlock()
		problem(w, http.StatusTooManyRequests, "too_many_attempts", "local sign-in is temporarily locked")
		return
	}
	s.mu.Unlock()
	account, err := s.store.Get(input.AccountID)
	if err != nil || account.AuthMethod.Type != AuthMethodLocal {
		s.recordFailure(input.AccountID, now)
		problem(w, http.StatusUnauthorized, "unauthenticated", "invalid account or credential")
		return
	}
	if err := VerifyPassword(account.AuthMethod.Subject, []byte(input.Password)); err != nil {
		s.recordFailure(input.AccountID, now)
		problem(w, http.StatusUnauthorized, "unauthenticated", "invalid account or credential")
		return
	}
	s.mu.Lock()
	delete(s.failures, input.AccountID)
	s.mu.Unlock()
	session, err := s.sessions.Create(account.ID, "browser", now, now.Unix())
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthenticated", err.Error())
		return
	}
	if !s.persistOrServiceUnavailable(w) {
		return
	}
	s.setSessionCookie(w, session)
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(map[string]any{"session": session.ID, "account_id": account.ID})
}

func (s *HTTPServer) recordFailure(accountID string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	attempt := s.failures[accountID]
	attempt.count++
	if attempt.count >= 5 {
		attempt.lockedUntil = now.Add(15 * time.Minute)
		attempt.count = 0
	}
	s.failures[accountID] = attempt
}

func (s *HTTPServer) setSessionCookie(w http.ResponseWriter, session *Session) {
	http.SetCookie(w, &http.Cookie{
		Name: "__Host-fs_session", Value: session.ID,
		Path: "/", HttpOnly: true, Secure: true, SameSite: http.SameSiteStrictMode,
	})
	w.Header().Set("X-CSRF-Token", session.CSRF)
}

func (s *HTTPServer) stepUpCheck(w http.ResponseWriter, r *http.Request) {
	cookie, err := r.Cookie("__Host-fs_session")
	if err != nil {
		problem(w, http.StatusUnauthorized, "unauthenticated", "no valid session")
		return
	}
	session := s.sessions.Session(cookie.Value)
	if session == nil {
		problem(w, http.StatusUnauthorized, "unauthenticated", "no valid session")
		return
	}
	if r.Header.Get("Csrf-Token") == "" || r.Header.Get("Csrf-Token") != session.CSRF {
		problem(w, http.StatusForbidden, "csrf_invalid", "a valid CSRF token is required")
		return
	}
	if err := s.sessions.RequireStepUp(r.Context(), session.ID, s.now(), 5*time.Minute); err != nil {
		w.Header().Set("WWW-Authenticate", `error="insufficient_user_authentication", max_age="300", code="step_up_required"`)
		problem(w, http.StatusUnauthorized, "step_up_required", "recent authentication is required")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *HTTPServer) logout(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimPrefix(r.URL.Path, "/api/v1/auth/sessions/")
	s.sessions.RevokeSession(id)
	if !s.persistOrServiceUnavailable(w) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
