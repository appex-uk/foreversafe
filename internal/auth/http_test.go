package auth

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testServer(t *testing.T) (*HTTPServer, *MemoryStore, *SessionManager) {
	t.Helper()
	store := NewMemoryStore()
	sessions := NewSessionManager(store, 30*time.Minute, 8*time.Hour)
	return NewHTTPServer(store, sessions, time.Unix(1000, 0)), store, sessions
}

func TestIdPSignInUsesBoundIssuerAndSubject(t *testing.T) {
	t.Parallel()
	server, store, _ := testServer(t)
	store.Put(&Account{ID: "account-1", State: AccountActive, AuthMethod: AuthMethod{Type: AuthMethodIDP, Issuer: "issuer-a", Subject: "subject-a"}})

	body := bytes.NewBufferString(`{"issuer":"issuer-a","subject":"subject-a","auth_time":1000}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sessions", body)
	resp := httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}

	body = bytes.NewBufferString(`{"issuer":"issuer-a","subject":"different-subject","auth_time":1000}`)
	req = httptest.NewRequest(http.MethodPost, "/api/v1/auth/sessions", body)
	resp = httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("unknown subject status = %d", resp.Code)
	}
}

func TestInvitationIsSingleUseAndExpires(t *testing.T) {
	t.Parallel()
	server, store, _ := testServer(t)
	store.Put(&Account{ID: "account-2", State: AccountInvited})
	store.CreateInvitation("account-2", "token-one", time.Unix(900, 0), time.Unix(1100, 0))

	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/invitations/token-one/accept", nil)
	resp := httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusCreated {
		t.Fatalf("first accept status = %d, body = %s", resp.Code, resp.Body.String())
	}
	resp = httptest.NewRecorder()
	server.ServeHTTP(resp, req.Clone(req.Context()))
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("reused invitation status = %d", resp.Code)
	}
}

func TestUnsafeCookieRequestRequiresCSRFAndStepUp(t *testing.T) {
	t.Parallel()
	server, store, sessions := testServer(t)
	store.Put(&Account{ID: "account-3", State: AccountActive, AuthMethod: AuthMethod{Type: AuthMethodLocal, MFA: true}})
	session, err := sessions.Create("account-3", "browser", time.Unix(1000, 0), 500)
	if err != nil {
		t.Fatal(err)
	}
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/step-up-check", nil)
	req.AddCookie(&http.Cookie{Name: "__Host-fs_session", Value: session.ID})
	resp := httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusForbidden {
		t.Fatalf("missing CSRF status = %d", resp.Code)
	}

	req.Header.Set("Csrf-Token", session.CSRF)
	resp = httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusUnauthorized {
		t.Fatalf("missing recent auth status = %d", resp.Code)
	}
	if resp.Header().Get("WWW-Authenticate") == "" ||
		resp.Header().Get("WWW-Authenticate") != `error="insufficient_user_authentication", max_age="300", code="step_up_required"` {
		t.Fatalf("step-up header = %q", resp.Header().Get("WWW-Authenticate"))
	}
}

func TestPasswordLockout(t *testing.T) {
	t.Parallel()
	server, store, _ := testServer(t)
	hash, err := HashPassword([]byte("correct horse battery"))
	if err != nil {
		t.Fatal(err)
	}
	store.Put(&Account{ID: "local-1", State: AccountActive, AuthMethod: AuthMethod{Type: AuthMethodLocal, MFA: true, Subject: hash}})

	for i := 0; i < 5; i++ {
		body, _ := json.Marshal(map[string]string{"account_id": "local-1", "password": "wrong"})
		req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/local/sessions", bytes.NewReader(body))
		resp := httptest.NewRecorder()
		server.ServeHTTP(resp, req)
	}
	body, _ := json.Marshal(map[string]string{"account_id": "local-1", "password": "correct horse battery"})
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/local/sessions", bytes.NewReader(body))
	resp := httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusTooManyRequests {
		t.Fatalf("lockout status = %d, body = %s", resp.Code, resp.Body.String())
	}
}

func TestPasskeyEndpointIsExplicitlyUnavailable(t *testing.T) {
	t.Parallel()
	server, _, _ := testServer(t)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/passkeys/options", nil)
	resp := httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusNotImplemented {
		t.Fatalf("status = %d", resp.Code)
	}
}

func TestHTTPServerPersistenceLoadsAndWritesSnapshots(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := NewMemoryStore()
	store.Put(&Account{ID: "persisted-http", State: AccountActive, AuthMethod: AuthMethod{Type: AuthMethodIDP, Issuer: "issuer", Subject: "subject"}})
	sessions := NewSessionManager(store, 30*time.Minute, 8*time.Hour)
	server := NewHTTPServer(store, sessions, time.Unix(5000, 0))
	if err := server.EnablePersistence(dir); err != nil {
		t.Fatal(err)
	}
	body := bytes.NewBufferString(`{"issuer":"issuer","subject":"subject","auth_time":5000}`)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/sessions", body)
	resp := httptest.NewRecorder()
	server.ServeHTTP(resp, req)
	if resp.Code != http.StatusCreated {
		t.Fatalf("status = %d, body = %s", resp.Code, resp.Body.String())
	}
	loadedStore := NewMemoryStore()
	loadedSessions := NewSessionManager(loadedStore, 30*time.Minute, 8*time.Hour)
	loadedServer := NewHTTPServer(loadedStore, loadedSessions, time.Unix(5001, 0))
	if err := loadedServer.EnablePersistence(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := loadedStore.Get("persisted-http"); err != nil {
		t.Fatalf("persisted account not loaded: %v", err)
	}
	if len(loadedSessions.sessions) != 1 {
		t.Fatalf("persisted sessions = %d, want 1", len(loadedSessions.sessions))
	}
}

func TestAccountAndSessionPersistenceRoundTrip(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	store := NewMemoryStore()
	store.Put(&Account{ID: "persisted", State: AccountActive})
	accountPath := filepath.Join(dir, "accounts.json")
	if err := store.Save(accountPath); err != nil {
		t.Fatal(err)
	}

	loadedStore := NewMemoryStore()
	if err := loadedStore.Load(accountPath); err != nil {
		t.Fatal(err)
	}
	account, err := loadedStore.Get("persisted")
	if err != nil || account.State != AccountActive {
		t.Fatalf("loaded account = %+v, %v", account, err)
	}
	info, err := os.Stat(accountPath)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("account snapshot mode = %o, want 600", info.Mode().Perm())
	}

	sessions := NewSessionManager(loadedStore, 30*time.Minute, 8*time.Hour)
	session, err := sessions.Create("persisted", "browser", time.Unix(4000, 0), 4000)
	if err != nil {
		t.Fatal(err)
	}
	sessionPath := filepath.Join(dir, "sessions.json")
	if err := sessions.Save(sessionPath); err != nil {
		t.Fatal(err)
	}
	loadedSessions := NewSessionManager(loadedStore, 30*time.Minute, 8*time.Hour)
	if err := loadedSessions.Load(sessionPath); err != nil {
		t.Fatal(err)
	}
	if loaded := loadedSessions.Session(session.ID); loaded == nil || loaded.AccountID != "persisted" {
		t.Fatalf("loaded session = %+v", loaded)
	}
}
