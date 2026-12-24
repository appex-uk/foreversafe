package auth

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestSignInAndAccountStateSecurityEvents(t *testing.T) {
	t.Parallel()

	store := NewMemoryStore()
	sessions := NewSessionManager(store, time.Hour, 24*time.Hour)
	now := time.Unix(2_000_000_000, 0)
	store.Put(&Account{
		ID: "account", State: AccountActive,
		AuthMethod: AuthMethod{Type: AuthMethodLocal, Subject: "hash", MFA: true},
	})
	log := NewSecurityEventLog()
	httpServer := NewHTTPServer(store, sessions, now)
	httpServer.SetSecurityEventLog(log)

	if _, err := sessions.Create("account", "browser", now, now.Unix()); err != nil {
		t.Fatal(err)
	}

	events, err := log.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) == 0 {
		t.Fatal("sign-in event missing")
	}
	if events[0].Type != "sign_in" || events[0].AccountID != "account" || events[0].Outcome != "accepted" {
		t.Fatalf("sign-in event = %+v", events[0])
	}
	if err := sessions.DeprovisionAccount("account", now); err != nil {
		t.Fatal(err)
	}
	events, err = log.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, event := range events {
		if event.Type == "account_state" && event.AccountID == "account" && event.Action == "deprovision" {
			found = true
		}
	}
	if !found {
		t.Fatalf("account-state event missing: %+v", events)
	}
}

func TestSecurityEventJSONLinesFileExport(t *testing.T) {
	t.Parallel()
	log := NewSecurityEventLog()
	if err := log.Append(context.Background(), SecurityEvent{
		Type: "sign_in", AccountID: "account", Action: "create", Outcome: "accepted",
		At: "2026-12-20T12:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "security.jsonl")
	if err := log.ExportJSONLinesFile(context.Background(), path); err != nil {
		t.Fatal(err)
	}
	output, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	line := string(output)
	if !strings.Contains(line, `"type":"sign_in"`) || !strings.Contains(line, `"accountID":"account"`) ||
		strings.Contains(line, "password") || strings.Contains(line, "secret") {
		t.Fatalf("export = %q", line)
	}
}
