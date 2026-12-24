package hosted

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestHostedCanaryNeverAppearsInLogsOrHTTPResponses(t *testing.T) {
	t.Parallel()

	const (
		vaultID = "01010101010101010101010101010101"
		canary  = "FOREVERSAFE-CANARY-DO-NOT-LOG-063"
	)

	store := NewStore()
	store.CreateVault(vaultID, "owner")
	server := NewHTTPServer(store)
	body := []byte(testRootWithPolicy(`{"format":"foreversafe-vault","version":3,"created":0,"vault_id":"AQEBAQEBAQEBAQEBAQEBAQ","opaque":"` + canary + `"}`))

	req := httptest.NewRequest(http.MethodPut,
		"/api/v1/vaults/"+vaultID+"/objects/root",
		bytes.NewReader(body),
	)
	req.Header.Set("X-Foreversafe-Account", "owner")
	req.Header.Set("Idempotency-Key", "verification-063")
	req.Header.Set("If-None-Match", "*")
	rec := httptest.NewRecorder()
	server.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("PUT status = %d, body = %q", rec.Code, rec.Body.String())
	}
	if strings.Contains(rec.Body.String(), canary) {
		t.Fatal("HTTP response exposed the canary")
	}

	var log bytes.Buffer
	if err := store.securityEvents.ExportJSONLines(context.Background(), &log); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(log.String(), canary) {
		t.Fatal("security-event export exposed the canary")
	}

	var event struct {
		BodySHA256 string `json:"bodySha256"`
	}
	lines := strings.Split(strings.TrimSpace(log.String()), "\n")
	if len(lines) == 0 {
		t.Fatal("accepted write did not produce a security event")
	}
	if err := json.Unmarshal([]byte(lines[len(lines)-1]), &event); err != nil {
		t.Fatalf("decode security event: %v", err)
	}
	if len(event.BodySHA256) != 64 {
		t.Fatalf("accepted write body hash length = %d", len(event.BodySHA256))
	}
}

func TestSecurityEventLogAppendsAcceptedWrites(t *testing.T) {
	t.Parallel()

	log := NewSecurityEventLog()
	event := SecurityEvent{
		Type:       SecurityEventAcceptedWrite,
		AccountID:  "owner",
		VaultID:    "01010101010101010101010101010101",
		ObjectID:   "item.02020202-0202-0202-0202-020202020202.03030303030303030303030303030303",
		Action:     "put",
		Outcome:    "accepted",
		Version:    2,
		BodySHA256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
	}
	if err := log.Append(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	events, err := log.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != event.Type ||
		events[0].AccountID != event.AccountID || events[0].ObjectID != event.ObjectID ||
		events[0].Version != event.Version || events[0].BodySHA256 != event.BodySHA256 {
		t.Fatalf("events = %+v", events)
	}
	event.Outcome = "tampered"
	events, err = log.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if events[0].Outcome != "accepted" {
		t.Fatalf("event log was mutable: %+v", events[0])
	}
}

func TestSecurityEventRetention(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 12, 20, 12, 0, 0, 0, time.UTC)
	store := NewStore()
	store.SetNow(func() time.Time { return now })
	store.securityEvents = NewSecurityEventLog()
	store.securityEvents.now = func() time.Time { return now }
	if err := store.securityEvents.Append(context.Background(), SecurityEvent{
		Type: SecurityEventAcceptedWrite, AccountID: "owner",
		VaultID:  "01010101010101010101010101010101",
		ObjectID: "root", Action: "put", Outcome: "accepted",
		RecordedAt: now,
	}); err != nil {
		t.Fatal(err)
	}
	if err := store.PruneSecurityEvents(context.Background(), now.Add(-365*24*time.Hour)); err != nil {
		t.Fatal(err)
	}
	events, err := store.securityEvents.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 {
		t.Fatalf("recent event was pruned: %+v", events)
	}
	if err := store.PruneSecurityEvents(context.Background(), now); err != nil {
		t.Fatal(err)
	}
	events, err = store.securityEvents.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 0 {
		t.Fatalf("old event survived: %+v", events)
	}
}

func TestHostedOwnerReplacementKeyEvents(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateVault(testAtomicVaultID, "owner")
	if err := store.HoldOwnerReplacement(testAtomicVaultID, "owner", []byte("pending-request"), time.Unix(2_000_000_000, 0)); err != nil {
		t.Fatal(err)
	}
	if err := store.CancelOwnerReplacement(testAtomicVaultID, "owner", true); err != nil {
		t.Fatal(err)
	}
	events, err := store.securityEvents.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	foundHold, foundCancel := false, false
	for _, event := range events {
		if event.Type == SecurityEventKey && event.Action == "owner_replacement_hold" {
			foundHold = true
		}
		if event.Type == SecurityEventKey && event.Action == "owner_replacement_cancel" {
			foundCancel = true
		}
	}
	if !foundHold || !foundCancel {
		t.Fatalf("key events = %+v", events)
	}
}

func TestHostedOwnerReplacementAndJSONLinesExport(t *testing.T) {
	t.Parallel()
	log := NewSecurityEventLog()
	if err := log.Append(context.Background(), SecurityEvent{
		Type: SecurityEventRelationship, AccountID: "owner",
		VaultID:  "01010101010101010101010101010101",
		ObjectID: "compartment.02020202-0202-0202-0202-020202020202",
		Action:   "add", Outcome: "accepted",
	}); err != nil {
		t.Fatal(err)
	}
	var output bytes.Buffer
	if err := log.ExportJSONLines(context.Background(), &output); err != nil {
		t.Fatal(err)
	}
	line := output.String()
	if !strings.Contains(line, `"type":"relationship"`) ||
		strings.Contains(line, "body") || strings.Contains(line, "password") ||
		strings.Contains(line, "secret") {
		t.Fatalf("hosted export = %q", line)
	}
}

func TestSecurityEventLogRecordsDeniedAction(t *testing.T) {
	t.Parallel()

	log := NewSecurityEventLog()
	event := SecurityEvent{
		Type: SecurityEventDeniedAction, AccountID: "other",
		VaultID:  "01010101010101010101010101010101",
		ObjectID: "root", Action: "put", Outcome: "denied",
		TraceID: "trace-1",
	}
	if err := log.Append(context.Background(), event); err != nil {
		t.Fatal(err)
	}
	events, err := log.List(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(events) != 1 || events[0].Type != SecurityEventDeniedAction ||
		events[0].Outcome != "denied" || events[0].TraceID != "trace-1" {
		t.Fatalf("denied event = %+v", events)
	}
}

func TestSecurityEventRejectsInvalidOrSensitiveFields(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		event SecurityEvent
	}{
		{"missing type", SecurityEvent{AccountID: "owner"}},
		{"missing account", SecurityEvent{Type: SecurityEventAcceptedWrite}},
		{"invalid hash", SecurityEvent{
			Type: SecurityEventAcceptedWrite, AccountID: "owner",
			BodySHA256: "not-a-hash",
		}},
		{"body present", SecurityEvent{
			Type: SecurityEventAcceptedWrite, AccountID: "owner",
			Body: []byte("secret"),
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			log := NewSecurityEventLog()
			if err := log.Append(context.Background(), tt.event); err == nil {
				t.Fatalf("invalid event accepted: %+v", tt.event)
			}
		})
	}
}
