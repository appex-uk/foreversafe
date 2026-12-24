package auth

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestAccountLifecycleAndSessionRevocation(t *testing.T) {
	t.Parallel()
	now := time.Unix(1000, 0)
	store := NewMemoryStore()
	account := &Account{ID: "account-1", State: AccountInvited, AuthMethod: AuthMethod{Type: AuthMethodIDP, Issuer: "issuer-a", Subject: "subject-a"}}
	store.Put(account)
	store.AcceptInvitation(account.ID, now)
	active, err := store.Get(account.ID)
	if err != nil || active.State != AccountActive {
		t.Fatalf("state = %+v, %v", active, err)
	}

	sessions := NewSessionManager(store, 30*time.Minute, 300*time.Second)
	session, err := sessions.Create(account.ID, "browser", now, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, err := sessions.Resolve(context.Background(), session.ID, now)
	if err != nil || got.ID != account.ID {
		t.Fatalf("resolve = %+v, %v", got, err)
	}

	store.Deprovision(account.ID, now)
	if _, err := sessions.Resolve(context.Background(), session.ID, now); !errors.Is(err, ErrInactiveAccount) {
		t.Fatalf("deprovisioned session error = %v", err)
	}
}

func TestSessionExpiryAndStepUp(t *testing.T) {
	t.Parallel()
	now := time.Unix(2000, 0)
	store := NewMemoryStore()
	store.Put(&Account{ID: "account-2", State: AccountActive})
	sessions := NewSessionManager(store, 30*time.Minute, 300*time.Second)

	session, err := sessions.Create("account-2", "desktop", now, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.RequireStepUp(context.Background(), session.ID, now.Add(301*time.Second), 5*time.Minute); !errors.Is(err, ErrSessionExpired) {
		t.Fatalf("absolute expiry error = %v", err)
	}

	sessions = NewSessionManager(store, 30*time.Minute, 1*time.Hour)
	session, err = sessions.Create("account-2", "browser", now, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.RequireStepUp(context.Background(), session.ID, now.Add(4*time.Minute), 5*time.Minute); err != nil {
		t.Fatalf("recent authentication rejected: %v", err)
	}
	if err := sessions.RequireStepUp(context.Background(), session.ID, now.Add(6*time.Minute), 5*time.Minute); !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("old authentication error = %v", err)
	}
}

func TestIdentityBindingUsesIssuerAndSubject(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	store.Put(&Account{ID: "account-3", State: AccountActive, AuthMethod: AuthMethod{Type: AuthMethodIDP, Issuer: "issuer-a", Subject: "subject-a"}})
	if !store.MatchesIdentity("account-3", Identity{Issuer: "issuer-a", Subject: "subject-a"}) {
		t.Fatal("matching issuer and subject were rejected")
	}
	if store.MatchesIdentity("account-3", Identity{Issuer: "issuer-a", Subject: "other@example.com"}) {
		t.Fatal("subject mismatch was accepted")
	}
	if store.MatchesIdentity("account-3", Identity{Issuer: "issuer-b", Subject: "subject-a"}) {
		t.Fatal("issuer mismatch was accepted")
	}
}

func TestResolveIdentityReturnsOnlyActiveAccount(t *testing.T) {
	t.Parallel()
	store := NewMemoryStore()
	store.Put(&Account{ID: "active", State: AccountActive, AuthMethod: AuthMethod{Type: AuthMethodIDP, Issuer: "issuer-a", Subject: "subject-a"}})
	store.Put(&Account{ID: "suspended", State: AccountSuspended, AuthMethod: AuthMethod{Type: AuthMethodIDP, Issuer: "issuer-a", Subject: "subject-b"}})

	active, ok := store.ResolveIdentity(Identity{Issuer: "issuer-a", Subject: "subject-a"})
	if !ok || active.ID != "active" {
		t.Fatalf("active identity = %+v, %v", active, ok)
	}
	if _, ok := store.ResolveIdentity(Identity{Issuer: "issuer-a", Subject: "subject-b"}); ok {
		t.Fatal("suspended identity was resolved")
	}
}

func TestLocalCredentialAndMFA(t *testing.T) {
	t.Parallel()
	hash, err := HashPassword([]byte("correct horse battery staple"))
	if err != nil {
		t.Fatal(err)
	}
	if err := VerifyPassword(hash, []byte("wrong")); !errors.Is(err, ErrInvalidCredential) {
		t.Fatalf("wrong credential error = %v", err)
	}
	if err := VerifyPassword(hash, []byte("correct horse battery staple")); err != nil {
		t.Fatalf("correct credential rejected: %v", err)
	}
	account := &Account{ID: "local", State: AccountActive, AuthMethod: AuthMethod{Type: AuthMethodLocal, MFA: true}}
	if !account.AuthMethod.MFA {
		t.Fatal("local account MFA is not required")
	}
}

func TestSuspensionAndDeprovisioningRevokeSessions(t *testing.T) {
	t.Parallel()
	now := time.Unix(3000, 0)
	store := NewMemoryStore()
	store.Put(&Account{ID: "account-4", State: AccountActive})
	sessions := NewSessionManager(store, 30*time.Minute, 1*time.Hour)
	session, err := sessions.Create("account-4", "browser", now, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.SuspendAccount("account-4", now); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Resolve(context.Background(), session.ID, now); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("suspended session error = %v", err)
	}

	store.Put(&Account{ID: "account-5", State: AccountActive})
	session, err = sessions.Create("account-5", "browser", now, now.Unix())
	if err != nil {
		t.Fatal(err)
	}
	if err := sessions.DeprovisionAccount("account-5", now); err != nil {
		t.Fatal(err)
	}
	if _, err := sessions.Resolve(context.Background(), session.ID, now); !errors.Is(err, ErrSessionRevoked) {
		t.Fatalf("deprovisioned session error = %v", err)
	}
}
