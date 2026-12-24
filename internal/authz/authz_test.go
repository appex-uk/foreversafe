package authz

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestAccountDirectoryExactActiveLookup(t *testing.T) {
	t.Parallel()

	store := NewStore()
	store.SetAccountDirectory("11111111-1111-1111-1111-111111111111", "alice@example.org", "Alice")
	store.SetAccountDirectory("22222222-2222-2222-2222-222222222222", "bob@example.org", "Bob")
	store.SetAccount("22222222-2222-2222-2222-222222222222", AccountSuspended)

	id, display, ok := store.LookupAccount("alice@example.org")
	if !ok || id != "11111111-1111-1111-1111-111111111111" || display != "Alice" {
		t.Fatalf("exact lookup = %q %q %v", id, display, ok)
	}
	if _, _, ok := store.LookupAccount("alice"); ok {
		t.Fatal("partial handle lookup succeeded")
	}
	if _, _, ok := store.LookupAccount("bob@example.org"); ok {
		t.Fatal("suspended account lookup succeeded")
	}
}

func TestPermissionMatrix(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("collaborator", AccountActive)
	store.SetAccount("other", AccountActive)
	store.SetAccount("suspended", AccountSuspended)
	store.CreateVault("vault-a", "owner")
	store.CreateVault("vault-b", "owner")
	store.CreateCompartment("vault-a", "compartment-a")
	store.CreateCompartment("vault-b", "compartment-b")
	store.AddCollaborator("compartment-a", "collaborator")

	tests := []struct {
		name       string
		account    string
		target     Target
		permission Permission
		want       Decision
	}{
		{"anonymous root is denied", "", Target{Kind: Vault, VaultID: "vault-a"}, PermissionRootRead, Decision{Status: StatusUnauthorized}},
		{"owner reads root", "owner", Target{Kind: Vault, VaultID: "vault-a"}, PermissionRootRead, Decision{Status: StatusAllow}},
		{"owner appends record", "owner", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordAppend, Decision{Status: StatusAllow}},
		{"collaborator reads latest", "collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordReadLatest, Decision{Status: StatusAllow}},
		{"collaborator cannot read history", "collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordHistory, Decision{Status: StatusForbidden}},
		{"collaborator cannot manage relationship", "collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRelationshipManage, Decision{Status: StatusForbidden}},
		{"other has no compartment relationship", "other", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordReadLatest, Decision{Status: StatusNotFound}},
		{"cross-vault owner relationship is hidden", "owner", Target{Kind: Compartment, VaultID: "vault-b", CompartmentID: "compartment-a"}, PermissionRecordReadLatest, Decision{Status: StatusNotFound}},
		{"vault owner cannot reach another owner vault", "owner", Target{Kind: Vault, VaultID: "vault-b", ObjectKind: Root}, PermissionRootRead, Decision{Status: StatusAllow}},
		{"suspended account is denied", "suspended", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordReadLatest, Decision{Status: StatusUnauthorized}},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			got := store.Authorize(tt.account, tt.target, tt.permission)
			if got.Status != tt.want.Status {
				t.Fatalf("status = %q, want %q", got.Status, tt.want.Status)
			}
		})
	}
}

func TestRemovalRevokesAtOnceAndMarksRotationPending(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("collaborator", AccountActive)
	store.CreateVault("vault-a", "owner")
	store.CreateCompartment("vault-a", "compartment-a")
	store.AddCollaborator("compartment-a", "collaborator")

	if got := store.Authorize("collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordAppend); got.Status != StatusAllow {
		t.Fatalf("initial append = %+v", got)
	}
	if err := store.RemoveCollaborator("compartment-a", "collaborator", "owner"); err != nil {
		t.Fatal(err)
	}
	if got := store.Authorize("collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordAppend); got.Status != StatusNotFound {
		t.Fatalf("removed append = %+v", got)
	}
	if !store.RotationPending("compartment-a") {
		t.Fatal("removed collaborator did not mark compartment rotation pending")
	}
}

func TestOwnerCannotEscalateOrRemoveOwner(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("other", AccountActive)
	store.CreateVault("vault-a", "owner")
	store.CreateCompartment("vault-a", "compartment-a")

	if err := store.AddCollaborator("compartment-a", "other"); err != nil {
		t.Fatal(err)
	}
	if err := store.RemoveOwner("vault-a", "owner"); !errors.Is(err, ErrOwnerImmutable) {
		t.Fatalf("remove owner error = %v", err)
	}
	if err := store.AddOwner("vault-a", "other"); !errors.Is(err, ErrOwnerImmutable) {
		t.Fatalf("second owner error = %v", err)
	}
}

func TestPolicyFailureFailsClosedAndSuspendedVaultDenied(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.CreateVault("vault-a", "owner")
	store.CreateCompartment("vault-a", "compartment-a")
	store.FailPolicyChecks()
	got := store.Authorize("owner", Target{Kind: Vault, VaultID: "vault-a"}, PermissionRootRead)
	if got.Status != StatusUnavailable {
		t.Fatalf("policy failure status = %q, want unavailable", got.Status)
	}
	store.ResumePolicyChecks()
	store.SuspendVault("vault-a")
	got = store.Authorize("owner", Target{Kind: Vault, VaultID: "vault-a"}, PermissionRootRead)
	if got.Status != StatusUnauthorized {
		t.Fatalf("suspended vault status = %q", got.Status)
	}
}

func TestRevocationRaceUsesExclusiveStoreLock(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("collaborator", AccountActive)
	store.CreateVault("vault-a", "owner")
	store.CreateCompartment("vault-a", "compartment-a")
	store.AddCollaborator("compartment-a", "collaborator")

	start := make(chan struct{})
	done := make(chan Decision, 1)
	go func() {
		<-start
		done <- store.Authorize("collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordAppend)
	}()
	if err := store.RemoveCollaborator("compartment-a", "collaborator", "owner"); err != nil {
		t.Fatal(err)
	}
	close(start)
	got := <-done
	if got.Status != StatusNotFound {
		t.Fatalf("concurrent after revocation = %+v", got)
	}
}

func TestAuthorizeAndHoldFailsClosed(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.CreateVault("vault", "owner")
	tests := []struct {
		name   string
		checks []Check
		want   Status
	}{
		{"empty batch", nil, StatusForbidden},
		{"denied later check", []Check{
			{AccountID: "owner", Target: Target{Kind: Vault, VaultID: "vault"}, Permission: PermissionRootCommit},
			{AccountID: "other", Target: Target{Kind: Vault, VaultID: "vault"}, Permission: PermissionRootCommit},
		}, StatusUnauthorized},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			decision, release := store.AuthorizeAndHold(tt.checks)
			if release != nil {
				release()
				t.Fatal("denied batch returned a lock")
			}
			if decision.Status != tt.want {
				t.Fatalf("status = %q, want %q", decision.Status, tt.want)
			}
		})
	}
}

func TestAuthorizeAndHoldOrdersCollaboratorRemoval(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("collaborator", AccountActive)
	store.CreateVault("vault", "owner")
	store.CreateCompartment("vault", "compartment")
	if err := store.AddCollaborator("compartment", "collaborator"); err != nil {
		t.Fatal(err)
	}
	check := Check{
		AccountID: "collaborator", Target: Target{Kind: Compartment, VaultID: "vault", CompartmentID: "compartment"},
		Permission: PermissionRecordAppend,
	}
	decision, release := store.AuthorizeAndHold([]Check{check})
	if decision.Status != StatusAllow || release == nil {
		t.Fatalf("authorization = %+v", decision)
	}
	done := make(chan error, 1)
	go func() { done <- store.RemoveCollaborator("compartment", "collaborator", "owner") }()
	select {
	case err := <-done:
		release()
		t.Fatalf("removal completed before release: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("removal did not complete")
	}
	if decision := store.Authorize(check.AccountID, check.Target, check.Permission); decision.Status != StatusNotFound {
		t.Fatalf("authorization after removal = %+v", decision)
	}
}

func TestRelationshipManagementRequiresOwnerStepUp(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("collaborator", AccountActive)
	store.CreateVault("vault-a", "owner")
	store.CreateCompartment("vault-a", "compartment-a")

	if err := store.AddCollaboratorManaged("compartment-a", "collaborator", "other", true); !errors.Is(err, ErrNotOwner) {
		t.Fatalf("non-owner add error = %v", err)
	}
	if err := store.AddCollaboratorManaged("compartment-a", "collaborator", "owner", false); !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("missing step-up add error = %v", err)
	}
	if err := store.AddCollaboratorManaged("compartment-a", "collaborator", "owner", true); err != nil {
		t.Fatal(err)
	}
	if got := store.Authorize("collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordAppend); got.Status != StatusAllow {
		t.Fatalf("added collaborator = %+v", got)
	}
	if err := store.RemoveCollaboratorManaged("compartment-a", "collaborator", "owner", false); !errors.Is(err, ErrStepUpRequired) {
		t.Fatalf("missing step-up remove error = %v", err)
	}
}

func TestDeprovisioningRevokesCollaborationsAndOrphanedVault(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("collaborator", AccountActive)
	store.CreateVault("vault-a", "owner")
	store.CreateCompartment("vault-a", "compartment-a")
	store.AddCollaborator("compartment-a", "collaborator")

	store.DeprovisionAccount("collaborator")
	if got := store.Authorize("collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordReadLatest); got.Status != StatusUnauthorized {
		t.Fatalf("deprovisioned collaborator = %+v", got)
	}
	if !store.RotationPending("compartment-a") {
		t.Fatal("deprovisioning did not mark rotation pending")
	}

	store.DeprovisionAccount("owner")
	if got := store.Authorize("owner", Target{Kind: Vault, VaultID: "vault-a"}, PermissionRootRead); got.Status != StatusUnauthorized {
		t.Fatalf("owner deprovisioning = %+v", got)
	}
}

func TestRelationshipStorePersistence(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	path := filepath.Join(dir, "relationships.json")
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("collaborator", AccountActive)
	store.CreateVault("vault-a", "owner")
	store.CreateCompartment("vault-a", "compartment-a")
	store.AddCollaborator("compartment-a", "collaborator")
	if err := store.Save(path); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if info.Mode().Perm() != 0o600 {
		t.Fatalf("snapshot mode = %o, want 600", info.Mode().Perm())
	}
	loaded := NewStore()
	if err := loaded.Load(path); err != nil {
		t.Fatal(err)
	}
	if got := loaded.Authorize("collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordReadLatest); got.Status != StatusAllow {
		t.Fatalf("loaded collaborator = %+v", got)
	}
}

func TestWriteAndRevocationUseOneStoreOrdering(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("collaborator", AccountActive)
	store.CreateVault("vault-a", "owner")
	store.CreateCompartment("vault-a", "compartment-a")
	store.AddCollaborator("compartment-a", "collaborator")

	writeStarted := make(chan struct{})
	releaseWrite := make(chan struct{})
	writeResult := make(chan error, 1)
	go func() {
		err := store.ExecuteWrite(
			"collaborator",
			Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"},
			PermissionRecordAppend,
			func() error {
				close(writeStarted)
				<-releaseWrite
				return nil
			},
		)
		writeResult <- err
	}()
	<-writeStarted
	revokeDone := make(chan error, 1)
	go func() {
		revokeDone <- store.RemoveCollaborator("compartment-a", "collaborator", "owner")
	}()
	close(releaseWrite)
	if err := <-writeResult; err != nil {
		t.Fatal(err)
	}
	if err := <-revokeDone; err != nil {
		t.Fatal(err)
	}
	if got := store.Authorize("collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordAppend); got.Status != StatusNotFound {
		t.Fatalf("post-revoke write = %+v", got)
	}
}

func TestKeyAndRelationshipMustBothBePresent(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.SetAccount("owner", AccountActive)
	store.SetAccount("collaborator", AccountActive)
	store.CreateVault("vault-a", "owner")
	store.CreateCompartment("vault-a", "compartment-a")
	store.AddCollaborator("compartment-a", "collaborator")

	if got := store.Authorize("collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordAppend); got.Status != StatusAllow {
		t.Fatalf("relationship without key = %+v", got)
	}
	store.RemoveCollaborator("compartment-a", "collaborator", "owner")
	if got := store.Authorize("collaborator", Target{Kind: Compartment, VaultID: "vault-a", CompartmentID: "compartment-a"}, PermissionRecordAppend); got.Status != StatusNotFound {
		t.Fatalf("removed relationship = %+v", got)
	}
}

func TestKeyBindingNamesFingerprintsAndRetirement(t *testing.T) {
	t.Parallel()
	store := NewStore()
	store.CreateCompartment("vault-a", "compartment-a")
	if err := store.BindKey("compartment-a", 1, "3fa9c1d2", "alice-laptop"); err != nil {
		t.Fatal(err)
	}
	if err := store.BindKey("compartment-a", 2, "3fa9c1d2", "bob-laptop"); err == nil {
		t.Fatal("duplicate key fingerprint was accepted")
	}
	if err := store.BindKey("compartment-a", 2, "7bc8d3e1", "alice-laptop"); err == nil {
		t.Fatal("duplicate key name was accepted")
	}
	if err := store.RetireKey("compartment-a", 1); err != nil {
		t.Fatal(err)
	}
	if !store.RotationPending("compartment-a") {
		t.Fatal("key retirement did not mark rotation pending")
	}
	names := store.KeyNames("compartment-a")
	if len(names) != 1 || names[0] != "alice-laptop" {
		t.Fatalf("key names = %v", names)
	}
}
