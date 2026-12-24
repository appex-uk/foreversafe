package authz

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"time"
)

type AccountState string

const (
	AccountActive        AccountState = "active"
	AccountSuspended     AccountState = "suspended"
	AccountDeprovisioned AccountState = "deprovisioned"
)

type ObjectKind string

const (
	Vault       ObjectKind = "vault"
	Compartment ObjectKind = "compartment"
	Root        ObjectKind = "root"
)

type Permission string

const (
	PermissionRootRead           Permission = "root.read"
	PermissionRootCommit         Permission = "root.commit"
	PermissionVaultDelete        Permission = "vault.delete"
	PermissionVaultHistory       Permission = "vault.history"
	PermissionRelationshipManage Permission = "relationship.manage"
	PermissionRecordCreate       Permission = "record.create"
	PermissionRecordReadLatest   Permission = "record.read_latest"
	PermissionRecordAppend       Permission = "record.append"
	PermissionRecordDelete       Permission = "record.delete"
	PermissionRecordRestore      Permission = "record.restore"
	PermissionRecordHistory      Permission = "record.history"
)

type Status string

const (
	StatusAllow        Status = "allow"
	StatusUnauthorized Status = "unauthorized"
	StatusForbidden    Status = "forbidden"
	StatusNotFound     Status = "not_found"
	StatusUnavailable  Status = "unavailable"
)

type Target struct {
	Kind          ObjectKind
	VaultID       string
	CompartmentID string
	ObjectKind    ObjectKind
}

type Decision struct {
	Status Status
	Reason string
}

type Check struct {
	AccountID  string
	Target     Target
	Permission Permission
}

var (
	ErrOwnerImmutable = errors.New("authz: the owner relationship is immutable")
	ErrNotOwner       = errors.New("authz: only the vault owner may manage relationships")
	ErrStepUpRequired = errors.New("authz: recent authentication required")
	ErrUnavailable    = errors.New("authz: authorization unavailable")
	ErrForbidden      = errors.New("authz: forbidden")
	ErrNotFound       = errors.New("authz: not found")
)

type accountRecord struct {
	State       AccountState
	Handle      string
	DisplayName string
}

type vaultRecord struct {
	Owner     string
	Suspended bool
}

type compartmentRecord struct {
	VaultID         string
	Collaborators   map[string]bool
	RotationPending bool
}

type compartmentKeyBinding struct {
	SlotIndex   uint32
	Fingerprint string
	Name        string
	Active      bool
}

type relationshipAudit struct {
	Actor    string
	Object   string
	Subject  string
	Relation string
	Active   bool
	Time     time.Time
}

type Store struct {
	mu           sync.RWMutex
	accounts     map[string]accountRecord
	vaults       map[string]*vaultRecord
	compartments map[string]*compartmentRecord
	keyBindings  map[string]map[uint32]*compartmentKeyBinding
	audit        []relationshipAudit
	policyFailed bool
}

func NewStore() *Store {
	return &Store{
		accounts:     map[string]accountRecord{},
		vaults:       map[string]*vaultRecord{},
		compartments: map[string]*compartmentRecord{},
		keyBindings:  map[string]map[uint32]*compartmentKeyBinding{},
	}
}

func (s *Store) SetAccount(id string, state AccountState) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.accounts[id]
	record.State = state
	s.accounts[id] = record
}

// SetAccountDirectory binds an exact handle and display name to an account.
// It does not create or change account state.
func (s *Store) SetAccountDirectory(id, handle, displayName string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	record := s.accounts[id]
	record.Handle = handle
	record.DisplayName = displayName
	if record.State == "" {
		record.State = AccountActive
	}
	s.accounts[id] = record
}

// LookupAccount performs exact, case-sensitive active-account lookup.
func (s *Store) LookupAccount(handle string) (id, displayName string, ok bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for accountID, record := range s.accounts {
		if record.State == AccountActive && record.Handle == handle {
			return accountID, record.DisplayName, true
		}
	}
	return "", "", false
}

func (s *Store) CreateVault(id, owner string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vaults[id] = &vaultRecord{Owner: owner}
}

func (s *Store) CreateCompartment(vaultID, compartmentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.compartments[compartmentID] = &compartmentRecord{
		VaultID: vaultID, Collaborators: map[string]bool{},
	}
}

func (s *Store) SuspendVault(vaultID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if vault, ok := s.vaults[vaultID]; ok {
		vault.Suspended = true
	}
}

func (s *Store) FailPolicyChecks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policyFailed = true
}

func (s *Store) ResumePolicyChecks() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.policyFailed = false
}

func (s *Store) RotationPending(compartmentID string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	compartment, ok := s.compartments[compartmentID]
	return ok && compartment.RotationPending
}

func (s *Store) Authorize(accountID string, target Target, permission Permission) Decision {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.authorizeLocked(accountID, target, permission)
}

// AuthorizeAndHold keeps policy changes blocked until the caller releases an
// allowed decision. The caller must call release exactly once when non-nil.
func (s *Store) AuthorizeAndHold(checks []Check) (decision Decision, release func()) {
	if len(checks) == 0 {
		return Decision{Status: StatusForbidden, Reason: "no authorization checks"}, nil
	}
	s.mu.RLock()
	for _, check := range checks {
		decision = s.authorizeLocked(check.AccountID, check.Target, check.Permission)
		if decision.Status != StatusAllow {
			s.mu.RUnlock()
			return decision, nil
		}
	}
	return Decision{Status: StatusAllow}, s.mu.RUnlock
}

func (s *Store) authorizeLocked(accountID string, target Target, permission Permission) Decision {
	if s.policyFailed {
		return Decision{Status: StatusUnavailable, Reason: "authorization policy unavailable"}
	}
	if accountID == "" {
		return Decision{Status: StatusUnauthorized, Reason: "no session"}
	}
	account, ok := s.accounts[accountID]
	if !ok || account.State != AccountActive {
		return Decision{Status: StatusUnauthorized, Reason: "account is not active"}
	}

	vault, ok := s.vaults[target.VaultID]
	if !ok {
		return Decision{Status: StatusNotFound, Reason: "object not found"}
	}
	if vault.Suspended {
		return Decision{Status: StatusUnauthorized, Reason: "vault is suspended"}
	}
	if target.Kind == Vault {
		if vault.Owner != accountID {
			return Decision{Status: StatusNotFound, Reason: "object not found"}
		}
		if permission == PermissionRootRead || permission == PermissionRootCommit ||
			permission == PermissionVaultDelete || permission == PermissionVaultHistory ||
			permission == PermissionRecordCreate || permission == PermissionRecordDelete ||
			permission == PermissionRecordRestore {
			return Decision{Status: StatusAllow}
		}
		return Decision{Status: StatusForbidden, Reason: "permission denied"}
	}

	compartment, ok := s.compartments[target.CompartmentID]
	if !ok || compartment.VaultID != target.VaultID {
		return Decision{Status: StatusNotFound, Reason: "object not found"}
	}
	isOwner := vault.Owner == accountID
	isCollaborator := compartment.Collaborators[accountID]

	if !isOwner && !isCollaborator {
		return Decision{Status: StatusNotFound, Reason: "object not found"}
	}
	switch permission {
	case PermissionRecordReadLatest, PermissionRecordAppend:
		if isOwner || isCollaborator {
			return Decision{Status: StatusAllow}
		}
	case PermissionRecordCreate, PermissionRecordDelete, PermissionRecordRestore,
		PermissionRecordHistory, PermissionRelationshipManage:
		if isOwner {
			return Decision{Status: StatusAllow}
		}
		return Decision{Status: StatusForbidden, Reason: "permission denied"}
	default:
		return Decision{Status: StatusForbidden, Reason: "permission denied"}
	}
	return Decision{Status: StatusForbidden, Reason: "permission denied"}
}

func (s *Store) AddCollaborator(compartmentID, accountID string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	compartment, ok := s.compartments[compartmentID]
	if !ok {
		return ErrNotOwner
	}
	account, ok := s.accounts[accountID]
	if !ok || account.State != AccountActive {
		return ErrNotOwner
	}
	compartment.Collaborators[accountID] = true
	s.audit = append(s.audit, relationshipAudit{
		Object: compartmentID, Subject: accountID, Relation: "collaborator", Active: true, Time: time.Now(),
	})
	return nil
}

func (s *Store) AddCollaboratorManaged(compartmentID, accountID, actor string, stepUp bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	compartment, ok := s.compartments[compartmentID]
	if !ok {
		return ErrNotOwner
	}
	vault, ok := s.vaults[compartment.VaultID]
	if !ok || vault.Owner != actor {
		return ErrNotOwner
	}
	if !stepUp {
		return ErrStepUpRequired
	}
	account, ok := s.accounts[accountID]
	if !ok || account.State != AccountActive {
		return ErrNotOwner
	}
	compartment.Collaborators[accountID] = true
	s.audit = append(s.audit, relationshipAudit{
		Actor: actor, Object: compartmentID, Subject: accountID, Relation: "collaborator", Active: true, Time: time.Now(),
	})
	return nil
}

func (s *Store) BindKey(compartmentID string, slotIndex uint32, fingerprint, name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.compartments[compartmentID]; !ok {
		return ErrNotFound
	}
	if fingerprint == "" || name == "" {
		return ErrNotOwner
	}
	if s.keyBindings[compartmentID] == nil {
		s.keyBindings[compartmentID] = map[uint32]*compartmentKeyBinding{}
	}
	for _, existing := range s.keyBindings[compartmentID] {
		if existing.Name == name || existing.Fingerprint == fingerprint {
			return ErrNotOwner
		}
	}
	s.keyBindings[compartmentID][slotIndex] = &compartmentKeyBinding{
		SlotIndex: slotIndex, Fingerprint: fingerprint, Name: name, Active: true,
	}
	return nil
}

func (s *Store) RetireKey(compartmentID string, slotIndex uint32) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	keys := s.keyBindings[compartmentID]
	key, ok := keys[slotIndex]
	if !ok {
		return ErrNotOwner
	}
	key.Active = false
	compartment, ok := s.compartments[compartmentID]
	if ok {
		compartment.RotationPending = true
	}
	return nil
}

func (s *Store) KeyNames(compartmentID string) []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	names := make([]string, 0)
	for _, key := range s.keyBindings[compartmentID] {
		names = append(names, key.Name)
	}
	slices.Sort(names)
	return names
}

func (s *Store) RemoveCollaborator(compartmentID, accountID, actor string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	compartment, ok := s.compartments[compartmentID]
	if !ok {
		return ErrNotOwner
	}
	vault, ok := s.vaults[compartment.VaultID]
	if !ok || vault.Owner != actor {
		return ErrNotOwner
	}
	delete(compartment.Collaborators, accountID)
	compartment.RotationPending = true
	s.audit = append(s.audit, relationshipAudit{
		Actor: actor, Object: compartmentID, Subject: accountID, Relation: "collaborator", Active: false, Time: time.Now(),
	})
	return nil
}

func (s *Store) RemoveCollaboratorManaged(compartmentID, accountID, actor string, stepUp bool) error {
	if !stepUp {
		return ErrStepUpRequired
	}
	return s.RemoveCollaborator(compartmentID, accountID, actor)
}

func (s *Store) RemoveOwner(vaultID, ownerID string) error {
	s.mu.RLock()
	vault, ok := s.vaults[vaultID]
	s.mu.RUnlock()
	if ok && vault.Owner == ownerID {
		return ErrOwnerImmutable
	}
	return ErrOwnerImmutable
}

func (s *Store) AddOwner(vaultID, ownerID string) error {
	s.mu.RLock()
	_, ok := s.vaults[vaultID]
	s.mu.RUnlock()
	if ok {
		return ErrOwnerImmutable
	}
	return ErrOwnerImmutable
}

// ExecuteWrite holds a shared relationship lock while a caller executes an
// object write. RemoveCollaborator takes the same store's exclusive lock, so
// whichever operation acquires the store lock first decides ordering.
func (s *Store) ExecuteWrite(accountID string, target Target, permission Permission, write func() error) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	decision := s.authorizeLocked(accountID, target, permission)
	switch decision.Status {
	case StatusAllow:
		return write()
	case StatusUnavailable:
		return ErrUnavailable
	case StatusNotFound:
		return ErrNotFound
	case StatusForbidden:
		return ErrForbidden
	default:
		return ErrUnavailable
	}
}

func (s *Store) Audit() []relationshipAudit {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]relationshipAudit, len(s.audit))
	copy(out, s.audit)
	return out
}

func (s *Store) DeprovisionAccount(accountID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if account, ok := s.accounts[accountID]; ok {
		account.State = AccountDeprovisioned
		s.accounts[accountID] = account
	}
	for _, compartment := range s.compartments {
		if compartment.Collaborators[accountID] {
			delete(compartment.Collaborators, accountID)
			compartment.RotationPending = true
			s.audit = append(s.audit, relationshipAudit{
				Object: compartment.VaultID, Subject: accountID, Relation: "collaborator", Active: false, Time: time.Now(),
			})
		}
	}
	for _, vault := range s.vaults {
		if vault.Owner == accountID {
			vault.Suspended = true
		}
	}
}

type snapshot struct {
	Accounts     map[string]accountRecord                     `json:"accounts"`
	Vaults       map[string]*vaultRecord                      `json:"vaults"`
	Compartments map[string]*compartmentRecord                `json:"compartments"`
	KeyBindings  map[string]map[uint32]*compartmentKeyBinding `json:"keyBindings"`
	Audit        []relationshipAudit                          `json:"audit"`
}

func (s *Store) Save(path string) error {
	s.mu.RLock()
	data, err := json.Marshal(snapshot{
		Accounts: s.accounts, Vaults: s.vaults, Compartments: s.compartments,
		KeyBindings: s.keyBindings, Audit: s.audit,
	})
	s.mu.RUnlock()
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

func (s *Store) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var snap snapshot
	if err := json.Unmarshal(data, &snap); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accounts = snap.Accounts
	s.vaults = snap.Vaults
	s.compartments = snap.Compartments
	s.keyBindings = snap.KeyBindings
	s.audit = snap.Audit
	if s.accounts == nil {
		s.accounts = map[string]accountRecord{}
	}
	if s.vaults == nil {
		s.vaults = map[string]*vaultRecord{}
	}
	if s.compartments == nil {
		s.compartments = map[string]*compartmentRecord{}
	}
	if s.keyBindings == nil {
		s.keyBindings = map[string]map[uint32]*compartmentKeyBinding{}
	}
	return nil
}
