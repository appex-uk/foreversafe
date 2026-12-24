package auth

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type AccountState string

const (
	AccountInvited       AccountState = "invited"
	AccountActive        AccountState = "active"
	AccountSuspended     AccountState = "suspended"
	AccountDeprovisioned AccountState = "deprovisioned"
)

type AuthMethodType string

const (
	AuthMethodIDP   AuthMethodType = "idp"
	AuthMethodLocal AuthMethodType = "local"
)

type AuthMethod struct {
	Type    AuthMethodType
	Issuer  string
	Subject string
	MFA     bool
}

type Identity struct {
	Issuer  string
	Subject string
}

type Account struct {
	ID         string
	State      AccountState
	AuthMethod AuthMethod
	CreatedAt  time.Time
	StateAt    time.Time
	LastAuthAt time.Time
}

type Invitation struct {
	AccountID string
	TokenHash string
	ExpiresAt time.Time
	Used      bool
}

var (
	ErrInactiveAccount   = errors.New("auth: account is not active")
	ErrAccountNotFound   = errors.New("auth: account not found")
	ErrInvitationInvalid = errors.New("auth: invalid or expired invitation")
)

type MemoryStore struct {
	mu          sync.RWMutex
	accounts    map[string]*Account
	invitations map[string]*Invitation
}

type accountSnapshot struct {
	Accounts    map[string]*Account    `json:"accounts"`
	Invitations map[string]*Invitation `json:"invitations"`
}

func (s *MemoryStore) Save(path string) error {
	s.mu.RLock()
	defer s.mu.RUnlock()
	data, err := json.Marshal(accountSnapshot{Accounts: s.accounts, Invitations: s.invitations})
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

func (s *MemoryStore) Load(path string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var snapshot accountSnapshot
	if err := json.Unmarshal(data, &snapshot); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.accounts, s.invitations = snapshot.Accounts, snapshot.Invitations
	if s.accounts == nil {
		s.accounts = map[string]*Account{}
	}
	if s.invitations == nil {
		s.invitations = map[string]*Invitation{}
	}
	return nil
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{accounts: map[string]*Account{}, invitations: map[string]*Invitation{}}
}

func (s *MemoryStore) Put(account *Account) {
	s.mu.Lock()
	defer s.mu.Unlock()
	copyAccount := *account
	s.accounts[account.ID] = &copyAccount
}

func (s *MemoryStore) Get(id string) (*Account, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	account, ok := s.accounts[id]
	if !ok {
		return nil, ErrAccountNotFound
	}
	copyAccount := *account
	return &copyAccount, nil
}

func (s *MemoryStore) Suspend(id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, ok := s.accounts[id]
	if !ok {
		return ErrAccountNotFound
	}
	account.State, account.StateAt = AccountSuspended, now
	return nil
}

func (s *MemoryStore) Deprovision(id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, ok := s.accounts[id]
	if !ok {
		return ErrAccountNotFound
	}
	account.State, account.StateAt = AccountDeprovisioned, now
	return nil
}

func (s *MemoryStore) AcceptInvitation(id string, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	account, ok := s.accounts[id]
	if !ok {
		return ErrAccountNotFound
	}
	account.State, account.StateAt = AccountActive, now
	return nil
}

func (s *MemoryStore) CreateInvitation(id, tokenHash string, now, expires time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.accounts[id]; !ok {
		return ErrAccountNotFound
	}
	s.invitations[tokenHash] = &Invitation{AccountID: id, TokenHash: tokenHash, ExpiresAt: expires}
	return nil
}

func (s *MemoryStore) ConsumeInvitation(tokenHash string, now time.Time) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	invitation, ok := s.invitations[tokenHash]
	if !ok || invitation.Used || !now.Before(invitation.ExpiresAt) {
		return "", ErrInvitationInvalid
	}
	account, ok := s.accounts[invitation.AccountID]
	if !ok {
		return "", ErrAccountNotFound
	}
	invitation.Used = true
	account.State, account.StateAt = AccountActive, now
	return account.ID, nil
}

func (s *MemoryStore) MatchesIdentity(id string, identity Identity) bool {
	account, err := s.Get(id)
	if err != nil || account.AuthMethod.Type != AuthMethodIDP {
		return false
	}
	return account.AuthMethod.Issuer == identity.Issuer && account.AuthMethod.Subject == identity.Subject
}

func (s *MemoryStore) ResolveIdentity(identity Identity) (*Account, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, account := range s.accounts {
		if account.State == AccountActive &&
			account.AuthMethod.Type == AuthMethodIDP &&
			account.AuthMethod.Issuer == identity.Issuer &&
			account.AuthMethod.Subject == identity.Subject {
			copyAccount := *account
			return &copyAccount, true
		}
	}
	return nil, false
}

func (s *MemoryStore) List() []Account {
	s.mu.RLock()
	defer s.mu.RUnlock()
	accounts := make([]Account, 0, len(s.accounts))
	for _, account := range s.accounts {
		copyAccount := *account
		accounts = append(accounts, copyAccount)
	}
	return accounts
}
