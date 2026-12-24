package hosted

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/appexuk/foreversafe/internal/authz"
	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/recordchain"
)

var (
	ErrNotFound                    = errors.New("hosted: not found")
	ErrVersionConflict             = errors.New("hosted: version conflict")
	ErrIdempotencyMismatch         = errors.New("hosted: idempotency mismatch")
	ErrQuotaExceeded               = errors.New("hosted: quota exceeded")
	ErrRetentionFloor              = errors.New("hosted: retention floor")
	ErrInvalidObject               = errors.New("hosted: invalid object")
	ErrVaultIDMismatch             = fmt.Errorf("%w: vault id mismatch", ErrInvalidObject)
	ErrUnsupportedVersion          = fmt.Errorf("%w: unsupported version", ErrInvalidObject)
	ErrStorage                     = errors.New("hosted: storage unavailable")
	ErrEpochChanged                = errors.New("hosted: restore epoch changed")
	ErrRestoreFence                = errors.New("hosted: restore fence")
	ErrStalePolicy                 = errors.New("hosted: stale policy generation")
	ErrForbidden                   = errors.New("hosted: forbidden")
	ErrUnauthorized                = errors.New("hosted: unauthorized")
	ErrPreconditionRequired        = errors.New("hosted: precondition required")
	ErrInvalidPrecondition         = errors.New("hosted: invalid precondition")
	ErrUnauthorizedSigner          = errors.New("hosted: unauthorised signer")
	ErrSlotMismatch                = errors.New("hosted: slot set mismatch")
	ErrChainNotExtension           = errors.New("hosted: chain not extension")
	ErrBodyHashMismatch            = errors.New("hosted: item body hash mismatch")
	ErrTooLarge                    = errors.New("hosted: too large")
	ErrChainTooLong                = errors.New("hosted: header policy chain too long")
	ErrLimitReached                = errors.New("hosted: item limit reached")
	ErrOwnerReplacementUnavailable = errors.New("hosted: owner replacement is not available")
	ErrReplacementPending          = errors.New("hosted: replacement pending")
	ErrPreconditionMissing         = errors.New("hosted: rotation precondition missing")
	ErrInvalidTransition           = errors.New("hosted: invalid policy transition")
	ErrUseCommit                   = errors.New("hosted: header rotation requires commit")
	ErrStepUpRequired              = errors.New("hosted: recent authentication required")
	ErrRotationOverdue             = errors.New("hosted: compartment rotation overdue")
	ErrTooManyResealEntries        = errors.New("hosted: more than 63 reseal entries")
	ErrResealIncomplete            = errors.New("hosted: reseal incomplete")
	ErrRestoreReadOnly             = errors.New("hosted: restore read-only")
)

const rotationGrace = 7 * 24 * time.Hour

func rotationOverdue(now, since time.Time) bool {
	return !since.IsZero() && !now.Before(since.Add(rotationGrace))
}

type VersionConflictError struct {
	CurrentVersion uint64
}

func (e *VersionConflictError) Error() string { return ErrVersionConflict.Error() }
func (e *VersionConflictError) Unwrap() error { return ErrVersionConflict }

type StalePolicyError struct {
	CurrentGeneration uint32
}

func (e *StalePolicyError) Error() string { return ErrStalePolicy.Error() }
func (e *StalePolicyError) Unwrap() error { return ErrStalePolicy }

type EpochChangedError struct {
	CurrentEpoch int64
}

func (e *EpochChangedError) Error() string { return ErrEpochChanged.Error() }
func (e *EpochChangedError) Unwrap() error { return ErrEpochChanged }

type Object struct {
	Body            []byte
	BodySHA256      [32]byte
	Size            int
	Version         uint64
	CreatedAt       time.Time
	Deleted         bool
	Operation       string
	RotationPending bool
}

type WriteResult struct {
	Version         uint64
	BodySHA256      [32]byte
	ChangeSeq       int64
	RotationPending bool
}

type OwnerReplacementPendingError struct {
	PendingSHA256 string
	PendingUntil  time.Time
}

func (e *OwnerReplacementPendingError) Error() string {
	return "hosted: owner replacement pending"
}

type CommitEntry struct {
	ObjectID          string
	Body              []byte
	ExpectedVersion   uint64
	Operation         CommitOperation
	ExpectedChangeSeq *uint64
	ExpectedEpoch     *int64
	ReviewedAuditSeq  *uint64
}

type CommitOperation string

const (
	CommitPut    CommitOperation = "put"
	CommitDelete CommitOperation = "delete"
)

type idempotencyRecord struct {
	requestHash [32]byte
	result      WriteResult
	commit      bool
	results     []WriteResult
	expires     time.Time
}

type vaultRecord struct {
	Owner              string
	State              string
	DeletedAt          time.Time
	PurgeAfter         time.Time
	StorageBytes       int64
	Quota              int64
	PendingReplacement []byte
	PendingUntil       time.Time
	PendingVaultUntil  time.Time
}

type compartmentRecord struct {
	ChangeSeq            uint64
	RotationPending      bool
	RotationPendingSince time.Time
	RestoreFence         bool
	RestoreEpoch         int64
	PolicyGeneration     uint32
	ResealRemaining      uint32
}

type relationshipRecord struct {
	AccountID   string
	DisplayName string
	AddedAt     time.Time
	Active      bool
}

type VaultInfo struct {
	VaultID      string
	Owner        string
	State        string
	CreatedAt    time.Time
	DeletedAt    time.Time
	StorageBytes int64
	Pending      bool
}

type ObjectInfo struct {
	ObjectID             string
	BodySHA256           [32]byte
	Size                 int
	State                string
	UpdatedAt            time.Time
	Version              int
	RotationPending      bool
	RotationPendingSince time.Time
}

type ObjectVersionInfo struct {
	Version    uint64
	BodySHA256 [32]byte
	Size       int
	Operation  string
	Author     string
	CreatedAt  time.Time
}

type CollaboratorInfo struct {
	AccountID   string
	DisplayName string
	AddedAt     time.Time
}

type AuditEntryInfo struct {
	AuditSeq         int64
	Type             string
	At               time.Time
	PolicyGeneration *uint32
	HeaderSHA256     *[32]byte
	AccountID        *string
	DisplayName      *string
	RestoreEpoch     *int64
}

type Store struct {
	mu               sync.RWMutex
	vaults           map[string]*vaultRecord
	compartments     map[string]*compartmentRecord
	objects          map[string]*Object
	versions         map[string][]Object
	idempotency      map[string]idempotencyRecord
	relationships    map[string]*relationshipRecord
	audits           map[string][]AuditEntryInfo
	changeEntries    map[string][]ChangeEntry
	securityEvents   *SecurityEventLog
	recoveryReadOnly bool
	recoveryReason   string
	failStorage      bool
	now              func() time.Time
	authorization    *authz.Store
}

func NewStore() *Store {
	return &Store{
		vaults:         map[string]*vaultRecord{},
		compartments:   map[string]*compartmentRecord{},
		objects:        map[string]*Object{},
		versions:       map[string][]Object{},
		idempotency:    map[string]idempotencyRecord{},
		relationships:  map[string]*relationshipRecord{},
		audits:         map[string][]AuditEntryInfo{},
		changeEntries:  map[string][]ChangeEntry{},
		securityEvents: NewSecurityEventLog(),
		now:            time.Now,
	}
}

func (s *Store) SetNow(now func() time.Time) {
	s.now = now
	if s.securityEvents != nil {
		s.securityEvents.now = now
	}
}

func (s *Store) SetAuthorization(policy *authz.Store) { s.authorization = policy }

func (s *Store) LookupAccountContext(ctx context.Context, account, handle string) (string, string, error) {
	if err := ctx.Err(); err != nil {
		return "", "", err
	}
	if account == "" {
		return "", "", ErrUnauthorized
	}
	if s.authorization == nil {
		return "", "", ErrStorage
	}
	id, displayName, ok := s.authorization.LookupAccount(handle)
	if !ok {
		return "", "", ErrNotFound
	}
	return id, displayName, nil
}

func (s *Store) BeginRestore(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.recoveryReadOnly = true
	s.recoveryReason = "restoring database and replaying audit"
	return nil
}

func (s *Store) CompleteRestore(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failStorage {
		return ErrStorage
	}
	for key, entries := range s.audits {
		last := int64(0)
		for _, entry := range entries {
			if entry.AuditSeq != last+1 {
				s.recoveryReason = "audit stream is incomplete for " + key
				return ErrStorage
			}
			last = entry.AuditSeq
		}
	}
	s.recoveryReadOnly = false
	s.recoveryReason = ""
	return nil
}

func (s *Store) RecoveryStatus() (bool, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.recoveryReadOnly, s.recoveryReason
}

func (s *Store) guardRecoveryWrite(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.recoveryReadOnly {
		return ErrRestoreReadOnly
	}
	return nil
}

func (s *Store) SecurityEvents() *SecurityEventLog {
	return s.securityEvents
}

func (s *Store) PruneSecurityEvents(ctx context.Context, olderThan time.Time) error {
	if s.securityEvents == nil {
		return nil
	}
	return s.securityEvents.Prune(ctx, olderThan)
}

func (s *Store) recordDeniedAction(account, vaultID, objectID, action string) {
	if s.securityEvents == nil {
		return
	}
	_ = s.securityEvents.Append(context.Background(), SecurityEvent{
		Type: SecurityEventDeniedAction, AccountID: account,
		VaultID: vaultID, ObjectID: objectID, Action: action,
		Outcome: "denied",
	})
}

func objectAuthorizationCheck(account, vaultID, objectID string, write bool) (authz.Check, error) {
	target := authz.Target{Kind: authz.Vault, VaultID: vaultID, ObjectKind: authz.Root}
	permission := authz.PermissionRootRead
	if write {
		permission = authz.PermissionRootCommit
	}
	if strings.HasPrefix(objectID, "compartment.") {
		parts := strings.SplitN(objectID, ".", 3)
		if len(parts) < 2 {
			return authz.Check{}, ErrNotFound
		}
		target = authz.Target{Kind: authz.Compartment, VaultID: vaultID, CompartmentID: parts[1], ObjectKind: authz.Compartment}
		permission = authz.PermissionRecordReadLatest
		if write {
			permission = authz.PermissionRecordHistory
		}
	} else if strings.HasPrefix(objectID, "item.") {
		parts := strings.SplitN(objectID, ".", 3)
		if len(parts) < 3 {
			return authz.Check{}, ErrNotFound
		}
		target = authz.Target{Kind: authz.Compartment, VaultID: vaultID, CompartmentID: parts[1], ObjectKind: authz.ObjectKind("item")}
		permission = authz.PermissionRecordReadLatest
		if write {
			permission = authz.PermissionRecordAppend
		}
	}
	return authz.Check{AccountID: account, Target: target, Permission: permission}, nil
}

func authorizationError(decision authz.Decision) error {
	switch decision.Status {
	case authz.StatusAllow:
		return nil
	case authz.StatusUnauthorized:
		return ErrUnauthorized
	case authz.StatusForbidden:
		return ErrForbidden
	case authz.StatusUnavailable:
		return ErrStorage
	default:
		return ErrNotFound
	}
}

func holdObjectAuthorization(policy *authz.Store, account, vaultID string, entries []CommitEntry, write bool) (func(), error) {
	if policy == nil {
		return func() {}, nil
	}
	checks := make([]authz.Check, 0, len(entries))
	for _, entry := range entries {
		check, err := objectAuthorizationCheck(account, vaultID, entry.ObjectID, write)
		if err != nil {
			return nil, err
		}
		checks = append(checks, check)
	}
	return holdAuthorizationChecks(policy, checks)
}

func (s *Store) holdRelationshipAuthorization(account, vaultID, compartmentID string) (func(), error) {
	if s.authorization == nil {
		return func() {}, nil
	}
	check := authz.Check{
		AccountID:  account,
		Target:     authz.Target{Kind: authz.Compartment, VaultID: vaultID, CompartmentID: compartmentID},
		Permission: authz.PermissionRelationshipManage,
	}
	return holdAuthorizationChecks(s.authorization, []authz.Check{check})
}

func holdHistoryAuthorization(policy *authz.Store, account, vaultID, objectID string) (func(), error) {
	if policy == nil {
		return func() {}, nil
	}
	check, err := objectAuthorizationCheck(account, vaultID, objectID, false)
	if err != nil {
		return nil, err
	}
	if check.Target.Kind == authz.Vault {
		check.Permission = authz.PermissionVaultHistory
	} else {
		check.Permission = authz.PermissionRecordHistory
	}
	return holdAuthorizationChecks(policy, []authz.Check{check})
}

func holdAuthorizationChecks(policy *authz.Store, checks []authz.Check) (func(), error) {
	decision, release := policy.AuthorizeAndHold(checks)
	if err := authorizationError(decision); err != nil {
		return nil, err
	}
	return release, nil
}

func (s *Store) FailStorage() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStorage = true
}

func (s *Store) ResumeStorage() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.failStorage = false
}

func (s *Store) CreateVault(vaultID, owner string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.vaults[vaultID] = &vaultRecord{Owner: owner, State: "active", Quota: 5 << 30}
}

func (s *Store) CreateCompartment(vaultID, compartmentID string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.compartments[vaultID+"/"+compartmentID] = &compartmentRecord{RestoreEpoch: 1, PolicyGeneration: 1}
}

func (s *Store) SetQuota(owner string, bytes int64) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, vault := range s.vaults {
		if vault.Owner == owner {
			vault.Quota = bytes
		}
	}
}

func objectKey(vaultID, objectID string) string { return vaultID + "/" + objectID }

func relationshipKey(vaultID, compartmentID, accountID string) string {
	return vaultID + "/" + compartmentID + "/" + accountID
}

func requestHash(account, vaultID, objectID string, body []byte, expected uint64, create bool) [32]byte {
	return sha256Sum(enc.Enc([]byte("put"), []byte(account), []byte(vaultID), []byte(objectID), body,
		enc.U64(expected), []byte(fmt.Sprint(create))))
}

func sha256Sum(data []byte) [32]byte {
	sum := sha256.Sum256(data)
	return sum
}

func (s *Store) PutObject(account, idempotencyKey, vaultID, objectID string, body []byte, expected uint64, create bool) (WriteResult, error) {
	if err := s.guardRecoveryWrite(context.Background()); err != nil {
		return WriteResult{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.failStorage {
		return WriteResult{}, ErrStorage
	}
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, []CommitEntry{{ObjectID: objectID}}, true)
	if err != nil {
		s.recordDeniedAction(account, vaultID, objectID, "put")
		return WriteResult{}, err
	}
	defer release()
	vault, ok := s.vaults[vaultID]
	if !ok || (vault.Owner != account && (s.authorization == nil || !strings.HasPrefix(objectID, "item."))) || (vault.State != "active" && vault.State != "pending") {
		return WriteResult{}, ErrNotFound
	}
	hash := requestHash(account, vaultID, objectID, body, expected, create)
	idKey := account + "/" + idempotencyKey
	if previous, exists := s.idempotency[idKey]; exists {
		if s.now().Before(previous.expires) {
			if previous.commit || previous.requestHash != hash {
				return WriteResult{}, ErrIdempotencyMismatch
			}
			if err := validateObject(vaultID, objectID, body); err != nil {
				return WriteResult{}, err
			}
			return previous.result, nil
		}
		delete(s.idempotency, idKey)
	}
	result, err := s.putObjectLocked(account, vaultID, objectID, body, expected, create, vault)
	if err != nil {
		return WriteResult{}, err
	}
	s.idempotency[idKey] = idempotencyRecord{
		requestHash: hash, result: result, expires: s.now().Add(7 * 24 * time.Hour),
	}
	if s.securityEvents != nil {
		_ = s.securityEvents.Append(context.Background(), SecurityEvent{
			Type: SecurityEventAcceptedWrite, AccountID: account, VaultID: vaultID,
			ObjectID: objectID, Action: "put", Outcome: "accepted", Version: result.Version,
			BodySHA256: hex.EncodeToString(result.BodySHA256[:]),
		})
	}
	return result, nil
}

func (s *Store) checkRotationOverdueLocked(account, vaultID, objectID string, vault *vaultRecord) error {
	if !strings.HasPrefix(objectID, "item.") || account == vault.Owner {
		return nil
	}
	parts := strings.SplitN(objectID, ".", 3)
	if len(parts) != 3 {
		return nil
	}
	compartment := s.compartments[vaultID+"/"+parts[1]]
	if compartment != nil && compartment.RotationPending && rotationOverdue(s.now(), compartment.RotationPendingSince) {
		return ErrRotationOverdue
	}
	return nil
}

func (s *Store) putObjectLocked(account, vaultID, objectID string, body []byte, expected uint64, create bool, vault *vaultRecord) (WriteResult, error) {
	if err := validateObject(vaultID, objectID, body); err != nil {
		return WriteResult{}, err
	}
	if strings.HasPrefix(objectID, "item.") {
		parts := strings.SplitN(objectID, ".", 3)
		if err := s.checkRotationOverdueLocked(account, vaultID, objectID, vault); err != nil {
			return WriteResult{}, err
		}
		headerObject, hasHeader := s.objects[objectKey(vaultID, "compartment."+parts[1])]
		var headerBody []byte
		if hasHeader {
			headerBody = headerObject.Body
		}
		if err := validateItemSigner(vaultID, objectID, body, headerBody, vault.Owner == account); err != nil {
			return WriteResult{}, err
		}
	}
	key := objectKey(vaultID, objectID)
	current, exists := s.objects[key]
	if create {
		if exists {
			return WriteResult{}, &VersionConflictError{CurrentVersion: current.Version}
		}
		expected = 0
	} else {
		if !exists {
			return WriteResult{}, ErrNotFound
		}
		if current.Version != expected {
			return WriteResult{}, &VersionConflictError{CurrentVersion: current.Version}
		}
	}
	if create && strings.HasPrefix(objectID, "item.") {
		parts := strings.SplitN(objectID, ".", 3)
		if len(parts) == 3 {
			prefix := objectKey(vaultID, "item."+parts[1]+".")
			count := 0
			for id := range s.objects {
				if strings.HasPrefix(id, prefix) {
					count++
				}
			}
			if count >= 10000 {
				return WriteResult{}, ErrLimitReached
			}
		}
	}
	if strings.HasPrefix(objectID, "item.") {
		var stored []byte
		if exists {
			stored = current.Body
		}
		if err := validateItemWriteExtension(objectID, body, stored); err != nil {
			return WriteResult{}, err
		}
	}
	if objectID == "root" && exists {
		if len(vault.PendingReplacement) != 0 {
			return WriteResult{}, ErrReplacementPending
		}
		if err := validateRootWriteExtension(vaultID, body, current.Body); err != nil {
			if errors.Is(err, ErrOwnerReplacementUnavailable) {
				if len(vault.PendingReplacement) != 0 {
					return WriteResult{}, ErrReplacementPending
				}
				canonical, canonicalErr := canonicalPendingReplacement(body)
				if canonicalErr != nil {
					return WriteResult{}, ErrInvalidObject
				}
				pendingUntil := s.now().Add(24 * time.Hour)
				vault.PendingReplacement = bytes.Clone(canonical)
				vault.PendingUntil = pendingUntil
				pendingHash := sha256.Sum256(canonical)
				if s.securityEvents != nil {
					_ = s.securityEvents.Append(context.Background(), SecurityEvent{
						Type: SecurityEventKey, AccountID: account, VaultID: vaultID,
						Action: "owner_replacement_hold", Outcome: "accepted",
					})
				}
				return WriteResult{}, &OwnerReplacementPendingError{
					PendingSHA256: fmt.Sprintf("%x", pendingHash),
					PendingUntil:  pendingUntil,
				}
			}
			return WriteResult{}, err
		}
	}
	if strings.HasPrefix(objectID, "compartment.") && exists {
		stored, err := recordchain.ParseHeader(current.Body)
		if err != nil {
			return WriteResult{}, fmt.Errorf("%w: invalid stored header", ErrStorage)
		}
		next, err := recordchain.ParseHeader(body)
		if err != nil {
			return WriteResult{}, fmt.Errorf("%w: %v", ErrInvalidObject, err)
		}
		parts := strings.SplitN(objectID, ".", 2)
		if len(parts) == 2 {
			if compartment := s.compartments[vaultID+"/"+parts[1]]; compartment != nil &&
				len(next.Audit) != 0 && next.Audit[len(next.Audit)-1].Type == recordchain.PrivateEventCheckpoint {
				if compartment.ResealRemaining != 0 {
					return WriteResult{}, ErrResealIncomplete
				}
			}
		}
		if next.PolicyGeneration > stored.PolicyGeneration {
			return WriteResult{}, ErrUseCommit
		}
		if next.PolicyGeneration < stored.PolicyGeneration {
			return WriteResult{}, ErrInvalidTransition
		}
	}
	size := int64(len(body))
	if vault.StorageBytes+size > vault.Quota {
		return WriteResult{}, ErrQuotaExceeded
	}
	version := uint64(1)
	if exists {
		version = current.Version + 1
	}
	stored := Object{
		Body: bytes.Clone(body), BodySHA256: sha256Sum(body),
		Size: len(body), Version: version, CreatedAt: s.now(), Operation: "put",
	}
	s.objects[key] = &stored
	s.versions[key] = append(s.versions[key], stored)
	vault.StorageBytes += size
	if strings.HasPrefix(objectID, "item.") {
		if event, err := recordchain.ParseItemEvent(body); err == nil && event.Kind == recordchain.KindRekey {
			parts := strings.SplitN(objectID, ".", 3)
			if len(parts) == 3 {
				if compartment := s.compartments[vaultID+"/"+parts[1]]; compartment != nil && compartment.ResealRemaining != 0 {
					compartment.ResealRemaining--
				}
			}
		}
	}
	pending := false
	if strings.HasPrefix(objectID, "item.") {
		parts := strings.SplitN(objectID, ".", 3)
		if len(parts) == 3 {
			if compartment := s.compartments[vaultID+"/"+parts[1]]; compartment != nil {
				pending = compartment.RotationPending
			}
		}
	} else if strings.HasPrefix(objectID, "compartment.") {
		compartmentID := strings.TrimPrefix(objectID, "compartment.")
		if compartment := s.compartments[vaultID+"/"+compartmentID]; compartment != nil {
			pending = compartment.RotationPending
		}
	}
	if strings.HasPrefix(objectID, "item.") {
		parts := strings.SplitN(objectID, ".", 3)
		if len(parts) == 3 {
			compartment := s.compartments[objectKey(vaultID, parts[1])]
			if compartment != nil {
				compartment.ChangeSeq++
				event, err := recordchain.ParseItemEvent(body)
				kind := "put"
				eventHash := ""
				if err == nil {
					hash := event.Hash()
					eventHash = hex.EncodeToString(hash[:])
					if event.Kind == recordchain.KindTombstone {
						kind = "tombstone"
					} else if event.Kind == recordchain.KindRekey {
						kind = "rekey"
					}
				}
				_ = eventHash
				s.changeEntries[vaultID+"/"+parts[1]] = append(s.changeEntries[vaultID+"/"+parts[1]], ChangeEntry{
					ChangeSeq: int64(compartment.ChangeSeq), ObjectID: objectID, Version: int(version), Kind: kind,
					EventHash: eventHash, Size: len(body),
				})
			}
		}
	}
	return WriteResult{Version: version, BodySHA256: stored.BodySHA256, RotationPending: pending}, nil
}

func (s *Store) validateCommitPreconditionsLocked(vaultID string, entries []CommitEntry) error {
	for _, entry := range entries {
		if entry.ReviewedAuditSeq != nil {
			if !strings.HasPrefix(entry.ObjectID, "compartment.") {
				return ErrInvalidObject
			}
			parts := strings.SplitN(entry.ObjectID, ".", 2)
			if len(parts) != 2 {
				return ErrInvalidObject
			}
			compartment, ok := s.compartments[objectKey(vaultID, parts[1])]
			if !ok {
				return ErrNotFound
			}
			if !compartment.RestoreFence {
				return ErrInvalidTransition
			}
			audits := s.audits[vaultID+"/"+parts[1]]
			lastAudit := int64(0)
			for _, audit := range audits {
				if audit.AuditSeq > lastAudit {
					lastAudit = audit.AuditSeq
				}
				if audit.Type == "relationship_removed" && uint64(audit.AuditSeq) > *entry.ReviewedAuditSeq {
					return ErrRestoreFence
				}
			}
			if *entry.ReviewedAuditSeq > uint64(lastAudit) {
				return ErrInvalidTransition
			}
			continue
		}
		if entry.Operation == CommitDelete || !strings.HasPrefix(entry.ObjectID, "compartment.") {
			continue
		}
		if err := validateObject(vaultID, entry.ObjectID, entry.Body); err != nil {
			return err
		}
		next, err := recordchain.ParseHeader(entry.Body)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidObject, err)
		}
		key := objectKey(vaultID, entry.ObjectID)
		current, exists := s.objects[key]
		if !exists {
			if err := validateObject(vaultID, entry.ObjectID, entry.Body); err != nil {
				return err
			}
			return ErrNotFound
		}
		storedHeader, err := recordchain.ParseHeader(current.Body)
		if err != nil {
			return fmt.Errorf("%w: invalid stored header", ErrStorage)
		}
		parts := strings.SplitN(entry.ObjectID, ".", 2)
		if len(parts) != 2 {
			return ErrInvalidObject
		}
		compartment, ok := s.compartments[objectKey(vaultID, parts[1])]
		if !ok {
			return ErrNotFound
		}
		if len(next.Audit) != 0 && next.Audit[len(next.Audit)-1].Type == recordchain.PrivateEventCheckpoint {
			if compartment.ResealRemaining != 0 {
				return ErrResealIncomplete
			}
		}
		if next.PolicyGeneration < storedHeader.PolicyGeneration {
			return ErrInvalidTransition
		}
		if next.PolicyGeneration > storedHeader.PolicyGeneration {
			if entry.ExpectedChangeSeq == nil || entry.ExpectedEpoch == nil {
				return ErrPreconditionMissing
			}
			if compartment.RestoreFence {
				return ErrRestoreFence
			}
			if *entry.ExpectedEpoch != compartment.RestoreEpoch {
				return &EpochChangedError{CurrentEpoch: compartment.RestoreEpoch}
			}
			if *entry.ExpectedChangeSeq != compartment.ChangeSeq {
				return &VersionConflictError{CurrentVersion: compartment.ChangeSeq}
			}
		}
	}
	return nil
}

func (s *Store) deleteObjectLocked(vaultID, objectID string, expected uint64, vault *vaultRecord) (WriteResult, error) {
	if !strings.HasPrefix(objectID, "compartment.") {
		return WriteResult{}, ErrInvalidObject
	}
	key := objectKey(vaultID, objectID)
	current, exists := s.objects[key]
	if !exists || current.Deleted {
		return WriteResult{}, ErrNotFound
	}
	if current.Version != expected {
		return WriteResult{}, &VersionConflictError{CurrentVersion: current.Version}
	}
	version := current.Version + 1
	stored := Object{
		Deleted: true, Size: 0, Version: version, CreatedAt: s.now(), Operation: "delete",
	}
	s.objects[key] = &stored
	s.versions[key] = append(s.versions[key], stored)
	vault.StorageBytes -= int64(current.Size)
	if vault.StorageBytes < 0 {
		vault.StorageBytes = 0
	}
	return WriteResult{Version: version}, nil
}

func commitRequestHash(vaultID string, entries []CommitEntry) ([32]byte, error) {
	if len(entries) == 0 || len(entries) > 64 {
		return [32]byte{}, ErrInvalidObject
	}
	seen := make(map[string]struct{}, len(entries))
	var size int64
	rekeyCount := 0
	for _, entry := range entries {
		operation := entry.Operation
		if operation == "" {
			operation = CommitPut
		}
		if operation == CommitPut && entry.ObjectID != "root" && !strings.HasPrefix(entry.ObjectID, "item.") && !strings.HasPrefix(entry.ObjectID, "compartment.") {
			return [32]byte{}, ErrInvalidObject
		}
		if operation == CommitDelete && !strings.HasPrefix(entry.ObjectID, "compartment.") {
			return [32]byte{}, ErrInvalidObject
		}
		if operation != CommitPut && operation != CommitDelete {
			return [32]byte{}, ErrInvalidObject
		}
		if _, exists := seen[entry.ObjectID]; exists {
			return [32]byte{}, ErrInvalidObject
		}
		seen[entry.ObjectID] = struct{}{}
		if operation == CommitPut && strings.HasPrefix(entry.ObjectID, "item.") && len(entry.Body) != 0 {
			if event, err := recordchain.ParseItemEvent(entry.Body); err == nil && event.Kind == recordchain.KindRekey {
				rekeyCount++
				if rekeyCount > 63 {
					return [32]byte{}, ErrTooManyResealEntries
				}
			}
		}
		size += int64(len(entry.Body))
		if size > 32<<20 {
			return [32]byte{}, ErrTooLarge
		}
	}
	request, err := json.Marshal(struct {
		VaultID string
		Entries []CommitEntry
	}{VaultID: vaultID, Entries: entries})
	if err != nil {
		return [32]byte{}, fmt.Errorf("hosted: encode commit request: %w", err)
	}
	return sha256Sum(enc.Enc([]byte("commit"), request)), nil
}

func createVaultRequestHash(vaultID string, pending bool, entries []CommitEntry) ([32]byte, error) {
	if len(entries) < 1 || len(entries) > 64 || entries[0].ObjectID != "root" || entries[0].ExpectedVersion != 0 {
		return [32]byte{}, ErrInvalidObject
	}
	seen := map[string]bool{"root": true}
	for _, entry := range entries[1:] {
		if entry.Operation != "" && entry.Operation != CommitPut {
			return [32]byte{}, ErrInvalidObject
		}
		if entry.ExpectedVersion != 0 || !strings.HasPrefix(entry.ObjectID, "compartment.") || seen[entry.ObjectID] {
			return [32]byte{}, ErrInvalidObject
		}
		seen[entry.ObjectID] = true
	}
	commitHash, err := commitRequestHash(vaultID, entries)
	if err != nil {
		return [32]byte{}, err
	}
	flag := byte(0)
	if pending {
		flag = 1
	}
	return sha256Sum(enc.Enc([]byte("create-vault"), []byte(vaultID), []byte{flag}, commitHash[:])), nil
}

func (s *Store) CreateVaultAtomic(ctx context.Context, account, idempotencyKey, vaultID string, pending bool, entries []CommitEntry) ([]WriteResult, error) {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return nil, err
	}
	hash, err := createVaultRequestHash(vaultID, pending, entries)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.failStorage {
		return nil, ErrStorage
	}
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, entries, true)
	if err != nil {
		return nil, err
	}
	defer release()
	idKey := account + "/" + idempotencyKey
	if previous, exists := s.idempotency[idKey]; exists && s.now().Before(previous.expires) {
		if !previous.commit || previous.requestHash != hash {
			return nil, ErrIdempotencyMismatch
		}
		for _, entry := range entries {
			if err := validateObject(vaultID, entry.ObjectID, entry.Body); err != nil {
				return nil, err
			}
		}
		return slices.Clone(previous.results), nil
	}
	for _, entry := range entries {
		if err := validateObject(vaultID, entry.ObjectID, entry.Body); err != nil {
			return nil, err
		}
	}
	if _, exists := s.vaults[vaultID]; exists {
		return nil, ErrVersionConflict
	}
	key := objectKey(vaultID, "root")
	if _, exists := s.objects[key]; exists || len(s.versions[key]) != 0 {
		return nil, ErrStorage
	}
	state := "active"
	if pending {
		state = "pending"
	}
	vault := &vaultRecord{Owner: account, State: state, Quota: 5 << 30}
	if pending {
		vault.PendingVaultUntil = s.now().Add(72 * time.Hour)
	}
	staged := &Store{
		objects: map[string]*Object{}, versions: map[string][]Object{},
		compartments: map[string]*compartmentRecord{}, now: s.now,
	}
	results := make([]WriteResult, 0, len(entries))
	for _, entry := range entries {
		result, err := staged.putObjectLocked(account, vaultID, entry.ObjectID, entry.Body, 0, true, vault)
		if err != nil {
			return nil, err
		}
		results = append(results, result)
		if strings.HasPrefix(entry.ObjectID, "compartment.") {
			compartmentID := strings.TrimPrefix(entry.ObjectID, "compartment.")
			staged.compartments[vaultID+"/"+compartmentID] = &compartmentRecord{
				RestoreEpoch: 1, PolicyGeneration: 1,
			}
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	s.vaults[vaultID] = vault
	for _, entry := range entries {
		key := objectKey(vaultID, entry.ObjectID)
		s.objects[key] = staged.objects[key]
		s.versions[key] = staged.versions[key]
	}
	for key, compartment := range staged.compartments {
		s.compartments[key] = compartment
	}
	s.idempotency[idKey] = idempotencyRecord{
		requestHash: hash, commit: true, results: slices.Clone(results), expires: s.now().Add(7 * 24 * time.Hour),
	}
	if s.securityEvents != nil {
		for i, entry := range entries {
			_ = s.securityEvents.Append(context.Background(), SecurityEvent{
				Type: SecurityEventAcceptedWrite, AccountID: account, VaultID: vaultID,
				ObjectID: entry.ObjectID, Action: "commit", Outcome: "accepted",
				Version: results[i].Version, BodySHA256: hex.EncodeToString(results[i].BodySHA256[:]),
			})
		}
	}
	return results, nil
}

// CommitObjects stages put entries under the store lock and publishes them together.
func (s *Store) CommitObjects(ctx context.Context, account, idempotencyKey, vaultID string, entries []CommitEntry) ([]WriteResult, error) {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return nil, err
	}
	hash, err := commitRequestHash(vaultID, entries)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.failStorage {
		return nil, ErrStorage
	}
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != account || (vault.State != "active" && vault.State != "pending") {
		return nil, ErrNotFound
	}
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, entries, true)
	if err != nil {
		return nil, err
	}
	defer release()
	idKey := account + "/" + idempotencyKey
	if previous, exists := s.idempotency[idKey]; exists && s.now().Before(previous.expires) {
		if !previous.commit || previous.requestHash != hash {
			return nil, ErrIdempotencyMismatch
		}
		if err := s.validateCommitPreconditionsLocked(vaultID, entries); err != nil {
			return nil, err
		}
		for _, entry := range entries {
			if entry.Operation == "" || entry.Operation == CommitPut {
				if err := validateObject(vaultID, entry.ObjectID, entry.Body); err != nil {
					return nil, err
				}
			}
		}
		return slices.Clone(previous.results), nil
	}

	stagedVault := *vault
	staged := &Store{
		objects:       maps.Clone(s.objects),
		versions:      maps.Clone(s.versions),
		compartments:  maps.Clone(s.compartments),
		now:           s.now,
		changeEntries: maps.Clone(s.changeEntries),
	}
	for key, compartment := range staged.compartments {
		copy := *compartment
		staged.compartments[key] = &copy
	}
	if err := s.validateCommitPreconditionsLocked(vaultID, entries); err != nil {
		return nil, err
	}
	for _, entry := range entries {
		key := objectKey(vaultID, entry.ObjectID)
		staged.versions[key] = slices.Clone(staged.versions[key])
	}
	results := make([]WriteResult, 0, len(entries))
	for _, entry := range entries {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		var result WriteResult
		var err error
		if entry.Operation == CommitDelete {
			result, err = staged.deleteObjectLocked(vaultID, entry.ObjectID, entry.ExpectedVersion, &stagedVault)
		} else {
			result, err = staged.putObjectLocked(account, vaultID, entry.ObjectID, entry.Body, entry.ExpectedVersion, entry.ExpectedVersion == 0, &stagedVault)
		}
		if err != nil {
			var pending *OwnerReplacementPendingError
			if errors.As(err, &pending) {
				live := s.vaults[vaultID]
				canonical, canonicalErr := canonicalPendingReplacement(entry.Body)
				if canonicalErr != nil {
					return nil, ErrInvalidObject
				}
				pendingUntil := s.now().Add(24 * time.Hour)
				live.PendingReplacement = bytes.Clone(canonical)
				live.PendingUntil = pendingUntil
				pendingHash := sha256.Sum256(canonical)
				if s.securityEvents != nil {
					_ = s.securityEvents.Append(context.Background(), SecurityEvent{
						Type: SecurityEventKey, AccountID: account, VaultID: vaultID,
						Action: "owner_replacement_hold", Outcome: "accepted",
					})
				}
				return nil, &OwnerReplacementPendingError{
					PendingSHA256: fmt.Sprintf("%x", pendingHash),
					PendingUntil:  pendingUntil,
				}
			}
			return nil, err
		}
		results = append(results, result)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for _, entry := range entries {
		if entry.ReviewedAuditSeq != nil {
			parts := strings.SplitN(entry.ObjectID, ".", 2)
			compartment := staged.compartments[objectKey(vaultID, parts[1])]
			compartment.RestoreFence = false
			continue
		}
		if entry.Operation == CommitPut && strings.HasPrefix(entry.ObjectID, "compartment.") {
			header, err := recordchain.ParseHeader(entry.Body)
			if err == nil {
				parts := strings.SplitN(entry.ObjectID, ".", 2)
				compartment := staged.compartments[objectKey(vaultID, parts[1])]
				compartment.PolicyGeneration = header.PolicyGeneration
				compartment.RotationPending = false
				compartment.RotationPendingSince = time.Time{}
				if len(header.Audit) != 0 && header.Audit[len(header.Audit)-1].Type == recordchain.PrivateEventCheckpoint {
					compartment.ResealRemaining = 0
				}
				remaining := uint32(0)
				prefix := objectKey(vaultID, "item."+parts[1]+".")
				for key, object := range staged.objects {
					if !strings.HasPrefix(key, prefix) || object.Deleted {
						continue
					}
					event, err := recordchain.ParseItemEvent(object.Body)
					if err == nil && event.PolicyGeneration < header.PolicyGeneration {
						remaining++
					}
				}
				compartment.ResealRemaining = remaining
			}
		}
	}
	s.objects = staged.objects
	s.versions = staged.versions
	s.compartments = staged.compartments
	s.changeEntries = staged.changeEntries
	vault.StorageBytes = stagedVault.StorageBytes
	s.idempotency[idKey] = idempotencyRecord{
		requestHash: hash, commit: true, results: slices.Clone(results), expires: s.now().Add(7 * 24 * time.Hour),
	}
	if s.securityEvents != nil {
		for i, entry := range entries {
			_ = s.securityEvents.Append(context.Background(), SecurityEvent{
				Type: SecurityEventAcceptedWrite, AccountID: account, VaultID: vaultID,
				ObjectID: entry.ObjectID, Action: "create", Outcome: "accepted",
				Version: results[i].Version, BodySHA256: hex.EncodeToString(results[i].BodySHA256[:]),
			})
		}
	}
	return results, nil
}

func headerPrivateEvents(header *recordchain.Header) []recordchain.PrivateEvent {
	events := make([]recordchain.PrivateEvent, len(header.Audit))
	for i, event := range header.Audit {
		events[i] = recordchain.PrivateEvent{
			Type: event.Type, PolicyGeneration: event.PolicyGeneration, Payload: event.Payload,
		}
	}
	return events
}

func validateItemSigner(vaultID, objectID string, body, headerBody []byte, actorIsOwner bool) error {
	event, err := recordchain.ParseItemEvent(body)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidObject, err)
	}
	if actorIsOwner {
		return nil
	}
	if len(headerBody) == 0 {
		return ErrUnauthorizedSigner
	}
	header, err := recordchain.ParseHeader(headerBody)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSlotMismatch, err)
	}
	var vault enc.VaultID
	copy(vault[:], header.VaultID)
	var compartment enc.CompartmentID
	copy(compartment[:], header.CompartmentID)
	slots, err := recordchain.FoldSlotKeys(vault, compartment, headerPrivateEvents(header), header.Slots, header.RetiredSlots)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrSlotMismatch, err)
	}
	authority := &recordchain.ItemAuthority{
		VaultID: vault, CompartmentID: compartment,
		Generation: header.PolicyGeneration, OwnerEpoch: header.OwnerEpoch,
		Slots: slots,
	}
	if err := authority.VerifyEvent(event); err != nil {
		return fmt.Errorf("%w: %v", ErrUnauthorizedSigner, err)
	}
	return nil
}

func validateHeaderLimits(header *recordchain.Header) error {
	if len(header.Audit) > 256 {
		return ErrChainTooLong
	}
	return nil
}

func validateItemWriteExtension(objectID string, nextBody, storedBody []byte) error {
	next, err := recordchain.ParseItemEvent(nextBody)
	if err != nil {
		return ErrInvalidObject
	}
	if err := next.CheckBody(); err != nil {
		return ErrBodyHashMismatch
	}
	if storedBody == nil {
		if next.Seq != 1 || !bytes.Equal(next.Prev, make([]byte, recordchain.HashSize)) {
			return ErrChainNotExtension
		}
		return nil
	}
	stored, err := recordchain.ParseItemEvent(storedBody)
	if err != nil {
		return ErrInvalidObject
	}
	head := stored.Head()
	if next.Seq != head.Seq+1 || !bytes.Equal(next.Prev, head.Hash[:]) {
		return ErrChainNotExtension
	}
	return nil
}

func validateObject(vaultID, objectID string, body []byte) error {
	if int64(len(body)) > ObjectBodyLimit(objectID) {
		return ErrTooLarge
	}
	switch {
	case objectID == "root":
		return validateRootMetadata(vaultID, body)
	case len(objectID) > len("compartment.") && objectID[:len("compartment.")] == "compartment.":
		header, err := recordchain.ParseHeader(body)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidObject, err)
		}
		if err := validateHeaderLimits(header); err != nil {
			return err
		}
		if hex.EncodeToString(header.VaultID) != vaultID {
			return ErrVaultIDMismatch
		}
		want := "compartment." + recordchain.FormatUUID(header.CompartmentID)
		if objectID != want {
			return fmt.Errorf("%w: header compartment mismatch", ErrInvalidObject)
		}
		var vaultIDBytes enc.VaultID
		copy(vaultIDBytes[:], header.VaultID)
		var compartmentID enc.CompartmentID
		copy(compartmentID[:], header.CompartmentID)
		if _, err := recordchain.FoldSlotKeys(vaultIDBytes, compartmentID, headerPrivateEvents(header), header.Slots, header.RetiredSlots); err != nil {
			return fmt.Errorf("%w: %v", ErrSlotMismatch, err)
		}
		return nil
	case len(objectID) > len("item.") && objectID[:len("item.")] == "item.":
		event, err := recordchain.ParseItemEvent(body)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidObject, err)
		}
		if hex.EncodeToString(event.VaultID) != vaultID {
			return ErrVaultIDMismatch
		}
		if err := event.CheckBody(); err != nil {
			return ErrBodyHashMismatch
		}
		if event.ObjectID() != objectID {
			return fmt.Errorf("%w: item id mismatch", ErrInvalidObject)
		}
		return nil
	default:
		return fmt.Errorf("%w: unknown object kind", ErrInvalidObject)
	}
}

func validateRootMetadata(vaultID string, body []byte) error {
	id, err := recordchain.ParseRootPublicFields(body)
	if errors.Is(err, recordchain.ErrUnsupportedRootVersion) {
		return ErrUnsupportedVersion
	}
	if err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidObject, err)
	}
	if hex.EncodeToString(id[:]) != vaultID {
		return ErrVaultIDMismatch
	}
	root, err := readRootPublicFields(body)
	if err != nil {
		return fmt.Errorf("%w: read root: %v", ErrInvalidObject, err)
	}
	contentHash := sha256.Sum256(enc.Enc(root.Content.Nonce, root.Content.Ciphertext))
	report, err := recordchain.Verify(id, root.Audit, recordchain.VerifyOptions{
		OwnerSigPublic: root.Owner.SigPublic,
		ContentSHA256:  contentHash,
	})
	if errors.Is(err, recordchain.ErrBadSignature) {
		return fmt.Errorf("%w: root audit signature", ErrUnauthorizedSigner)
	}
	if errors.Is(err, recordchain.ErrContentMismatch) {
		return fmt.Errorf("%w: root content", ErrBodyHashMismatch)
	}
	if err != nil {
		return fmt.Errorf("%w: root verification: %v", ErrInvalidObject, err)
	}
	if report.Threshold != root.Recovery.Threshold || report.Total != root.Recovery.Total ||
		report.ShareSet != root.Recovery.ShareSet {
		return fmt.Errorf("%w: root recovery policy differs from audit", ErrInvalidObject)
	}
	for i := len(root.Audit) - 1; i >= 0; i-- {
		if root.Audit[i].Type != recordchain.EventOwnerReplaced {
			continue
		}
		fields, err := enc.Dec(root.Audit[i].Payload)
		if err != nil || len(fields) != 3 || !bytes.Equal(fields[1], root.Owner.KEMPublic) {
			return fmt.Errorf("%w: root owner key differs from audit", ErrInvalidObject)
		}
		break
	}
	return nil
}

type rootPublicFields struct {
	Owner    recordchain.RootOwner
	Recovery recordchain.RootRecovery
	Content  recordchain.Content
	Audit    []recordchain.Event
}

func readRootPublicFields(body []byte) (rootPublicFields, error) {
	var fields map[string]json.RawMessage
	var root rootPublicFields
	if err := json.Unmarshal(body, &fields); err != nil {
		return root, err
	}
	if err := json.Unmarshal(fields["owner"], &root.Owner); err != nil {
		return root, err
	}
	if err := json.Unmarshal(fields["recovery"], &root.Recovery); err != nil {
		return root, err
	}
	if err := json.Unmarshal(fields["content"], &root.Content); err != nil {
		return root, err
	}
	if err := json.Unmarshal(fields["audit"], &root.Audit); err != nil {
		return root, err
	}
	return root, nil
}

func validateRootWriteExtension(vaultID string, nextBody, storedBody []byte) error {
	if err := validateRootMetadata(vaultID, storedBody); err != nil {
		return fmt.Errorf("%w: stored root is invalid: %v", ErrStorage, err)
	}
	stored, err := readRootPublicFields(storedBody)
	if err != nil {
		return fmt.Errorf("%w: read stored root: %v", ErrStorage, err)
	}
	next, err := readRootPublicFields(nextBody)
	if err != nil {
		return fmt.Errorf("%w: read root: %v", ErrInvalidObject, err)
	}
	if len(next.Audit) < len(stored.Audit) {
		return ErrChainNotExtension
	}
	idBytes, err := hex.DecodeString(vaultID)
	if err != nil || len(idBytes) != len(enc.VaultID{}) {
		return ErrVaultIDMismatch
	}
	var id enc.VaultID
	copy(id[:], idBytes)
	last := len(stored.Audit) - 1
	if stored.Audit[last].Hash(id) != next.Audit[last].Hash(id) {
		return ErrChainNotExtension
	}
	for _, event := range next.Audit[len(stored.Audit):] {
		if event.Type == recordchain.EventOwnerReplaced {
			return ErrOwnerReplacementUnavailable
		}
	}
	if !bytes.Equal(stored.Owner.SigPublic, next.Owner.SigPublic) ||
		!bytes.Equal(stored.Owner.KEMPublic, next.Owner.KEMPublic) {
		return fmt.Errorf("%w: owner keys changed without replacement", ErrInvalidObject)
	}
	return nil
}

func (s *Store) GetObject(account, vaultID, objectID string) (Object, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failStorage {
		return Object{}, ErrStorage
	}
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, []CommitEntry{{ObjectID: objectID}}, false)
	if err != nil {
		return Object{}, err
	}
	defer release()
	vault, ok := s.vaults[vaultID]
	if !ok || (vault.Owner != account && (s.authorization == nil || objectID == "root")) || (vault.State != "active" && vault.State != "pending") {
		return Object{}, ErrNotFound
	}
	current, ok := s.objects[objectKey(vaultID, objectID)]
	if !ok || current.Deleted {
		return Object{}, ErrNotFound
	}
	copyObject := *current
	copyObject.Body = bytes.Clone(current.Body)
	parts := strings.SplitN(objectID, ".", 3)
	compartmentID := ""
	if len(parts) >= 2 && (parts[0] == "item" || parts[0] == "compartment") {
		compartmentID = parts[1]
	}
	if compartment := s.compartments[vaultID+"/"+compartmentID]; compartmentID != "" && compartment != nil {
		copyObject.RotationPending = compartment.RotationPending
	}
	return copyObject, nil
}

func (s *Store) GetObjectContext(ctx context.Context, account, vaultID, objectID string) (Object, error) {
	return s.GetObject(account, vaultID, objectID)
}

func (s *Store) PutObjectContext(ctx context.Context, account, idempotencyKey, vaultID, objectID string, body []byte, expected uint64, create bool) (WriteResult, error) {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return WriteResult{}, err
	}
	return s.PutObject(account, idempotencyKey, vaultID, objectID, body, expected, create)
}

func (s *Store) CreateVaultContext(ctx context.Context, vaultID, owner string, pending bool) (VaultInfo, error) {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return VaultInfo{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, exists := s.vaults[vaultID]; exists {
		return VaultInfo{}, ErrVersionConflict
	}
	state := "active"
	if pending {
		state = "pending"
	}
	now := s.now()
	vault := &vaultRecord{Owner: owner, State: state, Quota: 5 << 30}
	if pending {
		vault.PendingVaultUntil = now.Add(72 * time.Hour)
	}
	s.vaults[vaultID] = vault
	return VaultInfo{VaultID: vaultID, Owner: owner, State: state, CreatedAt: now, Pending: pending}, nil
}

func (s *Store) ActivateVaultContext(ctx context.Context, vaultID, owner string) error {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != owner {
		return ErrNotFound
	}
	if vault.State != "pending" {
		return ErrVersionConflict
	}
	if !vault.PendingVaultUntil.After(s.now()) {
		delete(s.vaults, vaultID)
		delete(s.objects, objectKey(vaultID, "root"))
		delete(s.versions, objectKey(vaultID, "root"))
		return ErrNotFound
	}
	vault.State = "active"
	vault.PendingVaultUntil = time.Time{}
	return nil
}

func (s *Store) ListVaultsContext(ctx context.Context, account string) ([]VaultInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]VaultInfo, 0)
	for id, vault := range s.vaults {
		if vault.Owner != account {
			continue
		}
		if vault.State == "pending" && !vault.PendingVaultUntil.After(s.now()) {
			delete(s.vaults, id)
			continue
		}
		if vault.State == "deleted" && vault.PurgeAfter.Before(s.now()) {
			continue
		}
		out = append(out, VaultInfo{
			VaultID: id, Owner: vault.Owner, State: vault.State,
			CreatedAt: s.now(), DeletedAt: vault.DeletedAt,
			StorageBytes: vault.StorageBytes, Pending: vault.State == "pending",
		})
	}
	slices.SortFunc(out, func(a, b VaultInfo) int { return strings.Compare(a.VaultID, b.VaultID) })
	return out, nil
}

func (s *Store) GetVaultContext(ctx context.Context, account, vaultID string) (VaultInfo, []ObjectInfo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != account {
		return VaultInfo{}, nil, ErrNotFound
	}
	if vault.State == "pending" && !vault.PendingVaultUntil.After(s.now()) {
		delete(s.vaults, vaultID)
		return VaultInfo{}, nil, ErrNotFound
	}
	info := VaultInfo{
		VaultID: vaultID, Owner: vault.Owner, State: vault.State,
		DeletedAt: vault.DeletedAt, StorageBytes: vault.StorageBytes,
		Pending: vault.State == "pending",
	}
	objects := make([]ObjectInfo, 0)
	prefix := vaultID + "/"
	for key, object := range s.objects {
		if !strings.HasPrefix(key, prefix) || object.Deleted {
			continue
		}
		objectID := strings.TrimPrefix(key, prefix)
		rotationPending := false
		rotationPendingSince := time.Time{}
		parts := strings.SplitN(objectID, ".", 3)
		compartmentID := ""
		if len(parts) >= 2 && (parts[0] == "item" || parts[0] == "compartment") {
			compartmentID = parts[1]
		}
		if compartment := s.compartments[vaultID+"/"+compartmentID]; compartmentID != "" && compartment != nil {
			rotationPending = compartment.RotationPending
			rotationPendingSince = compartment.RotationPendingSince
		}
		objects = append(objects, ObjectInfo{
			ObjectID: objectID, BodySHA256: object.BodySHA256, Size: object.Size,
			State: "active", UpdatedAt: object.CreatedAt, Version: int(object.Version),
			RotationPending: rotationPending, RotationPendingSince: rotationPendingSince,
		})
	}
	slices.SortFunc(objects, func(a, b ObjectInfo) int { return strings.Compare(a.ObjectID, b.ObjectID) })
	return info, objects, nil
}

func (s *Store) ListObjectsContext(ctx context.Context, account, vaultID string) ([]ObjectInfo, error) {
	info, objects, err := s.GetVaultContext(ctx, account, vaultID)
	if err != nil {
		return nil, err
	}
	_ = info
	return objects, nil
}

func (s *Store) ListObjectVersionsContext(ctx context.Context, account, vaultID, objectID string, page, size int) ([]ObjectVersionInfo, int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failStorage {
		return nil, 0, ErrStorage
	}
	release, err := holdHistoryAuthorization(s.authorization, account, vaultID, objectID)
	if err != nil {
		return nil, 0, err
	}
	defer release()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != account || vault.State == "deleted" {
		return nil, 0, ErrNotFound
	}
	versions, ok := s.versions[objectKey(vaultID, objectID)]
	if !ok {
		return nil, 0, ErrNotFound
	}
	if page < 0 {
		page = 0
	}
	if size <= 0 {
		size = 20
	}
	if size > 1000 {
		size = 1000
	}
	total := len(versions)
	start := total
	if page <= total/size {
		start = min(page*size, total)
	}
	end := start + min(size, total-start)
	out := make([]ObjectVersionInfo, 0, end-start)
	for i := start; i < end; i++ {
		v := versions[total-1-i]
		operation := v.Operation
		if operation == "" {
			operation = "put"
		}
		out = append(out, ObjectVersionInfo{
			Version: v.Version, BodySHA256: v.BodySHA256, Size: v.Size,
			Operation: operation, Author: account, CreatedAt: v.CreatedAt,
		})
	}
	return out, int64(total), nil
}

func (s *Store) GetObjectVersionContext(ctx context.Context, account, vaultID, objectID string, version uint64) ([]byte, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.failStorage {
		return nil, ErrStorage
	}
	release, err := holdHistoryAuthorization(s.authorization, account, vaultID, objectID)
	if err != nil {
		return nil, err
	}
	defer release()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != account || vault.State == "deleted" {
		return nil, ErrNotFound
	}
	for _, v := range s.versions[objectKey(vaultID, objectID)] {
		if v.Version == version {
			return bytes.Clone(v.Body), nil
		}
	}
	return nil, ErrNotFound
}

func (s *Store) relationshipOwnerLocked(account, vaultID, compartmentID string) error {
	vault, ok := s.vaults[vaultID]
	if !ok || (vault.State != "active" && vault.State != "pending") {
		return ErrNotFound
	}
	if vault.Owner != account {
		return ErrForbidden
	}
	if _, ok := s.compartments[vaultID+"/"+compartmentID]; !ok {
		return ErrNotFound
	}
	return nil
}

func (s *Store) appendRelationshipAuditLocked(vaultID, compartmentID, auditType, accountID, displayName string) {
	key := vaultID + "/" + compartmentID
	entries := s.audits[key]
	account := accountID
	display := displayName
	entry := AuditEntryInfo{
		AuditSeq: int64(len(entries) + 1), Type: auditType, At: s.now(),
		AccountID: &account, DisplayName: &display,
	}
	s.audits[key] = append(entries, entry)
}

func (s *Store) ListCollaboratorsContext(ctx context.Context, account, vaultID, compartmentID string, page, size int) ([]CollaboratorInfo, int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if err := s.relationshipOwnerLocked(account, vaultID, compartmentID); err != nil {
		return nil, 0, err
	}
	release, err := s.holdRelationshipAuthorization(account, vaultID, compartmentID)
	if err != nil {
		return nil, 0, err
	}
	defer release()
	entries := make([]CollaboratorInfo, 0)
	prefix := relationshipKey(vaultID, compartmentID, "")
	for key, relationship := range s.relationships {
		if strings.HasPrefix(key, prefix) && relationship.Active {
			entries = append(entries, CollaboratorInfo{AccountID: relationship.AccountID, DisplayName: relationship.DisplayName, AddedAt: relationship.AddedAt})
		}
	}
	slices.SortFunc(entries, func(a, b CollaboratorInfo) int { return strings.Compare(a.AccountID, b.AccountID) })
	total := int64(len(entries))
	if page < 0 || size <= 0 || size > 1000 {
		return nil, 0, ErrInvalidObject
	}
	start := min(int64(page)*int64(size), total)
	end := min(start+int64(size), total)
	return slices.Clone(entries[int(start):int(end)]), total, nil
}

func (s *Store) AddCollaboratorContext(ctx context.Context, account, vaultID, compartmentID, collaboratorID string, stepUp bool) error {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !stepUp {
		return ErrStepUpRequired
	}
	if err := s.relationshipOwnerLocked(account, vaultID, compartmentID); err != nil {
		return err
	}
	release, err := s.holdRelationshipAuthorization(account, vaultID, compartmentID)
	if err != nil {
		s.recordDeniedAction(account, vaultID, compartmentID, "remove_relationship")
		return err
	}
	key := relationshipKey(vaultID, compartmentID, collaboratorID)
	if relationship, exists := s.relationships[key]; exists && relationship.Active {
		release()
		return nil
	}
	release()
	if s.authorization != nil {
		if err := s.authorization.AddCollaboratorManaged(compartmentID, collaboratorID, account, stepUp); err != nil {
			return ErrForbidden
		}
	}
	s.relationships[key] = &relationshipRecord{AccountID: collaboratorID, DisplayName: collaboratorID, AddedAt: s.now(), Active: true}
	s.appendRelationshipAuditLocked(vaultID, compartmentID, "relationship_added", collaboratorID, collaboratorID)
	return nil
}

func (s *Store) RemoveCollaboratorContext(ctx context.Context, account, vaultID, compartmentID, collaboratorID string, stepUp bool) error {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return err
	}
	if !stepUp {
		return ErrStepUpRequired
	}
	if err := s.relationshipOwnerLocked(account, vaultID, compartmentID); err != nil {
		return err
	}
	release, err := s.holdRelationshipAuthorization(account, vaultID, compartmentID)
	if err != nil {
		return err
	}
	key := relationshipKey(vaultID, compartmentID, collaboratorID)
	relationship, exists := s.relationships[key]
	if !exists || !relationship.Active {
		release()
		return ErrNotFound
	}
	release()
	if s.authorization != nil {
		if err := s.authorization.RemoveCollaboratorManaged(compartmentID, collaboratorID, account, stepUp); err != nil {
			return ErrForbidden
		}
	}
	relationship.Active = false
	compartment := s.compartmentFor(vaultID, compartmentID)
	compartment.RotationPending = true
	if compartment.RotationPendingSince.IsZero() {
		compartment.RotationPendingSince = s.now()
	}
	s.appendRelationshipAuditLocked(vaultID, compartmentID, "relationship_removed", collaboratorID, relationship.DisplayName)
	return nil
}

func (s *Store) compartmentFor(vaultID, compartmentID string) *compartmentRecord {
	return s.compartments[vaultID+"/"+compartmentID]
}

func (s *Store) ListChangesContext(ctx context.Context, account, vaultID, compartmentID string, after int64, size int, epoch *int64) (ChangePage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return ChangePage{}, err
	}
	if after < 0 || (epoch != nil && *epoch < 0) || (after != 0 && epoch == nil) {
		return ChangePage{}, ErrInvalidObject
	}
	if size <= 0 {
		size = 100
	}
	if size > 1000 {
		size = 1000
	}
	vault, ok := s.vaults[vaultID]
	if !ok || (vault.State != "active" && vault.State != "pending") {
		return ChangePage{}, ErrNotFound
	}
	compartment, ok := s.compartments[vaultID+"/"+compartmentID]
	if !ok {
		return ChangePage{}, ErrNotFound
	}
	header, ok := s.objects[objectKey(vaultID, "compartment."+compartmentID)]
	if ok && header.Deleted {
		return ChangePage{}, ErrNotFound
	}
	relationshipAllowed := account == vault.Owner
	if !relationshipAllowed {
		relationship, exists := s.relationships[relationshipKey(vaultID, compartmentID, account)]
		relationshipAllowed = exists && relationship.Active
	}
	if !relationshipAllowed {
		if s.authorization != nil {
			release, err := holdObjectAuthorization(s.authorization, account, vaultID, []CommitEntry{{ObjectID: "compartment." + compartmentID}}, false)
			if err != nil {
				return ChangePage{}, err
			}
			release()
		} else {
			return ChangePage{}, ErrNotFound
		}
	}
	if epoch != nil && *epoch != compartment.RestoreEpoch {
		return ChangePage{}, &EpochChangedError{CurrentEpoch: compartment.RestoreEpoch}
	}
	if after > int64(compartment.ChangeSeq) {
		return ChangePage{}, ErrInvalidObject
	}
	all := s.changeEntries[vaultID+"/"+compartmentID]
	filtered := make([]ChangeEntry, 0)
	for _, entry := range all {
		if entry.ChangeSeq > after {
			filtered = append(filtered, entry)
		}
	}
	hasMore := len(filtered) > size
	if hasMore {
		filtered = filtered[:size]
	}
	next := after
	if len(filtered) != 0 {
		next = filtered[len(filtered)-1].ChangeSeq
	}
	page := ChangePage{
		Entries: filtered, NextCursor: next, HeadChangeSeq: int64(compartment.ChangeSeq),
		RestoreEpoch: compartment.RestoreEpoch, HasMore: hasMore,
	}
	return page, nil
}

func (s *Store) RestoreContext(ctx context.Context, account, vaultID, compartmentID string) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if err := ctx.Err(); err != nil {
		return 0, err
	}
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != account {
		return 0, ErrNotFound
	}
	compartment, ok := s.compartments[vaultID+"/"+compartmentID]
	if !ok {
		return 0, ErrNotFound
	}
	compartment.RestoreEpoch++
	compartment.RestoreFence = true
	compartment.ChangeSeq = 0
	entries := s.audits[vaultID+"/"+compartmentID]
	epoch := compartment.RestoreEpoch
	entry := AuditEntryInfo{
		AuditSeq: int64(len(entries) + 1), Type: "restore", At: s.now(), RestoreEpoch: &epoch,
	}
	s.audits[vaultID+"/"+compartmentID] = append(entries, entry)
	s.changeEntries[vaultID+"/"+compartmentID] = nil
	return epoch, nil
}

func (s *Store) ListCompartmentAuditContext(ctx context.Context, account, vaultID, compartmentID string, after int64) ([]AuditEntryInfo, int64, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if err := ctx.Err(); err != nil {
		return nil, 0, err
	}
	if err := s.relationshipOwnerLocked(account, vaultID, compartmentID); err != nil {
		return nil, 0, err
	}
	release, err := s.holdRelationshipAuthorization(account, vaultID, compartmentID)
	if err != nil {
		return nil, 0, err
	}
	defer release()
	if after < 0 {
		return nil, 0, ErrInvalidObject
	}
	all := s.audits[vaultID+"/"+compartmentID]
	filtered := make([]AuditEntryInfo, 0)
	for _, entry := range all {
		if entry.AuditSeq > after {
			filtered = append(filtered, entry)
		}
	}
	next := after
	if len(filtered) != 0 {
		next = filtered[len(filtered)-1].AuditSeq
	}
	return slices.Clone(filtered), next, nil
}

func (s *Store) DeleteObjectContext(ctx context.Context, account, vaultID, objectID string) error {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != account {
		return ErrNotFound
	}
	object, ok := s.objects[objectKey(vaultID, objectID)]
	if !ok || !strings.HasPrefix(objectID, "compartment.") {
		return ErrInvalidObject
	}
	object.Deleted = true
	return nil
}

func (s *Store) SoftDeleteVault(ctx context.Context, vaultID, owner string) error {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return err
	}
	return s.SoftDeleteVaultLegacy(vaultID, owner)
}

func (s *Store) SoftDeleteVaultLegacy(vaultID, owner string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != owner {
		return ErrNotFound
	}
	vault.State = "deleted"
	vault.DeletedAt = s.now()
	vault.PurgeAfter = s.now().Add(30 * 24 * time.Hour)
	return nil
}

func (s *Store) RestoreVault(ctx context.Context, vaultID, owner string) error {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != owner || vault.State != "deleted" {
		return ErrNotFound
	}
	vault.State = "active"
	vault.DeletedAt, vault.PurgeAfter = time.Time{}, time.Time{}
	return nil
}

func (s *Store) Prune(ctx context.Context, owner, vaultID, objectID string, beforeVersion, retentionFloor uint64) error {
	if err := s.guardRecoveryWrite(ctx); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != owner || vault.State != "active" {
		return ErrNotFound
	}
	current, ok := s.objects[objectKey(vaultID, objectID)]
	if !ok {
		return ErrNotFound
	}
	if beforeVersion > current.Version {
		return ErrInvalidObject
	}
	if beforeVersion >= current.Version || beforeVersion <= retentionFloor {
		return ErrRetentionFloor
	}
	versions := s.versions[objectKey(vaultID, objectID)]
	kept := make([]Object, 0, len(versions))
	freed := int64(0)
	for _, version := range versions {
		if version.Version >= beforeVersion || version.CreatedAt.After(s.now().Add(-30*24*time.Hour)) {
			kept = append(kept, version)
		} else {
			freed += int64(version.Size)
		}
	}
	if len(kept) == len(versions) {
		return ErrRetentionFloor
	}
	s.versions[objectKey(vaultID, objectID)] = kept
	s.objects[objectKey(vaultID, objectID)].Size = kept[len(kept)-1].Size
	vault.StorageBytes -= freed
	if vault.StorageBytes < 0 {
		vault.StorageBytes = 0
	}
	return nil
}

func (s *Store) HoldOwnerReplacement(vaultID, owner string, request []byte, now time.Time) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != owner {
		return ErrNotFound
	}
	if len(vault.PendingReplacement) != 0 {
		return errors.New("hosted: replacement pending")
	}
	vault.PendingReplacement = bytes.Clone(request)
	vault.PendingUntil = now.Add(24 * time.Hour)
	if s.securityEvents != nil {
		_ = s.securityEvents.Append(context.Background(), SecurityEvent{
			Type: SecurityEventKey, AccountID: owner, VaultID: vaultID,
			Action: "owner_replacement_hold", Outcome: "accepted",
		})
	}
	return nil
}

func (s *Store) CancelOwnerReplacementContext(ctx context.Context, account, vaultID, pendingSHA256 string, signature []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != account {
		return ErrNotFound
	}
	if len(vault.PendingReplacement) == 0 {
		return ErrNotFound
	}
	if !vault.PendingUntil.After(s.now()) {
		return ErrNotFound
	}
	pendingHash := sha256.Sum256(vault.PendingReplacement)
	if pendingSHA256 != fmt.Sprintf("%x", pendingHash) {
		return ErrInvalidObject
	}
	root, ok := s.objects[objectKey(vaultID, "root")]
	if !ok || root.Deleted {
		return ErrNotFound
	}
	parsed, err := readRootPublicFields(root.Body)
	if err != nil {
		return ErrInvalidObject
	}
	idBytes, err := hex.DecodeString(vaultID)
	if err != nil || len(idBytes) != len(enc.VaultID{}) {
		return ErrVaultIDMismatch
	}
	message := enc.Enc([]byte("foreversafe/v3/cancel-replacement"), idBytes, pendingHash[:])
	publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), parsed.Owner.SigPublic)
	if err != nil {
		return ErrUnauthorizedSigner
	}
	if len(signature) != 3309 {
		return ErrUnauthorizedSigner
	}
	if err := mldsa.Verify(publicKey, message, signature, &mldsa.Options{Context: "foreversafe/v3/cancel"}); err != nil {
		return ErrUnauthorizedSigner
	}
	return s.cancelOwnerReplacementLocked(vaultID, account)
}

func (s *Store) cancelOwnerReplacementLocked(vaultID, owner string) error {
	vault, ok := s.vaults[vaultID]
	if !ok || vault.Owner != owner {
		return ErrNotFound
	}
	if len(vault.PendingReplacement) == 0 {
		return errors.New("hosted: no pending replacement")
	}
	vault.PendingReplacement = nil
	vault.PendingUntil = time.Time{}
	if s.securityEvents != nil {
		_ = s.securityEvents.Append(context.Background(), SecurityEvent{
			Type: SecurityEventKey, AccountID: owner, VaultID: vaultID,
			Action: "owner_replacement_cancel", Outcome: "accepted",
		})
	}
	return nil
}

func (s *Store) CancelOwnerReplacement(vaultID, owner string, validSignature bool) error {
	if !validSignature {
		return ErrInvalidObject
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.cancelOwnerReplacementLocked(vaultID, owner)
}

type snapshot struct {
	Vaults       map[string]*vaultRecord       `json:"vaults"`
	Compartments map[string]*compartmentRecord `json:"compartments"`
	Objects      map[string]*Object            `json:"objects"`
	Versions     map[string][]Object           `json:"versions"`
	Idempotency  map[string]idempotencyRecord  `json:"idempotency"`
}

func (s *Store) Save(path string) error {
	s.mu.RLock()
	data, err := json.Marshal(snapshot{
		Vaults: s.vaults, Compartments: s.compartments, Objects: s.objects,
		Versions: s.versions, Idempotency: s.idempotency,
	})
	s.mu.RUnlock()
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp("", "foreversafe-hosted-*")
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
	s.vaults, s.compartments, s.objects = snap.Vaults, snap.Compartments, snap.Objects
	s.versions, s.idempotency = snap.Versions, snap.Idempotency
	if s.vaults == nil {
		s.vaults = map[string]*vaultRecord{}
	}
	if s.compartments == nil {
		s.compartments = map[string]*compartmentRecord{}
	}
	if s.objects == nil {
		s.objects = map[string]*Object{}
	}
	if s.versions == nil {
		s.versions = map[string][]Object{}
	}
	if s.idempotency == nil {
		s.idempotency = map[string]idempotencyRecord{}
	}
	return nil
}
