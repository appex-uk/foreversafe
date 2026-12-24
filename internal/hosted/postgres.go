package hosted

import (
	"bytes"
	"context"
	"crypto/mldsa"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"slices"
	"strings"
	"time"

	"github.com/appexuk/foreversafe/internal/authz"
	"github.com/appexuk/foreversafe/internal/enc"
	"github.com/appexuk/foreversafe/internal/hosted/migrations"
	"github.com/appexuk/foreversafe/internal/hosted/repository"
	"github.com/appexuk/foreversafe/internal/recordchain"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/sqlc-dev/pqtype"
)

type PostgresStore struct {
	db            *sql.DB
	txq           *repository.TXQuerier
	now           func() time.Time
	authorization *authz.Store
}

func canonicalPendingReplacement(request []byte) ([]byte, error) {
	var value any
	decoder := json.NewDecoder(bytes.NewReader(request))
	decoder.UseNumber()
	if err := decoder.Decode(&value); err != nil {
		return nil, err
	}
	canonical, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	return canonical, nil
}

func OpenPostgres(dsn string) (*PostgresStore, error) {
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(20)
	db.SetMaxIdleConns(5)
	db.SetConnMaxLifetime(10 * time.Minute)
	if err := db.Ping(); err != nil {
		db.Close()
		return nil, err
	}
	return &PostgresStore{db: db, txq: repository.NewTXQuerier(db), now: time.Now}, nil
}

func (s *PostgresStore) Close() error { return s.db.Close() }

func (s *PostgresStore) SetNow(now func() time.Time) { s.now = now }

func (s *PostgresStore) SetAuthorization(policy *authz.Store) { s.authorization = policy }

func (s *PostgresStore) LookupAccountContext(ctx context.Context, account, handle string) (string, string, error) {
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

func (s *PostgresStore) checkRecoveryWrite(ctx context.Context) error {
	var readOnly bool
	err := s.db.QueryRowContext(ctx, `SELECT read_only FROM hosted_service_state WHERE singleton = TRUE`).Scan(&readOnly)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrStorage
	}
	if err != nil {
		return err
	}
	if readOnly {
		return ErrRestoreReadOnly
	}
	return nil
}

func (s *PostgresStore) BeginRestore(ctx context.Context) error {
	_, err := s.db.ExecContext(ctx, `
		UPDATE hosted_service_state
		SET read_only = TRUE, recovery_reason = 'restoring database and replaying audit'
		WHERE singleton = TRUE`)
	if err != nil {
		return err
	}
	return nil
}

func (s *PostgresStore) RecoveryStatus(ctx context.Context) (bool, string, error) {
	var readOnly bool
	var reason string
	err := s.db.QueryRowContext(ctx, `
		SELECT read_only, recovery_reason
		FROM hosted_service_state
		WHERE singleton = TRUE`).Scan(&readOnly, &reason)
	if err != nil {
		return false, "", err
	}
	return readOnly, reason, nil
}

func (s *PostgresStore) CompleteRestore(ctx context.Context) error {
	rows, err := s.db.QueryContext(ctx, `
		SELECT vault_id, compartment_id, audit_seq
		FROM hosted_compartment_audit
		ORDER BY vault_id, compartment_id, audit_seq`)
	if err != nil {
		return err
	}
	defer rows.Close()
	lastVault, lastCompartment := "", ""
	lastSeq := int64(0)
	for rows.Next() {
		var vaultID, compartmentID string
		var auditSeq int64
		if err := rows.Scan(&vaultID, &compartmentID, &auditSeq); err != nil {
			return err
		}
		if vaultID != lastVault || compartmentID != lastCompartment {
			lastVault, lastCompartment, lastSeq = vaultID, compartmentID, 0
		}
		if auditSeq != lastSeq+1 {
			_, _ = s.db.ExecContext(ctx, `
				UPDATE hosted_service_state
				SET read_only = TRUE, recovery_reason = 'audit stream is incomplete'
				WHERE singleton = TRUE`)
			return ErrStorage
		}
		lastSeq = auditSeq
	}
	if err := rows.Err(); err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, `
		UPDATE hosted_service_state
		SET read_only = FALSE, recovery_reason = ''
		WHERE singleton = TRUE`)
	return err
}

func (s *PostgresStore) Migrate(ctx context.Context) error {
	names, err := fs.Glob(migrations.Migrations, "*.up.sql")
	if err != nil {
		return err
	}
	slices.Sort(names)
	for _, name := range names {
		sqlText, err := migrations.Migrations.ReadFile(name)
		if err != nil {
			return err
		}
		if _, err := s.db.ExecContext(ctx, string(sqlText)); err != nil {
			return err
		}
	}
	return nil
}

func objectKind(objectID string) (string, error) {
	switch {
	case objectID == "root":
		return "root", nil
	case strings.HasPrefix(objectID, "compartment."):
		return "compartment", nil
	case strings.HasPrefix(objectID, "item."):
		return "item", nil
	default:
		return "", ErrInvalidObject
	}
}

func hexHash(body []byte) string {
	sum := sha256.Sum256(body)
	return fmt.Sprintf("%x", sum[:])
}

func (s *PostgresStore) CreateVault(ctx context.Context, vaultID, owner string, quota int64) error {
	now := s.now()
	return s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		return q.InsertVault(ctx, repository.InsertVaultParams{
			VaultID: vaultID, OwnerAccountID: owner, CreatedAt: now, QuotaBytes: quota,
		})
	})
}

func (s *PostgresStore) AppendChange(ctx context.Context, vaultID, compartmentID, objectID string, version int, generation uint32) error {
	return s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		compartment, err := q.AdvanceCompartmentChangeSeq(ctx, repository.AdvanceCompartmentChangeSeqParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
		if err != nil {
			return err
		}
		if compartment.RestoreFence {
			return ErrRestoreFence
		}
		if compartment.PolicyGeneration != int64(generation) {
			return ErrStalePolicy
		}
		state, err := q.SelectServiceState(ctx)
		if err != nil {
			return err
		}
		return q.InsertChangeEntry(ctx, repository.InsertChangeEntryParams{
			VaultID: vaultID, CompartmentID: compartmentID, ChangeSeq: compartment.ChangeSeq,
			ObjectID: objectID, ObjectVersion: int64(version), Kind: "item", RestoreEpoch: state,
		})
	})
}

// ReconcileLegacyItemChanges indexes unindexed latest item versions without reconstructing history.
// It is an internal maintenance operation and does not enable the strict HTTP feed.
func (s *PostgresStore) ReconcileLegacyItemChanges(ctx context.Context, account, vaultID, compartmentID string) (int, error) {
	headerID := "compartment." + compartmentID
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, []CommitEntry{{ObjectID: headerID}}, true)
	if err != nil {
		return 0, err
	}
	defer release()
	count := 0
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForUpdate(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.State != "active" && vault.State != "pending" {
			return ErrNotFound
		}
		if vault.OwnerAccountID != account {
			return ErrNotFound
		}
		epoch, err := q.SelectServiceStateForShare(ctx)
		if err != nil {
			return err
		}
		if epoch < 0 {
			return fmt.Errorf("%w: invalid restore epoch", ErrStorage)
		}
		compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if compartment.RestoreFence {
			return ErrRestoreFence
		}
		if compartment.ChangeSeq < 0 {
			return fmt.Errorf("%w: invalid change sequence", ErrStorage)
		}
		header, err := q.SelectObject(ctx, repository.SelectObjectParams{VaultID: vaultID, ObjectID: headerID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if header.State != "active" || header.Kind != "compartment" {
			return ErrNotFound
		}
		objects, err := q.ListCompartmentItemObjectsForUpdate(ctx, repository.ListCompartmentItemObjectsForUpdateParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
		if err != nil {
			return err
		}
		changeObjects, err := q.ListCompartmentChangeObjects(ctx, repository.ListCompartmentChangeObjectsParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
		if err != nil {
			return err
		}
		indexedObjects := make(map[string]struct{}, len(changeObjects))
		for _, objectID := range changeObjects {
			indexedObjects[objectID] = struct{}{}
		}
		for _, object := range objects {
			if object.ChangeSeq.Valid && object.EventHash.Valid && object.EventKind.Valid {
				continue
			}
			if object.ChangeSeq.Valid || object.EventHash.Valid || object.EventKind.Valid ||
				object.State != "active" || object.Kind != "item" || object.CurrentVersion < 1 {
				return fmt.Errorf("%w: partially indexed item %s", ErrStorage, object.ObjectID)
			}
			if _, hasChanges := indexedObjects[object.ObjectID]; hasChanges {
				return fmt.Errorf("%w: legacy item has existing change entries", ErrStorage)
			}
			version, err := q.SelectObjectVersion(ctx, repository.SelectObjectVersionParams{
				VaultID: vaultID, ObjectID: object.ObjectID, Version: object.CurrentVersion,
			})
			if errors.Is(err, sql.ErrNoRows) {
				return fmt.Errorf("%w: missing latest item version", ErrStorage)
			}
			if err != nil {
				return err
			}
			if version.EventHash.Valid || version.Operation != "put" ||
				version.BodyHash != object.BodyHash || version.SizeBytes != object.SizeBytes ||
				version.SizeBytes != int64(len(version.Body)) || version.BodyHash != hexHash(version.Body) {
				return fmt.Errorf("%w: inconsistent legacy item metadata", ErrStorage)
			}
			if err := validateObject(vaultID, object.ObjectID, version.Body); err != nil {
				return fmt.Errorf("%w: invalid legacy item: %v", ErrStorage, err)
			}
			event, err := recordchain.ParseItemEvent(version.Body)
			if err != nil || event.Seq != uint64(object.CurrentVersion) || event.CheckBody() != nil {
				return fmt.Errorf("%w: invalid legacy item event", ErrStorage)
			}
			if compartment.ChangeSeq == math.MaxInt64 {
				return fmt.Errorf("%w: change sequence exhausted", ErrStorage)
			}
			advanced, err := q.AdvanceCompartmentChangeSeq(ctx, repository.AdvanceCompartmentChangeSeqParams{
				VaultID: vaultID, CompartmentID: compartmentID,
			})
			if err != nil {
				return err
			}
			compartment.ChangeSeq = advanced.ChangeSeq
			sum := event.Hash()
			eventHash := sql.NullString{String: fmt.Sprintf("%x", sum), Valid: true}
			updated, err := q.IndexLegacyObjectVersion(ctx, repository.IndexLegacyObjectVersionParams{
				VaultID: vaultID, ObjectID: object.ObjectID, Version: object.CurrentVersion, EventHash: eventHash,
			})
			if err != nil {
				return err
			}
			if updated != 1 {
				return fmt.Errorf("%w: legacy version changed during reconciliation", ErrStorage)
			}
			updated, err = q.IndexLegacyObject(ctx, repository.IndexLegacyObjectParams{
				VaultID: vaultID, ObjectID: object.ObjectID, CurrentVersion: object.CurrentVersion,
				EventHash: eventHash, EventKind: sql.NullString{String: event.Kind, Valid: true},
				ChangeSeq: sql.NullInt64{Int64: compartment.ChangeSeq, Valid: true},
			})
			if err != nil {
				return err
			}
			if updated != 1 {
				return fmt.Errorf("%w: legacy item changed during reconciliation", ErrStorage)
			}
			if err := q.InsertChangeEntry(ctx, repository.InsertChangeEntryParams{
				VaultID: vaultID, CompartmentID: compartmentID, ChangeSeq: compartment.ChangeSeq,
				ObjectID: object.ObjectID, ObjectVersion: object.CurrentVersion, Kind: event.Kind, RestoreEpoch: epoch,
			}); err != nil {
				return err
			}
			count++
		}
		unreconciled, err := q.HasUnreconciledItemChanges(ctx, repository.HasUnreconciledItemChangesParams{
			VaultID: vaultID, CompartmentID: compartmentID, HeadSeq: compartment.ChangeSeq,
		})
		if err != nil {
			return err
		}
		if unreconciled {
			return fmt.Errorf("%w: item change metadata needs reconciliation", ErrStorage)
		}
		return nil
	})
	if err != nil {
		return 0, err
	}
	return count, nil
}

// ListChangesContext returns the latest item changes after authorizing the account.
func (s *PostgresStore) ListChangesContext(ctx context.Context, account, vaultID, compartmentID string, after int64, size int, epoch *int64) (ChangePage, error) {
	if after < 0 || (epoch != nil && *epoch < 0) || (after != 0 && epoch == nil) {
		return ChangePage{}, ErrInvalidObject
	}
	if size <= 0 {
		size = 100
	}
	if size > 1000 {
		size = 1000
	}
	headerID := "compartment." + compartmentID
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, []CommitEntry{{ObjectID: headerID}}, false)
	if err != nil {
		return ChangePage{}, err
	}
	defer release()
	var page ChangePage
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		owner, err := s.lockObjectRelationship(ctx, q, account, vaultID, headerID, false)
		if err != nil {
			return err
		}
		vault, err := q.SelectVaultForShare(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.OwnerAccountID != owner || (vault.State != "active" && vault.State != "pending") {
			return ErrNotFound
		}
		state, err := q.SelectServiceStateForShare(ctx)
		if err != nil {
			return err
		}
		header, err := q.SelectObject(ctx, repository.SelectObjectParams{VaultID: vaultID, ObjectID: headerID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if header.State != "active" || header.Kind != "compartment" {
			return ErrNotFound
		}
		compartment, err := q.SelectCompartmentForShare(ctx, repository.SelectCompartmentForShareParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if state < 0 || compartment.ChangeSeq < 0 {
			return fmt.Errorf("%w: invalid change-feed state", ErrStorage)
		}
		if epoch != nil && *epoch != state {
			return &EpochChangedError{CurrentEpoch: state}
		}
		if after > compartment.ChangeSeq {
			return ErrInvalidObject
		}
		unreconciled, err := q.HasUnreconciledItemChanges(ctx, repository.HasUnreconciledItemChangesParams{
			VaultID: vaultID, CompartmentID: compartmentID, HeadSeq: compartment.ChangeSeq,
		})
		if err != nil {
			return err
		}
		if unreconciled {
			return fmt.Errorf("%w: item change metadata needs reconciliation", ErrStorage)
		}
		rows, err := q.ListLatestItemChanges(ctx, repository.ListLatestItemChangesParams{
			VaultID: vaultID, CompartmentID: compartmentID, AfterSeq: after, PageLimit: int32(size + 1),
		})
		if err != nil {
			return err
		}
		page = ChangePage{
			Entries: make([]ChangeEntry, 0, min(len(rows), size)), RestoreEpoch: state,
			HeadChangeSeq: compartment.ChangeSeq, NextCursor: after, HasMore: len(rows) > size,
		}
		if page.HasMore {
			rows = rows[:size]
		}
		for _, row := range rows {
			if row.CurrentVersion < 1 || uint64(row.CurrentVersion) > uint64(^uint(0)>>1) ||
				row.SizeBytes < 0 || uint64(row.SizeBytes) > uint64(^uint(0)>>1) ||
				!row.ChangeSeq.Valid || !row.EventKind.Valid || !row.EventHash.Valid {
				return fmt.Errorf("%w: invalid item change metadata", ErrStorage)
			}
			page.Entries = append(page.Entries, ChangeEntry{
				ChangeSeq: row.ChangeSeq.Int64, ObjectID: row.ObjectID, Version: int(row.CurrentVersion),
				Kind: row.EventKind.String, EventHash: row.EventHash.String, Size: int(row.SizeBytes),
			})
		}
		if len(page.Entries) != 0 {
			page.NextCursor = page.Entries[len(page.Entries)-1].ChangeSeq
		}
		return nil
	})
	if err != nil {
		return ChangePage{}, err
	}
	return page, nil
}

func (s *PostgresStore) Restore(ctx context.Context, vaultID, compartmentID string) (int64, error) {
	if err := s.BeginRestore(ctx); err != nil {
		return 0, err
	}
	var epoch int64
	err := s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForUpdate(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.State != "active" && vault.State != "pending" {
			return ErrNotFound
		}
		next, err := q.AdvanceRestoreEpoch(ctx)
		if err != nil {
			return err
		}
		epoch = next
		compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := q.FenceCompartment(ctx, repository.FenceCompartmentParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		}); err != nil {
			return err
		}
		auditSeq := compartment.LastAuditSeq + 1
		if err := q.InsertCompartmentAudit(ctx, repository.InsertCompartmentAuditParams{
			VaultID: vaultID, CompartmentID: compartmentID, AuditSeq: auditSeq,
			AuditType: "restore", AuditAt: s.now(), RestoreEpoch: sql.NullInt64{Int64: next, Valid: true},
		}); err != nil {
			return err
		}
		if err := q.UpdateCompartmentLastAudit(ctx, repository.UpdateCompartmentLastAuditParams{
			VaultID: vaultID, CompartmentID: compartmentID, LastAuditSeq: auditSeq,
		}); err != nil {
			return err
		}
		return nil
	})
	return epoch, err
}

func (s *PostgresStore) Repair(ctx context.Context, vaultID, compartmentID string, reviewedAuditSeq int64) error {
	if reviewedAuditSeq < 0 {
		return ErrInvalidObject
	}
	return s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if !compartment.RestoreFence {
			return ErrInvalidTransition
		}
		audits, err := q.ListCompartmentAudit(ctx, repository.ListCompartmentAuditParams{
			VaultID: vaultID, CompartmentID: compartmentID, AuditSeq: 0,
		})
		if err != nil {
			return err
		}
		lastAudit := int64(0)
		for _, audit := range audits {
			if audit.AuditSeq > lastAudit {
				lastAudit = audit.AuditSeq
			}
			if audit.AuditType == "relationship_removed" && audit.AuditSeq > reviewedAuditSeq {
				return ErrRestoreFence
			}
		}
		if reviewedAuditSeq > lastAudit {
			return ErrInvalidTransition
		}
		return q.RepairCompartmentFence(ctx, repository.RepairCompartmentFenceParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
	})
}

func (s *PostgresStore) reserveWrite(ctx context.Context, q repository.Querier, account, key, hash string) ([]byte, error) {
	_, err := q.ReserveIdempotency(ctx, repository.ReserveIdempotencyParams{
		AccountID: account, KeyHash: key, RequestHash: hash, ExpiresAt: s.now().Add(7 * 24 * time.Hour),
	})
	if err == nil {
		return nil, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return nil, err
	}
	previous, err := q.SelectIdempotency(ctx, repository.SelectIdempotencyParams{AccountID: account, KeyHash: key})
	if err != nil {
		return nil, err
	}
	if !s.now().Before(previous.ExpiresAt) {
		return nil, nil
	}
	if previous.RequestHash != hash {
		return nil, ErrIdempotencyMismatch
	}
	return bytes.Clone(previous.StoredResult), nil
}

func validateCommitPreconditionsTx(ctx context.Context, q repository.Querier, vaultID string, entries []CommitEntry) error {
	for _, entry := range entries {
		if entry.ReviewedAuditSeq != nil {
			if !strings.HasPrefix(entry.ObjectID, "compartment.") {
				return ErrInvalidObject
			}
			compartmentID := strings.TrimPrefix(entry.ObjectID, "compartment.")
			compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{VaultID: vaultID, CompartmentID: compartmentID})
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			if err != nil {
				return err
			}
			if !compartment.RestoreFence {
				return ErrInvalidTransition
			}
			audits, err := q.ListCompartmentAudit(ctx, repository.ListCompartmentAuditParams{
				VaultID: vaultID, CompartmentID: compartmentID, AuditSeq: 0,
			})
			if err != nil {
				return err
			}
			lastAudit := int64(0)
			for _, audit := range audits {
				if audit.AuditSeq > lastAudit {
					lastAudit = audit.AuditSeq
				}
				if audit.AuditType == "relationship_removed" && uint64(audit.AuditSeq) > *entry.ReviewedAuditSeq {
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
		compartmentID := strings.TrimPrefix(entry.ObjectID, "compartment.")
		compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{VaultID: vaultID, CompartmentID: compartmentID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		current, err := q.SelectObject(ctx, repository.SelectObjectParams{VaultID: vaultID, ObjectID: entry.ObjectID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if current.State != "active" {
			return ErrNotFound
		}
		storedRow, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{VaultID: vaultID, ObjectID: entry.ObjectID, Version: current.CurrentVersion})
		if err != nil {
			return fmt.Errorf("%w: read stored header: %v", ErrStorage, err)
		}
		stored, err := recordchain.ParseHeader(storedRow.Body)
		if err != nil {
			return fmt.Errorf("%w: invalid stored header", ErrStorage)
		}
		next, err := recordchain.ParseHeader(entry.Body)
		if err != nil {
			return fmt.Errorf("%w: %v", ErrInvalidObject, err)
		}
		if len(next.Audit) != 0 && next.Audit[len(next.Audit)-1].Type == recordchain.PrivateEventCheckpoint {
			if compartment.ResealRemaining != 0 {
				return ErrResealIncomplete
			}
		}
		if next.PolicyGeneration < stored.PolicyGeneration {
			return ErrInvalidTransition
		}
		if next.PolicyGeneration > stored.PolicyGeneration {
			if entry.ExpectedChangeSeq == nil || entry.ExpectedEpoch == nil {
				return ErrPreconditionMissing
			}
			if compartment.RestoreFence {
				return ErrRestoreFence
			}
			state, err := q.SelectServiceStateForShare(ctx)
			if err != nil {
				return err
			}
			if *entry.ExpectedEpoch != state {
				return &EpochChangedError{CurrentEpoch: state}
			}
			if *entry.ExpectedChangeSeq != uint64(compartment.ChangeSeq) {
				return &VersionConflictError{CurrentVersion: uint64(compartment.ChangeSeq)}
			}
		}
	}
	return nil
}

func (s *PostgresStore) insertSecurityEventTx(ctx context.Context, q repository.Querier, event SecurityEvent) error {
	if err := validateSecurityEvent(event); err != nil {
		return err
	}
	return q.InsertSecurityEvent(ctx, repository.InsertSecurityEventParams{
		RecordedAt:    s.now(),
		EventType:     event.Type,
		AccountID:     event.AccountID,
		VaultID:       event.VaultID,
		ObjectID:      sql.NullString{String: event.ObjectID, Valid: event.ObjectID != ""},
		Action:        sql.NullString{String: event.Action, Valid: event.Action != ""},
		Outcome:       sql.NullString{String: event.Outcome, Valid: event.Outcome != ""},
		ObjectVersion: sql.NullInt64{Int64: int64(event.Version), Valid: event.Version != 0},
		BodySha256:    sql.NullString{String: event.BodySHA256, Valid: event.BodySHA256 != ""},
		TraceID:       sql.NullString{String: event.TraceID, Valid: event.TraceID != ""},
	})
}

func (s *PostgresStore) PurgeSecurityEvents(ctx context.Context, before time.Time) error {
	return s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		return q.PurgeSecurityEventsBefore(ctx, before)
	})
}

func (s *PostgresStore) ListSecurityEventsContext(ctx context.Context, vaultID string, limit int) ([]SecurityEvent, error) {
	if limit <= 0 {
		limit = 100
	}
	if limit > 1000 {
		limit = 1000
	}
	var events []SecurityEvent
	err := s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		rows, err := q.ListSecurityEvents(ctx, repository.ListSecurityEventsParams{
			VaultID: vaultID, Limit: int32(limit),
		})
		if err != nil {
			return err
		}
		events = make([]SecurityEvent, 0, len(rows))
		for _, row := range rows {
			event := SecurityEvent{
				Type: row.EventType, AccountID: row.AccountID, VaultID: row.VaultID,
			}
			if row.ObjectID.Valid {
				event.ObjectID = row.ObjectID.String
			}
			if row.Action.Valid {
				event.Action = row.Action.String
			}
			if row.Outcome.Valid {
				event.Outcome = row.Outcome.String
			}
			if row.ObjectVersion.Valid {
				event.Version = uint64(row.ObjectVersion.Int64)
			}
			if row.BodySha256.Valid {
				event.BodySHA256 = row.BodySha256.String
			}
			if row.TraceID.Valid {
				event.TraceID = row.TraceID.String
			}
			events = append(events, event)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return events, nil
}

func (s *PostgresStore) storeWriteResult(ctx context.Context, q repository.Querier, account, key, hash string, result any) error {
	stored, err := json.Marshal(result)
	if err != nil {
		return fmt.Errorf("hosted: encode write result: %w", err)
	}
	return q.UpsertIdempotency(ctx, repository.UpsertIdempotencyParams{
		AccountID: account, KeyHash: key, RequestHash: hash,
		StoredResult: stored, ExpiresAt: s.now().Add(7 * 24 * time.Hour),
	})
}

func lockWriteTargets(ctx context.Context, q repository.Querier, vaultID string, entries []CommitEntry) error {
	compartments := make(map[string]bool)
	objects := make([]string, 0, len(entries))
	for _, entry := range entries {
		objects = append(objects, entry.ObjectID)
		parts := strings.SplitN(entry.ObjectID, ".", 3)
		if len(parts) >= 2 && (parts[0] == "item" || parts[0] == "compartment") {
			compartments[parts[1]] = compartments[parts[1]] || parts[0] == "item"
		}
	}
	ids := make([]string, 0, len(compartments))
	for id := range compartments {
		ids = append(ids, id)
	}
	slices.Sort(ids)
	for _, id := range ids {
		_, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{VaultID: vaultID, CompartmentID: id})
		if errors.Is(err, sql.ErrNoRows) && !compartments[id] {
			continue
		}
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
	}
	slices.Sort(objects)
	for _, objectID := range objects {
		_, err := q.SelectObjectForUpdate(ctx, repository.SelectObjectForUpdateParams{VaultID: vaultID, ObjectID: objectID})
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
	}
	return nil
}

func holdPostgresRelationshipAuthorization(policy *authz.Store, account, vaultID, compartmentID string) (func(), error) {
	if policy == nil {
		return func() {}, nil
	}
	check := authz.Check{
		AccountID:  account,
		Target:     authz.Target{Kind: authz.Compartment, VaultID: vaultID, CompartmentID: compartmentID},
		Permission: authz.PermissionRelationshipManage,
	}
	return holdAuthorizationChecks(policy, []authz.Check{check})
}

func (s *PostgresStore) deleteObjectTx(ctx context.Context, q repository.Querier, vault *repository.HostedVault, vaultID, objectID string, expected uint64) (WriteResult, error) {
	if !strings.HasPrefix(objectID, "compartment.") {
		return WriteResult{}, ErrInvalidObject
	}
	current, err := q.SelectObjectForUpdate(ctx, repository.SelectObjectForUpdateParams{VaultID: vaultID, ObjectID: objectID})
	if errors.Is(err, sql.ErrNoRows) || current.State == "deleted" {
		return WriteResult{}, ErrNotFound
	}
	if err != nil {
		return WriteResult{}, err
	}
	if uint64(current.CurrentVersion) != expected {
		return WriteResult{}, &VersionConflictError{CurrentVersion: uint64(current.CurrentVersion)}
	}
	version := current.CurrentVersion + 1
	now := s.now()
	if err := q.InsertObjectVersion(ctx, repository.InsertObjectVersionParams{
		VaultID: vaultID, ObjectID: objectID, Version: version, Body: []byte{},
		BodyHash: hexHash(nil), SizeBytes: 0, Operation: "delete", CreatedAt: now,
	}); err != nil {
		return WriteResult{}, err
	}
	if err := q.MarkObjectDeleted(ctx, repository.MarkObjectDeletedParams{
		VaultID: vaultID, ObjectID: objectID, CurrentVersion: version, UpdatedAt: now,
	}); err != nil {
		return WriteResult{}, err
	}
	vault.StorageBytes -= current.SizeBytes
	if vault.StorageBytes < 0 {
		vault.StorageBytes = 0
	}
	return WriteResult{Version: uint64(version)}, nil
}

func (s *PostgresStore) putObjectTx(ctx context.Context, q repository.Querier, vault *repository.HostedVault, account, vaultID, objectID string, body []byte, expected uint64, create bool, allowHeaderRotation bool) (WriteResult, error) {
	if err := validateObject(vaultID, objectID, body); err != nil {
		return WriteResult{}, err
	}
	if strings.HasPrefix(objectID, "item.") && account != vault.OwnerAccountID {
		parts := strings.SplitN(objectID, ".", 3)
		if len(parts) == 3 {
			compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{
				VaultID: vaultID, CompartmentID: parts[1],
			})
			if errors.Is(err, sql.ErrNoRows) {
				return WriteResult{}, ErrNotFound
			}
			if err != nil {
				return WriteResult{}, err
			}
			if compartment.RotationPendingSince.Valid &&
				rotationOverdue(s.now(), compartment.RotationPendingSince.Time) {
				return WriteResult{}, ErrRotationOverdue
			}
		}
	}
	current, err := q.SelectObjectForUpdate(ctx, repository.SelectObjectForUpdateParams{VaultID: vaultID, ObjectID: objectID})
	exists := err == nil
	if err != nil && !errors.Is(err, sql.ErrNoRows) {
		return WriteResult{}, err
	}
	if create && exists {
		return WriteResult{}, &VersionConflictError{CurrentVersion: uint64(current.CurrentVersion)}
	}
	if !create && !exists {
		return WriteResult{}, ErrNotFound
	}
	if !create && uint64(current.CurrentVersion) != expected {
		return WriteResult{}, &VersionConflictError{CurrentVersion: uint64(current.CurrentVersion)}
	}
	if objectID == "root" && exists {
		if vault.PendingOwnerReplacement.Valid {
			return WriteResult{}, ErrReplacementPending
		}
		row, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{
			VaultID: vaultID, ObjectID: objectID, Version: current.CurrentVersion,
		})
		if err != nil {
			return WriteResult{}, fmt.Errorf("%w: read stored root: %v", ErrStorage, err)
		}
		if err := validateRootWriteExtension(vaultID, body, row.Body); err != nil {
			if errors.Is(err, ErrOwnerReplacementUnavailable) {
				if vault.PendingOwnerReplacement.Valid {
					return WriteResult{}, ErrReplacementPending
				}
				canonical, canonicalErr := canonicalPendingReplacement(body)
				if canonicalErr != nil {
					return WriteResult{}, ErrInvalidObject
				}
				pendingUntil := s.now().Add(24 * time.Hour)
				if err := q.SetPendingOwnerReplacement(ctx, repository.SetPendingOwnerReplacementParams{
					VaultID: vaultID,
					PendingOwnerReplacement: pqtype.NullRawMessage{
						RawMessage: json.RawMessage(canonical),
						Valid:      true,
					},
					PendingExpiresAt: sql.NullTime{Time: pendingUntil, Valid: true},
				}); err != nil {
					return WriteResult{}, err
				}
				pendingHash := sha256.Sum256(canonical)
				if err := s.insertSecurityEventTx(ctx, q, SecurityEvent{
					Type: SecurityEventKey, AccountID: account, VaultID: vaultID,
					Action: "owner_replacement_hold", Outcome: "accepted",
				}); err != nil {
					return WriteResult{}, err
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
		row, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{
			VaultID: vaultID, ObjectID: objectID, Version: current.CurrentVersion,
		})
		if err != nil {
			return WriteResult{}, fmt.Errorf("%w: read stored header: %v", ErrStorage, err)
		}
		stored, err := recordchain.ParseHeader(row.Body)
		if err != nil {
			return WriteResult{}, fmt.Errorf("%w: invalid stored header", ErrStorage)
		}
		next, err := recordchain.ParseHeader(body)
		if err != nil {
			return WriteResult{}, fmt.Errorf("%w: %v", ErrInvalidObject, err)
		}
		parts := strings.SplitN(objectID, ".", 2)
		if len(parts) == 2 {
			compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{
				VaultID: vaultID, CompartmentID: parts[1],
			})
			if err == nil {
				if len(next.Audit) != 0 && next.Audit[len(next.Audit)-1].Type == recordchain.PrivateEventCheckpoint &&
					compartment.ResealRemaining != 0 {
					return WriteResult{}, ErrResealIncomplete
				}
				if len(next.Audit) != 0 && next.Audit[len(next.Audit)-1].Type == recordchain.PrivateEventCheckpoint {
					if err := q.SetCompartmentResealRemaining(ctx, repository.SetCompartmentResealRemainingParams{
						VaultID: vaultID, CompartmentID: parts[1], ResealRemaining: 0,
					}); err != nil {
						return WriteResult{}, err
					}
				}
			}
		}
		if next.PolicyGeneration > stored.PolicyGeneration {
			if !allowHeaderRotation {
				return WriteResult{}, ErrUseCommit
			}
		}
		if next.PolicyGeneration < stored.PolicyGeneration {
			return WriteResult{}, ErrInvalidTransition
		}
	}
	var item *recordchain.ItemEvent
	var compartmentID string
	if strings.HasPrefix(objectID, "item.") {
		parts := strings.SplitN(objectID, ".", 3)
		if len(parts) != 3 {
			return WriteResult{}, ErrInvalidObject
		}
		compartmentID = parts[1]
		item, err = recordchain.ParseItemEvent(body)
		if err != nil {
			return WriteResult{}, fmt.Errorf("%w: %v", ErrInvalidObject, err)
		}
		compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
		if errors.Is(err, sql.ErrNoRows) {
			return WriteResult{}, ErrNotFound
		}
		if err != nil {
			return WriteResult{}, err
		}
		if compartment.RestoreFence {
			return WriteResult{}, ErrRestoreFence
		}
		if compartment.PolicyGeneration < 1 || compartment.PolicyGeneration > math.MaxUint32 {
			return WriteResult{}, fmt.Errorf("%w: invalid compartment generation", ErrStorage)
		}
		if compartment.PolicyGeneration != int64(item.PolicyGeneration) {
			return WriteResult{}, &StalePolicyError{CurrentGeneration: uint32(compartment.PolicyGeneration)}
		}
		header, err := q.SelectObject(ctx, repository.SelectObjectParams{VaultID: vaultID, ObjectID: "compartment." + parts[1]})
		if errors.Is(err, sql.ErrNoRows) {
			return WriteResult{}, ErrUnauthorizedSigner
		}
		if err != nil {
			return WriteResult{}, err
		}
		headerBody, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{
			VaultID: vaultID, ObjectID: "compartment." + parts[1], Version: header.CurrentVersion,
		})
		if err != nil {
			return WriteResult{}, err
		}
		if err := validateItemSigner(vaultID, objectID, body, headerBody.Body, vault.OwnerAccountID == account); err != nil {
			return WriteResult{}, err
		}
		if item.Kind == recordchain.KindRekey {
			if err := q.DecrementCompartmentResealRemaining(ctx, repository.DecrementCompartmentResealRemainingParams{
				VaultID: vaultID, CompartmentID: compartmentID,
			}); err != nil {
				return WriteResult{}, err
			}
		}
		var stored []byte
		if exists {
			row, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{
				VaultID: vaultID, ObjectID: objectID, Version: current.CurrentVersion,
			})
			if err != nil {
				return WriteResult{}, err
			}
			stored = row.Body
		} else {
			count, err := q.CountItemObjects(ctx, repository.CountItemObjectsParams{
				VaultID: vaultID, Column2: sql.NullString{String: parts[1], Valid: true},
			})
			if err != nil {
				return WriteResult{}, err
			}
			if count >= 10000 {
				return WriteResult{}, ErrLimitReached
			}
		}
		if err := validateItemWriteExtension(objectID, body, stored); err != nil {
			return WriteResult{}, err
		}
	}
	if int64(len(body)) > vault.QuotaBytes-vault.StorageBytes {
		return WriteResult{}, ErrQuotaExceeded
	}
	version := int64(1)
	if exists {
		version = current.CurrentVersion + 1
	}
	hash := hexHash(body)
	kind, err := objectKind(objectID)
	if err != nil {
		return WriteResult{}, err
	}
	var eventHash, eventKind sql.NullString
	var changeSeq sql.NullInt64
	if item != nil {
		compartment, err := q.AdvanceCompartmentChangeSeq(ctx, repository.AdvanceCompartmentChangeSeqParams{
			VaultID: vaultID, CompartmentID: compartmentID,
		})
		if err != nil {
			return WriteResult{}, err
		}
		sum := item.Hash()
		eventHash = sql.NullString{String: fmt.Sprintf("%x", sum), Valid: true}
		eventKind = sql.NullString{String: item.Kind, Valid: true}
		changeSeq = sql.NullInt64{Int64: compartment.ChangeSeq, Valid: true}
		state, err := q.SelectServiceState(ctx)
		if err != nil {
			return WriteResult{}, err
		}
		if err := q.InsertChangeEntry(ctx, repository.InsertChangeEntryParams{
			VaultID: vaultID, CompartmentID: compartmentID, ChangeSeq: changeSeq.Int64,
			ObjectID: objectID, ObjectVersion: version, Kind: item.Kind, RestoreEpoch: state,
		}); err != nil {
			return WriteResult{}, err
		}
	}
	now := s.now()
	if exists {
		err = q.UpdateObject(ctx, repository.UpdateObjectParams{
			VaultID: vaultID, ObjectID: objectID, CurrentVersion: version,
			BodyHash: hash, SizeBytes: int64(len(body)), UpdatedAt: now,
			EventHash: eventHash, EventKind: eventKind, ChangeSeq: changeSeq,
		})
	} else {
		err = q.InsertObject(ctx, repository.InsertObjectParams{
			VaultID: vaultID, ObjectID: objectID, CurrentVersion: version,
			BodyHash: hash, SizeBytes: int64(len(body)), Kind: kind, UpdatedAt: now,
			EventHash: eventHash, EventKind: eventKind, ChangeSeq: changeSeq,
		})
	}
	if err != nil {
		return WriteResult{}, err
	}
	if err := q.InsertObjectVersion(ctx, repository.InsertObjectVersionParams{
		VaultID: vaultID, ObjectID: objectID, Version: version, Body: bytes.Clone(body),
		BodyHash: hash, SizeBytes: int64(len(body)), Operation: "put",
		EventHash: eventHash, AuthorAccountID: sql.NullString{String: account, Valid: true}, CreatedAt: now,
	}); err != nil {
		return WriteResult{}, err
	}
	vault.StorageBytes += int64(len(body))
	pending := false
	if strings.HasPrefix(objectID, "item.") || strings.HasPrefix(objectID, "compartment.") {
		parts := strings.SplitN(objectID, ".", 3)
		if len(parts) >= 2 {
			compartment, err := q.SelectCompartmentForShare(ctx, repository.SelectCompartmentForShareParams{
				VaultID: vaultID, CompartmentID: parts[1],
			})
			if err == nil {
				pending = compartment.RotationPendingSince.Valid
			}
		}
	}
	return WriteResult{Version: uint64(version), BodySHA256: sha256.Sum256(body), ChangeSeq: changeSeq.Int64, RotationPending: pending}, nil
}

func (s *PostgresStore) lockObjectRelationship(ctx context.Context, q repository.Querier, account, vaultID, objectID string, write bool) (string, error) {
	vault, err := q.SelectVault(ctx, vaultID)
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	if vault.OwnerAccountID == account {
		return vault.OwnerAccountID, nil
	}
	if s.authorization == nil {
		return "", ErrNotFound
	}
	check, err := objectAuthorizationCheck(account, vaultID, objectID, write)
	if err != nil {
		return "", err
	}
	if check.Target.Kind != authz.Compartment || (write && check.Target.ObjectKind != authz.ObjectKind("item")) {
		return "", ErrNotFound
	}
	_, err = q.SelectActiveRelationshipForShare(ctx, repository.SelectActiveRelationshipForShareParams{
		VaultID: vaultID, CompartmentID: check.Target.CompartmentID, AccountID: account,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	return vault.OwnerAccountID, nil
}

func (s *PostgresStore) PutObject(ctx context.Context, account, idempotencyKey, vaultID, objectID string, body []byte, expected uint64, create bool) (WriteResult, error) {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return WriteResult{}, err
	}
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, []CommitEntry{{ObjectID: objectID}}, true)
	if err != nil {
		return WriteResult{}, err
	}
	defer release()
	var result WriteResult
	var pendingErr error
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		hash := fmt.Sprintf("%x", requestHash(account, vaultID, objectID, body, expected, create))
		key := hexHash([]byte(idempotencyKey))
		replay, err := s.reserveWrite(ctx, q, account, key, hash)
		if err != nil {
			return err
		}
		owner, err := s.lockObjectRelationship(ctx, q, account, vaultID, objectID, true)
		if err != nil {
			return err
		}
		vault, err := q.SelectVaultForUpdate(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.OwnerAccountID != owner || (vault.State != "active" && vault.State != "pending") {
			return ErrNotFound
		}
		if replay != nil {
			if err := validateObject(vaultID, objectID, body); err != nil {
				return err
			}
			if err := json.Unmarshal(replay, &result); err != nil {
				return fmt.Errorf("hosted: decode write result: %w", err)
			}
			if result.Version == 0 || result.BodySHA256 != sha256.Sum256(body) {
				return errors.New("hosted: invalid stored write result")
			}
			if strings.HasPrefix(objectID, "item.") && result.ChangeSeq <= 0 {
				return fmt.Errorf("%w: cached item write has no change sequence", ErrStorage)
			}
			return nil
		}
		if err := lockWriteTargets(ctx, q, vaultID, []CommitEntry{{ObjectID: objectID}}); err != nil {
			return err
		}
		result, err = s.putObjectTx(ctx, q, &vault, account, vaultID, objectID, body, expected, create, false)
		if err != nil {
			var pending *OwnerReplacementPendingError
			if errors.As(err, &pending) {
				pendingErr = err
				return nil
			}
			return err
		}
		if err := q.UpdateVaultStorage(ctx, repository.UpdateVaultStorageParams{VaultID: vaultID, StorageBytes: int64(len(body))}); err != nil {
			return err
		}
		if err := s.insertSecurityEventTx(ctx, q, SecurityEvent{
			Type: SecurityEventAcceptedWrite, AccountID: account, VaultID: vaultID,
			ObjectID: objectID, Action: "put", Outcome: "accepted", Version: result.Version,
			BodySHA256: fmt.Sprintf("%x", result.BodySHA256),
		}); err != nil {
			return err
		}
		return s.storeWriteResult(ctx, q, account, key, hash, result)
	})
	if pendingErr != nil {
		return WriteResult{}, pendingErr
	}
	return result, err
}

func (s *PostgresStore) CommitObjects(ctx context.Context, account, idempotencyKey, vaultID string, entries []CommitEntry) ([]WriteResult, error) {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return nil, err
	}
	sum, err := commitRequestHash(vaultID, entries)
	if err != nil {
		return nil, err
	}
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, entries, true)
	if err != nil {
		return nil, err
	}
	defer release()
	var results []WriteResult
	var pendingErr error
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		hash, key := fmt.Sprintf("%x", sum), hexHash([]byte(idempotencyKey))
		replay, err := s.reserveWrite(ctx, q, account, key, hash)
		if err != nil {
			return err
		}
		vault, err := q.SelectVaultForUpdate(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.OwnerAccountID != account || (vault.State != "active" && vault.State != "pending") {
			return ErrNotFound
		}
		if replay != nil {
			if err := validateCommitPreconditionsTx(ctx, q, vaultID, entries); err != nil {
				return err
			}
			for _, entry := range entries {
				if entry.Operation == "" || entry.Operation == CommitPut {
					if err := validateObject(vaultID, entry.ObjectID, entry.Body); err != nil {
						return err
					}
				}
			}
			if err := json.Unmarshal(replay, &results); err != nil {
				return fmt.Errorf("hosted: decode commit result: %w", err)
			}
			if len(results) != len(entries) {
				return errors.New("hosted: invalid stored commit result")
			}
			for i, result := range results {
				if result.Version == 0 {
					return errors.New("hosted: invalid stored commit result")
				}
				if entries[i].Operation == CommitDelete {
					if result.BodySHA256 != ([32]byte{}) {
						return errors.New("hosted: invalid stored delete result")
					}
				} else if result.BodySHA256 != sha256.Sum256(entries[i].Body) {
					return errors.New("hosted: invalid stored commit result")
				}
				if strings.HasPrefix(entries[i].ObjectID, "item.") && result.ChangeSeq <= 0 {
					return fmt.Errorf("%w: cached item commit has no change sequence", ErrStorage)
				}
			}
			return nil
		}
		if err := lockWriteTargets(ctx, q, vaultID, entries); err != nil {
			return err
		}
		if err := validateCommitPreconditionsTx(ctx, q, vaultID, entries); err != nil {
			return err
		}
		initialStorage := vault.StorageBytes
		results = make([]WriteResult, 0, len(entries))
		raisedGenerations := make(map[string]bool)
		for _, entry := range entries {
			var result WriteResult
			var err error
			if entry.Operation == CommitDelete {
				result, err = s.deleteObjectTx(ctx, q, &vault, vaultID, entry.ObjectID, entry.ExpectedVersion)
			} else {
				if strings.HasPrefix(entry.ObjectID, "compartment.") {
					current, err := q.SelectObject(ctx, repository.SelectObjectParams{VaultID: vaultID, ObjectID: entry.ObjectID})
					if err == nil {
						row, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{
							VaultID: vaultID, ObjectID: entry.ObjectID, Version: current.CurrentVersion,
						})
						if err == nil {
							stored, err := recordchain.ParseHeader(row.Body)
							next, nextErr := recordchain.ParseHeader(entry.Body)
							if err == nil && nextErr == nil {
								raisedGenerations[entry.ObjectID] = next.PolicyGeneration > stored.PolicyGeneration
							}
						}
					}
				}
				result, err = s.putObjectTx(ctx, q, &vault, account, vaultID, entry.ObjectID, entry.Body, entry.ExpectedVersion, entry.ExpectedVersion == 0, true)
			}
			if err != nil {
				var pending *OwnerReplacementPendingError
				if errors.As(err, &pending) {
					pendingErr = err
					return nil
				}
				return err
			}
			results = append(results, result)
		}
		for _, entry := range entries {
			if entry.ReviewedAuditSeq != nil {
				compartmentID := strings.TrimPrefix(entry.ObjectID, "compartment.")
				if err := q.RepairCompartmentFence(ctx, repository.RepairCompartmentFenceParams{VaultID: vaultID, CompartmentID: compartmentID}); err != nil {
					return err
				}
				continue
			}
			if entry.Operation == CommitPut && strings.HasPrefix(entry.ObjectID, "compartment.") {
				header, err := recordchain.ParseHeader(entry.Body)
				if err != nil {
					return fmt.Errorf("%w: %v", ErrInvalidObject, err)
				}
				compartmentID := strings.TrimPrefix(entry.ObjectID, "compartment.")
				if err := q.UpdateCompartmentPolicyGeneration(ctx, repository.UpdateCompartmentPolicyGenerationParams{
					VaultID: vaultID, CompartmentID: compartmentID, PolicyGeneration: int64(header.PolicyGeneration),
				}); err != nil {
					return err
				}
				if len(header.Audit) != 0 && header.Audit[len(header.Audit)-1].Type == recordchain.PrivateEventCheckpoint {
					if err := q.SetCompartmentResealRemaining(ctx, repository.SetCompartmentResealRemainingParams{
						VaultID: vaultID, CompartmentID: compartmentID, ResealRemaining: 0,
					}); err != nil {
						return err
					}
				}
				if raisedGenerations[entry.ObjectID] {
					if err := q.ClearCompartmentRotationPending(ctx, repository.ClearCompartmentRotationPendingParams{
						VaultID: vaultID, CompartmentID: compartmentID,
					}); err != nil {
						return err
					}
					objects, err := q.ListCompartmentItemObjectsForUpdate(ctx, repository.ListCompartmentItemObjectsForUpdateParams{
						VaultID: vaultID, CompartmentID: compartmentID,
					})
					if err != nil {
						return err
					}
					remaining := int32(0)
					for _, object := range objects {
						row, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{
							VaultID: vaultID, ObjectID: object.ObjectID, Version: object.CurrentVersion,
						})
						if err != nil {
							return fmt.Errorf("%w: read item for reseal count: %v", ErrStorage, err)
						}
						event, err := recordchain.ParseItemEvent(row.Body)
						if err != nil {
							return fmt.Errorf("%w: invalid item for reseal count", ErrStorage)
						}
						if event.PolicyGeneration < uint32(header.PolicyGeneration) {
							remaining++
						}
					}
					if err := q.SetCompartmentResealRemaining(ctx, repository.SetCompartmentResealRemainingParams{
						VaultID: vaultID, CompartmentID: compartmentID, ResealRemaining: remaining,
					}); err != nil {
						return err
					}
				}
			}
		}
		if err := q.UpdateVaultStorage(ctx, repository.UpdateVaultStorageParams{VaultID: vaultID, StorageBytes: vault.StorageBytes - initialStorage}); err != nil {
			return err
		}
		for i, entry := range entries {
			if err := s.insertSecurityEventTx(ctx, q, SecurityEvent{
				Type: SecurityEventAcceptedWrite, AccountID: account, VaultID: vaultID,
				ObjectID: entry.ObjectID, Action: "commit", Outcome: "accepted",
				Version: results[i].Version, BodySHA256: fmt.Sprintf("%x", results[i].BodySHA256),
			}); err != nil {
				return err
			}
		}
		return s.storeWriteResult(ctx, q, account, key, hash, results)
	})
	if pendingErr != nil {
		return nil, pendingErr
	}
	if err != nil {
		return nil, err
	}
	return results, nil
}

func (s *PostgresStore) HoldOwnerReplacement(ctx context.Context, account, vaultID string, request []byte, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	canonical, err := canonicalPendingReplacement(request)
	if err != nil {
		return ErrInvalidObject
	}
	return s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForUpdate(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.OwnerAccountID != account {
			return ErrNotFound
		}
		if vault.PendingOwnerReplacement.Valid {
			return errors.New("hosted: replacement pending")
		}
		expiresAt := now.Add(24 * time.Hour)
		if err := q.SetPendingOwnerReplacement(ctx, repository.SetPendingOwnerReplacementParams{
			VaultID: vaultID,
			PendingOwnerReplacement: pqtype.NullRawMessage{
				RawMessage: json.RawMessage(canonical),
				Valid:      true,
			},
			PendingExpiresAt: sql.NullTime{Time: expiresAt, Valid: true},
		}); err != nil {
			return err
		}
		return s.insertSecurityEventTx(ctx, q, SecurityEvent{
			Type: SecurityEventKey, AccountID: account, VaultID: vaultID,
			Action: "owner_replacement_hold", Outcome: "accepted",
		})
	})
}

func (s *PostgresStore) CancelOwnerReplacementContext(ctx context.Context, account, vaultID, pendingSHA256 string, signature []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForUpdate(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.OwnerAccountID != account || (vault.State != "active" && vault.State != "pending") {
			return ErrNotFound
		}
		if !vault.PendingOwnerReplacement.Valid {
			return ErrNotFound
		}
		if vault.PendingExpiresAt.Valid && !vault.PendingExpiresAt.Time.After(s.now()) {
			return ErrNotFound
		}
		pendingJSON, err := canonicalPendingReplacement(vault.PendingOwnerReplacement.RawMessage)
		if err != nil {
			return ErrInvalidObject
		}
		pendingHash := sha256.Sum256(pendingJSON)
		if pendingSHA256 != fmt.Sprintf("%x", pendingHash) {
			return ErrInvalidObject
		}
		if len(signature) != recordchain.ItemSignatureSize {
			return ErrUnauthorizedSigner
		}
		root, err := q.SelectObject(ctx, repository.SelectObjectParams{VaultID: vaultID, ObjectID: "root"})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		row, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{
			VaultID: vaultID, ObjectID: "root", Version: root.CurrentVersion,
		})
		if err != nil {
			return ErrStorage
		}
		fields, err := readRootPublicFields(row.Body)
		if err != nil {
			return ErrInvalidObject
		}
		publicKey, err := mldsa.NewPublicKey(mldsa.MLDSA65(), fields.Owner.SigPublic)
		if err != nil {
			return ErrUnauthorizedSigner
		}
		vaultIDBytes, err := hex.DecodeString(vaultID)
		if err != nil || len(vaultIDBytes) != len(enc.VaultID{}) {
			return ErrVaultIDMismatch
		}
		message := enc.Enc([]byte("foreversafe/v3/cancel-replacement"), vaultIDBytes, pendingHash[:])
		if err := mldsa.Verify(publicKey, message, signature, &mldsa.Options{Context: "foreversafe/v3/cancel"}); err != nil {
			return ErrUnauthorizedSigner
		}
		if err := q.ClearPendingOwnerReplacement(ctx, vaultID); err != nil {
			return err
		}
		return s.insertSecurityEventTx(ctx, q, SecurityEvent{
			Type: SecurityEventKey, AccountID: account, VaultID: vaultID,
			Action: "owner_replacement_cancel", Outcome: "accepted",
		})
	})
}

func (s *PostgresStore) CreateVaultAtomic(ctx context.Context, account, idempotencyKey, vaultID string, pending bool, entries []CommitEntry) ([]WriteResult, error) {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return nil, err
	}
	sum, err := createVaultRequestHash(vaultID, pending, entries)
	if err != nil {
		return nil, err
	}
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, entries, true)
	if err != nil {
		return nil, err
	}
	defer release()
	var results []WriteResult
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		hash, key := fmt.Sprintf("%x", sum), hexHash([]byte(idempotencyKey))
		replay, err := s.reserveWrite(ctx, q, account, key, hash)
		if err != nil {
			return err
		}
		if replay != nil {
			for _, entry := range entries {
				if err := validateObject(vaultID, entry.ObjectID, entry.Body); err != nil {
					return err
				}
			}
			if err := json.Unmarshal(replay, &results); err != nil {
				return fmt.Errorf("hosted: decode create result: %w", err)
			}
			if len(results) != len(entries) {
				return errors.New("hosted: invalid stored create result")
			}
			for i, result := range results {
				if result.Version == 0 || result.BodySHA256 != sha256.Sum256(entries[i].Body) {
					return errors.New("hosted: invalid stored create result")
				}
			}
			return nil
		}
		for _, entry := range entries {
			if err := validateObject(vaultID, entry.ObjectID, entry.Body); err != nil {
				return err
			}
		}
		if err := insertVaultInitial(ctx, q, vaultID, account, pending, s.now()); err != nil {
			return err
		}
		vault, err := q.SelectVaultForUpdate(ctx, vaultID)
		if err != nil {
			return err
		}
		results = make([]WriteResult, 0, len(entries))
		for _, entry := range entries {
			if strings.HasPrefix(entry.ObjectID, "compartment.") {
				compartmentID := strings.TrimPrefix(entry.ObjectID, "compartment.")
				if err := q.InsertCompartment(ctx, repository.InsertCompartmentParams{
					VaultID: vaultID, CompartmentID: compartmentID,
				}); err != nil {
					return err
				}
			}
			result, err := s.putObjectTx(ctx, q, &vault, account, vaultID, entry.ObjectID, entry.Body, 0, true, true)
			if err != nil {
				return err
			}
			results = append(results, result)
		}
		if err := q.UpdateVaultStorage(ctx, repository.UpdateVaultStorageParams{VaultID: vaultID, StorageBytes: vault.StorageBytes}); err != nil {
			return err
		}
		for i, entry := range entries {
			if err := s.insertSecurityEventTx(ctx, q, SecurityEvent{
				Type: SecurityEventAcceptedWrite, AccountID: account, VaultID: vaultID,
				ObjectID: entry.ObjectID, Action: "create", Outcome: "accepted",
				Version: results[i].Version, BodySHA256: fmt.Sprintf("%x", results[i].BodySHA256),
			}); err != nil {
				return err
			}
		}
		return s.storeWriteResult(ctx, q, account, key, hash, results)
	})
	if err != nil {
		return nil, err
	}
	return results, nil
}

func (s *PostgresStore) GetObject(ctx context.Context, account, vaultID, objectID string) (Object, error) {
	release, err := holdObjectAuthorization(s.authorization, account, vaultID, []CommitEntry{{ObjectID: objectID}}, false)
	if err != nil {
		return Object{}, err
	}
	defer release()
	var result Object
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		owner, err := s.lockObjectRelationship(ctx, q, account, vaultID, objectID, false)
		if err != nil {
			return err
		}
		vault, err := q.SelectVaultForShare(ctx, vaultID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if vault.OwnerAccountID != owner || (vault.State != "active" && vault.State != "pending") {
			return ErrNotFound
		}
		current, err := q.SelectObject(ctx, repository.SelectObjectParams{VaultID: vaultID, ObjectID: objectID})
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if current.State != "active" {
			return ErrNotFound
		}
		row, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{
			VaultID: vaultID, ObjectID: objectID, Version: current.CurrentVersion,
		})
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		result = Object{
			Body: bytes.Clone(row.Body), Size: int(row.SizeBytes), Version: uint64(row.Version),
		}
		sum := sha256.Sum256(row.Body)
		copy(result.BodySHA256[:], sum[:])
		parts := strings.SplitN(objectID, ".", 3)
		if len(parts) >= 2 && (parts[0] == "item" || parts[0] == "compartment") {
			compartment, err := q.SelectCompartmentForShare(ctx, repository.SelectCompartmentForShareParams{
				VaultID: vaultID, CompartmentID: parts[1],
			})
			if err == nil {
				result.RotationPending = compartment.RotationPendingSince.Valid
			}
		}
		return nil
	})
	return result, err
}

func (s *PostgresStore) GetObjectContext(ctx context.Context, account, vaultID, objectID string) (Object, error) {
	return s.GetObject(ctx, account, vaultID, objectID)
}

func (s *PostgresStore) ListObjectVersionsContext(ctx context.Context, account, vaultID, objectID string, page, size int) ([]ObjectVersionInfo, int64, error) {
	if page < 0 {
		page = 0
	}
	if size <= 0 {
		size = 20
	}
	if size > 1000 {
		size = 1000
	}
	release, err := holdHistoryAuthorization(s.authorization, account, vaultID, objectID)
	if err != nil {
		return nil, 0, err
	}
	defer release()
	var out []ObjectVersionInfo
	var total int64
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForShare(ctx, vaultID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if vault.OwnerAccountID != account || vault.State == "deleted" {
			return ErrNotFound
		}
		if _, err := q.SelectObject(ctx, repository.SelectObjectParams{VaultID: vaultID, ObjectID: objectID}); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		var rows []repository.ListObjectVersionsRow
		if int64(page) <= math.MaxInt64/int64(size) {
			rows, err = q.ListObjectVersions(ctx, repository.ListObjectVersionsParams{
				VaultID: vaultID, ObjectID: objectID, PageOffset: int64(page) * int64(size), PageSize: int32(size),
			})
			if err != nil {
				return err
			}
		}
		out = make([]ObjectVersionInfo, 0, len(rows))
		if len(rows) == 0 {
			// The vault lock blocks inserts; concurrent pruning can only leave an empty page empty.
			total, err = q.CountObjectVersions(ctx, repository.CountObjectVersionsParams{VaultID: vaultID, ObjectID: objectID})
			if err != nil {
				return err
			}
		} else {
			total = rows[0].TotalElements
		}
		for _, row := range rows {
			hash, err := hex.DecodeString(row.BodyHash)
			if err != nil {
				return ErrInvalidObject
			}
			info := ObjectVersionInfo{
				Version: uint64(row.Version), Size: int(row.SizeBytes),
				Operation: row.Operation, CreatedAt: row.CreatedAt,
			}
			copy(info.BodySHA256[:], hash)
			if row.AuthorAccountID.Valid {
				info.Author = row.AuthorAccountID.String
			}
			out = append(out, info)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return out, total, nil
}

func (s *PostgresStore) GetObjectVersionContext(ctx context.Context, account, vaultID, objectID string, version uint64) ([]byte, error) {
	release, err := holdHistoryAuthorization(s.authorization, account, vaultID, objectID)
	if err != nil {
		return nil, err
	}
	defer release()
	var out []byte
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForShare(ctx, vaultID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if vault.OwnerAccountID != account || vault.State == "deleted" {
			return ErrNotFound
		}
		row, err := q.SelectObjectBody(ctx, repository.SelectObjectBodyParams{
			VaultID: vaultID, ObjectID: objectID, Version: int64(version),
		})
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		out = bytes.Clone(row.Body)
		return nil
	})
	return out, err
}

func (s *PostgresStore) PutObjectContext(ctx context.Context, account, idempotencyKey, vaultID, objectID string, body []byte, expected uint64, create bool) (WriteResult, error) {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return WriteResult{}, err
	}
	return s.PutObject(ctx, account, idempotencyKey, vaultID, objectID, body, expected, create)
}

func (s *PostgresStore) SoftDeleteVault(ctx context.Context, vaultID, owner string) error {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return err
	}
	now := s.now()
	return s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		return q.SoftDeleteVault(ctx, repository.SoftDeleteVaultParams{
			VaultID:        vaultID,
			DeletedAt:      sql.NullTime{Time: now, Valid: true},
			PurgeAfter:     sql.NullTime{Time: now.Add(30 * 24 * time.Hour), Valid: true},
			OwnerAccountID: owner,
		})
	})
}

func (s *PostgresStore) RestoreVault(ctx context.Context, vaultID, owner string) error {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return err
	}
	return s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForShare(ctx, vaultID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if vault.OwnerAccountID != owner || vault.State != "deleted" {
			return ErrNotFound
		}
		return q.RestoreVault(ctx, repository.RestoreVaultParams{
			VaultID: vaultID, OwnerAccountID: owner,
		})
	})
}

func (s *PostgresStore) Prune(ctx context.Context, owner, vaultID, objectID string, beforeVersion, retentionFloor uint64) error {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return err
	}
	return s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForShare(ctx, vaultID)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if vault.OwnerAccountID != owner || vault.State != "active" {
			return ErrNotFound
		}
		current, err := q.SelectObject(ctx, repository.SelectObjectParams{
			VaultID: vaultID, ObjectID: objectID,
		})
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		if beforeVersion > uint64(current.CurrentVersion) {
			return ErrInvalidObject
		}
		if beforeVersion >= uint64(current.CurrentVersion) || beforeVersion <= retentionFloor {
			return ErrRetentionFloor
		}
		var freed int64
		if err := s.db.QueryRowContext(ctx,
			`SELECT COALESCE(SUM(size_bytes),0) FROM hosted_object_versions
			 WHERE vault_id=$1 AND object_id=$2 AND version<$3
			   AND created_at <= $4`,
			vaultID, objectID, beforeVersion, s.now().Add(-30*24*time.Hour)).Scan(&freed); err != nil {
			return err
		}
		if freed == 0 {
			return ErrRetentionFloor
		}
		if err := q.DeleteObjectVersionsBefore(ctx, repository.DeleteObjectVersionsBeforeParams{
			VaultID: vaultID, ObjectID: objectID, Version: int64(beforeVersion),
			CreatedBefore: s.now().Add(-30 * 24 * time.Hour),
		}); err != nil {
			return err
		}
		return q.UpdateVaultStorage(ctx, repository.UpdateVaultStorageParams{
			VaultID: vaultID, StorageBytes: -freed,
		})
	})
}

func insertVaultInitial(ctx context.Context, q repository.Querier, vaultID, owner string, pending bool, now time.Time) error {
	state := "active"
	var expires sql.NullTime
	if pending {
		state = "pending"
		expires = sql.NullTime{Time: now.Add(72 * time.Hour), Valid: true}
	}
	_, err := q.InsertVaultInitial(ctx, repository.InsertVaultInitialParams{
		VaultID: vaultID, OwnerAccountID: owner, State: state, CreatedAt: now,
		QuotaBytes: 5 << 30, PendingExpiresAt: expires,
	})
	if errors.Is(err, sql.ErrNoRows) {
		return ErrVersionConflict
	}
	return err
}

func (s *PostgresStore) CreateVaultContext(ctx context.Context, vaultID, owner string, pending bool) (VaultInfo, error) {
	now := s.now()
	err := s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		return insertVaultInitial(ctx, q, vaultID, owner, pending, now)
	})
	if err != nil {
		return VaultInfo{}, err
	}
	state := "active"
	if pending {
		state = "pending"
	}
	return VaultInfo{VaultID: vaultID, Owner: owner, State: state, CreatedAt: now, Pending: pending}, nil
}

func (s *PostgresStore) ActivateVaultContext(ctx context.Context, vaultID, owner string) error {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return err
	}
	result, err := s.db.ExecContext(ctx,
		`UPDATE hosted_vaults SET state='active', pending_expires_at=NULL
		 WHERE vault_id=$1 AND owner_account_id=$2 AND state='pending'
		   AND pending_expires_at IS NOT NULL AND pending_expires_at > $3`,
		vaultID, owner, s.now())
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return ErrNotFound
	}
	return nil
}

func (s *PostgresStore) ListVaultsContext(ctx context.Context, account string) ([]VaultInfo, error) {
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM hosted_vaults
		 WHERE owner_account_id=$1 AND state='pending'
		   AND pending_expires_at IS NOT NULL AND pending_expires_at <= $2`,
		account, s.now()); err != nil {
		return nil, err
	}
	rows, err := s.db.QueryContext(ctx,
		`SELECT vault_id, owner_account_id, state, created_at, deleted_at, storage_bytes
		 FROM hosted_vaults WHERE owner_account_id=$1 ORDER BY vault_id`, account)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := make([]VaultInfo, 0)
	for rows.Next() {
		var info VaultInfo
		var deleted sql.NullTime
		if err := rows.Scan(&info.VaultID, &info.Owner, &info.State, &info.CreatedAt, &deleted, &info.StorageBytes); err != nil {
			return nil, err
		}
		info.DeletedAt = deleted.Time
		info.Pending = info.State == "pending"
		out = append(out, info)
	}
	return out, rows.Err()
}

func (s *PostgresStore) GetVaultContext(ctx context.Context, account, vaultID string) (VaultInfo, []ObjectInfo, error) {
	var info VaultInfo
	var deleted sql.NullTime
	var pendingExpires sql.NullTime
	if _, err := s.db.ExecContext(ctx,
		`DELETE FROM hosted_vaults
		 WHERE vault_id=$1 AND owner_account_id=$2 AND state='pending'
		   AND pending_expires_at IS NOT NULL AND pending_expires_at <= $3`,
		vaultID, account, s.now()); err != nil {
		return VaultInfo{}, nil, err
	}
	err := s.db.QueryRowContext(ctx,
		`SELECT vault_id, owner_account_id, state, created_at, deleted_at, pending_expires_at, storage_bytes
		 FROM hosted_vaults WHERE vault_id=$1 AND owner_account_id=$2`,
		vaultID, account).Scan(&info.VaultID, &info.Owner, &info.State, &info.CreatedAt, &deleted, &pendingExpires, &info.StorageBytes)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return VaultInfo{}, nil, ErrNotFound
		}
		return VaultInfo{}, nil, err
	}
	info.DeletedAt = deleted.Time
	info.Pending = info.State == "pending"
	rows, err := s.db.QueryContext(ctx,
		`SELECT object_id, body_hash, size_bytes, state, updated_at, current_version
		 FROM hosted_objects WHERE vault_id=$1 ORDER BY object_id`, vaultID)
	if err != nil {
		return VaultInfo{}, nil, err
	}
	defer rows.Close()
	objects := make([]ObjectInfo, 0)
	for rows.Next() {
		var object ObjectInfo
		var hash string
		if err := rows.Scan(&object.ObjectID, &hash, &object.Size, &object.State, &object.UpdatedAt, &object.Version); err != nil {
			return VaultInfo{}, nil, err
		}
		copy(object.BodySHA256[:], []byte(hash))
		parts := strings.SplitN(object.ObjectID, ".", 3)
		if len(parts) >= 2 && (parts[0] == "item" || parts[0] == "compartment") {
			var pending sql.NullTime
			if err := s.db.QueryRowContext(ctx,
				`SELECT rotation_pending_since FROM hosted_compartments WHERE vault_id=$1 AND compartment_id=$2`,
				vaultID, parts[1]).Scan(&pending); err == nil {
				object.RotationPending = pending.Valid
				object.RotationPendingSince = pending.Time
			}
		}
		objects = append(objects, object)
	}
	return info, objects, rows.Err()
}

func (s *PostgresStore) ListObjectsContext(ctx context.Context, account, vaultID string) ([]ObjectInfo, error) {
	_, objects, err := s.GetVaultContext(ctx, account, vaultID)
	return objects, err
}

func (s *PostgresStore) ListCollaboratorsContext(ctx context.Context, account, vaultID, compartmentID string, page, size int) ([]CollaboratorInfo, int64, error) {
	release, err := holdPostgresRelationshipAuthorization(s.authorization, account, vaultID, compartmentID)
	if err != nil {
		return nil, 0, err
	}
	defer release()
	if page < 0 || size <= 0 || size > 1000 {
		return nil, 0, ErrInvalidObject
	}
	var result []CollaboratorInfo
	var total int64
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForShare(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.State != "active" && vault.State != "pending" {
			return ErrNotFound
		}
		if vault.OwnerAccountID != account {
			return ErrForbidden
		}
		if _, err := q.SelectCompartmentForShare(ctx, repository.SelectCompartmentForShareParams{VaultID: vaultID, CompartmentID: compartmentID}); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		total, err = q.CountActiveRelationships(ctx, repository.CountActiveRelationshipsParams{VaultID: vaultID, CompartmentID: compartmentID})
		if err != nil {
			return err
		}
		rows, err := q.ListActiveRelationships(ctx, repository.ListActiveRelationshipsParams{
			VaultID: vaultID, CompartmentID: compartmentID, PageOffset: int64(page) * int64(size), PageSize: int32(size),
		})
		if err != nil {
			return err
		}
		result = make([]CollaboratorInfo, 0, len(rows))
		for _, row := range rows {
			result = append(result, CollaboratorInfo{AccountID: row.AccountID, DisplayName: row.AccountID, AddedAt: row.AddedAt})
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return result, total, nil
}

func (s *PostgresStore) AddCollaboratorContext(ctx context.Context, account, vaultID, compartmentID, collaboratorID string, stepUp bool) error {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return err
	}
	if !stepUp {
		return ErrStepUpRequired
	}
	release, err := holdPostgresRelationshipAuthorization(s.authorization, account, vaultID, compartmentID)
	if err != nil {
		return err
	}
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForUpdate(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.State != "active" && vault.State != "pending" {
			return ErrNotFound
		}
		if vault.OwnerAccountID != account {
			return ErrForbidden
		}
		compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{VaultID: vaultID, CompartmentID: compartmentID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		now := s.now()
		if err := q.UpsertActiveRelationship(ctx, repository.UpsertActiveRelationshipParams{
			VaultID: vaultID, CompartmentID: compartmentID, AccountID: collaboratorID, AddedBy: account, AddedAt: now,
		}); err != nil {
			return err
		}
		auditSeq := compartment.LastAuditSeq + 1
		if err := q.InsertCompartmentAudit(ctx, repository.InsertCompartmentAuditParams{
			VaultID: vaultID, CompartmentID: compartmentID, AuditSeq: auditSeq,
			AuditType: "relationship_added", AuditAt: now,
			AccountID:   sql.NullString{String: collaboratorID, Valid: true},
			DisplayName: sql.NullString{String: collaboratorID, Valid: true},
		}); err != nil {
			return err
		}
		if err := q.UpdateCompartmentLastAudit(ctx, repository.UpdateCompartmentLastAuditParams{
			VaultID: vaultID, CompartmentID: compartmentID, LastAuditSeq: auditSeq,
		}); err != nil {
			return err
		}
		return s.insertSecurityEventTx(ctx, q, SecurityEvent{
			Type: SecurityEventRelationship, AccountID: account, VaultID: vaultID,
			ObjectID: compartmentID, Action: "add", Outcome: "accepted",
		})
	})
	release()
	if err != nil {
		return err
	}
	if s.authorization != nil {
		if err := s.authorization.AddCollaboratorManaged(compartmentID, collaboratorID, account, stepUp); err != nil {
			return ErrForbidden
		}
	}
	return nil
}

func (s *PostgresStore) RemoveCollaboratorContext(ctx context.Context, account, vaultID, compartmentID, collaboratorID string, stepUp bool) error {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return err
	}
	if !stepUp {
		return ErrStepUpRequired
	}
	release, err := holdPostgresRelationshipAuthorization(s.authorization, account, vaultID, compartmentID)
	if err != nil {
		return err
	}
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForUpdate(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.State != "active" && vault.State != "pending" {
			return ErrNotFound
		}
		if vault.OwnerAccountID != account {
			return ErrForbidden
		}
		relationship, err := q.SelectRelationshipForUpdate(ctx, repository.SelectRelationshipForUpdateParams{
			VaultID: vaultID, CompartmentID: compartmentID, AccountID: collaboratorID,
		})
		if errors.Is(err, sql.ErrNoRows) || relationship.RemovedAt.Valid {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		compartment, err := q.SelectCompartmentForUpdate(ctx, repository.SelectCompartmentForUpdateParams{VaultID: vaultID, CompartmentID: compartmentID})
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		now := s.now()
		if err := q.RemoveActiveRelationship(ctx, repository.RemoveActiveRelationshipParams{
			VaultID: vaultID, CompartmentID: compartmentID, AccountID: collaboratorID, RemovedAt: sql.NullTime{Time: now, Valid: true},
		}); err != nil {
			return err
		}
		auditSeq := compartment.LastAuditSeq + 1
		if err := q.InsertCompartmentAudit(ctx, repository.InsertCompartmentAuditParams{
			VaultID: vaultID, CompartmentID: compartmentID, AuditSeq: auditSeq,
			AuditType: "relationship_removed", AuditAt: now,
			AccountID:   sql.NullString{String: collaboratorID, Valid: true},
			DisplayName: sql.NullString{String: collaboratorID, Valid: true},
		}); err != nil {
			return err
		}
		if err := q.UpdateCompartmentLastAudit(ctx, repository.UpdateCompartmentLastAuditParams{
			VaultID: vaultID, CompartmentID: compartmentID, LastAuditSeq: auditSeq,
		}); err != nil {
			return err
		}
		if err := s.insertSecurityEventTx(ctx, q, SecurityEvent{
			Type: SecurityEventRelationship, AccountID: account, VaultID: vaultID,
			ObjectID: compartmentID, Action: "remove", Outcome: "accepted",
		}); err != nil {
			return err
		}
		return q.SetCompartmentRotationPending(ctx, repository.SetCompartmentRotationPendingParams{
			VaultID: vaultID, CompartmentID: compartmentID, RotationPendingSince: sql.NullTime{Time: now, Valid: true},
		})
	})
	release()
	if err != nil {
		return err
	}
	if s.authorization != nil {
		if err := s.authorization.RemoveCollaboratorManaged(compartmentID, collaboratorID, account, stepUp); err != nil {
			return ErrForbidden
		}
	}
	return nil
}

func (s *PostgresStore) ListCompartmentAuditContext(ctx context.Context, account, vaultID, compartmentID string, after int64) ([]AuditEntryInfo, int64, error) {
	if after < 0 {
		return nil, 0, ErrInvalidObject
	}
	release, err := holdPostgresRelationshipAuthorization(s.authorization, account, vaultID, compartmentID)
	if err != nil {
		return nil, 0, err
	}
	defer release()
	var result []AuditEntryInfo
	var next int64 = after
	err = s.txq.InTransaction(ctx, func(ctx context.Context, q repository.Querier) error {
		vault, err := q.SelectVaultForShare(ctx, vaultID)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if vault.State != "active" && vault.State != "pending" {
			return ErrNotFound
		}
		if vault.OwnerAccountID != account {
			return ErrForbidden
		}
		if _, err := q.SelectCompartmentForShare(ctx, repository.SelectCompartmentForShareParams{VaultID: vaultID, CompartmentID: compartmentID}); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return ErrNotFound
			}
			return err
		}
		rows, err := q.ListCompartmentAudit(ctx, repository.ListCompartmentAuditParams{VaultID: vaultID, CompartmentID: compartmentID, AuditSeq: after})
		if err != nil {
			return err
		}
		result = make([]AuditEntryInfo, 0, len(rows))
		for _, row := range rows {
			entry := AuditEntryInfo{AuditSeq: row.AuditSeq, Type: row.AuditType, At: row.AuditAt}
			if row.AccountID.Valid {
				value := row.AccountID.String
				entry.AccountID = &value
			}
			if row.DisplayName.Valid {
				value := row.DisplayName.String
				entry.DisplayName = &value
			}
			if row.PolicyGeneration.Valid {
				value := uint32(row.PolicyGeneration.Int64)
				entry.PolicyGeneration = &value
			}
			if row.HeaderSha256.Valid {
				raw, err := hex.DecodeString(row.HeaderSha256.String)
				if err == nil && len(raw) == 32 {
					var hash [32]byte
					copy(hash[:], raw)
					entry.HeaderSHA256 = &hash
				}
			}
			if row.RestoreEpoch.Valid {
				value := row.RestoreEpoch.Int64
				entry.RestoreEpoch = &value
			}
			result = append(result, entry)
			next = entry.AuditSeq
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return result, next, nil
}

func (s *PostgresStore) DeleteObjectContext(ctx context.Context, account, vaultID, objectID string) error {
	if err := s.checkRecoveryWrite(ctx); err != nil {
		return err
	}
	if !strings.HasPrefix(objectID, "compartment.") {
		return ErrInvalidObject
	}
	result, err := s.db.ExecContext(ctx,
		`UPDATE hosted_objects o SET state='deleted', updated_at=NOW()
		 FROM hosted_vaults v
		 WHERE o.vault_id=v.vault_id AND o.vault_id=$1 AND o.object_id=$2
		   AND v.owner_account_id=$3 AND v.state='active'`,
		vaultID, objectID, account)
	if err != nil {
		return err
	}
	affected, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if affected != 1 {
		return ErrNotFound
	}
	return nil
}
