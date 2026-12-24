-- name: SelectVault :one
SELECT *
FROM hosted_vaults
WHERE vault_id = $1;

-- name: SelectObject :one
SELECT *
FROM hosted_objects
WHERE vault_id = $1 AND object_id = $2;

-- name: CountItemObjects :one
SELECT COUNT(*)
FROM hosted_objects
WHERE vault_id = $1
  AND kind = 'item'
  AND object_id LIKE 'item.' || $2 || '.%';

-- name: SelectObjectForUpdate :one
SELECT *
FROM hosted_objects
WHERE vault_id = $1 AND object_id = $2
FOR UPDATE;

-- name: SelectObjectBody :one
SELECT body, body_hash, size_bytes, version
FROM hosted_object_versions
WHERE vault_id = $1 AND object_id = $2 AND version = $3;

-- name: SelectObjectVersion :one
SELECT *
FROM hosted_object_versions
WHERE vault_id = $1 AND object_id = $2 AND version = $3;

-- name: ListCompartmentItemObjectsForUpdate :many
SELECT *
FROM hosted_objects
WHERE vault_id = sqlc.arg('vault_id')::text
  AND LEFT(object_id, LENGTH('item.' || sqlc.arg('compartment_id')::text || '.')) =
      'item.' || sqlc.arg('compartment_id')::text || '.'
ORDER BY object_id
FOR UPDATE;

-- name: ListCompartmentChangeObjects :many
SELECT DISTINCT object_id
FROM hosted_change_entries
WHERE vault_id = sqlc.arg('vault_id')::text
  AND LEFT(object_id, LENGTH('item.' || sqlc.arg('compartment_id')::text || '.')) =
      'item.' || sqlc.arg('compartment_id')::text || '.';

-- name: IndexLegacyObject :execrows
UPDATE hosted_objects
SET event_hash = $4, event_kind = $5, change_seq = $6
WHERE vault_id = $1 AND object_id = $2 AND current_version = $3
  AND event_hash IS NULL AND event_kind IS NULL AND change_seq IS NULL;

-- name: IndexLegacyObjectVersion :execrows
UPDATE hosted_object_versions SET event_hash = $4
WHERE vault_id = $1 AND object_id = $2 AND version = $3 AND event_hash IS NULL;

-- name: ListObjectVersions :many
SELECT version, body_hash, size_bytes, operation, author_account_id, created_at, COUNT(*) OVER () AS total_elements
FROM hosted_object_versions
WHERE vault_id = $1 AND object_id = $2
ORDER BY version DESC
OFFSET sqlc.arg('page_offset')::bigint
LIMIT sqlc.arg('page_size')::integer;

-- name: CountObjectVersions :one
SELECT COUNT(*)
FROM hosted_object_versions
WHERE vault_id = $1 AND object_id = $2;

-- name: InsertObjectVersion :exec
INSERT INTO hosted_object_versions (
    vault_id, object_id, version, body, body_hash, size_bytes,
    event_hash, author_account_id, operation, created_at
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: SelectIdempotency :one
SELECT request_hash, stored_result, expires_at
FROM hosted_idempotency
WHERE account_id = $1 AND key_hash = $2
FOR UPDATE;

-- name: ReserveIdempotency :one
INSERT INTO hosted_idempotency(account_id, key_hash, request_hash, stored_result, expires_at)
VALUES ($1, $2, $3, '{}'::jsonb, $4)
ON CONFLICT (account_id, key_hash) DO NOTHING
RETURNING account_id;

-- name: UpsertIdempotency :exec
INSERT INTO hosted_idempotency(account_id, key_hash, request_hash, stored_result, expires_at)
VALUES ($1, $2, $3, $4, $5)
ON CONFLICT (account_id, key_hash) DO UPDATE SET
    request_hash = EXCLUDED.request_hash,
    stored_result = EXCLUDED.stored_result,
    expires_at = EXCLUDED.expires_at;
-- sqlc: preserve

-- name: SelectVaultForShare :one
SELECT *
FROM hosted_vaults
WHERE vault_id = $1
FOR SHARE;

-- name: SelectVaultForUpdate :one
SELECT *
FROM hosted_vaults
WHERE vault_id = $1
FOR UPDATE;

-- name: SelectActiveRelationshipForShare :one
SELECT *
FROM hosted_relationships
WHERE vault_id = $1 AND compartment_id = $2 AND account_id = $3 AND removed_at IS NULL
FOR SHARE;

-- name: SelectRelationshipForUpdate :one
SELECT *
FROM hosted_relationships
WHERE vault_id = $1 AND compartment_id = $2 AND account_id = $3
FOR UPDATE;

-- name: SelectCompartmentForUpdate :one
SELECT *
FROM hosted_compartments
WHERE vault_id = $1 AND compartment_id = $2
FOR UPDATE;

-- name: SelectCompartmentForShare :one
SELECT *
FROM hosted_compartments
WHERE vault_id = $1 AND compartment_id = $2
FOR SHARE;

-- name: InsertVault :exec
INSERT INTO hosted_vaults(
    vault_id, owner_account_id, state, created_at, quota_bytes
) VALUES ($1, $2, 'active', $3, $4);

-- name: InsertCompartment :exec
INSERT INTO hosted_compartments(vault_id, compartment_id)
VALUES ($1, $2);

-- name: InsertVaultInitial :one
INSERT INTO hosted_vaults(
    vault_id, owner_account_id, state, created_at, quota_bytes, pending_expires_at
) VALUES ($1, $2, $3, $4, $5, $6)
ON CONFLICT (vault_id) DO NOTHING
RETURNING vault_id;

-- name: InsertObject :exec
INSERT INTO hosted_objects(
    vault_id, object_id, current_version, state, body_hash, size_bytes,
    kind, updated_at, event_hash, event_kind, change_seq
) VALUES ($1, $2, $3, 'active', $4, $5, $6, $7, $8, $9, $10);

-- name: UpdateObject :exec
UPDATE hosted_objects
SET current_version = $3, body_hash = $4, size_bytes = $5, updated_at = $6,
    event_hash = $7, event_kind = $8, change_seq = $9
WHERE vault_id = $1 AND object_id = $2;

-- name: MarkObjectDeleted :exec
UPDATE hosted_objects
SET current_version = $3, state = 'deleted', body_hash = '', size_bytes = 0, updated_at = $4
WHERE vault_id = $1 AND object_id = $2;

-- name: UpdateVaultStorage :exec
UPDATE hosted_vaults
SET storage_bytes = storage_bytes + $2
WHERE vault_id = $1;

-- name: SetPendingOwnerReplacement :exec
UPDATE hosted_vaults
SET pending_owner_replacement = $2, pending_expires_at = $3
WHERE vault_id = $1;

-- name: ClearPendingOwnerReplacement :exec
UPDATE hosted_vaults
SET pending_owner_replacement = NULL, pending_expires_at = NULL
WHERE vault_id = $1;

-- name: SoftDeleteVault :exec
UPDATE hosted_vaults
SET state = 'deleted', deleted_at = $2, purge_after = $3
WHERE vault_id = $1 AND owner_account_id = $4 AND state = 'active';

-- name: RestoreVault :exec
UPDATE hosted_vaults
SET state = 'active', deleted_at = NULL, purge_after = NULL
WHERE vault_id = $1 AND owner_account_id = $2 AND state = 'deleted';

-- name: DeleteObjectVersionsBefore :exec
DELETE FROM hosted_object_versions
WHERE vault_id = $1 AND object_id = $2 AND version < $3
  AND created_at <= sqlc.arg('created_before')::timestamptz;

-- name: InsertChangeEntry :exec
INSERT INTO hosted_change_entries(
    vault_id, compartment_id, change_seq, object_id, object_version, kind, restore_epoch
) VALUES ($1, $2, $3, $4, $5, $6, $7);

-- name: AdvanceCompartmentChangeSeq :one
UPDATE hosted_compartments
SET change_seq = change_seq + 1
WHERE vault_id = $1 AND compartment_id = $2
RETURNING change_seq, policy_generation, owner_epoch, reseal_remaining, restore_fence;

-- name: HasUnreconciledItemChanges :one
SELECT EXISTS (
    SELECT 1
    FROM hosted_objects AS o
    LEFT JOIN hosted_object_versions AS v
        ON v.vault_id = o.vault_id AND v.object_id = o.object_id AND v.version = o.current_version
    LEFT JOIN hosted_change_entries AS c
        ON c.vault_id = o.vault_id AND c.compartment_id = sqlc.arg('compartment_id')::text
        AND c.change_seq = o.change_seq
    WHERE o.vault_id = sqlc.arg('vault_id')::text
      AND LEFT(o.object_id, LENGTH('item.' || sqlc.arg('compartment_id')::text || '.')) =
          'item.' || sqlc.arg('compartment_id')::text || '.'
      AND (
          o.kind <> 'item' OR o.state <> 'active' OR o.current_version < 1 OR o.size_bytes < 0 OR
          o.change_seq IS NULL OR o.change_seq < 1 OR o.change_seq > sqlc.arg('head_seq')::bigint OR
          o.event_kind IS NULL OR o.event_kind NOT IN ('put', 'tombstone', 'rekey') OR
          o.event_hash IS NULL OR o.event_hash !~ '^[0-9a-f]{64}$' OR
          v.version IS NULL OR v.event_hash IS DISTINCT FROM o.event_hash OR
          v.body_hash IS DISTINCT FROM o.body_hash OR v.size_bytes IS DISTINCT FROM o.size_bytes OR
          c.object_id IS DISTINCT FROM o.object_id OR
          c.object_version IS DISTINCT FROM o.current_version OR c.kind IS DISTINCT FROM o.event_kind
      )
);

-- name: ListLatestItemChanges :many
SELECT object_id, current_version, event_hash, size_bytes, change_seq, event_kind
FROM hosted_objects
WHERE vault_id = sqlc.arg('vault_id')::text
  AND LEFT(object_id, LENGTH('item.' || sqlc.arg('compartment_id')::text || '.')) =
      'item.' || sqlc.arg('compartment_id')::text || '.'
  AND change_seq > sqlc.arg('after_seq')::bigint
ORDER BY change_seq
LIMIT sqlc.arg('page_limit')::integer;

-- name: SelectServiceState :one
SELECT restore_epoch FROM hosted_service_state WHERE singleton = TRUE;

-- name: SelectServiceStateForShare :one
SELECT restore_epoch FROM hosted_service_state WHERE singleton = TRUE FOR SHARE;

-- name: AdvanceRestoreEpoch :one
UPDATE hosted_service_state
SET restore_epoch = restore_epoch + 1
WHERE singleton = TRUE
RETURNING restore_epoch;

-- name: FenceCompartment :exec
UPDATE hosted_compartments
SET restore_fence = TRUE
WHERE vault_id = $1 AND compartment_id = $2;

-- name: RepairCompartmentFence :exec
UPDATE hosted_compartments
SET restore_fence = FALSE, reseal_remaining = 0
WHERE vault_id = $1 AND compartment_id = $2;

-- name: UpdateCompartmentPolicyGeneration :exec
UPDATE hosted_compartments
SET policy_generation = $3
WHERE vault_id = $1 AND compartment_id = $2;

-- name: UpsertActiveRelationship :exec
INSERT INTO hosted_relationships(vault_id, compartment_id, account_id, added_by, added_at, removed_at)
VALUES ($1, $2, $3, $4, $5, NULL)
ON CONFLICT (vault_id, compartment_id, account_id) DO UPDATE
SET removed_at = NULL, added_by = EXCLUDED.added_by, added_at = EXCLUDED.added_at;

-- name: RemoveActiveRelationship :exec
UPDATE hosted_relationships
SET removed_at = $4
WHERE vault_id = $1 AND compartment_id = $2 AND account_id = $3 AND removed_at IS NULL;

-- name: ListActiveRelationships :many
SELECT *
FROM hosted_relationships
WHERE vault_id = $1 AND compartment_id = $2 AND removed_at IS NULL
ORDER BY account_id
OFFSET sqlc.arg('page_offset')::bigint
LIMIT sqlc.arg('page_size')::integer;

-- name: CountActiveRelationships :one
SELECT COUNT(*)
FROM hosted_relationships
WHERE vault_id = $1 AND compartment_id = $2 AND removed_at IS NULL;

-- name: InsertCompartmentAudit :exec
INSERT INTO hosted_compartment_audit(
  vault_id, compartment_id, audit_seq, audit_type, audit_at,
  account_id, display_name, policy_generation, header_sha256, restore_epoch
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: ListCompartmentAudit :many
SELECT *
FROM hosted_compartment_audit
WHERE vault_id = $1 AND compartment_id = $2 AND audit_seq > $3
ORDER BY audit_seq;

-- name: UpdateCompartmentLastAudit :exec
UPDATE hosted_compartments
SET last_audit_seq = $3
WHERE vault_id = $1 AND compartment_id = $2;

-- name: SetCompartmentRotationPending :exec
UPDATE hosted_compartments
SET rotation_pending_since = $3
WHERE vault_id = $1 AND compartment_id = $2;

-- name: ClearCompartmentRotationPending :exec
UPDATE hosted_compartments
SET rotation_pending_since = NULL
WHERE vault_id = $1 AND compartment_id = $2;

-- name: InsertSecurityEvent :exec
INSERT INTO hosted_security_events(
    recorded_at, event_type, account_id, vault_id, object_id,
    action, outcome, object_version, body_sha256, trace_id
) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10);

-- name: ListSecurityEvents :many
SELECT *
FROM hosted_security_events
WHERE vault_id = $1
ORDER BY seq
LIMIT $2;

-- name: PurgeSecurityEventsBefore :exec
DELETE FROM hosted_security_events
WHERE recorded_at < $1;

-- name: SetCompartmentResealRemaining :exec
UPDATE hosted_compartments
SET reseal_remaining = $3
WHERE vault_id = $1 AND compartment_id = $2;

-- name: DecrementCompartmentResealRemaining :exec
UPDATE hosted_compartments
SET reseal_remaining = GREATEST(reseal_remaining - 1, 0)
WHERE vault_id = $1 AND compartment_id = $2;
