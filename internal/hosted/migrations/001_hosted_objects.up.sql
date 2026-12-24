CREATE TABLE IF NOT EXISTS hosted_vaults (
    vault_id TEXT PRIMARY KEY,
    owner_account_id TEXT NOT NULL,
    state TEXT NOT NULL CHECK (state IN ('pending','active','suspended','deleted','orphaned')),
    created_at TIMESTAMPTZ NOT NULL,
    deleted_at TIMESTAMPTZ,
    purge_after TIMESTAMPTZ,
    pending_expires_at TIMESTAMPTZ,
    pending_owner_replacement JSONB,
    storage_bytes BIGINT NOT NULL DEFAULT 0,
    quota_bytes BIGINT NOT NULL
);

CREATE TABLE IF NOT EXISTS hosted_compartments (
    vault_id TEXT NOT NULL REFERENCES hosted_vaults(vault_id) ON DELETE RESTRICT,
    compartment_id TEXT NOT NULL,
    change_seq BIGINT NOT NULL DEFAULT 0,
    policy_generation BIGINT NOT NULL DEFAULT 1,
    owner_epoch BIGINT NOT NULL DEFAULT 0,
    slot_state JSONB NOT NULL DEFAULT '[]'::jsonb,
    rotation_pending_since TIMESTAMPTZ,
    reseal_remaining INTEGER NOT NULL DEFAULT 0,
    restore_fence BOOLEAN NOT NULL DEFAULT FALSE,
    items_count INTEGER NOT NULL DEFAULT 0,
    last_audit_seq BIGINT NOT NULL DEFAULT 0,
    PRIMARY KEY (vault_id, compartment_id)
);

CREATE TABLE IF NOT EXISTS hosted_objects (
    vault_id TEXT NOT NULL REFERENCES hosted_vaults(vault_id) ON DELETE RESTRICT,
    object_id TEXT NOT NULL,
    current_version BIGINT NOT NULL DEFAULT 0,
    state TEXT NOT NULL CHECK (state IN ('active','deleted')),
    body_hash TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    kind TEXT NOT NULL CHECK (kind IN ('root','compartment','item')),
    event_hash TEXT,
    event_kind TEXT,
    change_seq BIGINT,
    chain_seq BIGINT,
    chain_head TEXT,
    updated_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (vault_id, object_id)
);

CREATE TABLE IF NOT EXISTS hosted_object_versions (
    vault_id TEXT NOT NULL,
    object_id TEXT NOT NULL,
    version BIGINT NOT NULL,
    body BYTEA NOT NULL,
    body_hash TEXT NOT NULL,
    size_bytes BIGINT NOT NULL,
    event_hash TEXT,
    author_account_id TEXT,
    operation TEXT NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (vault_id, object_id, version),
    FOREIGN KEY (vault_id, object_id) REFERENCES hosted_objects(vault_id, object_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS hosted_relationships (
    vault_id TEXT NOT NULL,
    compartment_id TEXT NOT NULL,
    account_id TEXT NOT NULL,
    added_by TEXT NOT NULL,
    added_at TIMESTAMPTZ NOT NULL,
    removed_at TIMESTAMPTZ,
    PRIMARY KEY (vault_id, compartment_id, account_id),
    FOREIGN KEY (vault_id, compartment_id) REFERENCES hosted_compartments(vault_id, compartment_id) ON DELETE RESTRICT
);

CREATE TABLE IF NOT EXISTS hosted_idempotency (
    account_id TEXT NOT NULL,
    key_hash TEXT NOT NULL,
    request_hash TEXT NOT NULL,
    stored_result JSONB NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    PRIMARY KEY (account_id, key_hash)
);

CREATE TABLE IF NOT EXISTS hosted_service_state (
    singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK (singleton),
    restore_epoch BIGINT NOT NULL DEFAULT 0
);

INSERT INTO hosted_service_state(singleton, restore_epoch) VALUES (TRUE, 0)
ON CONFLICT (singleton) DO NOTHING;

CREATE TABLE IF NOT EXISTS hosted_change_entries (
    vault_id TEXT NOT NULL,
    compartment_id TEXT NOT NULL,
    change_seq BIGINT NOT NULL,
    object_id TEXT NOT NULL,
    object_version BIGINT NOT NULL,
    kind TEXT NOT NULL,
    restore_epoch BIGINT NOT NULL,
    PRIMARY KEY (vault_id, compartment_id, change_seq)
);
