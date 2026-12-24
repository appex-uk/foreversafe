CREATE TABLE IF NOT EXISTS hosted_compartment_audit (
    vault_id TEXT NOT NULL REFERENCES hosted_vaults(vault_id) ON DELETE RESTRICT,
    compartment_id TEXT NOT NULL,
    audit_seq BIGINT NOT NULL,
    audit_type TEXT NOT NULL,
    audit_at TIMESTAMPTZ NOT NULL,
    account_id TEXT,
    display_name TEXT,
    policy_generation BIGINT,
    header_sha256 TEXT,
    restore_epoch BIGINT,
    PRIMARY KEY (vault_id, compartment_id, audit_seq),
    FOREIGN KEY (vault_id, compartment_id) REFERENCES hosted_compartments(vault_id, compartment_id) ON DELETE RESTRICT
);
