CREATE TABLE IF NOT EXISTS hosted_security_events (
    seq BIGSERIAL PRIMARY KEY,
    recorded_at TIMESTAMPTZ NOT NULL,
    event_type TEXT NOT NULL,
    account_id TEXT NOT NULL,
    vault_id TEXT NOT NULL,
    object_id TEXT,
    action TEXT,
    outcome TEXT,
    object_version BIGINT,
    body_sha256 TEXT,
    trace_id TEXT
);

CREATE INDEX IF NOT EXISTS hosted_security_events_vault_seq
    ON hosted_security_events(vault_id, seq);
