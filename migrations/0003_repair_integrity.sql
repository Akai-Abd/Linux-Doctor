-- Additive repair-integrity indexes and retention audit table (ADR-004, ADR-010).

CREATE INDEX idx_repair_approvals_tx
    ON repair_approvals(transaction_id, expires_at);

CREATE INDEX idx_backup_records_tx
    ON backup_records(transaction_id);

CREATE TABLE retention_runs (
    id TEXT PRIMARY KEY,
    ran_at INTEGER NOT NULL,
    evidence_deleted INTEGER NOT NULL,
    audit_deleted INTEGER NOT NULL,
    integrity_ok INTEGER NOT NULL CHECK (integrity_ok IN (0, 1))
);
