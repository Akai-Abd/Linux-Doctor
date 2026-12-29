-- Additive retention audit-chain anchor hash so verify_audit_chain remains valid after cleanup (ADR-004, ADR-010).

ALTER TABLE retention_runs
    ADD COLUMN pruned_audit_anchor_hash TEXT;
