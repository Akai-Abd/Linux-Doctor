# ADR-010: Canonical Local SQLite Schema & Migrations

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** PRD §13.1, SRS §6.2, TDD §5.2–5.4

## Decision

Standardize on **immutable, checksum-verified migrations** in `migrations/` using **`INTEGER` Unix-ms UTC timestamps** (`ADR-009`) and **descriptive plural table names** reconciling PRD/SRS/TDD:

| Migration | Tables / Changes |
| :--- | :--- |
| `0001_initial.sql` | `schema_migrations`, `system_profiles`, `hardware_devices`, `diagnostic_scans`, `evidence_records`, `diagnostic_findings`, `finding_evidence`, `repair_transactions`, `repair_steps`, `repair_approvals`, `backup_records`, `rollback_records`, `audit_events` (with `previous_hash` + `event_hash` chain), `application_settings`, `notifications` |
| `0002_knowledge_cache.sql` | `knowledge_cache`, `playbook_cache` (with `signature`, `signer_id`, `content_hash`, `enabled`, `expires_at`) |
| `0003_repair_integrity.sql` | Additive repair-integrity indexes and `retention_runs` table (never modify `0001`–`0003` after release) |
| `0004_retention_audit_anchor.sql` | Adds nullable `retention_runs.pruned_audit_anchor_hash TEXT` to anchor `audit_events` hash-chain verification after prefix retention cleanup |

Key invariants:
- `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, bounded busy timeout.
- `repair_approvals` stores approval metadata, `plan_digest`, and expiry — **NEVER** the in-memory `authorization_token`.
- `audit_events` is append-only from application code and carries `previous_hash` / `event_hash` for tamper-evidence (SRS §6.2); retention cleanup prunes only the contiguous oldest prefix and records its tail hash in `retention_runs.pruned_audit_anchor_hash` so `verify_audit_chain` (and subsequent appends when empty) remain continuous.
- Database corruption or migration checksum mismatch enters read-only recovery/export mode — NEVER silently recreate the database.

## Consequences

- Eliminates the naming split (`profiles` vs `system_profiles`, `scans` vs `diagnostic_scans`, `backups` vs `backup_records`) while preserving `finding_evidence`, `rollback_records`, `repair_approvals`, and hash-chained `audit_events`.
