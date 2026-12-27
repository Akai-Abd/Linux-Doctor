# ADR-004: Local-First SQLite with WAL Mode & Backup Location

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** SAD `ADR-004` & §13.2, TDD §1.3 & §5 & `ADR-008`

## Decision

1. Use **SQLite** as the default local persistence store at `${XDG_STATE_HOME:-~/.local/state}/linux-doctor/linux-doctor.db`.
2. Enforce directory permissions `0700`, file permissions `0600`, `PRAGMA foreign_keys = ON`, `PRAGMA journal_mode = WAL`, and a bounded busy timeout.
3. Validate WAL compatibility on the host filesystem at startup; if the filesystem refuses WAL (e.g., certain network mounts), fail visibly or fall back with logged warning rather than silently corrupting state.
4. Store targeted configuration backups under `${XDG_STATE_HOME:-~/.local/state}/linux-doctor/backups/` (`0700` dir, `0600` files) with SHA-256 checksums and user-visible storage controls.
5. Default retention: `30 days` for raw evidence, `>= 180 days` for repair audit events; never delete backups referenced by nonterminal repair transactions; run cleanup only after a successful integrity check.
6. Keep database transactions short; never hold a write transaction while calling the privileged agent or running collectors.

## Consequences

- Core diagnostics and history work 100% offline with zero external database dependency.
- Migrations are checksum-verified and immutable after release (see `ADR-010`).
