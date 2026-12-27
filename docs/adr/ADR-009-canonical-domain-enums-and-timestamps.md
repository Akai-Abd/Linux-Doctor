# ADR-009: Canonical Domain Enums, IDs & Timestamps

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** PRD §6.2/§7.3–7.4, SRS §4.4/§6.3/§10.2/§11, SAD §7.2/§11.1, TDD §2

## Decision

`crates/ld-domain` is the single source of truth for serialized enum values, IDs, and timestamps:

1. **IDs:** Opaque `Uuid` v4 newtypes (`#[serde(transparent)]`): `DeviceId`, `ScanId`, `FindingId`, `EvidenceId`, `RepairPlanId`, `RepairTransactionId`, `RepairStepId`, `BackupId`, `ProfileId`, `NotificationId`, `OperationId`, `AuditEventId`. Never embed hostnames, usernames, or serial numbers.
2. **Timestamps:** Canonical internal & SQLite wire format is **`UnixMillis(i64)` (UTC milliseconds)** (`INTEGER` in SQLite, integer in JSON). Convert to RFC 3339 / ISO 8601 UTC strictly at human-facing export/UI boundaries.
3. **Canonical enums (`#[serde(rename_all = "snake_case")]` unless noted):**
   - `Severity`: `info`, `low`, `medium`, `high`, `critical`
   - `Confidence`: `low`, `medium`, `high` (qualitative only — never invented percentages; attach `confidence_method` / `limitations` when `< high`)
   - `FindingStatus`: `open`, `acknowledged`, `resolved`, `dismissed`, `unable_to_verify`, `stale` (superset preserving SRS auditability + TDD staleness; `suppressed` aliases to `dismissed` in docs)
   - `ResultStatus`: `detected`, `suspected`, `not_detected`, `unknown`, `skipped`
   - `Availability`: `available`, `unavailable`, `permission_denied`, `not_applicable`, `unknown`
   - `ScanStatus`: `queued`, `running`, `completed`, `partial`, `cancelled`, `failed` (`partial` replaces `completed_with_errors` — means >=1 collector completed and >=1 failed/unavailable)
   - `RepairRisk`: `informational`, `low`, `medium`, `high`, `critical` (reconciles `read_only` -> `informational`, `moderate` -> `medium`, `destructive` -> `critical`; `critical` excluded from unattended automation)
   - `ReviewStatus`: `draft`, `submitted`, `automated_checks`, `sandbox_tests`, `maintainer_review`, `verified`, `rejected`, `deprecated` (aligns SRS §6.3 + PRD §10.2 community workflow)
   - `RepairTransactionState`: `planned`, `preflight`, `awaiting_approval`, `approved`, `executing`, `verifying`, `succeeded`, `partially_succeeded`, `failed`, `cancelled`, `rolling_back`, `rolled_back`, `rollback_failed`, `needs_manual_intervention`, `needs_recovery`
   - `RepairStepState`: `pending`, `checking`, `ready`, `executing`, `verifying`, `succeeded`, `failed`, `skipped`, `rolling_back`, `rolled_back`, `rollback_failed`
   - `InitSystem`: `systemd`, `open_rc`, `sys_v`, `unknown`
   - `PackageManagerKind`: `apt`, `dnf`, `zypper`, `pacman`, `apk`, `nix`, `portage`, `flatpak`, `snap`, `app_image`, `unknown` (includes PRD §5.10 / SAD §14.3 targets missing from TDD §2.3)
   - `DeviceClass`: `cpu`, `memory`, `pci`, `gpu`, `audio`, `network`, `storage`, `display`, `battery`, `usb`, `bluetooth`, `other`
   - `EvidenceSource`: `procfs`, `sysfs`, `journal`, `command`, `dbus`, `package_db`, `user_input`, `remote_knowledge`
   - `RedactionLevel`: `public`, `local_only`, `sensitive`
   - `DiagnosticCategory`: `system`, `cpu_memory`, `gpu_display`, `audio`, `storage`, `network`, `packages`, `boot_kernel`, `services`, `security`, `power`, `performance`
   - `ErrorCode` (`SCREAMING_SNAKE_CASE`): `INVALID_ARGUMENT`, `PLATFORM_UNSUPPORTED`, `CAPABILITY_UNAVAILABLE`, `PERMISSION_DENIED`, `AUTHORIZATION_REQUIRED`, `AUTHORIZATION_EXPIRED`, `PRECONDITION_FAILED`, `PACKAGE_MANAGER_LOCKED`, `DEVICE_NOT_FOUND`, `NOT_FOUND`, `CONFLICT`, `OPERATION_TIMEOUT`, `OPERATION_CANCELLED`, `AGENT_UNAVAILABLE`, `COLLECTOR_FAILED`, `RULE_EVALUATION_FAILED`, `UNSAFE_OPERATION`, `BACKUP_FAILED`, `OPERATION_FAILED`, `VERIFICATION_FAILED`, `ROLLBACK_FAILED`, `PLAYBOOK_INVALID`, `PLAYBOOK_DEPRECATED`, `DATABASE_UNAVAILABLE`, `DATABASE_MIGRATION_FAILED`, `NETWORK_UNAVAILABLE`, `REMOTE_SERVICE_UNAVAILABLE`, `RATE_LIMITED`, `INTERNAL_ERROR`.

## Consequences

- Zero enum drift across crates, SQLite rows, D-Bus payloads, and REST JSON.
- `ld-domain` requires zero OS, GUI, database, or network dependencies (only `serde`, `serde_json`, `uuid`).
