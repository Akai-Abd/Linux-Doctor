# Changelog

All notable changes to **Linux Doctor** are documented in this file.

The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

### Security
- Upgraded `zbus` from `5.19.0` to `6.9.0` (`default-features = false, features = ["tokio", "service"]`) to resolve `RUSTSEC-2026-0724` (`GHSA-pw6x-mf6v-82h4`, D-Bus unknown-header-field DoS) and eliminate the unmaintained-crate warnings for `zbus_names`, `zvariant`, and `zvariant_derive` (now absent from `Cargo.lock`). Adapted `apps/privileged-agent` to infallible `zbus::connection::Builder::{system, name, serve_at}` calls (errors reported by `.build().await?`) and updated `ld-agent-client::map_zbus_error` to match `zbus::Error::FDO` variants (`AccessDenied`, `InvalidArgs`, `UnknownMethod`) alongside `MethodError` with unit tests preserving existing `ErrorCode` mappings and no D-Bus contract changes. The pre-existing `RUSTSEC-2024-0449` (`unsafe-libyaml 0.2.11` via `serde_yaml_ng 0.10.0`) unmaintained warning remains unchanged.
- Hardened the Task 6 `org.linuxdoctor.Agent1` privileged-agent foundation (`56/56` workspace tests passing across 28 targets; 4 Critical and 7 Important findings from adversarial security review resolved before merging to `main`):
  - `ld-agent`: Replaced prefix-heuristic/denylist gating with a compiled `OperationSpec` registry (explicit `polkit_action_id`, zero mutating ops registered by default); enforced `O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC` FD checks + parent-dir `sync_all()` on the recovery journal; added bounded journal loading (`MAX_JOURNAL_BYTES = 16 MiB`, `MAX_JOURNAL_LINE_BYTES = 16 KiB`, `MAX_JOURNAL_ENTRIES = 10_000`); capped in-memory audit log (`VecDeque`, `MAX_AUDIT_EVENTS = 1_000`) and active tokens (`MAX_ACTIVE_TOKENS = 64` with expiry pruning); switched token TTL checks to monotonic `Instant`; added `Semaphore(16)` concurrency limit and caller `owner_sender` scoping on `cancel_transaction`, `get_operation_status`, and `get_audit_events`.
  - `ld-agent-protocol`: Enforced strict ASCII `is_valid_request_id` validation *before* protocol-version checks to block log injection and oversized reflection; added `is_valid_operation_id`, `is_valid_plan_digest`, and typed request DTOs (`SnapshotRequest`, `VerifyOperationRequest`, `TransactionIdRequest`, `AuditQueryRequest`).
  - `ld-agent-client`: Added UUID v4 `request_id`, `10s` `tokio::time::timeout`, `1 MiB` reply cap, protocol-version and `request_id` echo checks, and `map_zbus_error` with `retryable: false` on timeout/access-denied.
  - `apps/privileged-agent` & packaging: Handled both `SIGTERM` and `SIGINT` for graceful shutdown; added D-Bus on-demand activation file `packaging/dbus/org.linuxdoctor.Agent1.service`; hardened `packaging/systemd/linux-doctor-agent.service` (`StateDirectoryMode=0700`, `UMask=0077`, empty `CapabilityBoundingSet`, `PrivateDevices`, `RestrictNamespaces`, `RestrictRealtime`, `MemoryDenyWriteExecute`, `ProtectClock`/`Hostname`/`KernelLogs`/`Proc`, `SystemCallFilter=@system-service`, `MemoryMax=64M`, `TasksMax=16`, `LimitNOFILE=256`).
- Upgraded `rusqlite` from `0.37` (`libsqlite3-sys 0.35.0`) to `0.44` (SQLite `3.54+`) to resolve `RUSTSEC-2026-0459` (`CVE-2026-119375`, uninitialized WAL page-cache memory exposure). Bumped workspace MSRV from `1.85` to `1.89` as required by the patched `rusqlite`/`libsqlite3-sys` releases.

### Fixed
- Addressed 11 review findings on `feat/tdd-tasks-2-5` (`49/49` tests passing across 10 crates):
  - `ld-config`: Hardened `redact_text` for `authorization_token`/JSON-quoted/quoted secrets, `Basic` auth, PEM private keys, `/root/...` paths, hyphen-separated MACs, and RFC-compliant IPv6 (`::`, `%zone`, `::ffff:a.b.c.d`) validated with `std::net::Ipv6Addr`.
  - `ld-reporting`: Redacted JSON object keys, sensitive key-name values, `ev.key`/`ev.unit`, and added `LocalOnly` exclusion test coverage.
  - `ld-rules`: Removed `Box::leak` in `YamlRule` by returning borrowed `&str`/`Vec<&str>` from `DiagnosticRule`; rejected non-finite thresholds (`.nan`), contradictory `exists: false` + value comparisons, and undeclared `when` keys; guarded `not_equals` against mismatched JSON types.
  - `ld-collectors`: Wrapped remaining 6 collectors in `spawn_blocking` + `tokio::time::timeout` with `timeout_ms > 0` validation; tightened ALSA card header matching; tracked `gpu.unbound_card_count` and propagated DRM/uevent errors instead of silently returning empty drivers.
  - `ld-storage`: Created new DB dir (`0700`) and file (`0600`) with explicit creation modes; ran multi-row `PRAGMA integrity_check` on `open()` before migrations; held one lock across integrity check & retention cleanup; rejected `raw_evidence_days == 0` and empty table identifiers.
  - `ld-diagnostics`: Counted `coverage.unknown_checks` after deduplication and added best-effort `finish_scan(Failed)` transition when persistence fails after `create_scan`.

### Added
- Closed Task 6 I8 wire and client test gaps (`69/69` workspace tests passing across `29` targets):
  - `crates/ld-agent-client/src/lib.rs`: Added `10` unit tests covering `decode_response` (valid `ok: true`, structured `AppError` passthrough, oversized reply, malformed JSON, wrong `protocol_version`, mismatched `request_id`, empty `data`/`error`) and `map_zbus_error` (`zbus::Error::FDO` and `MethodError` mappings plus generic fallbacks).
  - `crates/ld-agent/tests/dbus_wire_tests.rs`: Added `3` live isolated private `dbus-daemon` tests exercising all 10 canonical `ADR-011` methods over the wire with cross-sender audit isolation, `OperationTimeout` (`retryable: false`) on slow handlers, introspection verification, and delivery of all 3 signals (`OperationProgress`, `OperationCompleted`, `AgentStateChanged`).
- Completed TDD Plan Task 6 foundation on branch `feat/tdd-task-6-agent`, merged to `main` after adversarial security hardening (`56/56` workspace tests passing across 14 members; **zero mutating operations registered yet**):
  - `crates/ld-agent-protocol`: Versioned `org.linuxdoctor.Agent1` DTOs (`ADR-011`), `decode_request` (`1 MiB` pre-parse limit, version check, `request_id` `1..=128`), and redacted `Debug` impls.
  - `crates/ld-agent-client`: `AgentClient` trait and `DbusAgentClient` over `zbus` (`5.19`).
  - `crates/ld-agent`: `AgentCore` with `Authorizer` trait, fail-closed `DenyAllAuthorizer`, bus-sender-verified caller identity, short-lived single-use in-memory capability tokens (burned on mismatch), append-only `0700`/`0600` recovery journal transitioning interrupted `"executing"` entries to `"needs_recovery"`, cursor-paginated audit events, and `zbus` `AgentDbusInterface` exposing all 10 canonical `ADR-011` methods + 3 signals.
  - `apps/privileged-agent`: On-demand D-Bus system service binary failing closed until Polkit system auth and reviewed operations are wired.
  - Hardened packaging configs: `packaging/systemd/linux-doctor-agent.service` (no network access, strict sandbox), `packaging/dbus/org.linuxdoctor.Agent1.conf`, `packaging/dbus/org.linuxdoctor.Agent1.service` (on-demand activation), and `packaging/polkit/org.linuxdoctor.agent.policy` (4 narrowly scoped actions, validated with `xmllint --noout --valid`).
- Completed TDD Plan Tasks 2–5 on `feat/tdd-tasks-2-5` (merged to `main`):
  - `crates/ld-contracts`: `RequestEnvelope`, `ApiResponseEnvelope`, `EventEnvelope`, `DiagnosticService`/`RepairService` traits, `1 MiB` size validation, and JSON schema (`schemas/request-envelope.schema.json`).
  - `crates/ld-config`: Offline-first TOML `AppConfig` (rejecting zero timeouts and `audit_retention_days < 180`) and `redact_text` masking home paths, IPv4/IPv6, MAC addresses, and secrets.
  - `crates/ld-capabilities`: `ModuleManifest`, `CompatibilityOutcome`, and `CapabilityRegistry`.
  - `crates/ld-collectors`: Added `OsCollector`, `StorageCollector`, `ServicesCollector`, `AudioCollector`, `GpuCollector`, and `NetworkCollector` (all read-only, bounded, zero shell-outs).
  - `crates/ld-rules`: Added declarative YAML parser (`serde_yaml_ng`, strictly allowlisted operators), `rules/schemas/rule.schema.json`, and 8 YAML rules in `rules/catalog/` (10 total initial rules).
  - `crates/ld-diagnostics`: Added bounded async scan orchestrator (`max(4, min(8, available_parallelism))`), collector failure isolation (`ScanStatus::Partial`), deduplication, and `ScanCoverage`.
  - `migrations/0002_knowledge_cache.sql` & `migrations/0003_repair_integrity.sql`: Added `knowledge_cache`, `playbook_cache`, repair indexes, and `retention_runs`.
  - `crates/ld-storage`: Wired `0001`–`0003`, `applied_migrations`, `integrity_check`, `table_has_column`, corruption refusal without overwrite, and `run_retention_cleanup` (gated on integrity check & `>= 180d` audit retention).
  - `crates/ld-reporting`: Added `build_redacted_report` reusing `ld-config::redact_text` and excluding non-public (`LocalOnly`/`Sensitive`) evidence values.
- Added `migrations/0001_initial.sql` implementing all 15 canonical `ADR-010` SQLite tables (`INTEGER` Unix-ms timestamps, foreign keys enabled, hash-chained `audit_events`, and `repair_approvals` without any token column).
- Added `crates/ld-rules` with the `DiagnosticRule` trait, `RuleContext`, freshness/deduplication helpers, and the first two Appendix B deterministic rules: `system.os.unsupported_distribution` (`24h` freshness) and `system.memory.low_available` (`5s` freshness, `<20%` medium / `<10%` high, missing/stale → `Unknown`, hardware disclaimer), plus golden tests.
- Added `crates/ld-storage` with `ScanRepository`, `SqliteStorage` (bundled SQLite via `rusqlite`, `0700`/`0600` permissions, WAL mode, `busy_timeout = 5000`, transactional SHA-256 checksum-verified migrations refusing mismatch), and integration tests.
- Added `crates/ld-platform` with read-only, non-shelling-out host discovery (`PlatformProvider`, `LinuxPlatformProvider`, `PlatformCapabilities`), freedesktop `os-release` parser (with `/usr/lib/os-release` fallback), bounded UTF-8 file reader (`DEFAULT_MAX_FILE_BYTES = 256 KiB`), init-system & package-manager marker detection, and 7 fixture tests.
- Added `crates/ld-collectors` with the `Collector` trait, `CollectorContext`, `CpuMemoryCollector` (`system.cpu_memory`), `parse_cpuinfo` (`x86_64` & `aarch64`), `parse_meminfo` (checked KiB-to-bytes conversion without fabricating missing fields), timeout enforcement, and 6 fixture tests.
- Added canonical ADR suite in `docs/adr/` (`ADR-001` through `ADR-012` + `docs/adr/README.md` crosswalk) resolving cross-spec conflicts across workspace layout, domain enums/IDs/timestamps, SQLite schema, D-Bus/REST contracts, YAML playbooks, Qt 6/QML selection, WAL mode, and ADR numbering.
- Added `.github/workflows/ci.yml` covering `rustfmt`, `clippy -D warnings`, `cargo test` on `x86_64` and `aarch64`, `ld-domain` runtime dependency isolation, and `rustsec/audit-check`.
- Scaffolded Phase 1 Rust workspace (`Cargo.toml`, `rust-toolchain.toml` pinned to `1.95.0`, `rustfmt.toml`, `clippy.toml`) and implemented `crates/ld-domain` with canonical opaque UUID v4 IDs, `UnixMillis`, `SchemaVersion`, enums, domain structs, redacted `RepairApproval` `Debug` output, typed `AppError`/`ErrorCode`, and serialization contract tests.
- Bootstrapped the `Akai-Abd/Linux-Doctor` repository structure and `.gitignore`.
- Added canonical specification baseline documents: `Linux-Doctor-PRD.md` (v1.0), `Linux-Doctor-SAD.md` (`LD-SAD-001` v1.0), `Linux-Doctor-SRS.md` (`LD-SRS-001` v1.0), and `Linux-Doctor-TDD.md` (`LD-TDD-001` v1.0).
- Added four separate, coverage-verified implementation plans under `docs/superpowers/plans/` covering the PRD, SAD, SRS, and TDD specs.
- Added `README.md` with custom vector banner (`assets/linux-doctor-banner.svg`), architecture overview, privilege boundaries, privacy defaults, roadmap, and documentation hub.
- Added `LICENSE` (MIT License, Copyright (c) 2026 Abdurrahman).
- Added `AGENTS.md` with repository engineering rules and mandatory documentation maintenance policy.

### Changed
- Updated `Linux-Doctor-PRD.md` (§23), `Linux-Doctor-SAD.md` (§19), `Linux-Doctor-SRS.md` (§15), and `Linux-Doctor-TDD.md` (§14) with cross-references to canonical `docs/adr/ADR-001..012` decisions (Qt 6/QML, offline-first v1, Ubuntu LTS + Fedora initial CI baseline, MIT license, `UnixMillis` timestamps, canonical enums/schema/IPC).
- Recorded licensing decision as **MIT** in `Linux-Doctor-PRD.md` (§23 #7) and aligned draft workspace manifest license fields in `Linux-Doctor-SAD.md` (§6.3) and `Linux-Doctor-TDD.md` (Appendix A) from `GPL-3.0-or-later` to `MIT`.
- Updated `README.md` status badge/note and Phase 1 roadmap row to reflect `docs/adr/`, CI, and `crates/ld-domain` scaffolding.
