# Linux Doctor TDD Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build Linux Doctor strictly to the exact Rust contracts, D-Bus/REST protocols, SQLite migrations, Qt 6/QML view-model tree, diagnostic algorithms, repair execution engine, and security controls specified in `LD-TDD-001` (v1.0), starting from the Appendix B read-only vertical slice through `TDD-001`–`TDD-018`.

**Architecture:** Pinned stable Rust workspace (`edition = "2024"`, `resolver = "2"`) with 19 library crates + 2 binaries (`apps/desktop` Qt 6/QML + Rust bridge and `apps/privileged-agent` minimal root-owned D-Bus/Polkit daemon). SQLite WAL database (`0600`/`0700`) stores local state; Tokio drives async backend services without ever blocking the GUI thread.

**Tech Stack:** Stable Rust (`rust-toolchain.toml`), Qt 6/QML (selected baseline — GTK is NOT a parallel target), Tokio (`rt-multi-thread`, `macros`, `time`, `sync`, `process`, `fs`), Serde + `serde_json`, `anyhow`, `async-trait`, `thiserror` 2, `tracing` + JSON subscriber, `uuid` v4, SQLite (WAL + FK on), TOML config, JSON Schema, D-Bus (`org.linuxdoctor.Agent1`), Polkit.

**Spec:** [Linux-Doctor-TDD.md](file:///run/media/akai/NFORCE/Linux-Doctor/Linux-Doctor-TDD.md) (`LD-TDD-001`, Version 1.0, Sections 1–15, Appendices A–B)

> **Cross-Document Note:** The workspace is not yet a Git repository; initialize Git in Task 1. TDD §1.3 explicitly selects **Qt 6/QML** and **WAL mode**; reconcile these exact differences against SAD/SRS in `docs/adr/` (TDD §14 `ADR-001`–`ADR-008`): (1) TDD omits `ld-ai`, `ld-telemetry-local`, `ld-test-support` and adds `ld-app-service` + `apps/privileged-agent`; (2) TDD `PackageManagerKind` lacks `Nix`/`Portage`/`AppImage`; (3) TDD `RepairTransactionState` (`Draft`/`AwaitingApproval`/`Preflight`/`Running`/`Verifying`/`Succeeded`/`PartiallySucceeded`/`Failed`/`RollingBack`/`RolledBack`/`RollbackFailed`/`Cancelled`, plus `NeedsRecovery` on crash restart) differs from SRS/SAD; (4) TDD `migrations/0001..0003` uses `UnixMillis(i64)` and `repair_approvals` instead of ISO 8601 `TEXT` and `rollback_records`; (5) TDD D-Bus adds `AuthorizePlan`/`VerifyOperation`/`RollbackOperation` and omits `GetAuditEvents`/`GetOperationStatus`; (6) TDD `ADR-001..008` numbers collide with SAD `ADR-001..007`.

## Global Constraints

- Result honesty labels (TDD §1.1): every result distinguishes `Detected`, `Suspected`, `Not detected`, `Unknown`, `Repaired and verified`, `Repair attempted, not verified`, `Repair failed / rolled back`.
- Dependency direction (TDD §1.5): `ld-domain` has zero OS/GUI/DB/network deps; `ld-agent` MUST NOT depend on GUI; `ld-domain` MUST NOT depend on agent; GUI depends ONLY on `ld-app-service` and view-model DTOs.
- Public field names & serialized enum values in `ld-domain` (TDD §2.1–§2.7) are compatibility-sensitive; IDs are opaque `Uuid` v4 newtypes (`DeviceId`, `ScanId`, `FindingId`, `EvidenceId`, `RepairPlanId`, `RepairTransactionId`, `RepairStepId`, `BackupId`, `ProfileId`, `NotificationId`) — never encode hostnames/usernames/serials.
- Authorization token is a short-lived, in-memory, single-use-where-practical opaque capability bound to a plan digest; MUST NOT be persisted in `repair_approvals`, SQLite, or logs (TDD §2.6, §5.4, §10 #4).
- Protocol rules (TDD §4.1): include `protocol_version` and `request_id`; Unix ms UTC timestamps; opaque UUID strings; unknown optional fields ignored; unknown enum values fail closed on privileged ops; default max body `1 MiB`; agent validates every request independently.
- SQLite path & mode (TDD §5): `${XDG_STATE_HOME:-~/.local/state}/linux-doctor/linux-doctor.db`, file `0600`, dir `0700`, `PRAGMA foreign_keys=ON`, `journal_mode=WAL`, bounded busy timeout, immutable checksum-verified migrations (`0001_initial.sql`, `0002_knowledge_cache.sql`, `0003_repair_integrity.sql`).
- Retention (TDD §5.6): raw evidence default `30 days`; repair audit records `>= 180 days`; never delete backups referenced by nonterminal transactions; run cleanup only after successful DB integrity check.
- Collector concurrency & freshness (TDD §7.2–§7.3): `max(4, min(8, available_parallelism))`; OS/kernel `24h`, PCI/USB `10m`, service state `30s`, CPU/mem `5s`, disk free `60s`, SMART `15m`, pkg DB `30m`.
- Rule operators (TDD §7.4): allowlisted declarative YAML only (`equals`, `not_equals`, numeric comparisons, `exists`, `all`, `any`, `not`, explicitly approved bounded regex). Zero scripts or dynamic code loading.
- Prohibited operations (TDD §8.2, §10 #6–7): NEVER provide `shell.run`, `command.execute`, `write_arbitrary_file`, or `delete_path`; use dirfd-safe path resolution rejecting traversal/symlink escapes; zero shell interpolation.
- Risk policy (TDD §8.6): `ReadOnly` (no prompt), `Low` (confirm plan; standard Polkit), `Moderate` (explicit auth + impact), `High` (explicit auth + backup + typed confirmation + recovery guide), `Destructive` (disabled by default; never in "fix all").
- Root agent constraints (TDD §10 #1, #12): minimal dependency set, zero network access by default, append-only security audit events.
- Definition of Done (TDD §15): documented types/behavior, typed safe errors, unit+integration tests, timeouts/cancel/bounds, structured redacted logs, security review for trust-boundary changes, compat/migration docs, loading/unavailable/error/success UI states, CI green on build matrix.

## Review Focus

1. Missing/malformed `/etc/os-release`, missing sysfs/procfs files, or stale evidence (`age > max_age_seconds`) — rules must emit `Unknown` instead of silently treating missing/stale data as healthy (Appendix B; pinned in Tasks 3 & 4).
2. Checksum mismatch on `schema_migrations` or SQLite corruption at startup — must trigger fatal integrity warning / read-only recovery-export mode and NEVER silently recreate or wipe the DB (TDD §5.1, §9.5; pinned in Task 5).
3. Symlink escape, path traversal, expired capability token, or unknown enum variant in `ExecuteOperation` — agent must fail closed before mutation (TDD §4.1, §10 #4–6; pinned in Task 6).
4. Failure injected at ANY of the 9 repair lifecycle points (before preflight, pre-auth, pre-backup, during backup, pre-mutation, post-mutation, during verify, during rollback, agent restart) — agent must never blindly replay a mutation; restart leaves step in `NeedsRecovery` (TDD §8.5, §12.2; pinned in Task 7).
5. `repair_approvals` or structured logs accidentally receiving `authorization_token`, passwords, full home paths, or raw stderr — scrub/redact before write and verify via automated test (TDD §2.6, §5.4, §9.2; pinned in Tasks 2 & 7).

## File Structure

Exact TDD §1.4 & Appendix A layout:
- `Cargo.toml`, `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`
- `crates/`: `ld-domain`, `ld-contracts`, `ld-config`, `ld-platform`, `ld-capabilities`, `ld-collectors`, `ld-diagnostics`, `ld-rules`, `ld-playbooks`, `ld-repair`, `ld-agent-protocol`, `ld-agent-client`, `ld-agent`, `ld-operation-registry`, `ld-backup`, `ld-storage`, `ld-reporting`, `ld-knowledge`, `ld-app-service` (19 crates)
- `apps/desktop/{qml,src}/`, `apps/privileged-agent/` (2 binaries)
- `migrations/{0001_initial.sql,0002_knowledge_cache.sql,0003_repair_integrity.sql}`
- `playbooks/{catalog,schemas}/`, `rules/{catalog,schemas}/`
- `packaging/{systemd,polkit,distro}/`
- `docs/adr/` (`ADR-001`–`ADR-008` from TDD §14)
- `tests/{fixtures,integration,vm}/`

---

### Task 1: Workspace, Toolchain, CI, and TDD ADRs (Phase 0 / `TDD-001`)

**Files:**
- Create: `Cargo.toml` (TDD Appendix A exact 21 members, edition 2024, resolver 2)
- Create: `rust-toolchain.toml`, `rustfmt.toml`, `clippy.toml`
- Create: `.github/workflows/ci.yml`, `.github/CODEOWNERS`
- Create: `docs/adr/tdd-ADR-001-to-008.md` (explicitly documenting TDD §14 proposals without silently resolving open decisions!)

**Interfaces:**
- Consumes: TDD §1.3–§1.5, §14, Appendix A.
- Produces: Reproducible Rust workspace, pinned toolchain, CI enforcing `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test`, dependency audit, license checks, x86_64/aarch64 jobs, code owners on `ld-agent` & `ld-operation-registry`.

- [x] **Step 1: Initialize Git and create workspace manifest + toolchain/lint configs**
  Pin stable Rust in `rust-toolchain.toml`; configure exact workspace deps from Appendix A (`anyhow`, `async-trait`, `serde`, `serde_json`, `thiserror`, `tokio`, `tracing`, `uuid`). *(Done in `bfb3446`/`400ba68`; deps added incrementally per `ADR-008`.)*
- [x] **Step 2: Record TDD §14 `ADR-001`–`ADR-008` proposals as pending/approved**
  Cover: min distros (`ADR-001`), Qt/Rust bridge (`ADR-002`), D-Bus serialization (`ADR-003`), D-Bus/systemd agent activation (`ADR-004`), playbook signing trust root (`ADR-005`), remote KB governance (`ADR-006`), telemetry opt-in (`ADR-007`), backup location/retention (`ADR-008`). *(Reconciled canonically in `docs/adr/ADR-001`–`ADR-012`.)*
- [x] **Step 3: Verify clean workspace build**
  Run: `git init && cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings`
  Expected: PASS (exit code `0`). *(Verified in `400ba68`.)*
- [x] **Step 4: Commit**
  `git add . && git commit -m "chore(tdd-001): initialize workspace, CI, and ADR register"` *(Committed as `400ba68`.)*

### Task 2: Domain Contracts, JSON Schemas, and Config (Phase 1 / `TDD-002`)

**Files:**
- Create: `crates/ld-domain/src/{ids,severity,platform,finding,scan,repair,error,lib}.rs`
- Create: `crates/ld-contracts/src/lib.rs`, `crates/ld-contracts/schemas/*.json`
- Create: `crates/ld-config/src/lib.rs`
- Test: `crates/ld-domain/tests/serde_roundtrip.rs`
- Test: `crates/ld-config/tests/redaction_tests.rs`

**Interfaces:**
- Consumes: TDD §2.1–§2.7 verbatim.
- Produces: All 10 UUID newtypes, `UnixMillis`, `SchemaVersion`, `Severity`, `Confidence`, `FindingStatus` (`open|acknowledged|resolved|suppressed|stale`), `ResultStatus` (`detected|suspected|not_detected|unknown|skipped`), `OsInfo`, `InitSystem`, `PackageManagerKind`, `Device`, `DeviceClass`, `Evidence`, `EvidenceSource`, `RedactionLevel`, `Finding`, `ScanRequest`, `ScanScope`, `DiagnosticCategory`, `ScanSummary`, `ScanStatus` (`queued|running|completed|completed_with_errors|cancelled|failed`), `RepairPlan`, `RepairStepPreview`, `RepairRisk` (`read_only|low|moderate|high|destructive`), `RepairApproval`, `RepairTransaction`, `RepairTransactionState`, `RepairStepResult`, `RepairStepState`, `AppError`, and all 22 `ErrorCode` variants (`SCREAMING_SNAKE_CASE`).

- [x] **Step 1: Write failing round-trip, enum casing, redaction, and boundary tests**
  *(Done: `crates/ld-domain/tests/serde_roundtrip.rs`, `ld-contracts`, and `ld-config` tests.)*
- [x] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-domain -p ld-contracts -p ld-config`
  Expected: FAIL. *(Verified RED on `ld-config` stubs.)*
- [x] **Step 3: Implement `ld-domain`, `ld-contracts` (+ JSON schemas), and `ld-config`**
  Include TOML config parsing with safe defaults and redaction primitives. *(Done in `400ba68` & `900d799`.)*
- [x] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-domain -p ld-contracts -p ld-config`
  Expected: PASS. *(10/10 passed; clippy pedantic clean.)*
- [x] **Step 5: Commit**
  `git add crates/ld-domain crates/ld-contracts crates/ld-config && git commit -m "feat(tdd-002): implement exact domain contracts, schemas, and config"` *(Committed as `900d799`.)*

### Task 3: Platform Discovery & Read-Only Collectors (Phase 2 / `TDD-004`, `TDD-005`)

**Files:**
- Create: `crates/ld-platform/src/lib.rs` (`PlatformProvider`, `PlatformCapabilities`)
- Create: `crates/ld-capabilities/src/lib.rs`
- Create: `crates/ld-collectors/src/lib.rs` (`Collector`, `CollectorContext`)
- Create: `crates/ld-collectors/src/{os,cpu_mem,storage,services,audio,gpu,network}.rs`
- Test: `tests/fixtures/` + `crates/ld-collectors/tests/fixture_tests.rs`

**Interfaces:**
- Consumes: `ld-domain`, `ld-config`.
- Produces: `PlatformProvider::{os_info, enumerate_devices, capabilities}` (no shell-out for `/etc/os-release` & kernel release — Appendix B) and read-only `Collector::collect(&ScanRequest, &CollectorContext) -> Result<Vec<Evidence>, AppError>` with timeouts, output caps, and cancellation.

- [x] **Step 1: Write failing fixture tests (missing files, permission denial, malformed data, unsupported platform)**
  *(Done: `ld-platform`, `ld-capabilities`, and `ld-collectors` fixture tests.)*
- [x] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-platform -p ld-capabilities -p ld-collectors`
  Expected: FAIL. *(Verified RED on `ld-capabilities` stubs.)*
- [x] **Step 3: Implement `PlatformProvider`, capability detection, and read-only collectors**
  No shell interpolation; fixed executable + fixed arg vector only inside reviewed adapters. *(Done: `os`, `cpu_mem`, `storage`, `services`, `audio`, `gpu`, `network`.)*
- [x] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-platform -p ld-capabilities -p ld-collectors`
  Expected: PASS. *(18/18 passed; clippy pedantic clean.)*
- [x] **Step 5: Commit**
  `git add crates/ld-platform crates/ld-capabilities crates/ld-collectors tests/fixtures && git commit -m "feat(tdd-004,tdd-005): add platform discovery and read-only collectors"`

### Task 4: Diagnostic Engine, Rule Parser & First 10 Rules (Phase 3 / `TDD-006`, `TDD-007`)

**Files:**
- Create: `crates/ld-diagnostics/src/lib.rs` (`run_scan`, `ScanCoverage`)
- Create: `crates/ld-rules/src/lib.rs` (`DiagnosticRule`, `RuleContext`, declarative YAML parser)
- Create: `rules/schemas/rule.schema.json`
- Create: `rules/catalog/` (10 initial rules incl. Appendix B `system.os.unsupported_distribution`, `system.memory.low_available`, plus TDD §7.4 `audio.pipewire.user_service_inactive`)
- Test: `crates/ld-rules/tests/golden_rules.rs`

**Interfaces:**
- Consumes: `Collector`, `ScanRepository`, `Evidence`, `Finding`.
- Produces: Bounded scheduler (`max(4, min(8, available_parallelism))`), freshness evaluator (TDD §7.3 table), allowlisted YAML rule evaluator (`equals`, `not_equals`, numeric comparisons, `exists`, `all`, `any`, `not`), `deduplication_key = hash(rule_id + normalized_device_id + stable_scope)`, calibrated `Confidence` (`High`/`Medium`/`Low` + mandatory limitations when `< High`), and `ScanCoverage`.

- [x] **Step 1: Write failing golden tests (positive, negative, missing, stale, malformed evidence)**
  *(Done: `rules_tests.rs`, `yaml_rules_tests.rs`, `diagnostics_tests.rs`.)*
- [x] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-diagnostics -p ld-rules`
  Expected: FAIL. *(Verified RED on `ld-diagnostics` stubs.)*
- [x] **Step 3: Implement scheduler, freshness checks, rule parser, and first 10 rules**
  Persist initial `Running` scan row before collectors start; emit incremental progress events. *(Done: `ld-diagnostics`, `yaml.rs`, `rule.schema.json`, 8 YAML rules + 2 compiled rules = 10 total; incremental event bus lands with `ld-app-service`.)*
- [x] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-diagnostics -p ld-rules`
  Expected: PASS. *(8/8 passed; clippy pedantic clean.)*
- [x] **Step 5: Commit**
  `git add crates/ld-diagnostics crates/ld-rules rules && git commit -m "feat(tdd-006,tdd-007): implement scan scheduler, rule engine, and initial 10 rules"`

### Task 5: SQLite Migrations `0001`–`0003`, Repository & Reporting (Phase 4 / `TDD-003`, `TDD-017`)

**Files:**
- Create: `migrations/0001_initial.sql` (TDD §5.2 exact 11 tables)
- Create: `migrations/0002_knowledge_cache.sql` (TDD §5.3 `knowledge_cache`, `playbook_cache`)
- Create: `migrations/0003_repair_integrity.sql` (TDD §5.4 `repair_steps` ALTERs + `repair_approvals`)
- Create: `crates/ld-storage/src/{lib,migrations,repository}.rs` (`ScanRepository`)
- Create: `crates/ld-reporting/src/lib.rs`
- Test: `crates/ld-storage/tests/migration_and_corruption_tests.rs`
- Test: `crates/ld-reporting/tests/redaction_export_tests.rs`

**Interfaces:**
- Consumes: `ld-domain`.
- Produces: Checksum-verified immutable migration runner, WAL-mode SQLite pool (`0600` file, `0700` dir, `foreign_keys=ON`, busy timeout), atomic scan/evidence/finding persistence, retention cleanup (`30d` raw evidence, `>=180d` audit, skip backups tied to nonterminal txs), read-only recovery mode on DB corruption, and redacted report preview/export.

- [x] **Step 1: Write failing tests for migrations, checksum mismatch, corruption, retention, and redaction**
  *(Done: `storage_tests.rs` & `reporting_tests.rs`.)*
- [x] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-storage -p ld-reporting`
  Expected: FAIL. *(Verified RED on `ld-reporting` stub.)*
- [x] **Step 3: Implement migrations `0001`–`0003`, repositories, retention, and reporting** *(Done.)*
- [x] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-storage -p ld-reporting`
  Expected: PASS. *(7/7 passed; clippy pedantic clean.)*
- [x] **Step 5: Commit**
  `git add migrations crates/ld-storage crates/ld-reporting && git commit -m "feat(tdd-003,tdd-017): implement SQLite migrations 0001-0003 and redacted reporting"`

### Task 6: Privileged Agent Foundation (Phase 5 / `TDD-008`, `TDD-011`)

**Files:**
- Create: `crates/ld-agent-protocol/src/lib.rs` (`RequestEnvelope`, `ResponseEnvelope`, `CheckOperation*`, `ExecuteOperation*`)
- Create: `crates/ld-agent-client/src/lib.rs`
- Create: `crates/ld-agent/src/lib.rs`
- Create: `apps/privileged-agent/src/main.rs`
- Create: `packaging/systemd/`, `packaging/polkit/`
- Test: `tests/integration/dbus_protocol_tests.rs`

**Interfaces:**
- Consumes: `ld-domain`, D-Bus (`org.linuxdoctor.Agent1`, `/org/linuxdoctor/Agent1`), bus sender credentials, Polkit.
- Produces: All 8 TDD §4.3 D-Bus methods (`GetAgentInfo`, `GetSystemSnapshot`, `CheckOperation`, `AuthorizePlan`, `ExecuteOperation`, `VerifyOperation`, `RollbackOperation`, `CancelTransaction`), 3 signals (`OperationProgress`, `OperationCompleted`, `AgentStateChanged`), protocol version negotiation, `1 MiB` size limit, short-lived in-memory capability tokens bound to plan digest, durable tx journal, zero default network access.

- [x] **Step 1: Write failing D-Bus integration tests (Polkit denial, invalid DTO, expired token, unknown enum)**
  *(Done: `protocol_tests.rs`, `agent_tests.rs`, `ld-agent-client` unit tests, and live private `dbus-daemon` wire/signal/timeout tests in `crates/ld-agent/tests/dbus_wire_tests.rs`; real Polkit daemon tests remain for Task 7 integration.)*
- [x] **Step 2: Run tests to verify failure**
  Run: `cargo test --test dbus_protocol_tests`
  Expected: FAIL. *(Verified RED on `ld-agent` stubs.)*
- [x] **Step 3: Implement `ld-agent-protocol`, `ld-agent-client`, `ld-agent`, and `apps/privileged-agent`** *(Done + hardened systemd/D-Bus/Polkit configs; zero mutating ops registered.)*
- [x] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-agent-protocol -p ld-agent-client -p ld-agent`
  Expected: PASS. *(69/69 workspace tests passed across 29 targets on `zbus 6.9.0`; clippy pedantic clean.)*
- [x] **Step 5: Commit**
  `git add crates/ld-agent* apps/privileged-agent packaging && git commit -m "feat(tdd-008,tdd-011): implement D-Bus agent protocol and Polkit auth"`

### Task 7: Operation Registry, Playbooks, Backup & Fault-Injected Repair Engine (Phase 6 / `TDD-012`, `TDD-014`, `TDD-015`)

**Files:**
- Create: `crates/ld-operation-registry/src/lib.rs` (`RepairOperation`, `OperationContext`, `PreflightResult`, `OperationResult`)
- Create: `crates/ld-playbooks/src/lib.rs`, `playbooks/catalog/`, `playbooks/schemas/`
- Create: `crates/ld-repair/src/lib.rs`
- Create: `crates/ld-backup/src/lib.rs`
- Test: `tests/vm/repair_fault_injection_tests.rs`

**Interfaces:**
- Consumes: `ld-agent-client`, `ld-storage`, `ld-contracts`.
- Produces: Compiled registry starting with TDD §8.2 8 operations (`systemd.user_service.inspect`, `systemd.user_service.restart`, `systemd.system_service.restart`, `package.apt.refresh_metadata`, `package.dnf.refresh_metadata`, `file.backup_config`, `file.restore_config_backup`, `network.dns.flush_cache`), dirfd-safe path ops, SHA-256 checksummed readable backups, signed YAML playbook validator + immutable plan digest, and 17-step TDD §8.4 execution algorithm with TDD §8.3 state machine.

- [x] **Step 1: Write failing tests covering all 9 mandatory fault-injection points (TDD §12.2)**
  Inject failures: (1) before preflight, (2) after preflight/pre-auth, (3) after auth/pre-backup, (4) during backup, (5) immediately before mutation, (6) immediately after mutation, (7) during verification, (8) during rollback, (9) during agent shutdown/restart. Assert agent NEVER blindly replays a mutation after restart and enters `NeedsRecovery` for in-flight ops. Also test risk policy (`High` requires typed confirmation + backup; `Destructive` disabled by default) and signature rejection.
- [x] **Step 2: Run tests to verify failure**
  Run: `cargo test --test repair_fault_injection_tests`
  Expected: FAIL.
- [x] **Step 3: Implement `ld-operation-registry`, `ld-playbooks`, `ld-backup`, and `ld-repair`** *(Done + pure-Rust `ed25519-dalek` verification, ownership-preserving `fchown` backups, and `PolkitAuthorizer` 4-op offline root agent verified in QEMU/KVM Ubuntu 24.04 VM; `package.{apt,dnf}.refresh_metadata` deferred from live root agent.)*
- [x] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-operation-registry -p ld-playbooks -p ld-backup -p ld-repair --test repair_fault_injection_tests`
  Expected: PASS (mutating VM cases run in disposable VMs — `tests/vm/run_polkit_vm_tests.sh` T1–T7 PASS).
- [x] **Step 5: Commit**
  `git add crates/ld-operation-registry crates/ld-playbooks crates/ld-backup crates/ld-repair playbooks tests/vm && git commit -m "feat(tdd-012,tdd-014,tdd-015): add operation registry, signed playbooks, backup, and repair engine"`

### Task 8: Desktop Qt 6/QML GUI & App-Service Facade (Phase 7 / `TDD-009`, `TDD-010`, `TDD-013`)

**Files:**
- Create: `crates/ld-app-service/src/lib.rs`
- Create: `apps/desktop/src/view_models/overview.rs` (`OverviewViewModel`, `FindingListItemVm`)
- Create: `apps/desktop/src/main.rs`
- Create: `apps/desktop/qml/` (TDD §6.3 component tree across all 16 §6.2 screens)
- Test: `tests/integration/gui_vertical_slice_tests.rs`

**Interfaces:**
- Consumes: `ld-app-service` ONLY (never SQLite rows or D-Bus protocol types directly — TDD §6.4).
- Produces: Complete Appendix B vertical slice (OS discovery → CPU/mem read-only collector → SQLite persist → `system.os.unsupported_distribution` & `system.memory.low_available` rules → QML finding detail) plus all 16 TDD §6.2 screens (`Overview`, `Diagnostics`, `Finding detail`, `Hardware`, `CPU & Memory`, `GPU & Display`, `Audio`, `Storage`, `Network`, `Packages`, `Boot & Kernel`, `Repair review`, `Repair progress`, `Repair history`, `Reports`, `Settings`).

- [x] **Step 1: Write failing GUI/view-model contract tests**
  Verify: loading/success/failure/cancel states on async actions; unknown metrics show `"Unavailable"` with reason (never zero); indeterminate progress when percentage unknown; destructive actions require separate typed confirmation; unverified repair never labeled `"Repaired and verified"`; non-root startup & scan works (Appendix B).
- [x] **Step 2: Run tests to verify failure**
  Run: `cargo test --test gui_vertical_slice_tests`
  Expected: FAIL.
- [x] **Step 3: Implement `ld-app-service`, view models, and Qt 6/QML UI** *(Facade, view models, headless vertical slice, async `execute_playbook_repair`, and declarative Qt 6/QML tree done; native Qt 6/QML linking, `cxx-qt` bridge pinning, and live Wayland/X11/high-DPI/AT-SPI runtime checks remain pending `qt6-base-dev`/`qt6-declarative-dev`.)*
- [x] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-app-service --test gui_vertical_slice_tests`
  Expected: PASS.
- [x] **Step 5: Commit**
  `git add crates/ld-app-service apps/desktop tests/integration && git commit -m "feat(tdd-009,tdd-010,tdd-013): build Qt/QML GUI, app service, and vertical slice"`

### Task 9: Knowledge Client, Distro Packaging, SBOM & Release (Phase 8 / `TDD-016`, `TDD-018`)

**Files:**
- Create: `crates/ld-knowledge/src/lib.rs`
- Create: `packaging/distro/` (native distro packages + systemd/Polkit files)
- Create: `.github/workflows/release.yml`
- Test: `tests/integration/knowledge_and_packaging_tests.rs`

**Interfaces:**
- Consumes: TDD §4.5 REST endpoints (`/api/v1/health`, `/knowledge/search`, `/knowledge/articles/{id}`, `/diagnostic-reports`, `/diagnostic-reports/{id}/feedback`, `/playbooks/{id}`, `/playbooks/index`), `ld-reporting`.
- Produces: TLS-verified knowledge client with schema/signature validation, opt-in redacted diagnostic upload (`consent_receipt`), distro packages, SBOM, signed artifacts, reproducible build checks, and upgrade/uninstall/rollback/offline validation.

- [x] **Step 1: Write failing tests for consent gating, signature checks, and offline startup**
  Assert: upload blocked without `consent_receipt`; tampered playbook rejected; remote outages never disrupt local diagnostics; default payload omits raw journals/usernames/home paths/MAC/IP/serials/command output.
- [x] **Step 2: Run tests to verify failure**
  Run: `cargo test --test knowledge_and_packaging_tests`
  Expected: FAIL.
- [x] **Step 3: Implement `ld-knowledge`, packaging specs, SBOM, and release workflow** *(Offline-first `ld-knowledge` with pure-Rust `Ed25519SignatureVerifier`, `SqliteStorage` `KnowledgeCacheStore`, split `packaging/distro/`, and `.github/workflows/release.yml` done; live TLS HTTP client and release signing keys remain pending.)*
- [ ] **Step 4: Run full workspace verification & release acceptance checklist (TDD §12.3, §15)**
  Run: `cargo test --workspace --all-targets && cargo test -p ld-knowledge -p privileged-agent --test knowledge_and_packaging_tests && ./scripts/build-release-bundles.sh && ./scripts/build-deb-packages.sh && ./tests/vm/run_release_vm_tests.sh && ./tests/vm/run_polkit_vm_tests.sh` *(Verified: `165/165` workspace tests across `46` targets, `knowledge_and_packaging_tests` `11/11`, byte-for-byte reproducible release bundles/CycloneDX 1.5 SBOMs & split `.deb`s, Ubuntu 24.04 LTS `.deb` VM release acceptance `R1`–`R6` PASS in `46s`, and `ed25519-dalek 3.0.0` Polkit VM `T1`–`T7` + hardening PASS in `41s`. Remaining external/deferred items: native Qt 6/QML linking & `cxx-qt` bridge pinning, live TLS HTTP client crate approval, offline Flatpak Cargo vendoring, real release GPG signing keys, and deferred Fedora `.rpm`/Arch `PKGBUILD` VM suites below.)*
- [x] **Step 5: Commit**
  `git add crates/ld-knowledge packaging .github tests/integration && git commit -m "build(tdd-016,tdd-018): add knowledge client, distro packaging, and signed release"`

### Deferred Items for Future Planning

- **Fedora `.rpm` and Arch `PKGBUILD` QEMU/KVM release acceptance VM suites** *(deferred 2026-12-28 until container/VM image downloads and build time are allocated)*
  - **Scope:** Extend release acceptance coverage beyond Ubuntu/Debian (`.deb`) to `packaging/distro/rpm/linux-doctor.spec` and `packaging/distro/arch/PKGBUILD` (+ `linux-doctor.install`), mirroring `R1`–`R6` in `tests/vm/run_release_vm_tests.sh` (clean install with agent inactive/disabled, unprivileged `unshare -n` offline startup with `0700`/`0600` DB, on-demand D-Bus `GetAgentInfo` activation + `AF_UNIX`-only hardening, `V1→V2` upgrade, `V2→V1` downgrade, and remove preserving user DB).
  - **Host baseline (2026-12-28, Linux Mint 27):** `qemu-system-x86_64`, `/dev/kvm`, `qemu-img`, `xorriso`, `docker`, `zstd`, and `bsdtar` are available; `rpm`, `rpmbuild`, `rpm2cpio`, and `makepkg` are absent; `/tmp` is a `7.8G` tmpfs (avoid large overlays/builds there); `$HOME/.cache` has `91G` free; `15Gi` RAM (`9Gi` available), `8` cores.
  - **Decision to settle when resuming:** Build real `.rpm` and `.pkg.tar.zst` packages via `fedora`/`archlinux` Docker builder containers (with cached Cargo target/registry volumes) feeding minimal disposable QEMU/KVM VMs *(recommended)* vs building directly inside each VM on non-tmpfs storage.

---

## Self-Review Checklist (TDD `LD-TDD-001` v1.0)

- [x] **Backlog & ADR coverage:** All 18 items (`TDD-001`–`TDD-018`) and all 8 ADRs (`ADR-001`–`ADR-008`) mapped.
- [x] **Section coverage:** Sections 1–15 + Appendices A & B mapped: 7 honesty labels (§1.1), Qt/QML baseline (§1.3), 21 workspace members (§1.4, App. A), exact `ld-domain` structs/enums/IDs (§2), 5 core traits (§3), 8 D-Bus methods + 3 signals + 7 REST endpoints (§4), migrations `0001`–`0003` + WAL/retention (§5), QML tree & 16 screens & view models (§6), concurrency/freshness/YAML rule engine/confidence/dedupe/coverage (§7), playbook/8 ops/state machine/17-step algorithm/risk/backup (§8), logging/correlation/recovery messages/crash handling (§9), 12 security rules (§10), Phases 0–8 (§11), 8 test layers + 9 fault-injection points + release criteria (§12), DoD (§15), vertical slice checklist (App. B).
- [x] **Type consistency:** Every enum variant, struct name, trait signature, migration table, D-Bus method, and operation ID matches `Linux-Doctor-TDD.md` verbatim.
- [x] **Review Focus:** All 5 uncovered failure modes explicitly tied to owning tasks (Tasks 2, 3, 4, 5, 6, 7).
- [x] **Reconciliation noted:** All 6 TDD↔SAD/SRS divergences flagged explicitly in the header.
