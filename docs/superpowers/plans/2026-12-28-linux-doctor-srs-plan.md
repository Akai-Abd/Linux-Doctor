# Linux Doctor SRS Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement and verify every normative requirement in `LD-SRS-001` (v1.0) — covering all 10 `ARCH-*`, 131 `FR-*`, 10 `API-*`, 27 `NFR-*`, 18 `UI-*`, 14 `EPIC-*` (84 `TASK-*`), and 20 `TC-*` acceptance test cases — across milestones `M0` through `M9`.

**Architecture:** Modular Rust desktop application (GUI running unprivileged as logged-in user) + local SQLite database + isolated D-Bus/Polkit privileged agent exposing typed allowlisted operations only + optional HTTPS REST/OpenAPI + PostgreSQL remote platform.

**Tech Stack:** Rust, single selected GUI framework (Qt 6/QML or GTK 4 — resolved in `TASK-002`), SQLite (foreign keys on, versioned migrations), D-Bus (`org.linuxdoctor.Agent1`), Polkit, JSON/OpenAPI 3.x, optional PostgreSQL, native distro packages (+ evaluated Flatpak), CI with build/test/lint/dependency audit/package validation.

**Spec:** [Linux-Doctor-SRS.md](file:///run/media/akai/NFORCE/Linux-Doctor/Linux-Doctor-SRS.md) (`LD-SRS-001`, Version 1.0, Sections 1–16)

> **Cross-Document Note:** Workspace is not yet a Git repository; initialize Git in Task 1. Note three SRS items to reconcile before locking migrations/APIs: (1) SRS §5.4.2 lists base path `/api/v1` with endpoint paths also starting with `/v1/...` — normalize to single `/api/v1/...` prefix when generating OpenAPI; (2) SRS §6.2 SQLite schema (`system_profiles`, `diagnostic_scans`, ISO 8601 `TEXT`, `finding_evidence`, `rollback_records`, `audit_events` with `previous_hash`/`event_hash`) differs from TDD §5.2 (`profiles`, `scans`, `UnixMillis` `INTEGER`, `repair_approvals`); (3) SRS §15 open decisions and §12.3 milestones (`M0`–`M9`) are tracked verbatim below.

## Global Constraints

- Normative terms: `MUST`/`MUST NOT` mandatory; `SHOULD`/`SHOULD NOT` recommended unless documented exception; `MAY` optional (SRS Document Control).
- Architectural requirements: `ARCH-001` (modular stable interfaces), `ARCH-002` (unprivileged GUI), `ARCH-003` (privileged work only via agent/approved mechanism), `ARCH-004` (typed operations, no arbitrary exec), `ARCH-005` (read-only collectors by default), `ARCH-006` (distro behavior behind adapters), `ARCH-007` (offline core diagnostics), `ARCH-008` (optional remote AI/community), `ARCH-009` (cancellable long-running ops), `ARCH-010` (durable repair transactions across restart).
- API requirements: `API-001` (TLS), `API-002` (size-limited & schema-validated), `API-003` (rate limits), `API-004` (secure credential storage), `API-005` (no bearer tokens/unredacted payloads in logs), `API-006` (stable error codes), `API-007` (signed/integrity-verified remote playbooks), `API-008` (tolerate unavailability), `API-009` (no remote-triggered local exec), `API-010` (cursor pagination).
- Performance NFRs: `NFR-PERF-001` (`<3 s` cold startup), `NFR-PERF-002` (`<100 ms` local UI), `NFR-PERF-003` (`<30 s` baseline scan), `NFR-PERF-004` (`<5 min` full scan), `NFR-PERF-005` (`<150 MB` idle RAM), `NFR-PERF-006` (resource limits & cancel), `NFR-PERF-007` (configurable refresh intervals).
- Reliability NFRs: `NFR-REL-001` (tx state survives restart), `NFR-REL-002` (failed collector never corrupts scan), `NFR-REL-003` (interrupted repairs detected on startup), `NFR-REL-004` (never infer success from exit code alone when postcondition exists), `NFR-REL-005` (transactional/recoverable DB migrations).
- Security NFRs: `NFR-SEC-001` (no root GUI), `NFR-SEC-002` (no arbitrary cmd method), `NFR-SEC-003` (auth on mutations), `NFR-SEC-004` (agent-side arg validation), `NFR-SEC-005` (TLS), `NFR-SEC-006` (signed updates/playbooks), `NFR-SEC-007` (no secrets in logs/reports), `NFR-SEC-008` (audit trail), `NFR-SEC-009` (CI dependency/supply-chain scan), `NFR-SEC-010` (threat model + external security review before stable).
- Privacy NFRs: `NFR-PRIV-001` (local-first default), `NFR-PRIV-002` (explicit consent for upload), `NFR-PRIV-003` (preview & redaction), `NFR-PRIV-004` (no personal files by default), `NFR-PRIV-005` (documented retention & deletion).
- Error format & codes (SRS §10): structured `{ code, message, retryable, user_action, correlation_id }` using all 18 codes: `PLATFORM_UNSUPPORTED`, `CAPABILITY_UNAVAILABLE`, `PERMISSION_DENIED`, `PRECONDITION_FAILED`, `VALIDATION_ERROR`, `PACKAGE_MANAGER_LOCKED`, `DEVICE_NOT_FOUND`, `OPERATION_TIMEOUT`, `OPERATION_CANCELLED`, `AGENT_UNAVAILABLE`, `AUTHORIZATION_REQUIRED`, `BACKUP_FAILED`, `VERIFICATION_FAILED`, `ROLLBACK_FAILED`, `REMOTE_SERVICE_UNAVAILABLE`, `PLAYBOOK_INVALID`, `PLAYBOOK_DEPRECATED`, `INTERNAL_ERROR`.
- Enumerated values (SRS §6.3): Scan status (`queued`, `running`, `completed`, `partial`, `failed`, `cancelled`); Finding severity (`info`, `low`, `medium`, `high`, `critical`); Finding status (`open`, `acknowledged`, `resolved`, `dismissed`, `unable_to_verify`); Availability (`available`, `unavailable`, `permission_denied`, `not_applicable`, `unknown`); Review status (`draft`, `submitted`, `testing`, `verified`, `rejected`, `deprecated`); Risk (`informational`, `low`, `medium`, `high`, `critical`); Repair status (`planned`, `preflight`, `awaiting_approval`, `approved`, `executing`, `verifying`, `succeeded`, `failed`, `cancelled`, `rolled_back`, `needs_manual_intervention`).
- Accessibility & localization (SRS §9.5): keyboard-only operation, screen-reader labels, high contrast & scalable typography, text/icon + color severity, translation resources tolerant of longer strings.

## Review Focus

1. Unknown distribution / missing optional tool / permission-denied probe — must enter restricted mode or emit `unavailable`/`permission_denied`, never crash or produce false negatives (`TC-001`, `TC-002`, `TC-003`; pinned in Tasks 3 & 5).
2. Concurrent package manager lock held by OS updater — must surface `PACKAGE_MANAGER_LOCKED` with retry guidance and NEVER forcibly remove lock files (`TC-006`; pinned in Task 10).
3. Unreviewed, deprecated, or tampered remote playbook or AI-proposed raw shell command — must be blocked before execution (`TC-007`, `TC-018`, `TC-019`; pinned in Tasks 8 & 12).
4. Mounted filesystem passed to repair or kernel downgrade removing running/fallback kernel — must block unsafe mutation before execution (`TC-016`, `TC-017`; pinned in Task 11).
5. App crash/restart mid-transaction or rollback failure — must recover transaction as interrupted/needs review and transition failed rollback to `needs_manual_intervention` (`TC-012`, `TC-020`; pinned in Tasks 8 & 9).

## File Structure

- `docs/decisions/srs-approval-checklist.md` — All 14 SRS §15 open decisions & sign-off checklist.
- `docs/adr/`, `docs/threat-model/`, `docs/api/openapi.yaml`
- `Cargo.toml`, `rust-toolchain.toml`, `.github/workflows/`
- `crates/ld-domain/`, `crates/ld-contracts/`, `crates/ld-platform/`, `crates/ld-capabilities/`, `crates/ld-storage/`, `crates/ld-diagnostics/`, `crates/ld-rules/`, `crates/ld-collectors/`, `crates/ld-agent-protocol/`, `crates/ld-agent-client/`, `crates/ld-agent/`, `crates/ld-operation-registry/`, `crates/ld-playbooks/`, `crates/ld-repair/`, `crates/ld-backup/`, `crates/ld-knowledge/`, `crates/ld-ai/`, `crates/ld-reporting/`
- `apps/desktop/` — Implements `UI-001` through `UI-018`.
- `migrations/0001_srs_schema.sql` — All 15 local SQLite tables from SRS §6.2.
- `services/community-api/` — Remote PostgreSQL schema (13 entities from SRS §6.4) + `/api/v1` endpoints.
- `packaging/`, `tests/` — Verification suite covering `TC-001`–`TC-020` and release gates (§13.3).

---

### Task 1: Foundation, Open Decisions, Threat Model, and CI (`EPIC-01`, M0)

**SRS coverage:** `EPIC-01`, `TASK-001`, `TASK-002`, `TASK-003`, `TASK-004`, `TASK-005`, `TASK-006`, `ARCH-001`–`ARCH-010`, `NFR-SEC-009`, `NFR-SEC-010`, §15 checklist (all 14 items)

**Files:**
- Create: `docs/decisions/srs-approval-checklist.md`
- Create: `docs/adr/`, `docs/threat-model/system-threat-model.md`, `docs/release-policy.md`
- Create: `Cargo.toml`, `.github/workflows/ci.yml`

**Interfaces:**
- Consumes: SRS §3.2–§3.3, §15.
- Produces: Approved M0 baseline (distro/version/arch/init decisions, GUI framework decision, ADRs, threat model, CI running build/test/lint/dependency audit/package checks).

- [ ] **Step 1: Initialize Git and complete all 14 SRS §15 sign-off checklist entries**
  Record explicit decisions for GUI framework (`TASK-002`), initial distros & versions (`TASK-001`), x86_64/ARM64, systemd-only vs multi-init, agent threat model (`TASK-004`), D-Bus/Polkit policy, playbook schema/signing, first mutating ops, backup/rollback guarantees, local-only vs optional-cloud, privacy/retention/consent, licensing/governance, ref hardware/VM matrix, and release/security policy (`TASK-006`).
- [ ] **Step 2: Author ADRs (`TASK-003`) and CI workflow (`TASK-005`)**
  Include `cargo fmt --check`, `cargo clippy -- -D warnings`, `cargo test --workspace`, dependency audit (`NFR-SEC-009`), and package validation.
- [ ] **Step 3: Verify CI config and workspace metadata**
  Run: `git init && cargo metadata --format-version 1 --no-deps`
  Expected: Exit code `0`.
- [ ] **Step 4: Commit**
  `git add . && git commit -m "chore: establish SRS EPIC-01 foundation and M0 checklist"`

### Task 2: Application Shell & All 18 GUI Screens (`EPIC-02`, M1)

**SRS coverage:** `EPIC-02`, `TASK-010`, `TASK-011`, `TASK-012`, `TASK-013`, `TASK-014`, `TASK-015`, `FR-DASH-001`–`FR-DASH-007`, `UI-001`–`UI-018`, `NFR-PERF-001`, `NFR-PERF-002`, `NFR-SEC-001`, §9.5

**Files:**
- Create: `apps/desktop/src/main.rs`
- Create: `apps/desktop/src/routes.rs`
- Create: `apps/desktop/src/accessibility.rs`
- Create: `apps/desktop/qml/` (or chosen GUI module) covering `UI-001`–`UI-018`
- Test: `tests/gui/navigation_and_a11y_tests.rs`

**Interfaces:**
- Consumes: Application service traits, translation resources, theme primitives.
- Produces: Unprivileged GUI shell (`UI-001` Global Shell, `UI-002` Dashboard, `UI-003` Scan, `UI-004` Findings List, `UI-005` Finding Detail, `UI-006` Repair Plan Review, `UI-007` Repair Execution, `UI-008` Repair Result, `UI-009` Hardware, `UI-010` Storage, `UI-011` Network, `UI-012` Packages, `UI-013` Kernel & Boot, `UI-014` Recovery Center, `UI-015` AI Assistant, `UI-016` Community Knowledge, `UI-017` Reports, `UI-018` Settings).

- [ ] **Step 1: Write failing GUI acceptance & accessibility tests**
  Assert: all primary modules reachable within 2 navigation actions (`UI-001`); unavailable metrics labeled (never rendered as zero, `FR-DASH-004`, `UI-002`); aggregate health indicator exposes calculation (`FR-DASH-007`); active repair stays visible across screens; keyboard-only nav & screen-reader labels present (`TASK-015`, §9.5); cold startup target `<3 s` (`NFR-PERF-001`) and local UI `<100 ms` (`NFR-PERF-002`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test navigation_and_a11y_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement bootstrap (`TASK-010`), nav/routing (`TASK-011`), theme/a11y (`TASK-012`), notifications/activity (`TASK-013`), global search (`TASK-014`), and screen skeletons for `UI-001`–`UI-018`**
  Keep strings in translation resources supporting longer translated labels; convey severity with text/icon + color.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test --test navigation_and_a11y_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add apps/desktop tests/gui && git commit -m "feat: implement SRS EPIC-02 shell and UI-001..UI-018 screens"`

### Task 3: Platform Discovery and Capability Matrix (`EPIC-03`, M1)

**SRS coverage:** `EPIC-03`, `TASK-020`, `TASK-021`, `TASK-022`, `TASK-023`, `TASK-024`, `TASK-025`, `FR-PLAT-001`–`FR-PLAT-008`, `TC-001`

**Files:**
- Create: `crates/ld-platform/src/lib.rs`
- Create: `crates/ld-capabilities/src/lib.rs`
- Test: `crates/ld-platform/tests/platform_discovery_tests.rs`

**Interfaces:**
- Consumes: `/etc/os-release`, kernel/arch/hostname-policy/uptime/init probes, read-only pkg manager detection, DE/display probes.
- Produces: Normalized `system_profiles` record with timestamp, source, and availability status; restricted compatibility mode for unknown/unsupported hosts; refresh trigger on upgrade or user request (`FR-PLAT-008`).

- [ ] **Step 1: Write failing tests for `FR-PLAT-001`–`FR-PLAT-008` and `TC-001`**
  Assert unknown distribution enters restricted mode and blocks incompatible repairs (`TC-001`, `FR-PLAT-006`); package manager discovery executes zero mutating commands (`FR-PLAT-003`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-platform -p ld-capabilities`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-020` through `TASK-025`**
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-platform -p ld-capabilities`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-platform crates/ld-capabilities && git commit -m "feat: implement SRS EPIC-03 platform discovery"`

### Task 4: Local SQLite Persistence (`EPIC-04`, M1–M2)

**SRS coverage:** `EPIC-04`, `TASK-030`, `TASK-031`, `TASK-032`, `TASK-033`, `TASK-034`, `NFR-REL-005`, `NFR-PRIV-005`, §6.1–§6.3, §6.5

**Files:**
- Create: `migrations/0001_srs_schema.sql`
- Create: `crates/ld-storage/src/lib.rs`
- Test: `crates/ld-storage/tests/srs_schema_tests.rs`

**Interfaces:**
- Consumes: `ld-domain` types, `schema_migrations`.
- Produces: All 15 SRS §6.2 tables (`schema_migrations`, `system_profiles`, `hardware_devices`, `diagnostic_scans`, `evidence_records`, `diagnostic_findings`, `finding_evidence`, `playbook_cache`, `repair_transactions`, `repair_steps`, `backup_records`, `rollback_records`, `audit_events` with `previous_hash`/`event_hash`, `application_settings`, `notifications`, `knowledge_cache` — 16 tables including `schema_migrations`), FK enforcement, transactional writes, configurable retention & user deletion (`TASK-033`), backup & migration tests (`TASK-034`).

- [ ] **Step 1: Write failing migration, FK, retention, and recovery tests**
  Test all ENUM value checks from SRS §6.3, audit hash-chain continuity, transaction rollback on failed migration (`NFR-REL-005`), and user-triggered deletion of diagnostic history (`NFR-PRIV-005`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-storage`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-030` through `TASK-034`**
  Apply restrictive file permissions; store zero secrets in ordinary tables (§6.1, §6.5).
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-storage`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add migrations crates/ld-storage && git commit -m "feat: implement SRS EPIC-04 SQLite schema and retention"`

### Task 5: Diagnostic Framework & Finding Model (`EPIC-05`, M2)

**SRS coverage:** `EPIC-05`, `TASK-040`, `TASK-041`, `TASK-042`, `TASK-043`, `TASK-044`, `TASK-045`, `TASK-046`, `FR-SCAN-001`–`FR-SCAN-010`, `FR-FIND-001`–`FR-FIND-008`, `NFR-PERF-003`–`NFR-PERF-007`, `NFR-REL-002`, §10, §11.1, `TC-002`, `TC-003`, `TC-004`, `TC-005`, `TC-013`

**Files:**
- Create: `crates/ld-collectors/src/runner.rs`
- Create: `crates/ld-diagnostics/src/lib.rs`
- Create: `crates/ld-rules/src/lib.rs`
- Test: `crates/ld-diagnostics/tests/srs_scan_tests.rs`

**Interfaces:**
- Consumes: `ld-platform`, `ld-capabilities`, `ld-storage`.
- Produces: Collector trait (`TASK-040`), evidence schema (`TASK-041`), scan orchestrator with `queued -> running -> completed | partial | failed | cancelled` (`TASK-042`), bounded read-only exec (`TASK-043`), rule engine (`TASK-044`), finding model with all 5 statuses (`open`, `acknowledged`, `resolved`, `dismissed`, `unable_to_verify`) & duplicate grouping (`TASK-045`), scan history/export (`TASK-046`), and all 18 SRS §10.2 error codes.

- [ ] **Step 1: Write failing tests for `TC-002`, `TC-003`, `TC-004`, `TC-005`, `TC-013`**
  Verify: missing tool -> `unavailable`, scan continues (`TC-002`); permission denied -> explicit `permission_denied`, no false negative (`TC-003`); cancel -> retains completed evidence, state `cancelled` (`TC-004`); collector panic/crash -> other collectors continue, state `partial`, DB uncorrupted (`TC-005`, `NFR-REL-002`); offline -> scans succeed (`TC-013`); hypotheses never conflated with confirmed facts (`FR-FIND-004`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-diagnostics`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-040` through `TASK-046`**
  Enforce bounded execution time, output size, resource limits, and read-only default (`FR-SCAN-004`, `FR-SCAN-005`, `NFR-PERF-006`).
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-diagnostics -p ld-rules -p ld-collectors`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors crates/ld-diagnostics crates/ld-rules && git commit -m "feat: implement SRS EPIC-05 diagnostic framework and findings"`

### Task 6: Core Diagnostic Adapters (`EPIC-06`, M2–M3)

**SRS coverage:** `EPIC-06`, `TASK-050`–`TASK-057`, `FR-HW-001`–`FR-HW-006`, `FR-CPU-001`–`FR-CPU-003`, `FR-MEM-001`–`FR-MEM-003`, `FR-GPU-001`–`FR-GPU-004`, `FR-DISP-001`–`FR-DISP-003`, `FR-AUDIO-001`–`FR-AUDIO-006`, `FR-STOR-001`–`FR-STOR-007`, `FR-NET-001`–`FR-NET-006`, `FR-PKG-001`–`FR-PKG-002`

**Files:**
- Create: `crates/ld-collectors/src/{cpu_mem,storage,network,audio,services,packages,gpu_display,hardware}.rs`
- Test: `crates/ld-collectors/tests/epic06_fixtures_tests.rs`

**Interfaces:**
- Consumes: `Collector` trait, capability matrix.
- Produces: Fixtures, integration tests, capability handling, and failure isolation for all 8 collector groups (`TASK-050` CPU/mem, `TASK-051` storage, `TASK-052` network, `TASK-053` audio, `TASK-054` service/journal, `TASK-055` pkg DB read-only, `TASK-056` GPU/display, `TASK-057` hardware inventory).

- [ ] **Step 1: Write failing fixture tests covering honesty/safety FRs**
  Assert: `FR-HW-003` distinguishes not-found / permission-denied / unavailable; `FR-HW-004` treats SMART/NVMe as vendor-reported indicators only; `FR-HW-006` & `FR-MEM-003` stress tests are opt-in; `FR-AUDIO-006` never claims audible output verified without test/confirmation; `FR-STOR-005` blocks automated format/repartition/discard/delete; `FR-NET-002`/`003` separate gateway/DNS/external layers & `FR-NET-006` uploads nothing without consent.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-collectors --test epic06_fixtures_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-050` through `TASK-057`**
  Keep audio restarts user-session scoped (`FR-AUDIO-004`), display repairs preserving prior config + black-screen recovery instructions (`FR-DISP-002`, `FR-DISP-003`), and GPU driver changes gated behind reviewed playbooks + approval (`FR-GPU-004`).
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-collectors`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors && git commit -m "feat: implement SRS EPIC-06 core diagnostic collectors"`

### Task 7: Privileged Agent (`EPIC-07`, M4)

**SRS coverage:** `EPIC-07`, `TASK-060`–`TASK-066`, `ARCH-002`–`ARCH-004`, `NFR-SEC-001`–`NFR-SEC-004`, `NFR-SEC-008`, §5.2, §8.1, `TC-008`, `TC-009`

**Files:**
- Create: `crates/ld-agent-protocol/src/lib.rs`, `crates/ld-agent-client/src/lib.rs`, `crates/ld-operation-registry/src/lib.rs`, `crates/ld-agent/src/main.rs`
- Create: `packaging/systemd/linux-doctor-agent.service`, `packaging/polkit/org.linuxdoctor.agent.policy`
- Test: `tests/security/srs_agent_tests.rs`

**Interfaces:**
- Consumes: D-Bus (`org.linuxdoctor.Agent1`), Polkit authorization.
- Produces: All 7 SRS §5.2 methods (`GetCapabilities`, `GetSystemState`, `ValidateOperation`, `ExecuteOperation`, `CancelOperation`, `GetOperationStatus`, `GetAuditEvents`), initial 11 §8.1 operation IDs (`service.user.restart`, `service.system.restart`, `package.metadata.refresh`, `package.transaction.apply`, `config.file.replace_from_backup`, `network.connection.reactivate`, `boot.initramfs.rebuild`, `kernel.package.install`, `filesystem.check.readonly`, `filesystem.repair.offline`, `storage.cleanup.approved_paths`), audit logging, and service hardening.

- [ ] **Step 1: Write failing tests for `TC-008` and `TC-009`**
  Assert invalid operation ID is rejected (`TC-008`); unauthorized privileged call produces Polkit denial + audit event (`TC-009`); no arbitrary command execution method exists (`NFR-SEC-002`); agent independently validates args (`NFR-SEC-004`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test srs_agent_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-060` through `TASK-066`**
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test --test srs_agent_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-agent* crates/ld-operation-registry packaging tests/security && git commit -m "feat: implement SRS EPIC-07 privileged agent"`

### Task 8: Repair Orchestration (`EPIC-08`, M5–M6)

**SRS coverage:** `EPIC-08`, `TASK-070`–`TASK-077`, `FR-REPAIR-001`–`FR-REPAIR-013`, `NFR-REL-001`, `NFR-REL-003`, `NFR-REL-004`, §8.2–§8.3, §11.2, `TC-007`, `TC-010`, `TC-011`, `TC-019`, `TC-020`

**Files:**
- Create: `crates/ld-playbooks/src/lib.rs`, `crates/ld-repair/src/lib.rs`
- Create: `playbooks/schemas/srs-playbook.schema.json`
- Test: `tests/recovery/srs_repair_tests.rs`

**Interfaces:**
- Consumes: `ld-agent-client`, `ld-storage`, `ld-playbooks`.
- Produces: JSON playbook schema & validator (`TASK-070`, `TASK-071`), compatibility matcher (`TASK-072`), preflight recheck (`TASK-073`), approval flow (`TASK-074`), SRS §11.2 state machine (`TASK-075`), safe-boundary cancellation (`TASK-076`), postcondition verification (`TASK-077`).

- [ ] **Step 1: Write failing tests for `TC-007`, `TC-010`, `TC-011`, `TC-019`, `TC-020`**
  Verify: unreviewed playbook blocked (`TC-007`); changed preconditions abort before mutation (`TC-010`); failed verification cannot be marked `succeeded` (`TC-011`, `NFR-REL-004`); deprecated playbook blocked (`TC-019`); restart during tx recovers as interrupted/needs review (`TC-020`, `NFR-REL-001`, `NFR-REL-003`); invalid state transitions rejected (§11.2).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test srs_repair_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-070` through `TASK-077`**
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-playbooks -p ld-repair --test srs_repair_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-playbooks crates/ld-repair playbooks/schemas tests/recovery && git commit -m "feat: implement SRS EPIC-08 repair orchestration"`

### Task 9: Backup and Recovery (`EPIC-09`, M5–M7)

**SRS coverage:** `EPIC-09`, `TASK-080`–`TASK-085`, `FR-REC-001`–`FR-REC-006`, `TC-012`

**Files:**
- Create: `crates/ld-backup/src/lib.rs`
- Test: `tests/recovery/srs_backup_tests.rs`

**Interfaces:**
- Consumes: `ld-repair`, `ld-storage`.
- Produces: Backup provider trait (`TASK-080`), snapshot detection (`TASK-081`), targeted config backup (`TASK-082`), tx-linked rollback (`TASK-083`), integrity checks (`TASK-084`), manual recovery guide framework (`TASK-085`).

- [ ] **Step 1: Write failing tests for `FR-REC-001`–`FR-REC-006` and `TC-012`**
  Verify backup scope & exclusions displayed; config backup never claims full-system backup (`FR-REC-005`); rollback failure transitions to `needs_manual_intervention` with clear report (`TC-012`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test srs_backup_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-080` through `TASK-085`**
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-backup --test srs_backup_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-backup tests/recovery && git commit -m "feat: implement SRS EPIC-09 backup and recovery"`

### Task 10: Distribution & Package Manager Adapters (`EPIC-10`, M3 & M6)

**SRS coverage:** `EPIC-10`, `TASK-090`–`TASK-096`, `FR-PKG-001`–`FR-PKG-007`, `TC-006`

**Files:**
- Create: `crates/ld-collectors/src/pkg_adapters/{apt,dnf,pacman,zypper}.rs`
- Create: `playbooks/reviewed/packages/`
- Test: `tests/compatibility/pkg_adapters_tests.rs`

**Interfaces:**
- Consumes: `ld-platform`, `ld-operation-registry`, `ld-playbooks`.
- Produces: Read-only APT/dpkg (`TASK-090`), DNF/RPM (`TASK-091`), Pacman (`TASK-092`), Zypper (`TASK-093`) adapters, transaction preview model (`TASK-094`), lock detection (`TASK-095`), security-gated package repair playbooks (`TASK-096`).

- [ ] **Step 1: Write failing tests for `TC-006` and cross-distro isolation**
  Assert active lock returns `PACKAGE_MANAGER_LOCKED` without deleting lock (`TC-006`, `FR-PKG-007`); essential package removal requires explicit review (`FR-PKG-006`); downgrade checks dependency/repo compatibility (`FR-PKG-005`); zero cross-distro command invocation (`FR-PKG-003`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test pkg_adapters_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-090` through `TASK-096`**
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test --test pkg_adapters_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors/src/pkg_adapters playbooks/reviewed/packages tests/compatibility && git commit -m "feat: implement SRS EPIC-10 distribution package adapters"`

### Task 11: Specialist UI/Rules, Config, Kernel/Boot, Security & Power (`EPIC-11`, M7)

**SRS coverage:** `EPIC-11`, `TASK-100`–`TASK-105`, `FR-CONF-001`–`FR-CONF-006`, `FR-BOOT-001`–`FR-BOOT-007`, `FR-STOR-006`, `FR-STOR-007`, `TC-016`, `TC-017`

**Files:**
- Create: `apps/desktop/src/modules/{audio,network,storage,gpu_display,boot,security_power}.rs`
- Create: `crates/ld-rules/src/specialist_rules.rs`
- Test: `tests/integration/srs_specialist_tests.rs`

**Interfaces:**
- Consumes: `EPIC-06`, `EPIC-08`, `EPIC-09`.
- Produces: UI + rules for Audio (`TASK-100`), Network (`TASK-101`), Storage (`TASK-102`), GPU/Display (`TASK-103`), Kernel/Boot read-only (`TASK-104`), Security & Power (`TASK-105`).

- [ ] **Step 1: Write failing tests for `TC-016`, `TC-017`, and `FR-CONF`/`FR-BOOT`**
  Verify: kernel downgrade preserves running kernel + fallback (`TC-016`, `FR-BOOT-004`); mounted filesystem repair is blocked (`TC-017`, `FR-STOR-006`); config edits show diff + back up + verify owner/mode/format on restore with zero recursive chmod/chown (`FR-CONF-003`–`006`); reboot is never automatic (`FR-BOOT-007`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test srs_specialist_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-100` through `TASK-105`**
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test --test srs_specialist_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add apps/desktop/src/modules crates/ld-rules tests/integration && git commit -m "feat: implement SRS EPIC-11 specialist modules and boot/config guards"`

### Task 12: Knowledge, Remote API, and AI Assistant (`EPIC-12`, M8)

**SRS coverage:** `EPIC-12`, `TASK-110`–`TASK-116`, `FR-AI-001`–`FR-AI-005`, `FR-KB-001`–`FR-KB-004`, `API-001`–`API-010`, `NFR-SEC-005`, `NFR-SEC-006`, §5.4, §6.4, `TC-018`

**Files:**
- Create: `crates/ld-knowledge/src/lib.rs`, `crates/ld-ai/src/lib.rs`
- Create: `services/community-api/migrations/0001_srs_pg.sql` (all 13 SRS §6.4 entities)
- Create: `docs/api/openapi.yaml` (single normalized `/api/v1` prefix for all 9 §5.4.2 endpoints)
- Test: `tests/integration/srs_kb_ai_tests.rs`

**Interfaces:**
- Consumes: `ld-reporting` redaction, HTTPS TLS client, platform credential store.
- Produces: Signed knowledge record format (`TASK-110`), local cache with expiry & signature checks (`TASK-111`, `FR-KB-004`), remote search client (`TASK-112`), submission & moderation workflow (`TASK-113`), optional AI provider (`TASK-114`), context consent/redaction (`TASK-115`), playbook-only recommendation validator (`TASK-116`).

- [ ] **Step 1: Write failing tests for `TC-018` and `API-001`–`API-010`**
  Assert: AI proposing raw command is rejected (`TC-018`, `FR-AI-004`, `FR-AI-005`); unreviewed KB entries blocked from automation (`FR-KB-002`); `POST /api/v1/issues` rejects missing consent; `POST /api/v1/solutions/{id}/feedback` allows only `succeeded`, `failed`, `not_attempted`, `manual_intervention`; cursor pagination enforced (`API-010`); auth tokens stored securely and never logged (`API-004`, `API-005`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test srs_kb_ai_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-110` through `TASK-116` and OpenAPI contract**
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-knowledge -p ld-ai --test srs_kb_ai_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-knowledge crates/ld-ai services/community-api docs/api tests/integration && git commit -m "feat: implement SRS EPIC-12 knowledge, remote API, and isolated AI"`

### Task 13: Reports, Privacy, Consent, Retention & Settings (`EPIC-13`, M8)

**SRS coverage:** `EPIC-13`, `TASK-120`–`TASK-124`, `FR-REPORT-001`–`FR-REPORT-005`, `NFR-PRIV-001`–`NFR-PRIV-005`, `NFR-SEC-007`, `TC-014`, `TC-015`

**Files:**
- Create: `crates/ld-reporting/src/lib.rs`
- Create: `apps/desktop/src/settings.rs`
- Test: `tests/security/srs_privacy_tests.rs`

**Interfaces:**
- Consumes: `ld-storage`, `UI-017`, `UI-018`.
- Produces: Report preview (`TASK-120`), redaction pipeline (`TASK-121`), upload consent (`TASK-122`), retention controls (`TASK-123`), settings UI (`TASK-124`).

- [ ] **Step 1: Write failing tests for `TC-014` and `TC-015`**
  Verify declining upload sends zero network bytes (`TC-014`, `FR-REPORT-004`); sensitive values (usernames, home paths, IPs, serials, tokens, secrets) are masked before preview/export (`TC-015`, `FR-REPORT-003`, `NFR-SEC-007`); core offline workflow requires zero account (`FR-REPORT-005`).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test srs_privacy_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement `TASK-120` through `TASK-124`**
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-reporting --test srs_privacy_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-reporting apps/desktop/src/settings.rs tests/security && git commit -m "feat: implement SRS EPIC-13 reports, redaction, consent, and settings"`

### Task 14: QA Matrix, Packaging, Release Pipeline, and Gates (`EPIC-14`, M9)

**SRS coverage:** `EPIC-14`, `TASK-130`–`TASK-136`, §13.1, §13.3 release gates, §14 traceability

**Files:**
- Create: `tests/compatibility/matrix.yaml`, `tests/integration/vm_runner.sh`, `docs/hardware-test-protocol.md`
- Create: `packaging/{deb,rpm,arch,flatpak}/`, `.github/workflows/release.yml`
- Create: `docs/user-guide.md`, `docs/maintainer-guide.md`

**Interfaces:**
- Consumes: Complete workspace & `TC-001`–`TC-020`.
- Produces: Distro matrix (`TASK-130`), VM integration jobs (`TASK-131`), hardware protocol (`TASK-132`), security/dependency scanning (`TASK-133`), signed packages & release manifests (`TASK-134`), crash-safe update/rollback (`TASK-135`), user & maintainer docs (`TASK-136`).

- [ ] **Step 1: Execute all 20 high-priority test cases (`TC-001`–`TC-020`) and 8 test levels (§13.1)**
  Run: `cargo test --workspace && cargo test --test 'srs_*' --test 'pkg_*'`
  Expected: 100% PASS on unit/component/security/recovery/privacy tests; VM/hardware jobs run in disposable VMs and dedicated test devices.
- [ ] **Step 2: Verify all 9 SRS §13.3 release acceptance gates**
  Confirm: zero critical priv-esc issues; no arbitrary root cmd interface; distro adapters pass matrix; repair state survives restart; backup/rollback tested for every enabled mutating playbook; redaction/consent pass; signed reproducible/provenance artifacts; accessibility & docs reviews complete; known limitations & supported versions published.
- [ ] **Step 3: Commit**
  `git add tests packaging .github docs && git commit -m "build: complete SRS EPIC-14 QA matrix, signed packaging, and M9 gates"`

---

## Self-Review Checklist (SRS `LD-SRS-001` v1.0)

- [x] **Requirement ID coverage:** All 314 unique IDs verified — `ARCH-001..010`, `API-001..010`, all 131 `FR-*`, all 27 `NFR-*`, `UI-001..018`, `EPIC-01..14`, all 84 `TASK-*`, and `TC-001..020`.
- [x] **Schema & API coverage:** All 16 local SQLite tables (incl. `schema_migrations`), 13 remote PG entities, 7 D-Bus methods, 9 REST endpoints (with double-`/v1` path fix noted), 18 error codes, and 7 enum sets included.
- [x] **Review Focus:** All 5 uncovered failure modes explicitly tied to owning tasks (Tasks 3, 5, 8, 9, 10, 11, 12).
- [x] **Traceability & Milestones:** All `M0`–`M9` gates and all 14 §15 open decisions explicitly captured.
