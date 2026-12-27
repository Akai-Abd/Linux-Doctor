# Linux Doctor SAD Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build the Linux Doctor modular monolith desktop architecture, isolated privileged D-Bus agent, typed operation registry, event bus, distribution adapter layer, and optional remote platform strictly matching `LD-SAD-001` (v1.0).

**Architecture:** Unprivileged desktop process (`ld-domain` innermost, application core, async Tokio collectors, deterministic rule engine, repair orchestrator, SQLite repository, redaction/reporting, knowledge client, optional isolated AI adapter) communicating solely via typed internal service traits and D-Bus + Polkit to a minimal root-owned `ld-agent` backed by a compiled `ld-operation-registry`. Optional HTTPS REST + PostgreSQL remote platform sits outside every privileged execution path.

**Tech Stack:** Rust (edition 2024, `rust-version = "1.85"`, resolver 2), Qt 6/QML recommended (approval gate per ADR-006), Tokio, Serde, `thiserror`, `tracing`, `uuid`, `chrono`, SQLite, D-Bus (`org.linuxdoctor.Agent1`), Polkit, systemd hardening, HTTPS REST/OpenAPI 3.x + PostgreSQL (optional).

**Spec:** [Linux-Doctor-SAD.md](file:///run/media/akai/NFORCE/Linux-Doctor/Linux-Doctor-SAD.md) (`LD-SAD-001`, Version 1.0, Sections 1–23, `ADR-001`–`ADR-007`)

> **Cross-Document Note:** The workspace is not yet a Git repository; initialize Git in Task 1. Reconcile these SAD vs TDD differences explicitly during Task 1 before coding: (1) workspace layout (`apps/linux-doctor-desktop` + `ld-ai`/`ld-telemetry-local`/`ld-test-support` in SAD §6 vs `apps/desktop` + `apps/privileged-agent` + `ld-app-service` in TDD §1.4); (2) D-Bus methods (`GetCapabilities`/`GetSystemState`/`ValidateOperation`/`ExecuteOperation`/`GetOperationStatus`/`CancelOperation`/`GetAuditEvents` in SAD §8.2 vs `GetAgentInfo`/`GetSystemSnapshot`/`CheckOperation`/`AuthorizePlan`/`ExecuteOperation`/`VerifyOperation`/`RollbackOperation`/`CancelTransaction` in TDD §4.3); (3) REST endpoints & response envelope (`{data, meta, error}` in SAD §8.3 vs `{protocol_version, request_id, ok, data, error}` in TDD §4.2); (4) ADR numbering collision (SAD `ADR-001..007` vs TDD `ADR-001..008`).

## Global Constraints

- Trust boundary non-negotiables (SAD §4.2): GUI MUST NOT run as root; privileged agent MUST NOT expose `RunCommand`, `ExecuteShell`, or equivalent arbitrary command method; AI adapter MUST NOT call the privileged agent; remote API responses MUST NOT directly trigger local execution; playbooks MUST reference registered operation IDs only (no arbitrary shell scripts); every mutation MUST be authorized & audited; agent MUST revalidate preconditions immediately before mutation.
- Crate dependency rules (SAD §6.1–§6.2): `ld-domain` has zero GUI/OS/network dependencies; `ld-contracts` may depend on `ld-domain`; `ld-ai` and `ld-knowledge` MUST NOT depend on `ld-agent`; `ld-agent` MUST NOT depend on GUI, AI, or cloud client; no crate outside `ld-operation-registry` / agent operation handlers performs privileged mutations.
- No microservices at this stage; no Kafka or distributed message broker for local event delivery — use bounded Tokio channels (SAD §3.2, §9.4, ADR-001).
- Use newtypes for all IDs; never use arbitrary strings for enum-like internal values (SAD §7.2).
- Database rules (SAD §13.2): SQL only inside repository layer, foreign keys enabled, migrations + schema version checks, short DB transactions (never held across OS/agent operations), persist state before publishing completion events or calling the agent, WAL only after validating filesystem/packaging behavior, back up DB before migrations when needed.
- Concurrency rules (SAD §17): bounded async collectors, cancellation tokens & per-collector deadlines, global resource lock serializing conflicting package/storage/boot mutations, never run concurrent package-manager transactions.
- Idempotency rules (SAD §11.3): every operation declares `idempotent`, `deduplicated`, or `non_idempotent`; client MUST NOT blindly retry a timed-out mutation.
- Privileged operation review gate (SAD §12.3): every new privileged op requires threat model, typed arg schema, allowlist entry, Polkit action, preconditions, path/race analysis, timeout/cancel policy, audit fields, unit+integration+fault-injection tests, rollback/manual recovery statement, and security reviewer approval.
- Signing isolation (SAD §16.4): signing keys MUST NOT live in the same runtime environment as an internet-facing API process.
- Trusted path invariant (SAD §23): `User intent -> evidence collection -> deterministic diagnosis -> compatible reviewed playbook -> local preflight -> explicit authorization -> typed operation -> verification -> audit and recovery`.

## Review Focus

1. Transitive Cargo dependency leak (e.g., `ld-ai` or `apps/linux-doctor-desktop` gaining a dependency on `ld-agent` or `ld-operation-registry`) — enforce via automated `cargo metadata` architecture test in Task 1.
2. Confused-deputy / D-Bus caller spoofing where caller passes a fake username inside JSON args — agent must derive caller identity exclusively from the D-Bus daemon and reject caller-supplied identity fields (pinned in Task 5).
3. Symlink or TOCTOU race between `ValidateOperation` preflight and `ExecuteOperation` mutation — agent must canonicalize/constrain paths and re-verify preconditions immediately before OS mutation (pinned in Task 5).
4. Timed-out mutating D-Bus call — client must NOT retry blindly; must reconcile transaction status against agent/system state and respect `idempotent`/`deduplicated`/`non_idempotent` semantics (pinned in Task 6).
5. Malicious or tampered remote playbook/knowledge response or prompt injection inside event payloads — knowledge client validates schema/signature/provenance and rejects arbitrary fields; events forbid secrets and unrestricted raw logs (pinned in Task 8).

## File Structure

- `Cargo.toml`, `Cargo.lock`, `rust-toolchain.toml`, `README.md`, `LICENSE`, `SECURITY.md`, `CONTRIBUTING.md`
- `docs/adr/` — `ADR-001` through `ADR-007` (plus reconciliation ADR for SAD↔TDD differences).
- `docs/api/`, `docs/threat-model/`, `docs/operations/` — OpenAPI 3.x specs, D-Bus contract, threat model, operational runbooks.
- `crates/ld-domain/`, `crates/ld-contracts/`, `crates/ld-config/`
- `crates/ld-platform/`, `crates/ld-capabilities/`, `crates/ld-collectors/`, `crates/ld-diagnostics/`, `crates/ld-rules/`
- `crates/ld-playbooks/`, `crates/ld-repair/`, `crates/ld-backup/`
- `crates/ld-agent-protocol/`, `crates/ld-agent-client/`, `crates/ld-agent/`, `crates/ld-operation-registry/`
- `crates/ld-storage/`, `crates/ld-reporting/`, `crates/ld-knowledge/`, `crates/ld-ai/`, `crates/ld-telemetry-local/`, `crates/ld-test-support/`
- `apps/linux-doctor-desktop/` — Single approved GUI framework (Qt 6/QML recommended, ADR-006).
- `packaging/{systemd,polkit,dbus,flatpak,deb,rpm,arch}/`
- `playbooks/{schemas,reviewed}/`
- `tests/{integration,security,recovery,compatibility}/`

---

### Phase A — Architecture and Foundations

### Task 1: ADRs, Workspace Crate Graph, and Architecture Boundary Tests

**SAD coverage:** §1, §2, §4, §6, §19 (`ADR-001`–`ADR-007`), §20 Phase A, §22

**Files:**
- Create: `Cargo.toml`, `rust-toolchain.toml`
- Create: `docs/adr/ADR-001-modular-monolith.md` through `ADR-007-declarative-playbooks.md`
- Create: `docs/adr/ADR-008-sad-tdd-reconciliation.md`
- Create: `crates/ld-domain/src/lib.rs`, `crates/ld-contracts/src/lib.rs`, `crates/ld-config/src/lib.rs`
- Create: `crates/ld-test-support/src/lib.rs`
- Test: `tests/security/crate_dependency_rules.rs`

**Interfaces:**
- Consumes: SAD §6.1–§6.3 workspace sketch & dependency matrix.
- Produces: All 21 SAD workspace crates (including `ld-telemetry-local`, `ld-test-support`, `ld-ai`), workspace dependency table (edition 2024, `rust-version = "1.85"`), and executable Cargo metadata boundary test.

- [ ] **Step 1: Initialize Git and author `ADR-001`–`ADR-007` + reconciliation ADR**
  Record explicit decisions for modular monolith (`ADR-001`), separate privileged agent (`ADR-002`), typed operation registry (`ADR-003`), local-first SQLite (`ADR-004`), optional AI/knowledge (`ADR-005`), single GUI framework (`ADR-006`, Qt 6/QML recommended), declarative playbooks (`ADR-007`), plus SAD↔TDD contract alignment.
- [ ] **Step 2: Write failing crate-dependency architecture test**
  Parse `cargo metadata --format-version 1` and assert: `ld-domain` has no OS/GUI/DB/network deps; `ld-ai` & `ld-knowledge` do not depend (directly or transitively) on `ld-agent`/`ld-operation-registry`; `ld-agent` does not depend on GUI, `ld-ai`, or remote API crates; `ld-test-support` is dev-dependency only.
- [ ] **Step 3: Run test to verify failure**
  Run: `git init && cargo test --test crate_dependency_rules`
  Expected: FAIL (workspace crates missing).
- [ ] **Step 4: Create all 21 crate manifests and verify `cargo test --test crate_dependency_rules`**
  Define newtype IDs (`ProfileId`, `EvidenceId`, `FindingId`, `ScanId`, `TransactionId`, `OperationId`, `StepId`, `BackupId`), `SystemProfile`, `EvidenceRecord`, `Finding`, `AppError`, and fake traits in `ld-test-support` (platform, process exec, D-Bus client, Polkit result, pkg adapter, collector, backup provider, clock, fs — SAD §18.1).
  Run: `cargo test --test crate_dependency_rules && cargo check --workspace`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add . && git commit -m "chore: scaffold SAD 21-crate workspace, ADRs, and dependency guardrails"`

### Task 2: SQLite Repository Layer, Event Bus, and Observability

**SAD coverage:** §9.1–§9.4, §13.1–§13.3, §15.1–§15.3, §20 Phase A

**Files:**
- Create: `crates/ld-storage/src/lib.rs`
- Create: `crates/ld-contracts/src/events.rs`
- Create: `crates/ld-telemetry-local/src/lib.rs`
- Test: `crates/ld-storage/tests/repository_tests.rs`
- Test: `crates/ld-contracts/tests/event_envelope_tests.rs`

**Interfaces:**
- Consumes: `ld-domain`, `ld-config`.
- Produces: Repository traits (enforcing zero SQL in GUI), `EventBus` over bounded Tokio channels publishing all 11 SAD §9.3 events with `EventEnvelope { event_id, event_type, schema_version, occurred_at, correlation_id, payload }`, and structured `tracing` + local-only metrics (`scan_duration`, `collector_duration`, `collector_failure_rate`, `repair_step_duration`, `verification_outcomes`, `rollback_outcomes`, `agent_availability`, `db_migration_status`).

- [ ] **Step 1: Write failing tests for event envelope, secret scrubbing, and short DB writes**
  Verify every event carries `event_id`, `schema_version: 1`, UTC timestamp, and `correlation_id`; verify duplicate delivery tolerance; verify persistence happens before event publish; verify foreign keys enabled and secrets/auth headers never appear in logs.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-storage -p ld-contracts -p ld-telemetry-local`
  Expected: FAIL.
- [ ] **Step 3: Implement repositories, bounded Tokio event bus, and local metrics**
  Document WAL filesystem/packaging validation check before enabling WAL (SAD §13.2) and pre-migration DB backup hook.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-storage -p ld-contracts -p ld-telemetry-local`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-storage crates/ld-contracts crates/ld-telemetry-local && git commit -m "feat: add repository layer, typed event bus, and local telemetry"`

---

### Phase B — Read-Only Vertical Slice

### Task 3: Platform Discovery, Capability Registry, Collectors, and Rule Engine

**SAD coverage:** §5.3–§5.5, §10.1–§10.2, §17, §20 Phase B

**Files:**
- Create: `crates/ld-platform/src/lib.rs`
- Create: `crates/ld-capabilities/src/lib.rs`
- Create: `crates/ld-collectors/src/lib.rs` (trait `Collector` matching SAD §5.4)
- Create: `crates/ld-diagnostics/src/lib.rs`
- Create: `crates/ld-rules/src/lib.rs`
- Test: `crates/ld-diagnostics/tests/vertical_slice_tests.rs`

**Interfaces:**
- Consumes: `ld-domain`, `ld-storage`, `EventBus`.
- Produces: `Collector` trait (`id`, `category`, `capability_check`, `collect`), bounded async scan orchestrator publishing `platform.profile.discovered`, `scan.started`, `collector.completed`, `finding.created`, and versioned deterministic rule engine with calibrated confidence.

- [ ] **Step 1: Write failing tests for bounded concurrency, timeouts, and cancellation**
  Use `ld-test-support` fakes for CPU, memory, storage, network, audio, and service collectors; verify one failing/timed-out collector emits capability status without aborting others, cancellation stops pending collectors promptly, and output size limits are enforced.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-diagnostics --test vertical_slice_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement discovery, capability registry, collectors, and rule engine**
  Follow SAD §10.1 and §10.2 sequence diagrams verbatim (persist profile/scan/evidence/findings before emitting completion events).
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-platform -p ld-capabilities -p ld-collectors -p ld-diagnostics -p ld-rules`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-platform crates/ld-capabilities crates/ld-collectors crates/ld-diagnostics crates/ld-rules && git commit -m "feat: implement read-only diagnostic vertical slice"`

### Task 4: Desktop Application Shell, Service API, and Report Redaction

**SAD coverage:** §5.1, §5.2, §5.12, §8.1, §15.3, §20 Phase B

**Files:**
- Create: `crates/ld-contracts/src/services.rs` (`DiagnosticService`, `RepairService`)
- Create: `crates/ld-reporting/src/lib.rs`
- Create: `apps/linux-doctor-desktop/src/main.rs`
- Test: `crates/ld-reporting/tests/bundle_preview_tests.rs`

**Interfaces:**
- Consumes: `DiagnosticService`, `RepairService`, `EventBus`.
- Produces: Unprivileged GUI shell (using selected ADR-006 framework) consuming typed application services only — zero direct D-Bus calls — plus redacted support bundle preview/export.

- [ ] **Step 1: Write failing tests verifying GUI isolation and report preview**
  Assert bundle export redacts paths/secrets/tokens and enforces size limits; assert `DiagnosticService` contract supports `start_scan`, `get_scan`, `cancel_scan` without exposing OS command runners.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-reporting`
  Expected: FAIL.
- [ ] **Step 3: Implement internal service facades, reporting subsystem, and GUI shell**
  Exit gate (SAD §20 Phase B): user can install, scan, inspect evidence, and export a redacted report without any system mutation.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-reporting -p ld-contracts && cargo check -p linux-doctor-desktop`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-contracts crates/ld-reporting apps/linux-doctor-desktop && git commit -m "feat: add desktop shell, service traits, and redacted reporting"`

---

### Phase C — Privileged Agent

### Task 5: D-Bus Protocol, Polkit Authorization, Operation Registry, and Hardened Unit

**SAD coverage:** §4.1–§4.2, §5.7–§5.8, §8.2, §12.1–§12.3, §16.2–§16.3, §20 Phase C

**Files:**
- Create: `crates/ld-agent-protocol/src/lib.rs` (`OperationRequest`, `OperationResult`, `OperationStatus`)
- Create: `crates/ld-operation-registry/src/lib.rs`
- Create: `crates/ld-agent/src/main.rs`
- Create: `crates/ld-agent-client/src/lib.rs`
- Create: `packaging/systemd/linux-doctor-agent.service`
- Create: `packaging/polkit/org.linuxdoctor.agent.policy`
- Create: `packaging/dbus/org.linuxdoctor.Agent1.conf`
- Test: `tests/security/dbus_agent_security_tests.rs`

**Interfaces:**
- Consumes: D-Bus system bus (`org.linuxdoctor.Agent1`, `/org/linuxdoctor/Agent1`), bus caller identity, Polkit action IDs (`org.linuxdoctor.agent.package-repair`, `.service-control`, `.boot-repair`, `.storage-recovery`).
- Produces: All 7 SAD §8.2 methods (`GetCapabilities`, `GetSystemState`, `ValidateOperation`, `ExecuteOperation`, `GetOperationStatus`, `CancelOperation`, `GetAuditEvents`) and 3 signals (`OperationProgress`, `OperationCompleted`, `AgentHealthChanged`), with structured process execution (fixed exe paths, arg arrays, controlled env, zero shell interpolation), path canonicalization/symlink defenses, message size limits, and concurrency caps.

- [ ] **Step 1: Write failing security tests for spoofing, symlink escape, injection, and missing auth**
  Test: caller-supplied username in JSON is ignored; symlink pointing outside allowlisted root is rejected; unknown op ID or invalid typed JSON args fail closed; missing Polkit authorization rejects mutation and records audit event; signal payloads contain zero secrets; no `RunCommand`/`ExecuteShell` method exists.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test dbus_agent_security_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement agent, registry, client, and hardened systemd/Polkit/D-Bus configs**
  Apply systemd baseline (`NoNewPrivileges`, `PrivateTmp`, `ProtectHome`, `ProtectSystem=strict`, `ProtectKernelTunables`, `ProtectKernelModules`, `ProtectControlGroups`, `LockPersonality`, `RestrictSUIDSGID`) with minimal documented exceptions only.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-agent-protocol -p ld-operation-registry -p ld-agent -p ld-agent-client --test dbus_agent_security_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-agent* crates/ld-operation-registry packaging tests/security && git commit -m "feat: add isolated privileged agent, Polkit policies, and operation registry"`

---

### Phase D — Repair Framework

### Task 6: Playbook Validation, Resource Locking, and Repair Transaction State Machine

**SAD coverage:** §5.6, §10.3, §11.1–§11.3, §17, §20 Phase D

**Files:**
- Create: `crates/ld-playbooks/src/lib.rs`
- Create: `crates/ld-repair/src/lib.rs`
- Create: `crates/ld-repair/src/lock_manager.rs`
- Test: `tests/recovery/repair_state_machine_tests.rs`

**Interfaces:**
- Consumes: `ld-agent-client`, `ld-storage`, `EventBus`.
- Produces: Declarative playbook validator, `ResourceLockManager` (serializing conflicting storage/boot/package mutations), idempotency tracker (`idempotent` | `deduplicated` | `non_idempotent`), and durable SAD §11.1 state machine (`Planned -> Preflight -> AwaitingApproval -> Approved -> Executing -> Verifying -> Succeeded | Failed | Cancelled | RolledBack | NeedsManualIntervention`) emitting `repair.plan.created`, `repair.approval.requested`, `repair.transaction.started`, `repair.step.progress`, `repair.verification.completed`.

- [ ] **Step 1: Write failing tests for state transitions, timeout non-retry, and resource locking**
  Assert: invalid transitions panic/return error; timed-out `non_idempotent` op is NOT retried automatically; concurrent package + package ops serialize; restart with `Executing`/`Verifying` state marks transaction interrupted for reconciliation; preflight is re-run inside agent immediately before mutation (SAD §10.3).
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test repair_state_machine_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement validator, lock manager, and repair orchestrator**
  Persist state before every agent call and before every user-visible completion event.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-playbooks -p ld-repair --test repair_state_machine_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-playbooks crates/ld-repair tests/recovery && git commit -m "feat: add repair orchestrator, lock manager, and durable state machine"`

---

### Phase E — Backup and First Repairs

### Task 7: Backup Providers, Rollback Sequence, and First Low-Risk Playbooks

**SAD coverage:** §5.9, §10.4, §12.3, §20 Phase E

**Files:**
- Create: `crates/ld-backup/src/lib.rs`
- Create: `playbooks/reviewed/` (initial low-risk reviewed playbooks)
- Test: `tests/recovery/rollback_flow_tests.rs`

**Interfaces:**
- Consumes: `ld-repair`, `ld-agent-client`, host snapshot providers.
- Produces: `BackupProvider` trait declaring exact scope & exclusions, integrity verifier, rollback orchestrator following SAD §10.4 (emitting `repair.rollback.completed` or `needs_manual_intervention`), and checklist-reviewed low-risk operations.

- [ ] **Step 1: Write failing tests for failed verification → rollback and no-rollback fallback**
  Verify: when verification fails and tested rollback exists, rollback executes and verifies; when no safe rollback exists, state becomes `needs_manual_intervention` with recovery instructions; config copy scope never claims full-system coverage.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test rollback_flow_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement backup providers, rollback handler, and initial playbooks**
  Attach completed SAD §12.3 review checklist document for every enabled privileged operation.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-backup --test rollback_flow_tests`
  Expected: PASS (run mutating VM tests in disposable VMs only per SAD §18.3).
- [ ] **Step 5: Commit**
  `git add crates/ld-backup playbooks/reviewed tests/recovery && git commit -m "feat: add backup providers, rollback flow, and first reviewed playbooks"`

---

### Phase F & G — Distribution Adapters, Packaging, and Optional Cloud/AI

### Task 8: Package Manager Adapters, Native Packaging, Optional Remote API, and AI Adapter

**SAD coverage:** §5.10–§5.11, §8.3, §10.5, §14.1–§14.3, §16.1, §16.4–§16.5, §20 Phases F–G

**Files:**
- Create: `crates/ld-collectors/src/adapters/` (`apt.rs`, `dnf.rs`, `pacman.rs`, `zypper.rs`; later `apk`, `nix`, `portage`)
- Create: `crates/ld-knowledge/src/lib.rs`
- Create: `crates/ld-ai/src/lib.rs`
- Create: `docs/api/openapi.yaml`
- Create: `packaging/{deb,rpm,arch,flatpak}/`
- Test: `tests/compatibility/adapter_matrix_tests.rs`
- Test: `tests/integration/knowledge_and_ai_tests.rs`

**Interfaces:**
- Consumes: `PackageManagerAdapter` trait (SAD §14.1: `kind`, `detect`, `inspect_health`, `preview_transaction`), OpenAPI 3.x `/api/v1` endpoints (`GET /health`, `/knowledge/search`, `/knowledge/playbooks/{id}`, `/compatibility`, `/releases`, `POST /issues`, `/solutions/{id}/feedback`, `/community/submissions`), `{data, meta, error}` envelope.
- Produces: Distribution adapter registry in SAD §14.3 order (APT/dpkg → DNF/RPM → Pacman → Zypper → APK/Nix/Portage), signed knowledge cache (`knowledge.cache.updated` event), isolated AI adapter, and native/Flatpak packaging with isolated signing workflow.

- [ ] **Step 1: Write failing tests for adapter order, envelope validation, offline resilience, and AI isolation**
  Assert: remote API outages never break local scanning/history; unsigned/expired/incompatible playbook cache entries are rejected; AI prompts redact logs and ignore prompt-injection attempts to invoke mutations; `docs/api/openapi.yaml` validates all example payloads.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test adapter_matrix_tests --test knowledge_and_ai_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement adapters, OpenAPI client/server contract, AI adapter, and packages**
  Keep signing keys outside API runtime environment; never auto-activate a privileged playbook just because a remote update arrived (SAD §16.4–§16.5).
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test --workspace && cargo test --test adapter_matrix_tests --test knowledge_and_ai_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors/src/adapters crates/ld-knowledge crates/ld-ai docs/api packaging tests && git commit -m "feat: add distro adapters, optional knowledge/AI, and packaging"`

---

## Self-Review Checklist (SAD `LD-SAD-001` v1.0)

- [x] **Coverage:** Sections 1–23 mapped: Drivers/Priorities (§1–2), Logical Diagram/Topology (§3), Trust Boundaries (§4), All 12 Components (§5), 21 Crates & Workspace Sketch (§6), Domain Model (§7), Internal Services, D-Bus & REST APIs (§8), Events (§9), All 5 Sequence Diagrams (§10), Transaction State Machine & Idempotency (§11), Security Controls & 12-item Review Checklist (§12), Data Architecture (§13), Distro Adapters (§14), Observability (§15), Deployment/systemd/Polkit/Signing/Updates (§16), Concurrency (§17), Test Doubles & VM Safety (§18), `ADR-001`–`ADR-007` (§19), Phases A–G (§20), Risks (§21), Acceptance Criteria (§22), Trusted Path (§23).
- [x] **Step scan:** Every task specifies concrete files, interfaces, test assertions, commands, and exit gates.
- [x] **Type consistency:** Trait names (`Collector`, `DiagnosticService`, `RepairService`, `PackageManagerAdapter`), D-Bus methods/signals, REST paths, and all 11 event names match SAD verbatim.
- [x] **Review Focus:** All 5 uncovered failure modes explicitly tied to owning tasks (Tasks 1, 5, 6, 8).
- [x] **Reconciliation noted:** All 4 SAD↔TDD divergences flagged explicitly in header for Task 1 resolution.
