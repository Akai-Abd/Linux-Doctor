# Linux Doctor PRD Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the complete Linux Doctor v1.0 product defined in the PRD across seven gated phases (Foundation, Core Diagnostics, Safe Repair, Advanced Recovery, Intelligence, Community Platform, and Production Maturity) without violating its safety, privacy, compatibility, or honesty guarantees.

**Architecture:** Modular monolith desktop application (Rust core + Qt 6/QML baseline per TDD reconciliation, or approved alternative from PRD §23) paired with an isolated, unprivileged-caller-facing privileged system agent over D-Bus + Polkit. Local-first SQLite persistence powers offline diagnostics, while optional HTTPS REST + PostgreSQL cloud services handle community knowledge, reviewed playbooks, and consented issue uploads.

**Tech Stack:** Rust (edition 2024, pinned toolchain), Qt 6/QML (pending final PRD §23 sign-off), SQLite, D-Bus, Polkit, Tokio, Serde, optional HTTPS REST + PostgreSQL, native packages (`.deb`, `.rpm`, Arch) + evaluated Flatpak, automated CI.

**Spec:** [Linux-Doctor-PRD.md](file:///run/media/akai/NFORCE/Linux-Doctor/Linux-Doctor-PRD.md) (Version 1.0, Sections 1–24)

> **Cross-Document Note:** The repository is not yet a Git repository; initialize Git in Task 1 before running commit steps. `Linux-Doctor-PRD.md` lists GUI framework (Qt 6/QML, GTK 4, or Tauri), initial distros, offline vs cloud scope, and licensing as Open Decisions (§23); `Linux-Doctor-TDD.md` selects Qt 6/QML as the engineering baseline. Resolve all §23 decisions explicitly before Task 2 begins. Do not treat draft defaults as approved product policy.

## Global Constraints

- Product promise: maximize safely diagnosable/resolvable issues; never claim a repair succeeded without postcondition verification, and never disguise uncertainty as certainty (PRD §1, §24).
- Non-goals: no universal 100% repair guarantee, no replacing vendor firmware tools/hardware service, no unrestricted root shell, no automatic execution of arbitrary internet or AI-generated scripts, no replacing distribution package managers, no silent changes to boot/storage/security/network configs (PRD §2.3).
- Initial target distributions: Ubuntu and derivatives, Debian, Fedora, Linux Mint, Arch Linux and derivatives, openSUSE, Pop!_OS, Rocky Linux and AlmaLinux; later: NixOS, Gentoo, Alpine, Kali, Raspberry Pi OS (PRD §4.1).
- Unsupported distribution/version/arch/kernel combinations MUST produce an explicit "not supported" result rather than attempting unsafe operations (PRD §4.2).
- Core diagnostics and locally available repairs MUST work offline with no account or cloud database required (PRD §2.2 #6, §6.3, §13.2).
- Never calculate a misleading single "health score" without exposing its inputs and methodology; never invent confidence percentages (PRD §5.1, §6.2).
- Never infer physical hardware health or RAM health from utilization/inventory/software snapshots alone; never claim audible output is verified without a test or user confirmation (PRD §5.3, §5.4, §5.7).
- Never automatically format, repartition, discard, or delete user data; never run filesystem repair on a mounted filesystem that requires it to be unmounted (PRD §5.8).
- Never mix package-manager commands across distributions; never remove essential packages without explicit review of the transaction plan (PRD §5.10).
- Never apply broad recursive ownership/permission changes; never replace system files with files from a different distribution or release (PRD §5.11).
- Never delete files or disable services solely on heuristic security detection; do not claim to be a complete antivirus/EDR product (PRD §5.14).
- Playbooks MUST NOT contain arbitrary shell strings executed directly; only typed, allowlisted operation IDs with strict argument schemas (PRD §7.2).
- Critical risk operations (partitioning, formatting, encryption, data deletion, irreversible ops) MUST be excluded from unattended automation (PRD §7.3).
- Transaction lifecycle: `planned -> preflight -> approved -> executing -> verifying -> succeeded | failed | rolled_back | needs_manual_intervention` with every transition persisted (PRD §7.4).
- Community review workflow: `submitted -> automated_checks -> sandbox_tests -> maintainer_review -> published -> monitored -> deprecated`; community ratings alone never establish safety (PRD §10.2).
- AI MUST NOT execute arbitrary commands, bypass the repair engine/auth layer, invent packages/devices/state, present unverified content as authoritative, or claim unverified success; remote AI requires explicit disclosure and consent (PRD §9.2).
- Privacy & security: data minimization, explicit consent before uploads, redact usernames/home paths/IPs/serial numbers/tokens/secrets, TLS, signed updates and playbooks, no silent telemetry, crash reporting only with consent (PRD §14, §18).
- Performance targets on reference hardware: cold startup `< 3 s`, idle memory `< 150 MB` (excluding optional services), idle CPU `< 1%` avg, local UI interaction `< 100 ms`, baseline scan `< 30 s`, full scan `< 5 min` (PRD §15).
- UX & accessibility: dark/light/system themes, cross-module search, keyboard navigation & shortcuts, screen-reader support, scalable text & high contrast, beginner/advanced detail levels, localization-ready strings, no color-only severity communication (PRD §11.3).
- Success metrics: track precision/recall, actionable evidence rate, repair & rollback success rates, repeated-issue rate, false-positive rate, time to diagnose, user resolution rate, compatibility coverage, crash-free sessions, vuln remediation time, community review/deprecation time; a safe refusal counts as a safety success (PRD §21).

## Review Focus

1. Unknown or newly released distribution with missing/malformed `/etc/os-release` — must report `"not supported"` / restricted mode and block incompatible repairs (pinned in Task 2).
2. Mounted root or data filesystem passed to a filesystem repair workflow — must refuse execution with explicit precondition failure and backup guidance (pinned in Task 5).
3. Interrupted repair (power loss, app restart, or agent crash during `executing`/`verifying`) — must detect incomplete transaction on restart and never auto-replay mutations (pinned in Task 9).
4. AI prompt injection inside collected logs or community descriptions proposing arbitrary shell commands — must be rejected; only allowlisted playbook IDs pass validation (pinned in Task 13).
5. Redacted report export when logs contain usernames, `/home/<user>`, IPv4/IPv6 addresses, serial numbers, API keys, or bearer tokens — preview and exported file must mask all detectable secrets before write or upload (pinned in Task 4).

## File Structure

- `docs/decisions/` — Approved PRD §23 open decisions, threat model, compatibility matrix, and licensing/governance docs.
- `Cargo.toml`, `rust-toolchain.toml`, `README.md`, `CHANGELOG.md`, `SECURITY.md`, `CONTRIBUTING.md` — Repository root metadata and workspace config.
- `crates/ld-domain/`, `crates/ld-contracts/`, `crates/ld-config/` — Product domain model, finding/playbook/transaction schemas, user settings and redaction config.
- `crates/ld-platform/`, `crates/ld-capabilities/` — `/etc/os-release`, kernel, arch, init, package manager, desktop/display, bootloader/Secure Boot discovery and capability declarations.
- `crates/ld-storage/` — Local SQLite entities (`system_profiles`, `hardware_devices`, `diagnostic_scans`, `diagnostic_findings`, `evidence_records`, `repair_playbooks_cache`, `repair_transactions`, `repair_steps`, `backup_records`, `rollback_records`, `application_logs`, `notifications`, `user_settings`, `knowledge_cache`).
- `crates/ld-collectors/`, `crates/ld-diagnostics/`, `crates/ld-rules/` — Read-only collectors, bounded scan orchestration, deterministic rule & correlation engine.
- `crates/ld-playbooks/`, `crates/ld-repair/`, `crates/ld-backup/` — Typed playbook contract, repair modes (1–5), transaction lifecycle, backup/snapshot/rollback manager.
- `crates/ld-agent-protocol/`, `crates/ld-agent-client/`, `crates/ld-agent/`, `crates/ld-operation-registry/` — Privileged D-Bus agent, Polkit authorization, allowlisted operations, tamper-evident audit logging.
- `crates/ld-reporting/` — Structured local logs, redaction pipeline, diagnostic bundle preview/export, error codes.
- `crates/ld-knowledge/`, `crates/ld-ai/` — Local knowledge cache, optional cloud API client, AI intent/explanation adapter with zero execution authority.
- `apps/desktop/` — Single chosen GUI framework implementing all 22 PRD §11.1 navigation sections and §11.2–§11.3 UX/accessibility requirements.
- `services/community-api/` — Optional Phase 6 remote HTTPS REST API + PostgreSQL schema + review/moderation pipeline.
- `packaging/` — Signed native packages (`.deb`, `.rpm`, Arch), evaluated Flatpak manifest, systemd unit, Polkit policy, release channels (`stable`, `beta`, `development`).
- `tests/` — Unit, integration, GUI/accessibility, privilege-boundary, distro matrix, playbook sandbox, backup/rollback, failure-injection, performance, and regression tests.

---

### Phase 1 — Foundation

### Task 1: Resolve Open Decisions, Threat Model, and Repository Baseline

**Spec coverage:** PRD §2, §3, §4.1, §12.1–§12.2, §14, §19 Phase 1, §22, §23

**Files:**
- Create: `docs/decisions/open-decisions.md`
- Create: `docs/threat-model/privileged-agent-and-updater.md`
- Create: `docs/compatibility-matrix.md`
- Create: `SECURITY.md`, `README.md`, `CHANGELOG.md`
- Create: `Cargo.toml`, `rust-toolchain.toml`

**Interfaces:**
- Consumes: PRD §4.1, §12.2, §23 open decisions.
- Produces: Approved decisions record for GUI framework, initial distros & versions, offline vs cloud v1 scope, licensing/governance, reference hardware/CI matrix, threat model, and pinned Rust workspace.

- [ ] **Step 1: Initialize Git repository and record all 8 PRD §23 open decisions**
  Document explicit choices and owners in `docs/decisions/open-decisions.md` covering: (1) primary GUI framework (Qt 6/QML, GTK 4, or Tauri — single choice only), (2) initial distros/versions (subset/full list of Ubuntu, Debian, Fedora, Mint, Arch, openSUSE, Pop!_OS, Rocky, AlmaLinux), (3) offline-only vs optional cloud v1, (4) privileged agent boundary & threat model, (5) playbook schema & operation registry, (6) initial hardware/package-manager adapters, (7) license & community governance, (8) reference hardware & CI environments.
- [ ] **Step 2: Author threat model and security disclosure policy**
  Cover privileged agent compromise, destructive repairs, untrusted playbooks/community content, AI prompt injection, updater/supply-chain attacks, and vulnerability disclosure contact (`SECURITY.md`).
- [ ] **Step 3: Scaffold Cargo workspace and verify clean build**
  Run: `git init && cargo metadata --format-version 1 --no-deps && ls docs/decisions/open-decisions.md SECURITY.md`
  Expected: Valid workspace JSON metadata and exit code `0`.
- [ ] **Step 4: Commit**
  `git add . && git commit -m "chore: initialize workspace and PRD foundation decisions"`

### Task 2: Compatibility Discovery and Capability Declarations

**Spec coverage:** PRD §4.1, §4.2, §19 Phase 1

**Files:**
- Create: `crates/ld-domain/src/platform.rs`
- Create: `crates/ld-platform/src/discovery.rs`
- Create: `crates/ld-capabilities/src/registry.rs`
- Test: `crates/ld-platform/tests/discovery_fixtures.rs`

**Interfaces:**
- Consumes: Local `/etc/os-release`, `/proc/version`, init/service manager probes, package DB presence, desktop/display env vars, CPU/GPU/driver/firmware probes, mount table, bootloader/Secure Boot read-only probes.
- Produces: `discover_system_profile() -> SystemProfile` and `CapabilityRegistry::evaluate(profile: &SystemProfile, module: &ModuleManifest) -> CompatibilityOutcome`.

- [ ] **Step 1: Write failing tests for supported distros, missing fields, and unknown distro**
  Assert fixtures for Ubuntu, Debian, Fedora, Linux Mint, Arch, openSUSE, Pop!_OS, Rocky Linux, and AlmaLinux normalize correctly; assert missing/malformed `/etc/os-release` yields `CompatibilityOutcome::NotSupported { reason }` without error panic or unsafe fallback.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-platform --test discovery_fixtures`
  Expected: FAIL (unimplemented).
- [ ] **Step 3: Implement read-only discovery and module compatibility declaration checks**
  Normalize all 9 PRD §4.2 fields (distro identity/version, kernel/arch, init system, package manager, DE/display server, CPU/GPU, driver/firmware state, filesystem/mounts, bootloader/Secure Boot) with explicit unavailability states when inaccessible.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-platform -p ld-capabilities`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-domain crates/ld-platform crates/ld-capabilities && git commit -m "feat: add platform discovery and compatibility declarations"`

### Task 3: Local SQLite Persistence (All 14 PRD Entities)

**Spec coverage:** PRD §13.1, §19 Phase 1

**Files:**
- Create: `crates/ld-storage/src/migrations.rs`
- Create: `crates/ld-storage/src/repositories.rs`
- Create: `migrations/0001_prd_baseline.sql`
- Test: `crates/ld-storage/tests/schema_tests.rs`

**Interfaces:**
- Consumes: `ld-domain` structs.
- Produces: Versioned migration runner and repositories covering all 14 PRD §13.1 tables (`system_profiles`, `hardware_devices`, `diagnostic_scans`, `diagnostic_findings`, `evidence_records`, `repair_playbooks_cache`, `repair_transactions`, `repair_steps`, `backup_records`, `rollback_records`, `application_logs`, `notifications`, `user_settings`, `knowledge_cache`).

- [ ] **Step 1: Write failing schema & permission tests**
  Verify all 14 tables exist, foreign keys are enforced, DB file mode is `0600` (dir `0700`), migrations are repeatable/versioned, and CRUD round-trips work offline with zero network calls.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-storage --test schema_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement SQLite schema, migration runner, and repositories**
  Apply restrictive file permissions before creating data rows; keep schema migrations versioned independently from app releases (PRD §17).
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-storage`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add migrations crates/ld-storage && git commit -m "feat: add local SQLite schema and repositories"`

### Task 4: Read-Only Diagnostic Framework, Report Export, and GUI Shell

**Spec coverage:** PRD §5.1, §5.2, §6.1–§6.3, §11.1–§11.3, §14, §18, §19 Phase 1

**Files:**
- Create: `crates/ld-diagnostics/src/orchestrator.rs`
- Create: `crates/ld-reporting/src/redaction.rs`
- Create: `crates/ld-reporting/src/export.rs`
- Create: `apps/desktop/src/main.rs`
- Create: `apps/desktop/src/navigation.rs`
- Test: `crates/ld-reporting/tests/redaction_tests.rs`
- Test: `crates/ld-diagnostics/tests/scan_pipeline_tests.rs`

**Interfaces:**
- Consumes: `ld-platform`, `ld-capabilities`, `ld-storage`, collector trait, rule trait.
- Produces: Read-only baseline scan pipeline (steps 1–6 of PRD §6.1) with progress/elapsed/cancel support, finding schema containing all 13 PRD §6.2 fields, `redact_bundle(input) -> RedactedReport`, and accessible GUI shell registering all 22 PRD §11.1 navigation items.

- [ ] **Step 1: Write failing tests for redaction, finding schema, and scan cancellation**
  Test that usernames, `/home/<user>`, IPv4/IPv6 addresses, serial numbers, tokens, and secrets are masked before preview/export; test that cancelling a scan stops pending tasks and retains completed results; test that findings separate confirmed evidence, suspicions, and unavailable checks and forbid ungrounded confidence percentages.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-reporting -p ld-diagnostics`
  Expected: FAIL.
- [ ] **Step 3: Implement read-only orchestrator, redaction/export preview, and GUI shell**
  Include dark/light/system themes, keyboard nav, screen-reader labels, scalable text, beginner/advanced detail toggle, localization-ready string resources, and non-color-only severity badges (PRD §11.3). On Dashboard, display data freshness/unavailable sensors and never show an opaque health score (PRD §5.1).
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-reporting -p ld-diagnostics`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-diagnostics crates/ld-reporting apps/desktop && git commit -m "feat: add read-only scan framework, redaction export, and GUI shell"`

---

### Phase 2 — Core Diagnostics (P0 + Initial P1)

### Task 5: Hardware, CPU/Memory, Audio, and Storage Doctors

**Spec coverage:** PRD §5.3 (P0/P1), §5.4 (P0), §5.7 (P0), §5.8 (P0), §19 Phase 2

**Files:**
- Create: `crates/ld-collectors/src/hardware.rs`
- Create: `crates/ld-collectors/src/cpu_memory.rs`
- Create: `crates/ld-collectors/src/audio.rs`
- Create: `crates/ld-collectors/src/storage.rs`
- Create: `crates/ld-rules/src/core_rules.rs`
- Test: `crates/ld-collectors/tests/core_collectors_tests.rs`

**Interfaces:**
- Consumes: Read-only `/proc`, `/sys`, udev, bounded subprocess helpers (`smartctl`/`nvme`/`lsblk`/PipeWire/PulseAudio/ALSA probes where installed).
- Produces: Structured evidence covering all PRD §5.3 hardware classes (CPU, RAM, GPU, motherboard/chipset, SATA/NVMe/SSD/HDD, SMART/NVMe, battery/cycle, temp/fan, USB/PCI, Wi-Fi/Eth/BT/audio, camera/KB/mouse/printer/display), §5.4 CPU/mem/swap/ZRAM/OOM/governor, §5.7 ALSA/PipeWire/PulseAudio/BT audio, §5.8 disks/partitions/inodes/RO mounts/IO errors/LVM/RAID/Btrfs/LUKS/cleanup candidates.

- [ ] **Step 1: Write failing fixture tests for honesty & safety invariants**
  Verify: (a) device absence vs permission denied vs driver failure vs hardware failure remain distinct; (b) software memory snapshot never reports "physical RAM healthy"; (c) audio checks never claim audible output verified without test/user confirmation; (d) mounted filesystem repair check is refused with backup guidance and never formats/repartitions/discards/deletes user data.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-collectors --test core_collectors_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement bounded read-only collectors and deterministic rules**
  Record tool versions, command exit status, execution time limits, and output byte caps (PRD §6.3). Mark optional memory stress tests as opt-in and explicitly labeled.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-collectors -p ld-rules`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors crates/ld-rules && git commit -m "feat: add hardware, CPU/memory, audio, and storage diagnostics"`

### Task 6: Network, Package Managers, Services/Logs, and Initial GPU/Display Doctors

**Spec coverage:** PRD §5.5 (P1 initial), §5.6 (P1 initial), §5.9 (P0), §5.10 (P0), §5.13 (P0), §19 Phase 2

**Files:**
- Create: `crates/ld-collectors/src/network.rs`
- Create: `crates/ld-collectors/src/packages.rs`
- Create: `crates/ld-collectors/src/services_logs.rs`
- Create: `crates/ld-collectors/src/gpu_display.rs`
- Test: `crates/ld-collectors/tests/subsystem_collectors_tests.rs`

**Interfaces:**
- Consumes: Host capability profile, read-only OS/CLI interfaces.
- Produces: Layer-separated network diagnostics (host/router/DNS/ISP/remote, Wi-Fi/Eth/VPN/proxy/firewall/IPv4/IPv6), package-manager read-only adapters (APT/dpkg, DNF/RPM, Pacman, Zypper, plus APK/Nix/Portage declarations & Flatpak/Snap/AppImage diagnostics), systemd unit/journal collectors, and initial NVIDIA/AMD/Intel GPU & display detection (modes, EDID, scaling, X11/Wayland).

- [ ] **Step 1: Write failing tests for isolation & safety rules**
  Assert: (a) network tests probe gateway, DNS, and external reachability separately and upload nothing; (b) package adapter refuses cross-distro commands (e.g., never runs `apt` on Fedora); (c) intentionally disabled systemd services are NOT flagged as failures; (d) GPU/display diagnostics perform no driver switch without approval and recovery guide.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-collectors --test subsystem_collectors_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement collectors and bounded log collection with redaction**
  Include latency/packet loss measurement context, package cache/signature/conflict/interrupted-tx inspection, version/downgrade analysis (read-only), and Vulkan/OpenGL availability checks where tools exist.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-collectors`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors && git commit -m "feat: add network, package, service/log, and GPU/display diagnostics"`

---

### Phase 3 — Safe Repair Engine

### Task 7: Privileged Agent, Polkit Authorization, and Typed Operation Registry

**Spec coverage:** PRD §7.2, §7.3, §12.4, §14, §19 Phase 3

**Files:**
- Create: `crates/ld-agent-protocol/src/lib.rs`
- Create: `crates/ld-agent-client/src/lib.rs`
- Create: `crates/ld-operation-registry/src/registry.rs`
- Create: `crates/ld-agent/src/main.rs`
- Create: `packaging/polkit/org.linuxdoctor.agent.policy`
- Create: `packaging/dbus/org.linuxdoctor.Agent1.conf`
- Test: `tests/security/agent_boundary_tests.rs`

**Interfaces:**
- Consumes: Typed D-Bus messages, bus-daemon sender identity, Polkit decision.
- Produces: Narrowly scoped D-Bus agent exposing allowlisted operation IDs only, strict argument schemas, timeouts, cancellation, and tamper-evident audit entries (actor, request, auth, args, result, timestamps).

- [ ] **Step 1: Write failing security-boundary tests**
  Assert: no generic shell/command method exists on D-Bus interface; unknown operation ID is rejected; invalid argument schema is rejected; unauthenticated/unauthorized caller fails closed with audit event recorded.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test agent_boundary_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement agent, Polkit policies, and compiled operation registry**
  GUI runs strictly unprivileged as logged-in user; agent rejects arbitrary shell strings and enforces per-operation timeouts.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test --test agent_boundary_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-agent* crates/ld-operation-registry packaging tests/security && git commit -m "feat: add privileged D-Bus agent, Polkit auth, and typed operation registry"`

### Task 8: Playbook Contract, Repair Modes, and Risk Policy

**Spec coverage:** PRD §7.1, §7.2, §7.3, §19 Phase 3

**Files:**
- Create: `crates/ld-playbooks/src/contract.rs`
- Create: `crates/ld-playbooks/src/validator.rs`
- Create: `playbooks/schemas/playbook.schema.json`
- Test: `crates/ld-playbooks/tests/validation_tests.rs`

**Interfaces:**
- Consumes: Playbook definitions and `OperationRegistry` metadata.
- Produces: `validate_playbook(doc, host, registry) -> Result<ValidatedPlaybook, PlaybookError>` enforcing all PRD §7.2 fields and PRD §7.1 repair modes (Diagnose only, Guided, Approved safe, Advanced, Recovery workflow).

- [ ] **Step 1: Write failing tests for playbook contract & risk gating**
  Verify playbooks missing any required field (ID/version, compatibility, preconditions, privilege level, justifying evidence, allowlisted op IDs, validated args, timeout/cancel, risk, backup, side effects, rollback, verification, test/review status, deprecation) fail validation; verify `Critical` risk playbooks are blocked from unattended automation; verify arbitrary shell strings are rejected.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-playbooks`
  Expected: FAIL.
- [ ] **Step 3: Implement JSON schema and Rust validator**
  Enforce compatibility range checks, deprecation/supersession warnings/blocks, and mode-specific approval rules.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-playbooks`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-playbooks playbooks/schemas && git commit -m "feat: add repair playbook contract and risk validator"`

### Task 9: Transaction Lifecycle, Backup, Verification, and Rollback Engine

**Spec coverage:** PRD §7.4, §8, §16.3, §19 Phase 3

**Files:**
- Create: `crates/ld-repair/src/state_machine.rs`
- Create: `crates/ld-repair/src/orchestrator.rs`
- Create: `crates/ld-backup/src/providers.rs`
- Test: `tests/recovery/transaction_recovery_tests.rs`

**Interfaces:**
- Consumes: `ValidatedPlaybook`, `ld-agent-client`, `ld-storage`, backup providers (config copy, package state snapshot, boot config capture, optional Btrfs/Timeshift/Snapper/LVM when host supports).
- Produces: Durable PRD §7.4 lifecycle (`planned -> preflight -> approved -> executing -> verifying -> succeeded | failed | rolled_back | needs_manual_intervention`), backup integrity verification, rollback execution, and manual recovery instructions.

- [ ] **Step 1: Write failing tests for lifecycle transitions, crash recovery, and backup honesty**
  Verify: every transition persists before side effects; interrupted `executing`/`verifying` transactions are detected on restart and flagged for reconciliation (never replayed); config backup explicitly states it is NOT a full-system backup; failed verification never produces `succeeded`; failed rollback transitions to `needs_manual_intervention` with logs preserved.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test transaction_recovery_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement state machine, backup providers, and rollback orchestration**
  Create config backups before edits, capture package state before package transactions, and capture boot config before boot changes.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-repair -p ld-backup --test transaction_recovery_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-repair crates/ld-backup tests/recovery && git commit -m "feat: add durable repair transactions, backups, verification, and rollback"`

---

### Phase 4 — Advanced Recovery & P1 Modules

### Task 10: System Files, Kernel/Boot, Driver, and Package Downgrade Recovery

**Spec coverage:** PRD §5.5, §5.6, §5.8, §5.10, §5.11 (P1), §5.12 (P1), §19 Phase 4

**Files:**
- Create: `crates/ld-collectors/src/config_files.rs`
- Create: `crates/ld-collectors/src/kernel_boot.rs`
- Create: `crates/ld-playbooks/reviewed/recovery/`
- Test: `tests/integration/recovery_workflows_tests.rs`

**Interfaces:**
- Consumes: `ld-repair`, `ld-backup`, `ld-operation-registry`, distro adapters.
- Produces: Diff-previewed config diagnostics (`/etc/fstab`, hosts, resolver, dynamic linker/shared libs, symlinks, permissions), kernel/DKMS/initramfs/firmware/bootloader read-only checks, offline/bootable recovery workflows, kernel downgrade plan preserving current + ≥1 fallback kernel, and filesystem recovery guidance.

- [ ] **Step 1: Write failing tests for boot/config/storage safety guards**
  Assert: config edits always show diffs and create backups; recursive `chmod`/`chown` operations do not exist; cross-distro file replacement is rejected; kernel downgrade blocks removal of the running kernel or last viable fallback; bootloader/kernel changes require explicit approval and recovery instructions.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --test recovery_workflows_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement config/boot inspectors and reviewed recovery playbooks**
  Include emergency-mode recovery guides and offline/bootable media steps.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test --test recovery_workflows_tests`
  Expected: PASS (non-mutating & disposable-VM subset).
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors playbooks/reviewed tests/integration && git commit -m "feat: add system config, kernel/boot, and advanced recovery workflows"`

### Task 11: Security, Power/Battery, and Performance Doctors (P1)

**Spec coverage:** PRD §5.14 (P1), §5.15 (P1), §5.16 (P1)

**Files:**
- Create: `crates/ld-collectors/src/security.rs`
- Create: `crates/ld-collectors/src/power.rs`
- Create: `crates/ld-collectors/src/performance.rs`
- Test: `crates/ld-collectors/tests/p1_doctors_tests.rs`

**Interfaces:**
- Consumes: Read-only host collectors and `ld-rules`.
- Produces: Security posture findings (firewall, SSH, updates, package signatures, Secure Boot, permission risks, exposed services, suspicious startup entries requiring review), power/battery findings (charge, suspend/resume, hibernation, ACPI, power profiles), and performance correlations (CPU/mem/disk I/O/network/thermal, boot delays, before/after optimization measurements).

- [ ] **Step 1: Write failing tests for P1 honesty guarantees**
  Verify heuristic security detections never delete files or disable services; power doctor never promises software restoration of physical battery capacity; performance recommendations require supporting measurements.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-collectors --test p1_doctors_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement P1 collectors, correlation rules, and UI views**
  Add Security, Power, and Performance tabs in `apps/desktop/` using accessible components.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-collectors --test p1_doctors_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors apps/desktop && git commit -m "feat: add security, power/battery, and performance diagnostics"`

### Task 12: Specialist Modules Backlog (P2)

**Spec coverage:** PRD §5.17 (P2)

**Files:**
- Create: `crates/ld-collectors/src/specialists/` (one module per specialist area)
- Test: `crates/ld-collectors/tests/specialists_tests.rs`

**Interfaces:**
- Consumes: `Collector` trait, `CapabilityRegistry`.
- Produces: Opt-in, capability-gated read-only modules for all 13 PRD §5.17 areas: Printer/CUPS, Camera & media, USB & Bluetooth, Firmware/BIOS/UEFI, Virtualization (KVM/QEMU), Containers (Docker/Podman), Developer envs (Python/Node/Rust/GCC), Gaming (Steam/Proton/Vulkan), Desktop envs (GNOME/KDE Plasma/XFCE), Remote access (SSH/VNC/RDP), Time sync & RTC, Backup integrity/restore verification, and Accessibility technology.

- [ ] **Step 1: Write failing capability-gating tests for each specialist module**
  Verify absent tools (e.g., no Docker, no CUPS, no Steam) report explicit `unavailable`/`not_applicable` without failing baseline scans.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-collectors --test specialists_tests`
  Expected: FAIL.
- [ ] **Step 3: Implement specialist collectors behind feature flags / capability checks**
  Keep each module independently testable and read-only.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-collectors --test specialists_tests`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-collectors/src/specialists && git commit -m "feat: add P2 specialist diagnostic modules"`

---

### Phase 5 — Intelligence

### Task 13: Root-Cause Correlation, Local Knowledge Search, and Isolated AI Assistant

**Spec coverage:** PRD §6.1, §9.1, §9.2, §19 Phase 5

**Files:**
- Create: `crates/ld-rules/src/correlation.rs`
- Create: `crates/ld-knowledge/src/local_search.rs`
- Create: `crates/ld-ai/src/assistant.rs`
- Test: `crates/ld-ai/tests/isolation_tests.rs`

**Interfaces:**
- Consumes: Redacted evidence/findings, `knowledge_cache`, optional consented remote AI provider config.
- Produces: Correlated root-cause ranking (distinguishing correlation vs causation), offline local knowledge search, and AI adapter that translates natural language to diagnostic intents, asks minimal follow-ups, summarizes redacted logs, and drafts plans strictly from existing reviewed playbook IDs.

- [ ] **Step 1: Write failing tests for AI isolation & prompt-injection defense**
  Verify: `ld-ai` has zero Cargo dependency on `ld-agent`/`ld-agent-client`; AI output proposing raw shell commands or unknown playbook IDs is rejected; remote AI requests are blocked when consent is `false`; core diagnostics & repairs succeed with AI disabled.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-ai -p ld-knowledge`
  Expected: FAIL.
- [ ] **Step 3: Implement correlation engine, offline search, and consented AI adapter**
  Include explicit remote-processing disclosure dialog before any outbound prompt; strip unredacted fields via `ld-reporting`.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-ai -p ld-knowledge -p ld-rules`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add crates/ld-rules crates/ld-knowledge crates/ld-ai && git commit -m "feat: add correlation engine, local knowledge search, and isolated AI assistant"`

---

### Phase 6 — Community Platform

### Task 14: Optional Cloud API, PostgreSQL Schema, and Community Review Pipeline

**Spec coverage:** PRD §10.1–§10.3, §13.2, §19 Phase 6

**Files:**
- Create: `services/community-api/migrations/0001_community.sql`
- Create: `services/community-api/src/main.rs`
- Create: `services/community-api/src/review_workflow.rs`
- Create: `crates/ld-knowledge/src/remote_client.rs`
- Test: `services/community-api/tests/review_workflow_tests.rs`

**Interfaces:**
- Consumes: Optional HTTPS REST endpoints, signed playbook artifacts, source attribution/license metadata.
- Produces: PostgreSQL tables covering all PRD §13.2 entities (accounts/orgs, community submissions, reviewed playbooks & versions, compatibility records, issue reports, moderation decisions, feedback/outcome metrics, audit events) and enforced review workflow: `submitted -> automated_checks -> sandbox_tests -> maintainer_review -> published -> monitored -> deprecated`.

- [ ] **Step 1: Write failing workflow & governance tests**
  Assert: submissions cannot jump directly from `submitted` to `published`; high community ratings alone cannot approve a playbook; community scripts never auto-execute on clients; source license/attribution fields are mandatory; client stays fully functional when API returns 5xx or is offline.
- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test --manifest-path services/community-api/Cargo.toml`
  Expected: FAIL.
- [ ] **Step 3: Implement API, moderation state machine, and signed cache sync**
  Enforce HTTPS, rate limiting, anonymized outcome feedback, and deprecation propagation.
- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test --manifest-path services/community-api/Cargo.toml && cargo test -p ld-knowledge`
  Expected: PASS.
- [ ] **Step 5: Commit**
  `git add services/community-api crates/ld-knowledge && git commit -m "feat: add optional community knowledge platform and review pipeline"`

---

### Phase 7 — Production Maturity

### Task 15: Full QA Matrix, Failure Scenarios, Performance Benchmarks, and Signed Packaging

**Spec coverage:** PRD §15, §16.1–§16.3, §17, §19 Phase 7, §20, §21

**Files:**
- Create: `packaging/deb/`, `packaging/rpm/`, `packaging/arch/`, `packaging/flatpak/`
- Create: `tests/compatibility/matrix.yaml`
- Create: `tests/failure_injection/mandatory_scenarios.rs`
- Create: `tests/performance/reference_targets.rs`
- Create: `.github/workflows/release.yml`

**Interfaces:**
- Consumes: Complete desktop app, separately packaged privileged agent, signed playbook bundle.
- Produces: Signed release artifacts with checksums & provenance across `stable`, `beta`, and `development` channels; automated tests covering all 11 PRD §16.1 categories, §16.2 matrix (Ubuntu/Debian/Fedora/Arch/Mint/openSUSE, X11/Wayland, NVIDIA/AMD/Intel, UEFI/BIOS, Secure Boot, ext4/Btrfs/XFS, LVM, LUKS, VMs), all 13 PRD §16.3 mandatory failure scenarios, and §15 performance measurements.

- [ ] **Step 1: Add automated checks for all 13 mandatory failure scenarios**
  Cover: interrupted pkg transaction, disk nearly full, DNS/DHCP failure, audio service unavailable, GPU driver/kernel mismatch, missing firmware, kernel module build failure, boot config error, filesystem errors, power loss during repair, user cancellation, privileged agent crash, and network unavailable during cloud actions.
- [ ] **Step 2: Run full test suite and benchmark suite on reference hardware**
  Run: `cargo test --workspace && cargo test --test mandatory_scenarios && cargo bench --test reference_targets`
  Expected: PASS; record actual cold startup (target `<3 s`), idle RAM (target `<150 MB`), idle CPU (target `<1%`), UI latency (target `<100 ms`), baseline scan (`<30 s`), full scan (`<5 min`).
- [ ] **Step 3: Build signed native packages and evaluate Flatpak integration permissions**
  Keep privileged agent separately reviewable; publish checksums, provenance, compatibility notes, known limitations, external security audit sign-off, accessibility review sign-off, and PRD §20 Definition of Done checklist.
- [ ] **Step 4: Verify PRD §21 metric instrumentation (local-only, zero silent telemetry)**
  Confirm every product metric (precision/recall, evidence rate, repair/rollback success, repeated-issue, false-positive, TTD, resolution, compatibility, crash-free, vuln remediation, review/deprecation time) can be exported with explicit user opt-in only.
- [ ] **Step 5: Commit**
  `git add packaging tests .github && git commit -m "build: add signed packaging, full QA matrix, and release pipeline"`

---

## Self-Review Checklist (PRD v1.0)

- [x] **Coverage:** Sections 1–24 mapped: Vision/Goals/Non-goals (§1–2), User groups (§3), Platforms & Discovery (§4), P0/P1/P2 Functional Scope (§5.1–§5.17), Diagnostic Engine (§6), Repair Engine & Lifecycle (§7), Backup/Rollback (§8), AI Assistant (§9), Community Platform (§10), All 22 GUI Nav Items & UX (§11), Architecture & Agent (§12), All 14 SQLite + Remote PG entities (§13), Privacy/Security (§14), Performance (§15), QA/Matrix/13 Failure Scenarios (§16), Packaging/Channels (§17), Observability (§18), Phases 1–7 (§19), DoD (§20), Metrics (§21), Risks (§22), Open Decisions (§23), Final Principle (§24).
- [x] **Step scan:** Every task has concrete files, interfaces, test assertions, commands, and exit checks.
- [x] **Type/name consistency:** All 14 SQLite table names, 9 lifecycle states, 7 community states, and 22 navigation items match PRD verbatim.
- [x] **Review Focus:** All 5 uncovered failure modes explicitly tied to owning tasks (Tasks 2, 4, 5, 9, 13).
- [x] **Reconciliation noted:** PRD §23 open decisions vs TDD baseline selection are explicitly flagged before implementation begins.
