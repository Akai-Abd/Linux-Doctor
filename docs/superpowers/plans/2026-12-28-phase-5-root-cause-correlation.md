# Phase 5 — Offline Deterministic Root-Cause Correlation Engine Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Implement an offline, deterministic root-cause correlation engine that groups co-occurring diagnostic findings and Phase 2/4 evidence into explainable, uncertainty-aware causal-hypothesis chains — with zero schema migrations, zero new external crates, zero network I/O, and zero privileged operations.

**Architecture:** Add a pure, side-effect-free `correlation` module in `ld-diagnostics` (`correlate_findings(findings, evidence) -> CorrelationReport`) with 6 deterministic correlation rules grounded strictly in the repository's 21 real rule IDs and real collector evidence keys. Wire redacted presentation DTOs into `ld-app-service` (`ScanRunDto`, `AppSnapshotDto`, and `AppService::correlate_latest_scan`), expose `correlations` on `DesktopShellViewModel` plus headless CLI `--correlate [--db <path>] [--root <path>] [--json]`, and update canonical docs (`README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, `CHANGELOG.md`).

**Tech Stack:** Rust workspace (edition 2024, MSRV 1.89), `ld-diagnostics`, `ld-domain`, `ld-config` (`redact_text`), `ld-app-service`, `apps/desktop`.

---

## Global Constraints

1. **Zero schema migrations:** Do NOT modify `migrations/0001_initial.sql`, `migrations/0002_knowledge_cache.sql`, or `migrations/0003_repair_integrity.sql`. Correlation is computed deterministically in memory over persisted findings and evidence.
2. **Zero new external crates and zero new workspace crates:** Do NOT modify root `Cargo.toml` or `Cargo.lock`. Place the pure engine in `crates/ld-diagnostics/src/correlation.rs` (no new dependencies needed; check `crates/ld-diagnostics/Cargo.toml` — add `serde` only if already in workspace? Wait: `ld-diagnostics` does NOT currently depend on `serde`; do NOT add `serde` to `ld-diagnostics` unless needed, or keep `correlation.rs` pure Rust structs without serde and serialize via `ld-app-service` DTOs — wait, **even cleaner**: zero changes to `crates/ld-diagnostics/Cargo.toml`!).
3. **Strict offline & non-privileged honesty (`PRD §6.3`):**
   - Zero network I/O, zero subprocesses, zero privileged operations, zero auto-remediation.
   - Avoid treating correlation as causation: every `CorrelationReport` carries `causation_disclaimer`, `offline_only: true`, and `engine_mode: "deterministic_rules_v1"`.
   - Every chain uses hedged hypothesis language (`"may be related"`, `"plausible chain"`, never `"proven cause"`), includes at least 1 `alternative_explanations` entry, explicit `limitations`, and qualitative `Confidence` computed as the **minimum** confidence across triggering findings (never inflated, never inventing numeric percentages).
   - `Severity` is stored independently from `Confidence` and computed as the **maximum** severity across triggering findings.
   - Only `ResultStatus::Detected` or `ResultStatus::Suspected` non-guard findings may trigger a chain. `NotDetected`, `Unknown`, and `Skipped` findings never trigger a chain (`Unknown` findings in the same domain may be noted in `limitations`).
   - Safety-guard / disclaimer findings (`boot.bootloader.write_guard`, `storage.fs.mounted_repair_refused`, `system.memory.snapshot_disclaimer`, `audio.output.unverified`) may attach with `CorrelationRole::SafetyGuard` only to an already-triggered chain — NEVER trigger a chain alone.
4. **Canonical identifiers:** Keep `ScreenId::ALL` at 16 canonical screens. Use only real rule IDs and real collector evidence keys from this repository. Do NOT touch `ld-domain` enums.
5. **Privacy & redaction:** In `ld-app-service`, run `ld_config::redact_text` on every chain `title`, `summary`, `root_hypothesis`, `uncertainty_label`, step `label`/`rationale`, `alternative_explanations`, `limitations`, and `causation_disclaimer` before returning DTOs.
6. **Lint & verification hygiene:** Workspace lints enforce `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::all = "warn"`, and `clippy::pedantic = "warn"`. Run `cargo test`, `cargo clippy --all-targets`, and `cargo fmt --check` on touched crates before completion.
7. **Exact honesty rule on `/boot`:** Never claim `/boot` is full unless direct inode/disk exhaustion evidence exists. When `packages.apt.health` co-occurs with `boot.kernel.health` without explicit `/boot` space evidence, note that `/boot` free space was not directly measured in `limitations`.

---

## Task 1: Deterministic root-cause correlation engine in `ld-diagnostics`

**Files:**
- Create: `crates/ld-diagnostics/src/correlation.rs`
- Modify: `crates/ld-diagnostics/src/lib.rs` (add `pub mod correlation;` and re-exports)
- Test: unit tests inside `crates/ld-diagnostics/src/correlation.rs`

**Requirements:**
- [ ] Zero changes to `crates/ld-diagnostics/Cargo.toml` (pure Rust types; no `serde` needed in `ld-diagnostics`).
- [ ] Define public types with full doc comments (`missing_docs = "warn"`):
  - `pub const CORRELATION_ENGINE_MODE: &str = "deterministic_rules_v1";`
  - `pub const CAUSATION_DISCLAIMER: &str = "Correlations group co-occurring findings and evidence into plausible hypotheses. Correlation does not prove causation; verify independently before taking repair actions.";`
  - `pub enum CorrelationRole`:
    - `PrimaryTrigger` (`as_str()` -> `"primary_trigger"`, `label()` -> `"Primary trigger hypothesis"`)
    - `ContributingFactor` (`as_str()` -> `"contributing_factor"`, `label()` -> `"Contributing factor"`)
    - `DownstreamSymptom` (`as_str()` -> `"downstream_symptom"`, `label()` -> `"Downstream symptom"`)
    - `SafetyGuard` (`as_str()` -> `"safety_guard"`, `label()` -> `"Safety guard / context"`)
  - `pub struct CorrelationStep`:
    - `pub order: usize` (1-based)
    - `pub role: CorrelationRole`
    - `pub finding_id: Option<FindingId>`
    - `pub rule_id: Option<String>`
    - `pub evidence_key: Option<String>`
    - `pub label: String`
    - `pub rationale: String`
  - `pub struct CorrelationChain`:
    - `pub id: String`
    - `pub title: String`
    - `pub summary: String`
    - `pub root_hypothesis: String`
    - `pub severity: Severity` (max across triggering findings)
    - `pub confidence: Confidence` (min across triggering findings)
    - `pub uncertainty_label: String` (always `"Correlation only — causation not proven"`)
    - `pub steps: Vec<CorrelationStep>`
    - `pub supporting_finding_ids: Vec<FindingId>` (deduplicated, sorted by `.to_string()`)
    - `pub supporting_evidence_ids: Vec<EvidenceId>` (deduplicated, sorted by `.to_string()`)
    - `pub alternative_explanations: Vec<String>` (non-empty)
    - `pub limitations: Vec<String>` (non-empty)
  - `pub struct CorrelationReport`:
    - `pub offline_only: bool` (always `true`)
    - `pub engine_mode: String` (`CORRELATION_ENGINE_MODE`)
    - `pub causation_disclaimer: String` (`CAUSATION_DISCLAIMER`)
    - `pub chains: Vec<CorrelationChain>` (sorted deterministically: `severity` desc, `confidence` desc, `id` asc)
    - `pub uncorrelated_finding_ids: Vec<FindingId>` (active `Detected`/`Suspected` non-guard findings not referenced as a triggering/linked finding in any chain, deduplicated, sorted by `.to_string()`; safety-guard findings are excluded only if attached to a chain, or keep exact rule simple: any `Detected`/`Suspected` finding whose ID is NOT in the union of all chains' `supporting_finding_ids` appears in `uncorrelated_finding_ids`).
- [ ] Implement `pub fn correlate_findings(findings: &[Finding], evidence: &[Evidence]) -> CorrelationReport` containing **6 deterministic correlation rules** grounded strictly in real rule IDs and real evidence keys:
  1. `corr.boot.initramfs_dkms_chain`
     - **Trigger:** At least one active (`Detected`/`Suspected`) `boot.kernel.health` finding exists, AND at least 2 distinct boot/kernel signals are present across:
       - missing initramfs (`boot.kernels.missing_initramfs_count` > 0 OR active `boot.kernel.health` finding text contains `"initramfs"` case-insensitively),
       - DKMS/driver mismatch (`boot.driver_mismatch_count` > 0 OR active `boot.kernel.health` finding text contains `"mismatch"` or `"dkms"`),
       - kernel taint (`boot.kernel.taint_value` > 0 OR active `boot.kernel.health` finding text contains `"taint"`),
       - active `boot.kernel.downgrade_safety` finding.
     - **Optional linked context:** active `gpu.drm.no_driver_bound` or `gpu.driver.status` as `DownstreamSymptom`; `boot.bootloader.write_guard` (any active status) as `SafetyGuard`.
     - **Alternative explanations:** e.g. out-of-tree module intentionally blacklisted, partial kernel upgrade pending reboot, Secure Boot rejecting unsigned DKMS modules.
     - **Limitations:** note if `boot.driver_mismatch_count` or `boot.kernels.missing_initramfs_count` evidence was absent; note correlation cannot confirm boot failure without previous-boot journal inspection.
  2. `corr.packages.dpkg_boot_interruption`
     - **Trigger:** Active `packages.apt.health` finding AND at least one of: active `boot.kernel.health`, `boot.kernels.missing_initramfs_count` > 0 evidence, or active `services.systemd.failed_units`.
     - **Optional linked context:** active `storage.mount.readonly_detected`, `storage.health.summary`, or `storage.readonly_mounts` (non-empty array) / `storage.inodes_status` (non-empty error/full indicator — inspect safely as JSON string/bool/number without assuming unverified schema) as `ContributingFactor` (before `packages.apt.health`).
     - **Honesty rule:** Explicitly state in `limitations` that `/boot` free space was not directly measured by the correlation engine when no direct space/inode exhaustion evidence is attached.
     - **Alternative explanations:** interrupted interactive terminal/power loss, incompatible third-party PPA/repository pinning, or transient network interruption during download.
  3. `corr.storage.readonly_service_package_chain`
     - **Trigger:** At least one of active `storage.mount.readonly_detected` or active `storage.health.summary`, AND at least one of: active `services.systemd.failed_units`, active `packages.apt.health`, or active `storage.fs.mounted_repair_refused` (WAIT: `storage.fs.mounted_repair_refused` is a safety guard! So require either `services.systemd.failed_units` OR `packages.apt.health` OR BOTH `storage.mount.readonly_detected` AND `storage.health.summary` to trigger; attach `storage.fs.mounted_repair_refused` ONLY as `SafetyGuard` once triggered!).
     - **Alternative explanations:** intentional read-only mount (live media, immutable snapshot, or `/etc/fstab` `ro` option), service failure unrelated to storage, or locked/interrupted package state unrelated to mounts.
  4. `corr.memory.pressure_oom_services`
     - **Trigger:** Active `system.memory.low_available` AND at least one of: active `system.memory.no_swap_configured`, active `services.systemd.failed_units`, or `memory.oom_killer_events` evidence indicating `> 0` events (unsigned integer > 0 or non-empty array).
     - **Optional linked context:** `system.memory.snapshot_disclaimer` as `SafetyGuard` (explaining point-in-time snapshot cannot prove RAM hardware health).
     - **Alternative explanations:** temporary cache/workload spike at scan time, memory-hungry user application, or systemd unit failure unrelated to memory pressure.
  5. `corr.gpu.driver_display_chain`
     - **Trigger:** At least one active `gpu.drm.no_driver_bound`, `gpu.driver.status`, or `gpu.drm.no_devices_detected`, AND at least one of: active `boot.kernel.health`, `boot.driver_mismatch_count` > 0 evidence, `boot.kernel.taint_value` > 0 evidence, or active `services.systemd.failed_units`.
     - **Alternative explanations:** headless server without GPU, VFIO/GPU passthrough binding, hybrid GPU powered down, or proprietary driver intentionally removed/uninstalled.
  6. `corr.audio.pipewire_alsa_chain`
     - **Trigger:** At least one active `audio.alsa.no_cards_detected` or `audio.pipewire.user_service_inactive`, AND at least one other distinct signal among: the other audio rule (`audio.alsa.no_cards_detected` / `audio.pipewire.user_service_inactive`), active `services.systemd.failed_units`, or active `system.files.integrity`.
     - **Optional linked context:** `audio.output.unverified` as `SafetyGuard` (never triggers alone!).
     - **Alternative explanations:** container or VM without virtual audio device, muted/unplugged hardware, or user session not active (`pipewire` is a user-session service).
- [ ] Confidence & Severity aggregation helpers (no `Ord` change to `ld-domain`):
  - `severity_rank`: `Info => 0`, `Low => 1`, `Medium => 2`, `High => 3`, `Critical => 4`.
  - `confidence_rank`: `Low => 0`, `Medium => 1`, `High => 2`.
  - Chain `confidence` = minimum across triggering findings (never counting `SafetyGuard` findings!).
  - Chain `severity` = maximum across triggering findings (never counting `SafetyGuard` findings!).
  - Record any `ResultStatus::Unknown` findings matching the rule's domain rule IDs inside `chain.limitations` (e.g., `"Related check '<rule_id>' returned Unknown; evidence is incomplete."`).
- [ ] Re-export `CAUSATION_DISCLAIMER`, `CORRELATION_ENGINE_MODE`, `CorrelationChain`, `CorrelationReport`, `CorrelationRole`, `CorrelationStep`, `correlate_findings` from `crates/ld-diagnostics/src/lib.rs`.
- [ ] Add thorough unit tests inside `crates/ld-diagnostics/src/correlation.rs` using TDD (RED then GREEN):
  - Empty input produces `offline_only: true`, `engine_mode: "deterministic_rules_v1"`, non-empty `causation_disclaimer`, empty `chains`, empty `uncorrelated_finding_ids`.
  - `NotDetected`, `Unknown`, `Skipped` findings never trigger any chain.
  - Safety-guard findings alone (`boot.bootloader.write_guard`, `storage.fs.mounted_repair_refused`, `system.memory.snapshot_disclaimer`, `audio.output.unverified`) never trigger any chain.
  - Each of the 6 rules triggers on its realistic finding/evidence scenario, links expected `PrimaryTrigger` / `ContributingFactor` / `DownstreamSymptom` / `SafetyGuard` steps, attaches deduplicated sorted IDs, has non-empty `alternative_explanations` and `limitations`, and preserves min-confidence / max-severity aggregation.
  - `corr.packages.dpkg_boot_interruption` explicitly notes `/boot` free space was not directly measured when no space/inode evidence is present.
  - Determinism: shuffling input `findings` and `evidence` yields byte-for-byte equal `CorrelationReport` (chains, steps, supporting IDs, uncorrelated IDs).
  - Uncorrelated active findings are accurately listed in `uncorrelated_finding_ids`.
- [ ] Run `cargo test -p ld-diagnostics` and `cargo clippy -p ld-diagnostics --all-targets`.

---

## Task 2: Redacted correlation DTOs and `AppService` wiring

**Files:**
- Modify: `crates/ld-app-service/src/dto.rs`
- Modify: `crates/ld-app-service/src/screens.rs`
- Modify: `crates/ld-app-service/src/service.rs`
- Modify: `crates/ld-app-service/src/lib.rs`
- Test: unit tests in `crates/ld-app-service/src/screens.rs` (or a focused `#[cfg(test)] mod tests`)

**Requirements:**
- [ ] Add serializable DTO types in `crates/ld-app-service/src/dto.rs` (matching `KnowledgeSearchResponseVm` / `FindingListItemDto` conventions):
  - `CorrelationRoleVm` (`#[serde(rename_all = "snake_case")]`: `PrimaryTrigger`, `ContributingFactor`, `DownstreamSymptom`, `SafetyGuard`)
  - `CorrelationStepVm`: `order`, `role`, `role_label`, `finding_id: Option<String>`, `rule_id: Option<String>`, `evidence_key: Option<String>`, `label`, `rationale`
  - `CorrelationChainVm`: `id`, `title`, `summary`, `root_hypothesis`, `severity_label`, `severity_icon`, `confidence_label`, `uncertainty_label`, `steps: Vec<CorrelationStepVm>`, `supporting_finding_ids: Vec<String>`, `supporting_evidence_ids: Vec<String>`, `alternative_explanations: Vec<String>`, `limitations: Vec<String>`
  - `CorrelationReportVm`: `offline_only: bool`, `engine_mode: String`, `causation_disclaimer: String`, `chains: Vec<CorrelationChainVm>`, `uncorrelated_finding_ids: Vec<String>`
- [ ] Add `pub correlations: CorrelationReportVm` field to `ScanRunDto` and `AppSnapshotDto`.
- [ ] Add `pub(crate) fn correlation_report_to_dto(report: &CorrelationReport) -> CorrelationReportVm` in `crates/ld-app-service/src/screens.rs` that:
  - Uses existing `severity_display` and `confidence_label` from `crate::labels`.
  - Redacts all human-readable text fields via `ld_config::redact_text(...).0` (chain `title`, `summary`, `root_hypothesis`, `uncertainty_label`, step `label`/`rationale`, `alternative_explanations`, `limitations`, `causation_disclaimer`).
- [ ] Populate `correlations` in `build_snapshot` (computed from `&input.latest_findings` and `&input.latest_evidence`) and in `AppService::run_readonly_scan` (computed from `&output.findings` and `&evidence`).
- [ ] Add `pub async fn correlate_latest_scan(&self) -> Result<CorrelationReportVm, SafeUiError>` on `AppService`:
  - Reads the latest scan via `self.storage.list_scans(1)`.
  - If no scan exists, returns an honest empty `CorrelationReportVm` computed from `correlate_findings(&[], &[])` (never errors on empty DB, preserves `offline_only: true`, `engine_mode`, and `causation_disclaimer`).
  - Otherwise loads findings and evidence for that scan and returns `correlation_report_to_dto(&correlate_findings(&findings, &evidence))`.
- [ ] Re-export `CorrelationChainVm`, `CorrelationReportVm`, `CorrelationRoleVm`, `CorrelationStepVm` from `crates/ld-app-service/src/lib.rs`.
- [ ] Add unit tests verifying:
  - `correlation_report_to_dto` redacts secrets, home paths, and IPs in text fields.
  - `build_snapshot` populates `correlations` when findings/evidence form a chain and yields empty chains with non-empty disclaimer when no scan exists.
  - `AppService::correlate_latest_scan` works against an in-memory DB (empty state and post-scan state).
- [ ] Run `cargo test -p ld-app-service --lib` and `cargo clippy -p ld-app-service --lib --tests`.

---

## Task 3: Desktop view model, `--correlate` CLI flag, and integration tests

**Files:**
- Modify: `apps/desktop/src/view_models/screens.rs`
- Modify: `apps/desktop/src/main.rs`
- Modify: `tests/integration/gui_vertical_slice_tests.rs`

**Requirements:**
- [ ] Add `pub correlations: CorrelationReportVm` to `DesktopShellViewModel` in `apps/desktop/src/view_models/screens.rs` and populate it in `DesktopShellViewModel::from_snapshot` (keep `navigation` at 16 canonical screens!).
- [ ] Add `Command::Correlate { db_path: Option<PathBuf>, root: Option<PathBuf> }` to `apps/desktop/src/main.rs`:
  - Accepts `--correlate [--db <path>] [--root <path>] [--json]`.
  - Updates `print_usage()` to list `--correlate`.
  - Calls `service.correlate_latest_scan().await` and outputs pretty JSON via `emit_json`.
  - Add CLI parser unit tests for `--correlate` (bare, with `--db`/`--root`/`--json`).
- [ ] Add integration tests in `tests/integration/gui_vertical_slice_tests.rs` covering:
  - Empty DB `--correlate` / `correlate_latest_scan` returns `offline_only == true`, `engine_mode == "deterministic_rules_v1"`, non-empty `causation_disclaimer`, zero chains.
  - Fixture-root scan producing real Phase 2/4 findings (e.g. `boot.kernel.health` + `packages.apt.health`, or persisted findings/evidence in storage) correlates deterministically through `AppService::load_snapshot()`, `AppService::correlate_latest_scan()`, and `DesktopShellViewModel::from_snapshot()` — verifying no raw home path/secret/IP leaks in `CorrelationReportVm` JSON and `navigation.len() == 16`.
  - `linux-doctor-desktop --correlate --db <tmp>/doctor.db --root <fixture> --json` exits 0 and emits valid `CorrelationReportVm` JSON (follow the existing `--search` integration test pattern in `gui_vertical_slice_tests.rs`).
- [ ] Run `cargo test -p ld-desktop --all-targets`, `cargo test -p ld-app-service --test gui_vertical_slice_tests`, and `cargo clippy -p ld-desktop --all-targets`.

---

## Task 4: Canonical documentation updates

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `Linux-Doctor-TDD.md`
- Modify: `CHANGELOG.md`

**Requirements:**
- [ ] Update `README.md` with the new `--correlate` CLI flag, `ld-diagnostics::correlation` module summary, and offline deterministic honesty limitations (correlation ≠ causation, no network/AI/privileged ops).
- [ ] Update `Linux-Doctor-PRD.md` Phase 5 progress block to record root-cause correlation implementation alongside Option A offline knowledge search, preserving explicit uncertainty/limitations (optional AI assistant, native Qt 6/QML linking/rendering, and live TLS HTTP transport remain pending).
- [ ] Update `Linux-Doctor-TDD.md` with the `ld-diagnostics::correlation` contract (`CorrelationReport`, `CorrelationChain`, `CorrelationRole`, 6 deterministic rule IDs, `AppService::correlate_latest_scan`, `--correlate` CLI flag).
- [ ] Update `CHANGELOG.md` under `[Unreleased]` -> `Added` with concise, factual, user-facing bullets naming the exact crate, rule IDs, DTOs, CLI flag, zero-migration/zero-dep invariants, and test counts verified on this branch.
- [ ] Run workspace checks: `cargo fmt --check`, `cargo clippy --workspace --all-targets`, `cargo test --workspace`.
