# Slice 1: End-to-End GUI Repair Wiring Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire `apps/desktop` end-to-end from a diagnostic finding to signed playbook review, explicit approval, `AppService::execute_playbook_repair_with_progress`, live step progress on `RepairProgressPage.qml`, cooperative cancellation, and honest dynamic availability status (removing stale `REPAIR_BACKEND_STATUS` gating).

**Architecture:** All trusted-key loading, playbook catalog resolution, review DTO construction, and progress mapping live inside `ld-app-service` so `apps/desktop` remains a thin DTO + Qt signal bridge testable without Qt headers. `ld-repair` adds one optional non-blocking progress sink fired immediately after each durable `upsert_transaction` / `upsert_step` write, keeping existing public signatures unchanged.

**Tech Stack:** Rust (workspace edition), Tokio (`sync`, `rt`), `ed25519-dalek`, `serde` / `serde_json` / `serde_yaml_ng`, `cxx-qt` 0.10 (feature-gated `qt`), Qt 6/QML, `.deb` packaging (`packaging/distro/deb/rules`).

**Spec:** `docs/superpowers/specs/2026-12-29-gui-repair-wiring-design.md`

## Global Constraints

- Target platform: Ubuntu and Debian `x86_64`, `systemd`, APT/dpkg, `.deb` packaging only.
- Crate boundary (`ADR-001`, `ADR-008`): `ld-app-service` public API must NOT expose `ld-storage`, `rusqlite`, `ld-agent-protocol`, or `zbus` types (nor `ld-repair` types in public DTOs/methods).
- `ld-desktop` must compile and pass tests both without `--features qt` and (where Qt headers exist) with `--features qt`.
- Lints: `unsafe_code = "deny"` (outside `#[allow(unsafe_code)] pub mod qt_bridge`), `missing_docs = "warn"`, `clippy::all` + `clippy::pedantic` = `warn`.
- Preserve existing public signatures: `RepairEngine::execute_playbook`, `RepairEngine::retry_transaction`, `RepairEngine::execute_playbook_with_cancel`, `AppService::execute_playbook_repair`, and `AppService::submit_repair_approval`.
- Never embed, commit, or trust a development/repo private signing key in production builds; `EMBEDDED_TRUSTED_KEYS` must be empty in dev builds.
- Fail closed on empty trust store, missing/invalid/expired/revoked signatures, any corrupted/untrusted present system key/revocation file, deferred package ops (`package.apt.refresh_metadata`, `package.dnf.refresh_metadata`), `Critical` risk, and `High` risk (until recovery guidance UI exists).
- No new dependencies added to `Cargo.toml`.

## Review Focus

1. A present system `/etc/linux-doctor/revoked-keys.json` that is group-writable, symlinked, or malformed JSON while `/usr/share/linux-doctor/trusted-keys.json` is valid — must fail closed for the **entire** trust store (`can_execute: false`, execution refused).
2. Clicking **"Review repair plan"** on a finding with an unsigned bundled playbook (like `audio.restart_pipewire_user_service.yaml`) or empty trust store — must open `RepairReviewPage.qml` read-only with `can_execute: false`, disabled approval controls, and the exact reason shown.
3. A `playbook_id` containing `/`, `..`, NUL, or whitespace, or duplicate playbook IDs across catalog files — must be rejected with `ErrorCode::PlaybookInvalid` without touching files outside the catalog directory.
4. A `High`-risk repair plan displayed on `RepairReviewPage.qml` — `required_confirmation_phrase` must match `ld_repair::REQUIRED_HIGH_RISK_PHRASE` (`"CONFIRM HIGH RISK REPAIR"`), and `prepare_repair_review` / `execute_playbook_repair_with_progress` must still block `High`-risk execution honestly.
5. Stale async `select_repair_playbook` completion after switching findings or starting a newer selection, or calling `submit_repair_approval` while `is_repairing` is `true` — must drop stale updates and refuse concurrent repairs.

---

### Task 1: Add `RepairProgressEvent` Push Hook to `ld-repair`

**Files:**
- Modify: `crates/ld-repair/src/lib.rs`

**Interfaces:**
- Consumes: existing `RepairEngine::execute_playbook_inner`, `RepairEngine::set_state`, `RepairTransactionRecord`, `RepairStepRecord`, `is_terminal_state`.
- Produces:
  - `pub struct RepairProgressStepSnapshot { pub step_id: RepairStepId, pub ordinal: u32, pub operation_id: String, pub state: RepairStepState, pub output_summary: Option<String>, pub verification_passed: Option<bool>, pub rollback_supported: bool, pub backup_id: Option<BackupId> }`
  - `pub struct RepairProgressEvent { pub transaction_id: RepairTransactionId, pub plan_id: RepairPlanId, pub playbook_id: String, pub playbook_version: String, pub risk_level: RepairRisk, pub state: RepairTransactionState, pub created_at: UnixMillis, pub updated_at: UnixMillis, pub audit_correlation_id: String, pub steps: Vec<RepairProgressStepSnapshot>, pub can_cancel: bool }`
  - `pub type RepairProgressSink = Arc<dyn Fn(RepairProgressEvent) + Send + Sync>;`
  - `pub async fn RepairEngine::execute_playbook_with_progress(&self, playbook: &Playbook, platform: &PlatformTarget, approval: &RepairApprovalInput, now: UnixMillis, cancel_flag: Option<&AtomicBool>, progress_sink: Option<RepairProgressSink>) -> Result<RepairOutcome, AppError>`

- [ ] **Step 1: Write failing unit tests in `crates/ld-repair/src/lib.rs` tests module**
  - `execute_playbook_with_progress_emits_durable_states_in_order`: executes a 1-step user-session playbook with an `Arc<Mutex<Vec<RepairProgressEvent>>>` sink; asserts emitted transaction states start with `Planned`, include `Preflight`, `Executing`, `Verifying`, and end with `Succeeded`; asserts `steps.len() == 1` on every event, final step has `state == RepairStepState::Succeeded`, and `can_cancel` is `false` on terminal `Succeeded`.
  - `execute_playbook_with_progress_respects_cancel_flag_and_sets_can_cancel`: sets `cancel_flag` during execution and supplies a sink; asserts at least one non-terminal event has `can_cancel == true` and the final emitted state is `Cancelled` with `can_cancel == false`.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-repair execute_playbook_with_progress`
  Expected: FAIL (`execute_playbook_with_progress` / `RepairProgressEvent` not defined).

- [ ] **Step 3: Implement `RepairProgressStepSnapshot`, `RepairProgressEvent`, `RepairProgressSink`, `emit_progress`, `persist_step`, and `execute_playbook_with_progress`**
  - Derive `Debug, Clone, PartialEq, Eq, Serialize, Deserialize` on both structs.
  - Extend `execute_playbook_inner` with `progress_sink: Option<&RepairProgressSink>` (passing `None` from `execute_playbook`, `retry_transaction`, and `execute_playbook_with_cancel`).
  - Pass `progress_sink` and `can_cancel_now` (`cancel_flag.is_some() && !is_terminal_state(tx.state) && matches!(tx.state, Planned | Preflight | AwaitingApproval | Approved | Executing)`) into a helper `emit_progress(sink, &tx, &step_records, has_cancel_flag)` immediately after:
    - the initial `upsert_transaction(&tx)` + `upsert_step` loop;
    - every `self.set_state(&mut tx, next, now, ...)` write;
    - every `upsert_step` write (route all `self.repository.upsert_step(&step_records[...])` calls through a small `persist_step` helper; for rollback steps in `rollback_completed_steps` where only `&mut step` is in scope, update the matching `step_records` entry or emit directly after `upsert_step`).

- [ ] **Step 4: Run tests to verify pass**
  Run: `cargo test -p ld-repair`
  Expected: PASS (all existing + 2 new tests).

- [ ] **Step 5: Check formatting & lints**
  Run: `cargo clippy -p ld-repair --all-targets -- -D warnings`
  Expected: Exit 0.

---

### Task 2: Trusted Key & Playbook Catalog Loader in `ld-app-service`

**Files:**
- Create: `crates/ld-app-service/src/trust.rs`
- Modify: `crates/ld-app-service/src/lib.rs`

**Interfaces:**
- Consumes: `crate::dto::TrustedKeyDto`, `crate::state::SafeUiError`, `ld_domain::ErrorCode`, `ld_playbooks::Playbook`.
- Produces (module `pub(crate)` plus re-exported config structs in `ld_app_service`):
  - `pub struct EmbeddedTrustedKey { pub key_id: &'static str, pub algorithm: &'static str, pub public_key_hex: &'static str, pub revoked: bool, pub expires_at: UnixMillis }`
  - `pub const EMBEDDED_TRUSTED_KEYS: &[EmbeddedTrustedKey] = &[];`
  - `pub const SYSTEM_TRUSTED_KEYS_PATH: &str = "/usr/share/linux-doctor/trusted-keys.json";`
  - `pub const ETC_TRUSTED_KEYS_PATH: &str = "/etc/linux-doctor/trusted-keys.json";`
  - `pub const ETC_REVOKED_KEYS_PATH: &str = "/etc/linux-doctor/revoked-keys.json";`
  - `pub const SYSTEM_PLAYBOOKS_CATALOG_DIR: &str = "/usr/share/linux-doctor/playbooks/catalog";`
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub struct TrustStoreConfig { pub system_paths_enabled: bool, pub override_keys_path: Option<PathBuf>, pub override_revocations_path: Option<PathBuf> }` (with `Default` having `system_paths_enabled: true`, both overrides `None`, plus `pub fn from_cli_overrides(trusted_keys: Option<PathBuf>, revoked_keys: Option<PathBuf>) -> Self` where `trusted_keys.is_some()` sets `system_paths_enabled: false` and `trusted_keys.is_none()` keeps `system_paths_enabled: true`).
  - `#[derive(Debug, Clone, PartialEq, Eq)] pub struct RepairPathsConfig { pub trust: TrustStoreConfig, pub playbooks_dir: PathBuf }` (`Default`: default `TrustStoreConfig` + `SYSTEM_PLAYBOOKS_CATALOG_DIR`).
  - `pub(crate) struct LoadedPlaybook { pub playbook_id: String, pub raw_yaml: String, pub playbook: Playbook }`
  - `pub(crate) fn load_trusted_keys(config: &TrustStoreConfig) -> Result<Vec<TrustedKeyDto>, SafeUiError>`
  - `pub(crate) fn validate_playbook_id(playbook_id: &str) -> Result<&str, SafeUiError>`
  - `pub(crate) fn load_playbook_by_id(dir: &Path, playbook_id: &str) -> Result<LoadedPlaybook, SafeUiError>`

- [ ] **Step 1: Write failing unit tests in `crates/ld-app-service/src/trust.rs`**
  - `from_cli_overrides_replaces_when_trusted_keys_set_and_merges_when_only_revoked_set`: asserts `from_cli_overrides(Some(k), None).system_paths_enabled == false`, `from_cli_overrides(Some(k), Some(r)).system_paths_enabled == false`, `from_cli_overrides(None, Some(r)).system_paths_enabled == true`.
  - `load_trusted_keys_returns_empty_when_no_sources_present`: uses `TrustStoreConfig { system_paths_enabled: false, .. }` and asserts `Ok(vec![])`.
  - `load_trusted_keys_rejects_symlinks_oversized_and_bad_json`: tests symlink target, >64 KiB file, invalid JSON, and non-`ed25519` algorithm; asserts `Err` with `ErrorCode::PlaybookInvalid`.
  - `load_trusted_keys_sticky_revocation_wins_over_override`: key `k1` loaded with `revoked: false` plus `revoked-keys.json` containing `{"revoked_key_ids":["k1"]}`; asserts returned `k1.revoked == true`.
  - `validate_system_file_metadata_rejects_non_root_and_group_or_world_writable`: tests pure metadata check helper `validate_system_file_attrs(uid, mode, is_file)` for `uid != 0`, `mode & 0o020 != 0`, `mode & 0o002 != 0`, and `!is_file` — asserts all rejected, and `(0, 0o644, true)` accepted.
  - `load_trusted_keys_fails_entire_store_when_one_system_file_is_invalid`: calls internal `load_trusted_keys_with_paths(embedded, &[valid_keys], &[invalid_revocations], false)` (skipping `uid == 0` in temp test only) — asserts `Err` (does NOT return `Ok(valid_keys)`).
  - `validate_playbook_id_rejects_traversal_and_invalid_chars`: rejects `""`, `"../foo"`, `"a/b"`, `"a\0b"`, `"a b"`, `"UPPER"`; accepts `"audio.restart_pipewire_user_service"`.
  - `load_playbook_by_id_finds_match_ignores_symlinks_and_rejects_duplicates`: tests finding a valid YAML playbook, ignoring/rejecting symlinked `.yaml`, missing playbook returning `ErrorCode::NotFound`, and two files sharing the same `id` returning `ErrorCode::PlaybookInvalid`.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-app-service trust::tests`
  Expected: FAIL (`mod trust` missing).

- [ ] **Step 3: Implement `crates/ld-app-service/src/trust.rs` and declare/re-export in `crates/ld-app-service/src/lib.rs`**
  - Open files using `std::fs::OpenOptions` + `std::os::unix::fs::OpenOptionsExt::custom_flags(libc_o_nofollow_or_O_NOFOLLOW)` — use `const O_NOFOLLOW: i32 = 0o400_000;` on Linux (no new `libc` dependency!) or `std::fs::symlink_metadata` check + `custom_flags(0x20000)`? Wait: on Linux `x86_64`, `O_NOFOLLOW` is `0o0400000` (`0x20000`). Confirm `O_NOFOLLOW` value in Python/shell or `std::os::unix` during implementation before hardcoding! Double-check: `python3 -c 'import os; print(oct(os.O_NOFOLLOW))'` → `0o400000`.
  - Bound trusted-key/revocation files to `64 KiB` (`MAX_TRUST_FILE_BYTES = 64 * 1024`), playbook YAML files to `128 KiB` (`MAX_PLAYBOOK_FILE_BYTES = 128 * 1024`), catalog entries to `128` files (`MAX_CATALOG_PLAYBOOKS = 128`).
  - Schema for `revoked-keys.json`: `#[derive(Deserialize)] #[serde(deny_unknown_fields)] struct RevokedKeysFile { revoked_key_ids: Vec<String> }`. Reject empty/whitespace key IDs.
  - Validate every `TrustedKeyDto` in loaded JSON: trimmed non-empty `key_id`, `algorithm == "ed25519"`, 64 lowercase hex chars in `public_key_hex`.
  - Deduplicate by `key_id` preserving sticky `revoked |= prev_revoked` (and then apply revocation set so revocations always win).
  - Re-export `TrustStoreConfig` and `RepairPathsConfig` from `crates/ld-app-service/src/lib.rs`.

- [ ] **Step 4: Run tests and clippy**
  Run: `cargo test -p ld-app-service trust::tests && cargo clippy -p ld-app-service --all-targets -- -D warnings`
  Expected: PASS, zero warnings.

---

### Task 3: Reconcile `REQUIRED_HIGH_RISK_PHRASE`, Update `RepairReviewDto`, Remove Stale `REPAIR_BACKEND_STATUS`, Add Progress Mapper

**Files:**
- Modify: `crates/ld-app-service/src/labels.rs`
- Modify: `crates/ld-app-service/src/dto.rs`
- Modify: `crates/ld-app-service/src/screens.rs`
- Modify: `crates/ld-app-service/src/lib.rs`
- Modify: `tests/integration/gui_vertical_slice_tests.rs` (only the `required_confirmation_phrase` assertions if affected)

**Interfaces:**
- Consumes: `ld_repair::RepairProgressEvent`, `ld_repair::REQUIRED_HIGH_RISK_PHRASE`, `crate::labels::{repair_outcome_label, risk_display, step_state_label}`.
- Produces:
  - `pub const REQUIRED_HIGH_RISK_PHRASE: &str = ld_repair::REQUIRED_HIGH_RISK_PHRASE;` (re-exported in `labels.rs` & `lib.rs`).
  - `pub const FINDING_REPAIR_GUIDANCE: &str = "Review a repair plan to check signature trust, platform compatibility, and Polkit authorization requirements.";`
  - `RepairReviewDto` gains `#[serde(default)] pub can_execute: bool` and `#[serde(default)] pub execution_mode_label: String`.
  - `pub(crate) fn playbook_to_review_dto(playbook: &Playbook, can_execute: bool, execution_mode_label: &str, availability: &str) -> RepairReviewDto`
  - `pub(crate) fn progress_event_to_screen_dto(event: &RepairProgressEvent) -> RepairProgressScreenDto`

- [ ] **Step 1: Write failing tests**
  - In `crates/ld-app-service/src/labels.rs`: `required_confirmation_phrase_matches_ld_repair_constant` asserting `RepairRisk::High` and `RepairRisk::Critical` both return `Some(ld_repair::REQUIRED_HIGH_RISK_PHRASE.to_owned())` and `Low`/`Medium`/`Informational` return `None`.
  - In `crates/ld-app-service/src/screens.rs`:
    - `repair_availability_copy_does_not_mention_task_7`: asserts `FINDING_REPAIR_GUIDANCE`, `plan_to_review_dto(...).execution_availability`, and `build_repair_screens(&[]).0.backend_status` / `.1.notice` contain no `"Task 7"`.
    - `progress_event_to_screen_dto_computes_determinate_progress_and_honest_outcome`: passes a 2-step `RepairProgressEvent` with step 0 `Succeeded` (`verification_passed: Some(true)`) and step 1 `Executing`; asserts `banner_status == "loading"`, `progress == ProgressState::Determinate { completed: 1, total: 2, percent: 50, .. }`, and `active_transaction.steps.len() == 2`. Also checks terminal `Succeeded` with `verification_passed: Some(false)` yields `banner_status == "failure"` and honest outcome label (not `"Repaired and verified"`).
    - `repair_review_dto_defaults_can_execute_false_on_legacy_json`: deserializes JSON missing `can_execute` and `execution_mode_label` and asserts `can_execute == false` and `execution_mode_label.is_empty()`.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-app-service --test gui_vertical_slice_tests && cargo test -p ld-app-service screens::tests labels::tests`
  Expected: FAIL on phrase mismatch and missing fields/functions.

- [ ] **Step 3: Apply edits**
  - `labels.rs`: update `required_confirmation_phrase` to return `Some(REQUIRED_HIGH_RISK_PHRASE.to_owned())` for `High | Critical` (keep signature unchanged so callers keep compiling).
  - `dto.rs`: add `#[serde(default)] pub can_execute: bool` and `#[serde(default)] pub execution_mode_label: String` to `RepairReviewDto`.
  - `screens.rs`:
    - Replace `REPAIR_BACKEND_STATUS` with `FINDING_REPAIR_GUIDANCE` (and keep `REPAIR_BACKEND_STATUS` removed — grep to confirm zero stale references in `service.rs` in Task 4, updating `service.rs` import in the same pass so the crate compiles!).
    - In `plan_to_review_dto`: set `can_execute: false`, `execution_mode_label: "Blocked"`, `execution_availability: "Legacy repair plan preview only; select a signed playbook to review and execute."`.
    - In `build_repair_screens`: set `backend_status: active_tx.as_ref().map_or_else(|| "No repair transaction active. Select a finding and review a signed playbook to begin.".to_owned(), |tx| tx.outcome_label.clone())` and `notice: "Read-only audit history of persisted repair transactions and verification outcomes.".to_owned()`.
    - Implement `playbook_to_review_dto` and `progress_event_to_screen_dto` (determinate `completed / total` when `!event.steps.is_empty()`, terminal step states: `Succeeded | Failed | Skipped | RolledBack | RollbackFailed`).
  - Update `tests/integration/gui_vertical_slice_tests.rs` phrase assertions to match `REQUIRED_HIGH_RISK_PHRASE`.
  - Update `apps/desktop/src/qt_bridge.rs` `sample_review` test fixture to include `can_execute` and `execution_mode_label` so workspace compilation stays green.

- [ ] **Step 4: Run tests**
  Run: `cargo test -p ld-app-service && cargo test -p ld-desktop`
  Expected: PASS.

---

### Task 4: Wire `AppService::prepare_repair_review` & `AppService::execute_playbook_repair_with_progress`

**Files:**
- Modify: `crates/ld-app-service/src/service.rs`

**Interfaces:**
- Consumes: `trust::{RepairPathsConfig, load_playbook_by_id, load_trusted_keys}`, `screens::{playbook_to_review_dto, progress_event_to_screen_dto}`, `RepairEngine::execute_playbook_with_progress`.
- Produces:
  - `pub fn AppService::with_repair_paths(mut self, config: RepairPathsConfig) -> Self`
  - `pub async fn AppService::prepare_repair_review(&self, playbook_id: &str) -> Result<RepairReviewDto, SafeUiError>`
  - `pub async fn AppService::execute_playbook_repair_with_progress(&self, playbook_id: &str, approval: RepairApprovalDto, cancel: Option<&CancellationHandle>, progress_tx: tokio::sync::mpsc::UnboundedSender<RepairProgressScreenDto>) -> AsyncActionState<RepairTransactionDto>`

- [ ] **Step 1: Write failing tests in `crates/ld-app-service/src/service.rs` tests**
  - `prepare_repair_review_returns_readonly_blocked_review_for_unsigned_playbook_or_empty_keys`: loads an unsigned YAML playbook from temp dir with empty trust store and with valid trust store; asserts `Ok(review)` with `can_execute == false`, `steps` populated, and `execution_availability` naming missing keys / missing signature.
  - `prepare_repair_review_blocks_high_risk_critical_deferred_and_platform_mismatch`: tests each gate against a signed Ed25519 playbook in temp dir; asserts `can_execute == false` and exact matching reason prefix (`"Blocked: deferred..."` / `"Blocked: package metadata..."`, `"Blocked: critical-risk..."`, `"Blocked: high-risk..."`, `"Blocked: this playbook does not support..."`).
  - `prepare_repair_review_marks_valid_signed_user_session_playbook_ready`: signs a `systemd.user_service.inspect` playbook with an ephemeral Ed25519 test key; asserts `can_execute == true`, `execution_mode_label == "Unprivileged user session"`, `execution_availability.starts_with("Ready:")`.
  - `execute_playbook_repair_with_progress_streams_events_and_rejects_high_risk`: executes the signed user-session playbook via `execute_playbook_repair_with_progress` collecting events from `mpsc::unbounded_channel()`; asserts at least 3 streamed `RepairProgressScreenDto` updates ending in terminal state. Also verifies a signed `High`-risk playbook returns `Failure { error.code == ErrorCode::PreconditionFailed }`.
  - `execute_playbook_repair_trims_typed_confirmation`: verifies leading/trailing whitespace on `typed_confirmation` is trimmed before passing to `RepairEngine`.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-app-service prepare_repair_review execute_playbook_repair_with_progress`
  Expected: FAIL (methods not defined).

- [ ] **Step 3: Implement `with_repair_paths`, `evaluate_playbook_availability`, `prepare_repair_review`, and `execute_playbook_repair_with_progress`**
  - Add `repair_paths: RepairPathsConfig` field to `AppService` initialized to `RepairPathsConfig::default()` in all constructors.
  - Extract a single shared helper `evaluate_playbook_availability(playbook, trust_keys_result, platform, now)` enforcing the exact Spec §5.3 priority order:
    1. Deferred package ops (`check_deferred_package_ops`)
    2. `Critical` risk
    3. `High` risk (`ErrorCode::PreconditionFailed` — recovery guidance UI not yet exposed)
    4. Platform compatibility (`check_platform_compatibility` via `ld_playbooks::validate_playbook_platform` or matching `distro_ids`/`architectures`/`init_systems`)
    5. Trust store load error or empty store
    6. Missing/invalid/expired/revoked Ed25519 signature
    7. Ready: unprivileged user session vs privileged root agent (Polkit required)
  - Trim `approval.typed_confirmation` in both `execute_playbook_repair` and `execute_playbook_repair_with_progress`.
  - Wire `CancellationHandle`'s inner flag (add `pub(crate) fn raw_flag(&self) -> &AtomicBool` or `Arc<AtomicBool>` in `state.rs` if not already exposed) into `RepairEngine::execute_playbook_with_progress`.
  - Wire `progress_sink`: converts each `RepairProgressEvent` via `progress_event_to_screen_dto` and calls `let _ = progress_tx.send(dto);` (ignores closed receiver cleanly).
  - Replace the stale `REPAIR_BACKEND_STATUS` / `"wait for Task 7"` message inside sync `AppService::submit_repair_approval` with honest copy pointing callers to `prepare_repair_review` + `execute_playbook_repair_with_progress`.

- [ ] **Step 4: Run tests and clippy**
  Run: `cargo test -p ld-app-service && cargo clippy -p ld-app-service --all-targets -- -D warnings`
  Expected: PASS, zero warnings.

---

### Task 5: Wire CLI Seam & `LinuxDoctorBridge` Live Repair Flow in `apps/desktop`

**Files:**
- Modify: `apps/desktop/src/main.rs`
- Modify: `apps/desktop/src/qt_bridge.rs`

**Interfaces:**
- Consumes: `ld_app_service::{AppService, RepairApprovalDto, RepairPathsConfig, RepairProgressScreenDto, RepairReviewDto, TrustStoreConfig}`.
- Produces:
  - CLI flags: `--trusted-keys <path>`, `--revoked-keys <path>`, `--playbooks-dir <path>` on `linux-doctor-desktop`.
  - `LinuxDoctorBridge` additions:
    - `#[qproperty(bool, is_repairing)]`
    - `#[qinvokable] fn select_repair_playbook(self: Pin<&mut LinuxDoctorBridge>, playbook_id: &QString)`
    - `#[qinvokable] fn cancel_repair(self: Pin<&mut LinuxDoctorBridge>)`
    - Updated `submit_repair_approval(acknowledged, typed_phrase)` invoking `execute_playbook_repair_with_progress` and streaming `RepairProgressScreenDto` via `CxxQtThread::queue`.
  - Pure testable helpers in `qt_bridge.rs`: `apply_repair_review`, `apply_repair_progress`, `evaluate_bridge_approval`, `RequestCounters::begin_repair_review` / `is_latest_repair_review`.

- [ ] **Step 1: Write failing tests**
  - In `apps/desktop/src/main.rs`:
    - `parse_gui_accepts_repair_path_overrides`: parses `--gui --trusted-keys /tmp/k.json --revoked-keys /tmp/r.json --playbooks-dir /tmp/pb` and verifies `build_repair_paths_config` sets `system_paths_enabled: false`.
    - `parse_gui_with_only_revoked_keys_keeps_system_paths_enabled`: verifies `--revoked-keys /tmp/r.json` without `--trusted-keys` sets `system_paths_enabled: true`.
  - In `apps/desktop/src/qt_bridge.rs`:
    - `evaluate_bridge_approval_blocks_when_busy_missing_unexecutable_unacknowledged_or_wrong_phrase`: asserts every fail-closed rejection and that a valid ready review returns `Ok(RepairApprovalDto)` with `approved_step_ids` covering all steps, `is_fix_all: false`, `impact_disclosed: true`, trimmed `typed_confirmation`.
    - `apply_repair_review_and_progress_update_shell_json`: updates `cached_shell.repair_review` and `cached_shell.repair_progress`, verifying serialized JSON contains expected fields and fails closed when `cached_shell` is `None`.
    - `request_counters_repair_review_lane_drops_stale_ids`: confirms `begin_repair_review` invalidates prior IDs without disturbing other lanes.

- [ ] **Step 2: Run tests to verify failure**
  Run: `cargo test -p ld-desktop`
  Expected: FAIL.

- [ ] **Step 3: Implement CLI flags in `main.rs` and bridge wiring in `qt_bridge.rs`**
  - Thread `trusted_keys`, `revoked_keys`, `playbooks_dir` into `BridgeRuntimeConfig` and `AppService::with_repair_paths(...)`.
  - Update `print_usage()` concisely with the 3 optional flags.
  - In `select_repair_playbook`: begin `repair_review` request ID, call `service.prepare_repair_review(&playbook_id)`, apply to `cached_shell.repair_review`, clear `approval_message`, navigate to `"repair_review"` (only if still latest request ID).
  - In `submit_repair_approval`: evaluate with `evaluate_bridge_approval(review, is_repairing, acknowledged, &phrase)`; on `Ok(approval_dto)`:
    - set `is_repairing = true`, store `active_repair_cancel`, set `current_page = "repair_progress"`, push initial loading `RepairProgressScreenDto` (`Indeterminate("Preparing repair transaction…")`);
    - spawn background task creating `tokio::sync::mpsc::unbounded_channel()`, forwarding each `progress_rx.recv()` in a concurrent task via `CxxQtThread::queue` to update `cached_shell.repair_progress` and `shell_json`;
    - on completion, reload `service.load_snapshot()`, clear `is_repairing` and `active_repair_cancel`, update `shell_json` and `status_message` (and emit `error_occurred` on `Failure`).
  - Implement `cancel_repair()` calling `cancel.cancel()` when `active_repair_cancel` is `Some`.

- [ ] **Step 4: Run tests and clippy**
  Run: `cargo test -p ld-desktop && cargo clippy -p ld-desktop --all-targets -- -D warnings`
  Expected: PASS, zero warnings. (If Qt 6 dev headers are installed on this host, also run `cargo test -p ld-desktop --features qt && cargo clippy -p ld-desktop --features qt --all-targets -- -D warnings`; otherwise disclose explicitly.)

---

### Task 6: QML Repair Wiring, `.deb` Playbook Installation, and `CHANGELOG.md`

**Files:**
- Modify: `apps/desktop/qml/AppShell.qml`
- Modify: `apps/desktop/qml/Main.qml`
- Modify: `apps/desktop/qml/components/ApprovalFooter.qml`
- Modify: `apps/desktop/qml/pages/RepairReviewPage.qml`
- Modify: `apps/desktop/qml/pages/RepairProgressPage.qml`
- Modify: `packaging/distro/deb/rules`
- Modify: `CHANGELOG.md`

**Interfaces:**
- Consumes: `LinuxDoctorBridge.is_repairing`, `select_repair_playbook(string)`, `cancel_repair()`, `submit_repair_approval(bool, string)`, `RepairReviewDto.{can_execute, execution_mode_label, execution_availability}`.
- Produces: complete interactive Finding → Review → Progress/Cancel QML flow + `.deb` installing `playbooks/catalog` and `playbooks/schemas` (unsigned, no dev keys).

- [ ] **Step 1: Update QML files**
  - `AppShell.qml`: add `property bool isRepairing: false`, `signal reviewRepairRequested(string playbookId)`, `signal cancelRepairRequested()`; wire `FindingDetailPage.onReviewRepairClicked: function(playbookId) { shell.reviewRepairRequested(playbookId) }` and pass `isRepairing` + `onCancelRepairClicked` to `RepairProgressPage`.
  - `Main.qml`: bind `isRepairing: bridge.is_repairing`, `onReviewRepairRequested: function(pbId) { bridge.select_repair_playbook(pbId) }`, `onCancelRepairRequested: bridge.cancel_repair()`.
  - `ApprovalFooter.qml`: add `property bool canExecute: false`; update `canApprove: canExecute && (!requiresSeparateStep || acknowledged) && phraseSatisfied`; set `enabled: footer.canExecute` on the acknowledgement `CheckBox` and `enabled: footer.canExecute && footer.requiredPhrase !== ""` on `phraseField`.
  - `RepairReviewPage.qml`: pass `canExecute: Boolean(page.viewModel && page.viewModel.can_execute)` to `ApprovalFooter`; display `execution_mode_label` when non-empty.
  - `RepairProgressPage.qml`: add `property bool isRepairing: false`, `signal cancelRepairClicked()`, and a keyboard-accessible `"Cancel repair"` `Button` (`visible: page.isRepairing || Boolean(page.viewModel && page.viewModel.can_cancel)`).

- [ ] **Step 2: Update `packaging/distro/deb/rules`**
  - Under `override_dh_auto_install`, install `playbooks/catalog` and `playbooks/schemas` into `debian/linux-doctor-desktop/usr/share/linux-doctor/playbooks/` (do NOT install any dev/fake `trusted-keys.json`).

- [ ] **Step 3: Update `CHANGELOG.md` `[Unreleased]`**
  - Add a concise bullet summarizing end-to-end GUI repair wiring, trusted-key/playbook loading, live progress streaming, `High`-risk phrase alignment, stale `REPAIR_BACKEND_STATUS` removal, and `.deb` playbook installation (noting catalog YAMLs remain unsigned until release signing).

- [ ] **Step 4: Run workspace verification**
  Run: `cargo test --workspace && cargo clippy --workspace --all-targets -- -D warnings`
  Also check QML syntax if `qmllint` is installed (`qmllint apps/desktop/qml/**/*.qml` or report unavailable), and note whether `--features qt` was compiled on this host.

---

## Self-Review

- **Spec coverage:** §5.1 (Task 2), §5.2 (Task 2), §5.3 (Task 3 + Task 4), §5.4 (Task 1), §5.5 (Task 4), §5.6 (Task 5), §5.7 (Task 6), §5.8 (Task 6). Zero gaps.
- **Type consistency:** `RepairProgressEvent`, `RepairProgressStepSnapshot`, `RepairProgressSink`, `TrustStoreConfig`, `RepairPathsConfig`, `REQUIRED_HIGH_RISK_PHRASE`, `can_execute`, `execution_mode_label`, `prepare_repair_review`, `execute_playbook_repair_with_progress`, `select_repair_playbook`, `cancel_repair`, `is_repairing` match verbatim across all tasks.
- **Review Focus:** All 5 uncovered failure modes have explicit test assertions mapped to Tasks 2, 3, 4, and 5.
