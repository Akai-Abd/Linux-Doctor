# Slice 1: End-to-End GUI Repair Wiring — Design Document

- **Date:** 2026-12-29
- **Status:** Approved (builder check resolved)
- **Scope:** Ubuntu/Debian `x86_64` (`systemd`, APT/dpkg, `.deb`), `ld-repair`, `ld-app-service`, `apps/desktop`, `packaging/distro/deb/rules`
- **Related ADRs:** `ADR-001`, `ADR-002`, `ADR-003`, `ADR-006`, `ADR-007`, `ADR-008`, `ADR-009`

## 1. Intent & Why

Linux Doctor already implements a fail-closed Ed25519 playbook verifier (`ld-playbooks`), a durable 17-step repair state machine (`ld-repair`), the privileged root agent and Polkit authorizer (`ld-agent`), `AppService::execute_playbook_repair` (`ld-app-service`), and declarative Qt 6/QML pages (`FindingDetailPage.qml`, `RepairReviewPage.qml`, `RepairProgressPage.qml`, `RepairHistoryPage.qml`).

However, the desktop GUI is still disconnected from execution:
- No trusted Ed25519 key loader or packaged playbook catalog loader exists.
- `AppShell.qml` drops the `playbookId` emitted by `FindingDetailPage.onReviewRepairClicked`, and `AppService::build_snapshot` always emits `repair_review: None`.
- `LinuxDoctorBridge::submit_repair_approval` only performs local checks and never invokes `AppService::execute_playbook_repair`.
- `RepairEngine` writes state transitions to SQLite but emits no live progress events to `RepairProgressPage.qml`.
- `REPAIR_BACKEND_STATUS` still displays stale `"requires Task 7 repair engine and Polkit VM gate verification"` copy across four call sites plus `RepairHistoryScreenDto.notice`.
- `labels::required_confirmation_phrase` returns `"CONFIRM HIGH <playbook_id>"` while `RepairEngine::enforce_risk_policy` checks `REQUIRED_HIGH_RISK_PHRASE` (`"CONFIRM HIGH RISK REPAIR"`).

Slice 1 turns the existing backend pipeline into a usable, honest, fail-closed GUI repair workflow without weakening any privilege, signature, or approval boundary.

## 2. Goals, Non-Goals & Anti-Goals

### Goals
1. Load trusted Ed25519 public keys using an **embedded baseline + optional root-owned, non-user-writable override/revocation files** under `/usr/share/linux-doctor/` and `/etc/linux-doctor/`, plus an explicit CLI/test seam.
2. Load declarative YAML playbooks from `/usr/share/linux-doctor/playbooks/catalog/` (installed by `packaging/distro/deb/rules`), plus an explicit CLI/test seam, and match them to a finding's `remediation_ids`.
3. Add `AppService::prepare_repair_review` so clicking **"Review repair plan"** on `FindingDetailPage.qml` populates `RepairReviewPage.qml` with exact operations, risk disclosure, confirmation requirements, and honest availability (`can_execute` + reason).
4. Wire `LinuxDoctorBridge::submit_repair_approval` to `AppService::execute_playbook_repair_with_progress` (preserving existing `execute_playbook_repair` and `execute_playbook` signatures).
5. Stream live `RepairProgressEvent` notifications from `RepairEngine` immediately after each durable `upsert_transaction` / `upsert_step` write through `AppService` into `LinuxDoctorBridge` (`CxxQtThread::queue`) to drive `RepairProgressPage.qml` in real time, with cooperative cancellation at safe step boundaries.
6. Replace stale `REPAIR_BACKEND_STATUS` gating copy with dynamic, honest availability states derived from real trust/signature/platform/operation checks.
7. Reconcile the `High`/`Critical` typed confirmation phrase mismatch between `ld-app-service` and `ld-repair`.

### Non-Goals
- Generating, committing, or trusting a development/repo private signing key in production builds.
- Enabling deferred package operations (`package.apt.refresh_metadata`, `package.dnf.refresh_metadata`).
- Enabling `Critical`-risk specialist workflows (`RiskPolicy::allow_critical_specialist_workflow` remains `false`).
- Changing D-Bus interfaces, Polkit action IDs, or SQLite schemas/migrations.
- Adding non-Ubuntu/Debian distro support.
- Supporting `High`-risk operator `recovery_guidance` input/review in the desktop UI (`RepairEngine` already supports delegated `file.backup_config` backups, so Slice 1 blocks `High`-risk playbooks honestly until recovery guidance UI is added; none of the 3 bundled catalog playbooks are `High` risk).

### Anti-Goals (Failure even if code compiles)
- Silently trusting unsigned playbooks, empty key stores, user-writable key files, or symlink-redirected keyring/playbook paths in production.
- Claiming `"Repaired and verified"` without postcondition verification passing.
- Dropping `FindingDetailPage`'s `playbookId` or faking step progress percentages before step counts are known.
- Running arbitrary shell commands or allowing bulk `"fix all"` for `Medium`/`High`/`Critical` repairs.
- Breaking headless (`cargo test` without `--features qt`) builds or `clippy::pedantic` / `unsafe_code = "deny"` rules.

## 3. Constraints

- **Target platform:** Ubuntu and Debian `x86_64`, `systemd`, APT/dpkg, `.deb` packaging.
- **Crate boundary (`ADR-001`, `ADR-008`):** `ld-app-service` must NOT expose `ld-storage`, `rusqlite`, `ld-agent-protocol`, or `zbus` types in its public API. `apps/desktop` consumes only `ld-app-service` presentation DTOs.
- **Feature gating:** `ld-desktop` must compile and test cleanly both without `--features qt` (pure Rust / view models / CLI) and with `--features qt` (`cxx-qt` 0.10).
- **Lints:** `unsafe_code = "deny"` (outside `#[allow(unsafe_code)] pub mod qt_bridge`), `missing_docs = "warn"`, `clippy::all` + `clippy::pedantic` = `warn`.
- **Backward compatibility:** Preserve `AppService::execute_playbook_repair`, `AppService::submit_repair_approval`, and `RepairEngine::execute_playbook` / `execute_playbook_with_cancel`.

## 4. Approaches Considered

### 4.1 Trust root & playbook loading
- **Option A — System keyring files only:** Flexible for packaging/VM tests, but lacks an embedded release baseline per `ADR-007`.
- **Option B — Embedded release key only:** Minimal attack surface, but key rotation/revocation or VM testing requires recompiling.
- **Option C (Selected) — Embedded baseline + optional root-owned override/revocation files + explicit CLI/test seam:** Embeds a baseline slice (empty by default in dev builds so fail-closed stays honest), optionally merges root-owned non-group/world-writable files under `/usr/share/linux-doctor/` and `/etc/linux-doctor/` (with revocations winning), and accepts explicit opt-in CLI/test overrides (`--trusted-keys`, `--playbooks-dir`) for unit and VM tests.

### 4.2 Live progress streaming
- **Option A (Selected) — Push hook from `RepairEngine` → `AppService` → `LinuxDoctorBridge`:** Optional progress sink fired right after each durable `upsert_transaction` / `upsert_step` write. Zero extra DB polling load, no missed transient states, exact consistency with committed SQLite state.
- **Option B — SQLite polling from `LinuxDoctorBridge`:** No change to `ld-repair`, but steady read overhead, visible latency/jitter on fast user-session steps, and missed brief states.
- **Option C — Final-state-only spinner:** Too coarse for `RepairProgressPage.qml`'s timeline and misses the Slice 1 streaming goal.

### 4.3 Ownership boundary
- **Option A — Key loading, playbook lookup, and progress mapping inside `apps/desktop`:** Breaks the DTO-only shell boundary and complicates headless testing without Qt.
- **Option B (Selected) — All trust, catalog, review, and progress logic inside `ld-app-service`:** Keeps `apps/desktop` thin, testable without Qt headers, and faithful to `ADR-001` / `ADR-008`.

## 5. Detailed Design

### 5.1 Trusted Key Loading (`crates/ld-app-service/src/trust.rs`)
- **Embedded baseline:** `pub const EMBEDDED_TRUSTED_KEYS: &[EmbeddedTrustedKey] = &[];` (placeholder-free and empty in dev builds; ready for offline release key insertion later).
- **Default system paths (in merge order):**
  1. `/usr/share/linux-doctor/trusted-keys.json` (packaged baseline keys)
  2. `/etc/linux-doctor/trusted-keys.json` (administrator key overrides / additions)
  3. `/etc/linux-doctor/revoked-keys.json` (optional revocation list of key IDs; wins over both embedded and added keys)
- **Strict file security validation (for system paths):**
  - Open with `O_NOFOLLOW` (via `std::os::unix::fs::OpenOptionsExt`) and verify `metadata.is_file()` (never follow symlinks or read FIFOs/devices).
  - Verify `uid == 0` (root-owned) and mode has neither group-write (`0o020`) nor world-write (`0o002`) bits set.
  - Bound maximum file size (e.g., `64 KiB`).
  - Missing system files are treated as absent (not an error); if **any** present system file (`/usr/share/linux-doctor/trusted-keys.json`, `/etc/linux-doctor/trusted-keys.json`, or `/etc/linux-doctor/revoked-keys.json`) fails ownership, symlink, permission, size, or JSON validation, **fail closed for the entire trust store** (return `Err` so `can_execute: false` and execution is refused — never ignore a bad `revoked-keys.json`).
- **Explicit CLI/test seam:** `TrustStoreConfig { system_paths_enabled: bool, override_keys_path: Option<PathBuf>, override_revocations_path: Option<PathBuf> }`.
  - Default production config: `system_paths_enabled: true`, no overrides.
  - When `--trusted-keys <path>` is passed explicitly on the CLI, **replace** embedded + system trusted keys (`system_paths_enabled: false`) so unit/VM tests run deterministically isolated from host `/etc/linux-doctor/`. When `--revoked-keys <path>` is passed alongside `--trusted-keys`, load revocations from that file; when `--revoked-keys <path>` is passed *alone* without `--trusted-keys`, keep `system_paths_enabled: true` and merge its revocations (sticky) on top of embedded + system keys.
  - Explicit override files still enforce regular-file (`O_NOFOLLOW`), bounded-size (`64 KiB`), schema, and `ed25519` algorithm validation, skipping only the `uid == 0` check so unprivileged unit/VM tests work without root. Never auto-load from CWD or `$HOME` when omitted.
- **JSON schema:**
  - `trusted-keys.json`: array of `TrustedKeyDto` (`key_id`, `algorithm`, `public_key_hex`, `revoked`, `expires_at`).
  - `revoked-keys.json`: array of key ID strings (`Vec<String>`) OR object `{ "revoked_key_ids": [...] }` — **decision (my call):** use a simple JSON array of `{ "key_id": "..." }` or `Vec<String>`; keep it single-shape: `{"revoked_key_ids": ["..."]}` matching the object style used in configs, and validate non-empty trimmed strings.
- **Revocation & dedup semantics:** Deduplicate by `key_id` with later sources overriding earlier ones; any `key_id` marked `revoked: true` in any source or listed in `revoked-keys.json` stays `revoked: true` (revocation is sticky and cannot be undone by an override file).

### 5.2 Playbook Catalog Loading (`crates/ld-app-service/src/trust.rs` or `crates/ld-app-service/src/repair_catalog.rs`)
- **Default catalog directory:** `/usr/share/linux-doctor/playbooks/catalog`
- **Explicit CLI/test seam:** `playbooks_dir_override: Option<PathBuf>` (set via `--playbooks-dir <path>` on `linux-doctor-desktop` or in tests). Never fall back to relative `./playbooks/catalog` in production.
- **Loading rules:**
  - Validate `playbook_id` strictly against `[a-z0-9._-]+` (reject `/`, `..`, NUL, empty, whitespace) before path lookup.
  - Scan only regular `.yaml` files (no symlink traversal via `O_NOFOLLOW` / `symlink_metadata`, bounded file size `128 KiB` per playbook, bounded file count `128`).
  - Return the matching `(raw_yaml, Playbook)` where `playbook.id == playbook_id` (and reject duplicate IDs as `ErrorCode::PlaybookInvalid`).
  - Read-only inspection still returns the parsed `Playbook` even when unsigned or when the trust store is empty, so `RepairReviewPage.qml` can explain exactly why execution is blocked.

### 5.3 Dynamic Availability & Review DTO (`crates/ld-app-service/src/dto.rs`, `screens.rs`, `labels.rs`)
- **Replace stale `REPAIR_BACKEND_STATUS`** with accurate, context-aware availability text:
  - Constant for general finding-detail note when no specific playbook check has run yet: `"Review a repair plan to check signature trust, platform compatibility, and Polkit authorization requirements."` (plus `RepairHistoryScreenDto.notice`: `"Read-only audit history of persisted repair transactions and verification outcomes."`).
  - Remove `"Task 7 repair engine and Polkit VM gate"` wording everywhere (`screens.rs` and `service.rs`).
- **Extend `RepairReviewDto` (additive, serde-safe):**
  - `#[serde(default)] pub can_execute: bool`
  - `#[serde(default)] pub execution_mode_label: String` (e.g., `"Unprivileged user session"`, `"Privileged root agent (Polkit required)"`, `"Blocked"`)
  - `execution_availability: String` already exists — populate it with the exact honest status:
    1. Deferred package op → `can_execute: false`, `"Blocked: package metadata refresh operations are deferred in this build."`
    2. `Critical` risk (policy disabled) → `can_execute: false`, `"Blocked: critical-risk repairs are disabled in this build."`
    3. `High` risk → `can_execute: false`, `"Blocked: high-risk repairs require operator recovery guidance review, which is not yet exposed in the desktop UI."` (enforced identically in `execute_playbook_repair_with_progress` with `ErrorCode::PreconditionFailed`).
    4. Platform mismatch → `can_execute: false`, `"Blocked: this playbook does not support the detected OS, architecture, or init system."`
    5. Trust store error or empty → `can_execute: false`, `"Blocked: no trusted playbook signing keys are configured (fail-closed)."` (or specific safe keyring validation error)
    6. Missing/invalid/expired/revoked signature → `can_execute: false`, `"Blocked: playbook signature is missing or invalid (fail-closed)."`
    7. Valid signed user-session playbook → `can_execute: true`, `"Ready: runs unprivileged in your user session after approval."`
    8. Valid signed privileged offline-root playbook → `can_execute: true`, `"Ready: requires Polkit authorization via the privileged root agent."`
- **Reconcile `High`/`Critical` typed confirmation phrase:**
  - Export `pub const REQUIRED_HIGH_RISK_PHRASE: &str = "CONFIRM HIGH RISK REPAIR";` (from `ld-repair`, or mirror in `ld-app-service` with a contract test asserting equality so `ld-app-service` and `ld-repair` never drift).
  - Update `labels::required_confirmation_phrase(risk, _playbook_id)` so `RepairRisk::High | RepairRisk::Critical` returns `Some("CONFIRM HIGH RISK REPAIR".to_owned())` (matching `RepairEngine::enforce_risk_policy`).
  - Update existing tests in `ld-app-service` expecting `"CONFIRM HIGH <id>"`.

### 5.4 `RepairProgressEvent` & Push Hook (`crates/ld-repair/src/lib.rs`)
- Add a small pure-data struct in `crates/ld-repair/src/lib.rs`:
  ```rust
  /// Snapshot emitted immediately after each durable transaction or step write.
  #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
  pub struct RepairProgressEvent {
      pub transaction_id: RepairTransactionId,
      pub plan_id: RepairPlanId,
      pub playbook_id: String,
      pub playbook_version: String,
      pub risk_level: RepairRisk,
      pub state: RepairTransactionState,
      pub created_at: UnixMillis,
      pub updated_at: UnixMillis,
      pub audit_correlation_id: String,
      pub steps: Vec<RepairProgressStepSnapshot>,
      pub can_cancel: bool,
  }
  ```
  with `RepairProgressStepSnapshot { step_id, ordinal, operation_id, state, output_summary, verification_passed, rollback_supported, backup_id }`.
- Add `pub type RepairProgressSink = Arc<dyn Fn(RepairProgressEvent) + Send + Sync>;` (non-blocking synchronous callback invoking `tx.send(...)` on an unbounded/bounded channel — never holds locks across awaits and never blocks execution).
- Keep `execute_playbook`, `retry_transaction`, and `execute_playbook_with_cancel` signatures unchanged.
- Add `pub async fn execute_playbook_with_progress(&self, playbook: &Playbook, platform: &PlatformTarget, approval: &RepairApprovalInput, now: UnixMillis, cancel_flag: Option<&AtomicBool>, progress_sink: Option<RepairProgressSink>) -> Result<RepairOutcome, AppError>`.
- Inside `execute_playbook_inner`: emit a snapshot right after the initial `upsert_transaction` + `upsert_step` batch, inside `set_state` right after `upsert_transaction`, and via a small `persist_step` helper right after every `upsert_step`. Emit `can_cancel: cancel_flag.is_some() && !is_terminal_state(tx.state) && matches!(tx.state, Planned | Preflight | AwaitingApproval | Approved | Executing)`.
- Note: `output_summary` in `RepairProgressStepSnapshot` is already redacted before persisting to `RepairStepRecord`; no secrets/tokens ever cross the progress sink.

### 5.5 `AppService` Repair Orchestration (`crates/ld-app-service/src/service.rs`)
- Add `RepairConfig` held on `AppService` (defaulting to system trust paths + `/usr/share/linux-doctor/playbooks/catalog`, configurable via builder `.with_repair_paths(trust_config, playbooks_dir)` so CLI flags and tests inject paths without touching global state).
- Add pure DTO `RepairProgressScreenDto` builder helper mapping `RepairProgressEvent` (or `ld-app-service`'s own `RepairProgressUpdate` wrapper, keeping `ld-repair` types out of `ld-app-service` public API!) into `RepairProgressScreenDto`:
  - `completed` = count of steps in terminal states (`Succeeded`, `Failed`, `Skipped`, `RolledBack`, `RollbackFailed`).
  - `total` = `Some(steps.len() as u32)` when `!steps.is_empty()` (`ProgressState::Determinate`), else `ProgressState::Indeterminate`.
  - `banner_status` via existing `repair_banner_status(state, outcome_label)`.
- Add two public methods on `AppService`:
  1. `pub async fn prepare_repair_review(&self, playbook_id: &str) -> Result<RepairReviewDto, SafeUiError>` — loads trusted keys and playbook YAML, evaluates all gates in §5.3, and returns `RepairReviewDto` (never fails merely because signature is missing or trust store is empty — sets `can_execute: false` and explicit `execution_availability` so the review screen opens read-only; returns `Err` only for invalid `playbook_id`, missing playbook file, or malformed YAML/IO failure).
  2. `pub async fn execute_playbook_repair_with_progress(&self, playbook_id: &str, approval: RepairApprovalDto, cancel: Option<&CancellationHandle>, progress_tx: tokio::sync::mpsc::UnboundedSender<RepairProgressScreenDto>) -> AsyncActionState<RepairTransactionDto>` — resolves trusted keys + playbook YAML from `self.repair_config`, enforces the same verification + deferred-op + platform + approval checks, connects `DbusAgentClient` lazily only if needed, wires a `RepairProgressSink` forwarding to `progress_tx`, and delegates to `RepairEngine::execute_playbook_with_progress`.
- Preserve `AppService::execute_playbook_repair(&self, playbook_yaml, trust_store_keys, approval)` unchanged for existing callers/tests.
- Preserve `AppService::submit_repair_approval(...)` signature, updating its message to remove stale `"Task 7"` text.
- Note on `RepairApprovalDto`: trim `typed_confirmation` before constructing `RepairApprovalInput` so accidental leading/trailing whitespace doesn't break exact matching after UI validation already trimmed it.

### 5.6 `LinuxDoctorBridge` & CLI Seam (`apps/desktop/src/qt_bridge.rs`, `main.rs`)
- **CLI flags (`main.rs`):** Add optional `--trusted-keys <path>`, `--revoked-keys <path>`, and `--playbooks-dir <path>` forwarded into `BridgeRuntimeConfig` and `AppService::with_repair_paths(...)`.
- **`LinuxDoctorBridge` new properties & invokables:**
  - `#[qproperty(bool, is_repairing)]`
  - `#[qinvokable] fn select_repair_playbook(self: Pin<&mut LinuxDoctorBridge>, playbook_id: &QString)` — uses a new `repair_review` lane in `RequestCounters` to prevent stale async completions; populates `cached_shell.repair_review`, clears `approval_message`, serializes `shell_json`, and navigates to `"repair_review"`.
  - `#[qinvokable] fn cancel_repair(self: Pin<&mut LinuxDoctorBridge>)` — flips the active repair `CancellationHandle` if `is_repairing`.
  - Update `submit_repair_approval(acknowledged, typed_phrase)`:
    - Reject immediately if `is_repairing` is `true`, if `cached_shell.repair_review` is `None`, if `!review.can_execute`, if `!acknowledged`, or if `requires_typed_confirmation` and `typed_phrase.trim() != required_confirmation_phrase`.
    - Otherwise construct `RepairApprovalDto` (`approved_step_ids` = all `review.steps[*].step_id`, `typed_confirmation` = trimmed phrase if required, `impact_disclosed: acknowledged`, `recovery_guidance: None`, `is_fix_all: false`, `actor: "desktop-user"`).
    - Set `is_repairing = true`, store `active_repair_cancel`, navigate to `"repair_progress"`, set initial `banner_status: "loading"` / `Indeterminate("Preparing repair transaction…")`, spawn background task invoking `execute_playbook_repair_with_progress`.
    - Forward every `RepairProgressScreenDto` received from `progress_rx` onto the Qt event loop via `CxxQtThread::queue`, updating `cached_shell.repair_progress` and `shell_json`.
    - On completion (Success / Failure / Cancelled), reload full snapshot from `service.load_snapshot()` so `repair_history` and `repair_progress` reflect final durable state, clear `is_repairing` / `active_repair_cancel`, update `status_message` (and emit `error_occurred` on Failure).
- **Pure testable helpers:** Keep validation/approval/state-update helpers (`evaluate_bridge_approval`, `apply_repair_review`, `apply_repair_progress`, `RequestCounters::begin_repair_review`) free of Qt-only types so unit tests cover them directly.

### 5.7 QML Updates (`apps/desktop/qml/`)
- `AppShell.qml`:
  - Forward `playbookId` in `FindingDetailPage.onReviewRepairClicked: function(playbookId) { shell.reviewRepairRequested(playbookId) }`.
  - Add `property bool isRepairing: false`, `signal reviewRepairRequested(string playbookId)`, `signal cancelRepairRequested()`.
  - Pass `isRepairing` and `onCancelRepairClicked` to `RepairProgressPage`.
- `Main.qml`:
  - Bind `isRepairing: bridge.is_repairing`, `onReviewRepairRequested: function(pbId) { bridge.select_repair_playbook(pbId) }`, `onCancelRepairRequested: bridge.cancel_repair()`.
- `ApprovalFooter.qml`:
  - Add `property bool canExecute: false` (default `false` — fail-closed if unset!).
  - Change `canApprove` to `canExecute && (!requiresSeparateStep || acknowledged) && phraseSatisfied`.
  - Disable acknowledgement checkbox & phrase input when `!canExecute`, and show the blocked reason via `RiskDisclosure.availabilityNotice`.
- `RepairReviewPage.qml`:
  - Pass `canExecute: Boolean(page.viewModel && page.viewModel.can_execute)` to `ApprovalFooter`.
  - Display `execution_mode_label` clearly alongside `RiskDisclosure`.
- `RepairProgressPage.qml`:
  - Add `property bool isRepairing: false` and `signal cancelRepairClicked()`.
  - Render a keyboard-accessible **"Cancel repair"** button visible when `page.isRepairing || (page.viewModel && page.viewModel.can_cancel)`.
  - Note: `TransactionTimeline.qml`, `AsyncStateBanner.qml`, and `VerificationSummary.qml` already bind to `active_transaction`, `progress`, `banner_status`, `outcome_label`, and `rollback_status` — no structural redesign needed.

### 5.8 Packaging (`packaging/distro/deb/rules`)
- Install `playbooks/catalog` and `playbooks/schemas` into `debian/linux-doctor-desktop/usr/share/linux-doctor/playbooks/` (leaving catalog YAMLs unsigned until offline release signing).
- Do NOT install any fake/dev `trusted-keys.json` in `.deb`; absent system key files keep installed builds honestly fail-closed until release keys or administrator overrides are provisioned.

## 6. What's Left to the Builder
- Exact file split inside `crates/ld-app-service/src/` (`trust.rs` + `repair_catalog.rs` vs a single `repair_assets.rs` module) provided each file stays focused and small.
- Exact phrasing of minor status bar messages so long as they remain honest, redacted, and never claim unverified repair success or reference `"Task 7"`.
- Unit test temp-dir fixture conventions matching existing tests in `ld-app-service` and `apps/desktop`.
- Whether `apply_repair_review` / `apply_repair_progress` live directly in `qt_bridge.rs` (matching `apply_selected_finding`) or in `view_models/`.
- Minimal `CHANGELOG.md` `[Unreleased]` bullet once implementation completes (per `AGENTS.md` proportional documentation rule).
