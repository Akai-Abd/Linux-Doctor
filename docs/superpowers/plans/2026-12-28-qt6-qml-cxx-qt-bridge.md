# Qt 6/QML `cxx-qt` Bridge Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task.

**Goal:** Wire the existing `apps/desktop/qml/` declarative tree to `ld-app-service` via a feature-gated `cxx-qt` 0.10 bridge (`--features qt`) on Qt 6.10.2, turning `linux-doctor-desktop` into a runnable, visually testable desktop app while keeping default headless builds Qt-free.

**Architecture:**
- Add two tiny facade helpers to `crates/ld-app-service` (`run_categories_scan` and `load_finding_detail`) so `apps/desktop` keeps depending strictly on `ld-app-service` (never directly on `ld-domain`, `ld-storage`, or `zbus`).
- Gate `cxx`, `cxx-qt`, `cxx-qt-lib`, and `cxx-qt-build` (`0.10.x`) behind an optional `qt` Cargo feature in `apps/desktop/Cargo.toml`. Default builds (`cargo test --workspace`) remain 100% Qt-free.
- Override `unsafe_code = "forbid"` ONLY inside `apps/desktop` as `unsafe_code = "deny"` (preserving all other workspace lints), placing `#[allow(unsafe_code)]` solely on `#[cfg(feature = "qt")] mod qt_bridge;`. All 19 backend crates and `apps/privileged-agent` retain `unsafe_code = "forbid"`.
- Bundle `apps/desktop/qml/` as a static QML module (`org.linuxdoctor.desktop` `1.0`) via `cxx-qt-build` in `apps/desktop/build.rs` (no-op when `CARGO_FEATURE_QT` is unset).
- Expose a single `LinuxDoctorBridge` QObject implementing `cxx_qt::Threading` that runs `AppService` calls on a background Tokio runtime and marshals UI updates onto the Qt thread via `CxxQtThread::queue`. Serialize `DesktopShellViewModel` as JSON (`shell_json`) so all 16 `TDD §6.2` screens receive exact typed DTOs without duplicating 100+ fields across C++.
- Update `apps/desktop/qml/Main.qml` to instantiate `LinuxDoctorBridge`, bind `shellViewModel` and `currentPage`, connect all `AppShell` signals, and fix `qmllint` issues (moving `Accessible.*` from `ApplicationWindow` onto `AppShell` while preserving `gui_vertical_slice_tests.rs`).

**Tech Stack:** Rust 1.95.0 (edition 2024), Qt 6.10.2 (`qt6-base-dev`, `qt6-declarative-dev`), `cxx` `1.0`, `cxx-qt` / `cxx-qt-lib` / `cxx-qt-build` `0.10`.

## Global Constraints

- **Strict facade boundary (`ADR-006`, `TDD §6.4`):** `apps/desktop` MUST depend only on `ld-app-service` presentation DTOs — never directly on `ld-domain`, `ld-storage`, `rusqlite`, `ld-agent-protocol`, or `zbus`.
- **Thread safety (`ADR-006`):** Never block the Qt GUI thread; all `AppService` async work runs on a background Tokio runtime and pushes state updates back via `CxxQtThread::queue`.
- **Headless compatibility:** Default builds (`cargo build --workspace`, `cargo test --workspace --all-targets`) MUST NOT require Qt headers or invoke `qmake6`. Existing CLI flags (`--scan-once`, `--dump-snapshot`, `--correlate`, `--recommend`, `--search`, `--help`) keep identical behavior both with and without `--features qt`.
- **Honesty & approval gating:** Never claim unverified repair success. `submit_repair_approval` MUST fail closed when no repair plan is selected or when `evaluate_repair_approval` blocks the approval, and otherwise report `REPAIR_BACKEND_STATUS` honestly rather than faking execution.
- **No forbidden tokens in QML (`gui_vertical_slice_tests.rs`):** Every required `.qml` file MUST declare `Accessible.name` and contain none of `rusqlite`, `sqlite`, `org.linuxdoctor.agent1`, `zbus`, `qprocess`. Every `Frame` block MUST assign its child via top-level `contentItem:` and never use `anchors.fill: parent`.
- **Scoped `unsafe`:** Only `apps/desktop/src/qt_bridge.rs` may carry `#[allow(unsafe_code)]`; workspace `Cargo.toml` and all other crates keep `unsafe_code = "forbid"`.
- **Scope:** Target Ubuntu/Debian (`x86_64`, `systemd`, APT/dpkg). No speculative multi-distro changes.
- **No subagents from implementers.** Implementers never spawn subagents or reviewers.

---

### Task 1: Add `ld-app-service` GUI bridge helpers (`run_categories_scan`, `load_finding_detail`)

**Files:**
- Modify: `crates/ld-app-service/src/service.rs`
- Test: inline unit tests in `crates/ld-app-service/src/service.rs`

**Requirements:**
1. Add `pub async fn run_categories_scan(&self, categories: &[String], timeout_ms: u64, cancel: Option<&CancellationHandle>) -> AsyncActionState<ScanRunDto>` on `AppService`:
   - Empty `categories` delegates to `self.run_profile_scan(ScanProfile::FullReadOnly, timeout_ms, cancel).await`.
   - Non-empty `categories` parses each trimmed string via `serde_json::from_value::<DiagnosticCategory>(serde_json::Value::String(s.to_owned()))`.
   - If any category string is unrecognized, returns `AsyncActionState::Failure` with `ErrorCode::ValidationFailed` (never silently drops unknown categories).
   - Otherwise calls `self.run_readonly_scan(&request, cancel).await` with `allow_network_probes: false` and `include_sensitive_local_evidence: false`.
2. Add `pub async fn load_finding_detail(&self, finding_id: &str) -> Result<Option<FindingDetailDto>, SafeUiError>` on `AppService`:
   - Loads the latest scan (`self.storage.list_scans(1)`). If no scan exists, returns `Ok(None)`.
   - Lists findings and evidence for the latest scan and finds the finding where `f.id.to_string() == finding_id`.
   - If found, returns `Ok(Some(finding_to_detail(finding, &evidence)))`; otherwise `Ok(None)`.
3. Keep `crates/ld-app-service/src/service.rs` doc comments clean (`missing_docs = "warn"`) and clippy-clean (`pedantic`).
4. Add unit tests covering:
   - `run_categories_scan` with empty slice runs read-only scan and succeeds on fixture root.
   - `run_categories_scan` with valid `["system", "cpu_memory"]` succeeds and scopes scan.
   - `run_categories_scan` with invalid `["bogus"]` returns `AsyncActionState::Failure` with `ErrorCode::ValidationFailed`.
   - `load_finding_detail` returns `Ok(None)` when no scan exists or ID is missing, and returns the matching `FindingDetailDto` when given a real finding ID from the latest scan.
5. Verify with `cargo test -p ld-app-service` and `cargo clippy -p ld-app-service --all-targets -- -D warnings`.
6. Commit: `feat(app-service): add category-scoped scan and finding-detail lookup helpers`.

---

### Task 2: Feature-gated `cxx-qt` 0.10 build, `LinuxDoctorBridge` QObject, and CLI launch wiring

**Files:**
- Modify: `apps/desktop/Cargo.toml`
- Create: `apps/desktop/build.rs`
- Create: `apps/desktop/src/qt_bridge.rs`
- Modify: `apps/desktop/src/lib.rs`
- Modify: `apps/desktop/src/main.rs`
- Modify: `Cargo.lock` (updated by Cargo)

**Requirements:**
1. In `apps/desktop/Cargo.toml`:
   - Add feature: `qt = ["dep:cxx", "dep:cxx-qt", "dep:cxx-qt-lib", "dep:cxx-qt-build"]`.
   - Add optional deps:
     - `cxx = { version = "1.0", optional = true }`
     - `cxx-qt = { version = "0.10", optional = true }`
     - `cxx-qt-lib = { version = "0.10", features = ["qt_gui", "qt_qml", "qt_quickcontrols"], optional = true }`
   - Add `[build-dependencies]`:
     - `cxx-qt-build = { version = "0.10", optional = true }`
   - Replace `[lints] workspace = true` ONLY in `apps/desktop/Cargo.toml` with:
     ```toml
     [lints.rust]
     unsafe_code = "deny"
     missing_docs = "warn"

     [lints.clippy]
     all = { level = "warn", priority = -1 }
     pedantic = { level = "warn", priority = -1 }
     module_name_repetitions = "allow"
     must_use_candidate = "allow"
     ```
2. Create `apps/desktop/build.rs`:
   - Early return when `std::env::var_os("CARGO_FEATURE_QT").is_none()`.
   - When `qt` is enabled, emit `cargo:rerun-if-changed=qml` and `cargo:rerun-if-changed=src/qt_bridge.rs`.
   - Collect all `.qml` files under `qml/` sorted deterministically (`Main.qml`, `AppShell.qml`, `components/*.qml`, `pages/*.qml`).
   - Build a static QML module with `cxx_qt_build::CxxQtBuilder::new_qml_module(QmlModule::new("org.linuxdoctor.desktop").version(1, 0).qml_files(...)).file("src/qt_bridge.rs").build()`.
   - Verify the exact `qrc:` URL format (typically `qrc:/qt/qml/org/linuxdoctor/desktop/qml/Main.qml`) during Task 2 build / Task 3 runtime smoke test.
3. Create `apps/desktop/src/qt_bridge.rs` (gated `#[cfg(feature = "qt")]` in `lib.rs`, with `#[allow(unsafe_code)]` strictly on this module declaration):
   - Pure helper functions (no Qt runtime required, unit-tested directly):
     - `pub(crate) fn validate_page_id(page_id: &str) -> Option<&'static str>` matching all 16 `ScreenId::ALL` snake_case IDs.
     - `pub(crate) fn parse_categories_csv(csv: &str) -> Vec<String>` splitting on `,`, trimming, filtering empties.
     - `pub(crate) fn apply_selected_finding(shell: &mut DesktopShellViewModel, detail: Option<FindingDetailViewModel>)` setting `shell.finding_detail`.
     - `pub(crate) fn format_approval_outcome(review: Option<&RepairReviewViewModel>, acknowledged: bool, typed_phrase: &str) -> (bool, String)` — fails closed if `review` is `None`, delegates to `evaluate_repair_approval`? Wait: `evaluate_repair_approval` takes `&RepairPlan`; check if `RepairReviewDto` has `risk.requires_typed_confirmation` and `required_confirmation_phrase`! Use those exact fields cleanly to fail closed:
       - If `review` is `None`: `(false, "No repair plan is currently selected for review.")`.
       - If `!acknowledged`: `(false, "You must review and acknowledge the repair plan before submitting.")`.
       - If `risk.requires_typed_confirmation`: require `required_confirmation_phrase` non-empty and `typed_phrase.trim() == required_confirmation_phrase`; else return `(false, "Typed confirmation phrase does not match the required phrase.")`.
       - Otherwise return `(false, "Approval checks passed, but live privileged execution from the review screen is gated behind a signed playbook and Polkit authorization.")` (honest — never fakes repair execution!).
   - `#[cxx_qt::bridge]` module `ffi` exposing `LinuxDoctorBridge` (`#[qobject]`, `#[qml_element]`, `impl cxx_qt::Threading for LinuxDoctorBridge`):
     - Properties (`#[qproperty]`):
       - `shell_json: QString`
       - `current_page: QString` (default `"overview"`)
       - `is_scanning: bool` (default `false`)
       - `status_message: QString` (default `"Ready"`)
       - `search_results_json: QString` (default `""`)
       - `report_preview_json: QString` (default `""`)
       - `approval_message: QString` (default `""`)
     - Signal:
       - `#[qsignal] fn error_occurred(self: Pin<&mut Self>, message: QString);`
     - Invokables (`#[qinvokable]`):
       - `refresh_snapshot(self: Pin<&mut Self>)`
       - `navigate(self: Pin<&mut Self>, page_id: &QString)`
       - `select_finding(self: Pin<&mut Self>, finding_id: &QString)`
       - `run_scan(self: Pin<&mut Self>, categories_csv: &QString)`
       - `cancel_scan(self: Pin<&mut Self>)`
       - `search_knowledge(self: Pin<&mut Self>, query: &QString)`
       - `submit_repair_approval(self: Pin<&mut Self>, acknowledged: bool, typed_phrase: &QString)`
       - `export_report_preview(self: Pin<&mut Self>)`
   - Background runtime worker:
     - Store `Arc<Mutex<BridgeRuntimeConfig>>` (or a `OnceLock` storing `db_path: Option<PathBuf>` and `root: Option<PathBuf>` initialized in `run_qt_gui` before QML loads!) and a `tokio::runtime::Runtime` handle (multi-thread or dedicated single-thread worker spawned once via `std::thread::spawn`).
     - Keep `active_cancel: Option<CancellationHandle>` in `LinuxDoctorBridgeRust` so `cancel_scan` immediately signals cancellation without blocking.
     - On scan start, guard against re-entrancy (`if self.is_scanning { return; }`).
     - Keep `cached_shell: Option<DesktopShellViewModel>` in `LinuxDoctorBridgeRust` so `select_finding` and `submit_repair_approval` have immediate access to the loaded view model without blocking.
     - Update properties and emit `error_occurred` strictly on the Qt thread via `qt_thread.queue(|mut qobject| { ... })`.
   - `pub fn run_qt_gui(db_path: Option<PathBuf>, root: Option<PathBuf>) -> ExitCode`:
     - Store `db_path`/`root` in `BridgeRuntimeConfig`.
     - Create `QGuiApplication::new()` and `QQmlApplicationEngine::new()`.
     - Connect `object_creation_failed` signal to set an error flag and call `QCoreApplication::exit(1)` (or check if `cxx-qt-lib` exposes `QGuiApplication::quit` / `exit` — verify in `cxx-qt-lib` source!).
     - Call `cxx_qt::init_qml_module!("org.linuxdoctor.desktop");` (if needed) and load `QUrl::from("qrc:/qt/qml/org/linuxdoctor/desktop/qml/Main.qml")`.
     - Run `app.exec()` and return `ExitCode::SUCCESS` or `ExitCode::FAILURE`.
4. Update `apps/desktop/src/main.rs`:
   - Add `Gui { db_path: Option<PathBuf>, root: Option<PathBuf> }` variant and `--gui` flag.
   - When NO mode flag is given:
     - Under `#[cfg(feature = "qt")]`: return `Command::Gui { db_path, root }`.
     - Under `#[cfg(not(feature = "qt"))]`: keep returning `Command::Help`.
   - When `--gui` is given:
     - Under `#[cfg(feature = "qt")]`: launch `ld_desktop::qt_bridge::run_qt_gui(db_path, root)`.
     - Under `#[cfg(not(feature = "qt"))]`: print clear error explaining `--features qt` is required and return `ExitCode::FAILURE`.
   - Keep all existing CLI flags (`--scan-once`, `--dump-snapshot`, `--correlate`, `--recommend`, `--search`, `--help`) and existing unit tests passing unchanged.
5. Verify:
   - `cargo test -p ld-desktop` (default, no Qt)
   - `cargo test -p ld-desktop --features qt`
   - `cargo clippy -p ld-desktop --all-targets -- -D warnings`
   - `cargo clippy -p ld-desktop --features qt --all-targets -- -D warnings`
6. Commit: `feat(desktop): add feature-gated cxx-qt 0.10 bridge and GUI launch wiring`.

---

### Task 3: Wire `Main.qml` to `LinuxDoctorBridge`, fix `qmllint` issues, and verify live rendering

**Files:**
- Modify: `apps/desktop/qml/Main.qml`
- Modify: `apps/desktop/qml/AppShell.qml` (only if needed for signal/search wiring or runtime fixes)
- Modify: any `apps/desktop/qml/**/*.qml` with genuine `qmllint` or Qt 6.10.2 runtime errors (keep changes minimal; do NOT rewrite untouched files)

**Requirements:**
1. Update `apps/desktop/qml/Main.qml`:
   - `import org.linuxdoctor.desktop 1.0`
   - Instantiate `LinuxDoctorBridge { id: bridge }`.
   - Move `Accessible.role`, `Accessible.name`, `Accessible.description` off `ApplicationWindow` (fixes `qmllint` `[Quick.attached-property-type]`) onto `AppShell` inside `Main.qml` (keeps `Accessible.name` present in `Main.qml` for `gui_vertical_slice_tests.rs`).
   - Safely parse `bridge.shellJson` into `shellViewModel` (with `try/catch` returning `({})` on empty/invalid JSON so startup never throws `SyntaxError`).
   - Bind `currentPage: bridge.currentPage`.
   - Connect `AppShell` signals:
     - `onNavigateRequested`: `bridge.navigate(pageId)`
     - `onFindingSelected`: `bridge.selectFinding(findingId)`
     - `onRepairApprovalSubmitted`: `bridge.submitRepairApproval(acknowledged, typedPhrase)`
     - `onRunScanRequested`: converts array `categories` to CSV (`Array.isArray(categories) ? categories.join(",") : ""`) and calls `bridge.runScan(csv)`
     - `onCancelScanRequested`: `bridge.cancelScan()`
     - `onExportReportRequested`: `bridge.exportReportPreview()`
     - `onSearchQueryChanged`: calls `bridge.searchKnowledge(searchQuery)` (avoiding feedback loops)
   - Trigger `bridge.refreshSnapshot()` on `Component.onCompleted`.
   - Preserve zero forbidden tokens (`rusqlite`, `sqlite`, `org.linuxdoctor.agent1`, `zbus`, `qprocess`) across all QML files.
2. Run `qmllint` across all QML files under `apps/desktop/qml/` and resolve any genuine errors (report any harmless unqualified warnings separately or fix if trivial without bloat).
3. Run live Qt 6.10.2 offscreen smoke test using a temporary fixture root & DB (never mutating host state):
   - `QT_QPA_PLATFORM=offscreen timeout 5 target/debug/linux-doctor-desktop --db "$TMP_DB" --root "$TMP_ROOT"`
   - Confirm exit is due to `timeout` (status `124`) rather than crash/`object_creation_failed` (status `1`), and stderr contains zero QML `ReferenceError`, `TypeError`, `SyntaxError`, or module-import errors.
   - If any runtime QML error appears, fix its root cause and re-run the smoke test.
4. Run an X11 smoke test (`timeout 4 target/debug/linux-doctor-desktop --db "$TMP_DB" --root "$TMP_ROOT"`) on `DISPLAY=:0` if accessible, confirming the window boots cleanly without QML errors or crashes.
5. Run `cargo test --test gui_vertical_slice_tests` (wait: check exact test target name with `cargo test --workspace --all-targets`) to confirm every QML contract test still passes.
6. Commit: `feat(desktop): wire Main.qml to LinuxDoctorBridge and fix QML lint/runtime issues`.

---

### Task 4: Update canonical docs (`README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, `CHANGELOG.md`, `ADR-006`)

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `Linux-Doctor-TDD.md`
- Modify: `CHANGELOG.md`
- Modify: `docs/adr/ADR-006-gui-framework-qt6-qml.md`

**Requirements:**
1. Keep edits proportional — update only affected sections, never rewrite untouched prose or delete historical `CHANGELOG.md` entries.
2. Record exact verified versions (`Qt 6.10.2`, `cxx-qt` `0.10.0`, `cxx-qt-lib` `0.10.0`, `cxx-qt-build` `0.10.0`, `cxx` `1.0`), feature flag (`--features qt`), `apps/desktop` `unsafe_code = "deny"` / `#[allow(unsafe_code)]` scoping (with all 19 backend crates and `apps/privileged-agent` remaining `unsafe_code = "forbid"`), QML module URI (`org.linuxdoctor.desktop` `1.0`), CLI behavior (`--gui` / default launch under `--features qt` vs headless flags), and exact test/smoke-test results.
3. Explicitly note remaining gaps that are NOT done in this slice (e.g., Wayland/high-DPI/AT-SPI visual QA, `.deb` packaging with `--features qt` build deps, live Ed25519 playbook selection/execution from the review screen, and interactive search-results popup UI).
4. Commit: `docs: document feature-gated Qt 6.10/QML cxx-qt 0.10 bridge`.
