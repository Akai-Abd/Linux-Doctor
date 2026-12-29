# Qt 6/QML Dashboard Parity, System-Adaptive Theme & Tab Fixes Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Bring the live Qt 6/QML desktop dashboard (`apps/desktop/qml/`) to visual parity with `dashboard-preview.html` using a system-adaptive Light/Dark theme with emerald/cyan/blue accents, fix confirmed UI/view-model bugs across the 16 tabs, narrow the `.desktop` entry category, and verify every tab live on the host desktop.

**Architecture:** Add a pure-QML `Theme.qml` (auto-detecting light/dark from `SystemPalette` luminance, instantiated once in `AppShell.qml` with no singleton/`qmldir` risk) and `AppIcon.qml` (QtQuick `Canvas` rendering of `org.linuxdoctor.Desktop.svg` with zero new Qt modules). Pass through the three dropped fields in `OverviewViewModel` / `FindingListItemVm` (`has_incomplete_checks`, `recent_activity`, `severity_icon`), restyle shell/components/all 16 pages while keeping every `Frame` `contentItem:` invariant and `Accessible.*` attribute intact, fix `DiagnosticsPage` empty-category guard and `ReportsPage` disabled-export hint, narrow `org.linuxdoctor.Desktop.desktop` to `Categories=System;`, and verify live on `DISPLAY=:0` plus tests.

**Tech Stack:** Rust (`ld-desktop`, `cxx-qt` 0.10), Qt 6/QML (`QtQuick`, `QtQuick.Controls`, `QtQuick.Layouts`), `cargo test`, `desktop-file-validate`.

**Spec:** `docs/superpowers/specs/2026-12-29-qt-dashboard-theme-and-tab-fixes-design.md`

## Global Constraints

- System-adaptive Light & Dark theme following Qt `SystemPalette` luminance with emerald (`#34d399`), cyan (`#22d3ee`), and blue (`#60a5fa`) accents (no manual theme switcher, no forced `Material`/`Universal` style).
- Must work identically on **Ubuntu 24.04 (Qt 6.4.2)** and **Ubuntu 26.04 / Linux Mint 27 (Qt 6.10.2)** — zero new Qt runtime package dependencies (no `libqt6svg6`).
- Every `Frame` across ALL `.qml` files under `apps/desktop/qml/` must use top-level `contentItem:` and NO `anchors.fill: parent` (`gui_vertical_slice_tests.rs`).
- Preserve all `Accessible.role`, `Accessible.name`, `Accessible.description` attributes, text+glyph `RiskBadge` (never color alone), `&&` mnemonic escaping in `NavigationRail.qml`, `Layout.preferredWidth: 320` in `HeaderBar.qml`, `placeholderTextColor` GTK3 fix in `GlobalSearch.qml`, and `BusyIndicator` `Accessible.role: Accessible.Indicator` / `Accessible.ignored: !running` in `AppShell.qml`.
- Preserve all `gui_vertical_slice_tests.rs` exact substring contracts (`non-eager nav`, `derivedBannerStatus()`, `ApprovalFooter` fail-closed gating, `JSON.stringify(page.reportPreview, null, 2)`, etc.).
- Do not modify `PRD`/`SRS`/`SAD`/`TDD`, `ADR-002`, or backend collectors/trust boundaries.
- Work on a dedicated branch/worktree (`feat/qt-dashboard-polish`) via `superpowers:using-git-worktrees`. Do not push/tag without user approval.

## Review Focus

1. **`OverviewViewModel` silent-drop regression:** `has_incomplete_checks`, `recent_activity`, and `FindingListItemVm.severity_icon` must serialize into `shell_json` so the incomplete-checks banner, `RecentActivity`, `NotificationButton` unread badge, and non-info `RiskBadge` glyphs all render accurately. (Test in Task 1.)
2. **`Frame` `contentItem:` & `anchors.fill: parent` contract:** Adding styled `background: Rectangle { ... }` inside `Frame` must never introduce `anchors.fill: parent` or drop top-level `contentItem:`. (Test in Task 2–4 via `gui_vertical_slice_tests.rs`.)
3. **Empty category selection in `DiagnosticsPage`:** Unchecking every category checkbox must disable `Run diagnostic scan` with a clear message instead of silently passing `""` to `run_scan`. (Test in Task 3 & live QA in Task 5.)
4. **Light & Dark contrast on both Qt 6.4.2 and Qt 6.10.2:** Styled cards, badges, hover states, borders, and muted text must derive from `Theme` with `isDark` luminance branching so text stays readable in both Light and Dark desktop themes. (Live QA in Task 5.)
5. **Non-blocking `build.rs` discovery & `.desktop` validation:** `Theme.qml` and `AppIcon.qml` must be auto-discovered by `apps/desktop/build.rs` without changing `Cargo.toml`; `org.linuxdoctor.Desktop.desktop` must pass `desktop-file-validate` with zero hints/warnings. (Verify in Task 2 & Task 4.)

---

### File Structure

- Modify: `apps/desktop/src/view_models/overview.rs` — add `has_incomplete_checks`, `recent_activity`, and `severity_icon` pass-through fields + unit test.
- Create: `apps/desktop/qml/components/Theme.qml` — system-adaptive Light/Dark semantic tokens (`SystemPalette` luminance detection).
- Create: `apps/desktop/qml/components/AppIcon.qml` — crisp `Canvas` rendering of `org.linuxdoctor.Desktop.svg`.
- Modify: `apps/desktop/qml/AppShell.qml` — instantiate `Theme`, wire `unreadCount`, style error banner, offline search panel, `StackView` background, and status bar.
- Modify: `apps/desktop/qml/Main.qml` — set background color aligned with `palette.window` and clean title/window defaults.
- Modify: `apps/desktop/qml/components/HeaderBar.qml`, `NavigationRail.qml`, `GlobalSearch.qml`, `NotificationButton.qml`, `SettingsButton.qml`, `RiskBadge.qml`, `HealthSummary.qml`, `MetricCard.qml`, `FindingList.qml`, `RecentActivity.qml`, `CategoryGrid.qml`, `ScanControls.qml`, `ScanProgress.qml`, `FindingHeader.qml`, `ExplanationPanel.qml`, `EvidenceTable.qml`, `RepairOptionList.qml`, `PlanSummary.qml`, `RiskDisclosure.qml`, `RepairStepList.qml`, `ApprovalFooter.qml`, `AsyncStateBanner.qml`, `TransactionTimeline.qml`, `VerificationSummary.qml`.
- Modify: All 16 pages under `apps/desktop/qml/pages/` (`OverviewPage`, `DiagnosticsPage`, `FindingDetailPage`, `HardwarePage`, `CpuMemoryPage`, `GpuDisplayPage`, `AudioPage`, `StoragePage`, `NetworkPage`, `PackagesPage`, `BootKernelPage`, `RepairReviewPage`, `RepairProgressPage`, `RepairHistoryPage`, `ReportsPage`, `SettingsPage`).
- Modify: `packaging/desktop/org.linuxdoctor.Desktop.desktop` — `Categories=System;Utility;` → `Categories=System;`.
- Modify: `tests/integration/gui_vertical_slice_tests.rs` — extend assertions for `OverviewViewModel` fields and `DiagnosticsPage` empty-category guard (preserving all existing assertions).
- Modify: `CHANGELOG.md` `[Unreleased]` — concise bullet covering UI polish, `overview.rs` fixes, and `Categories=System;`.

---

### Task 1: Fix `OverviewViewModel` & `FindingListItemVm` silent field drops (TDD)

**Files:**
- Modify: `apps/desktop/src/view_models/overview.rs`
- Test: `apps/desktop/src/view_models/screens.rs` (or unit test module in `overview.rs`)

**Interfaces:**
- Produces: `OverviewViewModel` with `has_incomplete_checks: bool` and `recent_activity: Vec<NotificationDto>`, and `FindingListItemVm` with `severity_icon: String` (all matching the exact JSON field names already read by `OverviewPage.qml`, `FindingList.qml`, and `RecentActivity.qml`).

- [ ] **Step 1: Write failing unit test in `apps/desktop/src/view_models/overview.rs`**

Assert that converting an `OverviewDto` with `has_incomplete_checks: true`, one unread `NotificationDto`, and one `High` finding with `severity_icon: "alert-octagon"` preserves all three fields in `OverviewViewModel` and `FindingListItemVm` (including serialized JSON keys `has_incomplete_checks`, `recent_activity`, `severity_icon`, `is_read`).

- [ ] **Step 2: Run test to verify it fails (RED)**

Run: `cargo test -p ld-desktop overview_view_model`
Expected: FAIL (missing fields on `OverviewViewModel` / `FindingListItemVm`).

- [ ] **Step 3: Add `has_incomplete_checks`, `recent_activity`, and `severity_icon` in `overview.rs`**

Import `NotificationDto` from `ld_app_service` and forward all three fields in `From<&OverviewDto>` / `From<&FindingListItemDto>`.

- [ ] **Step 4: Run test to verify it passes (GREEN)**

Run: `cargo test -p ld-desktop`
Expected: PASS.

---

### Task 2: Add `Theme.qml`, `AppIcon.qml`, and restyle shell/chrome components

**Files:**
- Create: `apps/desktop/qml/components/Theme.qml`
- Create: `apps/desktop/qml/components/AppIcon.qml`
- Modify: `apps/desktop/qml/Main.qml`
- Modify: `apps/desktop/qml/AppShell.qml`
- Modify: `apps/desktop/qml/components/HeaderBar.qml`
- Modify: `apps/desktop/qml/components/NavigationRail.qml`
- Modify: `apps/desktop/qml/components/GlobalSearch.qml`
- Modify: `apps/desktop/qml/components/NotificationButton.qml`
- Modify: `apps/desktop/qml/components/SettingsButton.qml`
- Modify: `apps/desktop/qml/components/RiskBadge.qml`

**Interfaces:**
- Produces: `Theme` item (`isDark`, `bgWindow`, `bgContent`, `bgCard`, `bgSidebar`, `border`, `borderStrong`, `textPrimary`, `textMuted`, `accent`, `accentText`, `accentCyan`, `accentBlue`, `successBg`, `successBorder`, `successText`, `warningBg`, `warningBorder`, `warningText`, `errorBg`, `errorBorder`, `errorText`, `radiusSm`, `radiusMd`, `radiusLg`), `AppIcon` (`size`), `HeaderBar.unreadCount`, and `HeaderBar` / `NavigationRail` styled shell.

- [ ] **Step 1: Create `Theme.qml` (system-adaptive Light & Dark)**

Use `SystemPalette { id: sys; colorGroup: SystemPalette.Active }`, compute `isDark` from relative luminance of `sys.window`, and provide high-contrast semantic colors for both Light and Dark modes (using emerald `#10b981`/`#34d399`, cyan `#0891b2`/`#22d3ee`, blue `#2563eb`/`#60a5fa` accents).

- [ ] **Step 2: Create `AppIcon.qml` (`Canvas` rendering of `org.linuxdoctor.Desktop.svg`)**

Draw the rounded `#0f172a` badge with subtle emerald/cyan border, inner `#0b1220` shield with emerald→cyan→blue stroke gradient, `#34d399` ECG pulse, and `#22d3ee` top dot scaled smoothly to `size` (`implicitWidth: size; implicitHeight: size`).

- [ ] **Step 3: Restyle `Main.qml`, `AppShell.qml`, `HeaderBar.qml`, `NavigationRail.qml`, `GlobalSearch.qml`, `NotificationButton.qml`, `SettingsButton.qml`, and `RiskBadge.qml`**

- Instantiate `Theme { id: theme }` in `AppShell.qml` and keep `window` background crisp.
- `HeaderBar.qml`: add `AppIcon { size: 28 }`, keep `Layout.preferredWidth: 320` on `GlobalSearch`, bind `unreadCount` from `shell.shellViewModel.overview.recent_activity` (count items with `is_read === false`).
- `NavigationRail.qml`: styled sidebar surface, rounded active-pill highlight using `theme.accent`/`theme.accentText`, hover tint, keep `.replace(/&/g, "&&")` and all `Accessible.*` attributes.
- `GlobalSearch.qml`: rounded bordered input keeping the explicit `placeholderTextColor: Qt.rgba(palette.text.r, palette.text.g, palette.text.b, 0.6)` GTK3 portal fix.
- `RiskBadge.qml`: keep text + glyph markers (`[OK]`, `[!]`, `[!!]`, `[STOP]`, `[LOW]`, `[i]`) and add semantic tone tinting (`danger-stop`/`alert-octagon` → error, `warning-triangle` → warning, `shield-check` → success, `flag-low`/`info-circle` → cyan/muted).
- `AppShell.qml`: keep `Layout.leftMargin: 16`, `Layout.rightMargin: 16`, `Layout.topMargin: 12`, `Layout.bottomMargin: 12`, non-eager navigation, `BusyIndicator` accessible semantics, styled error alert banner, styled offline search results panel, and styled bottom status bar. Every `Frame` keeps top-level `contentItem:` and NO `anchors.fill: parent`.

- [ ] **Step 4: Verify QML contract tests stay green**

Run: `cargo test --test gui_vertical_slice_tests qml_`
Expected: All `qml_*` contract tests PASS.

---

### Task 3: Restyle reusable cards/tables and all 16 pages + fix UX gaps

**Files:**
- Modify: `apps/desktop/qml/components/HealthSummary.qml`, `MetricCard.qml`, `FindingList.qml`, `RecentActivity.qml`, `CategoryGrid.qml`, `ScanControls.qml`, `ScanProgress.qml`, `FindingHeader.qml`, `ExplanationPanel.qml`, `EvidenceTable.qml`, `RepairOptionList.qml`, `PlanSummary.qml`, `RiskDisclosure.qml`, `RepairStepList.qml`, `ApprovalFooter.qml`, `AsyncStateBanner.qml`, `TransactionTimeline.qml`, `VerificationSummary.qml`
- Modify: All 16 files under `apps/desktop/qml/pages/`

- [ ] **Step 1: Update reusable card/table/control components**

- `HealthSummary.qml`: equal-height 4-card strip with subtle borders, muted uppercase/bold titles, crisp tabular-style numeric readouts.
- `MetricCard.qml`: styled rounded card surface, clear `Unavailable` muted state with explicit reason (never substitutes zero).
- `FindingList.qml` & `RecentActivity.qml`: styled list cards matching `dashboard-preview.html` with `RiskBadge`, bold title, muted metadata, clean `Inspect` button.
- `EvidenceTable.qml`: real column header row (`Evidence Key | Value | Source | Redaction`) with alternating/bordered data rows using monospace for keys/values.
- `CategoryGrid.qml`: map raw category enum IDs (`CpuMemory`, `GpuDisplay`, etc.) to friendly labels (`CPU & Memory`, `GPU & Display`, etc.) while keeping `modelData` untouched for `categoryToggled` / `selectedCategories`.
- `ScanControls.qml`: add `property bool canStart: true` and gate `enabled: !controls.isScanning && controls.canStart` (preserving `enabled: !controls.isScanning` substring? Wait — keep `enabled: !controls.isScanning && controls.canStart`, which contains `enabled: !controls.isScanning` verbatim!).
- `RepairOptionList.qml`, `PlanSummary.qml`, `RiskDisclosure.qml`, `RepairStepList.qml`, `ApprovalFooter.qml`, `AsyncStateBanner.qml`, `TransactionTimeline.qml`, `VerificationSummary.qml`: crisp rounded card surfaces, semantic risk border tint on `RiskDisclosure`, preserve `ApprovalFooter` fail-closed logic verbatim and `RiskDisclosure` free of `"Informational"`.

- [ ] **Step 2: Restyle all 16 pages to match `dashboard-preview.html`**

- `OverviewPage.qml`: header + 4-card `HealthSummary` + styled incomplete-checks notice + accent primary `Run diagnostic scan` button (`enabled: !page.isScanning`) + section headings (`Diagnostic findings`, `Recent activity`) + lists.
- `DiagnosticsPage.qml`: styled card around `CategoryGrid`, empty-selection inline warning when `selectedCategories.length === 0`, `canStart: page.selectedCategories.length > 0` on `ScanControls`, styled `ScanProgress`, styled scan history cards.
- `FindingDetailPage.qml`: styled header, explanation/limitations card, columned `EvidenceTable`, highlighted `RepairOptionList` bar.
- `HardwarePage.qml`: compact device cards with 3-column Vendor/Model/Driver grids.
- `CpuMemoryPage.qml`, `GpuDisplayPage.qml`, `AudioPage.qml`, `StoragePage.qml`, `NetworkPage.qml`, `PackagesPage.qml`: consistent 2-column responsive `GridLayout` metric cards + styled safety/privacy notice callouts.
- `BootKernelPage.qml`: 2-column `GridLayout` for the 8 core metric cards, keeping all existing sections (`Kernel Downgrade Safety`, `Installed Kernels`, `Driver Mismatches`, `System File Checks`, `Offline Recovery Guides`) cleanly card-framed and preserving every `Accessible.*` contract.
- `RepairReviewPage.qml`, `RepairProgressPage.qml`, `RepairHistoryPage.qml`: clean card hierarchy preserving `derivedBannerStatus()`, `approvalMessage` banner, and fail-closed approval gating.
- `ReportsPage.qml`: 3 compact redaction summary cards when preview exists, explicit inline hint `"Run a diagnostic scan first to generate a redacted report preview."` when `!page.viewModel.preview`, and styled scrollable monospace JSON preview (`JSON.stringify(page.reportPreview, null, 2)`).
- `SettingsPage.qml`: styled key/value card with subtle row dividers and divider above `ui_runtime_status`.

- [ ] **Step 3: Fix `DiagnosticsPage` empty-category contract assertion in `gui_vertical_slice_tests.rs` & verify tests**

Add assertion that `DiagnosticsPage.qml` checks `selectedCategories.length > 0` and passes `canStart:` to `ScanControls`, and `HeaderBar.qml` includes `AppIcon` and `unreadCount`. Run:
`cargo test --test gui_vertical_slice_tests qml_`
Expected: All `qml_*` tests PASS.

---

### Task 4: Fix `.desktop` menu category, update `CHANGELOG.md`, and run automated checks

**Files:**
- Modify: `packaging/desktop/org.linuxdoctor.Desktop.desktop`
- Modify: `CHANGELOG.md`

- [ ] **Step 1: Change `Categories=System;Utility;` → `Categories=System;` in `packaging/desktop/org.linuxdoctor.Desktop.desktop`**

Run: `desktop-file-validate packaging/desktop/org.linuxdoctor.Desktop.desktop`
Expected: Exit `0` with **zero** hints/warnings.

- [ ] **Step 2: Add concise bullet to `CHANGELOG.md` `[Unreleased]`**

Document: system-adaptive Light/Dark QML theme + `AppIcon` + 2-column subsystem grids + columned `EvidenceTable`, `OverviewViewModel`/`FindingListItemVm` silent-drop fixes (`has_incomplete_checks`, `recent_activity`, `severity_icon`), `HeaderBar` unread badge, `DiagnosticsPage` friendly labels + empty-category guard, `ReportsPage` disabled-export hint, and `Categories=System;`.

- [ ] **Step 3: Run canonical checks (including Qt build/clippy/test)**

Run:
```bash
cargo fmt --all -- --check && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings && \
cargo test --locked -p ld-desktop --features qt && \
cargo test --test gui_vertical_slice_tests && \
cargo test --test knowledge_and_packaging_tests
```
Expected: All exit `0`.

---

### Task 5: Live verification across all 16 tabs & local native `.deb` rebuild

- [ ] **Step 1: Build release binaries with `--features ld-desktop/qt` and smoke-test live on `DISPLAY=:0`**

Verify zero stderr/QML warnings at startup, step through **all 16 tabs** (checking rendering, Light/Dark legibility, active nav highlight, no clipping/overflow at `1280x800` and `960x640`), and verify interactive flows:
- `Overview` scan button & incomplete-checks / recent activity cards
- `Diagnostics` uncheck all categories → button disabled + warning; recheck → scan starts & cancels cleanly
- `GlobalSearch` matching query + zero-match query + `Close` button
- `Finding detail` columned `EvidenceTable` → `Review repair plan`
- `Repair review` fail-closed `ApprovalFooter` (locked until approved/valid)
- `Reports` disabled hint (before scan) & redacted JSON preview (after scan)
- `Settings` clean card layout & runtime status
- `NotificationButton` unread badge count

- [ ] **Step 2: Rebuild native Qt `6.10.2` `linux-doctor_0.1.1_amd64.deb` (when user wants to install the updated build)**

Note: Keep work on branch `feat/qt-dashboard-polish` until user reviews/chooses merge option via `superpowers:finishing-a-development-branch`.
