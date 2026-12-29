# Qt 6/QML Dashboard Parity, System-Adaptive Theme & Tab Fixes Design

- **Date:** 2026-12-29
- **Status:** Approved
- **Size:** Small-to-medium UI project (minimal DTO pass-through bug fix in `overview.rs`; no schema/trust-boundary changes)

## Intent & Why

Bring the live Qt 6/QML desktop dashboard (`apps/desktop/qml/`) to visual parity with `dashboard-preview.html` using a **system-adaptive Light & Dark theme** (following the desktop palette automatically with emerald `#34d399` / cyan `#22d3ee` / blue `#60a5fa` accents), and verify and fix real functional gaps across all 16 tabs so every control, search, scan, navigation path, and empty/error state behaves reliably.

## Goals

- Match `dashboard-preview.html` structure and polish across the app shell and all 16 `ScreenId::ALL` screens:
  - Header toolbar with crisp Linux Doctor shield/ECG vector icon, `320px` offline search input, live unread count on `Notifications`, and `Settings` button.
  - Styled `NavigationRail` with active highlight pill, hover feedback, crisp spacing, and mnemonic-safe `&&` escaping.
  - 4-card equal-height `Overview` summary strip, styled incomplete-checks notice, primary emerald/accent `Run diagnostic scan` button, styled finding rows with color+glyph `RiskBadge`, and `Recent activity` section.
  - Compact 2-column responsive card grids on `Hardware`, `CPU & Memory`, `GPU & Display`, `Audio`, `Storage`, `Network`, `Packages`, and `Boot & Kernel` (honestly displaying `Unavailable` with reason when absent).
  - Proper columned `EvidenceTable` (`Evidence Key | Value | Source | Redaction`) on `Finding detail` and styled `RepairOptionList` action bar.
  - Card-framed `Diagnostics` category checkboxes (with friendly display names and empty-selection guard), scan controls, progress bar, and scan history rows.
  - Visually distinct risk-bordered `RepairReview`, `RepairProgress`, and `RepairHistory` cards (preserving fail-closed `ApprovalFooter` typed-phrase gating).
  - `Reports` redaction summary cards, disabled-export guidance when no scan exists yet, and styled monospace JSON preview.
  - `Settings` clean key/value card with divider above runtime status.
  - Styled persistent bottom status bar and dismissible error / offline-search panels.
- Fix confirmed functional/UX gaps:
  - `DiagnosticsPage`: friendly category labels (`CPU & Memory`, `GPU & Display`, etc.) while sending canonical IDs; disable/warn when all categories are unchecked so `run_scan("")` is not fired accidentally.
  - `HeaderBar` / `NotificationButton`: bind `unreadCount` from `overview.recent_activity` (counting unread items via `is_read === false`, falling back to `0`).
  - `ReportsPage`: show clear explanation when `Export redacted preview` is disabled because no scan has been completed yet.
  - `packaging/desktop/org.linuxdoctor.Desktop.desktop`: narrow `Categories=System;Utility;` → `Categories=System;` to remove the `desktop-file-validate` duplicate-menu-entry hint.
- Verify all 16 tabs and interactive flows live on the host desktop (`X-Cinnamon`, `DISPLAY=:0`), plus rebuild/verify local native `linux-doctor_0.1.1_amd64.deb` after passing tests.

## Non-Goals

- Adding new backend read-only collectors (`PSI`, `Display Topology`, `SMART`, `Route Table`, `DNS`, `Broken Dependencies` remain honestly `Unavailable`).
- Adding new Rust/C++ crates or new Qt runtime package dependencies (no `libqt6svg6`, no `QtQuick.Controls.Material` style override).
- Changing `ADR-002` privilege separation, D-Bus contracts, Polkit actions, or SQLite schema.
- Adding a manual theme switcher in Settings (user selected **System-adaptive (Light & Dark)**).

## Constraints

- Must work identically on **Ubuntu 24.04 (Qt 6.4.2)** and **Ubuntu 26.04 / Linux Mint 27 (Qt 6.10.2)** using only `QtQuick`, `QtQuick.Controls`, and `QtQuick.Layouts`.
- Keep every `Frame` across `apps/desktop/qml/` using top-level `contentItem:` and zero `anchors.fill: parent` (`gui_vertical_slice_tests.rs`).
- Keep all `Accessible.role`, `Accessible.name`, and `Accessible.description` attributes intact, plus text+glyph `RiskBadge` (never color alone).
- Preserve all `gui_vertical_slice_tests.rs` assertions (non-eager navigation, `&&` mnemonic escaping, `GlobalSearch` `320px` & explicit `placeholderTextColor`, `BusyIndicator` accessible semantics, `RepairProgressPage` `derivedBannerStatus()`, `ReportsPage` `JSON.stringify(page.reportPreview, null, 2)`).
- Keep changes minimal and avoid modifying `PRD`/`SRS`/`SAD`/`TDD` (UI polish + minor desktop-entry fix → `CHANGELOG.md` `[Unreleased]` only per `AGENTS.md`).

## Approaches Considered

1. **Shared `Theme.qml` + `AppIcon.qml` (`Canvas`) + QML-native styled components (Selected)**
   - One `Theme` object instantiated once in `AppShell.qml` (no `pragma Singleton` / `qmldir` registration risk across Qt 6.4.2 vs 6.10.2).
   - Derives `isDark` automatically from `palette.window` luminance; exposes semantic surface/border/text/muted/accent tokens (`#34d399` emerald, `#22d3ee` cyan, `#60a5fa` blue, plus contrast-safe error/warning/success tones tuned separately for light and dark backgrounds).
   - `AppIcon.qml` draws the exact shield + gradient + ECG pulse from `org.linuxdoctor.Desktop.svg` using `QtQuick` `Canvas` (zero `libqt6svg6` dependency).
   - *Trade-off:* Pure QML/JS styling; small, safe diff; preserves native desktop theme switching and accessibility cleanly.
2. **Force `QtQuick.Controls` `Material`/`Universal` style in C++/`qt_bridge.rs`**
   - Rejected: heavier C++ diff, adds extra QML runtime module requirements on Ubuntu 24.04, and fights native Cinnamon/GTK accessibility styling.

## Design Details (My Calls — Correct If Needed)

- **Palette helper (`apps/desktop/qml/components/Theme.qml`):** Uses `SystemPalette { id: sys; colorGroup: SystemPalette.Active }`, computes `isDark` via `0.2126 * r + 0.7152 * g + 0.0722 * b < 0.5`, and computes card/sidebar/content/border/muted/accent/status colors accordingly. Responds live when the OS switches Light ↔ Dark.
- **App Icon (`apps/desktop/qml/components/AppIcon.qml`):** `Canvas` rendering of `packaging/icons/org.linuxdoctor.Desktop.svg` at requested `size` (`28px` in `HeaderBar.qml`, crisp at `1x`/`2x` via `devicePixelRatio` scaling).
- **Reusable visual structure:** Keep existing `Frame` elements and attach `background: Rectangle { ... }` + `padding:` + `contentItem:` so every `gui_vertical_slice_tests.rs` `Frame` invariant stays green with zero extra wrapper boilerplate.
- **Risk/Severity tones (`RiskBadge.qml`):** Keep `[OK]`, `[!]`, `[!!]`, `[STOP]`, `[LOW]`, `[i]` glyphs and text labels, adding high-contrast semantic border/background tints matching light and dark modes (never color alone).
- **`DiagnosticsPage` empty-category guard:** Add `readonly property bool hasSelectedCategory: page.selectedCategories.length > 0`; pass `canStart: page.hasSelectedCategory` (or disable `Run diagnostic scan` with a concise inline label `"Select at least one category to scan."`) while preserving all `gui_vertical_slice_tests.rs` substrings (`enabled: !controls.isScanning` stays intact by gating via `enabled: !controls.isScanning && controls.canStart` — verify test assertion wording first during implementation!).
- **`NotificationButton` unread count & `OverviewViewModel` silent-drop bugs:** `OverviewViewModel` and `FindingListItemVm` in `apps/desktop/src/view_models/overview.rs` currently drop three fields that `OverviewPage.qml` and `FindingList.qml` already read:
  - `has_incomplete_checks: bool` (so the incomplete-checks honesty banner never showed)
  - `recent_activity: Vec<NotificationDto>` (so `RecentActivity` was always empty and `NotificationButton` had no unread count)
  - `severity_icon: String` on `FindingListItemVm` (so every Overview finding badge fell back to `[i]` instead of `[!!]`/`[!]`/`[STOP]`/`[LOW]`/`[OK]`)
  Pass all three through cleanly in `overview.rs` (keeping `TDD §6.4` fields unchanged and adding the missing pass-through fields already expected by QML).
- **All 16-tab live verification:** Build with `--features qt`, launch on `DISPLAY=:0`, step through all 16 tabs via AT-SPI / visual screenshots, verify zero stderr/QML warnings, test search (match + empty + clear), scan start/cancel, category uncheck/recheck, finding inspect → repair review (verify `ApprovalFooter` stays locked/fail-closed without approval), report preview export, and light/dark contrast.

## Left to the Builder / Implementation Plan

- Exact pixel spacing/radii tuned for clean balance at `1280x800` (1x) and `960x640` minimum width.
- Verify `OverviewPage`'s `recent_activity` pass-through in `apps/desktop/src/view_models/overview.rs` with a unit test (RED → GREEN).
