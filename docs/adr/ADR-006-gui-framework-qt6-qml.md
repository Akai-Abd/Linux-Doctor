# ADR-006: Qt 6/QML Primary GUI Framework & Rust Bridge

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** PRD §23 #1, SRS §3.3 & §15, SAD `ADR-006`, TDD §1.3 & `ADR-002`

## Decision

1. **Primary GUI framework:** **Qt 6 / QML** with a Rust backend bridge. GTK 4 and Tauri are NOT parallel implementation targets.
2. **Facade boundary:** QML and view models depend ONLY on `ld-app-service` and typed presentation DTOs — never directly on SQLite rows, collectors, or D-Bus agent protocol types.
3. **Bridge crate (pinned 2026-12-28):** Pinned behind the optional `qt` Cargo feature in `apps/desktop/Cargo.toml` (`Cargo.lock`): `cxx` `1.0`, `cxx-qt` `0.10.0`, `cxx-qt-lib` `0.10.0` (features `qt_gui`, `qt_qml`, `qt_quickcontrols`), and `cxx-qt-build` `0.10.0` (optional build-dependency), verified against `Qt 6.10.2` (`qt6-base-dev` `6.10.2+dfsg-7`, `qt6-declarative-dev` `6.10.2+dfsg-3`, `qmake6`, `qmllint`).
   - **Static QML module:** `apps/desktop/build.rs` bundles `apps/desktop/qml/` as `org.linuxdoctor.desktop` `1.0` (`qmlcachegen` AOT across 42 `.qml` files) loaded at `qrc:/qt/qml/org/linuxdoctor/desktop/qml/Main.qml` (no-op when `qt` is unset, keeping default headless builds 100% Qt-free).
   - **QObject & `unsafe_code` boundary:** `LinuxDoctorBridge` (`apps/desktop/src/qt_bridge.rs`) implements `cxx_qt::Threading`, exports snake_case Qt members via `cxx-qt` `0.10`, executes `AppService` calls on a background Tokio worker (`ld-desktop-worker`), and marshals updates onto the Qt thread via `CxxQtThread::queue`. Root `Cargo.toml`, all 19 backend crates, and `apps/privileged-agent` retain `unsafe_code = "forbid"`; only `apps/desktop/Cargo.toml` overrides to `unsafe_code = "deny"` with `#[allow(unsafe_code)]` scoped strictly to `#[cfg(feature = "qt")] pub mod qt_bridge;` in `apps/desktop/src/lib.rs`.
   - **Remaining evaluation/packaging work:** Live `Qt 6.10.2` smoke tests passed on offscreen (`QT_QPA_PLATFORM=offscreen`) and X11 (`DISPLAY=:0`); Wayland, high-DPI, AT-SPI screen-reader visual/accessibility QA, screenshot capture, and wiring `--features qt` into `.deb` packaging remain pending.
4. **Thread safety:** Tokio runs backend work asynchronously; never block the Qt GUI thread.

## Consequences

- Resolves PRD §23 #1 and SRS §3.3 open GUI decision.
- Switching GUI frameworks later requires a new ADR while keeping `ld-domain` and `ld-app-service` contracts intact.
