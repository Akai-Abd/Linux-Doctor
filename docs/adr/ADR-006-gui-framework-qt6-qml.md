# ADR-006: Qt 6/QML Primary GUI Framework & Rust Bridge

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** PRD §23 #1, SRS §3.3 & §15, SAD `ADR-006`, TDD §1.3 & `ADR-002`

## Decision

1. **Primary GUI framework:** **Qt 6 / QML** with a Rust backend bridge. GTK 4 and Tauri are NOT parallel implementation targets.
2. **Facade boundary:** QML and view models depend ONLY on `ld-app-service` and typed presentation DTOs — never directly on SQLite rows, collectors, or D-Bus agent protocol types.
3. **Bridge crate:** Pin one maintained Qt/Rust bridge crate in `Cargo.lock` when scaffolding `apps/desktop` (Phase 7 / vertical slice UI step) after evaluating Wayland, X11, high-DPI, screen-reader accessibility, and distro packaging (`.deb`, `.rpm`, Arch, Flatpak).
4. **Thread safety:** Tokio runs backend work asynchronously; never block the Qt GUI thread.

## Consequences

- Resolves PRD §23 #1 and SRS §3.3 open GUI decision.
- Switching GUI frameworks later requires a new ADR while keeping `ld-domain` and `ld-app-service` contracts intact.
