# ADR-002: Separate Privileged D-Bus Agent & Activation

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** SAD `ADR-002`, TDD `ADR-004`

## Decision

1. Run the desktop GUI strictly as the logged-in unprivileged user.
2. Isolate all root-privileged mutations in a small standalone daemon (`apps/privileged-agent` / `ld-agent`) exposed on the system D-Bus at bus name `org.linuxdoctor.Agent1`, object path `/org/linuxdoctor/Agent1`, interface `org.linuxdoctor.Agent1`.
3. Use **D-Bus/systemd on-demand activation** rather than an always-running daemon unless a specific reviewed operation requires background state.
4. Authorize mutating calls with Polkit using bus-daemon caller credentials (never caller-supplied usernames or PIDs).
5. Grant the privileged agent zero default network access and apply the systemd hardening baseline documented in SAD §16.2.

## Consequences

- Minimizes trusted computing base (TCB).
- Requires D-Bus policy, Polkit action definitions, protocol versioning, and restart journal recovery.
