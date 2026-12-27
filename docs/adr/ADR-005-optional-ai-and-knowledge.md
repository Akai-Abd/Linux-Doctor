# ADR-005: Optional Isolated AI, Telemetry Default Off & Remote Knowledge Governance

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** SAD `ADR-005`, TDD `ADR-006`, TDD `ADR-007`

## Decision

1. **Telemetry:** Disabled by default. Zero silent telemetry or crash uploads; remote uploads require explicit user opt-in, redaction, and preview.
2. **Remote knowledge governance:** All community submissions are untrusted input. Only reviewed, compatible, signed knowledge/playbook entries may be cached as verified; unreviewed or deprecated content is blocked from automated repair. Community ratings alone never establish safety.
3. **AI isolation:** `ld-ai` is optional and MUST NOT depend (directly or transitively) on `ld-agent`, `ld-agent-client`, or `ld-operation-registry`. AI may only explain evidence, summarize redacted logs, search approved knowledge, and propose existing reviewed playbook IDs for local revalidation.
4. **Offline guarantee:** Core diagnostics, history, and locally installed playbooks remain fully functional when remote APIs or AI providers are disabled or unreachable.

## Consequences

- Local rules and playbooks remain first-class citizens.
- CI dependency checks block any Cargo dependency leak from `ld-ai` or `ld-knowledge` into privileged crates.
