# Architecture Decision Records (ADRs)

This directory is the **single canonical source of truth** for Linux Doctor architecture decisions and cross-spec reconciliation between [PRD](../../Linux-Doctor-PRD.md), [SAD](../../Linux-Doctor-SAD.md), [SRS](../../Linux-Doctor-SRS.md), and [TDD](../../Linux-Doctor-TDD.md).

## Canonical Index

| ID | Title | Status | Supersedes / Reconciles |
| :--- | :--- | :--- | :--- |
| [ADR-001](ADR-001-modular-monolith.md) | Modular Monolith Before Microservices | Accepted | SAD `ADR-001` |
| [ADR-002](ADR-002-privileged-agent-boundary.md) | Separate Privileged D-Bus Agent & Activation | Accepted | SAD `ADR-002`, TDD `ADR-004` |
| [ADR-003](ADR-003-typed-operation-registry.md) | Typed Allowlisted Operation Registry | Accepted | SAD `ADR-003` |
| [ADR-004](ADR-004-local-first-sqlite-wal.md) | Local-First SQLite with WAL Mode | Accepted | SAD `ADR-004`, TDD §1.3/§5, TDD `ADR-008` |
| [ADR-005](ADR-005-optional-ai-and-knowledge.md) | Optional Isolated AI & Reviewed Knowledge | Accepted | SAD `ADR-005`, TDD `ADR-006`, TDD `ADR-007` |
| [ADR-006](ADR-006-gui-framework-qt6-qml.md) | Qt 6/QML Primary GUI Framework & Bridge | Accepted | SAD `ADR-006`, TDD `ADR-002`, PRD §23 #1, SRS §3.3 |
| [ADR-007](ADR-007-declarative-signed-playbooks.md) | Declarative Signed YAML Playbooks & Trust Root | Accepted | SAD `ADR-007`, TDD `ADR-005`, SRS §8.2 vs TDD §8.1 |
| [ADR-008](ADR-008-canonical-workspace-layout.md) | Canonical Rust Workspace & Crate Layout | Accepted | SAD §6 vs TDD §1.4 & Appendix A |
| [ADR-009](ADR-009-canonical-domain-enums-and-timestamps.md) | Canonical Domain Enums, IDs & Timestamps | Accepted | PRD §7.3–7.4, SRS §6.3, SAD §7.2/§11.1, TDD §2 |
| [ADR-010](ADR-010-canonical-sqlite-schema.md) | Canonical Local SQLite Schema & Migrations | Accepted | SRS §6.2 vs TDD §5.2–5.4 |
| [ADR-011](ADR-011-canonical-dbus-and-rest-contracts.md) | Canonical D-Bus & Remote REST API Contracts | Accepted | SRS §5.2/§5.4, SAD §8.2–8.3, TDD §4 & `ADR-003` |
| [ADR-012](ADR-012-licensing-and-governance.md) | MIT License & Open Decisions Status | Accepted | PRD §23 #2/#7, TDD `ADR-001`, SAD §6.3, TDD App. A |

## Prior Numbering Crosswalk

Previously, `Linux-Doctor-SAD.md` §19 (`ADR-001`–`ADR-007`) and `Linux-Doctor-TDD.md` §14 (`ADR-001`–`ADR-008`) reused overlapping IDs. All references in code, plans, and future docs MUST use the canonical IDs above.

| Legacy Reference | Canonical ID |
| :--- | :--- |
| SAD `ADR-001`..`ADR-007` | Canonical `ADR-001`..`ADR-007` |
| TDD `ADR-001` (min distributions) | Canonical `ADR-012` |
| TDD `ADR-002` (GUI bridge) | Canonical `ADR-006` |
| TDD `ADR-003` (D-Bus serialization) | Canonical `ADR-011` |
| TDD `ADR-004` (agent activation) | Canonical `ADR-002` |
| TDD `ADR-005` (playbook signing trust root) | Canonical `ADR-007` |
| TDD `ADR-006` (remote knowledge governance) | Canonical `ADR-005` |
| TDD `ADR-007` (telemetry default off) | Canonical `ADR-005` |
| TDD `ADR-008` (backup location & retention) | Canonical `ADR-004` |
