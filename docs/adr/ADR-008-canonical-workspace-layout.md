# ADR-008: Canonical Rust Workspace & Crate Layout

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** SAD §6 vs TDD §1.4 & Appendix A

## Decision

Adopt a **single unified Cargo workspace** (`edition = "2024"`, `resolver = "2"`, `license = "MIT"`) combining TDD's runnable binary/facade structure with SAD's optional/observability/testing crates:

```text
linux-doctor/
├── Cargo.toml, Cargo.lock, rust-toolchain.toml, rustfmt.toml, clippy.toml
├── crates/
│   ├── ld-domain/             # Core entities, newtype IDs, enums, errors (ZERO OS/GUI/DB/net deps)
│   ├── ld-contracts/          # Shared service traits, event envelopes, JSON schemas
│   ├── ld-config/             # Typed TOML config, defaults, redaction primitives
│   ├── ld-platform/           # OS/distro/kernel/arch/init/device discovery
│   ├── ld-capabilities/       # Capability detection & compatibility matrix
│   ├── ld-collectors/         # Read-only bounded collectors & pkg-manager read adapters
│   ├── ld-diagnostics/        # Scan orchestrator, scheduler, freshness, coverage
│   ├── ld-rules/              # Declarative YAML rule parser, engine & correlation
│   ├── ld-playbooks/          # Signed YAML playbook schema, validator & matcher
│   ├── ld-repair/             # Repair orchestrator, lock manager, durable state machine
│   ├── ld-agent-protocol/     # D-Bus DTOs, request/response envelopes, error mapping
│   ├── ld-agent-client/       # Unprivileged D-Bus client abstraction
│   ├── ld-agent/              # Privileged agent library (minimal deps, no GUI/AI/net)
│   ├── ld-operation-registry/ # Compiled allowlisted RepairOperation implementations
│   ├── ld-backup/             # Backup/snapshot providers, SHA-256 checks, rollback
│   ├── ld-storage/            # SQLite repositories & checksum-verified migrations
│   ├── ld-reporting/          # Redaction pipeline, report preview & bundle export
│   ├── ld-knowledge/          # Local cache & optional HTTPS reviewed knowledge client
│   ├── ld-ai/                 # Optional isolated AI adapter (NO agent dependency)
│   ├── ld-telemetry-local/    # Local-only structured tracing & operational metrics
│   ├── ld-app-service/        # Facade consumed by desktop GUI (view-model boundary)
│   └── ld-test-support/       # Dev-only fixtures & fake traits (never in prod runtime)
├── apps/
│   ├── desktop/               # Qt 6/QML GUI + Rust bridge (depends ONLY on ld-app-service)
│   └── privileged-agent/      # Thin binary entry point for ld-agent
├── migrations/                # Immutable SQLite migrations (0001+)
├── playbooks/{catalog,schemas}/
├── rules/{catalog,schemas}/
├── packaging/{systemd,polkit,dbus,deb,rpm,arch,flatpak}/
├── docs/{adr,api,threat-model,operations,superpowers/plans}/
└── tests/{fixtures,integration,security,recovery,compatibility,vm}/
```

**Scaffold incrementally:** Phase 1 starts with `crates/ld-domain` as the only workspace member and adds each subsequent crate as its vertical-slice task lands (no empty stub crates).

## Consequences

- Resolves `apps/linux-doctor-desktop` vs `apps/desktop`, restores `ld-ai`, `ld-telemetry-local`, and `ld-test-support` from SAD alongside `ld-app-service` and `apps/privileged-agent` from TDD.
- Root specs stay at repository root (`Linux-Doctor-{PRD,SAD,SRS,TDD}.md`) rather than moving into `docs/`.
