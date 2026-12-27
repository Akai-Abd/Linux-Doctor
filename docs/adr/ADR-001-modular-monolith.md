# ADR-001: Modular Monolith Before Microservices

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** SAD `ADR-001`

## Decision

Build the Linux Doctor desktop application as a **modular Rust monolith** with strict crate boundaries enforced by workspace dependency checks, plus one separate privileged agent binary (`apps/privileged-agent`). Do not introduce local microservices or message brokers (use bounded Tokio channels for in-process events).

## Rationale

Lower packaging/operational complexity, simpler local SQLite transactions, easier security auditing, and faster vertical-slice delivery.

## Consequences

- Enforce crate dependency rules in CI (`cargo metadata` architecture test).
- Remote community services (Phase 6) remain an optional separate deployment.
