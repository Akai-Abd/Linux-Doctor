# ADR-003: Typed Allowlisted Operation Registry

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** SAD `ADR-003`

## Decision

The privileged agent exposes **only compiled, statically registered operation IDs** with strict typed argument schemas. It MUST NOT expose `RunCommand`, `ExecuteShell`, `shell.run`, `command.execute`, `write_arbitrary_file`, `delete_path`, or any equivalent generic execution method.

Every registered operation MUST declare:
- Static operation ID and semantic version
- Typed argument deserialization schema (rejecting unknown enum variants)
- Polkit action ID and `RepairRisk` level
- Preconditions and immediate pre-execution revalidation
- Idempotency class (`idempotent`, `deduplicated`, or `non_idempotent`)
- Timeout, safe cancellation boundary, verification handler, and rollback handler or explicit `rollback_supported = false`
- Audit classification and security review checklist sign-off (SAD §12.3)

## Consequences

- AI output, GUI state, and remote/community content cannot produce arbitrary root execution.
- Adding a new privileged operation requires reviewed Rust code and an agent release.
