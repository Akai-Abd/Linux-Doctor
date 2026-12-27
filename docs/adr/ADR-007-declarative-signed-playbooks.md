# ADR-007: Declarative Signed YAML Playbooks & Trust Root

- **Status:** Accepted
- **Date:** 2026-12-28
- **Reconciles:** SAD `ADR-007`, TDD `ADR-005`, SRS §8.2 (JSON) vs TDD §8.1 (YAML)

## Decision

1. **Authoring format:** **YAML** for human-authored declarative playbooks (`playbooks/catalog/*.yaml`) and diagnostic rules (`rules/catalog/*.yaml`), validated against strict JSON Schema (`playbooks/schemas/`, `rules/schemas/`) and deserialized into typed Rust structs. JSON serialization is used for IPC/REST/cache envelopes.
2. **Canonical step fields:** Use `id`, `version`, `title`, `description`, `platforms` (`distro_ids`, `architectures`, `init_systems`, optional kernel ranges), `risk`, `requires_reboot`, `review_status`, `deprecation`, `evidence_requirements`, `operations` (each with `id`, `operation_id`, `arguments`, `timeout_seconds`, `preconditions`, `backup`, `verify`, `rollback`). No arbitrary shell strings.
3. **Signing trust root:** Verify playbook signatures before caching or execution using an embedded release trust key with explicit key-ID rotation and revocation support. Keep private signing keys strictly offline / isolated from any internet-facing API runtime (SAD §16.4).

## Consequences

- Resolves SRS §8.2 JSON vs TDD §8.1 YAML divergence in favor of YAML authoring + JSON Schema validation.
- Unsigned, expired, deprecated, or unreviewed playbooks cannot execute automatically.
