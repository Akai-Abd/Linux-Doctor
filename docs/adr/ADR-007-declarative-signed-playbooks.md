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

## Addendum (2026-12-29): v1.0 Packaged Trust Store & Offline Signing Tool

- **v1.0 trust-store delivery:** Ship the public key list as a flat JSON array in `playbooks/trusted-keys.json`, staged into the `linux-doctor` `.deb` package at `/usr/share/linux-doctor/trusted-keys.json` (`0644`, `root:root`). `EMBEDDED_TRUSTED_KEYS` in `crates/ld-app-service/src/trust.rs` stays empty (`&[]`) in v1.0.
- **Offline signing tool:** Sign and verify catalogs with the maintainer-only workspace crate `tools/ld-playbook-signer`, reusing `ld-playbooks` canonicalization/verification. `ld-playbook-signer` is never packaged into `.deb`s or release tarballs.
- **Revocation delivery:** Publish upstream revocations stickily by setting `"revoked": true` in `playbooks/trusted-keys.json` (do not package `/usr/share/linux-doctor/revoked-keys.json`), while preserving local administrator revocations in root-owned `0644` `/etc/linux-doctor/revoked-keys.json`.

## Addendum (2026-12-29): Key Aliasing Rejection & Mandatory Article Signatures

- **No duplicate IDs or key aliasing:** Both `ld_playbooks::TrustStore::new` and `ld_knowledge::trust::ContentTrustStore::add_key` reject duplicate `key_id` entries (including previously revoked IDs in `ContentTrustStore`) and duplicate public key material (`public_key_hex` ASCII case-insensitively / `public_key_bytes`) across distinct IDs with `ErrorCode::PlaybookInvalid`. `ld_app_service::service::execute_playbook_repair` validates caller keys via `validate_caller_keys` before building a `TrustStore`.
- **Mandatory knowledge-article signatures:** `ld_knowledge::trust::verify_article_trust` rejects `ReviewStatus::Verified` articles when `signature` is `None`. Signatures must cover `canonical_article_digest` (binding `id`, `title`, `summary`, `content_hash`, `source`, `source_url`, `license`, `review_status`, `updated_at`, `compatibility`, and signature metadata) rather than the body hash alone.
