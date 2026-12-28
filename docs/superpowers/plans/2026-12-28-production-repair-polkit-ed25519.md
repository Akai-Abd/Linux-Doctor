# Production Repair Path (Ed25519, Ownership-Preserving Backups, Polkit Agent & VM Verification) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire real Ed25519 playbook/knowledge signature verification, `uid`/`gid`-preserving config backups, real D-Bus Polkit authorization with the 4 offline root operations in `privileged-agent`, unprivileged user-session dispatch plus `ld-app-service` end-to-end repair wiring, and execute real end-to-end verification in a disposable QEMU/KVM Ubuntu 24.04 LTS VM.

**Architecture:** Pure-Rust `ed25519-dalek` replaces fail-closed signature stubs in `ld-playbooks` and `ld-knowledge` while keeping empty trust stores fail-closed. `ld-backup` captures and restores exact `uid`/`gid`/`mode` safely via `rustix::fs::fchown`. `ld-agent` adds a `zbus 6.9` `PolkitAuthorizer`, multiset per-operation capability tokens, sender-scoped async `verify_operation`, and executes the 4 offline root ops (`file.backup_config`, `file.restore_config_backup`, `systemd.system_service.restart`, `network.dns.flush_cache`) inside a hardened `AF_UNIX`-only systemd unit. `ld-app-service` dispatches `systemd.user_service.*` unprivileged in the caller's session and routes root ops through `ld-repair` + `DbusAgentClient` (delegating `backup: required` steps to `file.backup_config` over D-Bus).

**Tech Stack:** Stable Rust `1.95.0` (edition `2024`, MSRV `1.89`, `unsafe_code = "forbid"`), `ed25519-dalek` `2.x` (pure Rust, `default-features = false, features = ["std"]`), `rustix 1.1` (`fs`), `zbus 6.9` (`tokio`, `service`), `tokio`, `serde`/`serde_json`, `sha2 0.10`, QEMU/KVM (`qemu-system-x86_64 -enable-kvm`, `qemu-img`, `genisoimage`/`xorriso`), Ubuntu 24.04 LTS cloud image, real `dbus-daemon`, `polkitd`, `systemd`.

**Spec:** [2026-12-28-production-repair-polkit-ed25519-design.md](file:///run/media/akai/NFORCE/Linux-Doctor/docs/superpowers/specs/2026-12-28-production-repair-polkit-ed25519-design.md)

## Global Constraints

- `unsafe_code = "forbid"` and `clippy --workspace --all-targets -- -D warnings` across every workspace crate.
- `ld-domain` runtime dependencies MUST remain exactly `['serde', 'serde_json', 'uuid']`.
- Zero new network requirements at **runtime** for Linux Doctor (internet used once in dev for `ed25519-dalek` and the disposable Ubuntu cloud image).
- Empty `TrustStore` / `ContentTrustStore` MUST fail closed (`ErrorCode::PlaybookInvalid`). Never ship private signing keys in the repo.
- **Operation split (user-approved A & A):**
  - Root `privileged-agent` (`AF_UNIX`-only, zero network): `file.backup_config`, `file.restore_config_backup`, `systemd.system_service.restart`, `network.dns.flush_cache`.
  - Unprivileged user session (`ld-app-service` / `ld-repair`): `systemd.user_service.inspect`, `systemd.user_service.restart`.
  - Deferred from live root agent (remain compiled in `ld-operation-registry`): `package.apt.refresh_metadata`, `package.dnf.refresh_metadata`.
- `ld-app-service` public API MUST NOT expose `ld-storage`, `rusqlite`, `ld-agent-protocol`, `zbus`, `ld-agent`, or `ld-operation-registry` types.
- Preserve existing synchronous `AppService::submit_repair_approval(&self, plan: &RepairPlan, ...)` API and existing SQLite migrations `0001`–`0003` untouched.
- Mandatory `AGENTS.md` same-task updates: `README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md` (and reconcile TDD plan Tasks 7–9 checkboxes in Task 7).
- Never run mutating privileged tests on the developer's host OS — run them strictly inside the disposable QEMU/KVM VM overlay.

## Review Focus

1. **Malleable or non-canonical Ed25519 signatures / base64 padding:** Reject non-canonical base64 padding, embedded whitespace, uppercase hex in `ld-playbooks`, wrong key/sig byte lengths, and malleable signatures via `verify_strict` (pinned in Task 1).
2. **`fchown` failing on restore or backward-compat `.meta.json`:** Old `.meta.json` artifacts lacking `original_uid`/`original_gid`/`original_mode` must still deserialize and restore; when target `uid`/`gid` differs and `fchown` fails, the temp file must be unlinked and `BackupFailed` returned — never silently dropping ownership (pinned in Task 2).
3. **Cross-user `verify_operation` probes & malformed non-UUID `transaction_id`/`step_id`:** Live registry handlers must reject non-UUID IDs with `InvalidArgument` and reject `verify_operation` from any `bus_sender` other than the journaled `owner_sender` with `PermissionDenied`/`NotFound` (pinned in Task 4).
4. **Repeated `operation_id` in one plan vs replay attack:** Two `file.backup_config` steps in one authorized plan must both execute on the plan's single capability token, while a 3rd call (replay) must fail with `AuthorizationExpired` / `PermissionDenied` — and `Informational` ops must still require a token on the root agent (pinned in Task 4 & Task 5).
5. **Polkit challenge/error/timeout fail-closed & non-interactive hang prevention:** `is_challenge = true` (when `is_authorized = false`), D-Bus error, or timeout must return `AuthorizationDecision::Denied`, never hang on a TTY prompt when `flags = 0`, and never grant authorization (pinned in Task 4 & Task 7).

---

## File Structure

- `Cargo.toml`, `Cargo.lock` — add workspace dep `ed25519-dalek` (`2.x`, pure Rust, `default-features = false, features = ["std"]`).
- `crates/ld-playbooks/Cargo.toml`, `crates/ld-playbooks/src/lib.rs`, `crates/ld-playbooks/tests/ed25519_verifier_tests.rs` — `Ed25519SignatureVerifier`.
- `crates/ld-knowledge/Cargo.toml`, `crates/ld-knowledge/src/trust.rs`, `crates/ld-knowledge/tests/ed25519_trust_tests.rs` — strict RFC 4648 base64 decoder + `Ed25519SignatureVerifier`.
- `crates/ld-backup/src/lib.rs`, `crates/ld-backup/tests/ownership_tests.rs` — `original_uid`/`original_gid`/`original_mode` + `rustix::fs::fchown` restore safety.
- `crates/ld-operation-registry/src/lib.rs` — `with_privileged_offline_operations`, `with_user_session_operations`, `list_metadata`.
- `crates/ld-agent-client/src/lib.rs` — per-method timeouts (`10s` quick, `120s` interactive `authorize_plan`, `max(op_timeout + 10s, 30s)` capped at `150s` execute/verify/rollback).
- `crates/ld-agent/Cargo.toml`, `crates/ld-agent/src/polkit.rs` (new), `crates/ld-agent/src/lib.rs`, `crates/ld-agent/tests/registry_and_polkit_tests.rs` (new) — `PolkitAuthorizer`, `AgentCore::with_registry`, multiset capability tokens, async sender-scoped `verify_operation`, strict UUID live handlers.
- `apps/privileged-agent/Cargo.toml`, `apps/privileged-agent/src/main.rs` — wire shared system bus, `PolkitAuthorizer`, `BackupStore`, and 4-op `OperationRegistry`.
- `packaging/systemd/linux-doctor-agent.service` — `CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE` and `ReadWritePaths=/var/lib/linux-doctor /etc /etc/systemd /etc/wireplumber` (keeping `RestrictAddressFamilies=AF_UNIX`).
- `crates/ld-repair/src/lib.rs` — always call `authorize_plan` before remote agent `execute_operation`; delegate `backup: required` to `file.backup_config` over D-Bus when no local `BackupStore` is attached; support local user-session dispatch helper.
- `crates/ld-app-service/Cargo.toml`, `crates/ld-app-service/src/service.rs`, `crates/ld-app-service/src/lib.rs`, `tests/integration/gui_vertical_slice_tests.rs` — `Arc<SqliteStorage>`, preserve sync `submit_repair_approval`, add async `execute_playbook_repair` splitting user-session vs root-agent vs deferred package ops.
- `tests/vm/run_polkit_vm_tests.sh` (new), `tests/vm/polkit_vm_smoke.rs` (or `[[bin]]` / integration test built for VM) — disposable QEMU/KVM Ubuntu 24.04 LTS test harness covering T1–T7.
- `README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, `docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md` — mandatory doc updates & checkbox reconciliation.

---

### Task 1: Real Ed25519 Signature Verifiers (`ld-playbooks` & `ld-knowledge`)

**Files:**
- Modify: `Cargo.toml`, `Cargo.lock`
- Modify: `crates/ld-playbooks/Cargo.toml`, `crates/ld-playbooks/src/lib.rs`
- Modify: `crates/ld-knowledge/Cargo.toml`, `crates/ld-knowledge/src/trust.rs`
- Test: `crates/ld-playbooks/tests/ed25519_verifier_tests.rs` (new)
- Test: `crates/ld-knowledge/tests/ed25519_trust_tests.rs` (new)

**Interfaces:**
- Consumes: `ed25519-dalek` `2.x` (`VerifyingKey`, `Signature`, `SigningKey` in dev/tests).
- Produces:
  - `ld_playbooks::Ed25519SignatureVerifier` implementing `ld_playbooks::SignatureVerifier` (lowercase 64-char hex public key, 128-char lowercase hex signature, `verify_strict`).
  - `ld_knowledge::trust::Ed25519SignatureVerifier` implementing `ld_knowledge::trust::SignatureVerifier` (32-byte raw public key, strict RFC 4648 64-byte base64 signature, `verify_strict` over UTF-8 bytes of `signed_digest_hex`).

- [ ] **Step 1: Add `ed25519-dalek` to workspace `Cargo.toml` and crate manifests**
  Add `ed25519-dalek = { version = "2", default-features = false, features = ["std"] }` under `[workspace.dependencies]` in `Cargo.toml`, and `ed25519-dalek.workspace = true` to `crates/ld-playbooks/Cargo.toml` and `crates/ld-knowledge/Cargo.toml`.

- [ ] **Step 2: Write failing tests for both verifiers**
  - In `crates/ld-playbooks/tests/ed25519_verifier_tests.rs`:
    - `valid_ed25519_playbook_signature_passes_validate_playbook`
    - `rejects_tampered_payload_wrong_key_revoked_expired_empty_trust_store`
    - `rejects_uppercase_hex_wrong_lengths_and_non_ed25519_algorithm`
  - In `crates/ld-knowledge/tests/ed25519_trust_tests.rs`:
    - `valid_ed25519_envelope_passes_verify_playbook_trust`
    - `rejects_tampered_yaml_tampered_risk_tampered_deprecation_and_wrong_key`
    - `rejects_malformed_base64_whitespace_non_canonical_padding_and_wrong_len`
    - `empty_trust_store_fails_closed`

- [ ] **Step 3: Run tests to verify RED**
  Run: `cargo test -p ld-playbooks --test ed25519_verifier_tests -p ld-knowledge --test ed25519_trust_tests`
  Expected: FAIL (`Ed25519SignatureVerifier` not defined).

- [ ] **Step 4: Implement `Ed25519SignatureVerifier` in both crates**
  - In `crates/ld-playbooks/src/lib.rs`: strict lowercase hex decoder (`decode_hex_exact<const N: usize>`), check `key.algorithm == "ed25519"`, validate key via `trust_store.validate_key_for_signature(signature, now)?`, verify with `VerifyingKey::from_bytes(&pk)?.verify_strict(canonical_payload, &sig)`. Keep `DenyAllSignatureVerifier` unchanged.
  - In `crates/ld-knowledge/src/trust.rs`: strict RFC 4648 base64 decoder (`decode_base64_strict` rejecting whitespace, non-alphabet chars, unpadded or non-zero unused pad bits, and wrong decoded length != 64), check `key.algorithm == "ed25519"` and `key.public_key_bytes.len() == 32`, verify with `VerifyingKey::verify_strict(signed_digest_hex.as_bytes(), &sig)`. Document that the signed message is the UTF-8 bytes of `signed_digest_hex`. Keep `DenyAllSignatureVerifier` unchanged.

- [ ] **Step 5: Run tests + clippy to verify GREEN**
  Run: `cargo test -p ld-playbooks -p ld-knowledge && cargo clippy -p ld-playbooks -p ld-knowledge --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 6: Commit**
  `git add Cargo.toml Cargo.lock crates/ld-playbooks crates/ld-knowledge && git commit -m "feat(crypto): add strict Ed25519 verifiers to ld-playbooks and ld-knowledge"`

---

### Task 2: Ownership-Preserving Backup & Restore (`ld-backup`)

**Files:**
- Modify: `crates/ld-backup/src/lib.rs`
- Test: `crates/ld-backup/tests/ownership_tests.rs` (new)

**Interfaces:**
- Consumes: `rustix::fs::{fstat, fchown, Uid, Gid}` (already locked in `Cargo.lock`).
- Produces:
  - `BackupArtifact` with `#[serde(default)] pub original_uid: Option<u32>`, `original_gid: Option<u32>`, `original_mode: Option<u32>`.
  - `BackupStore::restore_backup` preserving target `(st_uid, st_gid, mode)` when target exists, or falling back to `(original_uid, original_gid, original_mode)` when target is absent; failing closed (`ErrorCode::BackupFailed`) with temp-file cleanup if `fchown` fails.

- [ ] **Step 1: Write failing tests in `crates/ld-backup/tests/ownership_tests.rs`**
  - `create_backup_records_original_uid_gid_and_mode`
  - `backward_compat_meta_json_without_ownership_fields_still_verifies_and_restores`
  - `restore_backup_preserves_mode_and_rejects_symlink_target`
  - `restore_backup_returns_error_and_leaves_no_temp_file_when_chown_denied` *(when running non-root, seed a target/artifact with a foreign `uid`/`gid` such as `65534` and assert `restore_backup` returns `ErrorCode::BackupFailed` and no `.tmp-` file remains)*

- [ ] **Step 2: Run tests to verify RED**
  Run: `cargo test -p ld-backup --test ownership_tests`
  Expected: FAIL (missing `original_uid`/`original_gid`/`original_mode` fields).

- [ ] **Step 3: Implement ownership capture and `fchown` restoration in `crates/ld-backup/src/lib.rs`**
  - Capture `(st_uid, st_gid, st_mode & 0o7777)` from `fstat` inside `read_regular_file_segments_with_stat` during `create_backup`.
  - Replace `existing_file_mode_reject_symlink` with `existing_file_stat_reject_symlink` returning `Option<(u32, u32, u32)>` `(uid, gid, mode)`.
  - Pass `desired_owner: Option<(u32, u32)>` into `atomic_write_file_nofollow`; check `fstat(&file)` and call `rustix::fs::fchown(&file, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid)))` whenever current `st_uid != uid || st_gid != gid`, unlinking temp file and returning `backup_error(...)` on any error. Verify final `fstat` matches `(uid, gid, mode)`.
  - Keep backup store files strictly `0600` (`desired_owner = None`).

- [ ] **Step 4: Run tests + clippy to verify GREEN**
  Run: `cargo test -p ld-backup && cargo clippy -p ld-backup --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 5: Commit**
  `git add crates/ld-backup && git commit -m "feat(ld-backup): preserve uid/gid/mode safely via fchown on restore"`

---

### Task 3: Operation Registry Split & Per-Method D-Bus Timeouts (`ld-operation-registry`, `ld-agent-client`)

**Files:**
- Modify: `crates/ld-operation-registry/src/lib.rs`
- Modify: `crates/ld-agent-client/src/lib.rs`

**Interfaces:**
- Produces:
  - `OperationRegistry::with_privileged_offline_operations(executor: Arc<dyn HostExecutor>) -> Self` (registers strictly: `file.backup_config`, `file.restore_config_backup`, `systemd.system_service.restart`, `network.dns.flush_cache`).
  - `OperationRegistry::with_user_session_operations(executor: Arc<dyn HostExecutor>) -> Self` (registers strictly: `systemd.user_service.inspect`, `systemd.user_service.restart`).
  - `OperationRegistry::list_metadata(&self) -> Vec<OperationMetadata>`.
  - `DbusAgentClient::DEFAULT_AUTHORIZE_TIMEOUT_MS: u64 = 120_000` and `DbusAgentClient::execution_timeout_for(op_timeout_seconds: u32) -> Duration` (`max(op_timeout_seconds + 10, 30).min(150)` secs).
  - `DbusAgentClient::with_timeouts(connection: zbus::Connection, read_timeout: Duration, authorize_timeout: Duration, exec_timeout: Duration) -> Self`.

- [ ] **Step 1: Write failing unit tests in both crates**
  - In `crates/ld-operation-registry/src/lib.rs` (`#[cfg(test)]`): assert `with_privileged_offline_operations` contains the exact 4 offline root ops (no `systemd.user_service.*`, no `package.*`); assert `with_user_session_operations` contains the exact 2 user-session ops; assert `list_metadata` returns sorted deterministic metadata.
  - In `crates/ld-agent-client/src/lib.rs` (`#[cfg(test)]`): assert `execution_timeout_for(5) == 30s`, `execution_timeout_for(30) == 40s`, `execution_timeout_for(300) == 150s`, and `DEFAULT_AUTHORIZE_TIMEOUT_MS == 120_000`.

- [ ] **Step 2: Run tests to verify RED**
  Run: `cargo test -p ld-operation-registry -p ld-agent-client`
  Expected: FAIL (missing constructors/helpers).

- [ ] **Step 3: Implement constructors and per-method timeouts**
  Wire `DbusAgentClient` methods: quick/read-only calls use `read_timeout` (`10s`), `authorize_plan` uses `authorize_timeout` (`120s`), and `execute_operation`/`verify_operation`/`rollback_operation` use `exec_timeout` (`max(default_exec, 40s)`, bounded `<= 150s`). Keep `DbusAgentClient::with_timeout(conn, d)` backward-compatible by setting all three to `d`.

- [ ] **Step 4: Run tests + clippy to verify GREEN**
  Run: `cargo test -p ld-operation-registry -p ld-agent-client && cargo clippy -p ld-operation-registry -p ld-agent-client --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 5: Commit**
  `git add crates/ld-operation-registry crates/ld-agent-client && git commit -m "feat(registry,agent-client): split offline/user-session ops and add per-method timeouts"`

---

### Task 4: `PolkitAuthorizer`, Live `AgentCore::with_registry`, `privileged-agent`, and Systemd Sandbox

**Files:**
- Create: `crates/ld-agent/src/polkit.rs`
- Modify: `crates/ld-agent/Cargo.toml`, `crates/ld-agent/src/lib.rs`
- Modify: `apps/privileged-agent/Cargo.toml`, `apps/privileged-agent/src/main.rs`
- Modify: `packaging/systemd/linux-doctor-agent.service`
- Test: `crates/ld-agent/tests/registry_and_polkit_tests.rs` (new)

**Interfaces:**
- Consumes: `OperationRegistry`, `BackupStore`, `zbus::Connection`, `AgentCore` protocol DTOs.
- Produces:
  - `ld_agent::polkit::{PolkitAuthorizer, PolkitFlags}` implementing `Authorizer` (calls `org.freedesktop.PolicyKit1.Authority.CheckAuthorization` on system bus with `("system-bus-name", {"name": bus_sender})`, configurable `flags: u32` `0` non-interactive / `1` `AllowUserInteraction`, timeout `120s` interactive / `10s` non-interactive; fails closed on `is_challenge`, `false`, error, or timeout).
  - `AgentCore::with_registry(journal_path: PathBuf, authorizer: Arc<dyn Authorizer>, registry: Arc<OperationRegistry>, backup_store: Option<Arc<BackupStore>>, config_root: Option<PathBuf>) -> Result<Self, AppError>`.
  - Multiset `CapabilityToken` (`remaining_exec_counts: HashMap<String, usize>`, `allowed_rollback_counts: HashMap<String, usize>`).
  - `pub async fn verify_operation(&self, bus_sender: &str, req: &VerifyOperationRequest) -> Result<bool, AppError>` (forwarding `req.arguments` and enforcing `owner_sender == bus_sender` against journal entries).
  - Hardened `apps/privileged-agent/src/main.rs` registering **only** `OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor))` + `BackupStore::open_or_create("/var/lib/linux-doctor/backups")` + `PolkitAuthorizer` over shared system `zbus::Connection`.
  - Updated `packaging/systemd/linux-doctor-agent.service` with `CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE` and `ReadWritePaths=/var/lib/linux-doctor /etc /etc/systemd /etc/wireplumber` (keeping `RestrictAddressFamilies=AF_UNIX` and all other hardening directives).

- [ ] **Step 1: Write failing tests in `crates/ld-agent/tests/registry_and_polkit_tests.rs`**
  - `executes_two_distinct_file_backup_steps_on_one_token_and_rejects_third_replay`
  - `rejects_non_uuid_transaction_or_step_id_on_live_registry_handler`
  - `verify_operation_enforces_owner_sender_and_honesty_for_unsupported_ops`
  - `executes_backup_modify_restore_roundtrip_and_journals_states`
  - `polkit_authorizer_fails_closed_on_challenge_error_and_false` (using a mock `org.freedesktop.PolicyKit1.Authority` object on a private `dbus-daemon`!)
  - `informational_op_still_requires_capability_token`

- [ ] **Step 2: Run tests to verify RED**
  Run: `cargo test -p ld-agent --test registry_and_polkit_tests`
  Expected: FAIL (`polkit` module / `with_registry` missing).

- [ ] **Step 3: Implement `polkit.rs`, `AgentCore::with_registry`, multiset tokens, async sender-scoped `verify_operation`, `privileged-agent`, and systemd unit**
  - Add `ld-operation-registry.workspace = true` and `ld-backup.workspace = true` to `crates/ld-agent/Cargo.toml` (confirm acyclic).
  - Keep `AgentCore::new` and `AgentCore::with_operations` working unchanged (so existing `agent_tests.rs` and `dbus_wire_tests.rs` stay green).
  - Update `AgentDbusInterface::verify_operation` to call `self.core.verify_operation(&sender, &req.payload).await`.
  - In `execute_operation`: validate sender, op ID, parse UUID `transaction_id`/`step_id`, consume 1 slot from `remaining_exec_counts`, validate args, append durable `"executing"` journal entry with `owner_sender: bus_sender`, call `op.execute`, append `"succeeded"`/`"failed"`, return redacted response.
  - In `rollback_operation`: validate sender, op ID, parse UUID IDs, consume 1 slot from `allowed_rollback_counts`, journal, call `op.rollback`.
  - Wire `apps/privileged-agent/src/main.rs` and update `packaging/systemd/linux-doctor-agent.service`. (Verify `ReadWritePaths` strictly matches every parent dir of `resolve_allowlisted_config_path`: `/etc`, `/etc/systemd`, `/etc/wireplumber` + `/var/lib/linux-doctor`.)

- [ ] **Step 4: Run tests + clippy + systemd verify (if available) to verify GREEN**
  Run: `cargo test -p ld-agent -p privileged-agent && cargo clippy -p ld-agent -p privileged-agent --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 5: Commit**
  `git add crates/ld-agent apps/privileged-agent packaging/systemd/linux-doctor-agent.service && git commit -m "feat(agent): wire PolkitAuthorizer, 4 offline root ops, multiset tokens, and async verify"`

---

### Task 5: Cross-Process Backup Delegation & Token Handling in `ld-repair`

**Files:**
- Modify: `crates/ld-repair/src/lib.rs`
- Modify: `tests/vm/repair_fault_injection_tests.rs` (only if needed for new remote-backup delegation test)

**Interfaces:**
- Consumes: `AgentClient`, `BackupStore` (optional for remote agent mode), `RepairRepository`, `SignatureVerifier` (`Ed25519SignatureVerifier`).
- Produces:
  - `RepairEngine::new_remote(...)` (or `with_optional_backup_store(Option<Arc<BackupStore>>)`) that delegates `backup: required` steps to `file.backup_config` over `AgentClient` and records the returned backup metadata (`backup_id`, `checksum_sha256`, `size_bytes`) in SQLite `backup_records`.
  - `RepairEngine` always calls `agent_client.authorize_plan(...)` before invoking `execute_operation` on the privileged agent (even when `effective_risk == RepairRisk::Informational`), passing the exact multiset of `operation_ids` (including pre-mutation `file.backup_config` ops and repeated op IDs!).
  - Local unprivileged helper or constructor allowing `RepairEngine` to execute `systemd.user_service.*` without contacting the root agent.

- [ ] **Step 1: Write failing tests in `tests/vm/repair_fault_injection_tests.rs`**
  - `informational_backup_step_still_requests_authorize_plan_token`
  - `multi_step_plan_with_two_backup_steps_passes_repeated_op_ids_in_authorize_plan`
  - `remote_backup_delegation_invokes_file_backup_config_over_agent_client_and_records_backup`

- [ ] **Step 2: Run tests to verify RED**
  Run: `cargo test -p ld-repair --test repair_fault_injection_tests`
  Expected: FAIL.

- [ ] **Step 3: Implement remote backup delegation & always-authorize logic in `crates/ld-repair/src/lib.rs`**
  Ensure `file.backup_config` returns `backup_id`, `checksum_sha256`, and `size_bytes` in its `rollback_handle` / summary metadata (check `ld-operation-registry` `BackupConfigOp::execute` first and surface exact structured fields if missing). Ensure existing 23 fault-injection tests continue passing unchanged.

- [ ] **Step 4: Run tests + clippy to verify GREEN**
  Run: `cargo test -p ld-repair --test repair_fault_injection_tests && cargo clippy -p ld-repair --all-targets -- -D warnings`
  Expected: PASS (`26/26`).

- [ ] **Step 5: Commit**
  `git add crates/ld-repair crates/ld-operation-registry tests/vm/repair_fault_injection_tests.rs && git commit -m "feat(ld-repair): delegate remote backups to agent and always authorize agent plans"`

---

### Task 6: End-to-End `ld-app-service` Repair Wiring

**Files:**
- Modify: `crates/ld-app-service/Cargo.toml`
- Modify: `crates/ld-app-service/src/service.rs`, `crates/ld-app-service/src/lib.rs`
- Modify: `tests/integration/gui_vertical_slice_tests.rs`

**Interfaces:**
- Consumes: `ld-repair`, `ld-playbooks` (`Ed25519SignatureVerifier`, `TrustStore`, `Playbook`), `ld-agent-client` (`DbusAgentClient`), `ld-operation-registry` (`with_user_session_operations`).
- Produces:
  - `AppService` internally stores `storage: Arc<SqliteStorage>` (no breaking change to `open`, `open_host`, `open_in_memory`, or sync `submit_repair_approval`).
  - `pub async fn execute_playbook_repair(&self, playbook_yaml: &str, trust_store_keys: &[TrustedKeyDto], approval: RepairApprovalDto) -> AsyncActionState` (pure UI DTOs — zero leaked `ld-storage`, `rusqlite`, `ld-agent-protocol`, `zbus`, `ld-agent`, or `ld-operation-registry` types in public API!).
  - Testable internal/builder hook `with_agent_client` (or `#[doc(hidden)]` / explicit constructor taking a boxed facade) for fake `AgentClient` integration tests without exposing `ld-agent-client` in public DTOs.
  - Operation routing: `systemd.user_service.*` runs unprivileged locally; the 4 offline root ops run via lazy `DbusAgentClient::connect_system()`; `package.{apt,dnf}.refresh_metadata` return `ErrorCode::CapabilityUnavailable` honestly with explanation; empty `trust_store_keys` fails closed with `ErrorCode::PlaybookInvalid`.

- [ ] **Step 1: Write failing integration tests in `tests/integration/gui_vertical_slice_tests.rs`**
  - `execute_playbook_repair_rejects_unsigned_and_empty_trust_store_fail_closed`
  - `execute_playbook_repair_returns_capability_unavailable_for_deferred_package_ops`
  - `execute_playbook_repair_succeeds_end_to_end_with_ed25519_playbook_and_fake_agent`
  - `offline_read_only_startup_succeeds_without_system_dbus_or_agent`
  - `public_api_does_not_leak_backend_crate_types` (keep existing checks passing!)

- [ ] **Step 2: Run tests to verify RED**
  Run: `cargo test -p ld-app-service --test gui_vertical_slice_tests`
  Expected: FAIL.

- [ ] **Step 3: Implement `execute_playbook_repair` and `Arc<SqliteStorage>` inside `ld-app-service`**
  - Preserve sync `submit_repair_approval` behavior untouched.
  - Validate playbooks with `ld_playbooks::Ed25519SignatureVerifier`.
  - Dispatch user-session steps (`systemd.user_service.{inspect,restart}`) locally without D-Bus/root.
  - Lazily connect `DbusAgentClient::connect_system()` only when executing a root-agent step; return safe `SafeUiError` if system D-Bus or agent is unavailable.

- [ ] **Step 4: Run tests + clippy to verify GREEN**
  Run: `cargo test -p ld-app-service --test gui_vertical_slice_tests && cargo clippy -p ld-app-service --all-targets -- -D warnings`
  Expected: PASS.

- [ ] **Step 5: Commit**
  `git add crates/ld-app-service tests/integration/gui_vertical_slice_tests.rs && git commit -m "feat(ld-app-service): wire Ed25519 playbook repair flow with user/root split"`

---

### Task 7: Disposable QEMU/KVM Ubuntu 24.04 LTS VM Verification & Canonical Docs

**Files:**
- Create: `tests/vm/run_polkit_vm_tests.sh` (executable)
- Create: `tests/vm/polkit_vm_client.rs` (or `[[bin]]` helper / test compiled for `x86_64-unknown-linux-gnu`)
- Modify: `README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, `docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md`

**Interfaces:**
- Downloads Ubuntu 24.04 LTS minimal cloud image once into `${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm/` (outside git repo), verifying `SHA256SUMS` before boot.
- Boots disposable qcow2 overlay with `qemu-system-x86_64 -enable-kvm -nographic`, cloud-init seed ISO built with `genisoimage`/`xorriso`, SSH forwarded on `127.0.0.1:<ephemeral>`, cleanup trap killing QEMU and deleting overlay.

- [ ] **Step 1: Write `tests/vm/run_polkit_vm_tests.sh` and VM client test harness covering T1–T7**
  Install into exact production paths inside the VM:
  - `/usr/libexec/linux-doctor/privileged-agent`
  - `/etc/dbus-1/system.d/org.linuxdoctor.Agent1.conf`
  - `/usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service`
  - `/etc/systemd/system/linux-doctor-agent.service`
  - `/usr/share/polkit-1/actions/org.linuxdoctor.agent.policy`
  Verify inside real `dbus-daemon` + `polkitd` + `systemd`:
  - **T1:** Non-root user denied by Polkit (`PermissionDenied`, audit event recorded, zero mutation).
  - **T2:** Temporary VM-only Polkit rule allows test user; ephemeral Ed25519-signed playbook passes (tampered rejected); D-Bus execution succeeds.
  - **T3:** Allowlisted config owned by `1001:1001` mode `0640` → `file.backup_config` (`0600` in `/var/lib/linux-doctor/backups`) → modify → `file.restore_config_backup` → verify exact content, `uid=1001`, `gid=1001`, `mode=0640`.
  - **T4:** `verify_operation` returns `true` for `file.backup_config` and `CapabilityUnavailable` for `network.dns.flush_cache` (`supports_verification = false`); cross-user `verify_operation` returns `PermissionDenied`.
  - **T5:** One token executes two distinct/repeated authorized steps once, rejects replay beyond count, and rolls back cleanly.
  - **T6:** Seed `"executing"` journal entry → restart `linux-doctor-agent.service` → verify transition to `"needs_recovery"` (never replayed).
  - **T7:** Replace allowlisted target with symlink → rejected fail-closed before mutation.
  - Verify `systemctl status linux-doctor-agent.service` sandbox hardening (`RestrictAddressFamilies=AF_UNIX`, zero network denials) passes cleanly.

- [ ] **Step 2: Build release/test binaries and run `tests/vm/run_polkit_vm_tests.sh`**
  Run: `cargo build --locked --package privileged-agent && ./tests/vm/run_polkit_vm_tests.sh`
  Expected: All T1–T7 PASS; overlay deleted; host system untouched. (If any systemd unit limit like `MemoryMax`/`TasksMax` or `ReadWritePaths` fails in the real VM, fix narrowly and re-run until green.)

- [ ] **Step 3: Update canonical documentation atomically**
  - `README.md`: update status note, Phase 3 roadmap row, Ed25519/Polkit/VM verification status, and known limitations (note deferred `apt`/`dnf` ops, empty release trust store until keys provisioned, offline TLS/Qt6 still pending).
  - `Linux-Doctor-PRD.md`: update affected Phase 3 / §14 / §16 / §23 status lines accurately.
  - `CHANGELOG.md` (`[Unreleased]`): record Ed25519 verifier addition, `ld-backup` ownership preservation, `PolkitAuthorizer` + 4-op root agent + user-session split, `ld-app-service` wiring, systemd unit updates, and verified VM test evidence.
  - `docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md`: mark completed Tasks 7–9 checkboxes accurately.

- [ ] **Step 4: Run full workspace verification**
  Run: `cargo fmt --all -- --check && cargo clippy --workspace --all-targets -- -D warnings && cargo test --workspace --all-targets` + `ld-domain` isolation check.
  Expected: PASS (0 failures, 0 warnings).

- [ ] **Step 5: Commit**
  `git add tests/vm README.md Linux-Doctor-PRD.md CHANGELOG.md docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md && git commit -m "test(vm): verify Ed25519, Polkit, ownership restore, and recovery in QEMU/KVM VM"`

---

## Self-Review Checklist

- [x] **Spec coverage:** §5.1 → Task 1; §5.2 → Task 2; §5.3 (`OperationRegistry` split, timeouts, `PolkitAuthorizer`, multiset tokens, UUID/sender-scoped `verify_operation`, cross-process backups, `privileged-agent`, systemd unit) → Tasks 3, 4, 5; §5.4 (`ld-app-service` wiring) → Task 6; §5.5 (QEMU/KVM VM T1–T7) & §7 (docs + full verification) → Task 7.
- [x] **Type/name consistency:** `Ed25519SignatureVerifier`, `with_privileged_offline_operations`, `with_user_session_operations`, `list_metadata`, `PolkitAuthorizer`, `AgentCore::with_registry`, `execute_playbook_repair`, `original_uid`/`original_gid`/`original_mode`, `remaining_exec_counts`/`allowed_rollback_counts` match across all tasks and existing repo symbols.
- [x] **Review Focus:** All 5 uncovered failure modes (malleable/base64, `fchown` fail/compat, cross-user `verify_operation`/UUID, repeated op vs replay + `Informational` token, Polkit fail-closed/hang) have explicit tests pinned to Tasks 1, 2, 4, 5, 7.
- [x] **Honest scope:** `package.{apt,dnf}.refresh_metadata` deferred from live root agent (A), `systemd.user_service.*` unprivileged (A), no live TLS HTTP, no Qt 6 linking, no private keys committed.
