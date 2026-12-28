# Production Repair Path: Ed25519 Verification, Ownership-Preserving Backups, Polkit Agent Wiring, and Disposable VM Verification

**Date:** 2026-12-28  
**Status:** Approved by user (2026-12-28; builder check resolved)  
**Scope:** `ld-playbooks`, `ld-knowledge`, `ld-backup`, `ld-operation-registry`, `ld-repair`, `ld-agent`, `ld-agent-client`, `apps/privileged-agent`, `ld-app-service`, `packaging/systemd/`, `tests/vm/`, plus canonical doc updates (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`).

## 1. Intent and Why

Linux Doctor currently has a complete, tested design for safe repairs (Tasks 1–9 merged on `main`, `129/129` tests passing across `41` targets), but the live production repair path is intentionally blocked at four gates:

1. Playbook and remote knowledge signature verification defaults to `DenyAllSignatureVerifier` because no Ed25519 crate is locked yet.
2. `ld-backup::restore_backup` preserves file mode bits but not `uid`/`gid` ownership, which is unsafe for root-owned system configuration files.
3. `apps/privileged-agent` runs with `DenyAllAuthorizer` and zero registered operation handlers inside `AgentCore::{execute_operation, verify_operation, rollback_operation}`.
4. `ld-app-service` returns `ErrorCode::CapabilityUnavailable` for repair execution instead of calling `ld-repair` over `DbusAgentClient`.

This work replaces those four placeholders with production implementations **without weakening any fail-closed security guard**, and verifies the real D-Bus + `polkitd` + `systemd` + ownership-preserving backup/restore/rollback/restart flow inside a disposable QEMU/KVM Ubuntu LTS virtual machine (leaving the host untouched).

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
- Add audited pure-Rust Ed25519 signature verification (`ed25519-dalek`) to both `ld-playbooks` (hex signatures/keys) and `ld-knowledge` (base64 signatures/raw key bytes), while keeping empty trust stores strictly fail-closed.
- Preserve `uid`/`gid` ownership (in addition to mode bits) in `ld-backup::restore_backup` safely under `unsafe_code = "forbid"` using `rustix::fs::fchown`.
- Implement a real `PolkitAuthorizer` in `ld-agent` using existing `zbus 6.9` over the system D-Bus (`org.freedesktop.PolicyKit1.Authority.CheckAuthorization`) against the bus-daemon-verified `bus_sender`.
- Wire the **4 offline privileged operations** from `ld-operation-registry` (`file.backup_config`, `file.restore_config_backup`, `systemd.system_service.restart`, `network.dns.flush_cache`, fixed-binary `DirectHostExecutor`, zero shell) into `AgentCore::{check_operation, execute_operation, verify_operation, rollback_operation}` and `apps/privileged-agent`, keeping the root agent strictly network-isolated (`RestrictAddressFamilies=AF_UNIX`). *(User decision #1: Option A.)*
- Dispatch the **2 user-session operations** (`systemd.user_service.inspect`, `systemd.user_service.restart`) unprivileged in the logged-in user's session via `ld-app-service` / `ld-repair` — never inside the root agent. *(User decision #2: Option A.)*
- Keep `package.apt.refresh_metadata` and `package.dnf.refresh_metadata` compiled in `ld-operation-registry` (with unit tests) but **excluded from `privileged-agent`'s registered allowlist** until a separate network-scoped package helper is designed. *(User decision #1: Option A.)*
- Fix `AgentCore` protocol wiring needed for real multi-step repairs and verification: make `verify_operation` async, forward `arguments`, enforce `owner_sender == bus_sender`, validate UUID `transaction_id`/`step_id` on live registry handlers, delegate pre-mutation backups for privileged configs to the agent via `file.backup_config`, require capability tokens on every agent execution using a multiset (`HashMap<String, usize>`) to support repeated `operation_id`s without enabling replay, and use realistic per-method timeouts.
- Preserve existing synchronous `AppService::submit_repair_approval(&self, plan: &RepairPlan, ...)` API and add async `AppService::execute_playbook_repair(...)` wired to `ld-repair` + `DbusAgentClient` (lazy system-bus connection so offline read-only startup never fails).
- Narrowly relax `packaging/systemd/linux-doctor-agent.service` only to the minimum capabilities (`CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE`) and parent-dir `ReadWritePaths=` required for atomic temp-file rename (`EROFS` prevention) on allowlisted config paths (retaining `NoNewPrivileges`, `ProtectHome`, `PrivateDevices`, `RestrictAddressFamilies=AF_UNIX`, `MemoryDenyWriteExecute`, etc.).
- Execute real end-to-end verification in a disposable QEMU/KVM Ubuntu LTS VM (with real `dbus-daemon`, `polkitd`, and `systemd`) and capture evidence for allow/deny, ownership preservation, rollback, and crash-restart `NeedsRecovery`.

### Non-Goals
- No live TLS HTTP transport for `ld-knowledge` (remains `OfflineTransport` default in this task).
- No native Qt 6/QML linking or `cxx-qt` bridge work (Qt 6 dev headers are absent on this host).
- No new operations beyond the 8 canonical TDD §8.2 operations; `Critical` risk remains disabled by default (`allow_critical_specialist_workflow = false`). `package.apt.refresh_metadata` and `package.dnf.refresh_metadata` stay compiled in `ld-operation-registry` but are not exposed through the network-isolated root agent in this milestone.
- No shipping of real production release private keys in the repo (tests generate ephemeral keypairs at runtime; empty trust store fails closed).
- No modification of existing SQLite migrations `0001`–`0003`.

### Anti-Goals (Unacceptable Outcomes)
- Any weakening of fail-closed behavior (e.g., accepting unsigned/empty-trust-store playbooks, falling back to allow on Polkit D-Bus errors, or silently skipping failed `fchown`).
- Any shell execution, arbitrary path writes, or bypassing `O_NOFOLLOW` dirfd safety.
- Any `unsafe` code in workspace crates (`unsafe_code = "forbid"` remains enforced).
- Running mutating privileged tests directly on the developer's host OS instead of the disposable VM.
- Making Linux Doctor itself require internet access at runtime (internet is used strictly once during dev to download `ed25519-dalek` and the disposable Ubuntu cloud image).

## 3. Constraints

- Rust workspace edition `2024`, pinned toolchain `1.95.0`, MSRV `1.89`, `unsafe_code = "forbid"`, `clippy -D warnings`.
- Preserve `ld-domain` runtime dependency isolation (`['serde', 'serde_json', 'uuid']`).
- Preserve `ld-app-service` boundary: no `ld-agent`, `ld-operation-registry`, or `zbus` internals leaked in public DTOs.
- Host has `qemu-system-x86_64`, `virsh`, `/dev/kvm`, `docker`, `dbus-daemon`, and `pkcheck`, but **no `polkitd`** installed locally.
- Follow `AGENTS.md` mandatory same-task documentation updates (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`).

## 4. Approaches Considered

| Decision | Options Considered | Selected & Why |
| :--- | :--- | :--- |
| **Ed25519 library** | (a) `ed25519-dalek` (pure Rust, small, standard); (b) `ring` (C/asm, requires cross-CC for `aarch64`); (c) `aws-lc-rs` (heavy C/CMake build) | **`ed25519-dalek`** — pure Rust, zero C/asm toolchain needed for `x86_64`/`aarch64` CI matrix, standard RustCrypto crate aligned with existing `sha2 0.10`. |
| **Polkit integration** | (a) Direct D-Bus call to `org.freedesktop.PolicyKit1.Authority` via existing `zbus 6.9`; (b) shelling out to `pkcheck`; (c) C bindings to `libpolkit-gobject` | **Direct D-Bus via `zbus 6.9`** — zero new dependencies, no subprocess spawning, clean async Rust using bus-daemon-verified `bus_sender`. |
| **Real-Polkit VM testing** | (a) Disposable QEMU/KVM Ubuntu LTS cloud image + cloud-init; (b) Docker container with systemd+polkitd; (c) unchecked script only | **Disposable QEMU/KVM Ubuntu LTS VM** (user-confirmed) — `/dev/kvm` is available on host, matches TDD §12.1, and provides genuine kernel/systemd/D-Bus/`polkitd` isolation without touching host files. |
| **Agent network & package ops** | (a) Keep `privileged-agent` strictly `AF_UNIX` offline, defer `apt`/`dnf` refresh from live agent allowlist; (b) Grant `AF_INET`/`AF_INET6` and package-cache write paths to root agent | **Option A — offline root agent** (user-approved) — preserves `ADR-002`/`TDD §10 #1` zero-network root boundary. |
| **User service ops (`PipeWire`/`PulseAudio`)** | (a) Run `systemd.user_service.*` unprivileged inside the logged-in user's session; (b) Resolve caller UID in root agent and relax `ProtectHome`/`ProtectProc` | **Option A — unprivileged user session** (user-approved) — least privilege, matches Linux user-manager semantics, avoids weakening root sandbox. |

## 5. Detailed Design

### 5.1 Ed25519 Signature Verification (`ld-playbooks` & `ld-knowledge`)
- Add `ed25519-dalek = { version = "2", default-features = false, features = ["std"] }` (note: verify exact latest patched `2.x` in crates.io and confirm `signature` / `ed25519` compatibility when locking). Avoid pulling `rand_core` into production crates (`signing` / test key generation only in `[dev-dependencies]`, or `ed25519-dalek`'s `SigningKey::from_bytes` with deterministic test seeds).
- **`ld-playbooks`**:
  - Add `Ed25519SignatureVerifier` implementing `SignatureVerifier`.
  - Enforce `key.algorithm == "ed25519"`, validate `public_key_hex` is exactly 64 lowercase hex chars (32 bytes), validate `signature_hex` is exactly 128 lowercase hex chars (64 bytes), and call `VerifyingKey::verify_strict(canonical_payload, &sig)` (rejects malleable signatures).
  - Keep `DenyAllSignatureVerifier` available and unchanged for explicit deny/test scenarios; callers with an empty `TrustStore` still fail closed with `ErrorCode::PlaybookInvalid`.
  - Remove reliance on `TestOnlyMockSignatureVerifier` in production paths; keep `test-verifier` feature only if existing tests require it, and add real Ed25519 positive/negative/tampered/malleable/wrong-key/expired/revoked tests.
- **`ld-knowledge`**:
  - Add `Ed25519SignatureVerifier` implementing `crate::trust::SignatureVerifier`.
  - Implement a small, strict RFC 4648 standard base64 decoder inside `ld-knowledge` (rejecting non-canonical padding, whitespace, invalid chars, and wrong decoded length — must be exactly 64 bytes) so we avoid adding an extra crate dependency. *(Builder call; use `base64` crate only if strictly cleaner.)*
  - Verify `signed_digest_hex` bytes (strictly decoded 32-byte digest or UTF-8 hex bytes — **builder decision:** verify over the raw UTF-8 bytes of lowercase 64-char `signed_digest_hex` to match `ld-knowledge`'s existing `SignatureVerifier::verify(key, signed_digest_hex, sig)` contract consistently, documenting the exact signed message format in doc comments).
  - Validate `key.public_key_bytes.len() == 32`, `key.algorithm == "ed25519"`, and call `VerifyingKey::verify_strict`.
  - Add real Ed25519 tests covering valid envelope, tampered YAML, tampered `deprecation`/`risk`/metadata, wrong key, revoked key, expired key, and malformed base64.

### 5.2 Ownership-Preserving Backup & Restore (`ld-backup`)
- Record optional `original_uid: Option<u32>` and `original_gid: Option<u32>` in `BackupArtifact` with `#[serde(default)]` (backward-compatible with existing `.meta.json` artifacts; existing checksum/size/mode invariants unchanged).
- In `create_backup`, read `fstat` on the source regular file (already opened with `O_NOFOLLOW`) to populate `original_uid` and `original_gid` (plus optional `original_mode: Option<u32>` if absent? Keep existing mode lookup on restore, and fall back to `original_mode` when target file does not yet exist — small clean addition with `#[serde(default)]`).
- In `restore_backup`:
  - Read existing target file metadata via `existing_file_stat_reject_symlink(&parent_fd, leaf)` (rejects symlinks and non-regular files).
  - Desired ownership: existing target `(st_uid, st_gid)` when target exists, otherwise `(artifact.original_uid, artifact.original_gid)` if both are recorded.
  - Inside `atomic_write_file_nofollow`, after `fchmod` and before `fsync`+`renameat`, apply `rustix::fs::fchown(&file, target_uid.map(Uid::from_raw), target_gid.map(Gid::from_raw))` **only when** target differs from current effective uid/gid (or unconditionally when `desired` is `Some` and running as root / differs from current file stat) — specifically:
    - Always check resulting `(stat.st_uid, stat.st_gid)` after `fchown`: if `fchown` fails with `EPERM`/`EACCES` or any error, unlink the temp file and return `ErrorCode::BackupFailed` (never silently drop ownership!).
    - Wait: for unprivileged tests running as the same non-root user, `existing_stat` already equals the temp file's `(uid, gid)`, so skipping a no-op `fchown` or calling `fchown` with the same `(uid, gid)` succeeds cleanly! Skipping only when `temp_stat.st_uid == uid && temp_stat.st_gid == gid` avoids spurious errors while guaranteeing exact ownership preservation.
  - Keep `BackupStore` dirfd-safe and `0700`/`0600` inside the backup store directory itself.
  - Unit tests verify: (a) metadata records `original_uid`/`original_gid`/`original_mode`, (b) backward-compatible decoding of old `.meta.json` without those fields, (c) symlink target still rejected, (d) VM test running as root verifies restoring a file owned by a non-root user/group (e.g., `1001:1001`, mode `0640`) preserves exact `uid`, `gid`, and `mode`.

### 5.3 Polkit Authorizer, Cross-Process Backup, Timeout Budgets & Live Registry (`ld-agent`, `ld-repair`, `ld-agent-client`, `apps/privileged-agent`)
- **Dependency wiring:** Add `ld-operation-registry` and `ld-backup` as dependencies of `ld-agent` (verify acyclic: `ld-operation-registry` does not depend on `ld-agent`).
- **Operation split (user decisions #1 & #2 — Option A & Option A):**
  - **Root `privileged-agent` allowlist (4 offline ops):** `file.backup_config`, `file.restore_config_backup`, `systemd.system_service.restart`, `network.dns.flush_cache`.
  - **Unprivileged user-session dispatch (`ld-app-service` / `ld-repair` local executor, 2 ops):** `systemd.user_service.inspect`, `systemd.user_service.restart` (never sent to root agent).
  - **Compiled in `ld-operation-registry` only (deferred from live root agent, 2 ops):** `package.apt.refresh_metadata`, `package.dnf.refresh_metadata` (require network sockets + package-cache write dirs; intentionally excluded while root agent stays `AF_UNIX`-only).
- **`PolkitAuthorizer` (`crates/ld-agent/src/polkit.rs`):**
  - Calls `org.freedesktop.PolicyKit1.Authority` at `/org/freedesktop/PolicyKit1/Authority` on the system bus using a shared `zbus::Connection`.
  - Subject: `("system-bus-name", HashMap::from([("name", Value::from(bus_sender))]))` — strictly the bus-daemon-verified sender string, never client-supplied PID/UID.
  - `action_id`: explicit `spec.polkit_action_id` from the compiled `OperationSpec` registry.
  - `details`: empty map (no untrusted caller strings).
  - `flags`: configurable (`1` = `AllowUserInteraction` for interactive desktop use; `0` = non-interactive for headless/automated deny checks so `auth_admin` never hangs). Only `is_authorized == true` maps to `AuthorizationDecision::Authorized`; `is_challenge`, `false`, timeout, or D-Bus error fails closed to `AuthorizationDecision::Denied`.
- **Realistic per-method timeouts *(resolved builder-check call)*:**
  - Quick/read-only D-Bus calls (`GetAgentInfo`, `GetSystemSnapshot`, `CheckOperation`, `GetOperationStatus`, `CancelTransaction`, `GetAuditEvents`): `10s`.
  - Interactive `AuthorizePlan` / `PolkitAuthorizer::CheckAuthorization`: `120s` (configurable for non-interactive mode).
  - `ExecuteOperation` / `VerifyOperation` / `RollbackOperation`: `max(op_timeout_seconds + 10s, 30s)`, capped at `150s`, preventing premature `OperationTimeout` while the agent completes legitimate work.
- **Cross-process `BackupStore` delegation *(resolved builder-check call)*:**
  - When `ld-repair` runs against an injected in-process `BackupStore` (unit/fault-injection tests), existing local backup creation keeps working.
  - When `ld-repair` runs against the privileged agent (production mode, no local privileged `BackupStore`), `backup: required` steps delegate pre-mutation backup creation to the agent's `file.backup_config` operation over D-Bus, and record the returned `backup_id`, SHA-256 checksum, and size in SQLite `backup_records`. Unprivileged `AppService` never accesses `/var/lib/linux-doctor/backups` or root-only `/etc/*` configs directly.
- **`AgentCore` operation execution wiring:**
  - Add `AgentCore::with_registry(journal_path, authorizer, registry: Arc<OperationRegistry>, backup_store: Option<Arc<BackupStore>>, config_root: Option<PathBuf>)` (building `OperationSpec` entries automatically from `OperationRegistry::list_metadata()` for the 4 root-agent ops so operation IDs, Polkit action IDs, risk, and `requires_backup` share one source of truth).
  - Keep `AgentCore::new` (zero ops) and `AgentCore::with_operations` intact so existing foundation tests remain unchanged.
  - **Capability tokens — multiset + always required *(resolved builder-check call)*:**
    - `ld-repair` **always** calls `authorize_plan` before calling `execute_operation` on the privileged agent (including `Informational` ops such as `file.backup_config`, which read root-only configs under `org.linuxdoctor.agent.storage-recovery`). `AgentCore::execute_operation` never exempts any operation from token verification.
    - Replace `operation_ids: HashSet<String>` inside `CapabilityToken` with `remaining_exec_counts: HashMap<String, usize>` (initialized by counting occurrences in `req.operation_ids`) and `allowed_rollback_counts: HashMap<String, usize>`. Each `execute_operation` decrements its op count by 1 (allowing a multi-step plan with two `file.backup_config` steps to execute both approved backups while strictly rejecting any replay beyond the authorized count). `rollback_operation` decrements its rollback count by 1.
    - Keep burning/rejecting invalid or mismatched tokens immediately so existing mismatch/replay tests stay strict and green.
  - **Strict UUID IDs & `verify_operation` sender ownership *(resolved builder-check call)*:**
    - Live registry execution/verification/rollback handlers parse `transaction_id` and `step_id` strictly as UUIDs (`RepairTransactionId`/`RepairStepId`), returning `InvalidArgument` on malformed non-UUID strings (preserving `BackupStore` transaction binding). Existing zero-op foundation tests using synthetic IDs stay unaffected.
    - Change `AgentCore::verify_operation` to `async fn verify_operation(&self, bus_sender: &str, req: &VerifyOperationRequest) -> Result<bool, AppError>` and update `AgentDbusInterface` to forward `req.payload`. Enforce `owner_sender == bus_sender` against recorded journal entries for that `transaction_id` (rejecting cross-user or unexecuted transaction probes with `PermissionDenied`/`NotFound`). Return `Err(CapabilityUnavailable)` when `!meta.supports_verification` (matching Task 7's honesty contract).
  - **`execute_operation` flow:**
    1. Validate sender, op ID, UUID `transaction_id`/`step_id`, consume one op slot from capability token.
    2. Look up operation in `OperationRegistry`; call `validate_arguments(&req.arguments)`.
    3. Append durable `JournalEntry { state: "executing", owner_sender: bus_sender, ... }` **before** invoking `op.execute(...)`.
    4. Call `op.execute(&req.arguments, &ctx)` (with `backup_store`, `config_root`, `transaction_id`, `step_id`, `correlation_id`).
    5. Append terminal `JournalEntry` (`"succeeded"` or `"failed"`), push audit event (never logging secrets/raw stderr/tokens), return `ExecuteOperationResponse` with redacted `summary`, `changed_resources`, and `rollback_handle`.
  - **`rollback_operation`:**
    - Validate sender, op ID, UUID `transaction_id`/`step_id`, consume rollback slot from capability token, journal `"executing"`/`"rolled_back"`/`"failed"`, invoke `op.rollback(&req.rollback_handle, &ctx)`.
- **`apps/privileged-agent/src/main.rs`:**
  - Connect to the system D-Bus first (share connection with `PolkitAuthorizer`).
  - Construct `BackupStore::open_or_create(Path::new("/var/lib/linux-doctor/backups"))`.
  - Build `OperationRegistry` containing **only the 4 offline root ops** backed by `Arc::new(DirectHostExecutor)` (no `systemd.user_service.*`, no `package.{apt,dnf}.refresh_metadata`).
  - Construct `AgentCore::with_registry(...)` with `config_root = Some(PathBuf::from("/"))` and `PolkitAuthorizer`.
  - Fail closed on startup if backup store permissions are insecure or system bus cannot be acquired.
- **Systemd unit hardening update (`packaging/systemd/linux-doctor-agent.service`):**
  - Keep `NoNewPrivileges=true`, `PrivateTmp=true`, `PrivateDevices=true`, `ProtectHome=true`, `ProtectClock=true`, `ProtectHostname=true`, `ProtectKernelTunables=true`, `ProtectKernelModules=true`, `ProtectKernelLogs=true`, `ProtectControlGroups=true`, `ProtectProc=invisible`, `RestrictAddressFamilies=AF_UNIX`, `MemoryDenyWriteExecute=true`, `RestrictNamespaces=true`, `RestrictRealtime=true`, `RestrictSUIDSGID=true`, `LockPersonality=true`.
  - Update only what the 4 offline root ops require:
    - `CapabilityBoundingSet=CAP_CHOWN CAP_FOWNER CAP_DAC_OVERRIDE` (needed to read protected configs for backup and restore exact `uid`/`gid` ownership).
    - `AmbientCapabilities=` (keep empty; runs as `User=root`).
    - `ReadWritePaths=/var/lib/linux-doctor /etc /etc/systemd /etc/wireplumber` *(parent dirs required because `atomic_write_file_nofollow` creates `.tmp-<uuid>` in the parent dir and renames atomically — individual file mounts cause `EROFS` under `ProtectSystem=strict`; exact write targets remain strictly constrained by `resolve_allowlisted_config_path` in compiled Rust)*. Builder verifies exact parent dir list matches `resolve_allowlisted_config_path`.
    - Note `MemoryMax=64M`, `TasksMax=16`, `LimitNOFILE=256`: verify sufficient for running `systemctl` / `resolvectl` inside the VM; adjust narrowly only if VM testing hits OOM/task limits.

### 5.4 End-to-End `ld-app-service` Repair Wiring *(resolved builder-check call)*
- Wrap `storage` inside `AppService` as `Arc<SqliteStorage>` (no breaking change to existing public constructors or read-only methods).
- **Preserve existing synchronous `AppService::submit_repair_approval(&self, plan: &RepairPlan, ...)`** unchanged so existing callers and tests stay intact.
- Add an explicit **async** method `AppService::execute_playbook_repair(...)` accepting a `&Playbook`, `&PlatformTarget`, `&TrustStore`, and `RepairApprovalInput` (plus optional injected `AgentClient` for testing, defaulting to lazy `DbusAgentClient::connect_system()` so **offline read-only startup never fails when the agent or D-Bus isn't running**).
- Route steps cleanly by execution boundary:
  - `systemd.user_service.{inspect,restart}` run unprivileged in the caller's session via a local `OperationRegistry` (`DirectHostExecutor`, zero root).
  - The 4 offline root ops run via `RepairEngine` + `DbusAgentClient` over `org.linuxdoctor.Agent1` + real Polkit.
  - `package.{apt,dnf}.refresh_metadata` return `ErrorCode::CapabilityUnavailable` honestly with guidance (deferred from live root agent in this milestone).
- Validate playbooks with `ld-playbooks::Ed25519SignatureVerifier` + caller-supplied `TrustStore` (empty by default in production until release signing keys are configured — unsigned/unverified playbooks fail closed with `ErrorCode::PlaybookInvalid`).
- Maintain strict `ld-app-service` boundary: expose **zero** `ld-storage`, `rusqlite`, `ld-agent-protocol`, `zbus`, `ld-agent`, or `ld-operation-registry` types in public DTOs.
- Verify `tests/integration/gui_vertical_slice_tests.rs` passes both in offline read-only mode (no agent) and end-to-end with a fake `AgentClient` + real `Ed25519SignatureVerifier`.

### 5.5 Disposable QEMU/KVM Ubuntu LTS VM Verification (`tests/vm/`)
- Download once (into an untracked scratch/cache path outside git, e.g. `/tmp/linux-doctor-vm/` or `$XDG_CACHE_HOME/linux-doctor-vm/`) an official Ubuntu 24.04 LTS minimal cloud image (`SHA256SUMS` verified before booting!) and create a **disposable copy-on-write qcow2 overlay** per run (`qemu-img create -f qcow2 -b <base> -F qcow2 <overlay>`). Delete the overlay after tests finish.
- Add reproducible runner script `tests/vm/run_polkit_vm_tests.sh` (plus small cloud-init seed ISO / `user-data` + `meta-data` generator using `xorriso`/`genisoimage`/`cloud-localds` — check host tool availability during planning, fallback to Python if needed).
- Inside the VM, boot with `-enable-kvm`, `-nographic`, SSH port-forward on `127.0.0.1` ephemeral port (no inbound exposure, shut down cleanly via SSH `poweroff` or QEMU kill trap):
  1. Copy built `privileged-agent`, `packaging/dbus/org.linuxdoctor.Agent1.{conf,service}`, `packaging/systemd/linux-doctor-agent.service`, `packaging/polkit/org.linuxdoctor.agent.policy`, and an integration test binary compiled for `x86_64-unknown-linux-gnu`.
  2. Install into exact production paths (`/usr/libexec/linux-doctor/privileged-agent`, `/etc/dbus-1/system.d/`, `/usr/share/dbus-1/system-services/`, `/etc/systemd/system/`, `/usr/share/polkit-1/actions/`), reload D-Bus/Polkit/systemd.
  3. **Test matrix (real `dbus-daemon` + real `polkitd` + real `systemd`):**
     - **T1 — Unprivileged Polkit denial:** Non-root test user calls `AuthorizePlan` without Polkit rule → denied with `PermissionDenied`, audit event recorded, zero file/service mutation.
     - **T2 — Polkit-allowed execution + Ed25519 signature:** Temporary VM-only Polkit rule allows test user on `org.linuxdoctor.agent.storage-recovery` / `org.linuxdoctor.agent.service-control`; ephemeral Ed25519-signed playbook passes `Ed25519SignatureVerifier` (tampered playbook rejected); `execute_operation` runs via D-Bus.
     - **T3 — Ownership-preserving backup/restore:** Create an allowlisted config file owned by `1001:1001` with mode `0640` → run `file.backup_config` → verify backup created `0600` in `/var/lib/linux-doctor/backups` → modify config → run `file.restore_config_backup` → verify exact content, `uid=1001`, `gid=1001`, and `mode=0640` restored.
     - **T4 — Verification honesty:** Verify `file.backup_config` returns `true` (`Repaired and verified`); verify an op with `supports_verification = false` returns `CapabilityUnavailable` (never falsely verified).
     - **T5 — Multi-step rollback & replay rejection:** Same token executes two distinct steps once, rejects replaying step 1, and rolls back cleanly on failure.
     - **T6 — Agent restart / `NeedsRecovery`:** Seed an `"executing"` entry in `/var/lib/linux-doctor/agent-journal.jsonl`, restart `linux-doctor-agent.service`, verify entry transitions to `"needs_recovery"` and is never blindly replayed.
     - **T7 — Symlink escape rejection:** Replace target with a symlink → rejected fail-closed before mutation.
  4. Verify `systemctl status linux-doctor-agent.service` sandbox hardening works cleanly with no unexpected denials (and zero network access via `RestrictAddressFamilies=AF_UNIX`).
  5. Collect test summary log, destroy overlay disk, leave zero artifacts on host system paths.

## 6. What's Left to the Builder

- Exact `ed25519-dalek` minor/patch version and `Cargo.lock` resolution (check latest audited `2.x`).
- Exact strict RFC 4648 base64 decoder implementation inside `ld-knowledge` (with boundary unit tests).
- Exact `ReadWritePaths=` list derived directly from `resolve_allowlisted_config_path` in `ld-operation-registry`.
- Exact `cloud-init` seed creation tool (use `cloud-localds` / `genisoimage` / `xorriso` or Python ISO9660 writer depending on what is installed on host).
- Exact `AppService` helper signatures while preserving zero leaked backend types in public DTOs.
- Exact `ld-agent` test updates if any existing `agent_tests.rs` test asserts single-op token behavior on two distinct operations.

## 7. Verification & Acceptance Criteria

- `cargo fmt --all -- --check` — PASS
- `cargo clippy --workspace --all-targets -- -D warnings` — PASS
- `cargo test --workspace --all-targets` — PASS (including new real Ed25519 tests, `ld-backup` ownership tests, `ld-agent` registry/token/async-verify tests, `ld-app-service` end-to-end repair tests)
- `ld-domain` runtime dependency isolation check — PASS (`['serde', 'serde_json', 'uuid']`)
- `tests/vm/run_polkit_vm_tests.sh` — PASS on disposable QEMU/KVM Ubuntu 24.04 LTS VM covering T1–T7
- Canonical docs updated atomically: `README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md` (and `docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md` Task 7–9 checkboxes reconciled accurately).
