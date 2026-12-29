# Root Privilege Boundary Fixes Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Fix the seven highest-blast-radius root privilege boundary findings from the 2026-12-29 repository audit (`#1`–`#6`, `#12`): D-Bus DoS/prompt-bombing limits, process-group timeout termination, `/etc/ld.so.conf` privilege escalation, cross-transaction rollback replay, permanent journal bricking, 60s token expiry during 120s operations, and blocking FIFO/`--root` symlink reads.

**Architecture:** Apply surgical fixes directly inside the owning crates (`ld-operation-registry`, `ld-collectors`, `ld-backup`, `ld-platform`, `ld-agent`) and `packaging/dbus/org.linuxdoctor.Agent1.conf` without changing D-Bus method signatures, Polkit action IDs, `OperationSpec` fields, or `ld-domain`. Reuse the already-locked `rustix` crate (`fs` and `process` features) so all code stays strictly `#![forbid(unsafe_code)]`.

**Tech Stack:** Rust 2024 (`1.89+`), `tokio`, `zbus`, `rustix`, `serde_json`, `cargo test` / `cargo clippy`, D-Bus policy XML.

**Spec:** Targeted security/reliability hardening slice from the 2026-12-29 `/ponytail-audit` (findings 1–6, 12), aligned with `ADR-002` (privileged agent boundary), `ADR-003` (typed operation registry), `ADR-011` (D-Bus contract), and `Linux-Doctor-TDD.md` §8.2.

## Global Constraints

- Target **Ubuntu and Debian only** (`x86_64`, `systemd`, APT/dpkg).
- Rust workspace lints (`Cargo.toml`): `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::pedantic = "warn"`.
- `ld-domain` isolation (`ADR-008` / `ADR-009`): do not touch `ld-domain` or add new external crates (reuse `rustix` already in `Cargo.lock`).
- Do **not** break `OperationSpec` struct literals (no new fields on `OperationSpec`), Polkit action IDs, or non-sudo desktop users authenticating via Polkit `auth_admin`.
- Do **not** regress `/etc/os-release` symlink support on Ubuntu/Debian (typically symlinked to `../usr/lib/os-release`).
- Canonical checks: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo test --workspace --all-targets`.
- Keep changes minimal and commit per task; update only `[Unreleased]` in `CHANGELOG.md` and the affected contract lines in `Linux-Doctor-TDD.md` / `Linux-Doctor-PRD.md` once at the end (per `AGENTS.md`).

## Review Focus

1. **Legitimate `/etc/os-release` symlink + FIFO rejection:** `read_bounded_file("/etc/os-release", ...)` must still succeed on Ubuntu/Debian when `/etc/os-release -> ../usr/lib/os-release`, while `read_bounded_file` on a FIFO must return `InvalidArgument` immediately without blocking, and `read_bounded_file_under_root` must reject any symlink resolving outside `canonical_root`.
2. **Non-sudo Polkit user access vs local-user DoS:** Tightening `AgentDbusInterface` must still let a single legitimate caller run `AuthorizePlan`, `GetAgentInfo`, `ExecuteOperation`, `RollbackOperation`, and `CancelTransaction` concurrently, while 16 concurrent `AuthorizePlan` calls from a single/unprivileged sender must never starve `GetAgentInfo` or `RollbackOperation`.
3. **Compaction preserves crash-recovery state:** Journal compaction must never drop any transaction whose latest per-step state is `"executing"` or `"needs_recovery"`, must never lose caller `owner_sender` bindings for active transactions, and must handle a torn final line after power loss without discarding valid earlier entries.
4. **Dynamic token TTL ceiling and rollback headroom:** A plan containing `boot.initramfs.rebuild` (120s) must receive a token TTL greater than 120s plus rollback buffer, while a huge plan of many slow ops must be capped at `MAX_TOKEN_TTL` (600s) and `with_operations` callers without an `OperationRegistry` still receive at least `TOKEN_TTL` (60s).
5. **Process-group timeout cleanup with grandchildren:** When a timed-out command spawns a background child (e.g., `sh -c 'sleep 30 & wait'`) inheriting stdout/stderr, killing the process group must terminate the grandchild and return `OperationTimeout` / `ProbeStatus::TimedOut` promptly without hanging on reader pipes.

---

## File Structure

- Modify: `crates/ld-operation-registry/src/lib.rs` — bind `FileRestoreConfigBackupOp::rollback` to `ctx.transaction_id` (Task 1); remove `LdSoConf` from `EditableConfigId` (Task 2); spawn in own process group and kill group on timeout in `run_direct_blocking` (Task 4).
- Modify: `crates/ld-operation-registry/Cargo.toml` — add `rustix = { workspace = true, features = ["process"] }` (Task 4).
- Modify: `crates/ld-collectors/src/system_files.rs` — reject non-system and world-writable paths/includes in `validate_ld_so_conf` (Task 2).
- Modify: `crates/ld-collectors/Cargo.toml` — add `rustix = { workspace = true, features = ["process"] }` (Task 4).
- Modify: `crates/ld-collectors/src/probe.rs` — spawn in own process group and kill group on timeout, bounding reader wait after timeout (Task 4).
- Modify: `crates/ld-backup/src/lib.rs` — add `OFlags::NONBLOCK` before `fstat` in `open_regular_file_segments_with_stat` and `existing_file_stat_reject_symlink` (Task 3).
- Modify: `crates/ld-platform/Cargo.toml` — add `rustix = { workspace = true, features = ["fs"] }` (Task 3).
- Modify: `crates/ld-platform/src/lib.rs` — add `OFlags::NONBLOCK` + `RegularFile` check to `read_bounded_file`, and add `read_bounded_file_under_root` with canonical-root symlink containment (Task 3).
- Modify: `crates/ld-agent/src/lib.rs` — plan-scoped dynamic token TTL (Task 5); per-sender and dedicated `AuthorizePlan` concurrency limits (Task 6); journal compaction and torn-last-line quarantine (Task 7).
- Modify: `packaging/dbus/org.linuxdoctor.Agent1.conf` — explicit `send_type="method_call"` tightening and comment documenting runtime per-sender/Polkit controls (Task 6).
- Tests:
  - `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs` (Tasks 1, 2, 4)
  - `crates/ld-collectors/tests/system_files_tests.rs` (Task 2)
  - `crates/ld-collectors/tests/probe_runner_tests.rs` (Task 4)
  - `crates/ld-backup/tests/phase4_backup_tests.rs` (Task 3)
  - `crates/ld-platform/tests/discovery_tests.rs` (Task 3)
  - `crates/ld-agent/tests/registry_and_polkit_tests.rs` (Task 5)
  - `crates/ld-agent/tests/agent_tests.rs` (Tasks 6, 7)
  - `crates/ld-agent/tests/dbus_wire_tests.rs` (Task 6)
- Docs: `CHANGELOG.md`, `Linux-Doctor-TDD.md`, `Linux-Doctor-PRD.md` (Task 8).

Tasks 1, 2, 3, and 4 touch disjoint crates and can run in any order; Tasks 5, 6, and 7 all edit `crates/ld-agent/src/lib.rs` so execute them sequentially in order (5 → 6 → 7).

---

### Task 1: Bind `FileRestoreConfigBackupOp::rollback` to `ctx.transaction_id` (Finding #4)

**Files:**
- Modify: `crates/ld-operation-registry/src/lib.rs` (`FileRestoreConfigBackupOp::rollback`, lines ~1596–1607)
- Test: `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs`

**Interfaces:**
- Consumes: `BackupArtifact::transaction_id: RepairTransactionId`, `OperationContext::transaction_id: RepairTransactionId`, `op_error(ErrorCode::BackupFailed, &str)`.
- Produces: unchanged `RepairOperation::rollback` signature; now rejects cross-transaction `pre_restore_backup_id`.

- [ ] **Step 1: Write the failing test**

In `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs`, add test `file_restore_config_backup_rollback_rejects_cross_transaction_backup`:
- Create a backup for `resolved_conf` under transaction `tx_a`, then invoke `file.restore_config_backup`'s `rollback(&json!({ "pre_restore_backup_id": backup_a.id, "config_id": "resolved_conf" }), &ctx_tx_b)` where `ctx_tx_b.transaction_id != tx_a`.
- Assert `Err(err)` with `err.code == ErrorCode::BackupFailed` and `err.message.contains("transaction")`, and assert the target file bytes remain unchanged.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p ld-operation-registry --test phase4_mutating_ops_tests file_restore_config_backup_rollback_rejects_cross_transaction_backup`
Expected: FAIL (rollback succeeds instead of returning `ErrorCode::BackupFailed`).

- [ ] **Step 3: Add transaction ID check in `FileRestoreConfigBackupOp::rollback`**

In `crates/ld-operation-registry/src/lib.rs` right before the `pre_restore.resource_id != parsed.config_id.as_str()` check, mirror `restore_pre_edit_backup` (`phase4_ops.rs`):
```rust
if pre_restore.transaction_id != ctx.transaction_id {
    return Err(op_error(
        ErrorCode::BackupFailed,
        "Pre-restore backup does not belong to this transaction.",
    ));
}
```

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p ld-operation-registry --test phase4_mutating_ops_tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ld-operation-registry/src/lib.rs crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs
git commit -m "Bind FileRestoreConfigBackupOp rollback to transaction_id"
```

---

### Task 2: Remove `LdSoConf` from `EditableConfigId` and harden `validate_ld_so_conf` (Finding #3)

**Files:**
- Modify: `crates/ld-operation-registry/src/lib.rs` (`EditableConfigId`, lines ~503–531)
- Modify: `crates/ld-collectors/src/system_files.rs` (`validate_ld_so_conf`, lines ~781–827)
- Test: `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs` (update `ld_so_conf` case at line ~363 and add rejection test)
- Test: `crates/ld-collectors/tests/system_files_tests.rs`

**Interfaces:**
- Consumes: `AllowlistedConfigId::LdSoConf` (retained for read-only diff preview and `file.backup_config` / `file.restore_config_backup`).
- Produces:
  - `EditableConfigId` variants: `Hosts`, `NsswitchConf`, `ResolvedConf` only (JSON `"ld_so_conf"` now fails deserialization in `file.apply_config_edit`).
  - `pub fn validate_ld_so_conf(content: &str) -> Vec<String>` rejects non-system library directories and include patterns outside trusted prefixes (`ALLOWED_LD_SO_LIB_PREFIXES = ["/lib", "/lib64", "/usr/lib", "/usr/lib64", "/usr/local/lib", "/usr/local/lib64"]`, `ALLOWED_LD_SO_INCLUDE_PREFIXES = ["/etc/ld.so.conf.d/", "/usr/lib/ld.so.conf.d/"]`), rejecting `/tmp`, `/var/tmp`, `/dev/shm`, `/home`, and unprefixed paths. Note: match path segments cleanly (e.g., `/usr/lib` matches `/usr/lib` and `/usr/lib/x86_64-linux-gnu`, not `/usr/libevil`).

- [ ] **Step 1: Write the failing tests**

In `crates/ld-collectors/tests/system_files_tests.rs`:
- Add `validate_ld_so_conf_rejects_untrusted_and_world_writable_paths`:
  - Assert empty issues for `"/usr/local/lib\n"`, `"/usr/lib/x86_64-linux-gnu\n"`, `"include /etc/ld.so.conf.d/*.conf\n"`.
  - Assert non-empty issues for `"/tmp/evil\n"`, `"/var/tmp/lib\n"`, `"/home/user/lib\n"`, `"/usr/libevil\n"`, `"include /tmp/*.conf\n"`, `"include /etc/ld.so.conf.d-evil/*.conf\n"`.

In `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs`:
- Remove `ld_so_conf` from the positive edit cases list (~line 363) while keeping `AllowlistedConfigId::LdSoConf` assertions (~line 218–224).
- Add `file_apply_config_edit_rejects_ld_so_conf` asserting `validate_arguments` and `preflight` reject `config_id: "ld_so_conf"` (fails strict enum deserialization with `ErrorCode::InvalidArgument` / `allowed: false`).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p ld-collectors --test system_files_tests validate_ld_so_conf_rejects_untrusted_and_world_writable_paths && cargo test -p ld-operation-registry --test phase4_mutating_ops_tests file_apply_config_edit_rejects_ld_so_conf`
Expected: FAIL (`validate_ld_so_conf` returns empty vec for `/tmp/evil`; `ld_so_conf` is accepted by `EditableConfigId`).

- [ ] **Step 3: Implement `EditableConfigId` restriction and `validate_ld_so_conf` prefix allowlist**

- In `crates/ld-operation-registry/src/lib.rs`: remove `LdSoConf` from `EditableConfigId` and its `match` arm in `to_allowlisted`, and update its doc comment to list `ld_so_conf` alongside `fstab`, `resolv.conf`, and `wireplumber_conf` as excluded from `file.apply_config_edit`.
- In `crates/ld-collectors/src/system_files.rs`: add a small helper `has_path_prefix(path: &str, prefix: &str) -> bool` checking exact match or `path.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('/'))` (for directory prefixes without trailing `/`), enforce `ALLOWED_LD_SO_LIB_PREFIXES` on library directory lines and `ALLOWED_LD_SO_INCLUDE_PREFIXES` (plain `starts_with` since they end with `/`) on `include` patterns in `validate_ld_so_conf`.
- Check existing test at `system_files_tests.rs:835` (`"/etc/ld.so.conf.d/foo..bar.conf\n"`): note that test passed a `.conf` directory path without `include`; update only if needed so legitimate `include /etc/ld.so.conf.d/foo..bar.conf` is verified while keeping the `..` traversal assertion intact.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p ld-collectors --test system_files_tests && cargo test -p ld-operation-registry --test phase4_mutating_ops_tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ld-operation-registry/src/lib.rs crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs crates/ld-collectors/src/system_files.rs crates/ld-collectors/tests/system_files_tests.rs
git commit -m "Exclude ld_so_conf from EditableConfigId and restrict ld.so.conf paths"
```

---

### Task 3: Open files with `O_NONBLOCK` and enforce `--root` containment (Finding #12)

**Files:**
- Modify: `crates/ld-backup/src/lib.rs` (`open_regular_file_segments_with_stat` line ~664, `existing_file_stat_reject_symlink` line ~756)
- Modify: `crates/ld-platform/Cargo.toml` (add `rustix = { workspace = true, features = ["fs"] }`)
- Modify: `crates/ld-platform/src/lib.rs` (`read_bounded_file` line ~64, add `read_bounded_file_under_root`)
- Test: `crates/ld-backup/tests/phase4_backup_tests.rs`
- Test: `crates/ld-platform/tests/discovery_tests.rs`

**Interfaces:**
- Consumes: `rustix::fs::{openat, fstat, OFlags, Mode, FileType, CWD}` (safe Rust wrappers, zero `unsafe`).
- Produces:
  - `ld_backup`: non-blocking `openat` before `FileType::RegularFile` check in both helpers.
  - `ld_platform::read_bounded_file(path: &Path, max_bytes: usize) -> Result<String, AppError>`: opens with `OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC`, checks `FileType::RegularFile` via `fstat` before reading (preserving Debian/Ubuntu `/etc/os-release` symlink support).
  - `pub fn read_bounded_file_under_root(root: &Path, rel_path: &Path, max_bytes: usize) -> Result<String, AppError>`: rejects absolute paths or `..` components, canonicalizes `root` and target, verifies `canonical_target.starts_with(&canonical_root)`, then delegates to `read_bounded_file`.

- [ ] **Step 1: Write the failing tests**

Use `std::process::Command::new("mkfifo")` (or `rustix::fs::mknod`/`mkfifo` if needed, zero `unsafe`!) to create FIFOs in temp dirs (skip cleanly only if platform lacks `mkfifo`).
- In `crates/ld-backup/tests/phase4_backup_tests.rs`:
  - Add `read_safe_file_and_restore_reject_fifo_without_blocking`: run `BackupStore::read_safe_file` and `restore_backup` against a FIFO inside a thread/timeout (e.g., 2s); assert it returns `Err` (`ErrorCode::BackupFailed`) promptly with `"not a regular file"`.
- In `crates/ld-platform/tests/discovery_tests.rs`:
  - Add `read_bounded_file_rejects_fifo_without_blocking`: run `read_bounded_file` on a FIFO inside a 2s timeout; assert `Err(err)` with `err.code == ErrorCode::InvalidArgument`.
  - Add `read_bounded_file_allows_in_root_symlink_and_rejects_escape`: create `root/usr/lib/os-release`, symlink `root/etc/os-release -> ../usr/lib/os-release` (succeeds via `read_bounded_file_under_root`), and symlink `root/etc/escape -> <outside_file>` (returns `Err` with `ErrorCode::PermissionDenied`).

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p ld-backup --test phase4_backup_tests read_safe_file_and_restore_reject_fifo_without_blocking`
Expected: hangs / times out before fix (run with `timeout 5 cargo test ...`).

- [ ] **Step 3: Implement `OFlags::NONBLOCK` and `read_bounded_file_under_root`**

- In `crates/ld-backup/src/lib.rs`: add `| OFlags::NONBLOCK` to `openat` flags in `open_regular_file_segments_with_stat` and `existing_file_stat_reject_symlink`.
- In `crates/ld-platform/Cargo.toml`: add `rustix = { workspace = true, features = ["fs"] }`.
- In `crates/ld-platform/src/lib.rs`:
  - In `read_bounded_file`, open via `rustix::fs::openat(CWD, path, OFlags::RDONLY | OFlags::NONBLOCK | OFlags::CLOEXEC, Mode::empty())`, call `fstat(&fd)`, reject non-`FileType::RegularFile` with `ErrorCode::InvalidArgument`, then convert `File::from(fd)` and read bounded bytes as before.
  - Add `pub fn read_bounded_file_under_root(root: &Path, rel_path: &Path, max_bytes: usize) -> Result<String, AppError>` that validates `rel_path` has no root/prefix/`ParentDir`, canonicalizes `root` and `root.join(rel_path)`, returns `ErrorCode::PermissionDenied` if `!canonical_target.starts_with(&canonical_root)`, then calls `read_bounded_file(&canonical_target, max_bytes)`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `timeout 30 cargo test -p ld-backup --test phase4_backup_tests && timeout 30 cargo test -p ld-platform --test discovery_tests`
Expected: PASS quickly (under a few seconds).

- [ ] **Step 5: Commit**

```bash
git add crates/ld-backup/src/lib.rs crates/ld-backup/tests/phase4_backup_tests.rs crates/ld-platform/Cargo.toml crates/ld-platform/src/lib.rs crates/ld-platform/tests/discovery_tests.rs
git commit -m "Open files with O_NONBLOCK and enforce root containment in ld-platform"
```

---

### Task 4: Kill entire process group on timeout in `ld-operation-registry` and `ld-collectors` (Finding #2)

**Files:**
- Modify: `crates/ld-operation-registry/Cargo.toml` (add `rustix = { workspace = true, features = ["process"] }`)
- Modify: `crates/ld-operation-registry/src/lib.rs` (`run_direct_blocking`, lines ~235–290)
- Modify: `crates/ld-collectors/Cargo.toml` (add `rustix = { workspace = true, features = ["process"] }`)
- Modify: `crates/ld-collectors/src/probe.rs` (`run_command_bounded` and `reap_child`, lines ~560–675)
- Test: `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs`
- Test: `crates/ld-collectors/tests/probe_runner_tests.rs`

**Interfaces:**
- Consumes: `std::os::unix::process::CommandExt::process_group(0)` (safe std API) and `rustix::process::{kill_process_group, Pid, Signal}` (safe `rustix` API; zero `unsafe`).
- Produces: shared timeout behavior: on timeout or wait error, send `Signal::KILL` to the child's process group (falling back to `child.kill()` if `Pid::from_raw` returns `None`), call `child.wait()`, and bound waiting on reader threads so a detached grandchild can never block rollback or leak blocking workers.

- [ ] **Step 1: Write the failing tests**

- In `crates/ld-collectors/tests/probe_runner_tests.rs`:
  - Add `timed_out_probe_kills_grandchild_holding_stdout`: run `run_command_bounded("/bin/sh", &["-c".into(), format!("sleep 30 & echo $! > {}; wait", pid_file.display())], Duration::from_millis(200), 4096)`. Assert returns `ProbeStatus::TimedOut` in `< 2s`, and verify the grandchild PID written to `pid_file` is no longer alive (via `kill -0` / `/proc/<pid>` absent after brief reap window).
- In `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs`:
  - Add `direct_host_executor_timeout_kills_grandchild_process_group`: run `DirectHostExecutor::run("/bin/sh", ...)` with the same grandchild-writing-pidfile script and `200ms` timeout (using `/bin/sh` only via direct test helper calling the internal runner or a `pub(crate)` test). Verify `ErrorCode::OperationTimeout` returns in `< 2s` and grandchild PID is gone.

- [ ] **Step 2: Run tests to verify they fail**

Run: `timeout 10 cargo test -p ld-collectors --test probe_runner_tests timed_out_probe_kills_grandchild_holding_stdout`
Expected: hangs until killed by `timeout 10` (or grandchild remains alive).

- [ ] **Step 3: Implement process-group spawn and kill on timeout**

- In both `crates/ld-operation-registry/Cargo.toml` and `crates/ld-collectors/Cargo.toml`, add `rustix = { workspace = true, features = ["process"] }`.
- In `crates/ld-operation-registry/src/lib.rs` (`run_direct_blocking`):
  - Add `.process_group(0)` on `Command::new(program)` (via `use std::os::unix::process::CommandExt;`).
  - Extract `fn kill_child_process_group(child: &mut Child)` calling `rustix::process::kill_process_group(pid, Signal::KILL)` (converting `child.id()` via `i32::try_from` and `Pid::from_raw`), then `let _ = child.kill(); let _ = child.wait();`. Call it on both timeout and `try_wait` error arms.
- In `crates/ld-collectors/src/probe.rs`:
  - Add `.process_group(0)` on `Command::new(program)` in `run_command_bounded`.
  - Update `reap_child(child: &mut Child)` to call `kill_process_group(pid, Signal::KILL)` before `child.kill()` and `child.wait()`.
  - When `wait_result` is `WaitOutcome::TimedOut`, wait for reader handles with a bounded `recv_timeout(Duration::from_millis(200))` channel (matching `run_direct_blocking`) instead of unbounded `thread.join()`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `timeout 30 cargo test -p ld-collectors --test probe_runner_tests && timeout 30 cargo test -p ld-operation-registry --test phase4_mutating_ops_tests`
Expected: PASS quickly with zero orphaned `sleep 30` processes.

- [ ] **Step 5: Commit**

```bash
git add Cargo.lock crates/ld-operation-registry/Cargo.toml crates/ld-operation-registry/src/lib.rs crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs crates/ld-collectors/Cargo.toml crates/ld-collectors/src/probe.rs crates/ld-collectors/tests/probe_runner_tests.rs
git commit -m "Kill full process group on command and probe timeouts"
```

---

### Task 5: Compute plan-scoped `CapabilityToken` TTL from registered timeouts (Finding #6)

**Files:**
- Modify: `crates/ld-agent/src/lib.rs` (`TOKEN_TTL`, `authorize_plan` lines ~430–442, add `compute_plan_token_ttl`)
- Test: `crates/ld-agent/tests/registry_and_polkit_tests.rs`

**Interfaces:**
- Consumes: `self.op_registry: Option<Arc<OperationRegistry>>` and `OperationMetadata::timeout_seconds: u32`.
- Produces: `fn compute_plan_token_ttl(&self, op_counts: &HashMap<String, usize>) -> Duration`:
  - Keeps `const TOKEN_TTL: Duration = Duration::from_secs(60);` as the floor.
  - Adds `const TOKEN_ROLLBACK_BUFFER: Duration = Duration::from_secs(60);` and `const MAX_TOKEN_TTL: Duration = Duration::from_secs(600);`.
  - When `self.op_registry` is `Some`, sums `timeout_seconds * count` across `op_counts` (saturating), adds `TOKEN_ROLLBACK_BUFFER`, clamps to `[TOKEN_TTL, MAX_TOKEN_TTL]`. (Example: `[file.apply_fstab_edit (30s), boot.initramfs.rebuild (120s)]` → `210s`.)
  - When `self.op_registry` is `None`, returns `TOKEN_TTL` (`60s`).

- [ ] **Step 1: Write the failing test**

In `crates/ld-agent/tests/registry_and_polkit_tests.rs`:
- Add `authorize_plan_scales_token_ttl_for_long_operations`:
  - Construct `AgentCore::with_registry(...)` with the live `OperationRegistry`.
  - Call `authorize_plan` with `["file.apply_fstab_edit", "boot.initramfs.rebuild"]`.
  - Assert `resp.expires_at_ms - before_ms >= 200_000` (expected `210_000ms` ± clock slack) and `<= 605_000`.
  - Also authorize `["file.backup_config"]` and assert `expires_at_ms - before_ms` is at least `60_000` and `<= 120_000`.

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p ld-agent --test registry_and_polkit_tests authorize_plan_scales_token_ttl_for_long_operations`
Expected: FAIL (`expires_at_ms - before_ms` is ~60,000ms, less than 200,000ms).

- [ ] **Step 3: Implement `compute_plan_token_ttl` in `crates/ld-agent/src/lib.rs`**

Add `TOKEN_ROLLBACK_BUFFER` and `MAX_TOKEN_TTL` next to `TOKEN_TTL`, add `fn compute_plan_token_ttl(&self, op_counts: &HashMap<String, usize>) -> Duration`, and use `let token_ttl = self.compute_plan_token_ttl(&op_counts);` in `authorize_plan` for both `expires_at` (`Instant`) and `expires_at_ms`.

- [ ] **Step 4: Run test to verify it passes**

Run: `cargo test -p ld-agent --test registry_and_polkit_tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ld-agent/src/lib.rs crates/ld-agent/tests/registry_and_polkit_tests.rs
git commit -m "Scale capability token TTL to cover plan operation timeouts and rollback"
```

---

### Task 6: Per-sender D-Bus concurrency limits and `AuthorizePlan` isolation (Finding #1)

**Files:**
- Modify: `crates/ld-agent/src/lib.rs` (`AgentDbusInterface`, lines ~39, ~816–825, ~1057–1260)
- Modify: `packaging/dbus/org.linuxdoctor.Agent1.conf`
- Test: `crates/ld-agent/tests/agent_tests.rs` (unit test for `RequestLimiter`)
- Test: `crates/ld-agent/tests/dbus_wire_tests.rs` (wire test with blocking `Authorizer`)

**Interfaces:**
- Consumes: `header_sender(&header)` and `ErrorCode::RateLimited`.
- Produces: internal `RequestLimiter` held by `AgentDbusInterface`:
  - `MAX_CONCURRENT_REQUESTS = 16` (total non-auth lane).
  - `MAX_CONCURRENT_AUTHORIZATIONS = 4` (separate semaphore so `AuthorizePlan` can never exhaust the general request pool).
  - `MAX_IN_FLIGHT_PER_SENDER = 2` (general per-sender cap) and `MAX_IN_FLIGHT_AUTH_PER_SENDER = 1` (at most 1 active `AuthorizePlan` prompt flow per caller sender).
  - RAII `PermitGuard` decrements the caller's counter in `Drop` even if a future is cancelled.

- [ ] **Step 1: Write the failing test**

In `crates/ld-agent/tests/dbus_wire_tests.rs` (using the existing private `dbus-daemon` harness):
- Add `authorize_plan_cannot_starve_get_agent_info_or_spam_same_sender`:
  - Wire a mock `Authorizer` that blocks on a `tokio::sync::Notify`.
  - Send 1 `AuthorizePlan` from client A (blocks in Polkit).
  - Immediately send a second `AuthorizePlan` from client A → assert `ErrorCode::RateLimited`.
  - Immediately call `GetAgentInfo` from client A and client B → assert both succeed immediately (not blocked or rate-limited).
  - Notify the mock authorizer so the first `AuthorizePlan` completes, then confirm client A can call `AuthorizePlan` again (guard dropped cleanly).

- [ ] **Step 2: Run test to verify it fails**

Run: `cargo test -p ld-agent --test dbus_wire_tests authorize_plan_cannot_starve_get_agent_info_or_spam_same_sender`
Expected: FAIL (second `AuthorizePlan` enters Polkit instead of returning `RateLimited`).

- [ ] **Step 3: Implement `RequestLimiter` in `crates/ld-agent/src/lib.rs` and tighten `org.linuxdoctor.Agent1.conf`**

- In `crates/ld-agent/src/lib.rs`: replace the bare `concurrency: Arc<Semaphore>` in `AgentDbusInterface` with `limiter: Arc<RequestLimiter>` exposing `try_acquire(&self, sender: &str) -> Option<PermitGuard>` and `try_acquire_auth(&self, sender: &str) -> Option<PermitGuard>`. Empty sender strings (non-header calls like `get_agent_info` / `get_system_snapshot` / `check_operation`) acquire from the general semaphore only (or read `#[zbus(header)]` on `check_operation` too so one sender can't spam preflight).
- In `packaging/dbus/org.linuxdoctor.Agent1.conf`: add explicit `send_type="method_call"` on the `<allow>` rules for `org.linuxdoctor.Agent1` and `org.freedesktop.DBus.Introspectable`, and add a short comment explaining why `<policy context="default">` is kept (so non-sudo desktop users can authenticate via Polkit `auth_admin`) and that per-sender concurrency limits live in `AgentDbusInterface`.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p ld-agent --test dbus_wire_tests && cargo test -p ld-agent --test agent_tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ld-agent/src/lib.rs packaging/dbus/org.linuxdoctor.Agent1.conf crates/ld-agent/tests/dbus_wire_tests.rs
git commit -m "Isolate AuthorizePlan pool and add per-sender D-Bus rate limits"
```

---

### Task 7: Compact completed agent journal entries and quarantine torn tail line (Finding #5)

**Files:**
- Modify: `crates/ld-agent/src/lib.rs` (`MAX_JOURNAL_ENTRIES`, `MAX_JOURNAL_BYTES`, `with_operations`, `load_journal`, `append_journal`, lines ~43–47, ~200–235, ~1005–1025, ~1485–1555)
- Test: `crates/ld-agent/tests/agent_tests.rs`

**Interfaces:**
- Consumes: `JournalEntry`, `ensure_private_journal`, `verify_regular_file_fd`, `MAX_JOURNAL_ENTRIES = 10_000`, `MAX_JOURNAL_BYTES = 16 * 1024 * 1024`.
- Produces:
  - `const JOURNAL_COMPACT_THRESHOLD_ENTRIES: usize = 2_000;` and `const JOURNAL_RETAIN_TERMINAL_ENTRIES: usize = 500;`.
  - `fn compact_journal_entries(entries: &[JournalEntry], retain_terminal: usize) -> Vec<JournalEntry>`:
    - Identifies every `transaction_id` that has any step whose **latest** state is `"executing"` or `"needs_recovery"` — keeps **all** entries for those transactions (preserving `owner_sender` and step history).
    - Keeps the most recent `retain_terminal` entries from completed transactions.
  - `fn rewrite_journal_atomic(path: &Path, entries: &[JournalEntry]) -> Result<(), AppError>`: writes to a sibling `.tmp-<uuid>` with `create_new(true)`, mode `0o600`, `O_NOFOLLOW`, `sync_data()`, `fs::rename`, then fsyncs parent directory.
  - In `load_journal`: if the **very last** non-empty line fails JSON parsing, quarantine it by logging an audit event (returned via a `torn_tail_quarantined: bool` flag) and rewriting the valid prefix via `rewrite_journal_atomic`, instead of permanently refusing to start. Any malformed line **before** the final line still fails closed with `DatabaseUnavailable`.
  - In `append_journal`: after pushing, when `guard.journal.len() >= JOURNAL_COMPACT_THRESHOLD_ENTRIES`, compact and atomically rewrite the journal (updating `guard.journal`). Also compact on startup in `with_operations` when `journal.len() >= JOURNAL_COMPACT_THRESHOLD_ENTRIES`.

- [ ] **Step 1: Write the failing tests**

In `crates/ld-agent/tests/agent_tests.rs`:
- Add `journal_compacts_completed_transactions_and_keeps_active_recovery`:
  - Write `2_100` completed journal entries plus 1 unfinished `"executing"` transaction (`tx_active`) to a temp journal file.
  - Call `AgentCore::with_operations(...)`.
  - Assert startup succeeds, the on-disk journal now has `<= JOURNAL_RETAIN_TERMINAL_ENTRIES + 10` lines (much less than 2,100), and `tx_active` is still present with state `"needs_recovery"` and its original `owner_sender`.
- Add `journal_quarantines_torn_final_line_but_rejects_mid_file_corruption`:
  - Append a valid `"succeeded"` entry followed by a truncated JSON tail `{"transaction_id":"cut` (no closing brace) → assert `AgentCore::with_operations` succeeds, emits an audit event `"journal.torn_tail_quarantined"`, and rewrites the file without the torn line.
  - Write a malformed JSON line followed by another valid entry → assert `AgentCore::with_operations` fails closed with `ErrorCode::DatabaseUnavailable`.

- [ ] **Step 2: Run tests to verify they fail**

Run: `cargo test -p ld-agent --test agent_tests journal_`
Expected: FAIL (startup fails on torn tail; journal never compacts).

- [ ] **Step 3: Implement journal compaction and torn-tail quarantine**

Implement `compact_journal_entries`, `rewrite_journal_atomic`, the `torn_tail_quarantined` return flag in `load_journal`, startup compaction in `with_operations`, and threshold compaction in `append_journal`. Preserve `0600` mode, `O_NOFOLLOW`, and `sync_data()` / dir `sync_all()` guarantees.

- [ ] **Step 4: Run tests to verify they pass**

Run: `cargo test -p ld-agent --test agent_tests`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add crates/ld-agent/src/lib.rs crates/ld-agent/tests/agent_tests.rs
git commit -m "Compact completed agent journal entries and quarantine torn tail lines"
```

---

### Task 8: Full verification and proportional documentation update

**Files:**
- Modify: `CHANGELOG.md` (add concise `[Unreleased]` entries summarizing Tasks 1–7)
- Modify: `Linux-Doctor-TDD.md` (update line ~1741 noting `ld_so_conf` removed from `EditableConfigId` and line ~1744 noting dynamic token TTL floor/ceiling)
- Modify: `Linux-Doctor-PRD.md` (update lines ~265 and ~648 matching the same two contract changes)

- [ ] **Step 1: Update affected docs**

- Add one concise bullet per behavioral change under `[Unreleased]` in `CHANGELOG.md` (no private paths or real credentials).
- Update only the affected contract phrases in `Linux-Doctor-TDD.md` and `Linux-Doctor-PRD.md` (`EditableConfigId` excludes `ld_so_conf`; `TOKEN_TTL` floor `60s` scaling up to `MAX_TOKEN_TTL = 600s`; journal compaction).

- [ ] **Step 2: Run canonical verification suite**

Run:
```bash
cargo fmt --all -- --check && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test --workspace --all-targets
```
Expected: exit 0, zero warnings, zero failed tests. (If Qt 6 dev packages are installed, also note Qt check status separately; none of Tasks 1–7 touch `apps/desktop/`.)

- [ ] **Step 3: Inspect `git status` and commit doc updates**

```bash
git status -s && git diff --stat
git add CHANGELOG.md Linux-Doctor-TDD.md Linux-Doctor-PRD.md
git commit -m "Document root privilege boundary hardening fixes"
```

Note in the final completion summary that live Ubuntu/Debian QEMU/KVM VM Polkit suites (`tests/vm/run_polkit_vm_tests.sh`, `tests/vm/run_phase4_mutators_vm_tests.sh`) should be re-run before release since `ld-agent`, `ld-operation-registry`, and `org.linuxdoctor.Agent1.conf` changed.
