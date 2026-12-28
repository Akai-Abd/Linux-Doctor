# Phase 4 — Privileged Mutating Recovery Operations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add 3 compiled, allowlisted, reversible Phase 4 privileged mutating operations (`file.apply_config_edit`, `file.apply_fstab_edit`, `boot.initramfs.rebuild`) with strict CAS/distro/syntax/free-space preconditions, size-bounded dirfd-safe backups, async D-Bus preflight validation, and proper client execution timeout wiring.

**Architecture:** Extend `ld-backup` with size-bounded backup/verify/restore/read helpers, `write_safe_file_preserving_stat`, and `available_bytes_on_dir` (via `rustix::fs::fstatvfs`). Expose existing config validators and add `validate_resolved_conf` in `ld-collectors`, adding `"/etc/systemd/resolved.conf"` to `ALLOWLISTED_CONFIG_PATHS`. Reuse `ld-collectors` directly inside `ld-operation-registry`, placing the 3 new operations and host `os-release` reader in a new `crates/ld-operation-registry/src/phase4_ops.rs` module. Wire `AgentCore::check_operation_with_preflight` into the async D-Bus handler and configure `ld-app-service`'s lazy system bus client with the max operation execution timeout.

**Tech Stack:** Rust edition 2024, MSRV 1.89, toolchain 1.95.0, `rustix` 1.1 (`fs`), `tokio`, `async-trait`, `serde`/`serde_json`, `sha2`, `uuid`, `zbus` 6.9. Zero new crates, zero `Cargo.lock` changes, zero SQLite migrations.

**Spec:** `docs/superpowers/specs/2026-12-28-phase-4-mutating-recovery-design.md`

## Global Constraints

- Rust edition `2024`, MSRV `1.89`, `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::all` + `clippy::pedantic` clean (`-D warnings`).
- Zero new external Cargo dependencies (`Cargo.lock` unchanged). Zero new workspace crates. Zero SQLite schema migrations (`migrations/0001..0003` unchanged).
- Existing Polkit action IDs only: `org.linuxdoctor.agent.storage-recovery` and `org.linuxdoctor.agent.boot-repair` (both already `auth_admin` in `packaging/polkit/org.linuxdoctor.agent.policy`).
- No arbitrary root command execution, no `/bin/sh`, no caller-supplied executable paths or flags.
- `MAX_BACKUP_BYTES = 16 MiB` for `/etc` configs; `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB` for initramfs images; `/boot` free-space floor `max(existing_size * 2, 128 MiB)`; `MAX_EDIT_CONTENT_BYTES = 256 KiB`.
- Exclude `/etc/resolv.conf` from `EditableConfigId` and `file.apply_config_edit` (preview-only in `ALLOWLISTED_CONFIG_PATHS`). Never weaken `O_NOFOLLOW` symlink checks.
- Keep `TOKEN_TTL = Duration::from_secs(60)` untouched in `crates/ld-agent/src/lib.rs`.
- Keep sync `AgentCore::check_operation` unchanged for existing direct callers/tests; add `pub async fn check_operation_with_preflight`.
- `file.apply_config_edit::rollback()` restricts `config_id` to `EditableConfigId`; `file.apply_fstab_edit::rollback()` hardcodes `"fstab"`.
- `file.apply_fstab_edit` rejects any proposed `/etc/fstab` lacking an active (non-comment) `/` mount entry.
- `boot.initramfs.rebuild` returns `rollback_handle: None` when no prior initramfs image existed (`had_prior_image == false`), never deletes the only initramfs image, and returns `ErrorCode::CapabilityUnavailable` on Arch (`mkinitcpio`).
- `ALLOWED_BINARIES` adds `"/usr/sbin/update-initramfs"` and `"/usr/bin/dracut"` only.
- `OperationRegistry::with_privileged_offline_operations` expands from 4 to 7 ops; `with_default_operations` expands from 8 to 11 ops.
- Commit after each task on branch `phase-4-mutating-recovery`. Never touch `apps/desktop/qml/` or run destructive commands on host root.

---

### Task 1: Extend `ld-backup` for Phase 4 mutators

**Files:**
- Modify: `crates/ld-backup/src/lib.rs`
- Modify: `crates/ld-backup/tests/ownership_tests.rs` (or create `crates/ld-backup/tests/phase4_backup_tests.rs` — prefer a new focused test file `crates/ld-backup/tests/phase4_backup_tests.rs`)

**Requirements:**
- Keep `pub const MAX_BACKUP_BYTES: usize = 16 * 1024 * 1024;`.
- Add `pub const MAX_INITRAMFS_BACKUP_BYTES: usize = 256 * 1024 * 1024;`.
- Add size-parameterized methods on `BackupStore` (delegating existing `read_safe_file`, `create_backup`, `verify_backup`, `restore_backup` to `MAX_BACKUP_BYTES` so existing callers keep identical behavior):
  - `pub fn read_safe_file_with_limit(source_root: &Path, source_rel_path: &str, max_bytes: usize) -> Result<Vec<u8>, AppError>`
  - `pub fn create_backup_with_limit(&self, source_root: &Path, source_rel_path: &str, resource_id: &str, transaction_id: RepairTransactionId, now: UnixMillis, max_bytes: usize) -> Result<BackupArtifact, AppError>`
  - `pub fn verify_backup_with_limit(&self, artifact: &BackupArtifact, max_bytes: usize) -> Result<Vec<u8>, AppError>`
  - `pub fn restore_backup_with_limit(&self, artifact: &BackupArtifact, target_root: &Path, target_rel_path: &str, max_bytes: usize) -> Result<(), AppError>`
  - Note: `create_backup_with_limit` must call `self.verify_backup_with_limit(&artifact, max_bytes)?`, and `restore_backup_with_limit` must call `self.verify_backup_with_limit(artifact, max_bytes)?`.
- Add `pub fn write_safe_file_preserving_stat(target_root: &Path, target_rel_path: &str, bytes: &[u8], max_bytes: usize) -> Result<(), AppError>`:
  - Reject `bytes.len() > max_bytes`, relative/traversal paths, symlinks at any parent or leaf segment, and non-regular existing targets.
  - Require the existing target file to already exist (`existing_file_stat_reject_symlink` returning `None` fails closed with `ErrorCode::BackupFailed`).
  - Write via `atomic_write_file_nofollow`, preserving the existing `(uid, gid, mode)` and fsyncing file + parent directory.
- Add `pub fn available_bytes_on_dir(dir: &Path) -> Result<u64, AppError>`:
  - Open `dir` safely via `open_abs_dir_nofollow(dir, false, false)`.
  - Call `rustix::fs::fstatvfs(&fd)` (mapping error to `backup_error(...)`).
  - Return `stat.f_bavail.saturating_mul(block_size)` where `block_size = if stat.f_frsize == 0 { stat.f_bsize } else { stat.f_frsize }` (handle integer casts cleanly for clippy pedantic without truncation warnings).
- Allow `b'+'` in `validate_resource_id` so kernel versions like `6.8.0-155+custom` work in `initramfs:<kernel_version>` resource IDs.
- Write focused tests in `crates/ld-backup/tests/phase4_backup_tests.rs` (TDD: run failing test first or verify behavior) covering:
  - `write_safe_file_preserving_stat` preserves mode bits (e.g., `0o640`), updates content atomically, rejects missing target, rejects symlink leaf, rejects symlink parent, rejects non-regular file (directory), and rejects `bytes.len() > max_bytes`.
  - `create_backup_with_limit` / `verify_backup_with_limit` / `restore_backup_with_limit` enforce `max_bytes` (reject oversized input on create, reject verify/restore with smaller limit, succeed when within limit).
  - `available_bytes_on_dir` returns `Ok(bytes > 0)` for a real temp directory and rejects relative paths / symlink dirs.
  - `create_backup` accepts resource ID containing `+` (e.g., `initramfs:6.8.0-155+custom`) and still rejects `..` and `/`.

**Verification:**
- `cargo test -p ld-backup`
- `cargo clippy -p ld-backup --all-targets -- -D warnings`

**Commit:** `feat(backup): add size-bounded backups, safe overwrite, and free-space helper`

---

### Task 2: Expose `ld-collectors` validators and add `validate_resolved_conf`

**Files:**
- Modify: `crates/ld-collectors/src/system_files.rs`
- Modify: `crates/ld-collectors/src/lib.rs`
- Modify: `crates/ld-collectors/tests/system_files_tests.rs`

**Requirements:**
- Add `"/etc/systemd/resolved.conf"` to `ALLOWLISTED_CONFIG_PATHS` (keep `"/etc/resolv.conf"` in `ALLOWLISTED_CONFIG_PATHS` for read-only diff previews).
- Change visibility from `pub(crate)` to `pub` for:
  - `validate_fstab(content: &str) -> Vec<String>`
  - `validate_hosts(content: &str) -> Vec<String>`
  - `validate_nsswitch(content: &str) -> Vec<String>`
  - `validate_ld_so_conf(content: &str) -> Vec<String>`
- Add `pub fn validate_resolved_conf(content: &str) -> Vec<String>`:
  - Reject NUL bytes (`\0`) and disallowed ASCII control chars (any `c.is_control()` except `\n`, `\r`, `\t`).
  - For each non-empty, non-comment (`#` or `;`) line (trimmed):
    - Allow `[Section]` headers where `line.starts_with('[') && line.ends_with(']')`: inner name must be non-empty, contain only ASCII alphanumeric/underscore/hyphen chars (or non-whitespace ASCII without `[`/`]`).
    - Otherwise require `key=value` where `key` (trimmed? Wait: spec says "non-empty key without whitespace") — require `let Some((key, _value)) = line.split_once('=')`, and `!key.is_empty() && !key.chars().any(char::is_whitespace)`.
    - Return descriptive line-numbered issue messages without echoing sensitive values.
- Re-export `validate_fstab`, `validate_hosts`, `validate_ld_so_conf`, `validate_nsswitch`, `validate_resolved_conf` from `crates/ld-collectors/src/lib.rs`.
- Update `allowlisted_config_paths_match_contract` in `crates/ld-collectors/tests/system_files_tests.rs` to include `"/etc/systemd/resolved.conf"`.
- Add unit tests in `crates/ld-collectors/tests/system_files_tests.rs` for:
  - `validate_resolved_conf`: valid `[Resolve]\nDNS=1.1.1.1\n# comment\n; semicolon comment\nFallbackDNS=\n`, rejects NUL byte, rejects control char (`\x07`), rejects bare garbage line without `=`, rejects `bad key=val`, rejects empty `[]` and malformed `[Resolve`, and verifies no value echoed in error message.
  - `build_config_diff_preview` accepts `"/etc/systemd/resolved.conf"`.

**Verification:**
- `cargo test -p ld-collectors --test system_files_tests`
- `cargo clippy -p ld-collectors --all-targets -- -D warnings`

**Commit:** `feat(collectors): expose config validators and add validate_resolved_conf`

---

### Task 3: Add Phase 4 mutating operations in `ld-operation-registry`

**Files:**
- Modify: `crates/ld-operation-registry/Cargo.toml`
- Create: `crates/ld-operation-registry/src/phase4_ops.rs`
- Modify: `crates/ld-operation-registry/src/lib.rs`
- Create: `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs`

**Requirements:**
- Add `ld-collectors.workspace = true` to `crates/ld-operation-registry/Cargo.toml`.
- In `crates/ld-operation-registry/src/lib.rs`:
  - Add `pub const POLKIT_BOOT_REPAIR: &str = "org.linuxdoctor.agent.boot-repair";`.
  - Extend `ALLOWED_BINARIES` with `"/usr/sbin/update-initramfs"` and `"/usr/bin/dracut"`.
  - Extend `AllowlistedConfigId` with `LdSoConf` (`"ld_so_conf"` -> `"etc/ld.so.conf"`), and make `as_str(self)` and `relative_path(self)` `pub` (or `pub(crate)`), plus add `pub fn absolute_path(self) -> &'static str` returning `"/etc/systemd/resolved.conf"`, `"/etc/fstab"`, `"/etc/hosts"`, `"/etc/nsswitch.conf"`, `"/etc/wireplumber/wireplumber.conf"`, `"/etc/ld.so.conf"`.
  - Add `pub enum EditableConfigId` (`#[serde(rename_all = "snake_case")]`) with exactly `Hosts`, `NsswitchConf`, `ResolvedConf`, `LdSoConf` (structurally excluding `fstab`, `resolv.conf`, `wireplumber_conf`), with conversion helper `to_allowlisted(self) -> AllowlistedConfigId`, `as_str(self)`, `relative_path(self)`, `absolute_path(self)`.
  - Register `mod phase4_ops;` and add the 3 new ops (`FileApplyConfigEditOp`, `FileApplyFstabEditOp`, `BootInitramfsRebuildOp`) to BOTH `with_default_operations` (now 11 ops) and `with_privileged_offline_operations` (now 7 ops). Update doc comments on both constructors.
  - Update `validate_operation_call`: keep `validate_safe_strings` on all fields/ops, with a single explicit exemption for the top-level `"proposed_content"` field when `operation_id` is `"file.apply_config_edit"` or `"file.apply_fstab_edit"` (still validate the key itself and every other field with `validate_safe_strings`). Make `op_error` `pub(crate)` and `validate_safe_strings` / `parse_strict` `pub(crate)` so `phase4_ops.rs` reuses them without duplication.
  - Update `privileged_offline_and_user_session_registries_split_and_list_metadata` test in `crates/ld-operation-registry/src/lib.rs` to assert all 7 offline ops in sorted order:
    1. `"boot.initramfs.rebuild"`
    2. `"file.apply_config_edit"`
    3. `"file.apply_fstab_edit"`
    4. `"file.backup_config"`
    5. `"file.restore_config_backup"`
    6. `"network.dns.flush_cache"`
    7. `"systemd.system_service.restart"`
- In `crates/ld-operation-registry/src/phase4_ops.rs`:
  - `pub(crate) const MAX_EDIT_CONTENT_BYTES: usize = 256 * 1024;`
  - Host distro reader: read `<config_root>/etc/os-release`, falling back to `<config_root>/usr/lib/os-release`, bounded to `64 KiB` (`File::open` + `.take(65_536)`). Parse `ID=` and `VERSION_ID=`, strip matching single or double quotes, lowercase/trim. Fail closed with `ErrorCode::PreconditionFailed` if neither file exists or `ID` is empty (also if `VERSION_ID` is empty, return empty or fail closed — fail closed with `PreconditionFailed` since `build_config_diff_preview` requires both `host_distro_id` and `host_version_id`).
  - Strict content validator `validate_proposed_content(content: &str) -> Result<(), AppError>`:
    - Reject `content.len() > MAX_EDIT_CONTENT_BYTES` (`InvalidArgument`).
    - Reject `\0` and any ASCII control char except `\n`, `\r`, `\t` (`InvalidArgument`).
  - Strict SHA-256 hex validator: exactly 64 lowercase ASCII hex chars (`InvalidArgument`).
  - Config edit args parsing helper (does NOT run `validate_safe_strings` on `proposed_content`, runs `validate_safe_strings` on all other fields and rejects unknown fields via `#[serde(deny_unknown_fields)]`).
  - Shared `preflight_config_edit` and `execute_config_edit` helpers handling:
    - `ctx.backup_store` and `ctx.config_root` required.
    - Reads host `(ID, VERSION_ID)` from `<config_root>/etc/os-release` (fallback `usr/lib/os-release`).
    - Reads current bytes via `BackupStore::read_safe_file(root, rel_path)` and UTF-8 validates.
    - Checks `sha256_hex(&current_bytes) == expected_current_sha256` (CAS guard: mismatch -> `allowed: false` in preflight, `ErrorCode::Conflict` in execute).
    - Calls `ld_collectors::build_config_diff_preview(...)` (cross-distro/cross-version mismatch -> `ErrorCode::UnsafeOperation` in execute / `allowed: false` in preflight with reason).
    - Runs target syntax validator (`validate_hosts`, `validate_nsswitch`, `validate_resolved_conf`, `validate_ld_so_conf`, `validate_fstab`) + extra `fstab` invariant requiring at least one non-comment line with 6 whitespace-separated fields where `fields[1] == "/"`. Non-empty issues -> `ErrorCode::InvalidArgument` in execute / `allowed: false` in preflight (redacted issue summary, never raw secret lines).
    - In `execute()`:
      - If `!preview.has_changes`: return `Ok(OperationResult { summary: "No changes required.", changed_resources: Vec::new(), rollback_handle: None })` without creating a backup or writing the file.
      - Otherwise: capture verified pre-edit backup via `store.create_backup(root, rel_path, config_id.as_str(), ctx.transaction_id, ctx.now)`.
      - Write via `BackupStore::write_safe_file_preserving_stat(root, rel_path, proposed_content.as_bytes(), MAX_BACKUP_BYTES)`.
      - Re-read via `BackupStore::read_safe_file(root, rel_path)` and verify `sha256_hex(&after) == preview.proposed_sha256`; if mismatch (or read error), immediately call `store.restore_backup(&pre_edit, root, rel_path)` before returning `ErrorCode::OperationFailed`.
      - Return `OperationResult` with `changed_resources: vec![format!("config:{}", config_id.as_str())]` and `rollback_handle: Some(json!({ "pre_edit_backup_id": pre_edit.id, "config_id": config_id.as_str(), "expected_post_sha256": preview.proposed_sha256 }))`.
  - Note on `preflight()` for `file.apply_config_edit` and `file.apply_fstab_edit`:
    - Return `PreflightResult { allowed: false, reasons: vec![...], requires_backup: true, prior_state: ... }` for CAS mismatch, cross-distro mismatch, syntax errors, missing `/` in fstab, missing backup store/config root, or missing os-release. Still validate argument schema strictly with `Err(InvalidArgument)` for malformed args.
  - `FileApplyConfigEditOp` metadata: `id: "file.apply_config_edit"`, `version: "1.0.0"`, `polkit_action_id: POLKIT_STORAGE_RECOVERY`, `risk: RepairRisk::Medium`, `requires_backup: true`, `rollback_supported: true`, `supports_verification: true`, `idempotency: IdempotencyClass::Deduplicated`, `timeout_seconds: 30`, `audit_class: "config.edit"`.
    - `verify()`: reads target file safely and compares `sha256_hex(&current) == sha256_hex(proposed_content.as_bytes())`.
    - `rollback()`: parses strict `ConfigEditRollbackHandle { pre_edit_backup_id: BackupId, config_id: EditableConfigId, expected_post_sha256: Option<String> }` (deny unknown fields), checks `pre_edit.resource_id == handle.config_id.as_str()`, restores via `store.restore_backup(&pre_edit, root, handle.config_id.relative_path())`.
  - `FileApplyFstabEditOp` metadata: `id: "file.apply_fstab_edit"`, `version: "1.0.0"`, `polkit_action_id: POLKIT_BOOT_REPAIR`, `risk: RepairRisk::High`, `requires_backup: true`, `rollback_supported: true`, `supports_verification: true`, `idempotency: IdempotencyClass::Deduplicated`, `timeout_seconds: 30`, `audit_class: "config.fstab_edit"`.
    - `rollback()`: parses strict `FstabEditRollbackHandle { pre_edit_backup_id: BackupId, config_id: Option<String>, expected_post_sha256: Option<String> }` (if `config_id` is supplied, require it to be `"fstab"` so both minimal and emitted handles work cleanly!), checks `pre_edit.resource_id == "fstab"`, restores via `store.restore_backup(&pre_edit, root, AllowlistedConfigId::Fstab.relative_path())`.
    - Wait — even cleaner: emit `rollback_handle` with `{ "pre_edit_backup_id": pre_edit.id, "expected_post_sha256": preview.proposed_sha256 }` for `file.apply_fstab_edit` (or allow `config_id: "fstab"` check)! Let's match the spec strictly: spec §5.5 says `rollback_handle: { "pre_edit_backup_id": ..., "config_id": ..., "expected_post_sha256": ... }` and §5.6 says `rollback() validates a dedicated FstabEditRollbackHandle { pre_edit_backup_id: BackupId }` (deny unknown fields!). So for `file.apply_fstab_edit`, emit `{ "pre_edit_backup_id": pre_edit.id }` in `rollback_handle` (or if keeping `expected_post_sha256` and `config_id`, include them in `FstabEditRollbackHandle` and reject any `config_id != "fstab"`). Let's check: emitting `{ "pre_edit_backup_id": pre_edit.id, "config_id": "fstab", "expected_post_sha256": preview.proposed_sha256 }` and accepting `FstabEditRollbackHandle { pre_edit_backup_id: BackupId, config_id: FstabOnlyId, expected_post_sha256: String }` (where `FstabOnlyId` only deserializes `"fstab"`) is super strict AND matches both §5.5 and §5.6.
  - `BootInitramfsRebuildOp` metadata: `id: "boot.initramfs.rebuild"`, `version: "1.0.0"`, `polkit_action_id: POLKIT_BOOT_REPAIR`, `risk: RepairRisk::High`, `requires_backup: true`, `rollback_supported: true`, `supports_verification: true`, `idempotency: IdempotencyClass::NonIdempotent`, `timeout_seconds: 120`, `audit_class: "boot.initramfs_rebuild"`.
    - Strict `InitramfsRebuildArgs { kernel_version: String }` (`#[serde(deny_unknown_fields)]`).
    - `validate_kernel_version`: length `1..=128`, starts with ASCII alphanumeric, only `[A-Za-z0-9._+-]`, never starts with `-`, never contains `..`, `/`, `\`, or whitespace.
    - Rebuilder selection based on host `ID` from `etc/os-release` (fallback `usr/lib/os-release`) + binary existence at `config_root.join(program.trim_start_matches('/'))`:
      - `ubuntu | debian | linuxmint | pop`: `program = "/usr/sbin/update-initramfs"`, `initramfs_rel = format!("boot/initrd.img-{kernel_version}")`, args `["-u", "-k", kernel_version]` if prior exists else `["-c", "-k", kernel_version]`.
      - `fedora | rocky | almalinux` or `opensuse*`: `program = "/usr/bin/dracut"`, `initramfs_rel = format!("boot/initramfs-{kernel_version}.img")`, args `["--force", format!("/boot/initramfs-{kernel_version}.img"), kernel_version]`.
      - `arch`: return `ErrorCode::CapabilityUnavailable` with message noting preset resolution is deferred.
      - Any other distro or missing binary: `ErrorCode::CapabilityUnavailable`.
    - Preflight & execute checks:
      - Verify `config_root` and `backup_store` exist.
      - Verify `boot/vmlinuz-{kernel_version}` exists as a regular non-symlink file under `config_root` (reject symlink via `symlink_metadata` / checking parent + leaf).
      - Inspect existing initramfs image (if present) via `fs::symlink_metadata` (reject symlink or non-regular file; reject `size > MAX_INITRAMFS_BACKUP_BYTES`).
      - Check free space in `config_root.join("boot")` via `ld_backup::available_bytes_on_dir`: require `>= existing_size.saturating_mul(2).max(128 * 1024 * 1024)`. Reject with `ErrorCode::PreconditionFailed` (or `allowed: false` in preflight) if insufficient.
    - Execute:
      - If prior initramfs exists, capture verified backup with `store.create_backup_with_limit(root, &initramfs_rel, &format!("initramfs:{kernel_version}"), ctx.transaction_id, ctx.now, MAX_INITRAMFS_BACKUP_BYTES)`.
      - Run `self.executor.run(program, &args, Duration::from_secs(120)).await?`. If `exit_code != 0`, return `ErrorCode::OperationFailed` (including backup ID in summary/details if captured, never raw stderr secrets).
      - Verify generated initramfs exists, is a regular non-symlink file, `0 < size <= MAX_INITRAMFS_BACKUP_BYTES`. If invalid/missing/empty and a prior backup exists, immediately restore it via `store.restore_backup_with_limit(&backup, root, &initramfs_rel, MAX_INITRAMFS_BACKUP_BYTES)` before returning `ErrorCode::OperationFailed`.
      - Return `OperationResult { summary, changed_resources: vec![format!("initramfs:{kernel_version}")], rollback_handle }` where `rollback_handle` is `Some(json!({ "pre_rebuild_backup_id": backup.id, "kernel_version": kernel_version, "initramfs_rel_path": initramfs_rel }))` if prior existed, else `None`.
    - `verify()`: read host distro, determine expected `initramfs_rel`, verify file exists under `config_root`, is regular non-symlink file, `0 < size <= MAX_INITRAMFS_BACKUP_BYTES`.
    - `rollback()`: parse strict `InitramfsRollbackHandle { pre_rebuild_backup_id: BackupId, kernel_version: String, initramfs_rel_path: String }`, re-validate `kernel_version`, verify `initramfs_rel_path` equals `format!("boot/initrd.img-{kernel_version}")` OR `format!("boot/initramfs-{kernel_version}.img")`, verify `backup.resource_id == format!("initramfs:{kernel_version}")`, call `store.restore_backup_with_limit(&backup, root, &initramfs_rel_path, MAX_INITRAMFS_BACKUP_BYTES)`.
    - Note for `validate_resource_id` / `initramfs_rel_path`: ensure `backup_store` handles `kernel_version` containing `+` (done in Task 1).
    - Also note in `verify_regular_file_nofollow` for `vmlinuz` and initramfs: avoid relying only on `symlink_metadata(root.join(rel))` — walk `boot` and the leaf using `symlink_metadata` (or open dir/file via `read_safe_file_with_limit` / non-following checks) so symlinked `boot/` dir is also rejected!
- Write comprehensive tests in `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs`:
  - `validate_operation_call` accepts `\n`, `#`, `;` inside `proposed_content` for `file.apply_config_edit` and `file.apply_fstab_edit`, while rejecting `\0`, `\x07`, `;` in other fields, and rejecting `proposed_content` > `MAX_EDIT_CONTENT_BYTES`.
  - `file.apply_config_edit` happy path for `hosts`, `nsswitch_conf`, `resolved_conf`, `ld_so_conf`: backup created, mode preserved, `verify()` true, `rollback()` restores original.
  - `file.apply_config_edit` rejects `fstab`, `resolv_conf`, `wireplumber_conf` structurally in both args and rollback handle.
  - `file.apply_config_edit` no-op edit returns `changed_resources: []`, `rollback_handle: None`, creates no backup.
  - `file.apply_config_edit` rejects stale `expected_current_sha256` (`Conflict` in execute, `allowed: false` in preflight), cross-distro/version mismatch (`UnsafeOperation`), syntax error (`InvalidArgument`), symlink target (`BackupFailed`), missing `os-release` (`PreconditionFailed`), and works with `usr/lib/os-release` fallback.
  - `file.apply_fstab_edit` metadata is `High` + `POLKIT_BOOT_REPAIR`; happy path + verify + rollback; rejects proposed fstab missing active `/` mount entry (commented `# ... /` does not count); rollback rejects mismatched `config_id` / wrong `resource_id`.
  - `boot.initramfs.rebuild` metadata is `High` + `POLKIT_BOOT_REPAIR` + `timeout_seconds: 120`:
    - Ubuntu existing initrd (`-u`) happy path, backup created, `verify()` true, `rollback()` restores prior image, kernel version with `+` works.
    - Ubuntu missing prior initrd (`-c`) succeeds with `rollback_handle: None`.
    - Fedora `dracut` path selection (`--force /boot/initramfs-<ver>.img <ver>`).
    - Arch returns `CapabilityUnavailable`.
    - Rejects bad `kernel_version` (`-foo`, `../x`, `6.8/foo`, empty, >128 chars).
    - Executor failure returns `OperationFailed` with backup reference.
    - Executor producing empty/missing output immediately restores prior backup and returns `OperationFailed`.
    - Rejects oversized prior initramfs (test via metadata check or preflight? Creating a 257 MiB sparse file with `File::set_len` takes microseconds and zero disk blocks on Linux tmpfs/ext4! Great test!).
    - Note on `/boot` free space: test passes on normal `/tmp` (plenty of free space); verify symlink `boot/` or symlink `initrd.img` is rejected.

**Verification:**
- `cargo test -p ld-operation-registry`
- `cargo clippy -p ld-operation-registry --all-targets -- -D warnings`

**Commit:** `feat(op-registry): add Phase 4 config edit, fstab edit, and initramfs rebuild ops`

---

### Task 4: Wire async D-Bus preflight in `ld-agent` and client timeout in `ld-agent-client` / `ld-app-service`

**Files:**
- Modify: `crates/ld-agent/src/lib.rs`
- Modify: `crates/ld-agent-client/src/lib.rs`
- Modify: `crates/ld-app-service/src/service.rs`
- Modify: `crates/ld-agent/tests/registry_and_polkit_tests.rs` (add focused test(s) for `check_operation_with_preflight`)
- Modify: `crates/ld-agent-client/src/lib.rs` tests (if needed for new helper)

**Requirements:**
- In `crates/ld-agent/src/lib.rs`:
  - Keep sync `pub fn check_operation(&self, req: &CheckOperationRequest) -> CheckOperationResponse` completely unchanged.
  - Add `pub async fn check_operation_with_preflight(&self, req: &CheckOperationRequest) -> CheckOperationResponse`:
    - First run `let base = self.check_operation(req);` — if `!base.allowed`, return `base`.
    - If `let Some(op_registry) = &self.op_registry`:
      - Call `op_registry.validate_operation_call(&req.operation_id, &req.arguments)`. On `Err(err)`, return `CheckOperationResponse { allowed: false, risk: base.risk, reasons: vec![redact_text(&err.message).0], requires_backup: base.requires_backup }`.
      - Get `op = op_registry.get(&req.operation_id)` (on err, return `allowed: false`).
      - Build `ctx = self.build_operation_context(RepairTransactionId::new(), RepairStepId::new())`.
      - Call `op.preflight(&req.arguments, &ctx).await`.
        - On `Ok(preflight)`: return `CheckOperationResponse { allowed: preflight.allowed, risk: base.risk, reasons: preflight.reasons.into_iter().map(|r| redact_text(&r).0).collect(), requires_backup: base.requires_backup || preflight.requires_backup }`.
        - On `Err(err)`: return `CheckOperationResponse { allowed: false, risk: base.risk, reasons: vec![redact_text(&err.message).0], requires_backup: base.requires_backup }`.
    - Else return `base`.
  - In `dbus_iface::AgentDbusInterface::check_operation`, call `self.core.check_operation_with_preflight(&req.payload).await` instead of `self.core.check_operation(&req.payload)`.
  - Verify `TOKEN_TTL` stays `Duration::from_secs(60)`.
- In `crates/ld-agent-client/src/lib.rs`:
  - Keep `DbusAgentClient::new`, `DbusAgentClient::with_timeout`, `DbusAgentClient::with_timeouts`, `DbusAgentClient::execution_timeout_for`, and `DbusAgentClient::connect_system` unchanged.
  - Add `pub async fn connect_system_with_exec_timeout(exec_timeout: Duration) -> Result<Self, AppError>` that connects to `zbus::Connection::system()` (same error mapping as `connect_system`) and returns `Self::with_timeouts(connection, Duration::from_millis(DEFAULT_CALL_TIMEOUT_MS), Duration::from_millis(Self::DEFAULT_AUTHORIZE_TIMEOUT_MS), exec_timeout)`.
  - Reuse a private helper `connect_system_bus() -> Result<zbus::Connection, AppError>` so `connect_system` and `connect_system_with_exec_timeout` don't duplicate the connection/error logic.
- In `crates/ld-app-service/src/service.rs`:
  - Update the doc comment on `execute_playbook_repair` (`4` -> `7` offline root operations).
  - In `resolve_agent_client`, compute the max `timeout_seconds` across `OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor)).list_metadata()` (which is `120`s from `boot.initramfs.rebuild`), and call `DbusAgentClient::connect_system_with_exec_timeout(DbusAgentClient::execution_timeout_for(max_op_timeout)).await` (`130`s).
- Add focused tests in `crates/ld-agent/tests/registry_and_polkit_tests.rs`:
  - `check_operation_with_preflight` returns `allowed: false` for stale CAS `expected_current_sha256`, invalid syntax, cross-distro mismatch, and invalid `kernel_version` on the new ops, and `allowed: true` for valid preflight — without incrementing `auth_calls`.
  - `check_operation_with_preflight` returns `allowed: false` on `file.apply_config_edit` targeting `fstab` or `resolv_conf`.
  - `AgentCore::with_registry` enforces Polkit action ID `org.linuxdoctor.agent.boot-repair` for `file.apply_fstab_edit` and `boot.initramfs.rebuild`, and `org.linuxdoctor.agent.storage-recovery` for `file.apply_config_edit`.
  - Note: Check if any existing test in `crates/ld-agent/tests/registry_and_polkit_tests.rs` needs `etc/os-release` in `setup_live_core` or asserts the exact count of `4` offline ops.

**Verification:**
- `cargo test -p ld-agent -p ld-agent-client -p ld-app-service`
- `cargo clippy -p ld-agent -p ld-agent-client -p ld-app-service --all-targets -- -D warnings`

**Commit:** `feat(agent): wire async D-Bus preflight and initramfs client timeout`

---

### Task 5: Update canonical documentation and run full workspace verification

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `Linux-Doctor-TDD.md`
- Modify: `CHANGELOG.md`

**Requirements (per `AGENTS.md` Mandatory Documentation Rule):**
- Read the exact affected sections before editing — proportional edits only, do not rewrite untouched prose or delete historical `CHANGELOG.md` entries.
- Update `README.md`:
  - Expand privileged offline operations list from 4 to 7 (`file.apply_config_edit`, `file.apply_fstab_edit`, `boot.initramfs.rebuild`) with Polkit action IDs (`storage-recovery`, `boot-repair`), risk levels, and backup/rollback notes.
  - Note `ld-backup` additions (`MAX_INITRAMFS_BACKUP_BYTES = 256 MiB`, `write_safe_file_preserving_stat`, `available_bytes_on_dir`), `LdSoConf` / `EditableConfigId` (excluding `/etc/resolv.conf`), async D-Bus `check_operation_with_preflight`, and `ld-app-service` `130s` client timeout.
  - Explicitly state that live QEMU/KVM Polkit VM verification for the 3 new mutating operations (and native Qt 6/QML compilation) has not yet been executed.
  - Update test count only to the exact verified count from `cargo test --workspace`.
- Update `Linux-Doctor-PRD.md`:
  - Update affected sections (§5.5/§5.6/§5.8/§5.10–§5.12/§14/§19 Phase 4 as applicable) to reflect the 3 new privileged mutators, `fstab` active-`/` invariant, `boot.initramfs.rebuild` `had_prior_image == false` honesty rule, deferred Arch `mkinitcpio`, and pending VM verification gate.
- Update `Linux-Doctor-TDD.md`:
  - Update §8.2–§8.7 operation tables/contracts, `ld-backup` constants/APIs, `ALLOWLISTED_CONFIG_PATHS` / `LdSoConf` / `EditableConfigId`, `check_operation_with_preflight`, `connect_system_with_exec_timeout`, and `TOKEN_TTL = 60s` note.
- Update `CHANGELOG.md`:
  - Add concise entries under `[Unreleased]` (`Added`, `Changed`, `Security` as appropriate) with exact operation IDs, Polkit action IDs, module names, and explicit note on deferred Arch `mkinitcpio` and pending QEMU/KVM Polkit VM verification.
- Run final full verification suite and confirm clean output:
  - `cargo fmt --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `git diff --stat main..HEAD` and verify `Cargo.lock` and `migrations/` are untouched!

**Commit:** `docs: document Phase 4 mutating recovery operations and verification`
