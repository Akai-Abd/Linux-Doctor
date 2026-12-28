# Phase 4 — Privileged Mutating Recovery Operations Design

**Date:** 2026-12-28  
**Status:** Final draft — awaiting user approval  
**Canonical Specs:** `Linux-Doctor-PRD.md` (§5.5, §5.6, §5.8, §5.10, §5.11, §5.12, §14, §19 Phase 4), `Linux-Doctor-TDD.md` (§8.2–§8.7, §12.2), `docs/adr/ADR-001..012`  
**Prior Milestone:** `docs/superpowers/specs/2026-12-28-phase-4-advanced-recovery-design.md` (read-only collectors, `build_config_diff_preview`, planners, rules, UI)

## 1. Intent and Why

Phase 4 read-only diagnostics and planning are complete and smoke-tested on Ubuntu 24.04 LTS QEMU/KVM VMs (Legacy BIOS `Q1`–`Q4` and UEFI/Secure Boot/`systemd-boot`/DKMS `U1`–`U2`). However, the privileged agent (`apps/privileged-agent`) still exposes only the **4** original offline root operations (`file.backup_config`, `file.restore_config_backup`, `systemd.system_service.restart`, `network.dns.flush_cache`).

This milestone adds the first **high-value, reversible Phase 4 privileged mutators** — safe single-file config edits (reusing `build_config_diff_preview` + `ld-backup`) and initramfs rebuilds — while keeping kernel/bootloader/driver mutations strictly out of scope until these operations are verified in a Polkit QEMU/KVM VM pass.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. Extend `ld-backup` with:
   - Ownership-preserving, dirfd-safe, `O_NOFOLLOW` atomic write helper (`BackupStore::write_safe_file_preserving_stat`) reusing existing `atomic_write_file_nofollow` and `existing_file_stat_reject_symlink`.
   - Configurable size-bounded backup/verify/restore support so initramfs images can use `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB` while `/etc` config backups remain capped at `MAX_BACKUP_BYTES = 16 MiB`.
   - Filesystem free-space helper (`available_bytes_on_dir`) backed by `rustix::fs::fstatvfs` (or `statvfs`) so initramfs preflight rejects low `/boot` space before mutating.
2. Expand `AllowlistedConfigId` in `crates/ld-operation-registry/src/lib.rs` with `LdSoConf` (`ld_so_conf` -> `etc/ld.so.conf`). Exclude `/etc/resolv.conf` so `ld-backup`'s `O_NOFOLLOW` invariant is never weakened for symlinked systemd-resolved setups.
3. Reuse `ld-collectors` directly as a dependency of `ld-operation-registry` (zero circular dependencies, zero new crates) to reuse `build_config_diff_preview` and existing syntax validators (`validate_fstab`, `validate_hosts`, `validate_nsswitch`, `validate_ld_so_conf`), plus a conservative `validate_resolved_conf` validator.
4. Add 3 compiled, allowlisted privileged operations to `OperationRegistry::with_privileged_offline_operations` (expanding it from `4` to `7` ops):
   - `file.apply_config_edit` (`RepairRisk::Medium`, Polkit: `org.linuxdoctor.agent.storage-recovery`, targets `{hosts, nsswitch_conf, resolved_conf, ld_so_conf}` only).
   - `file.apply_fstab_edit` (`RepairRisk::High`, Polkit: `org.linuxdoctor.agent.boot-repair`, target `fstab` only — always enforces `CONFIRM HIGH RISK REPAIR`, impact disclosure, recovery guidance, and verified backup everywhere).
   - `boot.initramfs.rebuild` (`RepairRisk::High`, Polkit: `org.linuxdoctor.agent.boot-repair`, allowlisted non-shell rebuilders `/usr/sbin/update-initramfs`, `/usr/bin/dracut`, `/usr/bin/mkinitcpio`).
5. Ensure every mutating op implements strict argument validation, non-mutating `preflight()`, compare-and-swap / precondition enforcement inside `execute()` (so direct D-Bus callers cannot bypass `ld-repair`), honest `verify()`, and self-contained same-op `rollback()` (compatible with `ld-repair`'s existing multiset capability-token model). Wire `AgentCore`'s async D-Bus `check_operation` handler to run `op_registry.validate_operation_call` + `op.preflight()` before Polkit authorization or journal writes.
6. Add comprehensive unit and integration tests covering happy paths, symlink escapes, stale SHA-256 CAS rejection, cross-distro rejection, syntax-invalid edits, oversized payloads, low `/boot` free space, missing prior initramfs honesty, Polkit action binding, and registry split assertions.
7. Update canonical documentation (`README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, `CHANGELOG.md`) atomically in the final task per `AGENTS.md`.

### Non-Goals
- Bootloader configuration writes (`grub-mkconfig`, `bootctl`, `efibootmgr`), kernel installation/downgrade/removal, or DKMS rebuild/module loading operations.
- Editing `/etc/resolv.conf` or weakening `O_NOFOLLOW` symlink checks anywhere in `ld-backup`.
- Creating a new workspace crate (`ld-config-guard`), adding external Cargo dependencies (`Cargo.lock` unchanged), or adding SQLite migrations (`migrations/0001..0003` unchanged).
- Adding new Polkit action IDs (`org.linuxdoctor.agent.storage-recovery` and `org.linuxdoctor.agent.boot-repair` already exist in `packaging/polkit/org.linuxdoctor.agent.policy` with strict `auth_admin` defaults).
- Changing `apps/desktop/qml/` screens in this milestone (backend operations, registry, backup helpers, tests, and docs only; GUI wiring can follow once VM-verified).
- Native Qt 6/QML compilation or live host root mutations.

### Anti-Goals (Must Never Happen)
- Arbitrary root command execution, `/bin/sh` invocation, or caller-supplied executable paths/flags.
- Editing non-allowlisted paths, relative paths, symlink targets, or directories.
- Applying an edit without a verified pre-edit backup, compare-and-swap digest match (`expected_current_sha256`), matching host/source distro & version, and passing syntax validation.
- Claiming `rollback_supported` recovery on `boot.initramfs.rebuild` when no prior initramfs image existed (`had_prior_image == false`) or deleting the only initramfs image on rollback.
- Leaving `/boot` full or running an initramfs rebuild when the prior image exceeds `256 MiB` or `/boot` lacks sufficient free space.
- Weakening `file.apply_fstab_edit` or `boot.initramfs.rebuild` below `RepairRisk::High` or allowing `auth_admin_keep`.

## 3. Constraints

- Rust edition `2024`, MSRV `1.89`, pinned toolchain `1.95.0`; `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::all` + `clippy::pedantic` clean.
- Zero new external crates (`Cargo.lock` unchanged).
- Zero SQLite schema migrations (`migrations/0001..0003` unchanged).
- Existing `packaging/polkit/org.linuxdoctor.agent.policy` already sets `auth_admin` for `allow_any`, `allow_inactive`, and `allow_active` on both `storage-recovery` and `boot-repair`.
- `ld-repair` requires `rollback.operation_id == step.operation_id` for agent operations (asymmetric agent rollback is rejected); therefore every rollbackable new op implements `rollback()` on itself.
- Live Polkit/QEMU VM verification of these new mutators against real `polkitd`, `update-initramfs`, and `/etc` files is tracked explicitly as a follow-up gate (or disclosed honestly if not run on this host).

## 4. Approaches Considered

1. **Single `file.apply_config_edit` op with dynamic risk bump for `fstab`:** Reuses `ld-collectors` and `ld-backup`, adds one config op (`Medium` in static metadata) and bumps `fstab` to `High` inside `ld-repair`. *Trade-off:* Fewer op structs, but `AgentCore::check_operation` and static `OperationMetadata` would misreport `fstab` as `Medium`. Rejected.
2. **Split `file.apply_fstab_edit` (`High`) from `file.apply_config_edit` (`Medium`) + `boot.initramfs.rebuild` (`High`), reusing `ld-collectors` directly (Selected):** Both config ops share a single internal edit helper, while static metadata, Polkit action ID (`storage-recovery` vs `boot-repair`), `AgentCore::check_operation`, `RepairEngine::effective_risk`, and audit logs always agree without special-casing. Zero new crates. *Trade-off:* One extra thin op struct and pulling `ld-collectors` into `ld-operation-registry`'s dependency tree (already async/tokio).
3. **Extract validators into a new `ld-config-guard` crate:** Keeps `ld-collectors` out of the privileged agent binary. *Trade-off:* Cleaner minimal binary, but adds workspace crate churn without security benefit over reusing tested `ld-collectors` pure functions directly. Rejected for this milestone.

## 5. Detailed Design

### 5.1 `crates/ld-backup/src/lib.rs`
- Keep `MAX_BACKUP_BYTES: usize = 16 * 1024 * 1024` (16 MiB) for config backups.
- Add `pub const MAX_INITRAMFS_BACKUP_BYTES: usize = 256 * 1024 * 1024;` (256 MiB) — *design call made to accommodate real Ubuntu/Fedora/Arch initramfs images (typically 50–150 MiB) while staying strictly bounded*.
- Add size-parameterized methods on `BackupStore` (delegating existing methods to `MAX_BACKUP_BYTES` so behavior is unchanged):
  - `create_backup_with_limit(source_root, source_rel_path, resource_id, transaction_id, now, max_bytes) -> Result<BackupArtifact, AppError>`
  - `verify_backup_with_limit(artifact, max_bytes) -> Result<Vec<u8>, AppError>`
  - `restore_backup_with_limit(artifact, target_root, target_rel_path, max_bytes) -> Result<(), AppError>`
  - `read_safe_file_with_limit(source_root, source_rel_path, max_bytes) -> Result<Vec<u8>, AppError>`
- Add `BackupStore::write_safe_file_preserving_stat(target_root: &Path, target_rel_path: &str, bytes: &[u8], max_bytes: usize) -> Result<(), AppError>`:
  - Rejects `bytes.len() > max_bytes`, relative/traversal paths, symlinks at any parent or leaf segment, and non-regular existing targets.
  - Requires the existing target file to already exist (`existing_file_stat_reject_symlink` returning `None` fails closed with `BackupFailed` — this helper only edits existing system config files, never creates arbitrary new files).
  - Writes via `atomic_write_file_nofollow`, preserving the existing `(uid, gid, mode)` and fsyncing file + parent directory.
- Add `pub fn available_bytes_on_dir(dir: &Path) -> Result<u64, AppError>`:
  - Opens `dir` safely via `open_abs_dir_nofollow(dir, false, false)` and calls `rustix::fs::fstatvfs(&fd)`, returning `bavail.saturating_mul(frsize)` (falling back to `bsize` if `frsize == 0`) — zero new Cargo deps.

### 5.2 `crates/ld-collectors/src/system_files.rs` & `crates/ld-collectors/src/lib.rs`
- Change visibility from `pub(crate)` to `pub` for:
  - `validate_fstab(content: &str) -> Vec<String>`
  - `validate_hosts(content: &str) -> Vec<String>`
  - `validate_nsswitch(content: &str) -> Vec<String>`
  - `validate_ld_so_conf(content: &str) -> Vec<String>`
- Add `pub fn validate_resolved_conf(content: &str) -> Vec<String>`:
  - Rejects NUL bytes and disallowed control chars (other than `\n`, `\r`, `\t`).
  - For non-empty, non-comment (`#`/`;`) lines: allows `[Section]` headers (single brackets, non-empty ASCII name) and `key=value` entries (non-empty key without whitespace). Conservative enough to accept valid systemd-resolved drop-ins/configs while rejecting garbled writes.
- Re-export all five validators from `crates/ld-collectors/src/lib.rs`.
- Keep `ALLOWLISTED_CONFIG_PATHS` unchanged (read-only diff preview still supports `/etc/resolv.conf` inspection).
- Ensure `build_config_diff_preview` accepts `/etc/systemd/resolved.conf`: add `"/etc/systemd/resolved.conf"` to `ALLOWLISTED_CONFIG_PATHS` so `build_config_diff_preview` handles all 5 editable config targets uniformly (while keeping `/etc/resolv.conf` allowed for read-only diff previews only, never for `file.apply_config_edit`). Update existing exact-list assertion in `crates/ld-collectors/tests/system_files_tests.rs`.

### 5.3 `crates/ld-operation-registry/Cargo.toml` & `src/lib.rs`
- Add `ld-collectors.workspace = true` to `crates/ld-operation-registry/Cargo.toml`.
- Add `pub const POLKIT_BOOT_REPAIR: &str = "org.linuxdoctor.agent.boot-repair";`.
- Extend `ALLOWED_BINARIES` with `"/usr/sbin/update-initramfs"` and `"/usr/bin/dracut"` (Arch `mkinitcpio` is deferred until preset resolution is designed; see §5.7).
- Extend `AllowlistedConfigId` with `LdSoConf` (`"ld_so_conf"` -> `"etc/ld.so.conf"`), and add `absolute_path(self) -> &'static str` helper.
- Keep `WireplumberConf` valid for backup/restore, and define `EditableConfigId` (`Hosts`, `NsswitchConf`, `ResolvedConf`, `LdSoConf`) so `file.apply_config_edit` structurally cannot accept `fstab`, `resolv.conf`, or `wireplumber_conf`.

### 5.4 Host Distro Reading Helper (Inside `ld-operation-registry`)
- *Design call:* Do **not** add untrusted distro fields to `OperationContext`. Read host `ID` and `VERSION_ID` directly inside the agent from `<config_root>/etc/os-release` (falling back to `<config_root>/usr/lib/os-release`, matching `os-release(5)` search order because `/etc/os-release` is commonly a symlink to `../usr/lib/os-release`). Use a bounded `64 KiB` read (`File::open` + `.take(65_536)`), strip surrounding single/double quotes, and fail closed with `ErrorCode::PreconditionFailed` if neither file exists or `ID` is empty. Reading host distro inside the agent prevents a buggy or malicious client from spoofing `host_distro_id`.

### 5.5 New Operation: `file.apply_config_edit`
- Metadata:
  - `id`: `"file.apply_config_edit"`
  - `version`: `"1.0.0"`
  - `polkit_action_id`: `POLKIT_STORAGE_RECOVERY`
  - `risk`: `RepairRisk::Medium`
  - `requires_backup`: `true`
  - `rollback_supported`: `true`
  - `supports_verification`: `true`
  - `idempotency`: `IdempotencyClass::Deduplicated`
  - `timeout_seconds`: `30`
  - `audit_class`: `"config.edit"`
- Strict arguments (`#[serde(deny_unknown_fields)]`):
  ```rust
  struct ApplyConfigEditArgs {
      config_id: EditableConfigId, // hosts | nsswitch_conf | resolved_conf | ld_so_conf
      proposed_content: String,
      expected_current_sha256: String, // 64 lowercase hex chars
      source_distro_id: String,
      source_version_id: String,
  }
  ```
- Note on `validate_safe_strings`: `proposed_content` legitimately contains newlines (`\n`), `#`, `;`, and `$`? Wait: `validate_safe_strings` rejects `\n` (control char!), `;` (comment in `resolved.conf`!), and `$`! **Critical catch!**
  - Apply `validate_safe_strings` to all identifier/metadata fields (`expected_current_sha256`, `source_distro_id`, `source_version_id`, keys, etc.), NOT to raw `proposed_content`. For `proposed_content`, enforce:
    - `proposed_content.len() <= MAX_EDIT_CONTENT_BYTES` (`256 * 1024` / `256 KiB`, ensuring heavily JSON-escaped payloads fit well inside `ld-agent-protocol`'s `1 MiB` `MAX_PAYLOAD_BYTES` envelope)
    - No `\0` bytes
    - No ASCII control chars except `\n`, `\r`, `\t`
    - Passes the target file's syntax validator (`validate_hosts`, `validate_nsswitch`, `validate_resolved_conf`, `validate_ld_so_conf`).
- Shared internal helper `preflight_and_apply_config_edit(config_id, args, ctx, is_dry_run)`:
  1. Checks `ctx.backup_store` and `ctx.config_root` exist.
  2. Reads host `(ID, VERSION_ID)` from `<config_root>/etc/os-release` (fallback `usr/lib/os-release`); fails closed if absent.
  3. Reads current bytes safely via `BackupStore::read_safe_file(root, rel_path)` (enforces `O_NOFOLLOW`, regular file, `<= 16 MiB`) and UTF-8 validates.
  4. Computes `sha256_hex(current_bytes)` and enforces exact match with `expected_current_sha256` (CAS guard against TOCTOU / stale previews; mismatch -> `ErrorCode::Conflict` in execute / `allowed: false` in preflight).
  5. Calls `ld_collectors::build_config_diff_preview(&ConfigDiffRequest { target_path, current_content, proposed_content, host_distro_id, host_version_id, source_distro_id, source_version_id })` — enforcing cross-distro & cross-version rejection (`ErrorCode::UnsafeOperation`) and generating bounded redacted diff summary.
  6. Runs syntax validator for `config_id`; any non-empty issue list fails with `ErrorCode::InvalidArgument` (summary lists redacted validator issues, never raw secret lines).
  7. In `execute()`:
     - If `!preview.has_changes`: creates no mutation, still returns `Ok` with summary `"No changes required"`? **Design call:** reject no-op edits in `preflight`/`execute` or return `Ok` with `changed_resources: []` and `rollback_handle: None`. Returning `Ok` with `changed_resources: []` and `rollback_handle: None` is clean and idempotent (Wait: check if `execute` should skip backup when unchanged — yes, zero mutation, zero unnecessary backup!).
     - Otherwise: creates verified pre-edit backup via `store.create_backup(root, rel_path, config_id.as_str(), ctx.transaction_id, ctx.now)`.
     - Calls `store.write_safe_file_preserving_stat(root, rel_path, proposed_content.as_bytes(), MAX_BACKUP_BYTES)`.
     - Immediately re-reads via `BackupStore::read_safe_file` and asserts `sha256_hex(&after) == preview.proposed_sha256`; if mismatch, restores `pre_edit_backup` immediately before returning `OperationFailed`.
     - Returns `OperationResult { summary, changed_resources: ["config:<config_id>"], rollback_handle: { "pre_edit_backup_id": pre_edit.id, "config_id": config_id, "expected_post_sha256": preview.proposed_sha256 } }`.
- `verify()`: reads target file safely and checks `sha256_hex(&current) == sha256_hex(proposed_content.as_bytes())`.
- `rollback()`: validates strict `ConfigEditRollbackHandle { pre_edit_backup_id: BackupId, config_id: EditableConfigId }` (structurally preventing a `storage-recovery` rollback token from restoring `fstab` or `wireplumber_conf`), checks `pre_edit.resource_id == config_id.as_str()`, and calls `store.restore_backup(&pre_edit, root, config_id.relative_path())`.

### 5.6 New Operation: `file.apply_fstab_edit`
- Metadata:
  - `id`: `"file.apply_fstab_edit"`
  - `version`: `"1.0.0"`
  - `polkit_action_id`: `POLKIT_BOOT_REPAIR`
  - `risk`: `RepairRisk::High`
  - `requires_backup`: `true`
  - `rollback_supported`: `true`
  - `supports_verification`: `true`
  - `idempotency`: `IdempotencyClass::Deduplicated`
  - `timeout_seconds`: `30`
  - `audit_class`: `"config.fstab_edit"`
- Strict arguments (`#[serde(deny_unknown_fields)]`):
  ```rust
  struct ApplyFstabEditArgs {
      proposed_content: String,
      expected_current_sha256: String,
      source_distro_id: String,
      source_version_id: String,
  }
  ```
- Delegates directly to the exact same internal helper with `AllowlistedConfigId::Fstab` and `validate_fstab`.
- Extra `fstab` safety invariant (additional check beyond `validate_fstab`):
  - Proposed `/etc/fstab` must still contain an active (non-comment) root mount entry (`mount_point == "/"`). Refusing to write an `/etc/fstab` that drops `/` prevents an unbootable system!
- `rollback()` validates a dedicated `FstabEditRollbackHandle { pre_edit_backup_id: BackupId }` (hardcoded to `"fstab"`), enforces `pre_edit.resource_id == "fstab"`, and restores via `BackupStore::restore_backup`.

### 5.7 New Operation: `boot.initramfs.rebuild`
- Metadata:
  - `id`: `"boot.initramfs.rebuild"`
  - `version`: `"1.0.0"`
  - `polkit_action_id`: `POLKIT_BOOT_REPAIR`
  - `risk`: `RepairRisk::High`
  - `requires_backup`: `true`
  - `rollback_supported`: `true`
  - `supports_verification`: `true`
  - `idempotency`: `IdempotencyClass::NonIdempotent`
  - `timeout_seconds`: `120` (fits inside `DbusAgentClient::execution_timeout_for`'s `[30, 150]` clamp -> `130s` client deadline)
  - `audit_class`: `"boot.initramfs_rebuild"`
- Strict arguments (`#[serde(deny_unknown_fields)]`):
  ```rust
  struct InitramfsRebuildArgs {
      kernel_version: String,
  }
  ```
- Strict `kernel_version` validation:
  - Length `1..=128`, starts with ASCII alphanumeric, contains only `[A-Za-z0-9._+-]`, never starts with `-`, never contains `..`, `/`, `\`, or whitespace.
- Rebuilder backend selection (strictly deterministic from host distro + allowlisted binary existence under `ctx.config_root`):
  - Ubuntu / Debian / LinuxMint / Pop: `"/usr/sbin/update-initramfs"` with `["-u", "-k", kernel_version]` when `boot/initrd.img-<ver>` already exists, or `["-c", "-k", kernel_version]` when creating a missing image.
  - Fedora / Rocky / AlmaLinux / openSUSE*: `"/usr/bin/dracut"` with `["--force", "/boot/initramfs-<ver>.img", kernel_version]`, expected rel path `boot/initramfs-<ver>.img`.
  - Arch (`mkinitcpio`): explicitly returns `ErrorCode::CapabilityUnavailable` in this milestone until preset resolution (`/etc/mkinitcpio.d/*.preset`) is designed.
  - Unknown distro or missing binary -> `ErrorCode::CapabilityUnavailable`.
  - *Note on `config_root`:* In production `config_root` is `/`, and `DirectHostExecutor` always checks `ALLOWED_BINARIES`. For binary existence checks during preflight/selection, check `config_root.join(binary_without_leading_slash)`.
- Preflight & safety checks (re-run inside `execute()` so direct D-Bus calls cannot bypass):
  1. Verify `config_root` and `backup_store` exist.
  2. Verify kernel image `boot/vmlinuz-<kernel_version>` exists as a regular file under `config_root` (no symlink traversal).
  3. Inspect existing initramfs image (if present) via `BackupStore::read_safe_file_with_limit(..., MAX_INITRAMFS_BACKUP_BYTES)`? Wait — better to inspect size via metadata/stat in `create_backup_with_limit` without reading 256 MiB twice during preflight! Checking `existing_size` (via `fs::symlink_metadata` rejecting symlinks, checking `<= MAX_INITRAMFS_BACKUP_BYTES`) is fast and exact.
  4. Check free space in `<config_root>/boot` via `ld_backup::available_bytes_on_dir`: require at least `std::cmp::max(existing_size.saturating_mul(2), 128 * 1024 * 1024)` bytes (`128 MiB` floor). Reject with `ErrorCode::PreconditionFailed` if insufficient.
- Execute:
  1. If prior initramfs exists, capture verified backup with `store.create_backup_with_limit(root, initramfs_rel, &format!("initramfs:{kernel_version}"), ctx.transaction_id, ctx.now, MAX_INITRAMFS_BACKUP_BYTES)`.
     - *Design check:* `ld-backup`'s `validate_resource_id` allows `A-Za-z0-9._:-`; `+` is valid in kernel versions (e.g., `6.8.0-155+custom`)! Replace `+`? Better: update `validate_resource_id` in `ld-backup` or compute resource ID using `initramfs:<sha256_prefix_16>` (or allow `+` in `validate_resource_id`). Allowing `b'+'` in `validate_resource_id` is 1 character and keeps resource IDs readable and unambiguous.
  2. Invoke `self.executor.run(program, &args, Duration::from_secs(120)).await?`. If `exit_code != 0`, return `ErrorCode::OperationFailed` (and note the prior image backup ID in the summary/details if one was taken).
  3. Verify the generated initramfs image exists, is a regular non-symlink file, is non-empty, and is readable via `BackupStore::read_safe_file_with_limit` (or stat + header check). If missing/empty and a prior backup exists, restore the prior backup immediately before returning `ErrorCode::OperationFailed`.
  4. Return `OperationResult { summary, changed_resources: [format!("initramfs:{kernel_version}")], rollback_handle }` where `rollback_handle` is:
     - `Some(json!({ "pre_rebuild_backup_id": backup.id, "kernel_version": kernel_version, "initramfs_rel_path": initramfs_rel }))` when a prior image existed and was backed up.
     - `None` when no prior image existed (`had_prior_image == false`), so callers honestly know there is no prior image to roll back to.
- `verify()`: verifies `boot/initramfs-<ver>.img` or `boot/initrd.img-<ver>` (matching the host distro's convention) exists, is a regular non-symlink file, is non-empty (`size > 0`), and `<= MAX_INITRAMFS_BACKUP_BYTES`.
- `rollback()`: parses strict `InitramfsRollbackHandle { pre_rebuild_backup_id: BackupId, kernel_version: String, initramfs_rel_path: String }`, re-validates `kernel_version` and checks `initramfs_rel_path` matches the exact allowlisted path for `kernel_version` (`boot/initrd.img-<ver>` or `boot/initramfs-<ver>.img`), checks `backup.resource_id == format!("initramfs:{kernel_version}")`, and calls `store.restore_backup_with_limit(&backup, root, &initramfs_rel_path, MAX_INITRAMFS_BACKUP_BYTES)`.

### 5.8 `ld-agent`, `ld-agent-client`, `ld-app-service`, & `ld-repair` Integration
- `OperationRegistry::with_privileged_offline_operations` registers all **7** ops (sorted):
  1. `boot.initramfs.rebuild` (`High`, `boot-repair`)
  2. `file.apply_config_edit` (`Medium`, `storage-recovery`)
  3. `file.apply_fstab_edit` (`High`, `boot-repair`)
  4. `file.backup_config` (`Informational`, `storage-recovery`)
  5. `file.restore_config_backup` (`Medium`, `storage-recovery`)
  6. `network.dns.flush_cache` (`Low`, `service-control`)
  7. `systemd.system_service.restart` (`Medium`, `service-control`)
- `OperationRegistry::with_default_operations` includes the same 3 new ops alongside the existing 8 (`11` total).
- Check `crates/ld-operation-registry/src/lib.rs` `validate_operation_call`: keep `validate_safe_strings` on all fields/ops, with a single explicit exemption for the top-level `"proposed_content"` field on `file.apply_config_edit` and `file.apply_fstab_edit` so valid newlines and `#`/`;` comments pass while `op.validate_arguments` enforces `\0`/control-char rejection and syntax checks.
- **`ld-agent` preflight wiring:** Keep synchronous `AgentCore::check_operation` unchanged for existing direct callers/tests, and add `pub async fn check_operation_with_preflight(&self, req: &CheckOperationRequest) -> CheckOperationResponse` called by the async D-Bus `AgentDbusInterface::check_operation` handler. When `self.op_registry` is present, it validates arguments via `op_registry.validate_operation_call` and invokes `op.preflight(&req.arguments, &ctx)` (using a fresh correlation/tx/step ID and current timestamp), returning `allowed: false` with safe redacted reasons on validation/preflight failure — preventing remote callers from burning a Polkit prompt or journal entry on stale CAS, bad syntax, cross-distro mismatch, or low `/boot` space.
- **`TOKEN_TTL` preserved (`60s`):** Keep `ld-agent`'s `TOKEN_TTL = Duration::from_secs(60)` untouched. `boot.initramfs.rebuild` performs its own immediate in-op restore if the generated output is missing/empty; if a separate `ld-repair` rollback triggers more than `60s` after authorization, it honestly fails with `AuthorizationExpired` and instructs the user to re-authorize a fresh restore/rollback transaction.
- **`DbusAgentClient` timeout wiring:** Keep `DbusAgentClient::new` (`40s` default) and `DbusAgentClient::execution_timeout_for` (`[30, 150]` clamp) unchanged. Where `ld-app-service` constructs the production `DbusAgentClient` for the privileged registry, pass `DbusAgentClient::with_timeouts(conn, read, auth, DbusAgentClient::execution_timeout_for(max_op_timeout))` (`130s` for `boot.initramfs.rebuild`'s `120s` budget).
- **`ld-repair`:** `mutated_any` already treats every op except `systemd.user_service.inspect` and `file.backup_config` as mutating. Each new op captures its own pre-edit/pre-rebuild backup inside `execute()` and rolls itself back via `rollback()`, matching `ld-repair`'s existing same-op rollback check and multiset capability tokens. Playbooks using `file.apply_fstab_edit` or `boot.initramfs.rebuild` automatically trigger `CONFIRM HIGH RISK REPAIR`, impact disclosure, and recovery guidance in `ld-repair::enforce_risk_policy`.

### 5.9 Existing Callers & Tests Impacted
- `crates/ld-operation-registry/src/lib.rs`: update `privileged_offline_and_user_session_registries_split_and_list_metadata` test (`4` -> `7` offline ops).
- `crates/ld-agent/tests/registry_and_polkit_tests.rs`: check if it asserts the exact list/count of `with_privileged_offline_operations`.
- `crates/ld-collectors/tests/system_files_tests.rs`: update `ALLOWLISTED_CONFIG_PATHS` assertion to include `"/etc/systemd/resolved.conf"`.
- `crates/ld-backup/tests/`: add tests for `write_safe_file_preserving_stat`, `create_backup_with_limit`, `restore_backup_with_limit`, and `available_bytes_on_dir`.
- `crates/ld-operation-registry/tests/` (new focused test file `phase4_mutating_ops_tests.rs`): test all 3 ops end-to-end with temp roots, mock `HostExecutor`, backup verification, CAS mismatch, cross-distro rejection, syntax errors, missing `/` in `fstab`, `initramfs` low-space / missing-prior / rollback / verify paths, and `validate_operation_call` with `#`, `;`, and `\n` in `proposed_content`.
- `README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, `CHANGELOG.md`: update in sync with the 3 new operations, `LdSoConf`, `ld-backup` additions, Polkit mapping, and explicit note that live Polkit/QEMU VM verification of the 3 new mutators remains pending.

## 6. Design Calls Made (for User Review)
- **Initramfs backup ceiling:** `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB` (separate from `MAX_BACKUP_BYTES = 16 MiB` for `/etc` configs), plus `/boot` free-space floor of `max(existing_size * 2, 128 MiB)`.
- **Missing prior initramfs rollback:** When `boot.initramfs.rebuild` creates a previously missing image (`-c`), `rollback_handle` is `None` (never deletes the only initramfs image).
- **Host distro lookup:** Read `etc/os-release` (fallback `usr/lib/os-release`) directly under `ctx.config_root` instead of adding untrusted distro fields to `OperationContext`.
- **No-op config edit:** Succeeds with `changed_resources: []`, `rollback_handle: None`, and no redundant backup.
- **`MAX_EDIT_CONTENT_BYTES = 256 KiB`:** Lowered from `1 MiB` so JSON-escaped payloads always fit comfortably inside `ld-agent-protocol`'s frozen `1 MiB` `MAX_PAYLOAD_BYTES` wire cap without changing three crates.
- **Scoped rollback handles:** `file.apply_config_edit::rollback()` restricts `config_id` to `EditableConfigId`, and `file.apply_fstab_edit::rollback()` is hardcoded to `fstab`, preserving the `storage-recovery` vs `boot-repair` privilege boundary.
- **Initramfs timeout (`120s`) & `TOKEN_TTL` (`60s`):** `boot.initramfs.rebuild` runs within `DbusAgentClient::execution_timeout_for(120)` (`130s`, inside the existing `150s` cap) configured via `DbusAgentClient::with_timeouts` in `ld-app-service`; `TOKEN_TTL = 60s` remains untouched (in-op restore handles bad output immediately, post-60s rollback requires re-authorization).
- **Async D-Bus preflight:** `AgentCore::check_operation_with_preflight` runs `validate_operation_call` + `op.preflight()` over D-Bus while leaving sync `AgentCore::check_operation` unchanged.
- **Arch `mkinitcpio` deferred:** Explicitly returns `CapabilityUnavailable` until preset resolution (`/etc/mkinitcpio.d/*.preset`) is designed.
- **Extra `fstab` guard:** Rejects any proposed `/etc/fstab` lacking an active `/` mount entry.
- **`validate_safe_strings` exemption:** Exempt only top-level `proposed_content` on `file.apply_config_edit` and `file.apply_fstab_edit` so valid newlines and `#`/`;` comments pass while keeping `\0` and other control chars rejected.
- **`/etc/systemd/resolved.conf` in `ALLOWLISTED_CONFIG_PATHS`:** Added so `build_config_diff_preview` covers all 5 editable config targets uniformly (while `/etc/resolv.conf` stays preview-only).
- **`validate_resource_id` allowing `+`:** Permits Debian/Ubuntu kernel versions containing `+` in `initramfs:<kernel_version>` backup resource IDs.

## 7. What's Left to the Builder
- Exact internal helper module decomposition inside `crates/ld-operation-registry/src/` (e.g., splitting Phase 4 ops into `phase4_ops.rs` to keep `lib.rs` readable and well under ~2000 lines).
- Exact wording of redacted error/summary strings (preserving no-secret/no-path-leak hygiene).
- Exact test fixture construction in `ld-backup/tests/` and `ld-operation-registry/tests/phase4_mutating_ops_tests.rs`.

## 8. Verification Plan
- `cargo fmt --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace`
- Disclose explicitly in docs and final report that live QEMU/KVM Polkit VM verification for `file.apply_config_edit`, `file.apply_fstab_edit`, and `boot.initramfs.rebuild` (plus native Qt 6/QML linking) has not yet been executed and should run in a follow-up VM pass before shipping.
