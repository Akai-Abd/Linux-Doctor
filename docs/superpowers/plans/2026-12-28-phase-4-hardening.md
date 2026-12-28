# Phase 4 Hardening Gaps Implementation Plan

**Base commit:** `eba723d` (`main`)
**Branch:** `fix/phase4-hardening`
**Goal:** Close the two remaining Phase 4 hardening gaps on Ubuntu/Debian and Fedora/openSUSE:
1. Enforce runtime `lsinitramfs` / `lsinitrd` archive and kernel-module verification inside `boot.initramfs.rebuild` (`execute()` fails closed and auto-restores prior backup; `verify()` validates archive contents instead of file size alone).
2. Tighten `packaging/systemd/linux-doctor-agent.service` with `DevicePolicy=closed` and minimal read-only `DeviceAllow=block-* r`, verify live across all three Ubuntu 24.04 LTS QEMU/KVM VM suites (`M1`–`M6`, `T1`–`T7`, `R1`–`R6`), and update all four canonical docs.

## Global Constraints

- Never weaken `O_NOFOLLOW` symlink checks, `ALLOWED_BINARIES` static paths, or `CAP_MKNOD` exclusion.
- Never shell out (`/bin/sh` prohibited); invoke fixed binary paths via `HostExecutor`.
- Never log or return raw `lsinitramfs`/`lsinitrd` stdout in `OperationResult::summary` or error messages — include only compact counts/booleans and safe redacted text.
- `MAX_COMMAND_OUTPUT_BYTES` remains `64 * 1024` for normal commands; only `run_with_output_limit` raises the cap (defensively clamped to `MAX_INSPECTION_OUTPUT_BYTES = 16 * 1024 * 1024`) for initramfs archive inspection so large real archives are not truncated at 64 KiB.
- Do not change D-Bus interface, Polkit action IDs, operation IDs, SQLite migrations, or `Cargo.toml`/`Cargo.lock` dependencies.
- Keep `DevicePolicy=closed` + `DeviceAllow=block-* r` paired with `PrivateDevices=false` (`CAP_MKNOD` omitted; `ProtectKernelModules=false` read-only under `ProtectSystem=strict`; `SystemCallFilter=~@module` on its own line; `ProtectProc=invisible` + `ProcSubset=all`).
- Canonical doc updates (`README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, `CHANGELOG.md`) must record only verified outputs and counts.

## Task 1: Runtime `lsinitramfs` / `lsinitrd` validation in `ld-operation-registry`

**Files:**
- `crates/ld-operation-registry/src/lib.rs`
- `crates/ld-operation-registry/src/phase4_ops.rs`
- `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs`

**Requirements:**
1. In `crates/ld-operation-registry/src/lib.rs`:
   - Add `"/usr/bin/lsinitramfs"` and `"/usr/bin/lsinitrd"` to `ALLOWED_BINARIES`.
   - Add `const MAX_INSPECTION_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;` (16 MiB).
   - Add a backward-compatible default method on `HostExecutor`:
     ```rust
     async fn run_with_output_limit(
         &self,
         program: &'static str,
         args: &[String],
         timeout: Duration,
         max_output_bytes: u64,
     ) -> Result<CommandOutput, AppError> {
         let _ = max_output_bytes;
         self.run(program, args, timeout).await
     }
     ```
   - Override `run_with_output_limit` on `DirectHostExecutor`, validating `ALLOWED_BINARIES.contains(&program)` and clamping `max_output_bytes.clamp(1, MAX_INSPECTION_OUTPUT_BYTES)` before calling `run_direct_blocking(program, &owned_args, timeout, limit)`.
   - Refactor `run_direct_blocking` and `spawn_bounded_reader` to take `max_output_bytes: u64`; `DirectHostExecutor::run` passes `MAX_COMMAND_OUTPUT_BYTES`.

2. In `crates/ld-operation-registry/src/phase4_ops.rs`:
   - Define `const MAX_INITRAMFS_LISTING_BYTES: u64 = 16 * 1024 * 1024;` and `const INITRAMFS_INSPECT_TIMEOUT_SECS: u64 = 30;`.
   - Add `InitramfsInspectionSummary { entries: usize, module_count: usize, has_fsck: bool, has_mtab: bool }`.
   - Add `inspector_program(backend: InitramfsBackend) -> &'static str`:
     - `InitramfsBackend::UpdateInitramfs => "/usr/bin/lsinitramfs"`
     - `InitramfsBackend::Dracut => "/usr/bin/lsinitrd"`
   - Add `parse_initramfs_listing(backend: InitramfsBackend, kernel_version: &str, stdout: &str) -> InitramfsInspectionSummary`:
     - For each non-empty trimmed line:
       - If `backend == InitramfsBackend::Dracut`: extract the archive path from `ls -l`-style output (take the path token before `" -> "` if a symlink arrow is present, otherwise the last whitespace-delimited field; skip header/divider lines that don't look like archive entries if needed, or safely count matching paths — ensure valid `lsinitrd` rows ending in `usr/lib/modules/<kver>/...ko*`, `usr/sbin/fsck`, `sbin/fsck`, `etc/mtab` are matched cleanly and symlink targets like `etc/mtab -> /proc/self/mounts` extract `etc/mtab`).
       - If `backend == InitramfsBackend::UpdateInitramfs`: take the trimmed line (strip optional leading `"./"`).
       - Strip optional leading `"./"` for both backends.
       - Increment `entries`.
       - Match module: `(path.starts_with("usr/lib/modules/{kver}/") || path.starts_with("lib/modules/{kver}/")) && path.contains(".ko")`.
       - Match `has_fsck`: `path == "usr/sbin/fsck" || path == "sbin/fsck"`.
       - Match `has_mtab`: `path == "etc/mtab"`.
   - Add `inspect_initramfs_archive(executor, backend, root, initramfs_rel, kernel_version, remaining_timeout) -> Result<InitramfsInspectionSummary, AppError>`:
     - Validate `inspect_regular_file_nofollow(root, initramfs_rel)` returns `Some(size)` with `0 < size <= max_initramfs_bytes_u64()`.
     - Check `root.join(inspector.trim_start_matches('/')).is_file()` — if missing, return `op_error(ErrorCode::CapabilityUnavailable, "Required initramfs inspection tool is unavailable.")`.
     - Run `executor.run_with_output_limit(inspector, &[abs_path], inspect_timeout, MAX_INITRAMFS_LISTING_BYTES).await?` where `inspect_timeout = remaining_timeout.min(Duration::from_secs(INITRAMFS_INSPECT_TIMEOUT_SECS))` (if `inspect_timeout.is_zero()`, return `OperationTimeout`).
     - If `output.exit_code != 0`, return `op_error(ErrorCode::OperationFailed, "Initramfs archive inspection failed.")`.
     - Check if `output.stdout.len() as u64 >= MAX_INITRAMFS_LISTING_BYTES` → fail closed with `op_error(ErrorCode::OperationFailed, "Initramfs archive listing exceeded inspection limit.")`.
     - Parse listing via `parse_initramfs_listing(backend, kernel_version, &output.stdout)`.
     - Check required invariants:
       - `entries > 0`
       - `module_count > 0`
       - `has_fsck`
       - For `UpdateInitramfs`: also require `has_mtab` (do not mandate `etc/mtab` for `Dracut` where `/proc/mounts` may be used directly).
     - If any invariant fails, return `op_error(ErrorCode::OperationFailed, "Generated initramfs archive is missing required boot content.")` with safe `details` JSON containing `{ "entries", "module_count", "has_fsck", "has_mtab" }` (no raw listing).
   - Note: check `BootInitramfsRebuildOp::execute()`:
     - Track `started_at = Instant::now()` before running the rebuild binary.
     - Compute `remaining = timeout.saturating_sub(started_at.elapsed())`.
     - Keep `is_valid_initramfs_image(root, &prepared.plan.initramfs_rel)` check, then run `inspect_initramfs_archive(...)`. On any error, call `attach_backup_or_restore(...)` so a stripped/corrupt rebuilt archive is immediately auto-restored to the prior backup!
     - Include compact counts in `OperationResult::summary` (e.g. `format!("Rebuilt initramfs for kernel {kernel_version} ({} entries, {} modules).", summary.entries, summary.module_count)`).
   - Note: check `BootInitramfsRebuildOp::verify()`:
     - First check `inspect_regular_file_nofollow(root, &plan.initramfs_rel)?` is `Some(size)` with `0 < size <= max_bytes`; if not, return `Ok(false)`.
     - Then run `inspect_initramfs_archive(...)`: if `Ok(_)` return `Ok(true)`; if `Err(err)` with `err.code == ErrorCode::OperationFailed` return `Ok(false)`; propagate `CapabilityUnavailable`/`OperationTimeout`/`BackupFailed`.
   - Wait: verify `select_initramfs_plan` is untouched for existing rebuild behavior.

3. In `crates/ld-operation-registry/tests/phase4_mutating_ops_tests.rs`:
   - Update existing initramfs test fixtures to include dummy `usr/bin/lsinitramfs` (or `usr/bin/lsinitrd`) and stub realistic output in `MockExecutor` (including verifying `abs_path` argument).
   - Add targeted unit tests:
     - `execute` fails closed and auto-restores prior backup when `lsinitramfs` reports `0` matching kernel modules.
     - `execute` fails closed and auto-restores prior backup when `lsinitramfs` is missing `usr/sbin/fsck`.
     - `execute` fails closed and auto-restores prior backup when `lsinitramfs` is missing `etc/mtab` (`UpdateInitramfs`).
     - `execute` fails closed and auto-restores prior backup when `lsinitramfs` exits non-zero.
     - `verify()` returns `false` for a non-empty archive missing modules, and `true` for a valid archive.
     - `parse_initramfs_listing` / `Dracut` `lsinitrd` parsing handles `ls -l` columns, `->` symlink targets (`etc/mtab -> /proc/self/mounts`), and `.ko.xz`/`.ko.zst`.
     - `DirectHostExecutor::run_with_output_limit` does not truncate stdout > 64 KiB when a higher limit is passed (use `/usr/bin/lsinitramfs` or test helper — wait: `ALLOWED_BINARIES` prevents arbitrary scripts, so test `run_direct_blocking` directly in a `#[cfg(test)]` unit test inside `crates/ld-operation-registry/src/lib.rs` using `/bin/sh` or `/usr/bin/python3`? Better: use `/usr/bin/head` or a tiny `#[cfg(test)]` helper calling `run_direct_blocking` with `std::env::current_exe()` or `/usr/bin/printf`! No `/bin/sh` needed — `run_direct_blocking` with a `max_output_bytes` parameter tested via `spawn_bounded_reader` over an `std::io::Cursor` buffer of 128 KiB tests exact truncation boundary cleanly and portably with zero external binary assumptions!).

4. Verify Task 1:
   - `cargo test -p ld-operation-registry`
   - `cargo clippy -p ld-operation-registry --all-targets -- -D warnings`
   - `cargo fmt --check`
   - Commit cleanly on `fix/phase4-hardening`.

## Task 2: Tighten `linux-doctor-agent.service` (`DevicePolicy=closed` + `DeviceAllow=block-* r`) & update VM assertions

**Files:**
- `packaging/systemd/linux-doctor-agent.service`
- `tests/vm/run_phase4_mutators_vm_tests.sh`
- `tests/vm/run_polkit_vm_tests.sh`
- `tests/vm/run_release_vm_tests.sh`

**Requirements:**
1. In `packaging/systemd/linux-doctor-agent.service`:
   - Under `PrivateDevices=false`, add:
     ```ini
     DevicePolicy=closed
     DeviceAllow=block-* r
     ```
   - Update the explanatory comment so it accurately describes `DevicePolicy=closed` + `DeviceAllow=block-* r` (real `/dev` visible for initramfs `fsck` block probing while cgroup devices controller allows only systemd's built-in pseudo-devices and read-only block devices; `CAP_MKNOD` omitted).
2. In `tests/vm/run_phase4_mutators_vm_tests.sh`, `tests/vm/run_polkit_vm_tests.sh`, and `tests/vm/run_release_vm_tests.sh`:
   - Include `-p DevicePolicy -p DeviceAllow` in `systemctl show` (where present).
   - Add `assert_prop DevicePolicy closed` and assert `DeviceAllow` equals `block-* r` (note: check exact `systemctl show -p DeviceAllow --value` formatting in the live VM — systemd prints `block-* r` or newline-separated if multiple).
3. In `tests/vm/run_phase4_mutators_vm_tests.sh`:
   - Also check `M6` logs `INITRD_CONTENTS_AFTER_REBUILD` and note runtime `lsinitramfs` now runs inside the agent itself (no script change needed unless checking summary format).
4. Check `bash -n` on all 3 scripts, commit on `fix/phase4-hardening`.
5. Run live verification:
   - `cargo test --workspace`
   - `cargo fmt --check && cargo clippy --workspace --all-targets -- -D warnings`
   - Build debug `privileged-agent`, `polkit_vm_client`, `phase4_mutators_vm_client` and run `tests/vm/run_phase4_mutators_vm_tests.sh` and `tests/vm/run_polkit_vm_tests.sh`.
   - Build release `x86_64-unknown-linux-gnu` `privileged-agent` + `ld-desktop` and run `tests/vm/run_release_vm_tests.sh`.
   - If the live VM reveals `DeviceAllow=block-* r` needs an adjustment (e.g. a specific pseudo-device or formatting quirk), fix minimally and re-run all 3 suites.

## Task 3: Canonical Documentation Updates

**Files:**
- `README.md`
- `Linux-Doctor-PRD.md`
- `Linux-Doctor-TDD.md`
- `CHANGELOG.md`

**Requirements:**
- Update affected sections proportionally with:
  - `DevicePolicy=closed` + `DeviceAllow=block-* r` sandbox hardening and verified live VM properties (`M1`–`M6`, `T1`–`T7`, `R1`–`R6`).
  - Runtime `lsinitramfs` (`/usr/bin/lsinitramfs`) / `lsinitrd` (`/usr/bin/lsinitrd`) inspection in `phase4_ops.rs` (`ALLOWED_BINARIES`, `HostExecutor::run_with_output_limit`, `MAX_INSPECTION_OUTPUT_BYTES = 16 MiB`, fail-closed auto-restore on missing modules/`fsck`/`etc/mtab`).
  - Exact verified `cargo test --workspace` count and VM run timings/metrics.
  - Note remaining open items accurately (Fedora/openSUSE `dracut` live VM pass, Arch `mkinitcpio`, kernel/driver/bootloader mutations, native Qt 6/QML linking).
