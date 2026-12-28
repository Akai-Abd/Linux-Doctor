# Phase 4 — Advanced Recovery (Read-Only + Planning First) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver the read-only inspection, config diff preview, kernel-downgrade/driver/filesystem safety planning, offline recovery guides, deterministic safety rules, and `Boot & Kernel` UI wiring for Phase 4 (Advanced Recovery) with zero new dependencies and zero new privileged mutations.

**Architecture:** Extend `ld-collectors` with read-only allowlisted probe guards (`dkms`, `bootctl`, `efibootmgr`, `mokutil`, `ldconfig`), two new collectors (`SystemFilesCollector`, `KernelBootCollector`), and pure planning/guide helpers (`recovery_plan.rs`, reusing `storage::check_filesystem_repair_preconditions`). Add deterministic safety/honesty rules in `ld-rules::recovery_rules` (exported via `core_rules_for_category`), then wire everything into `ld-app-service` (`BootKernelScreenDto`) and `apps/desktop/qml/pages/BootKernelPage.qml`.

**Tech Stack:** Rust edition `2024` (`1.95.0` toolchain, MSRV `1.89`), existing workspace dependencies only (`serde`, `serde_json`, `sha2`, `tokio`, `async-trait`), declarative Qt 6/QML.

**Spec:** `docs/superpowers/specs/2026-12-28-phase-4-advanced-recovery-design.md`

## Global Constraints

- Zero new external crates (`Cargo.lock` must remain unchanged).
- Zero SQLite schema changes (`migrations/0001`–`0003` untouched).
- Zero changes to `apps/privileged-agent`, `packaging/polkit/`, or `DiagnosticCategory` enum variants.
- `unsafe_code = "forbid"`, `missing_docs = "warn"`, `cargo clippy --workspace --all-targets -- -D warnings`, and `cargo fmt --check` must stay clean.
- No shell invocation anywhere; `ProbeRunner` must strictly validate read-only absolute paths and arguments (`SystemProbeRunner` on host root `/` only, `NoopProbeRunner` for fixture roots).
- All file reads use bounded reads (`ld_platform::read_bounded_file`); all emitted free-text passes through `ld_config::redact_text`; never emit `/etc/machine-id` value or unredacted sensitive config lines in `Public` evidence.
- Never allow recursive `chmod`/`chown`, cross-distro config replacement, removal of running kernel or last fallback kernel, or unverified healthy claims when evidence is missing/unreadable.
- Always emit `boot.bootloader_write_performed = false`, `system.files.recursive_permission_changes_allowed = false`, and `auto_executed = false` on recovery plans.
- Every `Frame` block in `apps/desktop/qml/` must use `contentItem:` and proper `Accessible.*` properties, with zero direct SQLite/D-Bus/process references.
- Follow `AGENTS.md` mandatory documentation rule: update `README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, and `CHANGELOG.md` in the final task.

## Review Focus

- **Malformed or symlink-escaping paths in `build_config_diff_preview`:** Paths with `..`, `.`, relative segments, trailing slashes, or non-allowlisted config targets (e.g., `/etc/shadow`) must be rejected before diffing, and cross-distro source metadata must fail closed with `ErrorCode::UnsafeOperation`.
- **Single-kernel or missing-initramfs downgrade requests:** `plan_kernel_downgrade` must block removing the running kernel, block leaving fewer than 1 distinct viable fallback kernel, and block targeting a kernel without an initramfs — even when `has_boot_backup == true`.
- **Truncated or malformed `SecureBoot-*` EFI variable bytes:** Fewer than 5 bytes or unexpected byte values must report `"unavailable"` honestly instead of panicking or guessing `"disabled"`.
- **Broken or world-writable `/etc/resolv.conf` / `/etc/fstab`:** `SystemFilesCollector` must detect broken symlinks (via `symlink_metadata`, not `is_file()`), flag world-writable permissions (`mode & 0o002 != 0`), and keep `/etc/machine-id` contents completely out of emitted evidence.
- **Mutating probe flags for new binaries:** `efibootmgr -c`/`-B`/`-o`, `dkms install`/`remove`, `bootctl install`/`update`, `mokutil --import`, and `ldconfig` without `-p` must all be rejected by `validate_probe_request` with `ProbeStatus::Unsupported`.

---

### Task 1: Read-Only Probe Allowlist Guards for Phase 4 Binaries

**Files:**
- Modify: `crates/ld-collectors/src/probe.rs`
- Test: `crates/ld-collectors/tests/probe_allowlist_phase4_tests.rs` (new focused test file)

**Interfaces:**
- Consumes: existing `READ_ONLY_ALLOWED_BINARIES`, `validate_probe_request`, `ProbeRequest` in `crates/ld-collectors/src/probe.rs`.
- Produces: extended `READ_ONLY_ALLOWED_BINARIES` including `"/usr/bin/dkms"`, `"/usr/bin/bootctl"`, `"/usr/bin/efibootmgr"`, `"/usr/bin/mokutil"`, `"/usr/sbin/ldconfig"`, `"/usr/bin/ldconfig"`, with strict read-only argument validators in `validate_probe_request`.

- [ ] **Step 1: Write failing tests in `crates/ld-collectors/tests/probe_allowlist_phase4_tests.rs`**
  - Verify allowed invocations pass `validate_probe_request`:
    - `/usr/bin/dkms` with `["status"]`
    - `/usr/bin/bootctl` with `["status", "--no-pager"]` and `["list", "--no-pager"]`
    - `/usr/bin/efibootmgr` with `[]` and `["-v"]`
    - `/usr/bin/mokutil` with `["--sb-state"]`
    - `/usr/sbin/ldconfig` and `/usr/bin/ldconfig` with `["-p"]`
  - Verify mutating/disallowed invocations fail `validate_probe_request`:
    - `/usr/bin/dkms` with `["install", "nvidia/1.0"]`, `["remove", "x"]`, `[]`
    - `/usr/bin/bootctl` with `["install"]`, `["update"]`, `["set-default", "x"]`
    - `/usr/bin/efibootmgr` with `["-c"]`, `["-B", "-b", "0001"]`, `["-o", "0001"]`, `["-n", "0001"]`
    - `/usr/bin/mokutil` with `["--import", "key.der"]`, `["--disable-validation"]`
    - `/usr/sbin/ldconfig` with `[]`, `["-f", "/tmp/x"]`, `["/tmp"]`

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ld-collectors --test probe_allowlist_phase4_tests`
  - Expected: FAIL because new binaries are not yet allowlisted.

- [ ] **Step 3: Implement allowlist additions and strict argument guards in `crates/ld-collectors/src/probe.rs`**
  - Add the 6 absolute paths to `READ_ONLY_ALLOWED_BINARIES`.
  - Add `validate_dkms_args`, `validate_bootctl_args`, `validate_efibootmgr_args`, `validate_mokutil_args`, and `validate_ldconfig_args` and invoke them from `validate_probe_request`.

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p ld-collectors --test probe_allowlist_phase4_tests && cargo test -p ld-collectors --lib`
  - Expected: PASS, zero warnings.

- [ ] **Step 5: Commit**
  - `git add crates/ld-collectors/src/probe.rs crates/ld-collectors/tests/probe_allowlist_phase4_tests.rs && git commit -m "feat(ld-collectors): allowlist read-only Phase 4 boot and linker probes"`

---

### Task 2: System Files Collector & Safe Diff Preview Helper

**Files:**
- Create: `crates/ld-collectors/src/system_files.rs`
- Modify: `crates/ld-collectors/src/lib.rs` (export `system_files` module and key types)
- Test: `crates/ld-collectors/tests/system_files_tests.rs`

**Interfaces:**
- Consumes: `Collector`, `CollectorContext`, `ProbeRunner`, `run_probe_bounded`, `emit_probe_evidence`, `make_evidence_with_source`, `ld_platform::read_bounded_file`, `ld_config::redact_text`, `sha2`.
- Produces:
  - `pub const ALLOWLISTED_CONFIG_PATHS: &[&str]` (`"/etc/fstab"`, `"/etc/hosts"`, `"/etc/resolv.conf"`, `"/etc/nsswitch.conf"`, `"/etc/ld.so.conf"`)
  - `pub struct SystemFilesCollector` (`new()`, `with_probe_runner(root, max_bytes, runner)`) implementing `Collector` (`id() == "system.files"`, `category() == DiagnosticCategory::System`)
  - `pub struct ConfigDiffRequest { pub target_path: String, pub current_content: String, pub proposed_content: String, pub host_distro_id: String, pub host_version_id: String, pub source_distro_id: String, pub source_version_id: String }`
  - `pub struct ConfigDiffPreview { pub target_path: String, pub current_sha256: String, pub proposed_sha256: String, pub has_changes: bool, pub unified_diff: String, pub truncated: bool, pub backup_required: bool }`
  - `pub fn build_config_diff_preview(request: &ConfigDiffRequest) -> Result<ConfigDiffPreview, AppError>`
  - Evidence keys emitted: `system.files.checks`, `system.files.issue_count`, `system.files.broken_symlink_count`, `system.files.permission_anomaly_count`, `system.files.ldconfig_library_count` (when probe succeeds), `system.files.recursive_permission_changes_allowed` (`false`).

- [ ] **Step 1: Write failing tests in `crates/ld-collectors/tests/system_files_tests.rs`**
  - Valid fixture root with clean `etc/fstab`, `etc/hosts`, `etc/resolv.conf`, `etc/nsswitch.conf`, `etc/ld.so.conf`, `etc/ld.so.conf.d/00.conf`, and `etc/machine-id` (canary value `"deadbeef0123456789abcdef01234567"`): assert `issue_count == 0`, `recursive_permission_changes_allowed == false`, and assert canary string does NOT appear in ANY emitted evidence record.
  - Malformed `etc/fstab` (bad column count, duplicate mountpoint, invalid `pass` field `9`), `etc/hosts` (invalid IP, missing localhost), `etc/resolv.conf` (invalid nameserver IP, broken symlink), world-writable `etc/fstab` (`0o666` via `PermissionsExt::from_mode`): assert issues, broken symlink count, and permission anomaly count are all accurately detected.
  - `build_config_diff_preview`:
    - Valid change on `/etc/fstab` with matching distro/version produces `has_changes == true`, `backup_required == true`, non-empty `unified_diff`, distinct `current_sha256`/`proposed_sha256`.
    - Cross-distro replacement (`source_distro_id: "fedora"` on `host_distro_id: "ubuntu"`) returns `Err(ErrorCode::UnsafeOperation)`.
    - Non-allowlisted path (`/etc/shadow`), relative path (`etc/fstab`), traversal (`/etc/../etc/fstab`), and trailing slash (`/etc/fstab/`) return `Err` (`UnsafeOperation` or `InvalidArgument`).
    - Oversized diff (`> 200` changed lines) sets `truncated == true` and caps line count.
    - Redaction: secrets/tokens in diff lines are redacted via `ld_config::redact_text`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ld-collectors --test system_files_tests`
  - Expected: FAIL (`system_files` module does not exist).

- [ ] **Step 3: Implement `crates/ld-collectors/src/system_files.rs` and export in `crates/ld-collectors/src/lib.rs`**
  - Keep validators pure and focused (`validate_fstab`, `validate_hosts`, `validate_resolv_conf`, `validate_nsswitch`, `validate_ld_so_conf`, `check_machine_id_metadata`, `build_config_diff_preview`).
  - Use `fs::symlink_metadata` so broken symlinks are detected cleanly instead of silently treated as missing.
  - Ensure `ldconfig -p` probe runs via `run_probe_bounded` only when `resolve_allowlisted_binary` finds it (under `NoopProbeRunner` in fixtures it reports `tool_missing` cleanly).

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p ld-collectors --test system_files_tests`
  - Expected: PASS, zero warnings.

- [ ] **Step 5: Commit**
  - `git add crates/ld-collectors/src/system_files.rs crates/ld-collectors/src/lib.rs crates/ld-collectors/tests/system_files_tests.rs && git commit -m "feat(ld-collectors): add SystemFilesCollector and safe config diff preview"`

---

### Task 3: Kernel, Boot, DKMS, Initramfs, Bootloader, Secure Boot & Driver Mismatch Collector

**Files:**
- Create: `crates/ld-collectors/src/kernel_boot.rs`
- Modify: `crates/ld-collectors/src/lib.rs` (export `kernel_boot` module and key types)
- Test: `crates/ld-collectors/tests/kernel_boot_tests.rs`

**Interfaces:**
- Consumes: `Collector`, `CollectorContext`, `ProbeRunner`, `run_probe_bounded`, `emit_probe_evidence`, `make_evidence_with_source`, `ld_platform::read_bounded_file`, `ld_config::redact_text`.
- Produces:
  - `pub struct InstalledKernel { pub version: String, pub has_initramfs: bool, pub is_running: bool }`
  - `pub struct DkmsEntry { pub module: String, pub version: String, pub kernel: String, pub arch: String, pub status: String }`
  - `pub struct KernelBootCollector` (`new()`, `with_probe_runner(root, max_bytes, runner)`) implementing `Collector` (`id() == "system.boot_kernel"`, `category() == DiagnosticCategory::BootKernel`)
  - `pub fn parse_secure_boot_efivar(bytes: &[u8]) -> &'static str` (exact 5-byte check: `1` -> `"enabled"`, `0` -> `"disabled"`, else `"unavailable"`)
  - `pub fn parse_dkms_status(output: &str) -> Vec<DkmsEntry>`
  - `pub fn decode_kernel_taint(taint: u64) -> Vec<&'static str>`
  - Evidence keys emitted: `boot.kernel.running`, `boot.kernel.status`, `boot.kernels.installed`, `boot.kernels.missing_initramfs_count`, `boot.modules.status`, `boot.modules.loaded_count`, `boot.modules.preview`, `boot.kernel.taint_value`, `boot.kernel.taint_flags`, `boot.dkms.status`, `boot.dkms.entries`, `boot.driver_mismatch_count`, `boot.driver_mismatches`, `boot.firmware_mode`, `boot.secure_boot.status`, `boot.bootloader.kind`, `boot.bootloader.entry_count`, `boot.bootloader.status`, `boot.bootloader_write_performed` (`false`).

- [ ] **Step 1: Write failing tests in `crates/ld-collectors/tests/kernel_boot_tests.rs`**
  - Full fixture root with `proc/sys/kernel/osrelease` (`6.8.0-45-generic`), `boot/vmlinuz-6.8.0-45-generic`, `boot/initrd.img-6.8.0-45-generic`, `boot/vmlinuz-6.8.0-40-generic` (NO initramfs!), `proc/modules`, `proc/sys/kernel/tainted` (`4096`), `boot/loader/loader.conf`, `sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c` (`[6, 0, 0, 0, 1]`):
    - Asserts running kernel, 2 installed kernels, `missing_initramfs_count == 1`, `loaded_count`, taint flag contains `"unsigned_module"`, `firmware_mode == "uefi"`, `secure_boot.status == "enabled"`, `bootloader.kind == "systemd-boot"`, `boot.bootloader_write_performed == false`.
  - Truncated/malformed `SecureBoot-*` bytes (`[]`, `[6, 0, 0]`, `[6, 0, 0, 0, 2]`): `parse_secure_boot_efivar` returns `"unavailable"` without panicking.
  - Mocked `dkms status` output with `nvidia/550.100, 6.8.0-40-generic, x86_64: installed` and running kernel `6.8.0-45-generic` (missing DKMS build for running kernel): asserts `driver_mismatch_count == 1` and `driver_mismatches` names `nvidia/550.100`.
  - Empty fixture root: reports `"unavailable"` statuses honestly and `boot.bootloader_write_performed == false` without errors/panics.
  - `grub.cfg` fallback detection (`boot/grub/grub.cfg`) reports `bootloader.kind == "grub"`.
  - `mokutil --sb-state` fallback when EFI var absent reports `"enabled"`/`"disabled"`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ld-collectors --test kernel_boot_tests`
  - Expected: FAIL (`kernel_boot` module does not exist).

- [ ] **Step 3: Implement `crates/ld-collectors/src/kernel_boot.rs` and export in `crates/ld-collectors/src/lib.rs`**
  - Keep `boot/` scanning, module parsing, taint decoding, DKMS parsing, Secure Boot parsing, and bootloader detection cleanly factored and bounded.
  - Use `fs::read` bounded to 64 bytes for `SecureBoot-*` EFI variable so binary payload never fails UTF-8 decoding.

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p ld-collectors --test kernel_boot_tests`
  - Expected: PASS, zero warnings.

- [ ] **Step 5: Commit**
  - `git add crates/ld-collectors/src/kernel_boot.rs crates/ld-collectors/src/lib.rs crates/ld-collectors/tests/kernel_boot_tests.rs && git commit -m "feat(ld-collectors): add KernelBootCollector for kernel, boot, DKMS, and Secure Boot"`

---

### Task 4: Recovery Planners & Offline Emergency-Mode Guides

**Files:**
- Create: `crates/ld-collectors/src/recovery_plan.rs`
- Modify: `crates/ld-collectors/src/lib.rs` (export `recovery_plan` module and key types)
- Test: `crates/ld-collectors/tests/recovery_plan_tests.rs`

**Interfaces:**
- Consumes: `InstalledKernel` from `crate::kernel_boot`, `FilesystemRepairPrecondition` and `check_filesystem_repair_preconditions` from `crate::storage`.
- Produces:
  - `pub enum KernelDowngradeStatus { ReadyForReview, Blocked, Unsupported }`
  - `pub struct KernelDowngradePlan`
  - `pub fn plan_kernel_downgrade(running_kernel: &str, installed: &[InstalledKernel], target_kernel: &str, kernels_to_remove: &[String], distro_id: &str, has_boot_backup: bool) -> KernelDowngradePlan`
  - `pub struct DriverRecoveryPlan`
  - `pub fn plan_driver_recovery(distro_id: &str, mismatches: &[String]) -> DriverRecoveryPlan`
  - `pub struct FilesystemRecoveryPlan`
  - `pub fn plan_filesystem_recovery(mountpoint: &str, mounts_content: &str) -> FilesystemRecoveryPlan`
  - `pub struct RecoveryGuide { pub id: &'static str, pub title: &'static str, pub applies_when: &'static str, pub risk_notice: &'static str, pub requires_live_media: bool, pub steps: Vec<&'static str>, pub do_not_do: Vec<&'static str>, pub distro_notes: &'static str }`
  - `pub fn offline_recovery_guides() -> Vec<RecoveryGuide>` (7 guides: `emergency_mode`, `failed_kernel_boot`, `broken_fstab`, `mounted_filesystem_fsck`, `dkms_driver_mismatch`, `interrupted_package_update`, `missing_initramfs`).

- [ ] **Step 1: Write failing tests in `crates/ld-collectors/tests/recovery_plan_tests.rs`**
  - `plan_kernel_downgrade`:
    - Valid 3-kernel Ubuntu host (`6.8.0-45` running, `6.8.0-40` target with initramfs, `6.8.0-38` fallback with initramfs, removing nothing, `has_boot_backup: true`): `ReadyForReview`, `auto_executed == false`, `requires_explicit_approval == true`, `requires_boot_backup == true`, `requires_reboot == true`, guidance mentions `apt` and never `dnf`/`pacman`/`zypper`.
    - Removing the running kernel -> `Blocked`.
    - Single-kernel or 2-kernel host removing the fallback kernel -> `Blocked` (must preserve running + ≥1 viable fallback kernel).
    - Target kernel missing initramfs -> `Blocked`.
    - `has_boot_backup: false` -> `Blocked` with backup reason.
    - `distro_id: "unknown"` -> `Unsupported`.
    - Cross-distro check: `fedora` guidance mentions `dnf` and never `apt`; `arch` mentions `pacman` and never `apt`/`dnf`.
  - `plan_filesystem_recovery`:
    - Mounted root `/` returns blocked precondition reusing `check_filesystem_repair_preconditions` + offline live-USB steps and `auto_executed == false`.
    - Unmounted valid target returns allowed-with-preconditions + backup recommendation.
  - `plan_driver_recovery`:
    - Non-empty mismatches returns non-empty safe review steps with `requires_explicit_approval == true`, `auto_executed == false`.
  - `offline_recovery_guides`:
    - Returns exactly all 7 unique IDs, non-empty `steps` and `do_not_do`, zero `http://` or `https://` requirements.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ld-collectors --test recovery_plan_tests`
  - Expected: FAIL (`recovery_plan` module does not exist).

- [ ] **Step 3: Implement `crates/ld-collectors/src/recovery_plan.rs` and export in `crates/ld-collectors/src/lib.rs`**
  - Reuse `crate::storage::check_filesystem_repair_preconditions` directly (no duplicate mount parsing).
  - Keep guidance strictly read-only/advisory; never mix package managers across distros.

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p ld-collectors --test recovery_plan_tests`
  - Expected: PASS, zero warnings.

- [ ] **Step 5: Commit**
  - `git add crates/ld-collectors/src/recovery_plan.rs crates/ld-collectors/src/lib.rs crates/ld-collectors/tests/recovery_plan_tests.rs && git commit -m "feat(ld-collectors): add kernel downgrade, driver, filesystem planners and offline guides"`

---

### Task 5: Deterministic Phase 4 Safety & Honesty Rules (`ld-rules::recovery_rules`)

**Files:**
- Create: `crates/ld-rules/src/recovery_rules.rs`
- Modify: `crates/ld-rules/src/lib.rs` (export `recovery_rules` and rule structs)
- Modify: `crates/ld-rules/src/core_rules.rs` (return Phase 4 rules from `core_rules_for_category` for `System` and `BootKernel`)
- Test: `crates/ld-rules/tests/recovery_rules_tests.rs`

**Interfaces:**
- Consumes: `DiagnosticRule`, `RuleContext`, `latest_evidence`, `unknown_finding`, `deduplication_key` in `ld-rules`.
- Produces:
  - `pub struct SystemFileIntegrityRule` (`"system.files.integrity"`, `DiagnosticCategory::System`)
  - `pub struct KernelBootHealthRule` (`"boot.kernel.health"`, `DiagnosticCategory::BootKernel`)
  - `pub struct KernelDowngradeSafetyRule` (`"boot.kernel.downgrade_safety"`, `DiagnosticCategory::BootKernel`)
  - `pub struct BootloaderWriteSafetyRule` (`"boot.bootloader.write_guard"`, `DiagnosticCategory::BootKernel`)
  - `core_rules_for_category(DiagnosticCategory::System)` includes `SystemFileIntegrityRule`.
  - `core_rules_for_category(DiagnosticCategory::BootKernel)` includes `KernelBootHealthRule`, `KernelDowngradeSafetyRule`, and `BootloaderWriteSafetyRule`.

- [ ] **Step 1: Write failing tests in `crates/ld-rules/tests/recovery_rules_tests.rs`**
  - `SystemFileIntegrityRule`: missing `system.files.checks` -> `ResultStatus::Unknown`; malformed/broken-symlink/permission issues -> `ResultStatus::Detected` with honest severity; clean 0-issue checks -> empty findings.
  - `KernelBootHealthRule`: missing evidence -> `ResultStatus::Unknown`; `missing_initramfs_count > 0` -> `Severity::High`; `driver_mismatch_count > 0` -> `Severity::Medium`; non-zero taint -> `Severity::Informational`.
  - `KernelDowngradeSafetyRule`: missing `boot.kernels.installed` -> `ResultStatus::Unknown`; only 1 viable kernel (no fallback) -> `ResultStatus::Detected` (`Severity::Medium`); 2+ viable kernels -> empty findings.
  - `BootloaderWriteSafetyRule`: always emits `Informational` finding confirming no bootloader writes were performed when `boot.bootloader_write_performed == false`, or warns if absent/true.
  - `core_rules_for_category` returns non-empty rules for both `System` and `BootKernel`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test -p ld-rules --test recovery_rules_tests`
  - Expected: FAIL (`recovery_rules` module does not exist).

- [ ] **Step 3: Implement `crates/ld-rules/src/recovery_rules.rs`, re-export in `lib.rs`, and wire in `core_rules.rs`**

- [ ] **Step 4: Run tests to verify pass**
  - Run: `cargo test -p ld-rules`
  - Expected: PASS, zero warnings.

- [ ] **Step 5: Commit**
  - `git add crates/ld-rules/src/recovery_rules.rs crates/ld-rules/src/lib.rs crates/ld-rules/src/core_rules.rs crates/ld-rules/tests/recovery_rules_tests.rs && git commit -m "feat(ld-rules): add Phase 4 system file and kernel/boot safety rules"`

---

### Task 6: `AppService`, `BootKernelScreenDto`, QML Wiring, Integration Tests & Canonical Docs

**Files:**
- Modify: `crates/ld-app-service/src/dto.rs` (extend `BootKernelScreenDto` and add `InstalledKernelVm`, `SystemFileCheckVm`, `RecoveryGuideVm`)
- Modify: `crates/ld-app-service/src/lib.rs` (re-export new DTO structs)
- Modify: `crates/ld-app-service/src/screens.rs` (populate `build_boot_kernel` from evidence + `offline_recovery_guides()`)
- Modify: `crates/ld-app-service/src/service.rs` (register `SystemFilesCollector` & `KernelBootCollector` in `build_collectors`; include `DiagnosticCategory::System` and `DiagnosticCategory::BootKernel` in `build_rules` core rules loop)
- Modify: `apps/desktop/qml/pages/BootKernelPage.qml` (render new metrics, installed kernels, system file checks, driver mismatches, downgrade safety note, and offline recovery guides using `Frame` `contentItem:` + `Accessible.*` properties)
- Modify: `tests/integration/gui_vertical_slice_tests.rs` (add Phase 4 integration test covering all 11 collectors, `BootKernelScreenDto` fields, offline recovery guides, and QML contracts)
- Modify: `README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, `CHANGELOG.md`

**Interfaces:**
- Consumes: `SystemFilesCollector`, `KernelBootCollector`, `offline_recovery_guides`, `core_rules_for_category(System | BootKernel)`.
- Produces: extended `BootKernelScreenDto` with `secure_boot`, `firmware_mode`, `dkms_status`, `installed_kernels`, `driver_mismatches`, `system_file_checks`, `recovery_guides`, and `downgrade_safety_note`, wired end-to-end into `AppService` and `BootKernelPage.qml`.

- [ ] **Step 1: Write failing integration test in `tests/integration/gui_vertical_slice_tests.rs`**
  - `phase_4_full_readonly_scan_wires_system_files_kernel_boot_and_recovery_guides`:
    - Builds a fixture root containing valid + broken `etc/fstab`, `etc/machine-id` canary, `boot/vmlinuz-*`, `boot/initrd.img-*`, `boot/loader/loader.conf`, `proc/modules`, `proc/sys/kernel/tainted`, `sys/firmware/efi/efivars/SecureBoot-*`.
    - Runs `ScanProfile::FullReadOnly` through `AppService::open_in_memory`.
    - Asserts all 11 collectors executed cleanly (`collectors_total == 11`), `boot_kernel.firmware_mode.display_value == "UEFI"`, `boot_kernel.secure_boot.display_value == "Enabled"`, `boot_kernel.installed_kernels` non-empty, `boot_kernel.system_file_checks` includes `/etc/fstab` with issue, `/etc/machine-id` canary never appears in snapshot JSON, `boot_kernel.recovery_guides.len() == 7`, and `boot_kernel.downgrade_safety_note` is non-empty.
    - Also assert `QML` contract test passes for `BootKernelPage.qml`.

- [ ] **Step 2: Run test to verify it fails**
  - Run: `cargo test --test gui_vertical_slice_tests phase_4_full_readonly_scan` (or package-scoped command for the integration test target).
  - Expected: FAIL (new fields/collectors missing).

- [ ] **Step 3: Update `dto.rs`, `lib.rs`, `screens.rs`, `service.rs`, and `BootKernelPage.qml`**
  - Ensure `AppService::build_collectors` registers `SystemFilesCollector` and `KernelBootCollector` using the same `runner` (`SystemProbeRunner` on `/`, `NoopProbeRunner` on fixtures).
  - Ensure `build_rules` calls `core_rules_for_category` for `DiagnosticCategory::System` and `DiagnosticCategory::BootKernel` too.
  - Note: check existing `phase_2_full_readonly_scan_wires_all_9_collectors_core_rules_and_offline_defaults` test in `tests/integration/gui_vertical_slice_tests.rs` — update its collector count assertion if needed (from 9 to 11) with a brief clear comment explaining Phase 4 added `system.files` and `system.boot_kernel`!
  - Update `BootKernelPage.qml` using `Frame { contentItem: ColumnLayout { ... } }` and `Accessible.*` properties.

- [ ] **Step 4: Run full workspace verification**
  - `cargo fmt --check`
  - `cargo clippy --workspace --all-targets -- -D warnings`
  - `cargo test --workspace`
  - `cargo run -p ld-desktop -- --scan-once --db /tmp/ld-phase4-check.db --scope vertical-slice && rm -f /tmp/ld-phase4-check.db /tmp/ld-phase4-check.db-wal /tmp/ld-phase4-check.db-shm`
  - Expected: all PASS, zero warnings, `Cargo.lock` unchanged (`git diff --stat Cargo.lock` empty).

- [ ] **Step 5: Update canonical docs (`README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, `CHANGELOG.md`)**
  - Update Phase 4 status to reflect read-only + planning slice completed, exact test counts from Step 4, new collectors/rules/DTOs/probe allowlist entries, and explicit note that new privileged mutating recovery ops and native Qt 6/QML linking remain pending.

- [ ] **Step 6: Commit**
  - `git add crates/ld-app-service apps/desktop/qml/pages/BootKernelPage.qml tests/integration/gui_vertical_slice_tests.rs README.md Linux-Doctor-PRD.md Linux-Doctor-TDD.md CHANGELOG.md && git commit -m "feat(phase-4): wire system files, kernel/boot diagnostics, and offline recovery guides"`
