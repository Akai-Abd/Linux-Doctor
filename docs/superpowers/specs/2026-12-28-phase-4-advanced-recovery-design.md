# Phase 4 — Advanced Recovery (Read-Only + Planning First) Design

**Date:** 2026-12-28  
**Status:** Approved for implementation (read-only + planning scope; no new privileged mutators)  
**Branch:** `feat/phase-4-advanced-recovery`  
**Canonical Specs:** `Linux-Doctor-PRD.md` (§5.5, §5.6, §5.8, §5.10, §5.11, §5.12, §19 Phase 4), `Linux-Doctor-TDD.md` (§3.2, §3.3, §6.2, §6.4, §7.3, §8), `docs/adr/ADR-001..012`

## 1. Intent and Why

Linux Doctor Phases 1–3 delivered the workspace foundation, 9 read-only core diagnostic collectors, and the offline safe repair path (`ed25519-dalek` `3.0.0`, ownership-preserving `ld-backup`, `PolkitAuthorizer`, and 4 offline root operations). However, critical **Phase 4 (Advanced Recovery)** inspection and safety planning capabilities remain missing:

- There is no read-only inspector for critical system files (`/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/ld.so.conf`, `/etc/nsswitch.conf`, `/etc/machine-id` existence/permissions) or config diff previews.
- There is no collector for kernel/boot state (installed kernels, initramfs pairing, loaded modules/taint, DKMS status, bootloader detection, UEFI/Legacy BIOS, Secure Boot, and driver/kernel mismatches).
- `BootKernelScreenDto` and `BootKernelPage.qml` currently show only OS release, architecture, and init system with `boot_entries` and `module_status` hardcoded as unavailable.
- There is no kernel-downgrade safety planner, driver-recovery planner, filesystem recovery checklist wrapper, or structured offline/emergency-mode recovery guide catalog.

Implementing the **read-only + planning** slice of Phase 4 works immediately on this host with zero missing system packages, advances the core offline-first product, and produces richer evidence for future Phase 5 root-cause correlation while keeping privileged root mutations strictly deferred to a dedicated Polkit VM pass.

## 2. Goals, Non-Goals, and Anti-Goals

### Goals
1. Extend `ld-collectors::probe` with read-only allowlisted binaries and strict argument guards for `dkms`, `bootctl`, `efibootmgr`, `mokutil`, and `ldconfig`.
2. Add `SystemFilesCollector` (`system.files`, `DiagnosticCategory::System`) inspecting critical config files, syntax validity, broken symlinks, and permission anomalies without leaking sensitive file contents.
3. Add a pure config diff-preview and safety-guard helper (`build_config_diff_preview`) enforcing allowlisted single-file paths, mandatory backup flags, redaction, and anti-cross-distro replacement rejection.
4. Add `KernelBootCollector` (`system.boot_kernel`, `DiagnosticCategory::BootKernel`) collecting running/installed kernels, initramfs pairing, loaded modules/taint, DKMS builds, bootloader presence, firmware mode (UEFI vs Legacy BIOS), Secure Boot state, and driver mismatches.
5. Add pure recovery planning helpers (`recovery_plan.rs`):
   - `plan_kernel_downgrade` enforcing preservation of the running kernel plus at least one viable fallback kernel and distro-appropriate read-only preview guidance.
   - `plan_driver_recovery` providing non-executing recovery steps for DKMS/driver mismatches.
   - `plan_filesystem_recovery` wrapping existing `ld_collectors::storage::check_filesystem_repair_preconditions` with offline recovery checklists.
   - `offline_recovery_guides` returning structured offline/emergency-mode guides requiring zero network access.
6. Add deterministic Phase 4 safety/honesty rules (`ld_rules::recovery_rules`, exported via `core_rules_for_category`).
7. Wire both collectors, rules, and planner outputs into `AppService`, `BootKernelScreenDto`, and `BootKernelPage.qml`, honoring non-color-only presentation, `Unavailable` honesty metrics, and accessibility labels.
8. Update canonical docs (`README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, `CHANGELOG.md`).

### Non-Goals
- Adding any new mutating privileged agent operations or Polkit actions.
- Modifying `apps/privileged-agent`, `packaging/polkit/`, `migrations/0001..0003`, or `Cargo.lock` (zero new dependencies).
- Adding Phase 5 root-cause correlation or any AI adapter crate.
- Adding new `DiagnosticCategory` enum variants (reuse `System` and `BootKernel`).
- Native Qt 6/QML compilation/linking (blocked on absent `qt6-base-dev` / `qt6-declarative-dev`).

### Anti-Goals (Must Never Happen)
- Arbitrary root command execution or shell invocation anywhere in collectors/planners.
- Recursive `chmod`/`chown` operations or cross-distro system file replacement.
- Recommending or planning removal of the running kernel or the last viable fallback kernel.
- Claiming healthy/verified boot, Secure Boot, DKMS, or config state when files/probes are missing, stale, or permission-denied.
- Emitting `/etc/machine-id` contents, private keys, or unredacted config lines in `Public` evidence.
- Claiming automatic bootloader writes, kernel downgrades, or filesystem repairs occurred (`boot.bootloader_write_performed = false`).

## 3. Constraints

- Rust edition `2024`, MSRV `1.89`, pinned toolchain `1.95.0`; `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::all` + `clippy::pedantic` clean.
- Zero new external crates (`Cargo.lock` unchanged).
- Zero SQLite schema migrations (`migrations/0001`–`0003` unchanged).
- `ProbeRunner`: `SystemProbeRunner` restricted to `self.root == Path::new("/")`; `NoopProbeRunner` for fixture roots.
- All file reads use `ld_platform::read_bounded_file` (or bounded metadata inspection); all emitted free-text goes through `ld_config::redact_text`.
- `apps/desktop/qml/` follows existing recursive QML contracts (`Frame` uses `contentItem:`, `Accessible.*` properties, zero direct SQLite/D-Bus/process references).

## 4. Approaches Considered

1. **Read-only + planning first (Selected):** Implement system-file inspection, diff previews, kernel/boot/DKMS/initramfs/bootloader/Secure Boot discovery, kernel-downgrade safety planner, driver/filesystem recovery planners, offline guides, rules, and `Boot & Kernel` UI wiring purely in unprivileged Rust. *Trade-off:* Zero Polkit/VM blockers, works immediately on this host, unblocks Phase 5 correlation, and defers new privileged root mutators to a dedicated Polkit VM pass.
2. **Phase 4 + new privileged mutators together:** Add kernel-downgrade/fstab-edit/bootloader root operations in `privileged-agent` alongside collectors. *Trade-off:* Higher risk, requires Polkit policy expansion and QEMU/KVM VM verification before merging. Rejected for this milestone.
3. **Phase 5 root-cause correlation first:** Skip Phase 4 collectors and correlate existing Phase 2 findings. *Trade-off:* Fast, unprivileged, but lacks system-file and kernel/boot evidence. Deferred until after Phase 4.

## 5. Detailed Design

### 5.1 Read-Only Probe Allowlist (`crates/ld-collectors/src/probe.rs`)
Add exact absolute paths to `READ_ONLY_ALLOWED_BINARIES`:
- `"/usr/bin/dkms"` — `validate_dkms_args`: allow only `["status"]`.
- `"/usr/bin/bootctl"` — `validate_bootctl_args`: allow only `["status", "--no-pager"]` or `["list", "--no-pager"]`.
- `"/usr/bin/efibootmgr"` — `validate_efibootmgr_args`: allow only `[]` or `["-v"]`.
- `"/usr/bin/mokutil"` — `validate_mokutil_args`: allow only `["--sb-state"]`.
- `"/usr/sbin/ldconfig"`, `"/usr/bin/ldconfig"` — `validate_ldconfig_args`: allow only `["-p"]`.

All other flags/subcommands (especially write/update/delete/create flags such as `-c`, `-B`, `-o`, `-n`, `install`, `remove`, `update`) are rejected with `ProbeStatus::Unsupported`.

### 5.2 System Files Inspector & Diff Preview (`crates/ld-collectors/src/system_files.rs`)
Collector ID: `"system.files"`, category: `DiagnosticCategory::System`.

Inspected allowlisted paths beneath `self.root`:
- `/etc/fstab` — validates non-empty non-comment lines have 6 fields, checks duplicate mountpoints, validates `dump`/`pass` are unsigned integers (`pass` in `0..=2`), and validates `UUID=`/`LABEL=` tags are non-empty.
- `/etc/hosts` — validates IP address (`std::net::IpAddr::from_str`), non-empty host tokens, and presence of a `localhost` entry.
- `/etc/resolv.conf` — inspects symlink status (`fs::symlink_metadata`), detects broken symlinks, validates `nameserver` IP literals, and warns if zero valid nameservers appear.
- `/etc/ld.so.conf` (+ bounded enumeration of `/etc/ld.so.conf.d/*.conf`, max 64 files) — checks readability and syntax (no NUL bytes, non-empty include/path entries). Optional `ldconfig -p` probe counts cached shared libraries and reports tool status honestly.
- `/etc/nsswitch.conf` — checks existence, readability, symlink validity, and non-empty `database: services` lines.
- `/etc/machine-id` — checks existence, non-empty length, and permission mode only (never emits the ID value).

Symlink/permission checks:
- Reports broken symlinks (`"broken_symlink"`), world-writable critical config files (`mode & 0o002 != 0`, `"insecure_permissions"`), unreadable files (`"permission_denied"`), and missing files (`"missing"`).
- Emits structured `Public` evidence keys:
  - `system.files.checks` (array of `{ path, status, issue_count, summary, backup_required }`)
  - `system.files.issue_count` (u64)
  - `system.files.broken_symlink_count` (u64)
  - `system.files.permission_anomaly_count` (u64)
  - `system.files.ldconfig_library_count` (optional u64)
  - `system.files.recursive_permission_changes_allowed` (`false`)

Diff Preview & Anti-Cross-Distro Helper:
- `ALLOWLISTED_CONFIG_PATHS: &[&str] = &["/etc/fstab", "/etc/hosts", "/etc/resolv.conf", "/etc/nsswitch.conf", "/etc/ld.so.conf"]`.
- `build_config_diff_preview(request: &ConfigDiffRequest) -> Result<ConfigDiffPreview, AppError>`:
  - Rejects non-allowlisted paths, relative paths, `..`/`./` segments, and trailing slashes with `ErrorCode::UnsafeOperation` or `ErrorCode::InvalidArgument`.
  - Rejects cross-distro replacement when `source_distro_id != host_distro_id` or `source_version_id != host_version_id` (case-insensitive trimmed compare) with `ErrorCode::UnsafeOperation`.
  - Rejects recursive permission/ownership requests unconditionally (no such field/API exists).
  - Computes SHA-256 of current and proposed bytes, bounded redacted unified diff (`MAX_DIFF_LINES = 200`), `truncated: bool`, `has_changes: bool`, and always `backup_required: true`.

### 5.3 Kernel & Boot Collector (`crates/ld-collectors/src/kernel_boot.rs`)
Collector ID: `"system.boot_kernel"`, category: `DiagnosticCategory::BootKernel`.

Data collected beneath `self.root` (plus optional read-only `ProbeRunner`):
- Running kernel: `proc/sys/kernel/osrelease` (trimmed, bounded 256 bytes); `"unavailable"` if absent/unreadable.
- Installed kernels: scans `boot/` (max 64 entries) matching `vmlinuz-<ver>` (and `vmlinuz-<ver>.efi`? keep standard `vmlinuz-*` and ignore `.old`/symlinks cleanly). Pairs each kernel version with `initrd.img-<ver>`, `initramfs-<ver>.img`, or `initramfs-<ver>-fallback.img` in `boot/`.
- Loaded kernel modules: parses `proc/modules` (bounded 256 KiB): emits `boot.modules.loaded_count` and bounded preview (first 64 names sorted). Reads `proc/sys/kernel/tainted` (integer bitmask) and emits `boot.kernel.taint_value` + human-readable taint flag summary (`0` = untainted).
- DKMS status: runs `dkms status` probe if available (otherwise checks `var/lib/dkms` directory structure cleanly). Parses `module/version, kernel, arch: status` lines (status: `installed`, `built`, `added`, or error/unknown) and detects mismatches where a DKMS module has no `installed` entry matching the running kernel.
- Bootloader detection (read-only): checks `boot/loader/loader.conf` (`systemd-boot`), `boot/grub/grub.cfg` or `boot/grub2/grub.cfg` (`grub`), plus optional `bootctl status --no-pager`, `bootctl list --no-pager`, and `efibootmgr -v` probes (counts entries only; redacts device/path strings).
- Firmware mode: `sys/firmware/efi` directory presence -> `"uefi"` vs `"legacy_bios"` vs `"unavailable"` (when `sys/firmware` is absent).
- Secure Boot: reads `sys/firmware/efi/efivars/SecureBoot-*` (exact 5-byte UEFI var: 4-byte attrs + 1-byte bool `0`/`1`); falls back to `mokutil --sb-state` probe; otherwise `"unavailable"`.
- Safety honesty flag: always emits `boot.bootloader_write_performed = false`.

Emitted `Public` evidence keys:
- `boot.kernel.running` (string or omitted if unavailable)
- `boot.kernel.status` (`"available"` | `"permission_denied"` | `"unavailable"`)
- `boot.kernels.installed` (array of `{ version, has_initramfs, is_running }`)
- `boot.kernels.missing_initramfs_count` (u64)
- `boot.modules.status`, `boot.modules.loaded_count`, `boot.modules.preview`
- `boot.kernel.taint_value` (optional u64), `boot.kernel.taint_flags` (array of strings)
- `boot.dkms.status` (`"available"` | `"tool_missing"` | `"permission_denied"` | `"failed"` | `"unavailable"`), `boot.dkms.entries` (array), `boot.driver_mismatch_count` (u64), `boot.driver_mismatches` (array of strings)
- `boot.firmware_mode` (`"uefi"` | `"legacy_bios"` | `"unavailable"`)
- `boot.secure_boot.status` (`"enabled"` | `"disabled"` | `"unavailable"` | `"permission_denied"`)
- `boot.bootloader.kind` (`"systemd-boot"` | `"grub"` | `"efibootmgr_only"` | `"unknown"`), `boot.bootloader.entry_count` (optional u64), `boot.bootloader.status`
- `boot.bootloader_write_performed` (`false`)

### 5.4 Recovery Planning & Offline Guides (`crates/ld-collectors/src/recovery_plan.rs`)
Pure, side-effect-free structs & functions:
- `InstalledKernel { version: String, has_initramfs: bool, is_running: bool }`
- `KernelDowngradePlan`: `status: KernelDowngradeStatus` (`ReadyForReview` | `Blocked` | `Unsupported`), `target_kernel`, `running_kernel`, `fallback_kernels: Vec<String>`, `blocked_reasons: Vec<String>`, `preview_command_guidance: Vec<String>`, `requires_explicit_approval: bool`, `requires_boot_backup: bool`, `requires_reboot: bool`, `auto_executed: bool` (always `false`).
  - `plan_kernel_downgrade(running_kernel, installed, target_kernel, kernels_to_remove, distro_id, has_boot_backup)`:
    - Rejects unknown distro (`Unsupported`).
    - Blocks if `target_kernel` is not installed or lacks initramfs.
    - Blocks if `kernels_to_remove` contains `running_kernel` or `target_kernel`.
    - Computes remaining viable kernels (installed, has initramfs, not in `kernels_to_remove`); blocks if `< 2` viable kernels remain (or `< 1` fallback distinct from `running_kernel` / `target_kernel`).
    - Notes missing boot backup as a blocker until verified backup exists.
    - Emits distro-specific read-only guidance only for matching distro family (APT for Ubuntu/Debian/Mint/Pop, DNF for Fedora/Rocky/AlmaLinux, Pacman for Arch, Zypper for openSUSE). Never mixes commands across distros.
- `DriverRecoveryPlan`: `status`, `affected_items`, `steps`, `requires_explicit_approval: true`, `requires_backup: true`, `auto_executed: false`.
- `FilesystemRecoveryPlan`: wraps `ld_collectors::storage::check_filesystem_repair_preconditions(mountpoint, mounts_content)` (zero duplicate mount parsing!) plus offline checklist steps, `backup_recommended: true`, `auto_executed: false`.
- `RecoveryGuide`: `{ id, title, applies_when, risk_notice, requires_live_media, steps, do_not_do, distro_notes }`.
- `offline_recovery_guides() -> Vec<RecoveryGuide>` returns 7 curated offline guides: `emergency_mode`, `failed_kernel_boot`, `broken_fstab`, `mounted_filesystem_fsck`, `dkms_driver_mismatch`, `interrupted_package_update`, `missing_initramfs`.

### 5.5 Deterministic Safety & Honesty Rules (`crates/ld-rules/src/recovery_rules.rs`)
Exported via `ld_rules::core_rules::core_rules_for_category`:
- `SystemFileIntegrityRule` (`system.files.integrity`, `DiagnosticCategory::System`): reports malformed configs, broken symlinks, and permission anomalies; emits `ResultStatus::Unknown` if `system.files.checks` is missing/empty; never emits false healthy findings.
- `KernelBootHealthRule` (`boot.kernel.health`, `DiagnosticCategory::BootKernel`): flags installed kernels missing initramfs (`High`), DKMS/driver mismatches for running kernel (`Medium`), non-zero kernel taint (`Informational`), and `Unknown` when boot/kernel evidence is missing.
- `KernelDowngradeSafetyRule` (`boot.kernel.downgrade_safety`, `DiagnosticCategory::BootKernel`): flags `< 2` viable kernels (no fallback kernel available for safe downgrade/removal, `Medium`), or `Unknown` when installed kernel inventory is missing.
- `BootloaderWriteSafetyRule` (`boot.bootloader.write_guard`, `DiagnosticCategory::BootKernel`): emits an informational safety finding confirming `boot.bootloader_write_performed == false` and that bootloader/kernel edits require verified backup, typed confirmation, and recovery guidance.

### 5.6 `ld-app-service` & `apps/desktop` Integration
- Extend `BootKernelScreenDto` in `crates/ld-app-service/src/dto.rs` with:
  - `secure_boot: MetricDisplay`
  - `firmware_mode: MetricDisplay`
  - `dkms_status: MetricDisplay`
  - `installed_kernels: Vec<InstalledKernelVm>`
  - `driver_mismatches: Vec<String>`
  - `system_file_checks: Vec<SystemFileCheckVm>`
  - `recovery_guides: Vec<RecoveryGuideVm>`
  - `downgrade_safety_note: String`
- Populate `build_boot_kernel` from collected `system.boot_kernel` and `system.files` evidence (honestly falling back to `MetricDisplay::unavailable(...)` when absent).
- Wire `SystemFilesCollector` and `KernelBootCollector` into `AppService::build_collectors` and include `DiagnosticCategory::BootKernel` + `DiagnosticCategory::System` in `AppService::build_rules`.
- Update `apps/desktop/qml/pages/BootKernelPage.qml` to render all new fields using existing `MetricCard` / `Frame` (`contentItem:`) patterns and `Accessible.*` properties.

## 6. What's Left to the Builder
- Exact helper decomposition inside `system_files.rs`, `kernel_boot.rs`, and `recovery_plan.rs`.
- Exact concise phrasing of offline recovery guide steps (keeping them accurate, conservative, and free of destructive auto-commands).
- Exact layout spacing inside `BootKernelPage.qml` while matching sibling pages and recursive QML contract tests.

## 7. Verification Plan
- `cargo fmt --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace` (all new unit/integration tests + existing 226 tests + QML contract tests)
- `cargo run -p ld-desktop -- --scan-once --db /tmp/ld-phase4-check.db --scope vertical-slice` (verifying non-root run, zero crashes) and `--dump-snapshot` check (cleaning up temp DB afterward).
- Note explicitly in docs/changelog that native Qt 6/QML linking/rendering and new privileged Phase 4 mutating operations remain unverified/deferred.
