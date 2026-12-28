# Phase 4 Live Ubuntu 24.04 VM Smoke Test Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add and execute a reusable disposable QEMU/KVM Ubuntu 24.04 LTS read-only VM smoke test harness in `tests/vm/` that verifies `system.files`, `system.boot_kernel`, real `/boot` and `dkms`/`bootctl`/`efibootmgr`/`mokutil`/`ldconfig` probes, and end-to-end `linux-doctor-desktop --scan-once --scope all --json`, `--correlate --json`, and `--recommend --json` on real kernel/OS output with zero destructive operations and zero new crates, then sync canonical documentation with the verified results.

**Architecture:** Mirror `tests/vm/phase2_probes_vm_client.rs` + `tests/vm/run_phase2_vm_tests.sh`. Add `tests/vm/phase4_probes_vm_client.rs` as an `[[example]]` target in `crates/ld-collectors/Cargo.toml` (zero new dependencies, zero production code changes unless the live VM exposes a real bug), and add `tests/vm/run_phase4_vm_tests.sh` reusing the cached Ubuntu 24.04 minimal cloud image and uploading both `phase4_probes_vm_client` and the real `linux-doctor-desktop` binary.

**Tech Stack:** Rust 1.95.0 (edition 2024, MSRV 1.89), `ld-collectors`, `ld-domain`, `ld-platform`, `ld-desktop` (`linux-doctor-desktop`), `tokio`, `serde_json`, Bash, QEMU/KVM, Ubuntu 24.04 minimal cloud image, `python3` (for JSON assertions inside the harness).

**Spec:** `docs/superpowers/specs/2026-12-28-phase-4-advanced-recovery-design.md` (companions: `docs/superpowers/plans/2026-12-28-phase-4-advanced-recovery.md`, `docs/superpowers/plans/2026-12-28-phase-5-root-cause-correlation.md`, `docs/superpowers/plans/2026-12-28-phase-5-evidence-based-recommendations.md`).

## Global Constraints

- Rust workspace edition `2024`, pinned toolchain `1.95.0`, MSRV `1.89`, `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy -D warnings`, `clippy::pedantic`.
- Zero new dependencies added to `Cargo.toml` / `Cargo.lock`.
- Zero destructive or mutating operations against the host, repository, or guest system diagnostics targets. Do not modify `ld-operation-registry`, `ld-repair`, `apps/privileged-agent`, SQLite schemas, or D-Bus/Polkit contracts.
- Reuse the cached Ubuntu 24.04 minimal cloud image at `${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm/ubuntu-24.04-minimal-cloudimg-amd64.img` and the QEMU/KVM/cloud-init/SSH/cleanup conventions from `tests/vm/run_phase2_vm_tests.sh`.
- Never use shells (`sh`/`bash`), `env`, `sudo`, or `pkexec` inside `phase4_probes_vm_client.rs`; invoke the real `ld-collectors` `SystemFilesCollector` and `KernelBootCollector` APIs against `/` with `SystemProbeRunner`.
- Keep all probes strictly read-only: verify SHA-256 of `/var/lib/dpkg/status`, `/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/ld.so.conf`, `/var/lib/dpkg/updates` entries, and `/boot` listing are identical before and after probe runs (both pre-install Q1 and post-install Q2–Q3).
- Never print raw config file contents, raw stderr/stdout lines, `/etc/machine-id`, credentials, private keys, or unredacted host logs into stdout JSON, docs, or changelog entries.
- Follow `AGENTS.md` mandatory same-task doc updates (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, plus `Linux-Doctor-TDD.md` for `tests/vm/` / test matrix updates).
- Branch: execute all commits on `feat/phase-4-vm-smoke-test`.
- If the live VM reveals a real bug in `ld-collectors`, `ld-rules`, `ld-diagnostics`, `ld-app-service`, or `ld-desktop`, STOP and report the exact failure (do not silently weaken assertions).

## Tasks

### Task 1: Add `phase4_probes_vm_client` example binary in `tests/vm/`

**Files:**
- Modify: `crates/ld-collectors/Cargo.toml`
- Create: `tests/vm/phase4_probes_vm_client.rs`

**Requirements:**
- Register `[[example]] name = "phase4_probes_vm_client" path = "../../tests/vm/phase4_probes_vm_client.rs"` in `crates/ld-collectors/Cargo.toml` without adding any dependencies.
- Satisfy `unsafe_code = "forbid"`, `missing_docs = "warn"`, and `cargo clippy --locked --package ld-collectors --all-targets -- -D warnings` (including `pedantic`).
- Accept CLI usage: `phase4_probes_vm_client <label>` (reject missing/empty/extra args with `ExitCode::FAILURE` and `FAIL: usage: phase4_probes_vm_client <label>` on stderr).
- Read `/etc/os-release` (fallback `/usr/lib/os-release`) and `/proc/sys/kernel/osrelease` using `ld_platform::{read_bounded_file, parse_os_release, detect_init_system, detect_package_managers, DEFAULT_MAX_FILE_BYTES}` to construct `OsInfo`.
- Construct production defaults (`target: PathBuf::from("/")`, `allow_network_probes: false`, `local_sensitive_collection: true`, `timeout_ms: 20_000`, `ScanScope::FullReadOnly`, `DiagnosticCategory::System` / `DiagnosticCategory::BootKernel`) and run:
  1. `SystemFilesCollector::new().collect(&req, &ctx)`
  2. `KernelBootCollector::new().collect(&req, &ctx)`
- Validate core contracts inside the client (returning `ExitCode::FAILURE` with `FAIL: ...` on stderr if violated):
  - Zero `ProbeStatus::Unsupported` across every emitted `probe.*.status` evidence record in both collectors.
  - Required `system.files` keys present:
    - `system.files.checks` (JSON array of check objects; must contain `/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/ld.so.conf`)
    - `system.files.issue_count` (unsigned integer)
    - `system.files.broken_symlink_count` (unsigned integer)
    - `system.files.permission_anomaly_count` (unsigned integer)
    - `system.files.recursive_permission_changes_allowed` (must equal `false`)
    - `probe.ldconfig.status` (string, not `"unsupported"`)
    - If `probe.ldconfig.status == "ok"` and `probe.ldconfig.truncated != true`, assert `system.files.ldconfig_library_count` is present and is an integer.
  - Required `system.boot_kernel` keys present:
    - `boot.bootloader_write_performed` (must equal `false`)
    - `boot.kernel.running` (string)
    - `boot.kernel.status` (string)
    - `boot.kernels.status` (string)
    - `boot.kernels.installed` (array)
    - `boot.kernels.missing_initramfs_count` (unsigned integer)
    - `boot.modules.status` (string)
    - `boot.modules.loaded_count` (unsigned integer)
    - `boot.modules.preview` (array)
    - `boot.kernel.taint_flags` (array)
    - `boot.firmware_mode` (string)
    - `boot.dkms.status` (string)
    - `boot.dkms.entries` (array)
    - `boot.driver_mismatch_count` (unsigned integer)
    - `boot.driver_mismatches` (array)
    - `boot.secure_boot.status` (string)
    - `boot.bootloader.kind` (string)
    - `boot.bootloader.status` (string)
    - `probe.dkms.status` (string, not `"unsupported"`)
- Print exactly one structured redacted JSON object to stdout containing:
  - `label`, `distro_id`, `pretty_name`, `init_system`, `running_kernel`
  - `system_files`: `checks` (array of `{path, status, issue_count, backup_required}` — omit `summary` to keep output minimal and redacted), `issue_count`, `broken_symlink_count`, `permission_anomaly_count`, `recursive_permission_changes_allowed`, `ldconfig_library_count` (null if absent), `probes` (map of `probe_id -> {status, exit_code, truncated, has_tool_version}`)
  - `boot_kernel`: `kernel_running`, `kernel_status`, `kernels_status`, `installed_kernels_count`, `installed_kernels_missing_initramfs_count`, `modules_status`, `modules_loaded_count`, `taint_value` (null if absent), `taint_flags`, `firmware_mode`, `dkms_status`, `dkms_entries_count`, `driver_mismatch_count`, `secure_boot_status`, `bootloader_kind`, `bootloader_status`, `bootloader_entry_count` (null if absent), `bootloader_write_performed`, `probes` (map of `probe_id -> {status, exit_code, truncated, has_tool_version}`)
- Do NOT print raw file contents, `system.files.checks[].summary`, raw `stdout`/`stderr`, or `/etc/machine-id`.
- Verify: `cargo build --locked --package ld-collectors --example phase4_probes_vm_client && cargo clippy --locked --package ld-collectors --all-targets -- -D warnings`.
- Commit cleanly on `feat/phase-4-vm-smoke-test`.

---

### Task 2: Add `tests/vm/run_phase4_vm_tests.sh` and execute live Ubuntu 24.04 VM smoke tests

**Files:**
- Create: `tests/vm/run_phase4_vm_tests.sh` (mode `0755`)

**Requirements:**
- Reuse exact VM bootstrap conventions from `tests/vm/run_phase2_vm_tests.sh`:
  - `CACHE_DIR="${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm"`, `BASE_IMAGE="$CACHE_DIR/ubuntu-24.04-minimal-cloudimg-amd64.img"`, download + SHA-256 verification fallback if uncached.
  - QEMU/KVM (`-enable-kvm -cpu host -smp 2 -m 2048 -nographic -serial ...`), `cloud-init`, ephemeral ed25519 SSH key, `ldadmin` (sudo) + `ldtest` (uid 1001, unprivileged), `trap cleanup EXIT INT TERM`.
  - Default binary paths:
    - `CLIENT_BIN="${CLIENT_BIN:-$REPO_ROOT/target/debug/examples/phase4_probes_vm_client}"`
    - `DESKTOP_BIN="${DESKTOP_BIN:-$REPO_ROOT/target/debug/linux-doctor-desktop}"`
  - Verify both binaries exist and are executable; stage stripped copies into `$WORK_DIR/stage` and upload to `/usr/local/bin/`.
  - Keep strict `set -euo pipefail`.
- Helper `capture_readonly_state()` capturing via `ssh_vm`:
  - SHA-256 of `/var/lib/dpkg/status`
  - Sorted entries of `/var/lib/dpkg/updates` (count + names)
  - SHA-256 (or `missing`) of `/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/ld.so.conf`
  - Sorted `ls -la` summary (mode + size + name) of `/boot` (excluding `.`/`..`)
- Test sequence inside the disposable VM:
  1. **Q1 (Pre-install baseline: preinstalled tools only, unprivileged `ldtest` and `root`):**
     - Log preinstalled availability of `ldconfig`, `dkms`, `bootctl`, `efibootmgr`, `mokutil`, whether `/sys/firmware/efi` exists, `uname -r`, and `/boot` permissions.
     - Capture `Q1_BASELINE="$(capture_readonly_state)"`.
     - Run `phase4_probes_vm_client q1-en-unpriv-pre` as `ldtest` (`LC_ALL=C.UTF-8 LANG=C.UTF-8`) and `q1-en-root-pre` as `root`.
     - Assert:
       - `system_files.recursive_permission_changes_allowed == false`
       - `boot_kernel.bootloader_write_performed == false`
       - `boot_kernel.kernel_running == <guest uname -r>`
       - `boot_kernel.kernel_status == "available"`
       - `system_files.probes` contains `ldconfig` with status `"ok"` (or `"tool_missing"` if absent) and `ldconfig_library_count > 0` when status is `"ok"` and not truncated.
       - Zero `"unsupported"` probes anywhere.
       - Verify `Q1_AFTER == Q1_BASELINE`.
  2. **Install `dkms`, `efibootmgr`, and `mokutil` inside the disposable VM (no host/repo mutation):**
     - Run `sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends dkms efibootmgr mokutil`.
     - Log resolved paths and versions of `ldconfig`, `dkms`, `bootctl`, `efibootmgr`, `mokutil`.
     - Capture `POST_INSTALL_BASELINE="$(capture_readonly_state)"`.
  3. **Q2 (Post-install probe run: `ldtest` and `root` with real `dkms`/`bootctl`/`efibootmgr`/`mokutil`/`ldconfig`):**
     - Run `phase4_probes_vm_client q2-en-unpriv` as `ldtest` and `q2-en-root` as `root` under `LC_ALL=C.UTF-8 LANG=C.UTF-8`.
     - Assert:
       - Zero `"unsupported"` probes across `system_files.probes` and `boot_kernel.probes`.
       - `system_files.probes.ldconfig.status == "ok"` and `ldconfig_library_count > 0` (when not truncated).
       - `boot_kernel.probes.dkms.status` is present and not `"tool_missing"` (unless `dkms` failed to install).
       - If `/usr/bin/bootctl` is present, assert `bootctl_status` and `bootctl_list` probes are emitted (honest classification on Legacy BIOS / non-systemd-boot guest).
       - If `/usr/bin/efibootmgr` is present, assert `efibootmgr` probe is emitted (honest classification on Legacy BIOS guest).
       - If `/usr/bin/mokutil` is present AND `/sys/firmware/efi/efivars/SecureBoot-*` was not directly readable, assert `mokutil` probe is emitted (honest classification on Legacy BIOS guest).
       - `boot_kernel.bootloader_write_performed == false` and `system_files.recursive_permission_changes_allowed == false`.
       - Log complete structured summary of statuses/exit codes observed on real Ubuntu 24.04 LTS QEMU/KVM for `ldtest` vs `root`.
  4. **Q3 (End-to-end `linux-doctor-desktop` CLI inside VM as unprivileged `ldtest`):**
     - Create `/home/ldtest/.local/state/linux-doctor` owned by `ldtest:ldtest` (mode `0700`).
     - Run as `ldtest` with `env LC_ALL=C.UTF-8 LANG=C.UTF-8`:
       - `linux-doctor-desktop --scan-once --scope all --json --db /home/ldtest/.local/state/linux-doctor/linux-doctor.db` -> `$WORK_DIR/q3-scan.json`
       - `linux-doctor-desktop --correlate --json --db /home/ldtest/.local/state/linux-doctor/linux-doctor.db` -> `$WORK_DIR/q3-correlate.json`
       - `linux-doctor-desktop --recommend --json --db /home/ldtest/.local/state/linux-doctor/linux-doctor.db` -> `$WORK_DIR/q3-recommend.json`
     - Assert via inline Python:
       - `q3-scan.json` contains `boot_kernel` (`firmware_mode`, `secure_boot`, `dkms_status`, `installed_kernels`, `system_file_checks`, `recovery_guides` length `== 7`, non-empty `downgrade_safety_note`), `correlations`, and `recommendations`.
       - `q3-scan.json`'s `boot_kernel.system_file_checks` has length `>= 5` and includes `/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/ld.so.conf`.
       - `q3-correlate.json` has `offline_only == True`, `engine_mode == "deterministic_rules_v1"`, non-empty `causation_disclaimer`, and equals `q3-scan.json["correlations"]`.
       - Every `chain` step in `q3-correlate.json` references valid finding IDs present in `q3-scan.json["finding_details"]` (or active findings).
       - `q3-recommend.json` has `offline_only == True`, `engine_mode == "deterministic_evidence_links_v1"`, non-empty `disclaimer`, `catalog_articles_total == 15`, `catalog_guides_total == 7`, `catalog_playbooks_total == 3`, and equals `q3-scan.json["recommendations"]`.
       - Any `playbooks` entry across `chain_recommendations` / `finding_recommendations` has `is_signed == False` (unsigned metadata-only catalog playbooks) and non-empty `execution_status_label`.
       - Print concise redacted summary counts (findings count, chains count, uncorrelated count, recommendation bundle counts, `boot_kernel` metric values).
  5. **Q4 (Read-only integrity check):**
     - Capture `POST_Q3_STATE="$(capture_readonly_state)"` and assert `POST_Q3_STATE == POST_INSTALL_BASELINE`.
- Verify syntax: `bash -n tests/vm/run_phase4_vm_tests.sh`.
- Build both binaries: `cargo build --locked --package ld-collectors --example phase4_probes_vm_client && cargo build --locked --package ld-desktop --bin linux-doctor-desktop`.
- Execute `./tests/vm/run_phase4_vm_tests.sh` live against QEMU/KVM.
- If a real production bug is uncovered, STOP and report the exact failure before modifying production code or syncing docs.
- Commit cleanly on `feat/phase-4-vm-smoke-test`.

---

### Task 3: Sync canonical documentation with verified live VM results

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `CHANGELOG.md`
- Modify: `Linux-Doctor-TDD.md`

**Requirements:**
- Record ONLY verified facts from Task 2 (exact VM pass/fail results, exact probe statuses/exit codes observed for `ldconfig`, `dkms`, `bootctl_status`, `bootctl_list`, `efibootmgr`, `mokutil`, `/boot` readability under `ldtest` vs `root`, exact `--scan-once --scope all`, `--correlate`, and `--recommend` summary counts, exact runtime duration, and remaining limitations such as Legacy BIOS guest lacking UEFI/Secure Boot/EFI variables and no DKMS modules installed by default).
- Update stale "no live Phase 4 VM smoke test has been executed yet" notes in `README.md` / `Linux-Doctor-PRD.md` / `Linux-Doctor-TDD.md`.
- Add concise verified entry under `[Unreleased]` in `CHANGELOG.md` (do NOT delete historical entries).
- Run `cargo fmt --check`, `cargo clippy --locked --package ld-collectors --package ld-desktop --all-targets -- -D warnings`, and `git diff --check`.
- Commit cleanly on `feat/phase-4-vm-smoke-test`.
