# Phase 4 UEFI / Secure Boot / systemd-boot / DKMS Live VM Smoke Test Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add and execute a reusable disposable QEMU/KVM UEFI smoke test harness (`tests/vm/run_phase4_uefi_vm_tests.sh`) using `/usr/share/OVMF/` firmware to verify the currently unverified Phase 4 live success paths — `efibootmgr`, `mokutil`, `bootctl` (`systemd-boot`), UEFI Secure Boot (`enabled` and `disabled`), and a real installed DKMS kernel module — with zero host/repo mutation and zero new dependencies, then sync canonical documentation with the verified results.

**Architecture:** Reuse the existing `phase4_probes_vm_client` (`tests/vm/phase4_probes_vm_client.rs`, `ld-collectors` example) and `linux-doctor-desktop` binaries unchanged unless the live UEFI VM exposes a real production bug. Drive a single disposable resized qcow2 overlay of the cached Ubuntu 24.04 minimal cloud image across two boots:
1. **Boot 1 (U1 — UEFI + Secure Boot enabled + GRUB + real DKMS module):** `OVMF_CODE_4M.secboot.fd` + writable copy of `OVMF_VARS_4M.ms.fd` (`-machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=1`).
2. **Boot 2 (U2 — UEFI + Secure Boot disabled + real `systemd-boot` + `bootctl`):** `OVMF_CODE_4M.fd` + writable copy of `OVMF_VARS_4M.fd` (`-machine q35`), after installing `systemd-boot` onto the disposable overlay's ESP with a real kernel + generated initrd entry and moving `/boot/grub/grub.cfg` aside inside the disposable overlay so `KernelBootCollector` exercises `probe_bootctl` directly.

**Tech Stack:** Rust 1.95.0 (edition 2024, MSRV 1.89), existing `phase4_probes_vm_client` and `linux-doctor-desktop` binaries, Bash, QEMU/KVM + OVMF (`/usr/share/OVMF/`), Ubuntu 24.04 minimal cloud image, `dkms`, `efibootmgr`, `mokutil`, `systemd-boot` (`bootctl`), `initramfs-tools`, `python3`.

**Spec:** `docs/superpowers/specs/2026-12-28-phase-4-advanced-recovery-design.md` (companion: `docs/superpowers/plans/2026-12-28-phase-4-vm-smoke-test.md`).

## Global Constraints

- Rust workspace edition `2024`, pinned toolchain `1.95.0`, MSRV `1.89`, `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy -D warnings`, `clippy::pedantic`.
- Zero new dependencies added to `Cargo.toml` / `Cargo.lock`.
- Zero destructive or mutating operations against the host, repository, or cached base image (`${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm/ubuntu-24.04-minimal-cloudimg-amd64.img` is strictly read-only backing file).
- Do not modify `ld-operation-registry`, `ld-repair`, `apps/privileged-agent`, SQLite schemas, or D-Bus/Polkit contracts.
- Never modify production code (`crates/`, `apps/`) unless the live UEFI VM reveals a genuine bug; if a real bug is discovered, STOP and report the exact failure before changing production code.
- Always copy `OVMF_VARS_4M*.fd` into `$WORK_DIR` before passing it as a writable pflash drive; never write into `/usr/share/OVMF/`.
- Keep all probe runs strictly read-only: verify SHA-256 of `/var/lib/dpkg/status`, `/etc/fstab`, `/etc/hosts`, `/etc/resolv.conf`, `/etc/nsswitch.conf`, `/etc/ld.so.conf`, `/var/lib/dpkg/updates` entries, and `/boot` listing are identical before and after each probe + CLI scan phase (U1 and U2).
- Never print raw config file contents, raw stderr/stdout dumps containing sensitive data, `/etc/machine-id`, credentials, private keys, or unredacted host logs into stdout summaries, docs, or changelog entries.
- Keep `tests/vm/run_phase4_vm_tests.sh` (Legacy BIOS smoke test) intact; add the UEFI suite as `tests/vm/run_phase4_uefi_vm_tests.sh`.
- Follow `AGENTS.md` mandatory same-task doc updates (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, plus `Linux-Doctor-TDD.md` for `tests/vm/` / test matrix updates).
- Branch: execute all commits on `feat/phase-4-uefi-vm-smoke-test`.
- Never use `sudo`/`pkexec` on the host. Only use `sudo` inside the disposable guest VM over SSH.
- No fake/mocked DKMS or bootloader outputs inside the guest — build a real minimal DKMS kernel module via `dkms add/build/install` and boot real `systemd-boot` via `bootctl install`.

## Tasks

### Task 1: Add `tests/vm/run_phase4_uefi_vm_tests.sh` and execute live UEFI / Secure Boot / `systemd-boot` / DKMS smoke tests

**Files:**
- Create: `tests/vm/run_phase4_uefi_vm_tests.sh` (mode `0755`)

**Requirements:**
- Reuse host tool checks, cached base image handling, ephemeral ed25519 SSH key generation, `cloud-init` user setup (`ldadmin` + unprivileged `ldtest` uid 1001), `capture_readonly_state()`, binary staging/upload, and `cleanup` trap conventions from `tests/vm/run_phase4_vm_tests.sh`.
- Validate host prerequisites: `qemu-system-x86_64`, `qemu-img`, `genisoimage`/`xorriso`/`mkisofs`, `python3`, `/dev/kvm` readable & writable, `CLIENT_BIN` (`target/debug/examples/phase4_probes_vm_client`), `DESKTOP_BIN` (`target/debug/linux-doctor-desktop`), and OVMF files:
  - `/usr/share/OVMF/OVMF_CODE_4M.secboot.fd`
  - `/usr/share/OVMF/OVMF_VARS_4M.ms.fd`
  - `/usr/share/OVMF/OVMF_CODE_4M.fd`
  - `/usr/share/OVMF/OVMF_VARS_4M.fd`
- Create a disposable qcow2 overlay backed by `$BASE_IMAGE`, then resize ONLY the overlay to `10G` (`"$QEMU_IMG" resize "$OVERLAY" 10G`) so `linux-headers-$(uname -r)`, `gcc`, `make`, `dkms`, `initramfs-tools`, and `systemd-boot` have plenty of room.
- Copy `OVMF_VARS_4M.ms.fd` to `$WORK_DIR/VARS_MS.fd` and `OVMF_VARS_4M.fd` to `$WORK_DIR/VARS_STD.fd`.
- Note on `systemd-boot` + `OVMF`: Do not assume Ubuntu's `ubuntu-24.04-minimal-cloudimg-amd64.img` works with `systemd-boot` without checking actual disk/ESP layout inside Boot 1. Inspect `findmnt /boot/efi`, `lsblk -f`, and `/boot` contents inside the guest before configuring U2.
- **Stage U1 — Boot 1: UEFI + Secure Boot enabled (`OVMF_CODE_4M.secboot.fd` + `$WORK_DIR/VARS_MS.fd`):**
  1. Boot QEMU with `-machine q35,smm=on -cpu host -smp 2 -m 2048 -enable-kvm -global driver=cfi.pflash01,property=secure,value=on -global ICH9-LPC.disable_s3=1 -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd -drive if=pflash,format=raw,file=$WORK_DIR/VARS_MS.fd`.
  2. Wait for SSH + `cloud-init`, upload `phase4_probes_vm_client` and `linux-doctor-desktop` to `/usr/local/bin/`.
  3. Inspect and print guest environment facts: `uname -r`, `/sys/firmware/efi` presence, `stat -c '%a %U:%G'` of `/sys/firmware/efi/efivars/SecureBoot-*` (if present), `df -h /`, `findmnt /boot/efi`, `/boot` perms & listing summary.
  4. Install inside the disposable guest only:
     - `dkms`, `efibootmgr`, `mokutil`, `gcc`, `make`, `linux-headers-$(uname -r)` (log exact tool versions & resolved paths).
  5. Build and install a minimal real DKMS kernel module `ld-smoke/0.1.0` inside `/usr/src/ld-smoke-0.1.0` (a tiny ~15-line GPL module with `Makefile` and `dkms.conf`, `AUTOINSTALL="no"`), via `sudo dkms add -m ld-smoke -v 0.1.0`, `sudo dkms build -m ld-smoke -v 0.1.0 -k "$(uname -r)"`, and `sudo dkms install -m ld-smoke -v 0.1.0 -k "$(uname -r)"` (do NOT `insmod` it — Secure Boot blocks unsigned modules; verify `dkms status` prints `ld-smoke/0.1.0, <kver>, x86_64: installed`).
  6. Capture `U1_BASELINE="$(capture_readonly_state)"`.
  7. Run `phase4_probes_vm_client u1-uefi-sb-unpriv` as `ldtest` and `u1-uefi-sb-root` as `root` under `LC_ALL=C.UTF-8 LANG=C.UTF-8`.
  8. Also run `/usr/bin/mokutil --sb-state` as both `ldtest` and `root` and print exact exit code and normalized single-line status (`enabled`/`disabled`/`other`) to verify real Ubuntu 24.04 `mokutil` behavior alongside `KernelBootCollector`'s direct sysfs efivar read (and verify `probes.mokutil` if the collector invoked it).
  9. Assert U1 JSON contracts via `python3`:
     - Both `u1-uefi-sb-unpriv` and `u1-uefi-sb-root`:
       - Zero `"unsupported"` probes across `system_files.probes` and `boot_kernel.probes`.
       - `firmware_mode == "uefi"`.
       - `secure_boot_status == "enabled"`.
       - `probes.dkms.status == "ok"`, `exit_code == 0`, `dkms_status == "available"`, `dkms_entries_count == 1`, `driver_mismatch_count == 0`.
       - `probes.efibootmgr.status == "ok"`, `exit_code == 0` (if `ldtest` legitimately differs from `root`, do NOT hide it — report exact failure!).
       - `bootloader_write_performed == False`, `recursive_permission_changes_allowed == False`.
     - Direct `/usr/bin/mokutil --sb-state` exited `0` and matched `SecureBoot enabled` (case-insensitive).
  10. Run `linux-doctor-desktop --scan-once --scope all --json --db /home/ldtest/.local/state/linux-doctor/linux-doctor.db` as `ldtest` (creating `0700` dir first) and assert `boot_kernel.firmware_mode == "UEFI"`, `boot_kernel.secure_boot == "Enabled"`, `boot_kernel.dkms_status == "Available"`, `boot_kernel.recovery_guides` len `== 7`, non-empty `downgrade_safety_note`.
  11. Capture `U1_AFTER="$(capture_readonly_state)"` and assert `U1_AFTER == U1_BASELINE`.
- **Stage U2 — Boot 2: UEFI + Secure Boot disabled + real `systemd-boot` (`OVMF_CODE_4M.fd` + `$WORK_DIR/VARS_STD.fd`):**
  1. Still inside Boot 1 (after U1 integrity check passes), prepare the disposable overlay for `systemd-boot`:
     - Check whether `bootctl` is already present; if not, install `systemd-boot` (note: check `apt-cache policy systemd-boot systemd-boot-efi` if needed).
     - Check if `/boot/initrd.img-$(uname -r)` exists; if absent, install `initramfs-tools` (`--no-install-recommends`) and run `sudo update-initramfs -c -k "$(uname -r)"`.
     - Run `sudo bootctl install --esp-path=/boot/efi` (note: if the ESP is smaller than needed or mounted differently, diagnose and report exact facts without guessing).
     - Copy `/boot/vmlinuz-$(uname -r)` and `/boot/initrd.img-$(uname -r)` into `/boot/efi/EFI/ld-smoke/` (using the kernel version directory layout so it stays clean and bounded).
     - Read the real root filesystem UUID (`findmnt -no UUID /`) and write `/boot/efi/loader/loader.conf` (`default linux-doctor-test.conf`, `timeout 1`, `console-mode keep`) and `/boot/efi/loader/entries/linux-doctor-test.conf` (`title Linux Doctor UEFI Test`, `linux /EFI/ld-smoke/vmlinuz-<kver>`, `initrd /EFI/ld-smoke/initrd.img-<kver>`, `options root=UUID=<uuid> ro console=ttyS0`).
     - Wait: also verify `efibootmgr` didn't fail and verify `/boot/grub/grub.cfg` is moved aside to `/root/grub.cfg.bak` inside the disposable overlay so `KernelBootCollector::inspect_bootloader_markers` returns `kind: "unknown"` and exercises `probe_bootctl`!
     - Wait: notice Ubuntu cloud image may have `GRUB` as default fallback `/EFI/BOOT/BOOTX64.EFI`. `bootctl install` writes `/EFI/systemd/systemd-bootx64.efi` and updates `/EFI/BOOT/BOOTX64.EFI` and EFI BootOrder. Verify with `efibootmgr -v` before shutting down.
     - IMPORTANT: Because `OVMF_VARS_4M.fd` is a fresh NVRAM template without the BootOrder variable created in `VARS_MS.fd`, booting `OVMF_CODE_4M.fd` + `$WORK_DIR/VARS_STD.fd` boots the removable-media fallback `\EFI\BOOT\BOOTX64.EFI` — which `bootctl install` updated to `systemd-bootx64.efi`! Verify `/boot/efi/EFI/BOOT/BOOTX64.EFI` matches `systemd-bootx64.efi` (or print checksum comparison) before `sudo poweroff`.
  2. Cleanly shut down Boot 1 (`sudo poweroff` and wait for `QEMU_PID` to exit cleanly).
  3. Boot 2: launch QEMU with `-machine q35 -cpu host -smp 2 -m 2048 -enable-kvm -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive if=pflash,format=raw,file=$WORK_DIR/VARS_STD.fd`.
  4. Wait for SSH + `cloud-init`.
  5. Capture `U2_BASELINE="$(capture_readonly_state)"`.
  6. Run `phase4_probes_vm_client u2-uefi-sdboot-unpriv` as `ldtest` and `u2-uefi-sdboot-root` as `root` under `LC_ALL=C.UTF-8 LANG=C.UTF-8`.
  7. Run `/usr/bin/mokutil --sb-state` as both `ldtest` and `root` and print exact exit code and normalized status.
  8. Also print `sudo bootctl status --no-pager` key lines (`Product:`, `Firmware:`, `Secure Boot:`, `Setup Mode:`) and `sudo bootctl list --no-pager` entry IDs/count (no machine-id or raw secrets!).
  9. Assert U2 JSON contracts via `python3`:
     - Both `u2-uefi-sdboot-unpriv` and `u2-uefi-sdboot-root`:
       - Zero `"unsupported"` probes.
       - `firmware_mode == "uefi"`.
       - `secure_boot_status == "disabled"`.
       - `probes.dkms.status == "ok"`, `exit_code == 0`, `dkms_status == "available"`, `dkms_entries_count == 1`, `driver_mismatch_count == 0`.
       - `probes.efibootmgr.status == "ok"`, `exit_code == 0`.
       - `probes.bootctl_status.status == "ok"`, `exit_code == 0`.
       - `probes.bootctl_list` present (assert exact `root` status `"ok"`, `exit_code == 0`, `bootloader_kind == "systemd-boot"`, `bootloader_status == "available"`, `bootloader_entry_count >= 1`; report `ldtest` status honestly and assert `ldtest` `bootloader_kind == "systemd-boot"` when `bootctl_status` succeeds!).
       - `bootloader_write_performed == False`, `recursive_permission_changes_allowed == False`.
     - Direct `/usr/bin/mokutil --sb-state` exited `0` and matched `SecureBoot disabled` (case-insensitive).
  10. Run `linux-doctor-desktop --scan-once --scope all --json`, `--correlate --json`, and `--recommend --json` as `ldtest` against a fresh U2 DB path (`/home/ldtest/.local/state/linux-doctor/linux-doctor-u2.db`) and assert `boot_kernel.firmware_mode == "UEFI"`, `boot_kernel.secure_boot == "Disabled"`, `boot_kernel.dkms_status == "Available"`, correlation/recommendation parity with `--scan-once`.
  11. Capture `U2_AFTER="$(capture_readonly_state)"` and assert `U2_AFTER == U2_BASELINE`.
  12. Print total elapsed runtime and clean exit banner `==> ALL PHASE 4 UEFI VM SMOKE TESTS U1-U2 PASSED in ${ELAPSED}s`.
- Verify: `bash -n tests/vm/run_phase4_uefi_vm_tests.sh`.
- Build (if not already built): `cargo build --locked --package ld-collectors --example phase4_probes_vm_client && cargo build --locked --package ld-desktop --bin linux-doctor-desktop`.
- Execute `./tests/vm/run_phase4_uefi_vm_tests.sh` live against QEMU/KVM.
- Commit `tests/vm/run_phase4_uefi_vm_tests.sh` cleanly on `feat/phase-4-uefi-vm-smoke-test`.
- **Important:** If the live VM fails because of a real bug in `ld-collectors` / `ld-app-service` / `ld-desktop` (not just a harness typo), STOP and report `DONE_WITH_CONCERNS` or `BLOCKED` with exact failure output so the controller can schedule a TDD fix task.

### Task 2: Sync canonical docs with verified Phase 4 UEFI / Secure Boot / `systemd-boot` / DKMS live VM results

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `CHANGELOG.md`
- Modify: `Linux-Doctor-TDD.md`

**Requirements:**
- Record ONLY verified facts from Task 1 (exact U1 and U2 pass/fail results, exact probe statuses/exit codes observed for `efibootmgr`, `mokutil`, `bootctl_status`, `bootctl_list`, `dkms`, `ldconfig` under both `ldtest` and `root`, `SecureBoot-*` efivar permissions, real DKMS module `ld-smoke/0.1.0` build/install count and `driver_mismatch_count`, `systemd-boot` detection and entry counts, `--scan-once --scope all` / `--correlate` / `--recommend` counts, exact elapsed duration, and any remaining limitations such as no `mokutil` fallback execution under `KernelBootCollector` if `SecureBoot-*` efivar was directly readable, no `efibootmgr_only` fallback path exercised, or any `ldtest` permission boundary discovered).
- Update stale "UEFI/Secure Boot/`systemd-boot` hardware verification (`bootctl_status`/`bootctl_list`, `efibootmgr`/`mokutil` success paths, installed DKMS modules) remain pending" sentences in `README.md`, `Linux-Doctor-PRD.md`, `Linux-Doctor-TDD.md`, and add an `[Unreleased]` entry in `CHANGELOG.md` without deleting historical entries.
- Run `git diff --check` and confirm no formatting/whitespace errors and no accidental edits to `crates/` or `apps/`.
- Commit cleanly on `feat/phase-4-uefi-vm-smoke-test`.
