# Phase 4 Mutating Recovery — Live Ubuntu 24.04 QEMU/KVM Polkit VM Pass Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task.

**Goal:** Build and run a disposable Ubuntu 24.04 LTS QEMU/KVM Polkit VM test harness exercising all 3 Phase 4 mutating operations (`file.apply_config_edit`, `file.apply_fstab_edit`, `boot.initramfs.rebuild`) under the shipped `packaging/systemd/linux-doctor-agent.service` sandbox, fix any real sandbox/runtime defect discovered, verify rollback on disk, and record verified results in canonical docs.

**Architecture:** Mirror `tests/vm/polkit_vm_client.rs` and `tests/vm/run_polkit_vm_tests.sh` with a dedicated `tests/vm/phase4_mutators_vm_client.rs` (`[[example]]` in `crates/ld-app-service/Cargo.toml`, zero new deps) and `tests/vm/run_phase4_mutators_vm_tests.sh`. Re-use the cached base image `~/.cache/linux-doctor-vm/ubuntu-24.04-minimal-cloudimg-amd64.img` with a disposable qcow2 overlay.

**Tech Stack:** Rust (`ld-agent-client`, `ld-agent-protocol`, `ld-domain`, `ld-playbooks`, `serde_json`, `sha2`/`uuid`), Bash, QEMU/KVM, `polkitd`, `dbus`, `systemd`, `initramfs-tools` (`update-initramfs`).

## Global Constraints

- Stay on branch `phase-4-mutating-recovery`. Never touch host root filesystem; all mutating tests run inside the disposable QEMU/KVM overlay VM.
- Zero new external crates (`Cargo.lock` unchanged). Zero SQLite schema migrations.
- Keep `TOKEN_TTL = 60s` and `org.linuxdoctor.agent.policy` (`auth_admin` defaults) untouched.
- If `update-initramfs` fails under `packaging/systemd/linux-doctor-agent.service`, diagnose the exact failing sandbox constraint (least-privilege minimal fix only — never disable `ProtectSystem=strict`, `NoNewPrivileges=true`, or `RestrictAddressFamilies=AF_UNIX`), rebuild `privileged-agent`, and re-run the full VM script until green.
- Never claim unverified success; record exact observed `MemoryPeak`, `TasksMax`, `ReadWritePaths`, elapsed rebuild time, and Polkit/rollback outcomes in the canonical docs.
- Never commit secrets, real keys, or unredacted host logs.

---

### Task 1: Add `phase4_mutators_vm_client` example and `run_phase4_mutators_vm_tests.sh`

**Files:**
- Modify: `crates/ld-app-service/Cargo.toml` (register `[[example]] phase4_mutators_vm_client`)
- Create: `tests/vm/phase4_mutators_vm_client.rs`
- Create: `tests/vm/run_phase4_mutators_vm_tests.sh` (`chmod +x`)

**Requirements:**
- Mirror `tests/vm/polkit_vm_client.rs` and `tests/vm/run_polkit_vm_tests.sh` conventions (cached Ubuntu 24.04 cloud image, ephemeral Ed25519 SSH key, disposable qcow2 overlay, `trap cleanup`, `strip` staged binaries).
- `phase4_mutators_vm_client.rs`:
  - Uses `DbusAgentClient::connect_system_with_exec_timeout(DbusAgentClient::execution_timeout_for(120))` (`130s`).
  - `EXPECTED_CAPABILITIES`: all **7** sorted offline ops (`boot.initramfs.rebuild`, `file.apply_config_edit`, `file.apply_fstab_edit`, `file.backup_config`, `file.restore_config_backup`, `network.dns.flush_cache`, `systemd.system_service.restart`).
  - Subcommands:
    - `info`: asserts protocol version and exact 7 capabilities.
    - `m1-denied`: with NO Polkit rule, asserts `authorize_plan` returns `ErrorCode::PermissionDenied` for `file.apply_config_edit`, `file.apply_fstab_edit`, and `boot.initramfs.rebuild`, and asserts `>= 3` `authorization.denied` audit events.
    - `m2-preflight`: reads real `/etc/os-release` (`ID`, `VERSION_ID`), `/etc/hosts`, `/etc/fstab`, and running kernel (`uname -r` passed via arg). Calls `check_operation` over real system D-Bus and asserts:
      - `allowed: false` for stale SHA-256 CAS on `/etc/hosts`
      - `allowed: false` for syntax-invalid `/etc/hosts` (missing `localhost`)
      - `allowed: false` for cross-distro (`fedora` / `41`) on `/etc/hosts`
      - `allowed: false` for `fstab` / `resolv_conf` passed to `file.apply_config_edit`
      - `allowed: false` for active-`/`-dropped `/etc/fstab`
      - `allowed: false` for bad `kernel_version` (`../bad`)
      - `allowed: true, requires_backup: true` for valid no-op/comment edit on `/etc/hosts`, valid comment edit on `/etc/fstab`, and valid `boot.initramfs.rebuild` for the running kernel.
    - `m3-polkit-split`: when ONLY `org.linuxdoctor.agent.storage-recovery` is granted to `ldtest`, asserts `authorize_plan` succeeds for `file.apply_config_edit` and returns `PermissionDenied` for `file.apply_fstab_edit` and `boot.initramfs.rebuild`.
    - `m4-config-edit`: edits `/etc/hosts` (appending `# ld-vm-m4-test`), verifies `verify_operation` returns `true`, confirms file contents changed, prints `BACKUP_ID=...`, calls `rollback_operation`, verifies original bytes restored! Also asserts `check_operation` no-op or SHA matches.
    - `m5-fstab-edit`: first asserts `execute_operation` rejects an `/etc/fstab` dropping active `/` (`InvalidArgument`), then edits `/etc/fstab` (appending `# ld-vm-m5-test`), verifies `verify_operation` returns `true`, prints `BACKUP_ID=...`, calls `rollback_operation`, verifies exact original bytes restored!
    - `m6-initramfs <kernel_ver>`: authorizes `boot.initramfs.rebuild`, records wall-clock timing, calls `execute_operation` with `{ "kernel_version": kernel_ver }`, verifies `rollback_handle` is `Some` with `pre_rebuild_backup_id` and `initramfs_rel_path == format!("boot/initrd.img-{kernel_ver}")`, calls `verify_operation` (`true`), prints `BACKUP_ID=...`, `ELAPSED_MS=...`, `INITRAMFS_REL=...`, then immediately calls `rollback_operation` using the handle (note: if `elapsed > 55s`, report elapsed time explicitly so script sees why `TOKEN_TTL` mattered!).
- `run_phase4_mutators_vm_tests.sh`:
  - Uses `qemu-system-x86_64` (`-smp 2 -m 2048` — or `3072` if `update-initramfs` needs headroom, keep `2048` or `3072` cleanly).
  - Installs production configs from `packaging/` (`dbus`, `systemd`, `polkit`) verbatim.
  - Ensures `polkitd`, `dbus`, `systemd-resolved`, and `initramfs-tools` (`update-initramfs`) are present in the VM, and verifies `/boot/vmlinuz-$(uname -r)` and `/boot/initrd.img-$(uname -r)` exist (note: Ubuntu minimal cloud image may not have `initramfs-tools` or a separate `/boot/initrd.img-*` preinstalled — check explicitly and install `initramfs-tools` + run `sudo update-initramfs -c -k "$(uname -r)"` once during VM setup if missing!).
  - Captures exact baseline `stat -c '%u:%g:%a'` and `sha256sum` of `/etc/hosts`, `/etc/fstab`, and `/boot/initrd.img-$(uname -r)` before running tests, and asserts exact restoration after `m4`, `m5`, and `m6`!
  - Checks backup dir `0700` and backup/meta files `0600`.
  - Runs `m1` (no Polkit rule), adds temporary rule granting `storage-recovery` only for `m3`, then extends rule to `storage-recovery` + `boot-repair` for `m4`, `m5`, `m6`.
  - Hardening check at the end: `systemctl show linux-doctor-agent.service` printing and asserting `ActiveState`, `RestrictAddressFamilies`, `ProtectSystem`, `NoNewPrivileges`, `PrivateTmp`, `PrivateDevices`, `MemoryDenyWriteExecute`, `ReadWritePaths`, `MemoryMax`, `TasksMax`, `MemoryPeak`, `TasksCurrent`, `CapabilityBoundingSet`, zero TCP/UDP listeners, and grepping `journalctl` for `SIGSYS|bad system call|oom-kill|EROFS|EAFNOSUPPORT|address family not supported`.
  - Also prints `stat` of `/boot/initrd.img-$(uname -r)` before/after rebuild and after rollback.
- Verify compilation locally: `cargo build --locked --package privileged-agent`, `cargo build --locked --package ld-app-service --example phase4_mutators_vm_client`, `cargo clippy --package ld-app-service --example phase4_mutators_vm_client -- -D warnings`, `cargo fmt --check`, `bash -n tests/vm/run_phase4_mutators_vm_tests.sh`.

**Commit:** `test(vm): add Phase 4 mutators Polkit QEMU/KVM harness`

---

### Task 2: Execute live Ubuntu 24.04 QEMU/KVM VM pass and fix any real sandbox/runtime defect

**Files (only if VM reveals a real defect):**
- Possibly: `packaging/systemd/linux-doctor-agent.service` (and/or minimal code fix in `crates/` if a genuine runtime bug appears)

**Requirements:**
- Run `timeout 600 bash tests/vm/run_phase4_mutators_vm_tests.sh` (streaming output to a scratch log file or reading full output) and capture every assertion line, `MemoryPeak`, `TasksCurrent`, `ELAPSED_MS`, `BACKUP_ID`, `CapabilityBoundingSet`, `journalctl` tail, and any error.
- If `boot.initramfs.rebuild` or any mutator fails inside the VM:
  - Diagnose the exact root cause from `journalctl`, `dmesg`, `strace`/`audit` if needed, or exact `AppError` message.
  - Apply the **smallest least-privilege fix** (e.g., exact capability or path or syscall group or `MemoryMax`/`TasksMax` adjustment in `packaging/systemd/linux-doctor-agent.service` — never remove `ProtectSystem=strict`, `NoNewPrivileges=true`, `RestrictAddressFamilies=AF_UNIX`, or `O_NOFOLLOW`).
  - Rebuild `privileged-agent` and re-run `bash tests/vm/run_phase4_mutators_vm_tests.sh` until ALL checks M1–M7 + hardening pass cleanly!
- If any fix was needed, commit it cleanly (e.g., `fix(systemd): ...`) and run `cargo fmt --check` + `cargo clippy --workspace --all-targets -- -D warnings` (plus `cargo test --workspace` if any Rust file changed).
- Record exact verbatim results (every metric and pass/fail outcome) in the Task 2 report.

---

### Task 3: Update canonical documentation with live VM verification results

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `Linux-Doctor-TDD.md`
- Modify: `CHANGELOG.md`

**Requirements (per `AGENTS.md` Mandatory Documentation Rule):**
- Proportional updates only — replace "pending live QEMU/KVM Polkit VM verification" statements for the 3 mutators with the exact verified Ubuntu 24.04 LTS QEMU/KVM VM results (M1–M7, exact Polkit rule scoping, `update-initramfs` elapsed time, `MemoryPeak`, `TasksCurrent`, exact systemd sandbox properties if adjusted, backup/rollback checksum & mode restoration).
- Keep explicit honesty disclosures for what was NOT tested in this pass: Fedora `dracut` live VM pass, Arch `mkinitcpio` (still deferred with `CapabilityUnavailable`), and native Qt 6/QML compilation/rendering.
- Run `cargo fmt --check` (and confirm `git status` clean after commit).

**Commit:** `docs: record Phase 4 mutating recovery live VM verification results`
