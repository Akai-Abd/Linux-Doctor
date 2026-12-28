# Phase 2 Core Diagnostics Live Ubuntu 24.04 VM Smoke Test Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add and execute a reusable disposable QEMU/KVM Ubuntu 24.04 LTS VM smoke test harness in `tests/vm/` that verifies the shipped Phase 2 read-only `apt-get -s --no-download check`, `dpkg --audit`, `dpkg-query`, `apt-cache policy`, `apt-get -s --no-download upgrade`, `systemctl`, `journalctl`, and `smartctl` collectors under both English (`C.UTF-8`) and non-English (`de_DE.UTF-8` with `language-pack-de`) locales, and sync canonical docs with the verified findings.

**Architecture:** Mirror the existing `tests/vm/polkit_vm_client.rs` + `tests/vm/run_polkit_vm_tests.sh` pattern. Add `tests/vm/phase2_probes_vm_client.rs` as an `[[example]]` target in `crates/ld-collectors/Cargo.toml` (zero new dependencies, zero production code changes unless the live VM reveals a real bug) and `tests/vm/run_phase2_vm_tests.sh` reusing the cached `~/.cache/linux-doctor-vm/ubuntu-24.04-minimal-cloudimg-amd64.img` image.

**Tech Stack:** Rust 1.95.0 (edition 2024, MSRV 1.89), `ld-collectors`, `ld-domain`, `ld-platform`, `tokio`, `serde_json`, Bash, QEMU/KVM, Ubuntu 24.04 minimal cloud image, `python3` (for JSON comparison inside the harness).

**Spec:** `docs/superpowers/specs/2026-12-28-phase-2-core-diagnostics-design.md` (companion: `docs/superpowers/plans/2026-12-28-phase-2-core-diagnostics.md`).

## Global Constraints

- Rust workspace edition `2024`, pinned toolchain `1.95.0`, MSRV `1.89`, `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy -D warnings`, `clippy::pedantic`.
- Zero new dependencies added to `Cargo.toml` / `Cargo.lock`.
- Do not modify `ld-operation-registry`, `ld-repair`, `apps/privileged-agent`, SQLite schemas, or D-Bus/Polkit contracts.
- Reuse the cached Ubuntu 24.04 minimal cloud image at `${XDG_CACHE_HOME:-$HOME/.cache}/linux-doctor-vm/ubuntu-24.04-minimal-cloudimg-amd64.img` and the existing QEMU/KVM/cloud-init/SSH/cleanup conventions in `tests/vm/run_polkit_vm_tests.sh`.
- Never use shells (`sh`/`bash`), `env`, `sudo`, or `pkexec` inside the Rust probe client; invoke the real `ld-collectors` `SystemProbeRunner`, `PackagesCollector`, `AptDpkgAdapter`, `ServicesCollector`, and `StorageCollector` APIs.
- All probes must remain strictly read-only: verify `/var/lib/dpkg/status` SHA-256 and `/var/lib/dpkg/updates` entries are unchanged across probe runs.
- Never print secrets, credentials, private keys, or unredacted host logs into docs/changelog; redact or summarize safely.
- Follow `AGENTS.md` mandatory same-task doc updates (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, plus `Linux-Doctor-TDD.md` if test matrix entries change).

## Tasks

### Task 1: Add `phase2_probes_vm_client` example binary in `tests/vm/`

**Files:**
- Modify: `crates/ld-collectors/Cargo.toml`
- Create: `tests/vm/phase2_probes_vm_client.rs`

**Requirements:**
- Register `[[example]] name = "phase2_probes_vm_client" path = "../../tests/vm/phase2_probes_vm_client.rs"` in `crates/ld-collectors/Cargo.toml` without adding any dependencies.
- Keep zero `unsafe_code`, satisfy `clippy --all-targets -- -D warnings` (including `pedantic`) and `missing_docs = "warn"`.
- Accept CLI usage: `phase2_probes_vm_client <label>`.
- Read `/etc/os-release` (fallback `/usr/lib/os-release`) and `/proc/sys/kernel/osrelease` using `ld_platform::{read_bounded_file, parse_os_release, detect_init_system, detect_package_managers, DEFAULT_MAX_FILE_BYTES}` to construct `OsInfo`.
- Run with real production defaults (`SystemProbeRunner`, target `/`, `allow_network_probes: false`, `local_sensitive_collection: true`, `timeout_ms: 20_000`):
  1. `PackagesCollector::new().collect(&req, &ctx)`
  2. `AptDpkgAdapter::new().preview_transaction(&os_info, &PackageChangeRequest::CheckUpgrade)`
  3. `ServicesCollector::new().collect(&req, &ctx)`
  4. `StorageCollector::new().collect(&req, &ctx)`
- Validate core contracts inside the client (returning non-zero `ExitCode::FAILURE` with a clear `FAIL: ...` message on stderr if violated):
  - Zero `ProbeStatus::Unsupported` across all emitted `probe.*.status` and `package.probe_statuses`.
  - Required evidence keys present:
    - Packages: `package.manager == "apt"`, `package.adapter_supported == true`, `package.probe_statuses` contains `dpkg.audit`, `dpkg_query.status`, `apt_cache.policy`, `apt_get.check`.
    - Services: `service.init_system`, `service.failed_units_status`, `service.disabled_units_status`, `service.journal_status`, and if `service.journal_warnings` is present its `RedactionLevel` must be `RedactionLevel::LocalOnly`.
    - Packages redaction: if `package.repository_warnings` is present its `RedactionLevel` must be `RedactionLevel::LocalOnly`.
    - Storage: `storage.mount_count`, `storage.block_devices`, `storage.smart_status`, `storage.io_error_indicators`.
- Print one structured JSON object to stdout containing:
  - `label`, `env_locale` (`LC_ALL`, `LANG`, `LANGUAGE`), `distro_id`, `pretty_name`, `init_system`
  - `packages`: `probe_statuses` (map of `probe_id -> {status, exit_code, has_tool_version}`), `interrupted_transactions`, `broken_packages`, `held_packages`, `unmet_dependencies`, `stale_metadata_detected`, `signature_errors`, `repository_warnings_count`, `repository_warnings_redaction`, `downgrade_warnings`, `limitations`, `preview_supported`, `preview_would_upgrade_count`, `preview_would_remove_count`, `preview_limitations`
  - `services`: `init_system`, `failed_units_status`, `failed_units`, `disabled_units_status`, `disabled_units_count`, `journal_status`, `journal_warnings_count`, `journal_warnings_redaction`, `probes` (map of `probe_id -> {status, exit_code, truncated, has_tool_version}`)
  - `storage`: `mount_count`, `readonly_mounts`, `smart_status`, `smart_devices`, `io_error_indicators`, `probes` (map of `probe_id -> {status, exit_code, truncated, has_tool_version}`)
  - Do NOT print raw `journal_warnings` lines, raw `repository_warnings` lines, or sensitive paths to stdout.
- Verify compilation and lint: `cargo build --locked --package ld-collectors --example phase2_probes_vm_client && cargo clippy --locked --package ld-collectors --all-targets -- -D warnings`.
- Commit cleanly on `feat/phase-2-vm-smoke-test`.

---

### Task 2: Add `tests/vm/run_phase2_vm_tests.sh` and execute live Ubuntu 24.04 VM smoke tests

**Files:**
- Create: `tests/vm/run_phase2_vm_tests.sh` (mode `0755`)

**Requirements:**
- Reuse exact VM bootstrap conventions from `tests/vm/run_polkit_vm_tests.sh`:
  - Same `CACHE_DIR` / `BASE_IMAGE` (`ubuntu-24.04-minimal-cloudimg-amd64.img`) download + SHA-256 verification fallback if uncached.
  - Same QEMU/KVM (`-enable-kvm -cpu host -smp 2 -m 2048 -nographic -serial ...`), `cloud-init`, ephemeral ed25519 SSH key, `ldadmin` (sudo) + `ldtest` (uid 1001, unprivileged) users, `trap cleanup EXIT INT TERM`.
  - Binary path `CLIENT_BIN="${CLIENT_BIN:-$REPO_ROOT/target/debug/examples/phase2_probes_vm_client}"` (stripped copy staged in `$WORK_DIR/stage`).
  - Keep strict `set -euo pipefail`.
- Test sequence inside the disposable VM:
  1. **P1 (English `C.UTF-8`, unprivileged `ldtest`, before `smartmontools`):**
     - Record baseline SHA-256 of `/var/lib/dpkg/status` and file count of `/var/lib/dpkg/updates`.
     - Run `phase2_probes_vm_client p1-en-unpriv-no-smart` under `env LC_ALL=C.UTF-8 LANG=C.UTF-8` as `ldtest`.
     - Assert `packages.probe_statuses.{dpkg.audit, dpkg_query.status, apt_cache.policy, apt_get.check}.status == "ok"`, `packages.preview_supported == true`, `services.failed_units_status == "available"`, `services.disabled_units_status == "available"`, and `storage.smart_status == "tool_missing"` (unless `smartctl` or `nvme` happened to be preinstalled in the minimal image — detect dynamically and log clearly).
  2. **Install `smartmontools`, `locales`, and `language-pack-de` inside the VM:**
     - Run `apt-get update -qq` and `DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends smartmontools locales language-pack-de`.
     - Generate `de_DE.UTF-8` (`locale-gen de_DE.UTF-8` / verify via `locale -a | grep -qi de_DE`).
     - Re-record baseline SHA-256 of `/var/lib/dpkg/status` and `/var/lib/dpkg/updates` count (post-install baseline for P2–P4 read-only integrity check!).
  3. **P2 (English `C.UTF-8`, unprivileged `ldtest` AND `root`, with `smartmontools`):**
     - Run as `ldtest` (`p2-en-unpriv`) and as `root` (`p2-en-root`) under `LC_ALL=C.UTF-8 LANG=C.UTF-8`.
     - Verify `smartctl` is present and invoked (`storage.probes` contains `storage.smart.vda` or another block device, or report exact device name).
     - Verify `root` run obtains `services.journal_status == "available"` and `services.journal_warnings_redaction == "local_only"` (when `service.journal_warnings` is emitted).
     - Verify honest unprivileged `journalctl` classification (`permission_denied` or `available` depending on image defaults).
     - Verify honest `smartctl` classification on virtual disk (must NOT falsely report `hardware_failure` on a healthy virtio disk; expect `permission_denied`, `failed`, or `unavailable` depending on privilege & virtio support, and log exact raw `smartctl` exit code/summary for evidence!).
  4. **P3 (Non-English `de_DE.UTF-8` localization proof + `ldtest` AND `root`):**
     - Prove that the VM genuinely localizes CLI output by comparing raw `apt-get -s --no-download check` (and `dpkg --audit` / `apt-get --version` / `systemctl --help` or `apt-get -s --no-download upgrade` summary line) invoked directly with `LC_ALL=C.UTF-8 LANG=C.UTF-8 LANGUAGE=` vs `LC_ALL=de_DE.UTF-8 LANG=de_DE.UTF-8 LANGUAGE=de_DE:de` (assert at least one raw command produces different non-English output under `de_DE.UTF-8`).
     - Run `phase2_probes_vm_client p3-de-unpriv` as `ldtest` and `phase2_probes_vm_client p3-de-root` as `root` under `LC_ALL=de_DE.UTF-8 LANG=de_DE.UTF-8 LANGUAGE=de_DE:de`.
     - Use an inline `python3` assertion comparing `p2-en-unpriv` vs `p3-de-unpriv` and `p2-en-root` vs `p3-de-root`:
       - Exact equality on `packages.probe_statuses` statuses/exit_codes, `broken_packages`, `held_packages`, `unmet_dependencies`, `signature_errors`, `downgrade_warnings`, `preview_supported`, `preview_would_upgrade_count`, `preview_would_remove_count`.
       - Exact equality on `services.failed_units_status`, `services.failed_units`, `services.disabled_units_status`, `services.disabled_units_count`, `services.journal_status`, and `services.probes` statuses/exit_codes.
       - Exact equality on `storage.smart_status`, `storage.smart_devices`, and `storage.probes` statuses/exit_codes.
       - Also confirm `env_locale` recorded `LC_ALL == "de_DE.UTF-8"` inside the `p3-*` child runs (proving `SystemProbeRunner` pinned the subprocess locale internally, NOT the caller).
  5. **P4 (Read-only integrity check):**
     - Assert `/var/lib/dpkg/status` SHA-256 and `/var/lib/dpkg/updates` entry count after P3 match the post-install baseline before P2.
- Check syntax with `bash -n tests/vm/run_phase2_vm_tests.sh`.
- Build `phase2_probes_vm_client` and execute `./tests/vm/run_phase2_vm_tests.sh` live against QEMU/KVM.
- Commit cleanly on `feat/phase-2-vm-smoke-test`. (If the live VM reveals any real bug in `ld-collectors`, STOP and report the exact failure to fix it with a regression test before syncing docs!)

---

### Task 3: Sync canonical documentation with verified live VM results

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `CHANGELOG.md`
- Modify: `Linux-Doctor-TDD.md` (if Phase 2 test matrix / `tests/vm/` listing is referenced)

**Requirements:**
- Record ONLY verified facts from Task 2 (exact VM pass/fail results, exact probe statuses observed under `C.UTF-8` and `de_DE.UTF-8`, exact `smartctl` / `journalctl` / `apt-get` / `dpkg` / `systemctl` outcomes, exact runtime duration, and any remaining limitations such as virtio disks lacking real SMART hardware sensors).
- Remove the stale "live Ubuntu 24.04 VM smoke test pending" notes from `README.md` and `Linux-Doctor-PRD.md` once verified.
- Add an entry under `[Unreleased]` in `CHANGELOG.md`.
- Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` (or scoped checks if no production code changed), and `git diff --check`.
- Commit cleanly on `feat/phase-2-vm-smoke-test`.
