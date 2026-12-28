<div align="center">

<img src="assets/linux-doctor-banner.svg" alt="Linux Doctor Banner" width="100%" />

<br />
<br />

# Linux Doctor

**Evidence-led Linux diagnostics, distribution-aware troubleshooting, typed repair playbooks, verification, and safe recovery.**

<p>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-10b981?style=for-the-badge&logo=open-source-initiative&logoColor=white" alt="License: MIT" /></a>
  <img src="https://img.shields.io/badge/Status-Spec%20%26%20Plan%20Baseline-06b6d4?style=for-the-badge&logo=blueprint&logoColor=white" alt="Status: Spec & Plan Baseline" />
  <img src="https://img.shields.io/badge/Rust-Edition%202024-f97316?style=for-the-badge&logo=rust&logoColor=white" alt="Rust Edition 2024" />
  <img src="https://img.shields.io/badge/GUI-Qt%206%20%2F%20QML-22c55e?style=for-the-badge&logo=qt&logoColor=white" alt="GUI: Qt 6 / QML" />
  <img src="https://img.shields.io/badge/IPC-D--Bus%20%2B%20Polkit-3b82f6?style=for-the-badge&logo=linux&logoColor=white" alt="IPC: D-Bus + Polkit" />
  <img src="https://img.shields.io/badge/Storage-SQLite%20WAL-64748b?style=for-the-badge&logo=sqlite&logoColor=white" alt="Storage: SQLite" />
</p>

<p>
  <a href="#overview">Overview</a> •
  <a href="#architecture">Architecture</a> •
  <a href="#capabilities">Capabilities</a> •
  <a href="#supported-platforms">Platforms</a> •
  <a href="#security--privacy">Security</a> •
  <a href="#documentation-hub">Specs &amp; Plans</a> •
  <a href="#roadmap">Roadmap</a>
</p>

</div>

---

> [!NOTE]
> **Project Status:** TDD Plan Tasks 1–9, the production repair path (`ed25519-dalek` `3.0.0` / `curve25519-dalek` `5.1.1` signature verification resolving `RUSTSEC-2026-0620`, ownership-preserving `ld-backup`, `PolkitAuthorizer` + 7 offline root operations in `privileged-agent` (expanded from 4 in Phase 4 mutating recovery slice), unprivileged user-session split, `ld-app-service` end-to-end repair wiring, reproducible release bundle/SBOM & split `.deb` build scripts, and disposable QEMU/KVM Ubuntu 24.04 LTS VM verification), **Phase 2 Core Diagnostics** (9 read-only collectors wired in `AppService` with `ProbeRunner` restricted to host root `/` and `NoopProbeRunner` for fixture roots, offline-default `DisabledNetworkProbe` with `ScanRequest::allow_network_probes = false`, Ubuntu/Debian-only `AptDpkgAdapter` + `UnsupportedPackageAdapter`, and 7 deterministic honesty/safety `core_rules`), the **Phase 4 Advanced Recovery read-only & planning slice** (11 total read-only collectors adding `system.files` and `system.boot_kernel`, allowlisted `dkms`/`bootctl`/`efibootmgr`/`mokutil`/`ldconfig` probes, `build_config_diff_preview`, `plan_kernel_downgrade`/`plan_driver_recovery`/`plan_filesystem_recovery`, 7 `offline_recovery_guides()`, 4 deterministic Phase 4 safety rules, and `BootKernelScreenDto`/`BootKernelPage.qml` wiring), **Offline Knowledge Search (Option A)** (`ld-knowledge::offline_articles` curated 15-article pack covering all 21 real rule IDs across `rules/catalog/` and `crates/ld-rules/src/`, `AppService::search_offline_knowledge` unifying 7 built-in recovery guides + 15 curated articles + redacted local findings + unexpired verified `knowledge_cache` rows over existing `migrations/0002_knowledge_cache.sql` `LIKE` search with zero schema migrations and zero new external crates, `ld-desktop --search <query> [--limit <n>] [--db <path>] [--root <path>] [--json]` CLI, and updated `GlobalSearch.qml` copy), **Phase 5 Deterministic Root-Cause Correlation** (`ld-diagnostics::correlation` exporting `CORRELATION_ENGINE_MODE = "deterministic_rules_v1"`, `CAUSATION_DISCLAIMER`, `CorrelationRole`/`CorrelationStep`/`CorrelationChain`/`CorrelationReport`, `correlate_findings`, and 6 deterministic rule IDs; `AppService::correlate_latest_scan` + redacted `CorrelationRoleVm`/`CorrelationStepVm`/`CorrelationChainVm`/`CorrelationReportVm` on `ScanRunDto.correlations` and `AppSnapshotDto.correlations`; `DesktopShellViewModel.correlations` preserving 16 canonical screens; and `linux-doctor-desktop --correlate [--db <path>] [--root <path>] [--json]` CLI with zero schema migrations, zero new external crates, and zero privileged ops), and **Phase 5 Deterministic Evidence-Based Recommendations** (private module `crates/ld-app-service/src/recommendations.rs` with `RECOMMENDATIONS_ENGINE_MODE = "deterministic_evidence_links_v1"`, `RECOMMENDATIONS_DISCLAIMER`, and `build_recommendations` over `15` bundled offline articles, `7` recovery guides, and `3` verified unsigned metadata-only catalog playbooks — `audio.restart_pipewire_user_service`, `network.flush_dns_cache`, `system.backup_resolved_config`; re-exported DTOs `RecommendationCompatibility`, `RecommendationTargetKind`, `RecommendedArticleVm`, `RecommendedGuideVm`, `RecommendedPlaybookVm`, `RecommendationBundleVm`, and `RecommendationsReportVm`; `AppService::recommend_for_latest_scan`, `ScanRunDto.recommendations`, `AppSnapshotDto.recommendations`, `DesktopShellViewModel.recommendations` preserving 16 canonical screens, and `linux-doctor-desktop --recommend [--db <path>] [--root <path>] [--json]` CLI with zero schema migrations, zero new external crates, zero network I/O, and zero privileged ops), new `ld-app-service` facade helpers (`run_categories_scan` returning `ErrorCode::InvalidArgument` for unrecognized categories, `load_finding_detail`), and **Feature-Gated Qt 6.10.2/QML `cxx-qt` 0.10 Bridge** (behind optional `qt` Cargo feature in `apps/desktop/Cargo.toml` pinning `cxx` `1.0`, `cxx-qt` `0.10.0`, `cxx-qt-lib` `0.10.0` [`qt_gui`, `qt_qml`, `qt_quickcontrols`], and `cxx-qt-build` `0.10.0` against `Qt 6.10.2`; `apps/desktop/build.rs` AOT-compiling static QML module `org.linuxdoctor.desktop` `1.0` at `qrc:/qt/qml/org/linuxdoctor/desktop/qml/Main.qml`; `LinuxDoctorBridge` QObject in `apps/desktop/src/qt_bridge.rs` running `AppService` calls on background Tokio worker `ld-desktop-worker` and marshaling updates onto Qt via `CxxQtThread::queue`; root `Cargo.toml`, all 19 backend crates, and `apps/privileged-agent` retaining `unsafe_code = "forbid"` while `apps/desktop` uses `unsafe_code = "deny"` with `#[allow(unsafe_code)]` scoped strictly to `qt_bridge`; default builds remaining Qt-free while `--features qt` launches the native window on `--gui` or no mode flag and preserves all headless CLI flags), **Monotonic Request-ID Ordering & Desktop UI Feedback** (`apps/desktop/src/qt_bridge.rs` `RequestCounters` for `snapshot`/`finding`/`search`/`report` lanes invalidating stale async completions and in-flight finding lookups on navigation, empty selection, or post-scan snapshot replacement; `Main.qml`, `AppShell.qml`, `ScanControls.qml`, `OverviewPage.qml`, `DiagnosticsPage.qml`, `RepairReviewPage.qml`, and `ReportsPage.qml` wiring dedicated UI feedback for `status_message`, `is_scanning`, `search_results_json`, `report_preview_json`, `approval_message`, and `error_occurred`, non-eager `finding_detail`/`repair_progress` navigation, escaped `&` mnemonics in `NavigationRail.qml`, `StackView` margins `16`/`12` in `AppShell.qml`, and `320`px unclipped `GlobalSearch` in `HeaderBar.qml` / `GlobalSearch.qml`) are implemented on this branch (prior baseline `401/401` workspace tests passing across `76` suites: `56` non-doc test targets, `0` failed, `0` ignored; `20` doc-test targets, `0` doc-tests; full workspace suite was not re-run in the Qt UI feedback slice — this slice verified `cargo build -p ld-desktop --features qt`, `cargo test -p ld-desktop --features qt` [`11` lib + `7` bin passed], `cargo test -p ld-desktop` [`2` lib + `7` bin passed, headless Qt-free], `cargo test --test gui_vertical_slice_tests` [`25` passed], `cargo clippy -p ld-desktop --features qt --all-targets -- -D warnings` clean, `/usr/lib/qt6/bin/qmllint` exit `0` on modified `.qml` files [with pre-existing `unqualified` warnings on untouched lines in `NavigationRail.qml` and `DiagnosticsPage.qml`], and live X11 `DISPLAY=:0` desktop verification on Cinnamon/X11 with `Qt 6.10.2`, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, and a synthetic Ubuntu 24.04 fixture DB: AT-SPI discovered all 16 navigation items [`NAV_FOUND=16/16`], all 16 screens rendered with unique screenshots, `StackView` margins, escaped `&` mnemonics [`CPU & Memory`, `GPU & Display`, `Boot & Kernel`], unclipped `GlobalSearch` placeholder [`Search offline knowledge and findings...`], persistent bottom status bar [`status_message`], interactive offline search [`memory` -> 6 matches + `limitation_note` + `Close`], redacted report preview [`ReportsPage`], non-eager `Inspect` finding transition [`OverviewPage` -> `Finding detail` after lookup], and zero QML runtime errors/warnings on `stderr` [only pre-existing Qt AT-SPI `GetApplicationBusAddress` notice]; Phase 2 live Ubuntu 24.04 LTS QEMU/KVM VM probe smoke tests `P1`–`P4` passed in `59s` under both `C.UTF-8` and `de_DE.UTF-8` with `preview_would_upgrade_count: 23`, `preview_limitations: []`, `smart_probes: ["storage.smart.vda", "storage.smart.vdb"]`, `dpkg-query` `284/284` 3-column tab rows, exact EN/DE parity including `preview_limitations`, and unchanged `/var/lib/dpkg/status` SHA-256; `ed25519-dalek 3.0.0` Polkit VM `T1`–`T7` + hardening passed in `34s` with `MemoryCurrent=2510848` [`2.3M`, peak `2.6M`], `3` tasks, `AF_UNIX`-only, `DevicePolicy=closed`, `DeviceAllow=block-* r,char-rtc r`, zero listeners; split `.deb` release VM suite `R1`–`R6` passed in `53s`; Phase 4 Legacy BIOS live Ubuntu 24.04 LTS QEMU/KVM VM smoke tests `Q1`–`Q4` passed in `38s` via `./tests/vm/run_phase4_vm_tests.sh` / `phase4_probes_vm_client` after the `/usr/sbin/dkms` fix `b07d2ae`; Phase 4 UEFI / Secure Boot / `systemd-boot` / DKMS live VM smoke tests `U1`–`U2` passed in `88s` via `./tests/vm/run_phase4_uefi_vm_tests.sh` [commit `89afb04`] after the `probe_bootctl` `Permission denied` fix `21189d1`, with `probe_allowlist_phase4_tests` `5/5`, `kernel_boot_tests` `26/26`, and `probe_runner_tests` `10/10`). **Known limitations:** Evidence-based recommendations are non-AI deterministic links over offline catalogs and unsigned catalog playbook metadata only (`is_signed: false`; execution still requires a verified signature and explicit user approval), never execute automatically, perform no network I/O or privileged ops, and do not prove causation; deterministic correlation never proves causation (`offline_only: true`, hedged hypothesis language, `min` confidence / `max` severity across triggering findings only, safety-guard isolation for `boot.bootloader.write_guard`, `storage.fs.mounted_repair_refused`, `system.memory.snapshot_disclaimer`, and `audio.output.unverified`, non-numeric `memory.oom_killer_events` status limitation e.g. `"tool_missing"`, explicit `/boot` free-space unmeasured limitation when no direct inode/space exhaustion evidence exists, and `Unknown` domain-rule limitations; no network, AI, or privileged ops); offline knowledge search uses case-insensitive ASCII `LIKE` substring matching only (`"substring_like"`, `offline_only: true`; no stemming, no BM25, no fuzzy ranking), scans up to the 200 most recent local findings, and pre-filters up to 50 unexpired verified `knowledge_cache` rows on `title`/`summary` only (`id`/`body_markdown` are post-filtered in memory); `--db` requires a private subdirectory because `SqliteStorage::open` applies `0o700` permissions to the DB parent directory; Phase 4 now includes both the read-only/planning slice and the **Phase 4 privileged mutating recovery slice** (`file.apply_config_edit` [`org.linuxdoctor.agent.storage-recovery`, `Medium`, `EditableConfigId`: `hosts`, `nsswitch_conf`, `resolved_conf`, `ld_so_conf`, excluding `/etc/resolv.conf`, `fstab`, `wireplumber_conf`], `file.apply_fstab_edit` [`org.linuxdoctor.agent.boot-repair`, `High`, active-`/` mount invariant], and `boot.initramfs.rebuild` [`org.linuxdoctor.agent.boot-repair`, `High`, `NonIdempotent`, `120s` timeout, `MAX_KERNEL_VERSION_LEN = 118`, `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB`, `MIN_BOOT_FREE_BYTES = 128 MiB`, `/usr/sbin/update-initramfs` and `/usr/bin/dracut`, `ALLOWED_BINARIES` entries `/usr/bin/lsinitramfs` and `/usr/bin/lsinitrd`, `HostExecutor::run_with_output_limit` with `MAX_INSPECTION_OUTPUT_BYTES = 16 MiB` and `MAX_COMMAND_OUTPUT_BYTES = 64 KiB` unchanged, `BoundedReadOutput` raw-byte overflow detection prior to lossy UTF-8 conversion/redaction, `ensure_inspector_available` precheck before mutating `/boot`, fail-closed auto-restore on missing `.ko` modules/`fsck`/`etc/mtab` [`etc/mtab` required for `UpdateInitramfs` only], archive-inspecting `verify()`, honest `rollback_handle: None` when `had_prior_image == false`]; Arch `mkinitcpio` deferred with `CapabilityUnavailable`, `ld-backup` `*_with_limit` / `write_safe_file_preserving_stat` / `available_bytes_on_dir` / `b'+'` in `validate_resource_id`, `ld-collectors` `/etc/systemd/resolved.conf` + `validate_resolved_conf`, `AgentCore::check_operation_with_preflight` [`TOKEN_TTL = 60s` unchanged, `5s` D-Bus `PREFLIGHT_TIMEOUT`], `ld-backup` `64 KiB` streaming `sha256_file_nofollow`/`verify_backup_streaming`, `ctx.transaction_id` & cross-distro rollback binding, `validate_ld_so_conf` `..` check, concurrent `run_direct_blocking` pipe drains, `packaging/systemd/linux-doctor-agent.service` optional `-/boot` + `MemoryMax=512M` + `TasksMax=64` + sandbox hardening `e8d8f88` + `d9de636` [`PrivateDevices=false`, `DevicePolicy=closed`, `DeviceAllow=block-* r` (`CAP_MKNOD` omitted; systemd reports `DeviceAllow=block-* r,char-rtc r` due to `ProtectClock=true`), `ProtectKernelModules=false` read-only under `ProtectSystem=strict` with `CAP_SYS_MODULE` omitted, `ProcSubset=all` keeping `ProtectProc=invisible`, separate `SystemCallFilter=~@module`], `DbusAgentClient::connect_system_with_exec_timeout` [`130s` in `ld-app-service`]); **live Ubuntu 24.04 LTS QEMU/KVM Polkit VM verification for the 3 mutating operations PASSED** (`tests/vm/run_phase4_mutators_vm_tests.sh` / `phase4_mutators_vm_client`, commits `db95e69` + `e8d8f88` + `98b9b57` + `2a7a5e9` + `d9de636`, kernel `6.8.0-155-generic`, `dbus`/`polkitd`/`systemd-resolved`/`initramfs-tools`, `61s`: `M1`–`M6` + systemd hardening PASS — `M1` no-rule deny with `3` `authorization.denied` audits / `0` backups / unchanged hashes, `M2` D-Bus `check_operation` `7` rejected / `3` allowed, `M3` Polkit scoping `storage-recovery` allowed vs `boot-repair` denied, `M4` `/etc/hosts` edit+verify+rollback `0:0:644` + SHA-256 [`0700`/`0600` backups], `M5` `/etc/fstab` active-`/` drop rejected `InvalidArgument` + edit+verify+rollback `0:0:644` + SHA-256, `M6` `boot.initramfs.rebuild` `ELAPSED_MS=12976` / `total_elapsed_ms=19866` vs `TOKEN_TTL=60s`, runtime `lsinitramfs` validation `entries=567` [`149` modules, `has_fsck=true`, `has_mtab=true`], exact `0:0:644` + SHA-256 rollback; `MemoryCurrent=77783040` [`74.1M`], `MemoryPeak=139173888` [`132.7M` / `512.0M`], `TasksCurrent=4` / `64`, `AF_UNIX`-only, `DevicePolicy=closed`, `DeviceAllow=block-* r,char-rtc r`, `init_module`/`finit_module`/`delete_module` excluded, zero listeners, clean `journalctl`); `run_polkit_vm_tests.sh` (`T1`–`T7` + `DevicePolicy=closed` hardening PASS in `34s`) and `run_release_vm_tests.sh` (`R1`–`R6` + `DevicePolicy=closed` hardening PASS in `53s`, `capabilities=7`, `tcp_udp_sockets=0`) were re-run live on Ubuntu 24.04 LTS QEMU/KVM after `d9de636`; Fedora/openSUSE `dracut` live VM pass and Arch `mkinitcpio` (`CapabilityUnavailable`) are deferred future plans outside the Ubuntu/Debian v1.0 scope, while kernel/driver/bootloader mutations remain pending; UEFI (`U1` Secure Boot enabled + GRUB + real DKMS `ld-smoke/0.1.0`, `U2` Secure Boot disabled [Setup Mode] + `systemd-boot 255.4-1ubuntu8.19` + DKMS) is verified in QEMU/KVM (`tests/vm/run_phase4_uefi_vm_tests.sh`, `88s`, exit `0`), while `KernelBootCollector`'s direct `mokutil` fallback was not invoked inside `U1`/`U2` because `SecureBoot-*` efivar was world-readable (`644`) on Ubuntu 24.04 (verified via direct `/usr/bin/mokutil --sb-state`, Legacy BIOS `Q1`/`Q2`, and the non-secboot `OVMF_CODE_4M.fd` diagnostic returning `unavailable`) and `efibootmgr_only` fallback was not exercised under real UEFI with neither GRUB nor `systemd-boot`; in the Ubuntu 24.04 VM smoke test, virtual disks (`vda`/`vdb`) lack physical SMART hardware sensors (`smart_status: "failed"`, zero false `hardware_failure`; `fd<digits>`/`sr<digits>` are excluded from SMART probing in both sysfs and `lsblk` paths while retained in `storage.block_devices`); non-APT package adapters (`Dnf`, `Zypper`, `Pacman`, `Apk`, `Nix`, `Portage`, `Flatpak`, `Snap`, `AppImage`) remain explicitly unsupported declarations; `package.apt.refresh_metadata` and `package.dnf.refresh_metadata` remain compiled in `ld-operation-registry` but deferred from the network-isolated root agent; release signing keys are not yet provisioned (empty trust stores fail closed with `ErrorCode::PlaybookInvalid`); optional AI assistant and live TLS HTTP client remain pending (`OfflineTransport` default); feature-gated `Qt 6.10.2` / `cxx-qt` `0.10.0` bridge (`RequestCounters` monotonic request-ID ordering, dedicated QML UI feedback for `status_message`/`is_scanning`/`search_results_json`/`report_preview_json`/`approval_message`/`error_occurred`, non-eager navigation, layout/mnemonic fixes), `qmllint` on modified `.qml` files, and live X11 `DISPLAY=:0` verification (`NAV_FOUND=16/16` via AT-SPI, all 16 screens screenshot-verified, interactive search/report-preview/`Inspect` navigation verified) pass with `--features qt`, while Wayland, high-DPI, `.deb` packaging with `--features qt`, live triggering on the read-only fixture of the `error_occurred` alert banner / `approval_message` banner (no repair plan in fixture DB) / `is_scanning` busy-cancel controls during an active long-running scan (all three wired in QML, `qmllint`-clean, and covered by `gui_vertical_slice_tests`), live Ed25519 playbook selection/execution from Repair Review, pre-existing `[unqualified]` `qmllint` warnings on untouched lines in `NavigationRail.qml` and `DiagnosticsPage.qml`, and untracked `apps/desktop/.qmlls.ini` generated by `cxx-qt-build` remain pending/open; offline Flatpak Cargo vendoring remains pending; native Fedora `.rpm` and Arch `PKGBUILD` VM install/upgrade/uninstall/rollback suites are deferred to future planning (see `docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md`).

> [!IMPORTANT]
> **Operating Principle:** *Detect with evidence. Explain uncertainty. Repair only within verified boundaries. Preserve user data. Verify every result. Recover safely when a repair fails.*

---

## Overview

**Linux Doctor** is a modular, local-first desktop platform built to help beginners, advanced users, developers, and system administrators diagnose, understand, troubleshoot, repair, and recover Linux systems without exposing an unrestricted root shell.

<table>
  <tr>
    <td width="33%" valign="top">
      <h3>🔍 Evidence-Led</h3>
      <p>Every finding cites timestamped, source-tagged observations from read-only collectors. Missing, stale, or permission-restricted checks are labeled honestly — never disguised as healthy.</p>
    </td>
    <td width="33%" valign="top">
      <h3>🛡️ Least Privilege</h3>
      <p>The GUI runs strictly as the logged-in user. Mutations pass through a minimal privileged agent (<code>org.linuxdoctor.Agent1</code>) gated by Polkit and compiled allowlisted operation IDs.</p>
    </td>
    <td width="33%" valign="top">
      <h3>↩️ Recoverable</h3>
      <p>Repairs follow a durable state machine with preflight rechecks, scoped backups, postcondition verification, rollback handling, and explicit manual recovery instructions.</p>
    </td>
  </tr>
  <tr>
    <td width="33%" valign="top">
      <h3>📴 Offline-First</h3>
      <p>Core discovery, baseline scans, local history, and locally available repairs run entirely offline using SQLite — no user account or cloud connection required.</p>
    </td>
    <td width="33%" valign="top">
      <h3>🔐 Privacy by Design</h3>
      <p>Data minimization by default, zero silent telemetry, previewable exports with automatic redaction (usernames, home paths, IPs, serials, tokens), and explicit consent before any upload.</p>
    </td>
    <td width="33%" valign="top">
      <h3>🧩 Modular &amp; Safe AI</h3>
      <p>Optional AI and community knowledge assist with explanations and playbook search only — neither can execute commands, mint tokens, or bypass local validation.</p>
    </td>
  </tr>
</table>

---

## Architecture

Linux Doctor uses a **modular monolith** desktop application paired with an isolated, narrowly scoped **privileged system agent**.

```mermaid
flowchart TB
    subgraph Desktop["Unprivileged Desktop Session"]
        UI["GUI · Qt 6 / QML"]
        CORE["Application Core"]
        SCAN["Diagnostic Orchestrator"]
        RULES["Deterministic Rule Engine"]
        REPAIR["Repair Orchestrator"]
        DB[("SQLite Local DB")]
        REPORT["Redaction &amp; Reporting"]
        KB["Knowledge Client (Optional)"]
        AI["AI Assistant Adapter (Optional)"]

        UI <--> CORE
        CORE --> SCAN --> RULES --> DB
        CORE --> REPAIR --> DB
        CORE --> REPORT
        CORE --> KB
        CORE --> AI
    end

    subgraph Boundary["Privilege &amp; OS Boundary"]
        RO["Read-Only OS Collectors"]
        DBUS["D-Bus · org.linuxdoctor.Agent1"]
        PK["Polkit Authorization"]
        AGENT["Privileged Agent (ld-agent)"]
        REG["Typed Operation Registry"]
        OS["Linux Kernel · Services · Packages · Filesystems"]
    end

    SCAN --> RO --> OS
    REPAIR --> DBUS --> PK --> AGENT --> REG --> OS

    subgraph Cloud["Optional Remote Platform"]
        API["HTTPS REST · /api/v1"]
        PG[("PostgreSQL")]
        API --> PG
    end

    KB -. opt-in .-> API
    AI -. consented, redacted .-> API
    REPORT -. consented upload .-> API
```

### The Trusted Repair Path

```text
User intent → evidence collection → deterministic diagnosis → compatible reviewed playbook
  → local preflight → explicit authorization → typed operation → verification → audit & recovery
```

- **No arbitrary root execution:** There is no `RunCommand`, `ExecuteShell`, or `write_arbitrary_file` API anywhere in the agent.
- **Declarative playbooks:** Playbooks reference compiled, reviewed operation IDs — never raw shell scripts.
- **Durable transactions:** Every state transition is persisted before side effects so crashes or power loss are detected safely on restart instead of replaying mutations.

---

## Capabilities

| Priority | Domain | Scope |
| :---: | :--- | :--- |
| **P0** | **Dashboard &amp; One-Click Scan** | Host summary, freshness/unavailable states, read-only baseline scan, category selection, cancellation, redacted export |
| **P0** | **CPU, Memory &amp; Hardware** | Inventory, load, governors, pressure, swap/ZRAM, OOM events, sensor/firmware/driver evidence (opt-in stress tests only) |
| **P0** | **Audio Doctor** | ALSA, PipeWire/PulseAudio, user-session service state, routes, Bluetooth audio (never claims audible output without test/confirmation) |
| **P0** | **Storage Doctor** | Disks, partitions, inodes, read-only mounts, I/O errors, SMART/NVMe, LVM/RAID/Btrfs/LUKS; blocks unsafe mounted repairs |
| **P0** | **Network Doctor** | Interfaces, routes, DNS, DHCP, gateway vs external reachability separation, Wi-Fi/VPN/proxy/firewall, zero silent uploads |
| **P0** | **Software &amp; Packages** | APT/dpkg, DNF/RPM, Pacman, Zypper (plus planned APK/Nix/Portage), Flatpak/Snap/AppImage, lock respect, transaction previews |
| **P0** | **Services &amp; Logs** | systemd unit state, dependency failures, intentionally disabled vs failed distinction, bounded redacted journal queries |
| **P1** | **GPU &amp; Display** | NVIDIA/AMD/Intel drivers, modules, firmware, OpenGL/Vulkan, hybrid GPUs, EDID/modes/scaling, prior-config preservation |
| **P1** | **System Files &amp; Kernel/Boot** | `/etc/fstab`/hosts/resolver/linker checks with diff previews &amp; backups; DKMS, initramfs, fallback kernel preservation |
| **P1** | **Security, Power &amp; Performance** | Firewall/SSH/Secure Boot/update posture (no heuristic deletion), battery/ACPI/suspend, correlated bottleneck analysis |
| **P2** | **Specialist Modules** | CUPS, Camera, USB/BT, Firmware/UEFI, KVM/QEMU, Docker/Podman, Dev tools, Gaming/Proton, DEs, SSH/VNC/RDP, Time/RTC, Backup check, Accessibility |

> **What Linux Doctor never does:** promise 100% repair coverage, claim unverified repair success, auto-format/repartition/delete user data, forcibly clear package-manager locks, mix package commands across distros, or execute unreviewed community/AI scripts.

---

## Supported Platforms

| Tier | Target Distributions | Notes |
| :--- | :--- | :--- |
| **Current Targets (v1.0)** | Ubuntu, Debian | `x86_64`, `systemd`, APT/dpkg, split `.deb` packaging (decided 2026-12-28 per `ADR-012` / PRD §23 #2) |
| **Future Plans (Deferred)** | Fedora, Rocky Linux, AlmaLinux, openSUSE, Arch Linux &amp; derivatives, Linux Mint, Pop!\_OS, NixOS, Gentoo, Alpine, Kali, Raspberry Pi OS | Deferred until multi-distro adapters (`dracut`, `mkinitcpio`, DNF/Zypper/Pacman) and native packaging suites (`.rpm`, `PKGBUILD`) are prioritized |
| **Unsupported Hosts** | Unknown / malformed `/etc/os-release` | Placed in restricted compatibility mode; unsafe repairs explicitly blocked |

- **Architectures:** `x86_64` initially; `ARM64` where dependencies and hardware adapters permit.
- **Display servers:** X11 and Wayland (Qt 6/QML baseline per `LD-TDD-001` §1.3).
- **Init systems:** `systemd` initially; OpenRC/SysV require explicit adapters.

---

## Security &amp; Privacy

- **Privilege boundary:** GUI process is unprivileged; mutating calls cross D-Bus (`org.linuxdoctor.Agent1` at `/org/linuxdoctor/Agent1`) and require Polkit authorization.
- **Input &amp; path safety:** Agent independently validates typed JSON arguments, derives caller identity from the bus daemon, rejects unknown enum values, enforces `1 MiB` request limits, and uses safe directory-fd path resolution.
- **No secrets in storage or logs:** Short-lived capability tokens live strictly in memory (never written to SQLite or logs); redaction scrubs usernames, home paths, IP/MAC addresses, serials, tokens, and API keys before export.
- **Local database hygiene:** `${XDG_STATE_HOME:-~/.local/state}/linux-doctor/linux-doctor.db` (`0600` file, `0700` directory, foreign keys enabled, checksum-verified immutable migrations).
- **No silent telemetry:** Crash reporting, remote AI, and diagnostic bundle uploads are strictly opt-in with preview and explicit consent.

---

## Documentation Hub

All canonical specifications and coverage-verified implementation plans live directly in this repository:

| Document | Purpose |
| :--- | :--- |
| [Linux-Doctor-PRD.md](Linux-Doctor-PRD.md) | Product Requirements Document (`v1.0`) — vision, scope, P0–P2 modules, UX, roadmap, metrics, §23 decisions |
| [Linux-Doctor-SAD.md](Linux-Doctor-SAD.md) | Software Architecture Document (`LD-SAD-001` v1.0) — trust boundaries, crates, IPC, events, ADRs, deployment |
| [Linux-Doctor-SRS.md](Linux-Doctor-SRS.md) | Software Requirements Specification (`LD-SRS-001` v1.0) — 314 normative IDs (`FR`, `NFR`, `ARCH`, `API`, `UI`, `EPIC`, `TASK`, `TC`) |
| [Linux-Doctor-TDD.md](Linux-Doctor-TDD.md) | Technical Design Document (`LD-TDD-001` v1.0) — Rust contracts, migrations `0001`–`0003`, QML tree, fault injection |
| [AGENTS.md](AGENTS.md) | Engineering rules, workflow standards, and mandatory documentation update policy |
| [docs/adr/](docs/adr/) | Canonical ADRs (`ADR-001`–`ADR-012`) resolving all cross-spec conflicts |
| [CHANGELOG.md](CHANGELOG.md) | Keep a Changelog history (`[Unreleased]`) |

<details>
<summary><strong>Implementation Plans (docs/superpowers/plans/)</strong></summary>

<br />

| Plan | Coverage |
| :--- | :--- |
| [PRD Implementation Plan](docs/superpowers/plans/2026-12-28-linux-doctor-prd-plan.md) | Sections 1–24, Phases 1–7, all 22 nav views, 13 failure scenarios |
| [SAD Implementation Plan](docs/superpowers/plans/2026-12-28-linux-doctor-sad-plan.md) | 21 crates, `ADR-001`–`ADR-007`, 5 sequence diagrams, Phases A–G |
| [SRS Implementation Plan](docs/superpowers/plans/2026-12-28-linux-doctor-srs-plan.md) | 314/314 IDs (`ARCH`, `API`, `FR`, `NFR`, `UI`, `EPIC`, `TASK`, `TC`) |
| [TDD Implementation Plan](docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md) | Exact Rust DTOs/traits, migrations, `TDD-001`–`TDD-018`, `ADR-001`–`ADR-008` |

</details>

---

## Roadmap

| Phase | Milestone | Focus | Status |
| :---: | :--- | :--- | :---: |
| **0** | Specs &amp; Plans | PRD, SAD, SRS, TDD baseline + 4 coverage-verified plans + MIT license | ✅ Done |
| **1** | Foundation | TDD Tasks 1–5 backend crates, migrations `0001`–`0003`, 10 rules, redacted reporting, `ld-app-service`, `apps/desktop` view models, declarative Qt 6/QML tree, and feature-gated `cxx-qt` `0.10.0` (`Qt 6.10.2`) bridge (`--features qt`, `org.linuxdoctor.desktop` `1.0`), `LinuxDoctorBridge` monotonic `RequestCounters` ordering, dedicated UI feedback (`status_message`, `is_scanning`, `search_results_json`, `report_preview_json`, `approval_message`, `error_occurred`), non-eager nav, layout/mnemonic fixes, and live X11 (`DISPLAY=:0`) AT-SPI (`16/16`) + 16-screen screenshot &amp; interactive flow verification done; Wayland/high-DPI QA &amp; fixture-untriggered `error_occurred`/`approval_message`/`is_scanning` live triggers pending | 🚧 In Progress |
| **2** | Core Diagnostics | 9 read-only collectors (`system.os`, `system.hardware`, `system.cpu_memory`, `system.storage`, `system.services`, `system.audio`, `system.gpu`, `system.network`, `system.packages`) wired in `AppService` with allowlisted `ProbeRunner` (`SystemProbeRunner` on `/` only, `NoopProbeRunner` on fixture roots), offline-default `DisabledNetworkProbe` (`allow_network_probes: false`), Ubuntu/Debian-only `AptDpkgAdapter` + `UnsupportedPackageAdapter`, and 7 deterministic `core_rules`; live Ubuntu 24.04 LTS QEMU/KVM smoke test `P1`–`P4` PASS in `59s` (`tests/vm/run_phase2_vm_tests.sh`, `preview_would_upgrade_count: 23`, `preview_limitations: []`, `smart_probes: ["storage.smart.vda", "storage.smart.vdb"]`, `C.UTF-8` &amp; `de_DE.UTF-8` parity, `dpkg-query` `284/284` rows after format-escape fix, read-only `dpkg` integrity) | ✅ Done (VM-Verified) |
| **3** | Safe Repair | Pure-Rust `ed25519-dalek` `3.0.0` verification (`ld-playbooks`, `ld-knowledge`), ownership-preserving `ld-backup`, `PolkitAuthorizer` + 4 offline root ops (`file.backup_config`, `file.restore_config_backup`, `systemd.system_service.restart`, `network.dns.flush_cache`) in `privileged-agent`, unprivileged user-session dispatch (`systemd.user_service.*`), `ld-app-service` async repair wiring, and real QEMU/KVM Ubuntu 24.04 LTS VM verification (`T1`–`T7` + hardening PASS on `ed25519-dalek 3.0.0`); `package.{apt,dnf}.refresh_metadata` deferred from live root agent & release trust keys pending | ✅ Done (Offline Core) |
| **4** | Advanced Recovery | Read-only &amp; planning slice wired &amp; live-VM smoke-tested (`SystemFilesCollector`, `KernelBootCollector`, planners, 7 `offline_recovery_guides()`, 4 safety rules, `BootKernelScreenDto`/`BootKernelPage.qml`; Legacy BIOS `Q1`–`Q4` PASS in `38s`, UEFI/Secure Boot/`systemd-boot`/DKMS `U1`–`U2` PASS in `88s` [commit `89afb04`, `probe_bootctl` fix `21189d1`]); **mutating recovery slice** added (`with_privileged_offline_operations` `4` → `7`, `with_default_operations` `8` → `11`): `file.apply_config_edit` (`org.linuxdoctor.agent.storage-recovery`, `Medium`, `EditableConfigId`: `hosts`/`nsswitch_conf`/`resolved_conf`/`ld_so_conf`, excludes `/etc/resolv.conf`, `fstab`, `wireplumber_conf`, `MAX_EDIT_CONTENT_BYTES = 256 KiB`), `file.apply_fstab_edit` (`org.linuxdoctor.agent.boot-repair`, `High`, active-`/` invariant), and `boot.initramfs.rebuild` (`org.linuxdoctor.agent.boot-repair`, `High`, `NonIdempotent`, `120s`, `MAX_KERNEL_VERSION_LEN = 118`, `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB`, `/usr/bin/lsinitramfs` &amp; `/usr/bin/lsinitrd` in `ALLOWED_BINARIES`, `HostExecutor::run_with_output_limit` with `MAX_INSPECTION_OUTPUT_BYTES = 16 MiB` and `MAX_COMMAND_OUTPUT_BYTES = 64 KiB` unchanged, `BoundedReadOutput` raw-byte overflow check, `ensure_inspector_available` precheck, fail-closed auto-restore on missing modules/`fsck`/`etc/mtab` [`etc/mtab` for `UpdateInitramfs` only], archive-inspecting `verify()`, `rollback_handle: None` if `had_prior_image == false`; Arch `mkinitcpio` deferred with `CapabilityUnavailable`); `ld-backup` `*_with_limit` / `write_safe_file_preserving_stat` / `available_bytes_on_dir` / `b'+'`; `ALLOWLISTED_CONFIG_PATHS` adds `/etc/systemd/resolved.conf` + `validate_resolved_conf`; async D-Bus `check_operation_with_preflight` (`TOKEN_TTL = 60s` unchanged, `5s` `PREFLIGHT_TIMEOUT`) + `connect_system_with_exec_timeout` (`130s` in `ld-app-service`); streaming `64 KiB` backups (`sha256_file_nofollow`, `verify_backup_streaming`), `ctx.transaction_id` &amp; cross-distro rollback binding, CAS post-backup re-check, `validate_ld_so_conf` `..` rejection, concurrent `run_direct_blocking` pipe drains, and systemd `-/boot`/`MemoryMax=512M`/`TasksMax=64` + hardening `e8d8f88` + `d9de636` (`PrivateDevices=false`, `DevicePolicy=closed`, `DeviceAllow=block-* r` [`CAP_MKNOD` omitted; systemd reports `DeviceAllow=block-* r,char-rtc r` due to `ProtectClock=true`], `ProtectKernelModules=false`, `ProcSubset=all` with `ProtectProc=invisible`, separate `SystemCallFilter=~@module`). **Live Ubuntu 24.04 LTS QEMU/KVM Polkit VM PASS** (`tests/vm/run_phase4_mutators_vm_tests.sh`, `db95e69` + `e8d8f88` + `98b9b57` + `2a7a5e9` + `d9de636`, `61s`, `M1`–`M6` + hardening: `ELAPSED_MS=12976`, `total_elapsed_ms=19866`, `567` `lsinitramfs` entries / `149` modules, `MemoryCurrent=77783040` [`74.1M`], `MemoryPeak=139173888` [`132.7M`], `TasksCurrent=4`, exact `0:0:644` + SHA-256 rollback, clean `journalctl`). **Deferred future plans:** Fedora/openSUSE `dracut` live VM pass, Arch `mkinitcpio`. **Pending:** kernel/driver/bootloader mutations, Wayland/high-DPI QA (X11 AT-SPI `NAV_FOUND=16/16` &amp; 16-screen visual inspection verified), and `.deb` `--features qt` packaging | 🚧 In Progress |
| **5** | Intelligence | Offline knowledge search (Option A) implemented over 7 recovery guides, 15 bundled Phase 2/4 articles (all 21 rule IDs), redacted local findings, and unexpired verified `knowledge_cache` rows (`migrations/0002_knowledge_cache.sql` `LIKE` search, `"substring_like"` only, no stemming/BM25/fuzzy ranking); deterministic offline root-cause correlation implemented in `ld-diagnostics::correlation` (`CORRELATION_ENGINE_MODE = "deterministic_rules_v1"`, 6 rules: `corr.boot.initramfs_dkms_chain`, `corr.packages.dpkg_boot_interruption`, `corr.storage.readonly_service_package_chain`, `corr.memory.pressure_oom_services`, `corr.gpu.driver_display_chain`, `corr.audio.pipewire_alsa_chain`, redacted `AppService::correlate_latest_scan` / `DesktopShellViewModel.correlations`, and `linux-doctor-desktop --correlate`, correlation ≠ causation with no network/AI/privileged ops); deterministic offline evidence-based recommendations implemented in `ld-app-service` (`RECOMMENDATIONS_ENGINE_MODE = "deterministic_evidence_links_v1"`, 15 articles, 7 recovery guides, 3 verified unsigned metadata-only catalog playbooks: `audio.restart_pipewire_user_service`, `network.flush_dns_cache`, `system.backup_resolved_config`, `AppService::recommend_for_latest_scan` / `DesktopShellViewModel.recommendations`, and `linux-doctor-desktop --recommend`, non-AI with no network/privileged ops); optional isolated AI assistant remains planned | 🚧 In Progress |
| **6** | Community Platform | Optional HTTPS REST API + PostgreSQL, sandbox testing, maintainer review &amp; deprecation workflow | ⏳ Planned |
| **7** | Production Maturity | Split `packaging/distro/` (`.deb`, `.rpm`, Arch, Flatpak), reproducible `scripts/build-release-bundles.sh` &amp; `scripts/build-deb-packages.sh`, `.github/workflows/release.yml` (separate tarballs, CycloneDX 1.5 SBOMs, `SHA256SUMS`, provenance attestation, secret-gated GPG), `SqliteStorage` `KnowledgeCacheStore`, and Ubuntu 24.04 LTS `.deb` VM release acceptance (`tests/vm/run_release_vm_tests.sh`, `R1`–`R6` PASS); live TLS adapter, release signing keys, `.deb` `--features qt` packaging, offline Flatpak Cargo vendoring &amp; external audit pending; native RPM/Arch VM suites deferred to future planning | 🚧 In Progress |

---

## Planned Prerequisites &amp; Development

Once Phase 1 workspace scaffolding is complete, development uses:

- **Toolchain:** Stable Rust `1.95.0` (edition `2024`, pinned in `rust-toolchain.toml`, MSRV `1.89`)
- **Desktop UI:** `Qt 6.10.2` (`qt6-base-dev` `6.10.2+dfsg-7`, `qt6-declarative-dev` `6.10.2+dfsg-3`, `qmake6`, `qmllint`) for `--features qt` (`cxx` `1.0`, `cxx-qt` / `cxx-qt-lib` / `cxx-qt-build` `0.10.0`, `ADR-006`); default headless builds require no Qt headers
- **System deps:** SQLite 3, D-Bus (`zbus` `6.9+`, resolving `RUSTSEC-2026-0724`), Polkit, `systemd` (initial target)
- **Runtime state dir:** `$XDG_STATE_HOME/linux-doctor/` (defaults to `~/.local/state/linux-doctor/`)
- **Current verification:** Qt UI feedback &amp; request-ordering slice (`cargo build -p ld-desktop --features qt` exit `0`, `cargo test -p ld-desktop --features qt` [`11` lib + `7` bin passed], `cargo test -p ld-desktop` [`2` lib + `7` bin passed, headless Qt-free], `cargo test --test gui_vertical_slice_tests` [`25` passed], `cargo clippy -p ld-desktop --features qt --all-targets -- -D warnings` clean, `/usr/lib/qt6/bin/qmllint` exit `0` on modified `.qml` files with pre-existing `unqualified` warnings on untouched lines in `NavigationRail.qml` and `DiagnosticsPage.qml`, and live X11 `DISPLAY=:0` verification on Cinnamon/X11 with `Qt 6.10.2`, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, and a synthetic Ubuntu 24.04 fixture DB: AT-SPI `NAV_FOUND=16/16`, 16 unique screen screenshots, `StackView` margins, escaped `&` mnemonics, unclipped `GlobalSearch` placeholder, persistent bottom status bar, interactive search `memory` -> 6 matches + `limitation_note` + `Close`, redacted report preview panel on `ReportsPage`, non-eager `Inspect` finding transition `OverviewPage` -> `Finding detail`, and zero QML runtime errors/warnings on `stderr` beyond the pre-existing Qt AT-SPI `GetApplicationBusAddress` notice; full workspace suite was not re-run in this slice); prior Qt bridge slice (`cargo test -p ld-app-service` `61` passed [`37` unit + `24` integration]); prior workspace baseline: `cargo fmt --check` (clean), `cargo clippy --workspace --all-targets -- -D warnings` (exit `0`), `cargo test --workspace` (`401/401` passing across `76` suites: `56` non-doc test targets, `0` failed, `0` ignored; `20` doc-test targets, `0` doc-tests), `cargo build --locked --package privileged-agent && cargo build --locked --package ld-app-service --example phase4_mutators_vm_client && timeout 600 bash tests/vm/run_phase4_mutators_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM Polkit VM, commits `db95e69` + `e8d8f88` + `98b9b57` + `2a7a5e9` + `d9de636`, kernel `6.8.0-155-generic`, `61s`: `M1`–`M6` + systemd hardening PASS, `ELAPSED_MS=12976`, `total_elapsed_ms=19866`, `567` `lsinitramfs` entries / `149` modules / `has_fsck=true` / `has_mtab=true`, `DevicePolicy=closed`, `DeviceAllow=block-* r,char-rtc r`, `MemoryCurrent=77783040` [`74.1M`], `MemoryPeak=139173888` [`132.7M`], `TasksCurrent=4`, exact `0:0:644` + SHA-256 rollback, clean `journalctl`; `run_polkit_vm_tests.sh` `T1`–`T7` + hardening PASS in `34s` [`MemoryCurrent=2510848`, peak `2.6M`, `TasksCurrent=3`] &amp; `run_release_vm_tests.sh` `R1`–`R6` + hardening PASS in `53s` on rebuilt `x86_64-unknown-linux-gnu` release binaries [`capabilities=7`, `tcp_udp_sockets=0`]), `cargo build --locked --package ld-collectors --example phase2_probes_vm_client && ./tests/vm/run_phase2_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM VM: Phase 2 read-only probes `P1`–`P4` PASS in `59s` across `C.UTF-8` and `de_DE.UTF-8` with `preview_would_upgrade_count: 23`, `preview_limitations: []`, `smart_probes: ["storage.smart.vda", "storage.smart.vdb"]`, `smart_status: "failed"` without false `hardware_failure`, and `dpkg` read-only integrity), `cargo build --locked --package ld-collectors --example phase4_probes_vm_client && cargo build --locked --package ld-desktop --bin linux-doctor-desktop && ./tests/vm/run_phase4_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM VM: Phase 4 read-only probes &amp; CLI `Q1`–`Q4` PASS in `38s` after `/usr/sbin/dkms` fix `b07d2ae`; `probe_allowlist_phase4_tests` `5/5`, `kernel_boot_tests` `23/23`, `probe_runner_tests` `10/10`; `ldconfig` `ok`/`0`, `dkms` `ok`/`0` post-install, `efibootmgr` `non_zero_exit`/`2` &amp; `mokutil` `non_zero_exit`/`1` on Legacy BIOS, `bootctl` absent, `ldtest` `bootloader=grub:permission_denied` vs `root` `grub:available:4`, `/boot` mode `755` with no `initrd.img-6.8.0-155-generic` so `missing_initramfs=1` reflected disk state, `--scan-once --scope all` `findings=12`/`chains=2`/`uncorrelated=1`/`system_file_checks=8`/`recovery_guides=7`, read-only `dpkg`/`/etc`/`/boot` SHA-256 unchanged), `./tests/vm/run_phase4_uefi_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM OVMF VM, commit `89afb04` + `probe_bootctl` fix `21189d1`: `U1`–`U2` PASS in `88s`, exit `0`; `kernel_boot_tests` `26/26`; `U1` `OVMF_CODE_4M.secboot.fd`+`OVMF_VARS_4M.ms.fd` Secure Boot enabled/GRUB/DKMS `ld-smoke/0.1.0` `available:1` `driver_mismatches=0`, `efibootmgr` `ok`/`0`, `ldconfig` `ok`/`0` `161` libs, direct `mokutil` exit `0` `enabled`, `ldtest` `grub:permission_denied:None` vs `root` `grub:available:4`, CLI `findings=11`/`system_file_checks=8`/`recovery_guides=7`; `U2` `OVMF_CODE_4M.secboot.fd`+blank `OVMF_VARS_4M.fd` Secure Boot disabled [Setup Mode] `06 00 00 00 00`/`systemd-boot 255.4-1ubuntu8.19`/DKMS `ld-smoke/0.1.0` `available:1`, direct `mokutil` exit `0` `disabled`, `missing_initramfs=0`, `ldtest` `bootctl_status`/`bootctl_list` `non_zero_exit`/`1` classified as `systemd-boot:permission_denied:None` vs `root` `ok`/`0` `systemd-boot:available:3`, CLI `findings=10`/`chains=0`/`uncorrelated=3`/`chain_bundles=0`/`finding_bundles=3`/`boot_entries="systemd-boot (permission denied)"`; non-secboot `OVMF_CODE_4M.fd` diagnostic omits `SecureBoot-*`, `mokutil` exit `255` → `secure_boot=unavailable`; read-only SHA-256 unchanged), `cargo build --locked --package privileged-agent && cargo build --locked --package ld-app-service --example polkit_vm_client && ./tests/vm/run_polkit_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM VM on `ed25519-dalek 3.0.0`: `T1`–`T7` + systemd sandbox hardening PASS), `./scripts/build-release-bundles.sh` (byte-for-byte reproducible tarballs, CycloneDX 1.5 SBOMs, `SHA256SUMS`), `./scripts/build-deb-packages.sh` (byte-for-byte reproducible split `.deb`s with zero overlap), `./tests/vm/run_release_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM VM: `R1`–`R6` PASS in `53s`), `cargo run -p ld-desktop -- --scan-once --db <private-dir>/linux-doctor.db --scope vertical-slice`, `cargo run -p ld-desktop -- --correlate [--db <private-dir>/linux-doctor.db] [--root <path>] [--json]`, `cargo run -p ld-desktop -- --recommend [--db <private-dir>/linux-doctor.db] [--root <path>] [--json]`, `cargo run -p ld-desktop -- --search <query> [--limit <n>] [--db <private-dir>/linux-doctor.db] [--root <path>] [--json]` (default `--limit 10`, clamped to `50`; `--db` requires a private subdirectory because `SqliteStorage::open` applies `0o700` to the DB parent directory), `sh -n packaging/distro/deb/{postinst,prerm,postrm} packaging/distro/arch/linux-doctor.install`
- **Desktop GUI note:** `apps/desktop/qml/` contains the declarative Qt 6/QML shell and all 16 `TDD §6.2` screens with keyboard focus and `Accessible.*` labels, while `apps/desktop` depends exclusively on `ld-app-service` (`TDD §6.4`). Enabling `--features qt` in `apps/desktop/Cargo.toml` compiles static QML module `org.linuxdoctor.desktop` `1.0` (`qrc:/qt/qml/org/linuxdoctor/desktop/qml/Main.qml`) via `cxx-qt-build` `0.10.0` (`qmlcachegen` AOT) and wires `LinuxDoctorBridge` (`apps/desktop/src/qt_bridge.rs`, `cxx-qt` `0.10.0` + `cxx` `1.0`, Tokio worker `ld-desktop-worker` + `CxxQtThread::queue`, monotonic `RequestCounters` ordering across `snapshot`/`finding`/`search`/`report` lanes invalidating stale completions and in-flight finding lookups on navigation or snapshot replacement, `unsafe_code = "deny"` in `apps/desktop` with `#[allow(unsafe_code)]` scoped strictly to `qt_bridge`, while all 19 backend crates and `apps/privileged-agent` retain `unsafe_code = "forbid"`). `Main.qml` and `AppShell.qml` wire dedicated UI feedback for `status_message`, `is_scanning`, `search_results_json`, `report_preview_json`, `approval_message`, and `error_occurred`, use non-eager navigation for `finding_detail` and `repair_progress`, escape `&` mnemonics in `NavigationRail.qml`, add `StackView` outer margins (`16`/`12`), and widen `GlobalSearch` (`320`px) in `HeaderBar.qml`. Without `--features qt`, `linux-doctor-desktop` stays Qt-free (`--gui` exits with failure explaining `--features qt` is required; no mode flag prints `--help`); with `--features qt`, no mode flag or `--gui` launches the native Qt 6/QML window (`--db` / `--root` supported) while headless flags (`--scan-once`, `--dump-snapshot`, `--correlate`, `--recommend`, `--search`, `--help`) keep working unchanged. Live X11 (`DISPLAY=:0`, Cinnamon/X11, `Qt 6.10.2`, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, synthetic Ubuntu 24.04 fixture DB) verified `NAV_FOUND=16/16` via AT-SPI, all 16 unique screen screenshots, layout/mnemonic fixes, and interactive search, report-preview, and `Inspect` finding navigation with zero QML runtime errors/warnings on `stderr`. Wayland, high-DPI, `.deb` packaging with `--features qt`, live triggering on the read-only fixture of the `error_occurred` alert banner / `approval_message` banner (no repair plan in fixture DB) / `is_scanning` busy-cancel controls during an active long-running scan (all three wired in QML, `qmllint`-clean, and covered by `gui_vertical_slice_tests`), live Ed25519 Repair Review execution, pre-existing `[unqualified]` `qmllint` delegate warnings on untouched lines in `NavigationRail.qml` and `DiagnosticsPage.qml`, and untracked `apps/desktop/.qmlls.ini` remain pending.
- **Packaging & release artifacts:** `scripts/build-release-bundles.sh`, `scripts/build-deb-packages.sh`, `packaging/distro/{deb,rpm,arch}/`, and `.github/workflows/release.yml` build split `linux-doctor-agent` (`privileged-agent`, `packaging/{systemd,dbus,polkit}/`, `rules/`) and `linux-doctor-desktop` (`linux-doctor-desktop`, `apps/desktop/qml/`, with `rules/` included in the desktop release tarball and omitted from the desktop `.deb` to guarantee zero package file overlap) with separate CycloneDX 1.5 SBOMs. Split `.deb` install, `unshare -n` offline startup, on-demand D-Bus activation + `AF_UNIX`-only hardening, `0.1.0`→`0.1.1` upgrade, `0.1.1`→`0.1.0` downgrade, and uninstall/purge DB preservation are verified in a disposable Ubuntu 24.04 LTS QEMU/KVM VM (`tests/vm/run_release_vm_tests.sh`, `R1`–`R6` PASS). Flatpak (`packaging/distro/flatpak/`) ships only the unprivileged desktop client and rules, never `privileged-agent`. `.deb` packaging still builds headless (`--features qt` build dependencies not yet wired into `scripts/build-deb-packages.sh` / `packaging/distro/deb/control`), vendored offline Flatpak Cargo sources, live TLS HTTP transport, and release signing keys remain pending; native Fedora `.rpm` and Arch `PKGBUILD` VM suites are deferred to future planning.

> Cross-spec conflicts (workspace layout, enums, timestamps, SQLite schema, D-Bus/REST contracts, and ADR numbering) are resolved in [docs/adr/](docs/adr/) (`ADR-001`–`ADR-012`).

---

## License

This project is licensed under the **[MIT License](LICENSE)** — Copyright (c) 2026 Abdurrahman.

---

<div align="center">

<sub>Built with safety, honesty, and Linux users in mind.</sub>

**All right Reserved "Build by Abdurrahman"**

</div>
