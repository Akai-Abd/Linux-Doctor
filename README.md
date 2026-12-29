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
| [AGENTS.md](AGENTS.md) | Repo-specific AI agent rules, canonical checks, and mandatory documentation update policy |
| [docs/ai-engineering-guide.md](docs/ai-engineering-guide.md) | General Superpowers-driven engineering guide and task request template |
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
| **4** | Advanced Recovery | Read-only &amp; planning slice wired &amp; live-VM smoke-tested (`SystemFilesCollector`, `KernelBootCollector`, planners, 7 `offline_recovery_guides()`, 4 safety rules, `BootKernelScreenDto`/`BootKernelPage.qml`; Legacy BIOS `Q1`–`Q4` PASS in `38s`, UEFI/Secure Boot/`systemd-boot`/DKMS `U1`–`U2` PASS in `88s` [commit `89afb04`, `probe_bootctl` fix `21189d1`]); **mutating recovery slice** added (`with_privileged_offline_operations` `4` → `7`, `with_default_operations` `8` → `11`): `file.apply_config_edit` (`org.linuxdoctor.agent.storage-recovery`, `Medium`, `EditableConfigId`: `hosts`/`nsswitch_conf`/`resolved_conf`/`ld_so_conf`, excludes `/etc/resolv.conf`, `fstab`, `wireplumber_conf`, `MAX_EDIT_CONTENT_BYTES = 256 KiB`), `file.apply_fstab_edit` (`org.linuxdoctor.agent.boot-repair`, `High`, active-`/` invariant), and `boot.initramfs.rebuild` (`org.linuxdoctor.agent.boot-repair`, `High`, `NonIdempotent`, `120s`, `MAX_KERNEL_VERSION_LEN = 118`, `MAX_INITRAMFS_BACKUP_BYTES = 256 MiB`, `/usr/bin/lsinitramfs` &amp; `/usr/bin/lsinitrd` in `ALLOWED_BINARIES`, `HostExecutor::run_with_output_limit` with `MAX_INSPECTION_OUTPUT_BYTES = 16 MiB` and `MAX_COMMAND_OUTPUT_BYTES = 64 KiB` unchanged, `BoundedReadOutput` raw-byte overflow check, `ensure_inspector_available` precheck, fail-closed auto-restore on missing modules/`fsck`/`etc/mtab` [`etc/mtab` for `UpdateInitramfs` only], archive-inspecting `verify()`, `rollback_handle: None` if `had_prior_image == false`; Arch `mkinitcpio` deferred with `CapabilityUnavailable`); `ld-backup` `*_with_limit` / `write_safe_file_preserving_stat` / `available_bytes_on_dir` / `b'+'`; `ALLOWLISTED_CONFIG_PATHS` adds `/etc/systemd/resolved.conf` + `validate_resolved_conf`; async D-Bus `check_operation_with_preflight` (`TOKEN_TTL = 60s` unchanged, `5s` `PREFLIGHT_TIMEOUT`) + `connect_system_with_exec_timeout` (`130s` in `ld-app-service`); streaming `64 KiB` backups (`sha256_file_nofollow`, `verify_backup_streaming`), `ctx.transaction_id` &amp; cross-distro rollback binding, CAS post-backup re-check, `validate_ld_so_conf` `..` rejection, concurrent `run_direct_blocking` pipe drains, and systemd `-/boot`/`MemoryMax=512M`/`TasksMax=64` + hardening `e8d8f88` + `d9de636` (`PrivateDevices=false`, `DevicePolicy=closed`, `DeviceAllow=block-* r` [`CAP_MKNOD` omitted; systemd reports `DeviceAllow=block-* r,char-rtc r` due to `ProtectClock=true`], `ProtectKernelModules=false`, `ProcSubset=all` with `ProtectProc=invisible`, separate `SystemCallFilter=~@module`). **Live Ubuntu 24.04 LTS QEMU/KVM Polkit VM PASS** (`tests/vm/run_phase4_mutators_vm_tests.sh`, `db95e69` + `e8d8f88` + `98b9b57` + `2a7a5e9` + `d9de636`, `61s`, `M1`–`M6` + hardening: `ELAPSED_MS=12976`, `total_elapsed_ms=19866`, `567` `lsinitramfs` entries / `149` modules, `MemoryCurrent=77783040` [`74.1M`], `MemoryPeak=139173888` [`132.7M`], `TasksCurrent=4`, exact `0:0:644` + SHA-256 rollback, clean `journalctl`). **Deferred future plans:** Fedora/openSUSE `dracut` live VM pass, Arch `mkinitcpio`. **Pending:** kernel/driver/bootloader mutations and Wayland/high-DPI QA (X11 AT-SPI `NAV_FOUND=16/16` &amp; 16-screen visual inspection verified; Qt 6/QML split `.deb` packaging verified on host Qt 6.10.2 &amp; Ubuntu 24.04 LTS Qt 6.4.2 VM) | 🚧 In Progress |
| **5** | Intelligence | Offline knowledge search (Option A) implemented over 7 recovery guides, 15 bundled Phase 2/4 articles (all 21 rule IDs), redacted local findings, and unexpired verified `knowledge_cache` rows (`migrations/0002_knowledge_cache.sql` `LIKE` search, `"substring_like"` only, no stemming/BM25/fuzzy ranking); deterministic offline root-cause correlation implemented in `ld-diagnostics::correlation` (`CORRELATION_ENGINE_MODE = "deterministic_rules_v1"`, 6 rules: `corr.boot.initramfs_dkms_chain`, `corr.packages.dpkg_boot_interruption`, `corr.storage.readonly_service_package_chain`, `corr.memory.pressure_oom_services`, `corr.gpu.driver_display_chain`, `corr.audio.pipewire_alsa_chain`, redacted `AppService::correlate_latest_scan` / `DesktopShellViewModel.correlations`, and `linux-doctor-desktop --correlate`, correlation ≠ causation with no network/AI/privileged ops); deterministic offline evidence-based recommendations implemented in `ld-app-service` (`RECOMMENDATIONS_ENGINE_MODE = "deterministic_evidence_links_v1"`, 15 articles, 7 recovery guides, 3 verified unsigned metadata-only catalog playbooks: `audio.restart_pipewire_user_service`, `network.flush_dns_cache`, `system.backup_resolved_config`, `AppService::recommend_for_latest_scan` / `DesktopShellViewModel.recommendations`, and `linux-doctor-desktop --recommend`, non-AI with no network/privileged ops); optional isolated AI assistant remains planned | 🚧 In Progress |
| **6** | Community Platform | Optional HTTPS REST API + PostgreSQL, sandbox testing, maintainer review &amp; deprecation workflow | ⏳ Planned |
| **7** | Production Maturity | Split `packaging/distro/` (`.deb`, `.rpm`, Arch, Flatpak), Qt 6/QML `--features ld-desktop/qt` split `.deb` packaging (`org.linuxdoctor.Desktop.desktop`/`.svg`, `0.1.0-2` changelog, `.cargo/config.toml` `rust-lld` fix), reproducible `scripts/build-release-bundles.sh` (`x86_64-unknown-linux-gnu`-only `-C link-arg=-fuse-ld=lld`) &amp; `scripts/build-deb-packages.sh`, `.github/workflows/ci.yml` (`qt-desktop-and-deb` on `ubuntu-24.04`), `.github/workflows/release.yml` (separate headless tarballs, CycloneDX 1.5 SBOMs, optional `build-qt-deb` Ubuntu 24.04 `amd64` Qt 6 `.deb` job, `SHA256SUMS`, provenance attestation, secret-gated GPG), `SqliteStorage` `KnowledgeCacheStore`, host Qt 6.10.2 split `.deb` build, full host `cargo test --workspace` (`406/406` across `76` targets on `main` at `44d3566` with `.cargo/config.toml`), and Ubuntu 24.04 LTS (`noble`, Qt 6.4.2) `.deb` VM release acceptance (`BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh`, `R1`–`R6` PASS in `9m28s`); updated GitHub Actions workflows validated locally for YAML/syntax/contracts (not yet run on GitHub-hosted runners; `actionlint` unavailable), live TLS adapter, release signing keys, `arm64` Qt `.deb` builds, `dpkg-buildpackage` full debhelper run, offline Flatpak Cargo vendoring &amp; external audit pending; native RPM/Arch VM suites deferred to future planning | 🚧 In Progress |

---

## Planned Prerequisites &amp; Development

Once Phase 1 workspace scaffolding is complete, development uses:

- **Toolchain:** Stable Rust `1.95.0` (edition `2024`, pinned in `rust-toolchain.toml`, MSRV `1.89`)
- **Desktop UI:** `Qt 6.10.2` on Ubuntu 26.04 `resolute` (`qt6-base-dev` `6.10.2+dfsg-7`, `qt6-declarative-dev` `6.10.2+dfsg-3`, `qmake6`, `qmllint`) / `Qt 6.4.2` on Ubuntu 24.04 `noble` for `--features qt` (`cxx` `1.0`, `cxx-qt` / `cxx-qt-lib` / `cxx-qt-build` `0.10.0`, `ADR-006`); default headless builds require no Qt headers. Note: `.cargo/config.toml` sets `[target.x86_64-unknown-linux-gnu] rustflags = ["-C", "link-arg=-fuse-ld=lld"]` to keep Rust `1.95.0`'s bundled `rust-lld` instead of `qt-build-utils` `0.10.0`'s GNU `ld.gold` override on Ubuntu 24.04 (which fails on `cxx_qt_init_crate_*` symbols); Cargo ignores `.cargo/config.toml` `rustflags` whenever `RUSTFLAGS` is set, so callers passing custom `RUSTFLAGS` with `--features ld-desktop/qt` on Ubuntu 24.04 must include `-C link-arg=-fuse-ld=lld`.
- **System deps:** SQLite 3, D-Bus (`zbus` `6.9+`, resolving `RUSTSEC-2026-0724`), Polkit, `systemd` (initial target)
- **Runtime state dir:** `$XDG_STATE_HOME/linux-doctor/` (defaults to `~/.local/state/linux-doctor/`)
- **Current verification:** Full host workspace suite with `.cargo/config.toml` present (`main` at `44d3566`): `cargo test --workspace` (`406` passed, `0` failed, `0` ignored across `76` test/doc-test targets in `4m59s`); CI/release Qt 6 `.deb` &amp; `rust-lld` guard slice (`feat/ci-qt-deb-rust-lld`, commit `2efc9c5`): `bash -n scripts/build-release-bundles.sh`, Python `yaml.safe_load` on `.github/workflows/{ci,release}.yml`, `DEB_VERSION` checks, `cargo fmt --check`, and `cargo test --test knowledge_and_packaging_tests` (`11/11` passed; `actionlint` not installed locally, updated workflows not yet executed on GitHub-hosted `ubuntu-24.04` runners); Qt UI feedback &amp; request-ordering slice (`cargo build -p ld-desktop --features qt` exit `0`, `cargo test -p ld-desktop --features qt` [`11` lib + `7` bin passed], `cargo test -p ld-desktop` [`2` lib + `7` bin passed, headless Qt-free], `cargo test --test gui_vertical_slice_tests` [`25` passed], `cargo clippy -p ld-desktop --features qt --all-targets -- -D warnings` clean, `/usr/lib/qt6/bin/qmllint` exit `0` on modified `.qml` files with pre-existing `unqualified` warnings on untouched lines in `NavigationRail.qml` and `DiagnosticsPage.qml`, and live X11 `DISPLAY=:0` verification on Cinnamon/X11 with `Qt 6.10.2`, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, and a synthetic Ubuntu 24.04 fixture DB: AT-SPI `NAV_FOUND=16/16`, 16 unique screen screenshots, `StackView` margins, escaped `&` mnemonics, unclipped `GlobalSearch` placeholder, persistent bottom status bar, interactive search `memory` -> 6 matches + `limitation_note` + `Close`, redacted report preview panel on `ReportsPage`, non-eager `Inspect` finding transition `OverviewPage` -> `Finding detail`, and zero QML runtime errors/warnings on `stderr` beyond the pre-existing Qt AT-SPI `GetApplicationBusAddress` notice; full workspace suite was not re-run in this slice); prior Qt bridge slice (`cargo test -p ld-app-service` `61` passed [`37` unit + `24` integration]); prior workspace baseline: `cargo fmt --check` (clean), `cargo clippy --workspace --all-targets -- -D warnings` (exit `0`), `cargo test --workspace` (`401/401` passing across `76` suites: `56` non-doc test targets, `0` failed, `0` ignored; `20` doc-test targets, `0` doc-tests), `cargo build --locked --package privileged-agent && cargo build --locked --package ld-app-service --example phase4_mutators_vm_client && timeout 600 bash tests/vm/run_phase4_mutators_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM Polkit VM, commits `db95e69` + `e8d8f88` + `98b9b57` + `2a7a5e9` + `d9de636`, kernel `6.8.0-155-generic`, `61s`: `M1`–`M6` + systemd hardening PASS, `ELAPSED_MS=12976`, `total_elapsed_ms=19866`, `567` `lsinitramfs` entries / `149` modules / `has_fsck=true` / `has_mtab=true`, `DevicePolicy=closed`, `DeviceAllow=block-* r,char-rtc r`, `MemoryCurrent=77783040` [`74.1M`], `MemoryPeak=139173888` [`132.7M`], `TasksCurrent=4`, exact `0:0:644` + SHA-256 rollback, clean `journalctl`; `run_polkit_vm_tests.sh` `T1`–`T7` + hardening PASS in `34s` [`MemoryCurrent=2510848`, peak `2.6M`, `TasksCurrent=3`] &amp; `run_release_vm_tests.sh` `R1`–`R6` + hardening PASS in `53s` on rebuilt `x86_64-unknown-linux-gnu` release binaries [`capabilities=7`, `tcp_udp_sockets=0`]), `cargo build --locked --package ld-collectors --example phase2_probes_vm_client && ./tests/vm/run_phase2_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM VM: Phase 2 read-only probes `P1`–`P4` PASS in `59s` across `C.UTF-8` and `de_DE.UTF-8` with `preview_would_upgrade_count: 23`, `preview_limitations: []`, `smart_probes: ["storage.smart.vda", "storage.smart.vdb"]`, `smart_status: "failed"` without false `hardware_failure`, and `dpkg` read-only integrity), `cargo build --locked --package ld-collectors --example phase4_probes_vm_client && cargo build --locked --package ld-desktop --bin linux-doctor-desktop && ./tests/vm/run_phase4_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM VM: Phase 4 read-only probes &amp; CLI `Q1`–`Q4` PASS in `38s` after `/usr/sbin/dkms` fix `b07d2ae`; `probe_allowlist_phase4_tests` `5/5`, `kernel_boot_tests` `23/23`, `probe_runner_tests` `10/10`; `ldconfig` `ok`/`0`, `dkms` `ok`/`0` post-install, `efibootmgr` `non_zero_exit`/`2` &amp; `mokutil` `non_zero_exit`/`1` on Legacy BIOS, `bootctl` absent, `ldtest` `bootloader=grub:permission_denied` vs `root` `grub:available:4`, `/boot` mode `755` with no `initrd.img-6.8.0-155-generic` so `missing_initramfs=1` reflected disk state, `--scan-once --scope all` `findings=12`/`chains=2`/`uncorrelated=1`/`system_file_checks=8`/`recovery_guides=7`, read-only `dpkg`/`/etc`/`/boot` SHA-256 unchanged), `./tests/vm/run_phase4_uefi_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM OVMF VM, commit `89afb04` + `probe_bootctl` fix `21189d1`: `U1`–`U2` PASS in `88s`, exit `0`; `kernel_boot_tests` `26/26`; `U1` `OVMF_CODE_4M.secboot.fd`+`OVMF_VARS_4M.ms.fd` Secure Boot enabled/GRUB/DKMS `ld-smoke/0.1.0` `available:1` `driver_mismatches=0`, `efibootmgr` `ok`/`0`, `ldconfig` `ok`/`0` `161` libs, direct `mokutil` exit `0` `enabled`, `ldtest` `grub:permission_denied:None` vs `root` `grub:available:4`, CLI `findings=11`/`system_file_checks=8`/`recovery_guides=7`; `U2` `OVMF_CODE_4M.secboot.fd`+blank `OVMF_VARS_4M.fd` Secure Boot disabled [Setup Mode] `06 00 00 00 00`/`systemd-boot 255.4-1ubuntu8.19`/DKMS `ld-smoke/0.1.0` `available:1`, direct `mokutil` exit `0` `disabled`, `missing_initramfs=0`, `ldtest` `bootctl_status`/`bootctl_list` `non_zero_exit`/`1` classified as `systemd-boot:permission_denied:None` vs `root` `ok`/`0` `systemd-boot:available:3`, CLI `findings=10`/`chains=0`/`uncorrelated=3`/`chain_bundles=0`/`finding_bundles=3`/`boot_entries="systemd-boot (permission denied)"`; non-secboot `OVMF_CODE_4M.fd` diagnostic omits `SecureBoot-*`, `mokutil` exit `255` → `secure_boot=unavailable`; read-only SHA-256 unchanged), `cargo build --locked --package privileged-agent && cargo build --locked --package ld-app-service --example polkit_vm_client && ./tests/vm/run_polkit_vm_tests.sh` (Ubuntu 24.04 LTS QEMU/KVM VM on `ed25519-dalek 3.0.0`: `T1`–`T7` + systemd sandbox hardening PASS), `./scripts/build-release-bundles.sh` (byte-for-byte reproducible tarballs, CycloneDX 1.5 SBOMs, `SHA256SUMS`), `./scripts/build-deb-packages.sh` (split Qt 6/QML `.deb`s with zero overlap; host Qt 6.10.2 `knowledge_and_packaging_tests` `11/11`, `desktop-file-validate` &amp; SVG XML valid, `DEB_ARCH=arm64` fallback test exited `1`), `TMPDIR=<large-dir> BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh` (Ubuntu 24.04 LTS `noble`, Qt 6.4.2, `VM_RAM_MB=4096`, `VM_CPUS=min(nproc,4)`, `20G` resized overlay: `R1`–`R6` PASS in `9m28s`, zero missing `ldd` libraries, zero overlapping `.deb` paths; headless VM without live GUI rendering; use `TMPDIR` when `/tmp` is small), `cargo run -p ld-desktop -- --scan-once --db <private-dir>/linux-doctor.db --scope vertical-slice`, `cargo run -p ld-desktop -- --correlate [--db <private-dir>/linux-doctor.db] [--root <path>] [--json]`, `cargo run -p ld-desktop -- --recommend [--db <private-dir>/linux-doctor.db] [--root <path>] [--json]`, `cargo run -p ld-desktop -- --search <query> [--limit <n>] [--db <private-dir>/linux-doctor.db] [--root <path>] [--json]` (default `--limit 10`, clamped to `50`; `--db` requires a private subdirectory because `SqliteStorage::open` applies `0o700` to the DB parent directory), `sh -n packaging/distro/deb/{postinst,prerm,postrm} packaging/distro/arch/linux-doctor.install`
- **Desktop GUI note:** `apps/desktop/qml/` contains the declarative Qt 6/QML shell and all 16 `TDD §6.2` screens with keyboard focus and `Accessible.*` labels, while `apps/desktop` depends exclusively on `ld-app-service` (`TDD §6.4`). Enabling `--features qt` in `apps/desktop/Cargo.toml` compiles static QML module `org.linuxdoctor.desktop` `1.0` (`qrc:/qt/qml/org/linuxdoctor/desktop/qml/Main.qml`) via `cxx-qt-build` `0.10.0` (`qmlcachegen` AOT) and wires `LinuxDoctorBridge` (`apps/desktop/src/qt_bridge.rs`, `cxx-qt` `0.10.0` + `cxx` `1.0`, Tokio worker `ld-desktop-worker` + `CxxQtThread::queue`, monotonic `RequestCounters` ordering across `snapshot`/`finding`/`search`/`report` lanes invalidating stale completions and in-flight finding lookups on navigation or snapshot replacement, `unsafe_code = "deny"` in `apps/desktop` with `#[allow(unsafe_code)]` scoped strictly to `qt_bridge`, while all 19 backend crates and `apps/privileged-agent` retain `unsafe_code = "forbid"`). `Main.qml` and `AppShell.qml` wire dedicated UI feedback for `status_message`, `is_scanning`, `search_results_json`, `report_preview_json`, `approval_message`, and `error_occurred`, use non-eager navigation for `finding_detail` and `repair_progress`, escape `&` mnemonics in `NavigationRail.qml`, add `StackView` outer margins (`16`/`12`), and widen `GlobalSearch` (`320`px) in `HeaderBar.qml`. Without `--features qt`, `linux-doctor-desktop` stays Qt-free (`--gui` exits with failure explaining `--features qt` is required; no mode flag prints `--help`); with `--features qt`, no mode flag or `--gui` launches the native Qt 6/QML window (`--db` / `--root` supported) while headless flags (`--scan-once`, `--dump-snapshot`, `--correlate`, `--recommend`, `--search`, `--help`) keep working unchanged. Live X11 (`DISPLAY=:0`, Cinnamon/X11, `Qt 6.10.2`, `QT_LINUX_ACCESSIBILITY_ALWAYS_ON=1`, synthetic Ubuntu 24.04 fixture DB) verified `NAV_FOUND=16/16` via AT-SPI, all 16 unique screen screenshots, layout/mnemonic fixes, and interactive search, report-preview, and `Inspect` finding navigation with zero QML runtime errors/warnings on `stderr`. Wayland, high-DPI, live triggering on the read-only fixture of the `error_occurred` alert banner / `approval_message` banner (no repair plan in fixture DB) / `is_scanning` busy-cancel controls during an active long-running scan (all three wired in QML, `qmllint`-clean, and covered by `gui_vertical_slice_tests`), live Ed25519 Repair Review execution, pre-existing `[unqualified]` `qmllint` delegate warnings on untouched lines in `NavigationRail.qml` and `DiagnosticsPage.qml`, and untracked `apps/desktop/.qmlls.ini` remain pending.
- **Packaging & release artifacts:** `scripts/build-release-bundles.sh`, `scripts/build-deb-packages.sh`, `packaging/distro/{deb,rpm,arch}/`, `.github/workflows/ci.yml`, and `.github/workflows/release.yml` build split `linux-doctor-agent` (`privileged-agent`, `packaging/{systemd,dbus,polkit}/`, `rules/`) and `linux-doctor-desktop` (`linux-doctor-desktop`, `apps/desktop/qml/`, with `rules/` included in the desktop release tarball and omitted from the desktop `.deb` to guarantee zero package file overlap) with separate CycloneDX 1.5 SBOMs. `.github/workflows/ci.yml` keeps `format`, `lint-and-test`, and `security-audit` headless/Qt-free and adds `qt-desktop-and-deb` (`runs-on: ubuntu-24.04`, `permissions: contents: read`, pinned `dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31` `1.95.0`, `RUSTFLAGS="-D warnings -C link-arg=-fuse-ld=lld"`, Qt 6 `clippy`/`test`/release build, `VERSION="0.1.0"` `build-deb-packages.sh`, `dpkg-deb -I`/`-c` `.desktop`/`.svg` checks, 7-day `deb-ubuntu-24.04-amd64` artifact upload). `.github/workflows/release.yml` adds `workflow_dispatch.inputs.build_qt_deb` (boolean, default `true`), scopes `-C link-arg=-fuse-ld=lld` in `build-artifacts` (and `scripts/build-release-bundles.sh`) strictly to `x86_64-unknown-linux-gnu` so `aarch64-unknown-linux-gnu` and headless tarballs stay unchanged, adds `build-qt-deb` (`ubuntu-24.04`, automatic on `v*.*.*` tags or when `inputs.build_qt_deb` is true, least-privilege `contents: read`/`id-token: write`/`attestations: write`, `SHA256SUMS-deb-ubuntu24.04-amd64.txt`, `actions/attest-build-provenance@v2`, secret-gated GPG detached signing, `release-deb-ubuntu24.04-amd64` artifact), and wires `publish-draft-release` to `needs: [build-artifacts, build-qt-deb]` with updated release notes (stale pending-Qt-6 note removed). Split `.deb` packaging now builds `linux-doctor-desktop` with `--features ld-desktop/qt` (`packaging/distro/deb/rules`, `Build-Depends: qt6-base-dev, qt6-declarative-dev`, runtime `Depends` adding `qml6-module-qtquick`, `qml6-module-qtquick-controls`, `qml6-module-qtquick-layouts`, `Recommends: linux-doctor-agent, qt6-qpa-plugins, qt6-wayland`, `packaging/distro/deb/changelog` `0.1.0-2` while `scripts/build-deb-packages.sh` keeps default `VERSION=0.1.0`), installing `/usr/share/applications/org.linuxdoctor.Desktop.desktop` (`0644`) and `/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg` (`0644`). `scripts/build-deb-packages.sh` allowlists `libQt6Core.so.6`, `libQt6Gui.so.6`, `libQt6Qml.so.6`, and `libstdc++.so.6` in `resolve_shlibs_depends`, uses `dpkg-shlibdeps -O` natively, and fails fast on any non-`dpkg-shlibdeps` fallback when `libQt6*` is linked (`DEB_ARCH=arm64` fallback test exited `1`) so private ABI pins cannot be silently dropped. **Per-release native build requirement:** `linux-doctor-desktop` references `Qt_6_PRIVATE_API` (from `qmlcachegen` AOT compilation in `cxx-qt-build`), and emitted `Depends` differ by Ubuntu release — host Qt 6.10.2 (Ubuntu 26.04 `resolute` / Linux Mint 27) emitted `libc6 (>= 2.39), libgcc-s1 (>= 4.2), libqt6core6t64 (>= 6.8.2), libqt6gui6 (>= 6.1.2), libqt6qml6 (>= 6.10.2), libstdc++6 (>= 14), qt6-base-private-abi (= 6.10.2), qt6-declarative-private-abi (= 6.10.2), qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-layouts`, whereas Ubuntu 24.04 LTS (`noble`, Qt 6.4.2) emitted `libc6 (>= 2.39), libgcc-s1 (>= 4.2), libqt6core6t64 (>= 6.4.0), libqt6gui6t64 (>= 6.1.2), libqt6qml6 (>= 6.4.0), libstdc++6 (>= 5), qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-layouts` (no `qt6-*-private-abi` pins emitted on Noble Qt 6.4.2). Split `.deb` install, `unshare -n` offline startup, on-demand D-Bus activation + `AF_UNIX`-only hardening, `0.1.0`→`0.1.1` upgrade, `0.1.1`→`0.1.0` downgrade, `.desktop`/`.svg` install (`0644`) & removal, zero missing `ldd` libraries, and uninstall/purge DB preservation are verified in a disposable Ubuntu 24.04 LTS QEMU/KVM VM (`BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh`, `VM_RAM_MB=4096`, `VM_CPUS=min(nproc,4)`, `20G` resized overlay, `R1`–`R6` PASS in `9m28s`; set `TMPDIR` to a larger filesystem when `/tmp` is small). Flatpak (`packaging/distro/flatpak/`) ships only the unprivileged desktop client and rules, never `privileged-agent`. Remaining honest gaps: the updated `.github/workflows/ci.yml` and `.github/workflows/release.yml` workflows were validated locally for YAML syntax, Bash syntax, `DEB_VERSION` derivation, and contract tests (`knowledge_and_packaging_tests` `11/11`), but `actionlint` is not installed locally and the workflows have not yet executed on GitHub-hosted `ubuntu-24.04` runners; live GUI rendering inside the headless VM was not tested (`R2` checks `--scan-once`/`--dump-snapshot` offline without `DISPLAY`); full `dpkg-buildpackage` debhelper execution was not run (split `.deb`s built via `scripts/build-deb-packages.sh`); `arm64` Qt `.deb` builds, Wayland/high-DPI QA, live Ed25519 playbook selection/execution, vendored offline Flatpak Cargo sources, live TLS HTTP transport, and release signing keys remain pending; native Fedora `.rpm` and Arch `PKGBUILD` VM suites are deferred to future planning.

> Cross-spec conflicts (workspace layout, enums, timestamps, SQLite schema, D-Bus/REST contracts, and ADR numbering) are resolved in [docs/adr/](docs/adr/) (`ADR-001`–`ADR-012`).

---

## License

This project is licensed under the **[MIT License](LICENSE)** — Copyright (c) 2026 Abdurrahman.

---

<div align="center">

<sub>Built with safety, honesty, and Linux users in mind.</sub>

**All right Reserved "Build by Abdurrahman"**

</div>
