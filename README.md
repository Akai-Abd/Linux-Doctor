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

## Installation

GitHub Releases provide **two split `.deb` packages** for Ubuntu/Debian (`amd64`) to keep root privileges isolated from the desktop UI:

| Package | Runs as | Purpose |
| :--- | :--- | :--- |
| `linux-doctor-desktop_<version>_amd64.deb` | Regular user (unprivileged) | Qt 6/QML desktop GUI, CLI, signed playbooks, and public `trusted-keys.json` |
| `linux-doctor-agent_<version>_amd64.deb` | `root` (on-demand via D-Bus/systemd) | Privileged helper (`org.linuxdoctor.Agent1`), systemd unit, Polkit policies, and diagnostic rules |

- **Recommended — install both** (full diagnostics + approved repairs):

  ```bash
  sudo apt install ./linux-doctor-agent_<version>_amd64.deb ./linux-doctor-desktop_<version>_amd64.deb
  ```

- **Read-only mode only** (no root agent, repairs disabled):

  ```bash
  sudo apt install ./linux-doctor-desktop_<version>_amd64.deb
  ```

Verify release downloads against `SHA256SUMS` before installing (`sha256sum -c --ignore-missing SHA256SUMS`). Portable headless split tarballs (`x86_64` and `aarch64`) are also attached to each release.

---

## Security &amp; Privacy

- **Privilege boundary:** GUI process is unprivileged; mutating calls cross D-Bus (`org.linuxdoctor.Agent1` at `/org/linuxdoctor/Agent1`) and require Polkit authorization.
- **Input &amp; path safety:** Agent independently validates typed JSON arguments, derives caller identity from the bus daemon, rejects unknown enum values, enforces `1 MiB` request limits, and uses safe directory-fd path resolution.
- **No secrets in storage or logs:** Short-lived capability tokens live strictly in memory (never written to SQLite or logs); redaction scrubs usernames, home paths, IP/MAC addresses, serials, tokens, and API keys before export.
- **Local database hygiene:** `${XDG_STATE_HOME:-~/.local/state}/linux-doctor/linux-doctor.db` (`0600` file, `0700` directory, foreign keys enabled, checksum-verified immutable migrations).
- **No silent telemetry:** Crash reporting, remote AI, and diagnostic bundle uploads are strictly opt-in with preview and explicit consent.

---


## License

This project is licensed under the **[MIT License](LICENSE)** — Copyright (c) 2026 Abdurrahman.

---

<div align="center">

<sub>Built with safety, honesty, and Linux users in mind.</sub>

**All right Reserved "Build by Abdurrahman"**

</div>
