<div align="center">

<img src="assets/linux-doctor-banner.svg" alt="Linux Doctor Banner" width="100%" />

# Linux Doctor

**Evidence-led diagnostics, guided troubleshooting, and safe recovery for Ubuntu and Debian.**

[![License: MIT](https://img.shields.io/badge/License-MIT-10b981.svg)](LICENSE)
![Platform: Ubuntu & Debian](https://img.shields.io/badge/Platform-Ubuntu%20%26%20Debian%20(amd64)-06b6d4.svg)
![Rust Edition 2024](https://img.shields.io/badge/Rust-Edition%202024-f97316.svg)
![GUI: Qt 6 / QML](https://img.shields.io/badge/GUI-Qt%206%20%2F%20QML-22c55e.svg)

[Overview](#overview) · [Architecture](#architecture) · [Installation](#installation) · [Usage](#usage) · [Uninstall](#uninstall) · [Security](#security--privacy) · [Development](#development--packaging) · [Docs](#documentation)

</div>

---

## Overview

Linux Doctor is a local-first desktop diagnostics and guided repair application designed to avoid exposing an unrestricted root shell.

- **Evidence-led:** Findings cite timestamped, source-tagged read-only observations. Missing, stale, or restricted checks are labeled honestly instead of shown as healthy.
- **Least privilege:** The Qt 6/QML desktop client runs unprivileged. Mutations pass through an on-demand privileged D-Bus agent (`org.linuxdoctor.Agent1`) gated by Polkit and compiled allowlisted operation IDs.
- **Offline-first:** Baseline scans, local history, offline knowledge search, and locally available repairs run offline with SQLite — no account or cloud service required.
- **Recoverable:** Mutating repairs use preflight checks, scoped backups, postcondition verification, rollback handling, and explicit recovery steps.
- **Privacy by design:** No silent telemetry. Exports are previewable and redacted (usernames, home paths, IP/MAC addresses, serials, tokens, API keys).

### Current Scope vs. Planned Work

| Status | Scope |
| :--- | :--- |
| **Implemented** | Ubuntu & Debian (`x86_64`, `systemd`, APT/dpkg), single `linux-doctor` `.deb`, native Qt 6/QML desktop GUI (`--features qt`), CLI inspection/scan/search commands, on-demand D-Bus/Polkit root agent (`org.linuxdoctor.Agent1`), signed declarative playbooks (`trusted-keys.json`), SQLite local state, redacted report preview |
| **Deferred / Future** | Other distros (Fedora, Rocky Linux, AlmaLinux, openSUSE, Arch, Linux Mint, Pop!\_OS, NixOS, Gentoo, Alpine, Kali, Raspberry Pi OS), multi-distro tooling (`dracut`, `mkinitcpio`, `dnf`, `zypper`, `pacman`, `.rpm`, `PKGBUILD`), Flatpak, and optional remote AI/knowledge backends |

> **What Linux Doctor never does:** promise 100% repair coverage, claim unverified repair success, auto-format/repartition/delete user data, forcibly clear package-manager locks, mix package commands across distros, or execute arbitrary shell scripts.

---

## Architecture

Linux Doctor ships two separate runtime binaries inside a single `.deb` package, preserving the `ADR-002` privilege boundary:

```mermaid
flowchart TB
    subgraph User["Unprivileged User Session"]
        GUI["linux-doctor-desktop (Qt 6 / QML + CLI)"]
        CORE["ld-app-service · diagnostics · rules · repair"]
        DB[("SQLite DB (0600)")]
        GUI <--> CORE
        CORE --> DB
    end

    subgraph Boundary["Privilege Boundary"]
        DBUS["D-Bus · org.linuxdoctor.Agent1"]
        PK["Polkit Authorization"]
        AGENT["privileged-agent (root, on-demand)"]
        REG["Typed Operation Registry"]
        OS["Linux System"]
    end

    CORE --> DBUS --> PK --> AGENT --> REG --> OS
```

| Binary | Runs as | Installed Paths & Role |
| :--- | :--- | :--- |
| `/usr/bin/linux-doctor-desktop` | Regular user (unprivileged) | Qt 6/QML desktop GUI, CLI, QML assets (`/usr/share/linux-doctor/qml/`), signed playbooks (`/usr/share/linux-doctor/playbooks/`), and public trust store (`/usr/share/linux-doctor/trusted-keys.json`) |
| `/usr/libexec/linux-doctor/privileged-agent` | `root` (on-demand via D-Bus/systemd) | Privileged helper (`org.linuxdoctor.Agent1` at `/org/linuxdoctor/Agent1`), systemd unit (`linux-doctor-agent.service`), D-Bus policy/service files, Polkit policy, and diagnostic rules (`/usr/share/linux-doctor/rules/`) |

---

## Supported Platforms

| Tier | Distributions | Notes |
| :--- | :--- | :--- |
| **Current target (v1.0)** | Ubuntu, Debian | `x86_64`, `systemd`, APT/dpkg, single `linux-doctor` `.deb` (`ADR-012`) |
| **Unsupported hosts** | Unknown / malformed `/etc/os-release` | Restricted compatibility mode; unsafe repairs blocked |

- **Display servers:** X11 and Wayland (`QtQuick`, `QtQuick.Controls`, `QtQuick.Layouts`; no `libqt6svg6` dependency).
- **Qt runtime:** Verified native `.deb` builds on Ubuntu 24.04 (Qt 6.4.2) and Ubuntu 26.04-class / Qt 6.10.2 systems.

---

## Installation

### Debian / Ubuntu (`.deb` — Recommended)

Download `linux-doctor_<version>_amd64.deb` and `SHA256SUMS` from GitHub Releases, verify the checksum, then install:

```bash
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./linux-doctor_<version>_amd64.deb
```

- Reinstalling a rebuilt local `.deb` of the same version:
  ```bash
  sudo apt install --reinstall ./dist/deb/linux-doctor_<version>_amd64.deb
  ```
- Upgrading from legacy `v0.1.0` split packages (`linux-doctor-agent` + `linux-doctor-desktop`) replaces them automatically via `Conflicts`/`Replaces`/`Provides`.
- The privileged agent is **D-Bus activated on demand**; no always-running root daemon is enabled on install.

### Portable Headless Tarballs

Each release also attaches split tarballs for headless/CLI use:

- `linux-doctor-desktop-<version>-<target>.tar.gz` (`bin/linux-doctor-desktop`, `share/linux-doctor/qml`, `share/linux-doctor/rules`, `share/linux-doctor/playbooks`, `share/linux-doctor/trusted-keys.json`)
- `linux-doctor-agent-<version>-<target>.tar.gz` (`libexec/linux-doctor/privileged-agent`, systemd/D-Bus/Polkit files, `share/linux-doctor/rules`)

Note: Release tarballs are built without `--features qt`; native Qt 6/QML GUI rendering requires the `.deb` or a local build with `--features qt`.

---

## Usage

### Desktop GUI

Launch **Linux Doctor** from your application menu, or run:

```bash
linux-doctor-desktop --gui
```

### CLI Commands

```bash
linux-doctor-desktop --scan-once [--scope vertical-slice|all] [--db <path>] [--root <path>] [--json]
linux-doctor-desktop --dump-snapshot [--db <path>] [--root <path>]
linux-doctor-desktop --correlate [--db <path>] [--root <path>] [--json]
linux-doctor-desktop --recommend [--db <path>] [--root <path>] [--json]
linux-doctor-desktop --search <query> [--limit <n>] [--db <path>] [--root <path>] [--json]
linux-doctor-desktop --help
```

Optional GUI/trust-store override flags: `--db <path>`, `--root <path>`, `--trusted-keys <path>`, `--revoked-keys <path>`, `--playbooks-dir <path>`.

---

## Uninstall

### 1. Remove the `.deb` Package

Remove the package (binaries, systemd unit, D-Bus/Polkit policies, QML/rules/playbooks, desktop entry, and icon):

```bash
sudo apt remove linux-doctor
```

Or purge package metadata as well:

```bash
sudo apt purge linux-doctor
```

The package maintainer scripts (`prerm` / `postrm`) automatically stop `linux-doctor-agent.service`, run `systemctl daemon-reload`, and reload D-Bus configuration (`org.freedesktop.DBus.ReloadConfig`).

If you still have legacy `v0.1.0` split packages installed:

```bash
sudo apt purge linux-doctor-desktop linux-doctor-agent
```

### 2. Optional: Remove Local Data, Backups, and Overrides

Package removal intentionally **keeps** diagnostic history and repair backups so you don't lose audit records or rollback files. Delete them manually only if you no longer need them:

```bash
# User diagnostic SQLite database & state
rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/linux-doctor"

# Privileged agent journal & repair backups (only after verifying no rollback is needed)
sudo rm -rf /var/lib/linux-doctor

# Optional local trust-store overrides (only if you created /etc/linux-doctor/)
sudo rm -rf /etc/linux-doctor
```

### 3. Verify Clean Removal

```bash
dpkg -l '*linux-doctor*'
systemctl status linux-doctor-agent.service 2>&1 || true
```

### Portable Tarball Removal

If you installed manually from a release tarball (e.g., under `/usr/local`), stop the agent, remove the extracted files, and reload systemd/D-Bus:

```bash
sudo systemctl stop linux-doctor-agent.service 2>/dev/null || true
sudo rm -f /usr/local/bin/linux-doctor-desktop \
  /usr/local/libexec/linux-doctor/privileged-agent \
  /usr/local/lib/systemd/system/linux-doctor-agent.service \
  /usr/local/share/dbus-1/system.d/org.linuxdoctor.Agent1.conf \
  /usr/local/share/dbus-1/system-services/org.linuxdoctor.Agent1.service \
  /usr/local/share/polkit-1/actions/org.linuxdoctor.agent.policy
sudo rm -rf /usr/local/share/linux-doctor
sudo systemctl daemon-reload
sudo busctl call org.freedesktop.DBus /org/freedesktop/DBus org.freedesktop.DBus ReloadConfig 2>/dev/null || true
```

Adjust `/usr/local` if you extracted into a different prefix, then optionally run step 2 above to remove local data.

---

## Security & Privacy

- **Privilege boundary:** GUI is unprivileged; mutating calls cross `org.linuxdoctor.Agent1` (`/org/linuxdoctor/Agent1`) and require Polkit authorization.
- **No arbitrary root execution:** There is no `RunCommand`, `ExecuteShell`, or `write_arbitrary_file` API in the agent.
- **Input & path safety:** Typed JSON validation, bus-derived caller identity, unknown-enum rejection, `1 MiB` request limits, and directory-fd path resolution.
- **Local storage hygiene:** `${XDG_STATE_HOME:-~/.local/state}/linux-doctor/linux-doctor.db` (`0600` file, `0700` directory, immutable checksum-verified migrations). Short-lived capability tokens live only in memory.
- **Agent sandboxing:** `linux-doctor-agent.service` runs with `ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges=true`, `RestrictAddressFamilies=AF_UNIX` (no network access), `MemoryDenyWriteExecute=true`, and tightly scoped `ReadWritePaths`.
- **Redaction:** Usernames, home paths, IP/MAC addresses, serials, tokens, and API keys are redacted on export previews. No silent telemetry.

---

## Development & Packaging

### Build Dependencies (Ubuntu / Debian)

From `packaging/distro/deb/control`:

```bash
sudo apt install cargo rustc pkg-config libdbus-1-dev qt6-base-dev qt6-declarative-dev \
  qml6-module-qtquick qml6-module-qtquick-controls qml6-module-qtquick-layouts debhelper
```

### Canonical Checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets

# With Qt 6 dev packages installed:
cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings
cargo test --locked -p ld-desktop --features qt
```

### Build Local `.deb` Package

```bash
cargo build --release --locked --package privileged-agent --package ld-desktop --features ld-desktop/qt
VERSION=0.1.2 ./scripts/build-deb-packages.sh
# Output: dist/deb/linux-doctor_0.1.2_amd64.deb
```

### Build Portable Release Bundles

```bash
VERSION=0.1.2 ./scripts/build-release-bundles.sh
```

---

## Documentation

- [CHANGELOG.md](CHANGELOG.md) — Release history and `[Unreleased]` changes
- [Linux-Doctor-PRD.md](Linux-Doctor-PRD.md) — Product requirements
- [Linux-Doctor-SRS.md](Linux-Doctor-SRS.md) — Software requirements specification
- [Linux-Doctor-SAD.md](Linux-Doctor-SAD.md) — Software architecture document
- [Linux-Doctor-TDD.md](Linux-Doctor-TDD.md) — Technical design document
- [docs/adr/](docs/adr/) — Architecture Decision Records (`ADR-001`–`ADR-012`)
- [docs/playbook-signing.md](docs/playbook-signing.md) — Playbook signing and trust store guide
- [docs/ai-engineering-guide.md](docs/ai-engineering-guide.md) — Engineering and workflow guide

---

## License

MIT License — see [LICENSE](LICENSE). Copyright (c) 2026 Abdurrahman.
