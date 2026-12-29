<div align="center">

<img src="assets/linux-doctor-banner.svg" alt="Linux Doctor Banner" width="100%" />

# Linux Doctor

**Evidence-led diagnostics, guided troubleshooting, and safe recovery for Ubuntu and Debian.**

[![Release: v0.1.2](https://img.shields.io/badge/Release-v0.1.2-10b981.svg)](https://github.com/Akai-Abd/Linux-Doctor/releases/tag/v0.1.2)
[![License: MIT](https://img.shields.io/badge/License-MIT-06b6d4.svg)](LICENSE)
![Platform: Ubuntu & Debian](https://img.shields.io/badge/Platform-Ubuntu%20%26%20Debian%20(amd64)-0ea5e9.svg)
![Rust Edition 2024](https://img.shields.io/badge/Rust-1.95.0%20(Edition%202024)-f97316.svg)
![GUI: Qt 6 / QML](https://img.shields.io/badge/GUI-Qt%206%20%2F%20QML-22c55e.svg)

[Overview](#overview) · [Architecture](#architecture) · [Installation](#installation) · [Usage](#usage) · [Security](#security--privacy) · [Development](#development--packaging) · [Documentation](#documentation)

</div>

---

## Overview

Linux Doctor is a local-first desktop diagnostics and guided repair app for **Ubuntu and Debian** (`x86_64`, `systemd`, APT/dpkg). It runs unprivileged in your user session and routes all mutating actions through an on-demand D-Bus/Polkit root agent with allowlisted, typed operations — never an unrestricted root shell.

- **Evidence-led:** Findings cite timestamped, source-tagged read-only checks. Missing, stale, or permission-restricted checks are labeled honestly instead of shown as healthy.
- **Offline-first:** Baseline scans, SQLite history, offline knowledge search, and locally staged repairs run without an account or cloud service.
- **Recoverable:** Mutating operations use preflight validation, scoped backups, postcondition verification, rollback handling, and hash-chained audit logs.
- **Privacy by design:** No silent telemetry. Report previews redact usernames, home paths, IP/MAC addresses, serials, tokens, and API keys.

### Scope

- **Current target (v1.0):** Ubuntu and Debian (`x86_64`, `systemd`, APT/dpkg), single `linux-doctor` `.deb` built on Ubuntu 24.04 (Qt 6.4), portable headless split tarballs (`x86_64` and `aarch64`), Qt 6/QML desktop GUI (`--features qt`), CLI scan/correlate/recommend/search modes, signed declarative playbooks (`playbooks/trusted-keys.json`), and local SQLite state.
- **Deferred (future plans):** Other distributions (Fedora, Rocky Linux, AlmaLinux, openSUSE, Arch, Mint, Pop!\_OS, NixOS, Gentoo, Alpine, Kali, Raspberry Pi OS), non-APT tooling (`dracut`, `mkinitcpio`, `dnf`, `zypper`, `pacman`, `.rpm`, `PKGBUILD`), Flatpak, and optional remote AI/knowledge backends.

> **Non-goals:** Linux Doctor never promises 100% repair coverage, claims unverified repair success, auto-formats/deletes user data, forcibly clears package-manager locks, mixes package commands across distros, or executes arbitrary shell scripts.

---

## Architecture

A single `linux-doctor` `.deb` ships two separate runtime binaries, preserving the `ADR-002` privilege boundary:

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

| Binary | Runs as | Role & Installed Paths |
| :--- | :--- | :--- |
| `/usr/bin/linux-doctor-desktop` | Regular user | Qt 6/QML GUI & CLI, QML files (`/usr/share/linux-doctor/qml/`), signed playbooks (`/usr/share/linux-doctor/playbooks/`), and public trust store (`/usr/share/linux-doctor/trusted-keys.json`) |
| `/usr/libexec/linux-doctor/privileged-agent` | `root` (on-demand) | D-Bus agent (`org.linuxdoctor.Agent1` at `/org/linuxdoctor/Agent1`), systemd unit (`linux-doctor-agent.service`), D-Bus/Polkit policies, and rules (`/usr/share/linux-doctor/rules/`) |

### Repository Layout

| Path | Purpose |
| :--- | :--- |
| `apps/desktop/` | Unprivileged `ld-desktop` binary (CLI + feature-gated Qt 6/QML GUI via `cxx-qt`) |
| `apps/privileged-agent/` | Root D-Bus helper binary (`privileged-agent`) |
| `crates/` | 19 workspace crates (`ld-domain`, `ld-contracts`, `ld-config`, `ld-platform`, `ld-capabilities`, `ld-collectors`, `ld-diagnostics`, `ld-rules`, `ld-storage`, `ld-reporting`, `ld-knowledge`, `ld-agent-protocol`, `ld-agent-client`, `ld-agent`, `ld-backup`, `ld-operation-registry`, `ld-playbooks`, `ld-repair`, `ld-app-service`) |
| `tools/ld-playbook-signer/` | Maintainer-only offline Ed25519 playbook signing CLI (never packaged) |
| `migrations/` | Immutable SQLite migrations (`0001_initial.sql`–`0004_retention_audit_anchor.sql`) |
| `playbooks/` & `rules/` | Declarative repair playbooks, JSON schemas, `trusted-keys.json`, and diagnostic rules |
| `packaging/` & `scripts/` | systemd/D-Bus/Polkit/desktop assets, `.deb` metadata, and build scripts |
| `tests/` | Integration contract tests and QEMU/KVM live VM verification scripts |

---

## Installation

### Ubuntu / Debian (`.deb` — Recommended)

Download `linux-doctor_<version>_amd64.deb` and `SHA256SUMS` from [GitHub Releases](https://github.com/Akai-Abd/Linux-Doctor/releases), verify the checksum, and install:

```bash
sha256sum -c --ignore-missing SHA256SUMS
sudo apt install ./linux-doctor_0.1.2_amd64.deb
```

- Verified on Ubuntu 24.04 (`Qt 6.4.2`) and Ubuntu 26.04-class (`Qt 6.10.2`) systems over X11 (Wayland supported by Qt plugins; see [CHANGELOG.md](CHANGELOG.md) for current QA notes).
- The agent is **D-Bus activated on demand**; no always-running root daemon is enabled on install.
- Older split `.deb` packages (`linux-doctor-agent`, `linux-doctor-desktop`) are replaced automatically via `Conflicts`/`Replaces`/`Provides`.

### Portable Headless Tarballs

Each release also attaches headless split tarballs built without `--features qt` for CLI/server use on `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`:

- `linux-doctor-desktop-<version>-<target>.tar.gz` — `bin/linux-doctor-desktop`, QML, rules, playbooks, `trusted-keys.json`
- `linux-doctor-agent-<version>-<target>.tar.gz` — `libexec/linux-doctor/privileged-agent`, systemd/D-Bus/Polkit files, rules

### Uninstall

```bash
sudo apt remove linux-doctor   # or: sudo apt purge linux-doctor
```

Maintainer scripts stop `linux-doctor-agent.service`, reload systemd, and reload D-Bus policy. Diagnostic history and backups are preserved by default; delete them only if you no longer need audit records or rollback files:

```bash
rm -rf "${XDG_STATE_HOME:-$HOME/.local/state}/linux-doctor"
sudo rm -rf /var/lib/linux-doctor
sudo rm -rf /etc/linux-doctor   # only if you created local trust-store overrides
```

<details>
<summary>Removing a manual tarball install or legacy split packages</summary>

```bash
# Legacy split packages (if still installed)
sudo apt purge linux-doctor-desktop linux-doctor-agent

# Manual tarball install under /usr/local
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

</details>

---

## Usage

Launch **Linux Doctor** from your application menu, or run the binary directly:

```bash
# Desktop GUI (requires --features qt build / .deb package)
linux-doctor-desktop [--gui] [--db <path>] [--root <path>] \
  [--trusted-keys <path>] [--revoked-keys <path>] [--playbooks-dir <path>]

# Headless CLI modes
linux-doctor-desktop --scan-once [--db <path>] [--root <path>] [--scope vertical-slice|all] [--json]
linux-doctor-desktop --dump-snapshot [--db <path>] [--root <path>]
linux-doctor-desktop --correlate [--db <path>] [--root <path>] [--json]
linux-doctor-desktop --recommend [--db <path>] [--root <path>] [--json]
linux-doctor-desktop --search <query> [--limit <n>] [--db <path>] [--root <path>] [--json]
linux-doctor-desktop --help
```

---

## Security & Privacy

- **Strict privilege boundary:** The desktop client runs unprivileged; mutations cross `org.linuxdoctor.Agent1` and require Polkit authorization.
- **No arbitrary root execution:** The agent exposes only compiled, typed, allowlisted operations — no `RunCommand`, `ExecuteShell`, or arbitrary file writes.
- **Process & input safety:** `unsafe_code = "forbid"` across backend crates and `privileged-agent`, `1 MiB` request limits, bus-derived caller identity, symlink-contained/non-blocking file reads, `env_clear()` probes with process-group timeout kills, and isolated per-sender D-Bus rate limits.
- **Agent sandboxing:** `linux-doctor-agent.service` enforces `ProtectSystem=strict`, `ProtectHome=true`, `NoNewPrivileges=true`, `RestrictAddressFamilies=AF_UNIX` (no network access), `MemoryDenyWriteExecute=true`, and minimal `ReadWritePaths`.
- **Storage & redaction:** Local SQLite DB lives at `${XDG_STATE_HOME:-~/.local/state}/linux-doctor/linux-doctor.db` (`0600` file, `0700` dir, checksum-verified migrations, hash-chained audit events with retention anchors). Capability tokens stay in memory only. Export previews redact sensitive values and personal identifiers.

---

## Development & Packaging

The workspace pins Rust `1.95.0` via `rust-toolchain.toml` (Edition 2024, MSRV `1.89`).

### Build Dependencies (Ubuntu / Debian)

```bash
sudo apt install pkg-config libdbus-1-dev qt6-base-dev qt6-declarative-dev \
  qml6-module-qtquick qml6-module-qtquick-controls qml6-module-qtquick-layouts \
  dpkg-dev binutils
```

### Canonical Checks

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --all-targets

# Qt 6 desktop checks (requires Qt 6 dev packages)
cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings
cargo test --locked -p ld-desktop --features qt
```

### Build Packages Locally

```bash
# Single Qt 6 .deb -> dist/deb/linux-doctor_0.1.2_amd64.deb
cargo build --release --locked --package privileged-agent --package ld-desktop --features ld-desktop/qt
VERSION=0.1.2 ./scripts/build-deb-packages.sh

# Portable headless split tarballs -> dist/
VERSION=0.1.2 ./scripts/build-release-bundles.sh
```

> **Linker note (Ubuntu 24.04):** `.cargo/config.toml` sets `-C link-arg=-fuse-ld=lld` for `x86_64-unknown-linux-gnu`. If you override `RUSTFLAGS` when building with `--features ld-desktop/qt`, include `-C link-arg=-fuse-ld=lld`.

---

## Documentation

### Product & Technical Specifications
- [Linux-Doctor-PRD.md](Linux-Doctor-PRD.md) — Product requirements, goals, and scope
- [Linux-Doctor-SRS.md](Linux-Doctor-SRS.md) — Software requirements specification
- [Linux-Doctor-SAD.md](Linux-Doctor-SAD.md) — Software architecture document
- [Linux-Doctor-TDD.md](Linux-Doctor-TDD.md) — Technical design document

### Architecture Decision Records
- [docs/adr/](docs/adr/README.md) — Canonical ADR index (`ADR-001`–`ADR-012`) reconciling workspace layout, privilege boundaries, SQLite schema, D-Bus/REST contracts, Qt 6/QML, playbook signing, and MIT licensing

### Releases, Operations & Security
- [CHANGELOG.md](CHANGELOG.md) — Release history (`v0.1.2`, `v0.1.1`) and `[Unreleased]` notes
- [docs/playbook-signing.md](docs/playbook-signing.md) — Offline Ed25519 playbook signing and trust-store runbook (`ld-playbook-signer`)

### Contributing & Workflow
- [AGENTS.md](AGENTS.md) — Repository invariants, canonical checks, and documentation rules
- [docs/ai-engineering-guide.md](docs/ai-engineering-guide.md) — Engineering checklist and workflow guide

---

## License

MIT License — see [LICENSE](LICENSE). Copyright (c) 2026 Abdurrahman.
