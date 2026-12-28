# Debian/Ubuntu Qt 6 `.deb` Packaging Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Wire `--features ld-desktop/qt` into Ubuntu/Debian split `.deb` packaging, add a freedesktop `.desktop` entry and scalable SVG icon, update `scripts/build-deb-packages.sh` to handle Qt 6 ELF shared libraries safely, and re-verify split `.deb` install/upgrade/downgrade/uninstall (`R1`–`R6`) in a disposable Ubuntu 24.04 LTS QEMU/KVM VM.

**Architecture:** `linux-doctor-desktop` built with `--features qt` links `libQt6Core.so.6`, `libQt6Gui.so.6`, `libQt6Qml.so.6`, and `libstdc++.so.6`, and carries `Qt_6_PRIVATE_API` symbols (from `qmlcachegen` AOT compilation in `cxx-qt-build`). Because `dpkg-shlibdeps` emits exact `qt6-base-private-abi` and `qt6-declarative-private-abi` pins, Qt-linked `.deb` packages **must** be built natively on the target Ubuntu/Debian release (Ubuntu 24.04 Noble for Noble, Ubuntu 26.04 Resolute for Resolute). Default `scripts/build-deb-packages.sh` remains driven by ELF `NEEDED` inspection so it strictly validates both Qt-linked and headless binaries while failing fast if a Qt-linked binary would hit the non-`dpkg-shlibdeps` fallback (preventing silently dropped private ABI pins).

**Tech Stack:** Bash, Python 3, `debhelper-compat (= 13)`, `dpkg-deb`, `dpkg-shlibdeps`, `readelf`, Rust `1.95.0`, Qt 6 (`qt6-base-dev`, `qt6-declarative-dev`, `qml6-module-qtquick*`), QEMU/KVM Ubuntu 24.04 LTS (`noble`).

**Global Constraints:**
- Target distributions: Ubuntu and Debian only (`x86_64`/`amd64` verified here; `arm64` metadata preserved). Do not modify deferred RPM/Arch/Flatpak specs.
- Preserve split package least privilege: zero overlapping file paths between `linux-doctor-agent` and `linux-doctor-desktop` (omit `/usr/share/linux-doctor/rules/` from `linux-doctor-desktop` `.deb`).
- Preserve existing contract tokens checked by `tests/integration/knowledge_and_packaging_tests.rs` (including `--package privileged-agent --package ld-desktop`, `Recommends: linux-doctor-agent`, `if "${" in rendered:`, `resolve_shlibs_depends`, `readelf -d`, `(NEEDED)`, `dpkg-shlibdeps`, `Unexpected NEEDED shared library`, `comm -12`).
- Never hardcode shared-library dependency versions in `scripts/build-deb-packages.sh`; rely on `dpkg-shlibdeps` for Qt binaries and fail fast on any non-`dpkg-shlibdeps` fallback when `libQt6*` is linked.
- Keep commits atomic and on branch `feat/deb-qt-packaging`.
- Same-task/same-branch doc updates required by `AGENTS.md`: update `README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, and `Linux-Doctor-TDD.md` with exact verified outputs only (never claim unrun checks passed).
- Security & privacy hygiene: no real usernames/tokens/credentials/private host paths in code, docs, or tests.

## Tasks

### Task 1: Add `.desktop` entry, SVG icon, and wire `--features ld-desktop/qt` into Debian packaging

**Files:**
- Create: `packaging/desktop/org.linuxdoctor.Desktop.desktop`
- Create: `packaging/icons/org.linuxdoctor.Desktop.svg`
- Modify: `packaging/distro/deb/control`
- Modify: `packaging/distro/deb/rules`
- Modify: `packaging/distro/deb/changelog`
- Modify: `scripts/build-deb-packages.sh`
- Modify: `tests/integration/knowledge_and_packaging_tests.rs`

**Requirements:**
- `packaging/desktop/org.linuxdoctor.Desktop.desktop`:
  - Standard freedesktop desktop entry matching `org.linuxdoctor.Desktop` app ID (`packaging/distro/flatpak/org.linuxdoctor.Desktop.yml`).
  - Keys: `Type=Application`, `Version=1.0`, `Name=Linux Doctor`, `GenericName=System Diagnostics`, `Comment=Evidence-led Linux diagnostics and guided repair`, `Exec=/usr/bin/linux-doctor-desktop --gui`, `Icon=org.linuxdoctor.Desktop`, `Terminal=false`, `Categories=System;Utility;`, `StartupNotify=true`, `StartupWMClass=linux-doctor-desktop`, `Keywords=linux;diagnostics;troubleshooting;repair;system;`.
- `packaging/icons/org.linuxdoctor.Desktop.svg`:
  - Standalone valid scalable SVG (`viewBox="0 0 128 128" width="128" height="128"`) adapting the shield + pulse emblem from `assets/linux-doctor-banner.svg` (rounded dark slate card, emerald-to-cyan gradient shield stroke, emerald pulse waveform, cyan dot). Keep it clean and self-contained.
- `packaging/distro/deb/control`:
  - Add `qt6-base-dev, qt6-declarative-dev` to `Build-Depends`.
  - On `linux-doctor-desktop`:
    - `Depends: ${shlibs:Depends}, ${misc:Depends}, qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-layouts`
    - `Recommends: linux-doctor-agent, qt6-qpa-plugins, qt6-wayland`
    - Replace the stale description note ("Native Qt 6/QML linking and cxx-qt bridge pinning are pending...") with accurate wording describing the native Qt 6/QML desktop GUI (`--gui`, default when built with `--features qt`), freedesktop desktop entry/icon, optional D-Bus connection to `linux-doctor-agent`, and headless CLI modes (`--scan-once`, `--dump-snapshot`, `--correlate`, `--recommend`, `--search`).
    - Do not alter `linux-doctor-agent` stanza.
- `packaging/distro/deb/rules`:
  - Update `override_dh_auto_build` to `cargo build --release --locked --package privileged-agent --package ld-desktop --features ld-desktop/qt`.
  - In `override_dh_auto_install`, install:
    - `packaging/desktop/org.linuxdoctor.Desktop.desktop` -> `debian/linux-doctor-desktop/usr/share/applications/org.linuxdoctor.Desktop.desktop` (`-Dm0644`)
    - `packaging/icons/org.linuxdoctor.Desktop.svg` -> `debian/linux-doctor-desktop/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg` (`-Dm0644`)
- `packaging/distro/deb/changelog`:
  - Prepend a `linux-doctor (0.1.0-2) unstable; urgency=medium` entry dated `Tue, 29 Dec 2026 00:00:00 +0000` noting Qt 6/QML (`--features ld-desktop/qt`), `Build-Depends` (`qt6-base-dev`, `qt6-declarative-dev`), QML runtime dependencies, `org.linuxdoctor.Desktop.desktop`, and scalable SVG icon. Preserve the existing `0.1.0-1` historical entry.
- `scripts/build-deb-packages.sh`:
  - Update the missing-binary hint to include `--features ld-desktop/qt`.
  - In `resolve_shlibs_depends`:
    - Recognize `libQt6Core.so.6` (`libqt6core6t64`), `libQt6Gui.so.6` (`libqt6gui6`), `libQt6Qml.so.6` (`libqt6qml6`), `libstdc++.so.6` (`libstdc++6`) alongside existing glibc/libgcc cases.
    - Keep `dpkg-shlibdeps -O` as the primary path for native builds (it automatically emits exact `qt6-base-private-abi` / `qt6-declarative-private-abi` pins when `Qt_6_PRIVATE_API` is referenced).
    - In the fallback branch (when `dpkg-shlibdeps` is unavailable or `DEB_ARCH != dpkg --print-architecture`), fail fast if any `libQt6*.so.*` library was detected so we never silently omit `qt6-*-private-abi` pins.
    - Add a clean `libstdc++.so.6` version fallback check only if needed? Wait: `libstdc++6` only needs to avoid silent wrong deps; if `has_qt` fails fast in fallback, `libstdc++6` (if ever used without Qt) can use `GLIBCXX_*` or plain `libstdc++6` (better: keep `has_qt` fail-fast).
  - In `# Stage linux-doctor-desktop`:
    - `mkdir -p` `usr/share/applications` and `usr/share/icons/hicolor/scalable/apps`
    - `install -m0644 packaging/desktop/org.linuxdoctor.Desktop.desktop "${DESKTOP_STAGE}/usr/share/applications/org.linuxdoctor.Desktop.desktop"`
    - `install -m0644 packaging/icons/org.linuxdoctor.Desktop.svg "${DESKTOP_STAGE}/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg"`
- `tests/integration/knowledge_and_packaging_tests.rs`:
  - Add checks for `packaging/desktop/org.linuxdoctor.Desktop.desktop` and `packaging/icons/org.linuxdoctor.Desktop.svg` in `required`.
  - Assert `deb_control` contains `qt6-base-dev`, `qt6-declarative-dev`, `qml6-module-qtquick`, `qml6-module-qtquick-controls`, `qml6-module-qtquick-layouts`, and does NOT contain `pending Qt 6 development headers`.
  - Assert `deb_rules` contains `--features ld-desktop/qt`, `org.linuxdoctor.Desktop.desktop`, `org.linuxdoctor.Desktop.svg`.
  - Assert `deb_script` contains `libQt6Core.so.6`, `libQt6Gui.so.6`, `libQt6Qml.so.6`, `libstdc++.so.6`, `org.linuxdoctor.Desktop.desktop`, `org.linuxdoctor.Desktop.svg`.

**Verification:**
- `bash -n scripts/build-deb-packages.sh`
- `cargo test --test knowledge_and_packaging_tests`
- Build split `.deb`s from host `target/release` into a temporary dir (`OUT_DIR=$(mktemp -d) ./scripts/build-deb-packages.sh`), inspect `dpkg-deb -I` and `dpkg-deb -c` for both packages, verify `desktop-file-validate` if installed, and delete the temp dir.
- Commit all Task 1 files on `feat/deb-qt-packaging`.

### Task 2: Update `tests/vm/run_release_vm_tests.sh` and run Ubuntu 24.04 LTS VM acceptance suite (`R1`–`R6`)

**Files:**
- Modify: `tests/vm/run_release_vm_tests.sh`
- (Only if Ubuntu 24.04 Qt 6.4.2 compilation reveals a real incompatibility: fix the minimal root cause and document it.)

**Requirements:**
- Update `tests/vm/run_release_vm_tests.sh`:
  - Update the release build hint to include `--features ld-desktop/qt`.
  - Add optional `BUILD_IN_VM=1` mode (default `0` preserves pre-built `.deb`/`BIN_DIR` workflow):
    - Validate `BUILD_IN_VM` is `0` or `1`.
    - When `BUILD_IN_VM=1`, skip host `BIN_DIR` lookup and bump VM memory to `4096` MB (default `2048` MB when `0`) so `rustc`/`g++`/`qmlcachegen` never OOM.
    - Also allow `VM_CPUS` (default `2`, or `4` when `BUILD_IN_VM=1` if host has >= 4 cores) — actually keep simple: `VM_RAM_MB` default `4096` for `BUILD_IN_VM=1` else `2048`, `-smp "${VM_CPUS:-2}"` (or `nproc` capped at 4).
    - Archive repo source (excluding `.git`, `target`, `dist`, `.superpowers`) via `tar` over `scp` to `/tmp/ld-src` inside the VM.
    - Inside the VM, install build dependencies via `apt-get` (`build-essential`, `pkg-config`, `libdbus-1-dev`, `qt6-base-dev`, `qt6-declarative-dev`, `dpkg-dev`, `python3`, `git`, `ca-certificates`, `curl`, `binutils`), install pinned Rust `1.95.0` (via official `rustup-init` or `curl -fsSL https://sh.rustup.rs | sh -s -- -y --default-toolchain 1.95.0 --profile minimal`), run `cargo build --release --locked --package privileged-agent --package ld-desktop --features ld-desktop/qt`, then invoke `./scripts/build-deb-packages.sh` twice (with `VERSION="$VERSION_V1"` and `VERSION="$VERSION_V2"`) into `/tmp/ld-debs/v1` and `/tmp/ld-debs/v2`.
    - Clean up `/tmp/ld-src` after building so disk space is tidy.
  - In `R1_CHECK`:
    - Check if `apt-get` is needed to satisfy `.deb` dependencies (e.g., Qt 6 & QML runtime packages): install via `sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq "$AGENT_DEB" "$DESKTOP_DEB"` (or if `sudo dpkg -i "$AGENT_DEB" "$DESKTOP_DEB"` fails only on missing deps? Actually `sudo apt-get install -y -qq "$AGENT_DEB" "$DESKTOP_DEB"` installs both local `.deb`s AND resolves their exact declared `Depends`/`Recommends` from Ubuntu repos — wait: let's double-check whether `apt-get install -y ./foo.deb` handles `Version` checks cleanly and keeps `dbus`/`polkitd` satisfied. Yes, modern apt has supported local `.deb` files since Ubuntu 16.04!).
    - Assert `/usr/share/applications/org.linuxdoctor.Desktop.desktop` and `/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg` exist with mode `0644`.
    - Assert `ldd /usr/bin/linux-doctor-desktop` has zero `not found` shared libraries!
  - In `R6_CHECK`:
    - Assert `/usr/share/applications/org.linuxdoctor.Desktop.desktop` and `/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg` are removed after `dpkg -r`.
  - Keep `R2`–`R5` assertions intact (note `R2` runs `linux-doctor-desktop --scan-once` in `unshare -n` as `ldtest` with no `DISPLAY`, verifying the Qt-linked binary runs headlessly offline).

**Verification:**
- `bash -n tests/vm/run_release_vm_tests.sh`
- Run `BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh` and inspect the full `R1`–`R6` output!
- Commit Task 2 changes on `feat/deb-qt-packaging`.

### Task 3: Update canonical documentation and finalize

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `CHANGELOG.md`
- Modify: `Linux-Doctor-TDD.md`

**Requirements:**
- Update affected sections only (proportional edits per `AGENTS.md`).
- Document:
  - `--features ld-desktop/qt` wired into `packaging/distro/deb/{control,rules,changelog}` and `scripts/build-deb-packages.sh`.
  - Qt 6 build deps (`qt6-base-dev`, `qt6-declarative-dev`), QML runtime deps (`qml6-module-qtquick`, `qml6-module-qtquick-controls`, `qml6-module-qtquick-layouts`), and `Recommends` (`linux-doctor-agent`, `qt6-qpa-plugins`, `qt6-wayland`).
  - `org.linuxdoctor.Desktop.desktop` and `org.linuxdoctor.Desktop.svg` installed paths.
  - Per-release build requirement due to `Qt_6_PRIVATE_API` / `qt6-base-private-abi` / `qt6-declarative-private-abi` pins from `qmlcachegen` AOT compilation.
  - Exact verified test outputs from Task 1 (host Qt 6.10.2 `.deb` build) and Task 2 (Ubuntu 24.04 LTS Qt 6.4.2 VM build and `R1`–`R6` result).
  - Keep remaining honest gaps accurate (Wayland/high-DPI runtime visual QA, live Ed25519 playbook selection/execution, release signing keys, etc.).
- Verify `git status` and `git diff --stat`, run `cargo test --test knowledge_and_packaging_tests` if untouched? (No need to re-run unchanged tests after doc-only edits; verify `git diff` cleanliness).
- Commit Task 3 on `feat/deb-qt-packaging`.
