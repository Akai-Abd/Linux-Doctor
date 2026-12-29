# Single `linux-doctor` Debian Package Design

- **Date:** 2026-12-29
- **Status:** Approved
- **Size:** Small change

## Intent & Why

Releases through `v0.1.0` ship two split `.deb` files (`linux-doctor-agent` and `linux-doctor-desktop`). Users downloading from GitHub Releases have to download and install two files manually. Consolidating into a single `linux-doctor_<version>_<arch>.deb` makes installation one file and one command (`sudo apt install ./linux-doctor_<version>_<arch>.deb`) while keeping the two binaries and the `ADR-002` runtime privilege boundary completely unchanged.

## Goals

- Ship a single `linux-doctor_<version>_<arch>.deb` containing both separate binaries and all supporting systemd, D-Bus, Polkit, rule, playbook, trust-store, QML, desktop entry, and icon assets.
- Preserve `ADR-002` runtime privilege separation strictly: `/usr/bin/linux-doctor-desktop` stays unprivileged; `/usr/libexec/linux-doctor/privileged-agent` stays on-demand via D-Bus/systemd (`org.linuxdoctor.Agent1`) with Polkit authorization and never auto-starts on install.
- Cleanly replace existing `v0.1.0` split installs (`linux-doctor-agent` and `linux-doctor-desktop`) using `Conflicts`, `Replaces`, and `Provides`.
- Keep all CI checks, release workflows, packaging contract tests, VM release tests, and documentation in sync.

## Non-Goals

- Merging `privileged-agent` and `linux-doctor-desktop` into one binary or granting root privileges to the UI.
- Changing portable headless split tarballs (`scripts/build-release-bundles.sh`, `release.yml` `build-artifacts`).
- Modifying deferred non-Debian packaging (`packaging/distro/rpm/`, `packaging/distro/arch/`, `packaging/distro/flatpak/`).
- Creating transitional/metapackage `.deb`s (unnecessary for direct GitHub Release `.deb` downloads).
- Touching `ADR-002` (its decision already mandates separate binaries and D-Bus/Polkit activation, not split `.deb` files) or untracked `dist/`.

## Constraints

- Target distributions: Ubuntu and Debian only (`x86_64`, `systemd`, APT/dpkg, `.deb` packaging) per `ADR-012` and `AGENTS.md`.
- Preserve `linux-doctor-agent.service` `loaded`/`inactive`/`disabled` on install (`postinst`/`prerm`/`postrm` unchanged in behavior).
- Never package `tools/ld-playbook-signer`; keep `/usr/share/linux-doctor/trusted-keys.json` at mode `0644` owned by `root:root`.
- Keep refusing non-`dpkg-shlibdeps` fallback when any packaged binary links `libQt6*`, so Qt private ABI pins cannot be silently dropped on cross-arch builds.
- Keep `AGENTS.md` proportional documentation rules intact (`README.md`, `CHANGELOG.md` `[Unreleased]`, `ADR-007` addendum, `ADR-012` wording; no edits to `PRD`/`SRS`/`SAD`/`TDD`).

## Approaches Considered

1. **Single `linux-doctor` `.deb` bundling both separate binaries with `Conflicts`/`Replaces`/`Provides` (Selected)**
   - One download and one install command; works offline without an APT repo; cleanly removes `v0.1.0` split packages during upgrade; zero loss of runtime privilege separation.
   - Trade-off: Always installs both Qt 6 QML deps and `dbus`/`polkitd` plus policy files on disk even for users who only want read-only diagnostics.
2. **Keep split `.deb`s + add a metapackage**
   - Rejected because a metapackage `.deb` cannot embed other `.deb` payloads, so it does not solve single-file GitHub Release downloads.
3. **Merge binaries / run GUI as root**
   - Rejected because it violates `ADR-002`, collapses the trusted computing base, and bypasses per-operation Polkit authorization.

## Design Details

### 1. Debian Metadata & Maintainer Scripts (`packaging/distro/deb/`)
- **`control`**: Replace `linux-doctor-agent` and `linux-doctor-desktop` stanzas with a single binary stanza:
  - `Package: linux-doctor`
  - `Architecture: amd64 arm64`
  - `Depends: ${shlibs:Depends}, ${misc:Depends}, dbus, polkitd | policykit-1, qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-layouts`
  - `Recommends: qt6-qpa-plugins, qt6-wayland`
  - `Conflicts: linux-doctor-agent, linux-doctor-desktop`
  - `Replaces: linux-doctor-agent, linux-doctor-desktop`
  - `Provides: linux-doctor-agent, linux-doctor-desktop`
- **`rules`**: Install all agent and desktop files into `debian/linux-doctor/...`, with docs in `debian/linux-doctor/usr/share/doc/linux-doctor/{copyright,README.md}`.
- **`changelog`**: Prepend `linux-doctor (0.1.0-3) unstable; urgency=medium` documenting consolidation into a single package while preserving separate binaries and `ADR-002`.
- **`postinst` / `prerm` / `postrm`**: Unchanged (reload systemd and D-Bus config, stop service on remove, never start/enable daemon on install, never delete user SQLite state).

### 2. Packaging Script (`scripts/build-deb-packages.sh`)
- Build one artifact: `${OUT_DIR}/linux-doctor_${VERSION}_${DEB_ARCH}.deb`.
- Stage both binaries (`usr/libexec/linux-doctor/privileged-agent` `0755`, `usr/bin/linux-doctor-desktop` `0755`) and all assets (`systemd`, `dbus`, `polkit`, `rules/{catalog,schemas}`, `qml/`, `playbooks/{catalog,schemas}`, `trusted-keys.json` `0644`, `.desktop` `0644`, `.svg` `0644`, `usr/share/doc/linux-doctor/{copyright,README.md}`) into `${STAGE_ROOT}/linux-doctor`.
- Update `resolve_shlibs_depends` to accept **multiple binary paths** (`"$@"`):
  - Inspect `readelf -d` `(NEEDED)` across every binary and fail fast on unexpected libraries; set `has_qt=1` if any binary links `libQt6*`.
  - When `dpkg-shlibdeps` is available on the matching architecture, invoke `dpkg-shlibdeps -O "$@"` once to emit deduplicated dependencies covering both binaries.
  - Retain fail-fast rejection when `has_qt -eq 1` and `dpkg-shlibdeps` fallback would be used.
- Replace the two-package `comm -12` overlap check with a single-package content verification checking all required paths and asserting `ld-playbook-signer` is absent.

### 3. CI & Release Workflows
- **`.github/workflows/ci.yml` (`qt-desktop-and-deb`)**: Update step name to single `.deb`, inspect `linux-doctor_0.1.0_amd64.deb`, and verify agent binary, desktop binary, systemd unit, D-Bus files, Polkit policy, rules, `.desktop`, `.svg`, playbook catalog sample, and `trusted-keys.json`.
- **`.github/workflows/release.yml`**:
  - Update `build_qt_deb` description from "split" to "single".
  - In `build-qt-deb`, verify `trusted-keys.json` and both binaries inside `dist/linux-doctor_${DEB_VERSION}_amd64.deb`.
  - In `publish-draft-release`, update release notes to show single-command install (`sudo apt install ./linux-doctor_${DEB_VER}_amd64.deb`) and note that `linux-doctor-desktop` and `privileged-agent` remain separate processes under `ADR-002` and that existing `v0.1.0` split installs are replaced automatically via `Conflicts`/`Replaces`/`Provides`.

### 4. Tests
- **`tests/integration/knowledge_and_packaging_tests.rs`**: Update packaging contract assertions for single `Package: linux-doctor`, `Conflicts`/`Replaces`/`Provides`, multi-binary `resolve_shlibs_depends`, required-path verification, and updated `ci.yml`/`release.yml` tokens.
- **`tests/vm/run_release_vm_tests.sh`**: Replace `AGENT_DEB_V*`/`DESKTOP_DEB_V*` overrides with `DEB_V1`/`DEB_V2`, verify single `linux-doctor` package across `R1`–`R6` (including `R1` inactive-on-install, `R4` upgrade, `R5` downgrade, `R6` remove/purge preserving user DB), and optionally support testing split-`v0.1.0` → single-`.deb` replacement when `LEGACY_SPLIT_AGENT_DEB` / `LEGACY_SPLIT_DESKTOP_DEB` are supplied.

### 5. Documentation
- **`README.md`**: Update Supported Platforms and Installation sections to single `linux-doctor_<version>_amd64.deb` while preserving the runtime process/privilege table.
- **`CHANGELOG.md` `[Unreleased]`**: Add concise entry noting consolidation into single `linux-doctor` `.deb` with `Conflicts`/`Replaces`/`Provides` and unchanged `ADR-002` runtime isolation.
- **`docs/adr/ADR-007-declarative-signed-playbooks.md`**: Update addendum line from `linux-doctor-desktop` to `linux-doctor` package.
- **`docs/adr/ADR-012-licensing-and-governance.md`**: Note single `.deb` packaging (`linux-doctor`) in item 2.

## Left to the Builder / Implementation Plan

- Exact shell variable names and formatting in `scripts/build-deb-packages.sh` and `tests/vm/run_release_vm_tests.sh`, matching existing `set -euo pipefail`, `LC_ALL=C`, `TZ=UTC`, and `umask 022` conventions.
- Note that `git` commits are not performed without explicit user authorization (`AGENTS.md`).
