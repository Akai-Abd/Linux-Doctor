# Single `linux-doctor` `.deb` Packaging Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Consolidate the split `linux-doctor-agent` and `linux-doctor-desktop` Debian packages into one `linux-doctor_<version>_<arch>.deb` with `Conflicts`/`Replaces`/`Provides` upgrade metadata while preserving the two separate binaries and `ADR-002` runtime privilege separation.

**Architecture:** Replace the two binary stanzas in `packaging/distro/deb/control` with one `Package: linux-doctor` stanza, stage both binaries and all supporting files into a single tree in `packaging/distro/deb/rules` and `scripts/build-deb-packages.sh`, and resolve combined `shlibs:Depends` across both binaries in one `dpkg-shlibdeps` pass. Update CI/release workflows, packaging contract tests, the QEMU release VM harness, and proportional docs (`README.md`, `CHANGELOG.md`, `ADR-007`, `ADR-012`).

**Tech Stack:** Debian packaging (`dpkg-deb`, `dpkg-shlibdeps`, `debhelper`), Bash, Python 3, GitHub Actions YAML, Rust integration tests (`cargo test`).

**Spec:** `docs/superpowers/specs/2026-12-29-single-deb-packaging-design.md`

## Global Constraints

- Target distributions: Ubuntu and Debian only (`x86_64`, `systemd`, APT/dpkg, `.deb` packaging).
- Preserve `ADR-002`: `/usr/bin/linux-doctor-desktop` remains unprivileged; `/usr/libexec/linux-doctor/privileged-agent` remains on-demand via D-Bus/systemd (`org.linuxdoctor.Agent1`) with Polkit authorization.
- Keep `postinst`/`prerm`/`postrm` behavior unchanged: `linux-doctor-agent.service` stays `loaded`/`inactive`/`disabled` on install; never delete user SQLite state.
- Do not modify `scripts/build-release-bundles.sh`, `release.yml` `build-artifacts`, `packaging/distro/rpm/`, `packaging/distro/arch/`, `packaging/distro/flatpak/`, `ADR-002`, or untracked `dist/`.
- Never package `tools/ld-playbook-signer`; `/usr/share/linux-doctor/trusted-keys.json` must stay mode `0644` owned by `root:root`.
- Keep refusing non-`dpkg-shlibdeps` fallback when any binary links `libQt6*`.
- Canonical checks: `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --test knowledge_and_packaging_tests`, `bash -n` on edited shell scripts, YAML validation on edited workflows.
- Per `AGENTS.md`, do not run `git commit` or `git push` without explicit user authorization.

## Review Focus

1. **Non-`dpkg-shlibdeps` fallback with Qt-linked binary (`DEB_ARCH=arm64` on amd64 host):** `scripts/build-deb-packages.sh` must still exit non-zero when any passed binary links `libQt6*` and host arch != `DEB_ARCH`. (Test in Task 2.)
2. **Multi-binary `resolve_shlibs_depends` omitting deps or allowing unexpected libraries:** Passing both `privileged-agent` and `linux-doctor-desktop` must validate `NEEDED` entries on both binaries, fail fast on unexpected libs in either binary, and deduplicate merged `shlibs:Depends`. (Test in Task 2 & Task 4.)
3. **Upgrade replacement of `v0.1.0` split packages (`linux-doctor-agent` + `linux-doctor-desktop`):** `DEBIAN/control` must carry `Conflicts`, `Replaces`, and `Provides` for both old package names so APT/dpkg removes them cleanly without leaving empty packages or touching user DB state. (Test in Task 1 & Task 4.)
4. **Accidental staging of `ld-playbook-signer` or missing agent/desktop/policy files:** Single-package content check in `scripts/build-deb-packages.sh` and `ci.yml` must fail if any required path is missing or `ld-playbook-signer` is present. (Test in Task 2 & Task 3.)
5. **Agent activation invariant after install:** `linux-doctor-agent.service` must remain `loaded`, `inactive`, and `disabled` after clean install of `linux-doctor`. (Test in Task 4 VM harness.)

---

### File Structure

- Modify: `packaging/distro/deb/control` — single `Package: linux-doctor` stanza with merged `Depends`/`Recommends` and `Conflicts`/`Replaces`/`Provides`.
- Modify: `packaging/distro/deb/rules` — install both binaries and assets into `debian/linux-doctor/...`.
- Modify: `packaging/distro/deb/changelog` — prepend `linux-doctor (0.1.0-3)` entry.
- Modify: `scripts/build-deb-packages.sh` — single `linux-doctor_${VERSION}_${DEB_ARCH}.deb` output, multi-binary `resolve_shlibs_depends`, single-package content check.
- Modify: `.github/workflows/ci.yml` — inspect `linux-doctor_0.1.0_amd64.deb` and assert all required agent + desktop paths.
- Modify: `.github/workflows/release.yml` — update `build_qt_deb` description, verify both binaries + `trusted-keys.json` in `linux-doctor_${DEB_VERSION}_amd64.deb`, update draft release notes.
- Modify: `tests/integration/knowledge_and_packaging_tests.rs` — update packaging contract assertions for single `.deb`.
- Modify: `tests/vm/run_release_vm_tests.sh` — update `R1`–`R6` to build/install/verify `linux-doctor_<ver>_<arch>.deb` (plus optional `LEGACY_SPLIT_AGENT_DEB` + `LEGACY_SPLIT_DESKTOP_DEB` upgrade-from-split check).
- Modify: `README.md`, `CHANGELOG.md`, `docs/adr/ADR-007-declarative-signed-playbooks.md`, `docs/adr/ADR-012-licensing-and-governance.md` — proportional doc updates per `AGENTS.md`.

---

### Task 1: Update Debian control metadata, rules, and changelog

**Files:**
- Modify: `packaging/distro/deb/control`
- Modify: `packaging/distro/deb/rules`
- Modify: `packaging/distro/deb/changelog`
- Verify untouched: `packaging/distro/deb/postinst`, `packaging/distro/deb/prerm`, `packaging/distro/deb/postrm`

**Interfaces:**
- Produces: Single binary stanza `Package: linux-doctor` in `packaging/distro/deb/control` consumed by `scripts/build-deb-packages.sh` (`write_deb_control "linux-doctor" ...`).

- [ ] **Step 1: Replace split stanzas in `packaging/distro/deb/control` with `Package: linux-doctor`**

Keep the `Source: linux-doctor` header unchanged. Replace both `Package: linux-doctor-agent` and `Package: linux-doctor-desktop` stanzas with:

```debcontrol
Package: linux-doctor
Architecture: amd64 arm64
Depends: ${shlibs:Depends}, ${misc:Depends}, dbus, polkitd | policykit-1, qml6-module-qtquick, qml6-module-qtquick-controls, qml6-module-qtquick-layouts
Recommends: qt6-qpa-plugins, qt6-wayland
Conflicts: linux-doctor-agent, linux-doctor-desktop
Replaces: linux-doctor-agent, linux-doctor-desktop
Provides: linux-doctor-agent, linux-doctor-desktop
Description: Linux Doctor diagnostics client and privileged D-Bus agent
 Evidence-led Linux diagnostics and guided repair for Ubuntu and Debian.
 Packages the unprivileged Qt 6/QML desktop client and CLI
 (linux-doctor-desktop, freedesktop desktop entry, icon, playbooks, and
 public trust store) alongside the separate on-demand root D-Bus agent
 (privileged-agent / org.linuxdoctor.Agent1, systemd unit, Polkit
 policies, and diagnostic rules) in a single .deb while preserving the
 ADR-002 privilege boundary.
```

- [ ] **Step 2: Update `packaging/distro/deb/rules` `override_dh_auto_install`**

Install every file into `debian/linux-doctor/...`:
- `usr/libexec/linux-doctor/privileged-agent` (`0755`)
- `usr/lib/systemd/system/linux-doctor-agent.service` (`0644`)
- `usr/share/dbus-1/system.d/org.linuxdoctor.Agent1.conf` (`0644`)
- `usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service` (`0644`)
- `usr/share/polkit-1/actions/org.linuxdoctor.agent.policy` (`0644`)
- `usr/share/linux-doctor/rules/{catalog,schemas}`
- `usr/bin/linux-doctor-desktop` (`0755`)
- `usr/share/linux-doctor/qml/`
- `usr/share/linux-doctor/playbooks/{catalog,schemas}`
- `usr/share/linux-doctor/trusted-keys.json` (`0644`)
- `usr/share/applications/org.linuxdoctor.Desktop.desktop` (`0644`)
- `usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg` (`0644`)
- `usr/share/doc/linux-doctor/copyright` (`0644`, from `LICENSE`)
- `usr/share/doc/linux-doctor/README.md` (`0644`, from `README.md`)

- [ ] **Step 3: Prepend `0.1.0-3` entry to `packaging/distro/deb/changelog`**

Preserve `0.1.0-2` and `0.1.0-1` verbatim below the new entry. Document consolidation into single package `linux-doctor` with `Conflicts`/`Replaces`/`Provides` for `linux-doctor-agent` and `linux-doctor-desktop`, noting the two binaries and `ADR-002` boundary remain separate.

- [ ] **Step 4: Confirm `postinst`, `prerm`, `postrm` are untouched and valid**

Run: `sh -n packaging/distro/deb/postinst packaging/distro/deb/prerm packaging/distro/deb/postrm`
Expected: Exit `0`, no output.

---

### Task 2: Update `scripts/build-deb-packages.sh` for single `.deb` output

**Files:**
- Modify: `scripts/build-deb-packages.sh`

**Interfaces:**
- Consumes: `Package: linux-doctor` stanza in `packaging/distro/deb/control`, `BIN_DIR/{privileged-agent,linux-doctor-desktop}`.
- Produces: `${OUT_DIR}/linux-doctor_${VERSION}_${DEB_ARCH}.deb` with `Conflicts`, `Replaces`, `Provides` emitted into `DEBIAN/control` and multi-binary `shlibs:Depends`.

- [ ] **Step 1: Update `resolve_shlibs_depends` to accept multiple binary paths (`"$@"`)**

- Reject empty argument list cleanly.
- Loop `for binary_path in "$@"` to run `readelf -d "${binary_path}"`, collect `(NEEDED)` entries, fail fast on any unexpected shared library (retaining the exact allowlist: `libc6`, `libgcc-s1`, `libqt6core6t64`, `libqt6gui6`, `libqt6qml6`, `libstdc++6`), and set `has_qt=1` if any binary links `libQt6*`.
- Native `dpkg-shlibdeps` path: invoke `dpkg-shlibdeps -O "$@"` once inside `${STAGE_ROOT}/shlibdeps` so Debian emits a single deduplicated `shlibs:Depends` covering both binaries.
- Fallback path: still fail with exit `1` if `has_qt -eq 1`; otherwise inspect `readelf -V` across all binaries in `"$@"` and take the highest `GLIBC_*` and `GCC_*` symbol version per library.

- [ ] **Step 2: Preserve `Conflicts`, `Replaces`, and `Provides` in `write_deb_control`**

- Change signature to `write_deb_control <package_name> <pkg_dir> <binary_path>...` and pass `"$@"` to `resolve_shlibs_depends`.
- In the embedded Python control renderer, emit optional `Conflicts`, `Replaces`, and `Provides` fields right after `Recommends` (when present in `pkg_map`).

- [ ] **Step 3: Stage into a single `${STAGE_ROOT}/linux-doctor` tree and build one `.deb`**

- Install all agent and desktop files matching Task 1 Step 2 (verifying `playbooks/trusted-keys.json` exists and never copying `ld-playbook-signer`).
- Copy `postinst`, `prerm`, and `postrm` into `${PKG_STAGE}/DEBIAN/` with mode `0755`.
- Build `PKG_DEB="${OUT_DIR}/linux-doctor_${VERSION}_${DEB_ARCH}.deb"` with `"${DPKG_DEB}" --root-owner-group --build "${PKG_STAGE}" "${PKG_DEB}"`.
- Replace the `comm -12` overlap check with a single-package content check using `"${DPKG_DEB}" --contents "${PKG_DEB}"` that verifies all required paths exist:
  - `./usr/libexec/linux-doctor/privileged-agent`
  - `./usr/bin/linux-doctor-desktop`
  - `./usr/lib/systemd/system/linux-doctor-agent.service`
  - `./usr/share/dbus-1/system.d/org.linuxdoctor.Agent1.conf`
  - `./usr/share/dbus-1/system-services/org.linuxdoctor.Agent1.service`
  - `./usr/share/polkit-1/actions/org.linuxdoctor.agent.policy`
  - `./usr/share/linux-doctor/qml/Main.qml`
  - `./usr/share/linux-doctor/trusted-keys.json`
  - `./usr/share/applications/org.linuxdoctor.Desktop.desktop`
  - `./usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg`
  and fails if any entry matches `ld-playbook-signer`.

- [ ] **Step 4: Syntax check the script**

Run: `bash -n scripts/build-deb-packages.sh`
Expected: Exit `0`, no output.

- [ ] **Step 5: Verify cross-arch Qt fallback refusal still fails closed (if release binaries exist locally)**

If `target/release/{privileged-agent,linux-doctor-desktop}` exist (with Qt linked), run: `DEB_ARCH=arm64 OUT_DIR="$(mktemp -d)" ./scripts/build-deb-packages.sh`
Expected: Exit `1` with `Refusing non-dpkg-shlibdeps fallback for Qt-linked binary`. (Note honestly if local Qt release binaries are absent.)

---

### Task 3: Update CI and Release workflows

**Files:**
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/release.yml`

**Interfaces:**
- Consumes: `${OUT_DIR}/linux-doctor_${VERSION}_amd64.deb` from `scripts/build-deb-packages.sh`.

- [ ] **Step 1: Update `qt-desktop-and-deb` in `.github/workflows/ci.yml`**

- Rename step `Build split .deb packages` → `Build single .deb package`.
- Rename inspection step `Inspect built .deb packages` → `Inspect built .deb package`.
- Check `PKG_DEB="${DEB_DIR}/linux-doctor_0.1.0_amd64.deb"` for:
  - `/usr/libexec/linux-doctor/privileged-agent`
  - `/usr/bin/linux-doctor-desktop`
  - `/usr/lib/systemd/system/linux-doctor-agent.service`
  - `/usr/share/polkit-1/actions/org.linuxdoctor.agent.policy`
  - `/usr/share/applications/org.linuxdoctor.Desktop.desktop`
  - `/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg`
  - `/usr/share/linux-doctor/playbooks/catalog/audio.restart_pipewire_user_service.yaml`
  - `/usr/share/linux-doctor/trusted-keys.json`
- Assert `ld-playbook-signer` does not appear in `PKG_PATHS`.

- [ ] **Step 2: Update `build_qt_deb`, `build-qt-deb`, and `publish-draft-release` in `.github/workflows/release.yml`**

- Update `workflow_dispatch.inputs.build_qt_deb.description` to `"Build Ubuntu 24.04 amd64 Qt 6 single .deb package"`.
- Rename step `Package Ubuntu 24.04 amd64 Qt 6 split .deb packages` → `Package Ubuntu 24.04 amd64 Qt 6 .deb package`.
- Update verification step to inspect `dist/linux-doctor_${DEB_VERSION}_amd64.deb` for `/usr/share/linux-doctor/trusted-keys.json`, `/usr/bin/linux-doctor-desktop`, and `/usr/libexec/linux-doctor/privileged-agent`.
- Update `publish-draft-release` release notes to show:
  - Single package `linux-doctor_${DEB_VER}_amd64.deb`
  - Single install command `sudo apt install ./linux-doctor_${DEB_VER}_amd64.deb`
  - Clear note that `linux-doctor-desktop` (unprivileged UI/CLI) and `privileged-agent` (on-demand root D-Bus/Polkit helper) remain separate binaries per `ADR-002`, and that previous `v0.1.0` split packages are replaced automatically via `Conflicts`/`Replaces`/`Provides`.
  - Leave portable headless split tarball text unchanged.

- [ ] **Step 3: Validate both YAML files parse cleanly**

Run: `python3 -c 'import yaml; [yaml.safe_load(open(p)) for p in (".github/workflows/ci.yml", ".github/workflows/release.yml")]; print("YAML OK")'`
Expected: `YAML OK` (exit `0`).

---

### Task 4: Update packaging contract tests and release VM test harness

**Files:**
- Modify: `tests/integration/knowledge_and_packaging_tests.rs`
- Modify: `tests/vm/run_release_vm_tests.sh`

**Interfaces:**
- Consumes: Updated `packaging/distro/deb/{control,rules,changelog}`, `scripts/build-deb-packages.sh`, `.github/workflows/{ci,release}.yml`.

- [ ] **Step 1: Update `knowledge_and_packaging_tests.rs` packaging assertions**

Replace split-`.deb` assertions (lines ~1070–1400) with single-`.deb` assertions:
- `deb_control` contains `Package: linux-doctor`, `Conflicts: linux-doctor-agent, linux-doctor-desktop`, `Replaces: linux-doctor-agent, linux-doctor-desktop`, `Provides: linux-doctor-agent, linux-doctor-desktop`, `dbus`, `polkitd | policykit-1`, `qml6-module-qtquick`, `qml6-module-qtquick-controls`, `qml6-module-qtquick-layouts`, `qt6-base-dev`, `qt6-declarative-dev`, and does NOT contain `Package: linux-doctor-agent`, `Package: linux-doctor-desktop`, or `Recommends: linux-doctor-agent`.
- `deb_rules` stages both binaries and `trusted-keys.json` into `debian/linux-doctor/...` and never references `ld-playbook-signer` or `debian/linux-doctor-agent` / `debian/linux-doctor-desktop`.
- `deb_script` contains `linux-doctor_${VERSION}_${DEB_ARCH}.deb`, `resolve_shlibs_depends`, `dpkg-shlibdeps -O`, `readelf -d`, `(NEEDED)`, `Unexpected NEEDED shared library`, `libQt6Core.so.6`, `libQt6Gui.so.6`, `libQt6Qml.so.6`, `libstdc++.so.6`, `Conflicts`, `Replaces`, `Provides`, `org.linuxdoctor.Desktop.desktop`, `org.linuxdoctor.Desktop.svg`, `playbooks/trusted-keys.json`, `/usr/share/linux-doctor/trusted-keys.json`, and checks `ld-playbook-signer` absence; does NOT contain `comm -12`, `linux-doctor-agent_${VERSION}_${DEB_ARCH}.deb`, `linux-doctor-desktop_${VERSION}_${DEB_ARCH}.deb`, or hardcoded `libc6` deps.
- `ci.yml` `qt-desktop-and-deb` checks `linux-doctor_0.1.0_amd64.deb`, `/usr/libexec/linux-doctor/privileged-agent`, `/usr/bin/linux-doctor-desktop`, `/usr/share/polkit-1/actions/org.linuxdoctor.agent.policy`, `.desktop`, `.svg`, and `trusted-keys.json`.
- `release.yml` `build-qt-deb` checks `linux-doctor_${DEB_VERSION}_amd64.deb` and keeps `--require-signed` / `ALLOW_UNSIGNED` assertions intact.
- Leave RPM/Arch/Flatpak/bundle assertions untouched.

- [ ] **Step 2: Run the updated packaging contract test**

Run: `cargo test --test knowledge_and_packaging_tests`
Expected: All tests PASS.

- [ ] **Step 3: Update `tests/vm/run_release_vm_tests.sh` for single `.deb`**

- Replace `AGENT_DEB_V1`/`DESKTOP_DEB_V1`/`AGENT_DEB_V2`/`DESKTOP_DEB_V2` overrides with `DEB_V1`/`DEB_V2` (single `.deb` path per version), validating `Package: linux-doctor` and distinct versions.
- Update `BUILD_IN_VM=1` verification loop to check `linux-doctor_${VER_V1}_${DEB_ARCH}.deb` and `linux-doctor_${VER_V2}_${DEB_ARCH}.deb` and print `dpkg-deb -f` control metadata (verifying `Conflicts`/`Replaces`/`Provides`).
- In `R1_CHECK`: install single `$DEB_V1`, verify `dpkg-query -W` for `linux-doctor`, assert `linux-doctor-agent.service` is `loaded`/`inactive`/`disabled`, keep all file mode & `ldd` checks.
- In `verify_db_and_agent` (`R4` upgrade, `R5` downgrade): install single `$DEB_V2` / `$DEB_V1`, check `dpkg-query -W` for `linux-doctor`, keep DB SHA-256 and `GetAgentInfo` checks.
- In `R6_CHECK`: run `sudo dpkg -r linux-doctor` and `sudo dpkg -P linux-doctor`, keeping all absent-path and DB-preservation checks.
- Add optional `LEGACY_SPLIT_AGENT_DEB` + `LEGACY_SPLIT_DESKTOP_DEB` (validated as a pair) to run a split→single upgrade check before `R1` or as `R1b` when supplied: install legacy split pair, install `$DEB_V1`, confirm both `linux-doctor-agent` and `linux-doctor-desktop` are no longer `install ok installed` while `linux-doctor` is installed and `linux-doctor-agent.service` stays `inactive`/`disabled`.

- [ ] **Step 4: Syntax check the VM test script**

Run: `bash -n tests/vm/run_release_vm_tests.sh`
Expected: Exit `0`, no output.

---

### Task 5: Update proportional documentation & run final verification

**Files:**
- Modify: `README.md`
- Modify: `CHANGELOG.md`
- Modify: `docs/adr/ADR-007-declarative-signed-playbooks.md`
- Modify: `docs/adr/ADR-012-licensing-and-governance.md`

- [ ] **Step 1: Update `README.md` Supported Platforms and Installation sections**

- Change `split .deb packaging` → `single .deb packaging` in the Supported Platforms table.
- Update Installation to show single download `linux-doctor_<version>_amd64.deb` and single command `sudo apt install ./linux-doctor_<version>_amd64.deb`, retaining the table explaining the two separate runtime processes (`linux-doctor-desktop` unprivileged vs `privileged-agent` on-demand root via D-Bus/Polkit) and noting automatic replacement of `v0.1.0` split packages.

- [ ] **Step 2: Add concise bullet to `CHANGELOG.md` `[Unreleased]`**

Under `### Changed`, note consolidation of `linux-doctor-agent` and `linux-doctor-desktop` into a single `linux-doctor` `.deb` (`0.1.0-3` in `packaging/distro/deb/changelog`) with `Conflicts`/`Replaces`/`Provides`, preserving separate binaries and `ADR-002` runtime isolation, and note which checks were run vs deferred (e.g., live VM/CI run if not executed locally).

- [ ] **Step 3: Update `ADR-007` and `ADR-012` wording**

- `docs/adr/ADR-007-declarative-signed-playbooks.md` line 20: change `staged into linux-doctor-desktop at` → `staged into the linux-doctor .deb package at`.
- `docs/adr/ADR-012-licensing-and-governance.md` line 10: clarify `single .deb packaging (linux-doctor)`.

- [ ] **Step 4: Run verification checks**

Run:
```bash
cargo fmt --all -- --check && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test --test knowledge_and_packaging_tests && \
bash -n scripts/build-deb-packages.sh tests/vm/run_release_vm_tests.sh && \
sh -n packaging/distro/deb/postinst packaging/distro/deb/prerm packaging/distro/deb/postrm && \
python3 -c 'import yaml; [yaml.safe_load(open(p)) for p in (".github/workflows/ci.yml", ".github/workflows/release.yml")]; print("YAML OK")' && \
git status --short --branch
```
Expected: All commands exit `0`; only the planned files (plus pre-existing untracked `dist/` and spec/plan docs) appear in `git status`. Report honestly any unrun checks (e.g., `BUILD_IN_VM=1 ./tests/vm/run_release_vm_tests.sh`, `dpkg-buildpackage`, GitHub Actions runner execution).
