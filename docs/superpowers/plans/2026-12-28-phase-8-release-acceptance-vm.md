# Phase 8 Completion Plan — Reproducible Release Bundles, `.deb` Packaging, and VM Release Acceptance

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task.

**Goal:** Complete the verifiable Phase 8 / TDD Task 9 deliverables on this host: extract reproducible release bundle & CycloneDX 1.5 SBOM generation into a testable script shared with `.github/workflows/release.yml`, add a real `dpkg-deb` packaging builder matching `packaging/distro/deb/`, verify split `.deb` install / offline startup / D-Bus activation / upgrade / rollback / uninstall / purge in a disposable Ubuntu 24.04 LTS QEMU/KVM VM (and re-run the Polkit VM suite after the `ed25519-dalek 3.0.0` bump), and synchronize canonical docs honestly.

**Architecture:** Three sequential, non-overlapping tasks:
1. Shared reproducible release bundle + SBOM script (`scripts/build-release-bundles.sh`) + `.deb` package builder (`scripts/build-deb-packages.sh`) + `.github/workflows/release.yml` delegation + `tests/integration/knowledge_and_packaging_tests.rs` updates.
2. Disposable QEMU/KVM VM release acceptance harness (`tests/vm/run_release_vm_tests.sh`) executing `R1`–`R6` against real `dpkg-deb`-built packages (`0.1.0` and `0.1.1`) plus re-running `tests/vm/run_polkit_vm_tests.sh` (`T1`–`T7`) for `ed25519-dalek 3.0.0`.
3. Mandatory documentation sync (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, `docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md`).

**Spec:** [Linux-Doctor-TDD.md](file:///run/media/akai/NFORCE/Linux-Doctor/Linux-Doctor-TDD.md) (`LD-TDD-001` §11 Phase 8, §12.1 Release layer, §12.3, §15)

## Global Constraints

- **No fake implementations / no silent network deps:** Keep `ld-knowledge`'s `OfflineTransport` fail-closed default and empty `ContentTrustStore` fail-closed behavior; do NOT add unapproved HTTP/TLS crates (`reqwest`/`rustls`/etc.) or stubbed TLS code. Document live TLS transport, release signing keys, native Qt 6/QML linking, offline Flatpak Cargo vendoring, and RPM/Arch native VM runs honestly as remaining pending items.
- **No arbitrary command execution or privilege widening:** Keep `packaging/systemd/linux-doctor-agent.service` `AF_UNIX`-only, `NoNewPrivileges=true`, `ProtectSystem=strict`, `MemoryMax=64M`, `TasksMax=16`. `linux-doctor-agent` is D-Bus activated on demand and must NOT be started/enabled as an always-on daemon on install.
- **No file conflicts between split packages:** `linux-doctor-agent` owns `/usr/share/linux-doctor/rules/`; `linux-doctor-desktop` embeds rules via `include_str!` and owns `/usr/bin/linux-doctor-desktop` and `/usr/share/linux-doctor/qml/`. Never put overlapping paths in both `.deb` packages.
- **User data preservation:** `dpkg -r` and `dpkg -P` must NEVER delete user diagnostic history under `~/.local/state/linux-doctor/`.
- **Reproducibility:** Use `SOURCE_DATE_EPOCH`, `tar --sort=name --mtime=@${SOURCE_DATE_EPOCH} --owner=0 --group=0 --numeric-owner`, `gzip -n`, sorted CycloneDX 1.5 JSON, and `sha256sum -c` verification.
- **Security hygiene in scripts:** `set -euo pipefail`, quote all shell variables, clean temp dirs on `EXIT`, zero hardcoded user-specific absolute paths (discover `qemu-img`, `dpkg-deb`, etc. from `PATH` with env overrides).
- **Mandatory docs rule (`AGENTS.md`):** Update `README.md`, `Linux-Doctor-PRD.md`, and `CHANGELOG.md` in the same branch with exact verified counts and honest limitations.

---

### Task 1: Shared Reproducible Release Bundle/SBOM Script & `.deb` Package Builder

**Files:**
- Create: `scripts/build-release-bundles.sh`
- Create: `scripts/build-deb-packages.sh`
- Modify: `.github/workflows/release.yml`
- Modify: `tests/integration/knowledge_and_packaging_tests.rs`

**Interfaces:**
- `scripts/build-release-bundles.sh`:
  - Env inputs: `TARGET` (default `rustc -vV` host triple), `VERSION` (default `0.1.0`), `SOURCE_DATE_EPOCH` (default `git log -1 --format=%ct`), `OUT_DIR` (default `dist`), `SKIP_BUILD` (optional `1` to reuse prebuilt `target/<TARGET>/release/{privileged-agent,linux-doctor-desktop}`).
  - Produces in `OUT_DIR`:
    - `linux-doctor-agent-${VERSION}-${TARGET}.tar.gz`
    - `linux-doctor-desktop-${VERSION}-${TARGET}.tar.gz`
    - `linux-doctor-agent-${VERSION}-${TARGET}.cdx.json`
    - `linux-doctor-desktop-${VERSION}-${TARGET}.cdx.json`
    - `SHA256SUMS-${TARGET}.txt` (verified via `sha256sum -c`).
  - Re-uses the exact deterministic `cargo metadata --format-version 1 --locked --filter-platform "$TARGET"` CycloneDX 1.5 generator currently inlined in `.github/workflows/release.yml` (preserving all tokens checked by tests).
- `scripts/build-deb-packages.sh`:
  - Env inputs: `TARGET` (optional; defaults to `target/release`), `VERSION` (default `0.1.0`), `DEB_ARCH` (default `dpkg-deb` / `uname -m` mapped `x86_64->amd64`, `aarch64->arm64`), `SOURCE_DATE_EPOCH` (default `git log -1 --format=%ct`), `OUT_DIR` (default `dist/deb`), `BIN_DIR` (optional override for prebuilt binaries).
  - Stages split `linux-doctor-agent` and `linux-doctor-desktop` trees matching `packaging/distro/deb/rules` and `packaging/distro/deb/control`, installs `DEBIAN/{control,postinst,prerm,postrm}` with executable modes `0755` on maintainer scripts, runs `dpkg-deb --root-owner-group --build` to produce:
    - `linux-doctor-agent_${VERSION}_${DEB_ARCH}.deb`
    - `linux-doctor-desktop_${VERSION}_${DEB_ARCH}.deb`
  - Verifies generated packages have zero overlapping file paths (`comm -12`).
- `.github/workflows/release.yml`:
  - Replace the two inline bundle + CycloneDX + SHA256SUMS shell blocks with calls to `./scripts/build-release-bundles.sh` (`SKIP_BUILD=1` since the workflow already runs `cargo build --release --locked --target "${{ matrix.target }}"` with `--remap-path-prefix`), keeping all existing permissions, pinned toolchain SHAs, `actions/attest-build-provenance@v2`, secret-gated GPG signing, and draft release logic intact.
- `tests/integration/knowledge_and_packaging_tests.rs`:
  - Update `distro_packaging_and_release_workflow_meet_security_and_honesty_requirements` to assert `scripts/build-release-bundles.sh` and `scripts/build-deb-packages.sh` exist, are checked by shell conventions, and keep every security/reproducibility assertion against both `release.yml` and the extracted scripts (removing checks for inline Python that moved cleanly into `scripts/build-release-bundles.sh` and asserting them in `scripts/build-release-bundles.sh` instead!).

**Verification:**
- `sh -n scripts/build-release-bundles.sh` and `bash -n scripts/build-release-bundles.sh scripts/build-deb-packages.sh` (or `bash -n` if `#!/usr/bin/env bash`).
- Run `cargo build --release --locked --package privileged-agent --package ld-desktop` (with reproducible `--remap-path-prefix` flags or default flags).
- Run `scripts/build-release-bundles.sh` TWICE with identical `SOURCE_DATE_EPOCH` and `SKIP_BUILD=1` into two temp dirs and assert `diff -r` / `sha256sum` match byte-for-byte for both `.tar.gz` and both `.cdx.json` files (plus `sha256sum -c`).
- Run `scripts/build-deb-packages.sh` and verify `dpkg-deb -I` and `dpkg-deb -c` for both `.deb` packages, plus zero path overlap.
- Run `cargo test -p ld-knowledge --test knowledge_and_packaging_tests` and `cargo clippy -p ld-knowledge --all-targets -- -D warnings`.

---

### Task 2: Disposable QEMU/KVM VM Release Acceptance Suite (`R1`–`R6`) & `ed25519-dalek 3.0.0` Polkit Re-Verification

**Files:**
- Create: `tests/vm/run_release_vm_tests.sh`

**Interfaces:**
- Reuses the exact Ubuntu 24.04 LTS minimal cloud image caching/verification, `mktemp` overlay disk, SSH keypair, and QEMU cleanup pattern from `tests/vm/run_polkit_vm_tests.sh`.
- Builds (or accepts via `AGENT_DEB_V1`, `DESKTOP_DEB_V1`, `AGENT_DEB_V2`, `DESKTOP_DEB_V2` env overrides):
  - `0.1.0` split `.deb` packages via `scripts/build-deb-packages.sh`
  - `0.1.1` upgrade-test split `.deb` packages via `scripts/build-deb-packages.sh` (`VERSION=0.1.1`, same verified binaries)
- Boots disposable Ubuntu 24.04 LTS VM and executes:
  - **R1 — Clean install:** `dpkg -i` both `0.1.0` `.deb`s; verify exit `0`, `dpkg -s` status `install ok installed` & version `0.1.0`, `linux-doctor-agent.service` loaded (`LoadState=loaded`) and **NOT active/enabled** on install (`ActiveState=inactive`), D-Bus config/service & Polkit XML present, binary modes `0755`.
  - **R2 — Unprivileged offline startup:** Run `sudo -u ldtest env HOME=/home/ldtest XDG_STATE_HOME=/home/ldtest/.local/state /usr/bin/linux-doctor-desktop --scan-once --scope vertical-slice --json` (and verify DB created at `/home/ldtest/.local/state/linux-doctor/linux-doctor.db` with file mode `0600` and dir mode `0700`, valid JSON output containing findings/coverage, and `--dump-snapshot` reads it back).
  - **R3 — On-demand D-Bus activation & sandbox hardening:** Call `org.linuxdoctor.Agent1.GetAgentInfo` via `busctl` (as `ldtest` or root, verifying protocol_version response) and verify systemd `RestrictAddressFamilies=AF_UNIX`, `ProtectSystem=strict`, `NoNewPrivileges=true`, zero TCP/UDP listeners in `/proc/<pid>/net/{tcp,tcp6,udp,udp6}`.
  - **R4 — Upgrade (`0.1.0` → `0.1.1`):** `dpkg -i` both `0.1.1` `.deb`s; verify installed version `0.1.1`, `ldtest`'s DB SHA-256 or scan record still present via `--dump-snapshot`, and `GetAgentInfo` succeeds after upgrade.
  - **R5 — Rollback / downgrade (`0.1.1` → `0.1.0`):** `dpkg -i --force-downgrade` both `0.1.0` `.deb`s; verify installed version `0.1.0`, `ldtest`'s prior scan record still present via `--dump-snapshot`, and `GetAgentInfo` succeeds.
  - **R6 — Uninstall & purge (`dpkg -r` then `dpkg -P`):** Verify `linux-doctor-agent.service` stopped & unit file removed, binaries/D-Bus/Polkit files removed, AND `/home/ldtest/.local/state/linux-doctor/linux-doctor.db` **still exists** and matches pre-uninstall SHA-256 (proving `postrm` preserves user data).
- Also executes `./tests/vm/run_polkit_vm_tests.sh` (`T1`–`T7`) after building debug `privileged-agent` and `polkit_vm_client` to confirm `ed25519-dalek 3.0.0` passes the full live Polkit + Ed25519 + backup/restore + crash-recovery VM suite!

**Verification:**
- `bash -n tests/vm/run_release_vm_tests.sh`
- Run `./tests/vm/run_release_vm_tests.sh` end-to-end → all `R1`–`R6` PASS.
- Run `./tests/vm/run_polkit_vm_tests.sh` end-to-end → all `T1`–`T7` + systemd hardening PASS.

---

### Task 3: Canonical Documentation & Release Acceptance Sync

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `CHANGELOG.md`
- Modify: `docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md`

**Interfaces:**
- Sync verified test counts everywhere in `README.md` (fixing the stale `163/163` lines).
- Document `scripts/build-release-bundles.sh`, `scripts/build-deb-packages.sh`, and `tests/vm/run_release_vm_tests.sh` (`R1`–`R6` verified results).
- Record `ed25519-dalek 3.0.0` Polkit VM re-verification (`T1`–`T7` + hardening PASS) in `Linux-Doctor-PRD.md`, `README.md`, and `CHANGELOG.md`.
- Update `docs/superpowers/plans/2026-12-28-linux-doctor-tdd-plan.md` Task 9 Step 4 with exact verified `.deb` VM evidence and clearly separated remaining external items (native Qt 6/QML linking & `cxx-qt` bridge pinning, live TLS HTTP client crate approval, offline Flatpak Cargo vendoring, real release GPG signing keys, and native RPM/Arch VM runs).

**Verification:**
- `cargo fmt --all -- --check`
- `cargo clippy --workspace --all-targets -- -D warnings`
- `cargo test --workspace --all-targets`
- Verify no stale `163/163` or inaccurate "not re-run after this dependency bump" wording remains.
