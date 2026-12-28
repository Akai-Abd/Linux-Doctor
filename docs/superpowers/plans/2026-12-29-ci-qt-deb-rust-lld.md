# CI & Release Qt 6 `.deb` and `rust-lld` Guard Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` to implement this plan task-by-task.

**Goal:** Ensure automated Ubuntu 24.04 CI and release builds using `--features ld-desktop/qt` explicitly preserve `-C link-arg=-fuse-ld=lld` (avoiding the `RUSTFLAGS` override / `ld.gold` regression), add an Ubuntu 24.04 Qt 6 `.deb` check job to `.github/workflows/ci.yml` and an optional `build-qt-deb` job to `.github/workflows/release.yml`, and remove stale pending-Qt wording from `release.yml`.

**Architecture:** Keep existing headless `lint-and-test` and portable tarball `build-artifacts` jobs intact and Qt-free (preserving default workspace builds and cross-distro tarballs). Add dedicated `ubuntu-24.04` Qt 6 jobs pinned to `dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31` (`1.95.0`) that explicitly include `-C link-arg=-fuse-ld=lld` in `RUSTFLAGS` on `x86_64-unknown-linux-gnu`. Scope `-C link-arg=-fuse-ld=lld` in `scripts/build-release-bundles.sh` and `release.yml` strictly to `x86_64-unknown-linux-gnu` so `aarch64-unknown-linux-gnu` behavior is unchanged.

**Tech Stack:** GitHub Actions YAML, Bash, Rust `1.95.0`, Qt 6 (`qt6-base-dev`, `qt6-declarative-dev`), `dpkg-deb`, Python 3 (`yaml` validation).

**Global Constraints:**
- Preserve all existing contract assertions in `tests/integration/knowledge_and_packaging_tests.rs` (including exact tokens on `release.yml` and `scripts/build-release-bundles.sh`, no `curl | sh`, no `--passphrase "`, no `dtolnay/rust-toolchain@master` in `release.yml` or any new job).
- Scope `-C link-arg=-fuse-ld=lld` strictly to `x86_64-unknown-linux-gnu` (matching `.cargo/config.toml`).
- Do NOT change default portable tarballs (`build-artifacts` / `build-release-bundles.sh`) to require Qt; keep `build-qt-deb` optional on `workflow_dispatch` (`build_qt_deb`, default `true`) and automatic on `v*.*.*` tags.
- Keep `permissions: contents: read` by default (least privilege; only grant `id-token: write` / `attestations: write` on the release attestation job).
- Do NOT push or merge to `main` automatically.
- Update canonical docs (`README.md`, `Linux-Doctor-PRD.md`, `CHANGELOG.md`, `Linux-Doctor-TDD.md`) proportionally in the same branch with honest verification notes (workflows validated locally for YAML/syntax/contracts; not yet executed on GitHub-hosted runners).
- No real credentials, tokens, usernames, or private host paths.

## Tasks

### Task 1: Wire `-C link-arg=-fuse-ld=lld`, Ubuntu 24.04 Qt `.deb` CI/release jobs, and contract tests

**Files:**
- Modify: `scripts/build-release-bundles.sh`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `tests/integration/knowledge_and_packaging_tests.rs`

**Requirements:**
- `scripts/build-release-bundles.sh`:
  - When `SKIP_BUILD != "1"`, set `LINK_RUSTFLAGS=" -C link-arg=-fuse-ld=lld"` only when `TARGET == "x86_64-unknown-linux-gnu"` (empty otherwise), and include `${LINK_RUSTFLAGS}` in `RUSTFLAGS`.
- `.github/workflows/ci.yml`:
  - Leave `format`, `lint-and-test`, and `security-audit` untouched.
  - Add job `qt-desktop-and-deb` (`name: Qt 6 Desktop & .deb (ubuntu-24.04)`):
    - `runs-on: ubuntu-24.04`
    - `permissions: contents: read`
    - `env: RUSTFLAGS: "-D warnings -C link-arg=-fuse-ld=lld"`
    - Steps:
      - `actions/checkout@v4`
      - `dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31` with `toolchain: 1.95.0`, `components: clippy`
      - `Swatinem/rust-cache@v2` with `key: qt-ubuntu-24.04`
      - Install Ubuntu 24.04 build deps: `sudo apt-get update -qq && sudo DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends build-essential pkg-config libdbus-1-dev qt6-base-dev qt6-declarative-dev dpkg-dev binutils`
      - `cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings`
      - `cargo test --locked -p ld-desktop --features qt`
      - `cargo build --release --locked --package privileged-agent --package ld-desktop --features ld-desktop/qt`
      - `VERSION="0.1.0" OUT_DIR="${RUNNER_TEMP}/deb-check" ./scripts/build-deb-packages.sh`
      - Inspect both produced `.deb`s with `dpkg-deb -I` and `dpkg-deb -c` (and verify `/usr/share/applications/org.linuxdoctor.Desktop.desktop` and `/usr/share/icons/hicolor/scalable/apps/org.linuxdoctor.Desktop.svg` exist in the desktop `.deb` contents).
      - Upload `deb-ubuntu-24.04-amd64` artifact from `${RUNNER_TEMP}/deb-check/*.deb` (`retention-days: 7`, `if-no-files-found: error`).
- `.github/workflows/release.yml`:
  - Add `workflow_dispatch.inputs.build_qt_deb` (`description: "Build Ubuntu 24.04 amd64 Qt 6 split .deb packages"`, `type: boolean`, `required: false`, `default: true`).
  - In `build-artifacts`, preserve `-C link-arg=-fuse-ld=lld` in `RUSTFLAGS` when `matrix.target == 'x86_64-unknown-linux-gnu'`.
  - Add job `build-qt-deb` (`name: Build Qt 6 .deb (ubuntu-24.04, amd64)`):
    - `if: startsWith(github.ref, 'refs/tags/v') || inputs.build_qt_deb`
    - `runs-on: ubuntu-24.04`
    - `permissions:` `contents: read`, `id-token: write`, `attestations: write`
    - Steps:
      - `actions/checkout@v4`
      - `dtolnay/rust-toolchain@d915a31d3cb64096b97269d1c7dd6373c82e7d31` with `toolchain: 1.95.0`, `targets: x86_64-unknown-linux-gnu`
      - `Swatinem/rust-cache@v2` with `key: release-qt-deb-ubuntu-24.04`
      - Install Ubuntu 24.04 build deps (`build-essential pkg-config libdbus-1-dev qt6-base-dev qt6-declarative-dev dpkg-dev binutils`)
      - Compute `SOURCE_DATE_EPOCH` (`git log -1 --format=%ct`)
      - Derive Debian-safe `VERSION` from `github.ref_name` (strip leading `v`, fallback `0.1.0`) — wait: ensure `build-deb-packages.sh`'s `require_safe_token` accepts it!
      - Build with `RUSTFLAGS="-D warnings -C link-arg=-fuse-ld=lld --remap-path-prefix=${GITHUB_WORKSPACE}=/build --remap-path-prefix=${CARGO_HOME:-$HOME/.cargo}=/cargo" cargo build --release --locked --target x86_64-unknown-linux-gnu --package privileged-agent --package ld-desktop --features ld-desktop/qt`
      - Package with `VERSION="${DEB_VERSION}" TARGET=x86_64-unknown-linux-gnu DEB_ARCH=amd64 OUT_DIR=dist ./scripts/build-deb-packages.sh`
      - Generate `dist/SHA256SUMS-deb-ubuntu24.04-amd64.txt` and verify with `sha256sum -c`
      - Attest provenance with `actions/attest-build-provenance@v2` on `dist/*.deb`
      - GPG detached sign `dist/*.deb` and `dist/SHA256SUMS-deb-ubuntu24.04-amd64.txt` (exact same `GPG_PRIVATE_KEY` / `GPG_PASSPHRASE` / `allow_unsigned` pattern as `build-artifacts`, using `--passphrase-fd 0` and temp `GNUPGHOME`)
      - Upload `release-deb-ubuntu24.04-amd64` artifact from `dist/*` (`if-no-files-found: error`)
  - In `publish-draft-release`:
    - `needs: [build-artifacts, build-qt-deb]`
    - Update `--notes` to remove `"Note: native Qt 6/QML linking and cxx-qt bridge pinning remain pending Qt 6 development headers."` and accurately describe both portable headless split release tarballs and Ubuntu 24.04 `amd64` Qt 6 split `.deb` packages.
- `tests/integration/knowledge_and_packaging_tests.rs`:
  - Assert new contract tokens across `ci.yml`, `release.yml`, and `scripts/build-release-bundles.sh` (including `-C link-arg=-fuse-ld=lld`, `qt-desktop-and-deb`, `build-qt-deb`, `ubuntu-24.04`, `build_qt_deb`, `--features ld-desktop/qt`, `./scripts/build-deb-packages.sh`, and absence of `pending Qt 6 development headers` in `release.yml`).

**Verification:**
- `bash -n scripts/build-release-bundles.sh`
- Parse `.github/workflows/ci.yml` and `.github/workflows/release.yml` with Python `yaml.safe_load` (and run `actionlint` if installed)
- `cargo test --test knowledge_and_packaging_tests`
- Commit Task 1 on `feat/ci-qt-deb-rust-lld`.

### Task 2: Update canonical documentation

**Files:**
- Modify: `README.md`
- Modify: `Linux-Doctor-PRD.md`
- Modify: `CHANGELOG.md`
- Modify: `Linux-Doctor-TDD.md`

**Requirements:**
- Proportional edits documenting:
  - `qt-desktop-and-deb` job in `.github/workflows/ci.yml` (`ubuntu-24.04`, `RUSTFLAGS="-D warnings -C link-arg=-fuse-ld=lld"`).
  - Optional `build-qt-deb` job (`workflow_dispatch` input `build_qt_deb`, default `true`; automatic on `v*.*.*` tags) and `x86_64-unknown-linux-gnu` `-C link-arg=-fuse-ld=lld` guard in `.github/workflows/release.yml` and `scripts/build-release-bundles.sh`, plus removal of stale pending-Qt release notes.
  - Refresh the previously pending full host `cargo test --workspace` note to verified (`406/406` across `76` targets on `main` at `44d3566` with `.cargo/config.toml`).
  - Explicitly note that the updated GitHub Actions workflows were validated locally for YAML syntax and contract assertions, not yet executed on GitHub-hosted runners.
- Verify no private host paths, credentials, usernames, or stale `pending Qt 6` claims remain in updated lines.
- Commit Task 2 on `feat/ci-qt-deb-rust-lld`.
