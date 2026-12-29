# Release Playbook Signing & Trust-Store Workflow Design

- **Date:** 2026-12-29
- **Status:** Draft (pending builder check & user approval)
- **Scope:** Ubuntu/Debian `x86_64` v1.0 (`systemd`, APT/dpkg, `.deb` packaging)
- **Related ADR:** [ADR-007](../../adr/ADR-007-declarative-signed-playbooks.md)

## Intent & Why

Packaged `linux-doctor-desktop` builds currently ship unsigned YAML playbooks in `/usr/share/linux-doctor/playbooks/catalog/` and no `/usr/share/linux-doctor/trusted-keys.json`. Because `ld-app-service` fails closed on empty trust stores and unsigned playbooks (`ErrorCode::PlaybookInvalid`), real end-to-end repairs cannot run in packaged Ubuntu/Debian installs outside temporary CLI override testing (`--trusted-keys`).

This design establishes an offline Ed25519 signing workflow, flat-list key rotation and sticky revocation, `.deb` packaging of the public trust store, and CI/release verification — with **zero private keys in git or GitHub Actions**, **zero new external crates**, and **zero signing code in runtime binaries**.

## Goals, Non-Goals, and Anti-Goals

### Goals
- Maintainers generate Ed25519 signing keys offline, sign `playbooks/catalog/*.yaml` locally, rotate keys with overlapping validity windows, and revoke compromised or retired keys cleanly.
- Signed YAML playbooks (inline `signature:` blocks) and public `playbooks/trusted-keys.json` are committed in git so local builds, CI, reproducible `SOURCE_DATE_EPOCH` `.deb`s, and compile-time `include_str!` recommendations all see identical verified artifacts.
- `linux-doctor-desktop` `.deb` packages install `playbooks/trusted-keys.json` to `/usr/share/linux-doctor/trusted-keys.json` (`0644`, `root:root`) as the single packaged trust root.
- `ci.yml` and `release.yml` validate trust-store schema and verify every signed playbook against `playbooks/trusted-keys.json`; tagged releases fail closed if any catalog playbook is unsigned or fails verification.
- Document an actionable maintainer runbook covering initial key generation, signing, rotation, revocation, and emergency recovery.

### Non-Goals
- Two-tier offline root + delegated catalog signing manifests (deferred; flat list covers v1.0).
- Remote playbook signing or fetching keys over HTTPS (`OfflineTransport` remains default; `ld-knowledge::ContentTrustStore` is a separate envelope schema and is unchanged).
- Encrypting private keys inside the repo or storing signing keys in GitHub Actions secrets.
- Running `ld-playbook-signer` inside `privileged-agent`, `linux-doctor-desktop`, or end-user machines.
- Packaging `/usr/share/linux-doctor/revoked-keys.json` (setting `"revoked": true` in packaged `trusted-keys.json` already enforces sticky revocation across all sources on `.deb` upgrade; `/etc/linux-doctor/revoked-keys.json` remains available for local admins).
- Non-Debian/Ubuntu packaging (`.rpm`, `PKGBUILD`), `arm64` Qt `.deb` builds, or `High`-risk GUI recovery guidance UI.

### Anti-Goals (failure even if it technically works)
- Committing, logging, or staging any private key bytes, seed material, or development signing key into git, CI artifacts, or `.deb` packages.
- Silently accepting unsigned playbooks in a tagged release `.deb`.
- Duplicating canonical JSON serialization outside `ld-playbooks` (risking silent signature drift).
- Shipping signing or RNG code inside `linux-doctor-desktop` or `privileged-agent`.

## Constraints (Existing Codebase Contracts)

- `crates/ld-playbooks/src/lib.rs`:
  - `Ed25519SignatureVerifier` verifies `algorithm == "ed25519"`, 64-char lowercase hex `public_key_hex`, 128-char lowercase hex `signature_hex`, using `VerifyingKey::verify_strict`.
  - `canonical_playbook_payload(&playbook)` serializes `Playbook` with `signature = None` via `serde_json::to_vec` (deterministic key ordering).
  - `PlaybookSignature { key_id, algorithm, signature_hex, signed_at }` lives inline in each YAML playbook under `signature:`.
  - `TrustedKey` uses `{ key_id, algorithm, public_key_hex, revoked, expires_at }` (UTC Unix ms; no `not_before` field).
  - `ed25519-dalek` is already pinned in workspace `Cargo.toml` (`version = "3", default-features = false, features = ["alloc", "zeroize"]`), and exposes `SigningKey` + `Signer` without adding crates.
- `crates/ld-app-service/src/trust.rs`:
  - `EMBEDDED_TRUSTED_KEYS` remains `&[]` (empty).
  - `SYSTEM_TRUSTED_KEYS_PATH` = `/usr/share/linux-doctor/trusted-keys.json` (root-owned, not group/world-writable, `O_NOFOLLOW`, `O_NONBLOCK`, regular file, `<= 64 KiB`).
  - `ETC_TRUSTED_KEYS_PATH` = `/etc/linux-doctor/trusted-keys.json` and `ETC_REVOKED_KEYS_PATH` = `/etc/linux-doctor/revoked-keys.json` keep their existing semantics.
  - Conflicting `algorithm` or `public_key_hex` for the same `key_id` fails closed for the entire trust store. Revocation is sticky across all sources.
- `crates/ld-app-service/src/recommendations.rs` embeds `playbooks/catalog/*.yaml` at compile time via `include_str!` and switches between `UNSIGNED_PLAYBOOK_EXECUTION_STATUS` and `SIGNED_PLAYBOOK_EXECUTION_STATUS` based on `playbook.signature.is_some()`.
- `Cargo.toml` workspace lints: `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::all = "warn"`, `clippy::pedantic = "warn"`.
- Zero new external dependencies required.
- Note on AI execution boundary: An AI agent must **not** generate and commit a production maintainer signing key. Implementation tests use ephemeral temp keys; `playbooks/trusted-keys.json` ships initially as `[]` until the maintainer generates the real offline key and signs the catalog locally.

## Approaches Considered

1. **Approach A — Dedicated offline workspace crate (`tools/ld-playbook-signer`) + `playbooks/trusted-keys.json` (chosen)**
   - Adds a maintainer-only binary crate `tools/ld-playbook-signer` to workspace `members` (never installed into `.deb`s or release tarballs).
   - Reuses `ld_playbooks::Playbook`, `canonical_playbook_payload`, `Ed25519SignatureVerifier`, `TrustStore`, and `TrustedKey` directly — zero canonicalization drift.
   - Runtime crates remain strictly verify-only; zero extra dependencies.
   - *Trade-off:* One small additional Cargo workspace member (`~350–450` lines + tests).

2. **Approach B — Feature-gated binary inside `crates/ld-playbooks` (`--features signer`)**
   - Avoids a new workspace member by placing the CLI behind `required-features = ["signer"]`.
   - *Trade-off:* Mixes maintainer key generation/signing into the runtime verification library and depends on feature flags staying un-unified.

3. **Approach C — External Python/OpenSSL script**
   - Calls `openssl pkeyutl` and re-serializes playbooks in Python.
   - *Trade-off:* High drift risk reproducing `serde_yaml_ng` parsing and `serde_json` canonicalization outside Rust; brittle DER/raw conversion.

## Decided Design

### 1. User-Decided Parameters
- **Storage model:** Signed YAML playbooks (inline `signature:`) and public `playbooks/trusted-keys.json` are committed in git; private keys stay strictly offline and out of git/CI.
- **Key lifecycle:** Flat key list with overlapping rotation windows (`expires_at` typically 1–2 years; `revoked: true` for compromise or retirement).
- **Trust source:** `/usr/share/linux-doctor/trusted-keys.json` is the single packaged trust source; `EMBEDDED_TRUSTED_KEYS` remains `&[]`.
- **Architecture:** Approach A (`tools/ld-playbook-signer` + `playbooks/trusted-keys.json`).

### 2. Calls Made in This Design (please check while reading)
- **Revocation delivery:** Revoke compromised/retired release keys by setting `"revoked": true` in `playbooks/trusted-keys.json` (sticky across all sources on `.deb` upgrade). Do not add `/usr/share/linux-doctor/revoked-keys.json`; keep `/etc/linux-doctor/revoked-keys.json` for local admins.
- **Private key format & storage:** Raw 32-byte Ed25519 seed encoded as 64 lowercase hex characters (trailing newline trimmed on read), written with `O_CREAT | O_EXCL` and mode `0600` on Unix (refusing to overwrite existing files, refusing symlinks/non-regular files, refusing group/world-accessible modes `mode & 0o077 != 0` when reading, and wrapping raw bytes in `SigningKey` which zeroizes on drop under `zeroize`). Recommend maintainers store the file on encrypted removable media or a password-manager-backed path outside the repo; `.gitignore` already ignores `*.key` and `*.pem`. No passphrase encryption code is added in v1.0 (zero new crypto deps; maintainers rely on disk/vault encryption).
- **Trust-store schema & path:** `playbooks/trusted-keys.json` uses the exact JSON array schema already parsed by `crates/ld-app-service/src/trust.rs`:
  ```json
  [
    {
      "key_id": "release-2027-01",
      "algorithm": "ed25519",
      "public_key_hex": "<64 lowercase hex chars>",
      "revoked": false,
      "expires_at": 1829865600000
    }
  ]
  ```
  Committed initially as `[]` so the repo passes checks cleanly until the maintainer performs the initial offline key generation and signing.
- **Canonical YAML re-serialization safety:** When `sign` updates a playbook YAML file, it parses the file strictly via `Playbook::from_yaml`, verifies no disallowed fields or invalid IDs, checks `review_status == ReviewStatus::Verified` and `deprecation.is_none()`, computes the Ed25519 signature over `canonical_playbook_payload(&playbook)`, attaches `signature`, writes to a temp file in the same directory and atomically renames (`0644`), and re-verifies the written file with `Ed25519SignatureVerifier` before exiting `0`. (Formatting note: `serde_yaml_ng::to_string` normalizes YAML formatting/comments; maintainers are told to inspect `git diff playbooks/catalog/` after signing. Keeping comments would require fragile text splicing — not worth the drift risk.)
- **Timestamp handling:** `sign` defaults `signed_at` to current UTC Unix ms (`SystemTime::now()`), with optional `--signed-at <unix_ms>` for deterministic tests/re-signing. `keygen` accepts `--expires-in-days <1..=1825>` (default `365`) or `--expires-at <unix_ms>`.
- **Key ID validation:** `key_id` must match `[a-z0-9._-]+` (non-empty, trimmed, no `..`, max 128 bytes) — stricter than `trust.rs`'s non-empty check and consistent with playbook IDs.

### 3. `tools/ld-playbook-signer` CLI Contract

Workspace member `tools/ld-playbook-signer` (`name = "ld-playbook-signer"`, binary `ld-playbook-signer`, `unsafe_code = "forbid"`). Dependencies: `ed25519-dalek`, `ld-domain`, `ld-playbooks`, `serde`, `serde_json`, `serde_yaml_ng` (all already in workspace `Cargo.toml`).

Subcommands (simple hand-rolled `std::env::args` parser matching `apps/desktop/src/main.rs` — no `clap` dependency added):

1. `ld-playbook-signer keygen --key-id <id> --private-key-out <path> --trusted-keys <path> [--expires-in-days <days> | --expires-at <unix_ms>]`
   - Reads 32 random bytes from `/dev/urandom` (fails on short read / error).
   - Rejects `--private-key-out` if it already exists (`create_new(true)`, mode `0600`) or if it resolves inside the repo root check? (Actually simpler: refuse overwrite, refuse symlink, force `0600`, print a warning to `stderr` if the parent directory is inside a git working tree — do not hardcode paths.)
   - Rejects duplicate `key_id` in `--trusted-keys`.
   - Creates/updates `--trusted-keys` atomically (preserving existing entries, sorted by `key_id`) with `revoked: false`.
   - Prints only the `key_id`, public key hex, `expires_at`, and written paths to `stdout` — never private key material.

2. `ld-playbook-signer sign --key-id <id> --private-key <path> --trusted-keys <path> --playbook <path>... [--signed-at <unix_ms>]`
   - Validates private key file is a regular file, not a symlink, `mode & 0o077 == 0`, exact 64 lowercase hex chars (after trimming optional trailing newline).
   - Validates `key_id` exists in `--trusted-keys`, matches derived public key hex, is not `revoked`, and is not expired at `signed_at`.
   - Signs each YAML playbook via `canonical_playbook_payload`, writes atomically, and immediately re-verifies against `--trusted-keys` using `Ed25519SignatureVerifier`.
   - Also refuses to sign if `review_status != verified` or `deprecation` is set.

3. `ld-playbook-signer revoke --key-id <id> --trusted-keys <path>`
   - Finds `key_id` in `--trusted-keys` (error if missing), sets `revoked: true` (idempotent if already `true`), writes atomically (`0644`).

4. `ld-playbook-signer verify --catalog <dir> --trusted-keys <path> [--require-signed] [--now <unix_ms>]`
   - Validates `--trusted-keys` strictly (regular file, `<= 64 KiB`, valid JSON array, lowercase 64-hex `public_key_hex`, `algorithm == "ed25519"`, unique `key_id`, trimmed non-empty `key_id`).
   - Scans `<dir>` for regular non-symlink `.yaml` files (rejects symlinks, duplicate playbook IDs, malformed YAML, oversized files `> 128 KiB`).
   - If a playbook has `signature:`: verifies it strictly with `Ed25519SignatureVerifier` against the trust store at `now` (rejects invalid, unknown, mismatched, revoked, or expired signatures).
   - If a playbook has no `signature:`:
     - With `--require-signed`: fails non-zero listing the unsigned playbook IDs.
     - Without `--require-signed`: prints a summary line noting unsigned count and exits `0`.
   - Note: Does not require host OS platform match (unlike `validate_playbook`), because CI/maintainers verify playbooks across all target distros (`ubuntu`, `debian`, etc.). Still checks `review_status`, `deprecation`, signature, and `Playbook` schema.

### 4. Packaging & Verification Wiring

- **`playbooks/trusted-keys.json`**:
  - Single committed public trust store (initially `[]`).
  - Staged into `linux-doctor-desktop` at `/usr/share/linux-doctor/trusted-keys.json` (`0644`, `root:root`) in both:
    - `scripts/build-deb-packages.sh` (fails if `playbooks/trusted-keys.json` is missing; respects existing zero-overlap check between `linux-doctor-agent` and `linux-doctor-desktop`).
    - `packaging/distro/deb/rules` (`install -Dm0644 playbooks/trusted-keys.json debian/linux-doctor-desktop/usr/share/linux-doctor/trusted-keys.json`).
  - Also supports `REQUIRE_SIGNED_PLAYBOOKS=1` in `scripts/build-deb-packages.sh`? Keep the check explicit in CI/release workflows via `cargo run --locked -p ld-playbook-signer -- verify ...` so `scripts/build-deb-packages.sh` stays focused on staging without invoking Cargo.
- **`tests/vm/run_release_vm_tests.sh`**:
  - `R1_CHECK`: assert `/usr/share/linux-doctor/trusted-keys.json` exists, is a regular file, mode `644`, owned by `root:root`.
  - `R6_CHECK`: assert `/usr/share/linux-doctor/trusted-keys.json` is removed on purge/uninstall.
- **`.github/workflows/ci.yml`**:
  - In `qt-desktop-and-deb` (and/or `lint-and-test`):
    - Assert `/usr/share/linux-doctor/trusted-keys.json` is present inside `linux-doctor-desktop_0.1.0_amd64.deb` in the `dpkg-deb -c` check.
    - Run `cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json` (verifies trust-store validity and any signed playbooks strictly, without blocking PRs while `playbooks/trusted-keys.json` is `[]`).
- **`.github/workflows/release.yml`**:
  - In `build-qt-deb`:
    - On tag builds (`startsWith(github.ref, 'refs/tags/v')`), run `cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json --require-signed` **before** packaging `.deb`s so an unsigned catalog or empty `trusted-keys.json` fails the release build loudly.
    - On manual `workflow_dispatch` with `allow_unsigned=true`, run without `--require-signed` (matching the existing GPG signing override pattern).
    - Also assert `/usr/share/linux-doctor/trusted-keys.json` is present inside the built `linux-doctor-desktop_*.deb`.
- **`.gitignore`**: Confirm `*.key` and `*.pem` remain ignored (already present). No need to modify unless adding anything else.
- **`tests/integration/knowledge_and_packaging_tests.rs`**:
  - Extend `distro_packaging_and_release_workflow_meet_security_and_honesty_requirements` to assert:
    - `scripts/build-deb-packages.sh` and `packaging/distro/deb/rules` both stage `playbooks/trusted-keys.json` to `/usr/share/linux-doctor/trusted-keys.json` (`0644`) and do NOT stage `ld-playbook-signer`.
    - `ci.yml` runs `ld-playbook-signer -- verify` and checks `/usr/share/linux-doctor/trusted-keys.json` in `dpkg-deb -c`.
    - `release.yml` enforces `--require-signed` on tag releases.
- **Maintainer runbook & ADR update**:
  - Add concise `docs/playbook-signing.md` runbook covering:
    1. One-time offline key generation (`keygen`) + backup guidance.
    2. Signing initial/updated playbooks (`sign`), reviewing `git diff`, verifying (`verify --require-signed`), and committing only public files.
    3. Overlapping key rotation procedure (add new key → re-sign catalog → release → revoke/retire old key).
    4. Emergency key compromise revocation (`revoke` → re-sign with replacement key → patch `.deb` release, plus `/etc/linux-doctor/revoked-keys.json` immediate local mitigation).
    5. Verification check confirming no private key entered git.
  - Update `docs/adr/ADR-007-declarative-signed-playbooks.md` with a short addendum recording the v1.0 flat-list packaged `/usr/share/linux-doctor/trusted-keys.json` decision (leaving `EMBEDDED_TRUSTED_KEYS` empty).
  - Add 1 bullet in `CHANGELOG.md` `[Unreleased]`.

### 5. Edge Cases & Security Checks
- `keygen` must never print private key hex to stdout/stderr or leave partial `0644` key files on failure.
- `sign` must reject a private key file whose permissions allow group/other access (`mode & 0o077 != 0`), or whose derived public key does not match the `key_id` entry in `--trusted-keys`.
- `sign` must fail closed if `--trusted-keys` has duplicate `key_id`s, malformed JSON, wrong algorithm, or expired/revoked target key.
- `ld-playbook-signer` must never follow symlinks when reading private keys, trust files, or catalog YAMLs (`O_NOFOLLOW`).
- `verify --require-signed` must reject empty `trusted-keys.json` if any playbook exists, expired keys at `now`, revoked keys, tampered YAML fields, and unknown `key_id`s.
- Runtime `ld-app-service` check: ensure `trust.rs` accepts the exact `trusted-keys.json` written by `ld-playbook-signer` (covered by an integration test exercising `keygen` → `sign` → `ld_app_service` trust loading & verification, or direct `ld_playbooks::Ed25519SignatureVerifier` + `trust.rs` schema test).
- Existing `recommendations.rs` compatibility: check existing tests in `crates/ld-app-service/src/recommendations.rs` when playbooks transition from unsigned to signed — make sure tests stay green with both `[]`/unsigned today and signed playbooks later.

### 6. What's Left to the Builder
- Exact file/module decomposition inside `tools/ld-playbook-signer/src/`.
- Exact error formatting strings (must never include private key material or raw file contents).
- Whether atomic writes use a helper in `tools/ld-playbook-signer` writing to a PID+counter sibling temp file and calling `rename`.
- Test helper structure for `tools/ld-playbook-signer/tests/` (ephemeral temp dirs and keys cleaned up on exit).
- Confirming `O_NOFOLLOW` constants match `x86_64` (`0o400_000`) and `aarch64` (`0o100_000`) Linux (matching `crates/ld-app-service/src/trust.rs`).
