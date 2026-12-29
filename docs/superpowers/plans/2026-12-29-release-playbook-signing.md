# Release Playbook Signing & Trust-Store Workflow Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use `superpowers:subagent-driven-development` or `superpowers:executing-plans` to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add an offline maintainer-only Ed25519 playbook signing CLI (`tools/ld-playbook-signer`), packaged public trust store (`playbooks/trusted-keys.json`), CI/release verification gates, `.deb` staging, and maintainer runbook so packaged Ubuntu/Debian `.deb` installs can verify signed playbooks without `--trusted-keys` overrides.

**Architecture:** `tools/ld-playbook-signer` is a new workspace member that reuses `ld_playbooks::{Playbook, canonical_playbook_payload, Ed25519SignatureVerifier, TrustStore, TrustedKey}` directly so canonicalization never drifts. It is never built into or installed inside `.deb` packages or release tarballs. `playbooks/trusted-keys.json` ships initially as `[]` (no AI-generated production key) and is staged to `/usr/share/linux-doctor/trusted-keys.json` (`0644`, `root:root`) in `linux-doctor-desktop`, verified non-strictly on PR CI and strictly (`--require-signed`) on tagged release builds.

**Tech Stack:** Rust (`edition = "2024"`, `rust-version = "1.89"`, toolchain `1.95.0` in CI), `ed25519-dalek` (`3.0.0`, `alloc` + `zeroize`), `serde`, `serde_json`, `serde_yaml_ng`, Bash/dpkg-deb packaging, GitHub Actions YAML.

**Spec:** [docs/superpowers/specs/2026-12-29-release-playbook-signing-design.md](../specs/2026-12-29-release-playbook-signing-design.md)

## Global Constraints

- Target platform: Ubuntu and Debian `x86_64`, `systemd`, APT/dpkg, `.deb` packaging only.
- Zero new external crates added to `Cargo.toml` or `Cargo.lock` (reuse workspace dependencies only).
- Workspace lints apply: `unsafe_code = "forbid"`, `missing_docs = "warn"`, `clippy::all = "warn"`, `clippy::pedantic = "warn"`.
- Zero signing or RNG code in `linux-doctor-desktop`, `privileged-agent`, or any runtime crate under `crates/`.
- `EMBEDDED_TRUSTED_KEYS` in `crates/ld-app-service/src/trust.rs` stays `&[]`.
- Do NOT package `/usr/share/linux-doctor/revoked-keys.json`; revocation is delivered by setting `"revoked": true` in `playbooks/trusted-keys.json`.
- Do NOT commit, log, print, or stage any private key bytes, seed material, or dev signing keys in git, stdout/stderr, CI artifacts, or `.deb`s.
- AI execution boundary: tests use ephemeral temp keys only; `playbooks/trusted-keys.json` ships initially as `[]` and `playbooks/catalog/*.yaml` remain unsigned until the maintainer signs them locally offline.
- Do NOT add `REQUIRE_SIGNED_PLAYBOOKS=1` to `scripts/build-deb-packages.sh`; invoke `cargo run --locked -p ld-playbook-signer -- verify ...` explicitly in CI/release workflows.
- `ld-domain` runtime dependencies remain strictly `serde`, `serde_json`, `uuid`.
- `O_NOFOLLOW` constants must match `crates/ld-app-service/src/trust.rs`: `0o400_000` on Linux `x86_64`, `0o100_000` on Linux `aarch64`; `O_NONBLOCK` is `0o4000` on both.

## Review Focus

1. **Tampered or mismatched-key-id signed playbook:** Editing any signed field or claiming a different `key_id` with the same bytes must fail `verify` non-zero without echoing raw file contents. (Pinned in Task 2.)
2. **Unsafe private key permissions or non-verified/deprecated playbook during `sign`:** `sign` must fail before modifying the target YAML when the private key has `mode & 0o077 != 0`, is a symlink, or when `review_status != verified` / `deprecation.is_some()`. (Pinned in Task 2.)
3. **Refusing overwrite on `keygen`:** Passing an existing file path or symlink (including dangling symlink) to `--private-key-out` must fail without truncating/replacing the target or leaking key hex. (Pinned in Task 1 & Task 2.)
4. **Empty, expired, or all-revoked trust store under `verify --require-signed`:** Running `verify --require-signed` against `[]` (or keys expired/revoked at `--now`) must fail closed non-zero. (Pinned in Task 2.)
5. **Idempotent `revoke`, unknown-key `revoke`, and mismatched derived public key on `sign`:** Revoking an already-revoked key succeeds unchanged; revoking an unknown key fails without modifying the file; signing with a seed whose derived public key differs from `--trusted-keys` fails closed. (Pinned in Task 1 & Task 2.)

---

## File Map

- Create: `playbooks/trusted-keys.json` — initial empty public trust store `[]`.
- Modify: `Cargo.toml` — add `"tools/ld-playbook-signer"` to `[workspace].members`.
- Create: `tools/ld-playbook-signer/Cargo.toml` — binary + library crate manifest using workspace deps and lints (`ld-app-service` in `[dev-dependencies]` only).
- Create: `tools/ld-playbook-signer/src/io.rs` — safe `O_NOFOLLOW | O_NONBLOCK` reads, `0600` `create_new` private-key write, atomic sibling-temp write + rename, git-worktree detection helper, hex encode/decode helpers.
- Create: `tools/ld-playbook-signer/src/trust_file.rs` — `TrustedKeyEntry` schema matching `ld-app-service`, `validate_key_id`, `load_trust_file`, `save_trust_file`, `revoke_key_in_file`.
- Create: `tools/ld-playbook-signer/src/lib.rs` — `keygen`, `sign`, `revoke`, `verify` core operations and result/summary structs.
- Create: `tools/ld-playbook-signer/src/cli.rs` — hand-rolled `std::env::args` parser matching `apps/desktop/src/main.rs`.
- Create: `tools/ld-playbook-signer/src/main.rs` — thin binary entrypoint printing clean errors to `stderr` and returning `ExitCode`.
- Create: `tools/ld-playbook-signer/tests/signer_workflow_tests.rs` — end-to-end tests covering all CLI commands, error paths, security invariants, and `ld_app_service` compatibility.
- Modify: `crates/ld-app-service/src/recommendations.rs` — make catalog recommendation test assert dynamically against `pb.is_signed` so future catalog signing keeps tests green.
- Modify: `scripts/build-deb-packages.sh` — stage `playbooks/trusted-keys.json` (`0644`) into `linux-doctor-desktop`, failing if missing.
- Modify: `packaging/distro/deb/rules` — install `playbooks/trusted-keys.json` (`0644`) into `debian/linux-doctor-desktop/usr/share/linux-doctor/trusted-keys.json`.
- Modify: `tests/vm/run_release_vm_tests.sh` — assert `/usr/share/linux-doctor/trusted-keys.json` (`644`, `0:0`) in `R1_CHECK` and absence in `R6_CHECK`.
- Modify: `.github/workflows/ci.yml` — run non-strict `ld-playbook-signer -- verify` and assert `/usr/share/linux-doctor/trusted-keys.json` inside `linux-doctor-desktop_0.1.0_amd64.deb` in `qt-desktop-and-deb`.
- Modify: `.github/workflows/release.yml` — run `ld-playbook-signer -- verify` before packaging in `build-qt-deb` (`--require-signed` unless `workflow_dispatch` with `allow_unsigned=true`) and assert `/usr/share/linux-doctor/trusted-keys.json` inside the built `.deb`.
- Modify: `tests/integration/knowledge_and_packaging_tests.rs` — extend `distro_packaging_and_release_workflow_meet_security_and_honesty_requirements` for trust-store staging, non-packaging of `ld-playbook-signer`, CI verify, and release `--require-signed`.
- Create: `docs/playbook-signing.md` — concise maintainer runbook (keygen, sign, rotation, emergency revocation, git hygiene check).
- Modify: `docs/adr/ADR-007-declarative-signed-playbooks.md` — short addendum recording v1.0 flat-list packaged `/usr/share/linux-doctor/trusted-keys.json` decision (`EMBEDDED_TRUSTED_KEYS` stays `&[]`).
- Modify: `CHANGELOG.md` — single concise `[Unreleased]` bullet summarizing shipped changes and honest pending maintainer signing step.

---

### Task 1: Workspace Scaffold, `playbooks/trusted-keys.json`, Safe I/O, and Trust-Store Helpers

**Files:**
- Create: `playbooks/trusted-keys.json`
- Modify: `Cargo.toml`
- Create: `tools/ld-playbook-signer/Cargo.toml`
- Create: `tools/ld-playbook-signer/src/io.rs`
- Create: `tools/ld-playbook-signer/src/trust_file.rs`
- Create: `tools/ld-playbook-signer/src/lib.rs` (module declarations only for this task)
- Create: `tools/ld-playbook-signer/src/main.rs` (placeholder returning `ExitCode::SUCCESS` until Task 2)

**Interfaces:**
- Consumes: `ld_domain::UnixMillis`, `ld_playbooks::TrustedKey`, `serde`, `serde_json`.
- Produces:
  - `io::MAX_TRUST_FILE_BYTES: u64 = 64 * 1024`
  - `io::MAX_PLAYBOOK_FILE_BYTES: u64 = 128 * 1024`
  - `io::read_regular_nofollow(path: &Path, max_bytes: u64) -> Result<String, String>`
  - `io::read_private_key_hex(path: &Path) -> Result<[u8; 32], String>` (checks regular file, `O_NOFOLLOW | O_NONBLOCK`, `mode & 0o077 == 0`, exact 64 lowercase hex chars after trimming optional trailing `\n`/`\r\n`)
  - `io::write_private_key_new(path: &Path, seed: &[u8; 32]) -> Result<(), String>` (`create_new(true)`, mode `0o600`, `O_NOFOLLOW`, newline-terminated lowercase hex; never overwrites existing files or symlinks)
  - `io::write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String>` (writes to sibling temp file `.tmp-<pid>-<counter>` with `create_new(true)` + mode, `sync_all`, then `fs::rename`; removes temp file on error)
  - `io::is_inside_git_worktree(path: &Path) -> bool` (walks parent directories checking `.git` existence — no subprocesses or hardcoded paths)
  - `io::encode_hex_lower(bytes: &[u8]) -> String`
  - `io::decode_hex_exact<const N: usize>(hex: &str) -> Option<[u8; N]>`
  - `trust_file::TrustedKeyEntry { pub key_id: String, pub algorithm: String, pub public_key_hex: String, pub revoked: bool, pub expires_at: UnixMillis }` (`#[serde(deny_unknown_fields)]`, `Serialize`, `Deserialize`, `Debug`, `Clone`, `PartialEq`, `Eq`)
  - `trust_file::validate_key_id(key_id: &str) -> Result<(), String>` (trimmed, non-empty, max 128 bytes, no `..`, bytes in `[a-z0-9._-]`)
  - `trust_file::load_trust_file(path: &Path) -> Result<Vec<TrustedKeyEntry>, String>` (validates regular file `<= 64 KiB`, valid JSON array, `validate_key_id`, `algorithm == "ed25519"`, 64 lowercase hex `public_key_hex`, unique `key_id`)
  - `trust_file::save_trust_file(path: &Path, entries: &[TrustedKeyEntry]) -> Result<(), String>` (sorts by `key_id`, pretty-prints JSON with trailing newline, writes atomically with mode `0o644`)
  - `trust_file::to_playbooks_trust_store(entries: &[TrustedKeyEntry]) -> ld_playbooks::TrustStore`

- [ ] **Step 1: Add `playbooks/trusted-keys.json`, update `Cargo.toml`, and create `tools/ld-playbook-signer/Cargo.toml`**

  - `playbooks/trusted-keys.json`: exact contents `[]\n`.
  - `Cargo.toml`: add `"tools/ld-playbook-signer"` to `[workspace].members`.
  - `tools/ld-playbook-signer/Cargo.toml`:
    - `[package]` `name = "ld-playbook-signer"`, workspace `version`, `edition`, `rust-version`, `license`, `repository`, `authors`, `description = "Offline maintainer CLI for Ed25519 signing and verifying Linux Doctor playbooks."`.
    - `[dependencies]`: `ed25519-dalek.workspace = true`, `ld-domain.workspace = true`, `ld-playbooks.workspace = true`, `serde.workspace = true`, `serde_json.workspace = true`, `serde_yaml_ng.workspace = true`.
    - `[dev-dependencies]`: `ld-app-service.workspace = true`.
    - `[lints] workspace = true`.

- [ ] **Step 2: Write failing unit tests in `tools/ld-playbook-signer/src/io.rs` and `tools/ld-playbook-signer/src/trust_file.rs`**

  Cover:
  - `io::tests::private_key_write_creates_0600_refuses_overwrite_and_symlinks`: writes seed to new file, verifies mode `0o600`, round-trips via `read_private_key_hex`; asserts second write fails without altering contents; asserts writing over a symlink and dangling symlink both fail; asserts `mode 0o644` and `mode 0o640` fail `read_private_key_hex`; asserts uppercase hex or wrong length fails without echoing file contents.
  - `io::tests::read_regular_nofollow_rejects_symlink_and_oversized`: rejects symlink and `max_bytes + 1` regular file.
  - `io::tests::write_atomic_sets_mode_and_preserves_target_on_error`: verifies atomic write sets `0o644` and leaves target content unchanged on failure.
  - `io::tests::is_inside_git_worktree_detects_dot_git_ancestor`: returns `true` for temp dir containing `.git`, `false` for plain temp dir outside git.
  - `trust_file::tests::validate_key_id_accepts_safe_ids_and_rejects_invalid`: accepts `"release-2027-01"`, `"k_1.a"`; rejects `""`, `" padded"`, `"UPPER"`, `"a..b"`, `"a/b"`, 129-byte string.
  - `trust_file::tests::load_trust_file_validates_schema_duplicates_and_hex`: rejects malformed JSON, unknown field, non-`ed25519` algorithm, uppercase/short `public_key_hex`, duplicate `key_id`; accepts `[]` and valid sorted entries; `save_trust_file` sorts by `key_id` with mode `0o644`.

- [ ] **Step 3: Run tests to verify failure**

  Run: `cargo test --locked -p ld-playbook-signer`
  Expected: FAIL (modules/functions not implemented yet).

- [ ] **Step 4: Implement `io.rs`, `trust_file.rs`, minimal `lib.rs`, and stub `main.rs`**

  - Implement the exact `Interfaces` above using `std::fs::OpenOptions` + `OpenOptionsExt::custom_flags(O_NOFOLLOW | O_NONBLOCK)` and `OpenOptionsExt::mode(0o600)`.
  - Ensure all error strings are static/safe and never interpolate private key bytes, hex, or raw file contents.
  - `read_private_key_hex` strips at most one trailing `\n` (or `\r\n`) before calling `decode_hex_exact::<32>`.
  - `write_private_key_new` explicitly rejects existing symlinks/files via `create_new(true)` (`O_EXCL | O_CREAT | O_NOFOLLOW`), writes hex + `\n`, syncs, and removes the newly created path only if writing/syncing failed.
  - In `lib.rs`, add crate-level doc comment (`//!`), `pub mod io;`, and `pub mod trust_file;`.

- [ ] **Step 5: Run tests and clippy**

  Run: `cargo test --locked -p ld-playbook-signer && cargo clippy --locked -p ld-playbook-signer --all-targets -- -D warnings`
  Expected: PASS, zero warnings.

- [ ] **Step 6: Commit**

  ```bash
  git add Cargo.toml Cargo.lock playbooks/trusted-keys.json tools/ld-playbook-signer
  git commit -m "Add ld-playbook-signer crate scaffold, safe IO, and trust store helpers"
  ```

---

### Task 2: `keygen`, `sign`, `revoke`, `verify` Operations, CLI, and Integration Tests

**Files:**
- Modify: `tools/ld-playbook-signer/src/lib.rs`
- Create: `tools/ld-playbook-signer/src/cli.rs`
- Modify: `tools/ld-playbook-signer/src/main.rs`
- Create: `tools/ld-playbook-signer/tests/signer_workflow_tests.rs`

**Interfaces:**
- Consumes: `io::*`, `trust_file::*`, `ed25519_dalek::{Signer, SigningKey}`, `ld_playbooks::{Playbook, PlaybookSignature, Ed25519SignatureVerifier, SignatureVerifier, canonical_playbook_payload}`, `ld_domain::{ReviewStatus, UnixMillis}`.
- Produces:
  - `KeygenResult { pub key_id: String, pub public_key_hex: String, pub expires_at: UnixMillis, pub private_key_path: PathBuf, pub trusted_keys_path: PathBuf, pub inside_git_warning: bool }`
  - `VerifySummary { pub verified_signed: usize, pub unsigned_ids: Vec<String> }`
  - `pub fn keygen(key_id: &str, private_key_out: &Path, trusted_keys_path: &Path, expires_at: UnixMillis) -> Result<KeygenResult, String>`
  - `pub fn sign_playbooks(key_id: &str, private_key_path: &Path, trusted_keys_path: &Path, playbook_paths: &[PathBuf], signed_at: UnixMillis) -> Result<Vec<PathBuf>, String>`
  - `pub fn revoke_key(key_id: &str, trusted_keys_path: &Path) -> Result<bool, String>` (returns `true` if newly revoked, `false` if already revoked; error if `key_id` not found)
  - `pub fn verify_catalog(catalog_dir: &Path, trusted_keys_path: &Path, require_signed: bool, now: UnixMillis) -> Result<VerifySummary, String>`
  - `cli::run(args: impl IntoIterator<Item = String>, out: &mut impl Write, err: &mut impl Write) -> ExitCode`
  - CLI subcommands matching spec §3 verbatim:
    - `ld-playbook-signer keygen --key-id <id> --private-key-out <path> --trusted-keys <path> [--expires-in-days <1..=1825> | --expires-at <unix_ms>]` (default `--expires-in-days 365`; mutually exclusive with `--expires-at`)
    - `ld-playbook-signer sign --key-id <id> --private-key <path> --trusted-keys <path> --playbook <path>... [--signed-at <unix_ms>]` (supports repeated `--playbook <path>` flags; rejects zero playbooks)
    - `ld-playbook-signer revoke --key-id <id> --trusted-keys <path>`
    - `ld-playbook-signer verify --catalog <dir> --trusted-keys <path> [--require-signed] [--now <unix_ms>]`

- [ ] **Step 1: Write failing integration tests in `tools/ld-playbook-signer/tests/signer_workflow_tests.rs`**

  Pin every spec requirement and all Review Focus items:
  - `keygen_sign_verify_and_ld_app_service_roundtrip`:
    - Runs `cli::run` for `keygen` into temp dir outside git, asserts stdout contains `key_id` and `public_key_hex` and does NOT contain private key file contents, asserts private key mode is `0o600`.
    - Writes a valid `verified` sample playbook YAML (matching `playbooks/catalog/network.flush_dns_cache.yaml` shape) and runs `sign` via `cli::run` with `--signed-at`.
    - Asserts `verify --require-signed --now <signed_at + 1000>` exits `0` with `verified_signed == 1` and `unsigned_ids.is_empty()`.
    - Calls `ld_app_service::validate_trust_override_files(Some(&trusted_keys_path), None)` and asserts it returns empty errors.
    - Parses the signed YAML via `Playbook::from_yaml` and verifies with `Ed25519SignatureVerifier` against the trust store built from `load_trust_file`.
  - `keygen_warns_when_private_key_inside_git_worktree_and_rejects_duplicates`: creates a `.git` marker dir, asserts `stderr` contains warning; asserts second `keygen` with same `key_id` fails cleanly without modifying existing key files.
  - `sign_rejects_unsafe_perms_mismatched_key_unverified_deprecated_and_revoked`: (Review Focus #2 & #5)
    - `0o644` private key fails before modifying YAML.
    - Seed from a second key paired with first key's `key_id` fails before modifying YAML.
    - Playbook with `review_status: draft` or `deprecation:` set fails before modifying YAML.
    - Expired key (`signed_at >= expires_at`) fails before modifying YAML.
    - Revoked key fails before modifying YAML.
  - `verify_rejects_tampered_unknown_mismatched_key_id_expired_revoked_and_empty_store`: (Review Focus #1 & #4)
    - Empty `[]` trust store with `--require-signed` exits non-zero; without `--require-signed` exits `0` reporting unsigned count.
    - Single-field edit on signed YAML fails `verify` even without `--require-signed`.
    - Replacing `signature.key_id` with another key entry (different `key_id`, same `public_key_hex` or different) fails `verify`.
    - Expired (`now >= expires_at`) and revoked keys fail `verify`.
    - Duplicate playbook IDs across two `.yaml` files, symlinked `.yaml`, and oversized (`> 128 KiB`) `.yaml` fail `verify`.
  - `revoke_is_idempotent_and_errors_on_unknown_key_without_clobbering`: (Review Focus #5)
    - First `revoke` sets `revoked: true` and subsequent `verify` fails; second `revoke` returns success and keeps `revoked: true`; revoking unknown `key_id` fails and leaves file bytes unchanged.
  - `cli_rejects_invalid_args_and_mutually_exclusive_expiry`:
    - `--expires-in-days 0`, `--expires-in-days 1826`, both `--expires-in-days` and `--expires-at`, missing `--playbook` on `sign`, unknown flags all exit non-zero.

- [ ] **Step 2: Run tests to verify failure**

  Run: `cargo test --locked -p ld-playbook-signer --test signer_workflow_tests`
  Expected: FAIL (`keygen`, `sign_playbooks`, `revoke_key`, `verify_catalog`, `cli::run` missing).

- [ ] **Step 3: Implement `lib.rs`, `cli.rs`, and `main.rs`**

  - `keygen`: read 32 bytes from `/dev/urandom` via `File::open("/dev/urandom")` + `read_exact` (fails on error/short read); reject duplicate `key_id` in existing trust file (or treat missing `--trusted-keys` as `[]`, failing if parent dir missing/unreadable or file malformed); write private key with `io::write_private_key_new` BEFORE saving updated `--trusted-keys` atomically (`0o644`), wrapping seed in `SigningKey::from_bytes(&seed)` (zeroizes on drop). Set `inside_git_warning = io::is_inside_git_worktree(private_key_out)` so `cli.rs` writes the warning to `stderr`. Never print private key bytes or hex.
  - `sign_playbooks`: load private key via `io::read_private_key_hex`, load trust file via `trust_file::load_trust_file`, verify `key_id` exists, derived `SigningKey::verifying_key()` hex matches `entry.public_key_hex`, `!entry.revoked`, `signed_at.0 < entry.expires_at.0`. For each playbook path, validate ALL playbooks before writing any: read via `io::read_regular_nofollow`, parse strictly via `Playbook::from_yaml`, require `review_status == ReviewStatus::Verified && deprecation.is_none()`, compute signature over `canonical_playbook_payload(&playbook)` using `signing_key.sign(&payload)`, attach `PlaybookSignature { key_id, algorithm: "ed25519", signature_hex, signed_at }`, serialize with `serde_yaml_ng::to_string(&playbook)`, write atomically (`0o644`), then re-read and re-verify with `Ed25519SignatureVerifier` against `to_playbooks_trust_store(&entries)` at `signed_at` before returning `Ok`.
  - `revoke_key`: load trust file, find `key_id` (error if missing), if already `revoked == true` return `Ok(false)`, else set `revoked = true`, save atomically (`0o644`), return `Ok(true)`.
  - `verify_catalog`: load trust file strictly; scan `catalog_dir` for `.yaml` entries (sorted, max 128 files; check `symlink_metadata` and reject any symlink `.yaml`), read each via `io::read_regular_nofollow` (`<= 128 KiB`), parse strictly with `Playbook::from_yaml`, reject duplicate `playbook.id`, check `review_status == ReviewStatus::Verified && deprecation.is_none()`. For each playbook with `signature: Some(sig)`, verify strictly with `Ed25519SignatureVerifier` over `canonical_playbook_payload` against `trust_store` at `now`. Note: do NOT run host OS platform matching (`validate_playbook`). If `signature.is_none()`, push `playbook.id` to `unsigned_ids`; if `require_signed && !unsigned_ids.is_empty()`, return `Err` listing the sorted unsigned IDs.
  - `cli.rs`: support `-h`/`--help` and all 4 subcommands; default `expires_in_days = 365`, reject `< 1 || > 1825` and mutually exclusive `--expires-in-days` / `--expires-at`; compute `signed_at`/`now` via `SystemTime::now().duration_since(UNIX_EPOCH)` when omitted; print concise safe summary to `stdout` and errors/warnings to `stderr`.
  - `main.rs`: call `ld_playbook_signer::cli::run(std::env::args().skip(1), &mut std::io::stdout(), &mut std::io::stderr())`.

- [ ] **Step 4: Run tests and clippy**

  Run: `cargo test --locked -p ld-playbook-signer && cargo clippy --locked -p ld-playbook-signer --all-targets -- -D warnings`
  Expected: PASS, zero warnings.

- [ ] **Step 5: Verify against the real repo catalog (non-strict)**

  Run: `cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json`
  Expected: Exit `0`, reporting `0` verified signed and `3` unsigned playbooks.

  Run: `cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json --require-signed`
  Expected: Exit non-zero listing `audio.restart_pipewire_user_service`, `network.flush_dns_cache`, `system.backup_resolved_config`.

- [ ] **Step 6: Commit**

  ```bash
  git add tools/ld-playbook-signer
  git commit -m "Implement ld-playbook-signer keygen, sign, revoke, and verify CLI"
  ```

---

### Task 3: Keep `ld-app-service` Recommendation Tests Green for Both Unsigned and Signed Catalog Playbooks

**Files:**
- Modify: `crates/ld-app-service/src/recommendations.rs`

**Interfaces:**
- Consumes: existing `SIGNED_PLAYBOOK_EXECUTION_STATUS` and `UNSIGNED_PLAYBOOK_EXECUTION_STATUS` constants in `crates/ld-app-service/src/recommendations.rs`.
- Produces: no public API change; updates `pipewire_finding_and_chain_link_article_and_unsigned_playbook` and adds a dedicated test verifying both `is_signed == false` and `is_signed == true` labels so signing `playbooks/catalog/*.yaml` later does not break `cargo test -p ld-app-service`.

- [ ] **Step 1: Update `recommendations.rs` test module**

  In `crates/ld-app-service/src/recommendations.rs` (`mod tests`):
  - Import `SIGNED_PLAYBOOK_EXECUTION_STATUS`.
  - In `pipewire_finding_and_chain_link_article_and_unsigned_playbook`, parse `playbooks/catalog/audio.restart_pipewire_user_service.yaml` (or inspect `BUNDLED_CATALOG_PLAYBOOKS[0]`) to derive `expected_signed = parsed.signature.is_some()` and assert `pb.is_signed == expected_signed` and `pb.execution_status_label == if expected_signed { SIGNED_PLAYBOOK_EXECUTION_STATUS } else { UNSIGNED_PLAYBOOK_EXECUTION_STATUS }`.
  - Add `match_playbooks_labels_signed_and_unsigned_metadata_honestly` testing a cloned `Playbook` with `signature: None` vs `signature: Some(...)` directly against `match_playbooks`.

- [ ] **Step 2: Run `ld-app-service` recommendation tests**

  Run: `cargo test --locked -p ld-app-service recommendations::tests`
  Expected: PASS.

- [ ] **Step 3: Commit**

  ```bash
  git add crates/ld-app-service/src/recommendations.rs
  git commit -m "Ensure recommendation tests handle both unsigned and signed catalog playbooks"
  ```

---

### Task 4: `.deb` Packaging, Release VM Checks, CI/Release Workflows, and Packaging Contract Tests

**Files:**
- Modify: `scripts/build-deb-packages.sh`
- Modify: `packaging/distro/deb/rules`
- Modify: `tests/vm/run_release_vm_tests.sh`
- Modify: `.github/workflows/ci.yml`
- Modify: `.github/workflows/release.yml`
- Modify: `tests/integration/knowledge_and_packaging_tests.rs`

**Interfaces:**
- Consumes: `playbooks/trusted-keys.json` (Task 1), `ld-playbook-signer` CLI `verify` command (Task 2).
- Produces: packaged `/usr/share/linux-doctor/trusted-keys.json` (`0644`, `root:root`) in `linux-doctor-desktop`, CI non-strict verification, release tag fail-closed `--require-signed` verification, and contract tests locking all of these invariants in place.

- [ ] **Step 1: Extend contract assertions in `tests/integration/knowledge_and_packaging_tests.rs` (RED)**

  In `distro_packaging_and_release_workflow_meet_security_and_honesty_requirements`:
  - Add `"playbooks/trusted-keys.json"` to `required`.
  - Assert `deb_rules` contains `install -Dm0644 playbooks/trusted-keys.json` and `debian/linux-doctor-desktop/usr/share/linux-doctor/trusted-keys.json`, and does NOT contain `ld-playbook-signer`.
  - Assert `deb_script` contains `playbooks/trusted-keys.json`, `install -m0644 playbooks/trusted-keys.json`, `/usr/share/linux-doctor/trusted-keys.json`, and does NOT contain `ld-playbook-signer`.
  - Assert `qt_ci_job` contains `/usr/share/linux-doctor/trusted-keys.json` and `cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json`.
  - Assert `build_qt_deb` section in `release_yml` (split between `"  build-qt-deb:"` and `"  publish-draft-release:"`) contains:
    - `ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json`
    - `--require-signed`
    - `ALLOW_UNSIGNED`
    - `/usr/share/linux-doctor/trusted-keys.json`

- [ ] **Step 2: Run packaging contract test to verify failure**

  Run: `cargo test --locked --test knowledge_and_packaging_tests distro_packaging_and_release_workflow_meet_security_and_honesty_requirements`
  Expected: FAIL on the new assertions.

- [ ] **Step 3: Update packaging scripts, VM script, and workflows**

  - `scripts/build-deb-packages.sh`: inside `linux-doctor-desktop` staging (right after copying `playbooks/catalog` and `playbooks/schemas`), verify `[[ -f playbooks/trusted-keys.json ]]` (fail non-zero otherwise) and run `install -m0644 playbooks/trusted-keys.json "${DESKTOP_STAGE}/usr/share/linux-doctor/trusted-keys.json"`. Do not touch `linux-doctor-agent` staging.
  - `packaging/distro/deb/rules`: add `install -Dm0644 playbooks/trusted-keys.json debian/linux-doctor-desktop/usr/share/linux-doctor/trusted-keys.json` inside `override_dh_auto_install`.
  - `tests/vm/run_release_vm_tests.sh`:
    - `R1_CHECK`: assert `test -f /usr/share/linux-doctor/trusted-keys.json`, `test "$(stat -c '%a' /usr/share/linux-doctor/trusted-keys.json)" = "644"`, and `test "$(stat -c '%u:%g' /usr/share/linux-doctor/trusted-keys.json)" = "0:0"`.
    - `R6_CHECK`: assert `test ! -e /usr/share/linux-doctor/trusted-keys.json`.
  - `.github/workflows/ci.yml` (`qt-desktop-and-deb`):
    - Add step `"Verify playbook trust store and signed playbooks"` running `cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json` before `"Build release binaries with Qt 6"`.
    - Add `"/usr/share/linux-doctor/trusted-keys.json"` to `required_path` loop in `"Inspect built .deb packages"`.
  - `.github/workflows/release.yml` (`build-qt-deb`):
    - Add step `"Verify playbook trust store and signatures"` **before** `"Package Ubuntu 24.04 amd64 Qt 6 split .deb packages"`:
      - Uses `ALLOW_UNSIGNED: ${{ inputs.allow_unsigned || 'false' }}`.
      - If `GITHUB_EVENT_NAME == "workflow_dispatch"` and `ALLOW_UNSIGNED == "true"`, runs `cargo run --locked -p ld-playbook-signer -- verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json`.
      - Otherwise (all `refs/tags/v*` builds and default manual dispatch), runs with `--require-signed` so empty `trusted-keys.json` or any unsigned/invalid playbook fails the release loudly.
    - Add a step right after packaging asserting `/usr/share/linux-doctor/trusted-keys.json` is present inside `dist/linux-doctor-desktop_${DEB_VERSION}_amd64.deb` via `dpkg-deb -c`.

- [ ] **Step 4: Run contract test, Bash syntax checks, and YAML parse checks**

  Run:
  ```bash
  cargo test --locked --test knowledge_and_packaging_tests && \
  bash -n scripts/build-deb-packages.sh tests/vm/run_release_vm_tests.sh && \
  python3 -c 'import yaml; yaml.safe_load(open(".github/workflows/ci.yml")); yaml.safe_load(open(".github/workflows/release.yml")); print("YAML ok")'
  ```
  Expected: all pass (`11/11` contract tests, exit `0`, `YAML ok`).

- [ ] **Step 5: Commit**

  ```bash
  git add scripts/build-deb-packages.sh packaging/distro/deb/rules tests/vm/run_release_vm_tests.sh .github/workflows/ci.yml .github/workflows/release.yml tests/integration/knowledge_and_packaging_tests.rs
  git commit -m "Package trusted-keys.json in desktop deb and enforce playbook verification in CI/release"
  ```

---

### Task 5: Maintainer Runbook, ADR-007 Addendum, Changelog, and Final Verification

**Files:**
- Create: `docs/playbook-signing.md`
- Modify: `docs/adr/ADR-007-declarative-signed-playbooks.md`
- Modify: `CHANGELOG.md`

**Interfaces:**
- Consumes: exact CLI flags from Task 2 and packaging/CI behavior from Task 4.
- Produces: durable maintainer documentation and `[Unreleased]` changelog note (do NOT touch `PRD`, `SRS`, `SAD`, or `TDD` — no contract/schema/trust-boundary enum changed).

- [ ] **Step 1: Write `docs/playbook-signing.md`**

  Keep it concise and actionable with synthetic placeholders only (no real keys/paths/usernames):
  1. One-time offline key generation (`keygen`, encrypted removable media/vault outside repo, `0600` mode, backup guidance).
  2. Signing initial or updated catalog playbooks (`sign`, inspecting `git diff playbooks/catalog/` noting YAML normalization, running `verify --require-signed`, committing only `playbooks/trusted-keys.json` and `playbooks/catalog/*.yaml`).
  3. Overlapping key rotation (generate new key → re-sign catalog with new key → ship `.deb` release → revoke/retire old key in a follow-up).
  4. Emergency compromise revocation (`revoke` → re-sign with replacement key → release patch `.deb`, plus optional local immediate mitigation via root-owned `0644` `/etc/linux-doctor/revoked-keys.json`).
  5. Pre-commit hygiene check confirming no private key file entered git (`git status`, `git diff --cached`, `*.key`/`*.pem` in `.gitignore`).

- [ ] **Step 2: Add short addendum to `docs/adr/ADR-007-declarative-signed-playbooks.md` and 1 bullet to `CHANGELOG.md` `[Unreleased]`**

  - `ADR-007`: record the v1.0 flat-list packaged `/usr/share/linux-doctor/trusted-keys.json` (`0644`, `root:root`) decision, leaving `EMBEDDED_TRUSTED_KEYS` empty (`&[]`), offline maintainer-only `tools/ld-playbook-signer`, and sticky revocation via `"revoked": true` in `trusted-keys.json` (while preserving admin `/etc/linux-doctor/revoked-keys.json`).
  - `CHANGELOG.md` `[Unreleased]`: add 1 concise bullet under `### Added` summarizing `tools/ld-playbook-signer`, initial empty `playbooks/trusted-keys.json`, `.deb` staging, CI/release verification gates, `docs/playbook-signing.md`, and honestly noting that production maintainer offline key generation and signing of `playbooks/catalog/*.yaml` remain a manual maintainer step before the first tagged release.

- [ ] **Step 3: Run full verification suite**

  Run:
  ```bash
  cargo fmt --all -- --check && \
  cargo clippy --workspace --all-targets -- -D warnings && \
  cargo test --workspace --all-targets
  ```
  And check `ld-domain` isolation and `git status -sb`:
  ```bash
  git status -sb
  ```
  (If Qt 6 dev packages are available locally, also run `cargo clippy --locked -p ld-desktop --features qt --all-targets -- -D warnings && cargo test --locked -p ld-desktop --features qt`; otherwise note honestly as unrun.)

- [ ] **Step 4: Commit**

  ```bash
  git add docs/playbook-signing.md docs/adr/ADR-007-declarative-signed-playbooks.md CHANGELOG.md
  git commit -m "Document offline playbook signing workflow and ADR-007 v1.0 trust-store decision"
  ```
