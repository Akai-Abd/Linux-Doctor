# Maintainer Runbook: Offline Playbook Signing

`tools/ld-playbook-signer` is an offline, maintainer-only Ed25519 signing and verification CLI. It reuses `ld-playbooks` canonicalization and verification so signatures stay exact across authoring, CI, and runtime.

- `tools/ld-playbook-signer` is **never** installed into `.deb` packages or release tarballs.
- `playbooks/trusted-keys.json` is the public trust store packaged into the `linux-doctor` `.deb` package at `/usr/share/linux-doctor/trusted-keys.json` (`0644`, `root:root`).
- `EMBEDDED_TRUSTED_KEYS` stays empty (`&[]`); no signing key or private seed lives in runtime crates, CI, or git.
- Do **not** commit `/usr/share/linux-doctor/revoked-keys.json` equivalents; upstream revocations are delivered via `"revoked": true` in `playbooks/trusted-keys.json`.

All examples below use synthetic placeholders. Replace paths and key IDs with your own offline values.

## CLI Reference

```text
ld-playbook-signer keygen --key-id <id> --private-key-out <path> --trusted-keys <path> [--expires-in-days <1..=1825> | --expires-at <unix_ms>]
ld-playbook-signer sign --key-id <id> --private-key <path> --trusted-keys <path> --playbook <path>... [--signed-at <unix_ms>]
ld-playbook-signer revoke --key-id <id> --trusted-keys <path>
ld-playbook-signer verify --catalog <dir> --trusted-keys <path> [--require-signed] [--now <unix_ms>]
```

Key IDs must be trimmed, `1..=128` bytes, without `..`, using only `[a-z0-9._-]`.

## 1. One-Time Offline Key Generation

Generate the production Ed25519 key on an offline machine and write the private key seed directly to encrypted removable media or an encrypted vault **outside** the repository working tree:

```bash
cargo run --locked -p ld-playbook-signer -- keygen \
  --key-id release-2027-01 \
  --private-key-out /path/to/offline-vault/release-2027-01.key \
  --trusted-keys playbooks/trusted-keys.json \
  --expires-in-days 365
```

- `--private-key-out` is created with `create_new` and mode `0600` (existing files and symlinks are rejected so keys are never silently overwritten).
- `--expires-in-days` accepts `1..=1825` (default `365`). Use `--expires-at <unix_ms>` only when pinning an explicit UTC expiry timestamp.
- Only the **public** key metadata (`key_id`, `algorithm`, `public_key_hex`, `revoked`, `expires_at`) is written to `playbooks/trusted-keys.json` (`0644`).
- If `--private-key-out` is inside a git working tree, `keygen` prints a warning to `stderr`; move it offline immediately and verify git has not tracked it.
- Back up the encrypted offline key file to a second physically separate encrypted medium, record the key ID and expiry date, and never copy the seed to CI secrets, chat, or issue trackers.

## 2. Signing Initial or Updated Catalog Playbooks

Sign only `review_status: verified`, non-deprecated playbooks in `playbooks/catalog/`. Pass the offline private key (`0600`, regular non-symlink file) matching the entry in `playbooks/trusted-keys.json`:

```bash
cargo run --locked -p ld-playbook-signer -- sign \
  --key-id release-2027-01 \
  --private-key /path/to/offline-vault/release-2027-01.key \
  --trusted-keys playbooks/trusted-keys.json \
  --playbook playbooks/catalog/audio.restart_pipewire_user_service.yaml \
  --playbook playbooks/catalog/network.flush_dns_cache.yaml \
  --playbook playbooks/catalog/system.backup_resolved_config.yaml
```

Then inspect the diff and run strict catalog verification:

```bash
git diff playbooks/catalog/
cargo run --locked -p ld-playbook-signer -- verify \
  --catalog playbooks/catalog \
  --trusted-keys playbooks/trusted-keys.json \
  --require-signed
```

- Expect YAML normalization/re-serialization in `git diff playbooks/catalog/` when `sign` writes the `signature:` block; review that no unintended playbook field changed.
- `sign` validates permissions, key match, revocation/expiry status, and playbook eligibility before writing any file, then re-verifies every written file against `trusted-keys.json`.
- Commit **only** `playbooks/trusted-keys.json` and the updated `playbooks/catalog/*.yaml` files.

## 3. Overlapping Key Rotation

Rotate keys before expiry with an overlap window so installed packages transition cleanly:

1. Generate the new key (e.g., `release-2028-01`) into your offline vault, appending its public entry to `playbooks/trusted-keys.json` while leaving the previous key active.
2. Re-sign all catalog playbooks with the new key (`sign --key-id release-2028-01 ...`).
3. Run `verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json --require-signed`.
4. Commit, tag, and ship the new `.deb` release containing both public keys and the newly signed catalog.
5. In a follow-up commit/release after users have moved to the new key, revoke the superseded key (see below) and verify again.

## 4. Emergency Compromise Revocation

If a signing key is lost or suspected compromised:

1. Mark the key revoked in `playbooks/trusted-keys.json` (idempotent; fails without modifying the file if the `key_id` is unknown):

   ```bash
   cargo run --locked -p ld-playbook-signer -- revoke \
     --key-id release-2027-01 \
     --trusted-keys playbooks/trusted-keys.json
   ```

2. Generate a replacement key (`keygen`) with a new `key_id`. Both `ld-playbook-signer` and `ld-app-service` reject duplicate `public_key_hex` values across distinct `key_id` entries, preventing compromised key material from being re-added under an alias.
3. Re-sign every catalog playbook with the replacement key (`sign`).
4. Run `verify --catalog playbooks/catalog --trusted-keys playbooks/trusted-keys.json --require-signed`.
5. Commit and publish a patch `.deb` release.

For immediate local mitigation before an updated `.deb` is installed, administrators may place a root-owned `0644` file at `/etc/linux-doctor/revoked-keys.json`:

```json
{
  "revoked_key_ids": ["release-2027-01"]
}
```

Revocations in `/etc/linux-doctor/revoked-keys.json` and `"revoked": true` entries in `/usr/share/linux-doctor/trusted-keys.json` merge stickily.

## 5. Pre-Commit Hygiene Check

Before committing or pushing, confirm no private key material entered git:

```bash
git status
git diff --cached
```

- Confirm `.gitignore` excludes `*.key` and `*.pem` (do not override with `git add -f`).
- Confirm only `playbooks/trusted-keys.json` and `playbooks/catalog/*.yaml` are staged for signing commits.
- Check that no private key seed path or 64-hex private key value appears in commit messages, PR descriptions, or CI logs.

## Verification Gates

- **Pull requests / `main` CI (`.github/workflows/ci.yml`):** runs `verify` without `--require-signed` so development branches remain green while `playbooks/catalog/*.yaml` transition from unsigned to signed, and verifies `linux-doctor_0.1.0_amd64.deb` contains `/usr/share/linux-doctor/trusted-keys.json`.
- **Tagged releases (`.github/workflows/release.yml`):** runs `verify --require-signed` and fails closed on empty, expired, revoked, invalid, or unsigned catalogs. Manual `workflow_dispatch` runs may opt out only with `allow_unsigned=true`.
