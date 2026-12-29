//! Offline maintainer library for Ed25519 signing and verifying Linux Doctor playbooks.

pub mod cli;
pub mod io;
pub mod trust_file;

use ed25519_dalek::{Signer as _, SigningKey};
use ld_domain::{ReviewStatus, UnixMillis};
use ld_playbooks::{
    Ed25519SignatureVerifier, Playbook, PlaybookSignature, SignatureVerifier,
    canonical_playbook_payload,
};
use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{ErrorKind, Read as _};
use std::path::{Path, PathBuf};

const MAX_CATALOG_PLAYBOOKS: usize = 128;

/// Metadata returned by [`keygen`] without exposing private key bytes or hex.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeygenResult {
    /// Generated key identifier.
    pub key_id: String,
    /// Lowercase 64-character hex-encoded Ed25519 public key.
    pub public_key_hex: String,
    /// Configured expiry timestamp (UTC Unix ms).
    pub expires_at: UnixMillis,
    /// Path where the `0600` private key seed file was created.
    pub private_key_path: PathBuf,
    /// Path where the public trust store JSON was updated.
    pub trusted_keys_path: PathBuf,
    /// `true` if `private_key_path` appears to reside inside a git working tree.
    pub inside_git_warning: bool,
}

/// Summary returned by [`verify_catalog`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifySummary {
    /// Number of signed playbooks that passed strict Ed25519 verification.
    pub verified_signed: usize,
    /// Sorted identifiers of valid playbooks that carry no `signature:`.
    pub unsigned_ids: Vec<String>,
}

/// Generates a new Ed25519 signing key from `/dev/urandom` and records its public key.
///
/// Writes the private key seed with mode `0600` (`create_new`, `O_NOFOLLOW`) before atomically
/// updating `trusted_keys_path` with mode `0644`. If `trusted_keys_path` does not exist yet
/// (and is not a dangling symlink), starts from an empty trust store.
///
/// # Errors
///
/// Returns a static safe error message if `key_id` is invalid or duplicated, `trusted_keys_path`
/// is unreadable/malformed/a symlink or its parent directory is missing, `/dev/urandom` fails,
/// `private_key_out` already exists or is a symlink, or writing either file fails.
pub fn keygen(
    key_id: &str,
    private_key_out: &Path,
    trusted_keys_path: &Path,
    expires_at: UnixMillis,
) -> Result<KeygenResult, String> {
    trust_file::validate_key_id(key_id)?;

    let mut entries = load_existing_or_new_trust_file(trusted_keys_path)?;
    if entries.iter().any(|entry| entry.key_id == key_id) {
        return Err(format!(
            "Key identifier '{key_id}' already exists in trust store."
        ));
    }

    let mut seed = [0_u8; 32];
    read_urandom(&mut seed)?;
    let signing_key = SigningKey::from_bytes(&seed);
    seed.fill(0);

    io::write_private_key_new(private_key_out, signing_key.as_bytes())?;

    let public_key_hex = io::encode_hex_lower(signing_key.verifying_key().as_bytes());
    entries.push(trust_file::TrustedKeyEntry {
        key_id: key_id.to_owned(),
        algorithm: "ed25519".to_owned(),
        public_key_hex: public_key_hex.clone(),
        revoked: false,
        expires_at,
    });
    trust_file::save_trust_file(trusted_keys_path, &entries)?;

    Ok(KeygenResult {
        key_id: key_id.to_owned(),
        public_key_hex,
        expires_at,
        private_key_path: private_key_out.to_path_buf(),
        trusted_keys_path: trusted_keys_path.to_path_buf(),
        inside_git_warning: io::is_inside_git_worktree(private_key_out),
    })
}

/// Signs one or more verified, non-deprecated YAML playbooks and re-verifies each written file.
///
/// Validates the private key, trust entry, and every target playbook before writing any file.
///
/// # Errors
///
/// Returns a static safe error message if inputs are empty/invalid, key permissions or contents
/// fail validation, the key is missing/mismatched/revoked/expired, any playbook fails validation,
/// writing fails, or post-write strict verification fails.
pub fn sign_playbooks(
    key_id: &str,
    private_key_path: &Path,
    trusted_keys_path: &Path,
    playbook_paths: &[PathBuf],
    signed_at: UnixMillis,
) -> Result<Vec<PathBuf>, String> {
    trust_file::validate_key_id(key_id)?;
    if playbook_paths.is_empty() {
        return Err("At least one --playbook path is required.".to_owned());
    }

    let mut seed = io::read_private_key_hex(private_key_path)?;
    let signing_key = SigningKey::from_bytes(&seed);
    seed.fill(0);

    let entries = trust_file::load_trust_file(trusted_keys_path)?;
    let entry = entries
        .iter()
        .find(|candidate| candidate.key_id == key_id)
        .ok_or_else(|| format!("Key identifier '{key_id}' was not found in trust store."))?;

    let derived_pub_hex = io::encode_hex_lower(signing_key.verifying_key().as_bytes());
    if derived_pub_hex != entry.public_key_hex {
        return Err(
            "Private key does not match the public key recorded for this key_id.".to_owned(),
        );
    }
    if entry.revoked {
        return Err("Refusing to sign with a revoked key.".to_owned());
    }
    if signed_at >= entry.expires_at {
        return Err("Refusing to sign with an expired key at signed_at.".to_owned());
    }

    let mut prepared = Vec::with_capacity(playbook_paths.len());
    for path in playbook_paths {
        let yaml = prepare_signed_playbook(path, key_id, &signing_key, signed_at)?;
        prepared.push((path.clone(), yaml));
    }

    for (path, yaml) in &prepared {
        io::write_atomic(path, yaml.as_bytes(), 0o644)?;
    }

    let trust_store = trust_file::to_playbooks_trust_store(&entries)?;
    for (path, _) in &prepared {
        verify_single_signed_file(path, &trust_store, signed_at)?;
    }

    Ok(prepared.into_iter().map(|(path, _)| path).collect())
}

/// Revokes `key_id` in `trusted_keys_path` idempotently.
///
/// Returns `Ok(true)` if the key was newly marked revoked, or `Ok(false)` if it was already
/// marked revoked.
///
/// # Errors
///
/// Returns a static safe error message if `key_id` is invalid or absent, or if loading/saving
/// `trusted_keys_path` fails.
pub fn revoke_key(key_id: &str, trusted_keys_path: &Path) -> Result<bool, String> {
    trust_file::validate_key_id(key_id)?;
    let mut entries = trust_file::load_trust_file(trusted_keys_path)?;
    let entry = entries
        .iter_mut()
        .find(|candidate| candidate.key_id == key_id)
        .ok_or_else(|| format!("Key identifier '{key_id}' was not found in trust store."))?;

    if entry.revoked {
        return Ok(false);
    }

    entry.revoked = true;
    trust_file::save_trust_file(trusted_keys_path, &entries)?;
    Ok(true)
}

/// Verifies all `.yaml` playbooks in `catalog_dir` against `trusted_keys_path` at `now`.
///
/// Does not perform host OS platform matching so maintainers and CI can verify cross-distro
/// catalogs. Signed playbooks are always verified strictly via [`Ed25519SignatureVerifier`].
///
/// # Errors
///
/// Returns a safe error message (never echoing raw YAML or key material) if the trust store or
/// any playbook is invalid, symlinked, oversized, duplicated, unverified, deprecated, fails
/// signature verification, or is unsigned when `require_signed` is `true`.
pub fn verify_catalog(
    catalog_dir: &Path,
    trusted_keys_path: &Path,
    require_signed: bool,
    now: UnixMillis,
) -> Result<VerifySummary, String> {
    let entries = trust_file::load_trust_file(trusted_keys_path)?;
    let trust_store = trust_file::to_playbooks_trust_store(&entries)?;
    let paths = collect_catalog_yaml_paths(catalog_dir)?;

    let mut seen_ids = BTreeSet::new();
    let mut verified_signed = 0_usize;
    let mut unsigned_ids = Vec::new();

    for path in paths {
        let raw = io::read_regular_nofollow(&path, io::MAX_PLAYBOOK_FILE_BYTES)?;
        let playbook = Playbook::from_yaml(&raw).map_err(|_| {
            "Catalog playbook YAML is malformed or contains unknown fields.".to_owned()
        })?;
        validate_playbook_id(&playbook.id)?;

        if !seen_ids.insert(playbook.id.clone()) {
            return Err(format!(
                "Duplicate playbook id '{}' found in catalog.",
                playbook.id
            ));
        }
        check_playbook_signable(&playbook)?;

        if let Some(signature) = &playbook.signature {
            let payload = canonical_playbook_payload(&playbook)
                .map_err(|_| "Failed to serialize canonical playbook payload.".to_owned())?;
            Ed25519SignatureVerifier
                .verify_signature(&payload, signature, &trust_store, now)
                .map_err(|err| {
                    format!(
                        "Playbook '{}' failed signature verification: {}",
                        playbook.id, err.message
                    )
                })?;
            verified_signed += 1;
        } else {
            unsigned_ids.push(playbook.id);
        }
    }

    unsigned_ids.sort();
    if require_signed && !unsigned_ids.is_empty() {
        return Err(format!(
            "Unsigned playbooks rejected by --require-signed ({}): {}",
            unsigned_ids.len(),
            unsigned_ids.join(", ")
        ));
    }

    Ok(VerifySummary {
        verified_signed,
        unsigned_ids,
    })
}

fn load_existing_or_new_trust_file(
    path: &Path,
) -> Result<Vec<trust_file::TrustedKeyEntry>, String> {
    match path.symlink_metadata() {
        Ok(_) => trust_file::load_trust_file(path),
        Err(err) if err.kind() == ErrorKind::NotFound => {
            let parent = match path.parent() {
                Some(dir) if !dir.as_os_str().is_empty() => dir,
                _ => Path::new("."),
            };
            let parent_meta = parent
                .metadata()
                .map_err(|_| "Trust store parent directory does not exist.".to_owned())?;
            if !parent_meta.is_dir() {
                return Err("Trust store parent path is not a directory.".to_owned());
            }
            Ok(Vec::new())
        }
        Err(_) => Err("Failed to inspect trust store file path.".to_owned()),
    }
}

fn read_urandom(buf: &mut [u8]) -> Result<(), String> {
    let mut urandom =
        File::open("/dev/urandom").map_err(|_| "Failed to open /dev/urandom.".to_owned())?;
    urandom
        .read_exact(buf)
        .map_err(|_| "Failed to read random key seed from /dev/urandom.".to_owned())
}

fn prepare_signed_playbook(
    path: &Path,
    key_id: &str,
    signing_key: &SigningKey,
    signed_at: UnixMillis,
) -> Result<String, String> {
    let raw = io::read_regular_nofollow(path, io::MAX_PLAYBOOK_FILE_BYTES)?;
    let mut playbook = Playbook::from_yaml(&raw)
        .map_err(|_| "Playbook YAML is malformed or contains unknown fields.".to_owned())?;
    validate_playbook_id(&playbook.id)?;
    check_playbook_signable(&playbook)?;

    let payload = canonical_playbook_payload(&playbook)
        .map_err(|_| "Failed to serialize canonical playbook payload.".to_owned())?;
    let sig = signing_key.sign(&payload);
    playbook.signature = Some(PlaybookSignature {
        key_id: key_id.to_owned(),
        algorithm: "ed25519".to_owned(),
        signature_hex: io::encode_hex_lower(&sig.to_bytes()),
        signed_at,
    });

    serde_yaml_ng::to_string(&playbook)
        .map_err(|_| "Failed to serialize signed playbook YAML.".to_owned())
}

fn verify_single_signed_file(
    path: &Path,
    trust_store: &ld_playbooks::TrustStore,
    now: UnixMillis,
) -> Result<(), String> {
    let raw = io::read_regular_nofollow(path, io::MAX_PLAYBOOK_FILE_BYTES)?;
    let playbook = Playbook::from_yaml(&raw)
        .map_err(|_| "Written signed playbook failed YAML re-parse.".to_owned())?;
    let signature = playbook
        .signature
        .as_ref()
        .ok_or_else(|| "Written signed playbook is missing its signature block.".to_owned())?;
    let payload = canonical_playbook_payload(&playbook)
        .map_err(|_| "Failed to serialize canonical payload during post-write check.".to_owned())?;
    Ed25519SignatureVerifier
        .verify_signature(&payload, signature, trust_store, now)
        .map_err(|err| format!("Post-write signature verification failed: {}", err.message))
}

fn collect_catalog_yaml_paths(catalog_dir: &Path) -> Result<Vec<PathBuf>, String> {
    let read_dir = fs::read_dir(catalog_dir)
        .map_err(|_| "Catalog directory could not be opened.".to_owned())?;

    let mut paths = Vec::new();
    for entry_res in read_dir {
        let entry = entry_res.map_err(|_| "Failed to read catalog directory entry.".to_owned())?;
        let path = entry.path();
        if path.extension().is_none_or(|ext| ext != "yaml") {
            continue;
        }
        let metadata = path
            .symlink_metadata()
            .map_err(|_| "Failed to inspect catalog playbook entry.".to_owned())?;
        if metadata.file_type().is_symlink() || !metadata.is_file() {
            return Err("Catalog playbook entries must be regular non-symlink files.".to_owned());
        }
        paths.push(path);
        if paths.len() > MAX_CATALOG_PLAYBOOKS {
            return Err(format!(
                "Catalog exceeds maximum allowed playbook count ({MAX_CATALOG_PLAYBOOKS})."
            ));
        }
    }

    paths.sort();
    Ok(paths)
}

fn check_playbook_signable(playbook: &Playbook) -> Result<(), String> {
    if playbook.review_status != ReviewStatus::Verified || playbook.deprecation.is_some() {
        return Err(
            "Only verified, non-deprecated playbooks may be signed or accepted.".to_owned(),
        );
    }
    Ok(())
}

fn validate_playbook_id(playbook_id: &str) -> Result<(), String> {
    if playbook_id.is_empty()
        || playbook_id.contains("..")
        || !playbook_id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
    {
        return Err(
            "Playbook id must be non-empty, without '..', using only [a-z0-9._-].".to_owned(),
        );
    }
    Ok(())
}
