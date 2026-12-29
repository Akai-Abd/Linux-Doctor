//! Trusted Ed25519 key store and local playbook catalog loader (`ADR-007`).

use crate::dto::TrustedKeyDto;
use crate::state::SafeUiError;
use ld_domain::{ErrorCode, UnixMillis};
use ld_playbooks::Playbook;
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// Embedded baseline trusted signing key entry compiled into the binary (`ADR-007`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EmbeddedTrustedKey {
    /// Key identifier referenced by playbook signatures.
    pub key_id: &'static str,
    /// Signature algorithm identifier (must be `"ed25519"`).
    pub algorithm: &'static str,
    /// Lowercase 64-character hex-encoded Ed25519 public key (32 bytes).
    pub public_key_hex: &'static str,
    /// Explicit revocation flag.
    pub revoked: bool,
    /// Expiry timestamp (UTC Unix ms).
    pub expires_at: UnixMillis,
}

/// Embedded baseline trusted signing keys (empty in development builds — fail closed).
pub const EMBEDDED_TRUSTED_KEYS: &[EmbeddedTrustedKey] = &[];

/// Packaged system trusted-keys JSON path.
pub const SYSTEM_TRUSTED_KEYS_PATH: &str = "/usr/share/linux-doctor/trusted-keys.json";

/// Administrator override trusted-keys JSON path.
pub const ETC_TRUSTED_KEYS_PATH: &str = "/etc/linux-doctor/trusted-keys.json";

/// Administrator revocation list JSON path.
pub const ETC_REVOKED_KEYS_PATH: &str = "/etc/linux-doctor/revoked-keys.json";

/// Packaged playbook catalog directory path.
pub const SYSTEM_PLAYBOOKS_CATALOG_DIR: &str = "/usr/share/linux-doctor/playbooks/catalog";

const MAX_TRUST_FILE_BYTES: u64 = 64 * 1024;
const MAX_PLAYBOOK_FILE_BYTES: u64 = 128 * 1024;
const MAX_CATALOG_PLAYBOOKS: usize = 128;
/// Linux `O_NOFOLLOW` flag (prevents following symlinks on open).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64")
)))]
compile_error!("Unsupported target for O_NOFOLLOW constant");
/// Linux `O_NONBLOCK` flag (prevents blocking if path is a FIFO before `is_file` check).
/// Identical on Linux `x86_64` and `aarch64`.
const O_NONBLOCK: i32 = 0o4000;
const CORRELATION_ID: &str = "ld-app-service";

/// Configuration controlling where trusted Ed25519 keys and revocations are loaded from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustStoreConfig {
    /// Whether embedded and default system paths under `/usr/share` and `/etc` are loaded.
    pub system_paths_enabled: bool,
    /// Explicit CLI/test override trusted-keys JSON path (replaces embedded + system keys).
    pub override_keys_path: Option<PathBuf>,
    /// Explicit CLI/test override revoked-keys JSON path.
    pub override_revocations_path: Option<PathBuf>,
}

impl Default for TrustStoreConfig {
    fn default() -> Self {
        Self {
            system_paths_enabled: true,
            override_keys_path: None,
            override_revocations_path: None,
        }
    }
}

impl TrustStoreConfig {
    /// Builds a trust-store config from optional CLI override flags.
    ///
    /// Passing `trusted_keys` disables embedded and system paths so tests/VM runs stay isolated.
    /// Passing `revoked_keys` alone keeps system paths enabled and merges revocations stickily.
    pub fn from_cli_overrides(
        trusted_keys: Option<PathBuf>,
        revoked_keys: Option<PathBuf>,
    ) -> Self {
        let system_paths_enabled = trusted_keys.is_none();
        Self {
            system_paths_enabled,
            override_keys_path: trusted_keys,
            override_revocations_path: revoked_keys,
        }
    }
}

/// Configuration for local trusted-key and playbook catalog paths.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairPathsConfig {
    /// Trusted key store configuration.
    pub trust: TrustStoreConfig,
    /// Directory containing declarative `.yaml` repair playbooks.
    pub playbooks_dir: PathBuf,
}

impl Default for RepairPathsConfig {
    fn default() -> Self {
        Self {
            trust: TrustStoreConfig::default(),
            playbooks_dir: PathBuf::from(SYSTEM_PLAYBOOKS_CATALOG_DIR),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RevokedKeysFile {
    revoked_key_ids: Vec<String>,
}

struct TrustFileSource<'a> {
    path: &'a Path,
    required: bool,
    require_root_ownership: bool,
}

/// Loads and validates the configured trusted Ed25519 keys with sticky revocation semantics.
///
/// Fails closed for the entire trust store if any present system file or explicit override file
/// fails symlink, ownership, permission, size, schema, or cryptographic metadata validation.
pub(crate) fn load_trusted_keys(
    config: &TrustStoreConfig,
) -> Result<Vec<TrustedKeyDto>, SafeUiError> {
    if config.system_paths_enabled {
        let key_sources = [
            TrustFileSource {
                path: Path::new(SYSTEM_TRUSTED_KEYS_PATH),
                required: false,
                require_root_ownership: true,
            },
            TrustFileSource {
                path: Path::new(ETC_TRUSTED_KEYS_PATH),
                required: false,
                require_root_ownership: true,
            },
        ];
        let mut revocation_sources = vec![TrustFileSource {
            path: Path::new(ETC_REVOKED_KEYS_PATH),
            required: false,
            require_root_ownership: true,
        }];
        if let Some(override_rev) = config.override_revocations_path.as_deref() {
            revocation_sources.push(TrustFileSource {
                path: override_rev,
                required: true,
                require_root_ownership: false,
            });
        }
        load_trust_sources(EMBEDDED_TRUSTED_KEYS, &key_sources, &revocation_sources)
    } else {
        let mut key_sources = Vec::new();
        if let Some(override_keys) = config.override_keys_path.as_deref() {
            key_sources.push(TrustFileSource {
                path: override_keys,
                required: true,
                require_root_ownership: false,
            });
        }
        let mut revocation_sources = Vec::new();
        if let Some(override_rev) = config.override_revocations_path.as_deref() {
            revocation_sources.push(TrustFileSource {
                path: override_rev,
                required: true,
                require_root_ownership: false,
            });
        }
        load_trust_sources(&[], &key_sources, &revocation_sources)
    }
}

/// Validates explicitly provided CLI `--trusted-keys` and/or `--revoked-keys` override files
/// using the same `O_NOFOLLOW`, `O_NONBLOCK`, regular-file, size, UTF-8, schema, and key-metadata
/// checks as [`load_trusted_keys`].
///
/// Returns `(flag_name, SafeUiError)` pairs for each explicit override file that fails validation.
/// Each error contains only a static safe message and never echoes file contents or key material.
pub fn validate_trust_override_files(
    trusted_keys: Option<&Path>,
    revoked_keys: Option<&Path>,
) -> Vec<(&'static str, SafeUiError)> {
    let mut errors = Vec::new();
    if let Some(path) = trusted_keys {
        let key_sources = [TrustFileSource {
            path,
            required: true,
            require_root_ownership: false,
        }];
        if let Err(err) = load_trust_sources(&[], &key_sources, &[]) {
            errors.push(("--trusted-keys", err));
        }
    }
    if let Some(path) = revoked_keys {
        let revocation_sources = [TrustFileSource {
            path,
            required: true,
            require_root_ownership: false,
        }];
        if let Err(err) = load_trust_sources(&[], &[], &revocation_sources) {
            errors.push(("--revoked-keys", err));
        }
    }
    errors
}

/// Loads embedded keys, optional trusted-key files, and optional revocation files.
///
/// Missing files are skipped; any present invalid file fails closed for the entire trust store.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn load_trusted_keys_with_paths(
    embedded: &[EmbeddedTrustedKey],
    key_paths: &[&Path],
    revocation_paths: &[&Path],
    require_root_ownership: bool,
) -> Result<Vec<TrustedKeyDto>, SafeUiError> {
    let key_sources: Vec<TrustFileSource<'_>> = key_paths
        .iter()
        .map(|&path| TrustFileSource {
            path,
            required: false,
            require_root_ownership,
        })
        .collect();
    let revocation_sources: Vec<TrustFileSource<'_>> = revocation_paths
        .iter()
        .map(|&path| TrustFileSource {
            path,
            required: false,
            require_root_ownership,
        })
        .collect();
    load_trust_sources(embedded, &key_sources, &revocation_sources)
}

fn load_trust_sources(
    embedded: &[EmbeddedTrustedKey],
    key_sources: &[TrustFileSource<'_>],
    revocation_sources: &[TrustFileSource<'_>],
) -> Result<Vec<TrustedKeyDto>, SafeUiError> {
    let mut keys: BTreeMap<String, TrustedKeyDto> = BTreeMap::new();

    for entry in embedded {
        let dto = TrustedKeyDto {
            key_id: entry.key_id.to_owned(),
            algorithm: entry.algorithm.to_owned(),
            public_key_hex: entry.public_key_hex.to_owned(),
            revoked: entry.revoked,
            expires_at: entry.expires_at,
        };
        insert_validated_key(&mut keys, dto)?;
    }

    for source in key_sources {
        let Some(raw) = open_regular_nofollow(
            source.path,
            MAX_TRUST_FILE_BYTES,
            source.required,
            source.require_root_ownership,
        )?
        else {
            continue;
        };
        let parsed: Vec<TrustedKeyDto> = serde_json::from_str(&raw).map_err(|_| {
            playbook_invalid("Trusted signing key file contains malformed JSON or invalid schema.")
        })?;
        for dto in parsed {
            insert_validated_key(&mut keys, dto)?;
        }
    }

    let mut revoked_ids: BTreeSet<String> = BTreeSet::new();
    for source in revocation_sources {
        let Some(raw) = open_regular_nofollow(
            source.path,
            MAX_TRUST_FILE_BYTES,
            source.required,
            source.require_root_ownership,
        )?
        else {
            continue;
        };
        let parsed: RevokedKeysFile = serde_json::from_str(&raw).map_err(|_| {
            playbook_invalid("Revoked signing key file contains malformed JSON or unknown fields.")
        })?;
        for key_id in parsed.revoked_key_ids {
            validate_key_id(&key_id)?;
            revoked_ids.insert(key_id);
        }
    }

    for key_id in revoked_ids {
        if let Some(entry) = keys.get_mut(&key_id) {
            entry.revoked = true;
        }
    }

    Ok(keys.into_values().collect())
}

fn insert_validated_key(
    keys: &mut BTreeMap<String, TrustedKeyDto>,
    mut dto: TrustedKeyDto,
) -> Result<(), SafeUiError> {
    validate_trusted_key(&dto)?;
    if let Some(existing) = keys.get(&dto.key_id) {
        if existing.algorithm != dto.algorithm || existing.public_key_hex != dto.public_key_hex {
            return Err(playbook_invalid(
                "Conflicting trusted key material found for the same key_id.",
            ));
        }
        // Revocation is sticky and cannot be cleared by a later override file.
        dto.revoked |= existing.revoked;
    }
    if keys
        .values()
        .any(|entry| entry.key_id != dto.key_id && entry.public_key_hex == dto.public_key_hex)
    {
        return Err(playbook_invalid(
            "Duplicate public_key_hex found across distinct key_id entries.",
        ));
    }
    keys.insert(dto.key_id.clone(), dto);
    Ok(())
}

fn validate_key_id(key_id: &str) -> Result<(), SafeUiError> {
    let trimmed = key_id.trim();
    if trimmed.is_empty() || trimmed != key_id {
        return Err(playbook_invalid(
            "Signing key identifier must be non-empty and trimmed.",
        ));
    }
    Ok(())
}

fn validate_trusted_key(key: &TrustedKeyDto) -> Result<(), SafeUiError> {
    validate_key_id(&key.key_id)?;
    if key.algorithm != "ed25519" {
        return Err(playbook_invalid(
            "Trusted signing key algorithm must be \"ed25519\".",
        ));
    }
    if key.public_key_hex.len() != 64
        || !key
            .public_key_hex
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(playbook_invalid(
            "Trusted signing key public_key_hex must be 64 lowercase hex characters.",
        ));
    }
    Ok(())
}

fn validate_system_file_attrs(uid: u32, mode: u32, is_file: bool) -> Result<(), SafeUiError> {
    if !is_file {
        return Err(playbook_invalid(
            "Trusted key or revocation path must be a regular file.",
        ));
    }
    if uid != 0 {
        return Err(playbook_invalid(
            "System trusted key or revocation file must be owned by root.",
        ));
    }
    if (mode & 0o020) != 0 || (mode & 0o002) != 0 {
        return Err(playbook_invalid(
            "System trusted key or revocation file must not be group- or world-writable.",
        ));
    }
    Ok(())
}

fn open_regular_nofollow(
    path: &Path,
    max_bytes: u64,
    required: bool,
    require_root_ownership: bool,
) -> Result<Option<String>, SafeUiError> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound && !required => return Ok(None),
        Err(_) => {
            return Err(playbook_invalid(
                "Trusted key or playbook file could not be opened safely.",
            ));
        }
    };

    let metadata = file
        .metadata()
        .map_err(|_| playbook_invalid("Failed to inspect trusted key or playbook metadata."))?;

    if require_root_ownership {
        validate_system_file_attrs(metadata.uid(), metadata.mode(), metadata.is_file())?;
    } else if !metadata.is_file() {
        return Err(playbook_invalid(
            "Trusted key or playbook path must be a regular file.",
        ));
    }

    if metadata.len() > max_bytes {
        return Err(playbook_invalid(
            "Trusted key or playbook file exceeds maximum allowed size.",
        ));
    }

    let mut contents = String::new();
    let bytes_read = file
        .take(max_bytes.saturating_add(1))
        .read_to_string(&mut contents)
        .map_err(|_| {
            playbook_invalid("Trusted key or playbook file could not be read as valid UTF-8.")
        })?;

    if (bytes_read as u64) > max_bytes {
        return Err(playbook_invalid(
            "Trusted key or playbook file exceeds maximum allowed size.",
        ));
    }

    Ok(Some(contents))
}

/// Strictly validates a playbook identifier against `[a-z0-9._-]+` without traversal segments.
pub(crate) fn validate_playbook_id(playbook_id: &str) -> Result<&str, SafeUiError> {
    if playbook_id.is_empty()
        || playbook_id.contains("..")
        || !playbook_id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
    {
        return Err(playbook_invalid(
            "Playbook identifier is empty or contains disallowed characters.",
        ));
    }
    Ok(playbook_id)
}

/// Scans `dir` for regular `.yaml` playbook files and returns all parsed playbooks sorted by ID.
///
/// Symlinks are ignored and never followed. Missing directories return [`ErrorCode::NotFound`].
/// Duplicate IDs, oversized files, or malformed YAML return [`ErrorCode::PlaybookInvalid`].
pub(crate) fn load_all_playbooks(dir: &Path) -> Result<Vec<Playbook>, SafeUiError> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if err.kind() == io::ErrorKind::NotFound => {
            return Err(SafeUiError::new(
                ErrorCode::NotFound,
                "Playbook catalog directory was not found.",
                false,
                None::<&str>,
                CORRELATION_ID,
            ));
        }
        Err(_) => {
            return Err(playbook_invalid(
                "Playbook catalog directory could not be read.",
            ));
        }
    };

    let mut yaml_paths: Vec<PathBuf> = Vec::new();
    for entry in entries {
        let entry = entry.map_err(|_| playbook_invalid("Failed to read catalog entry."))?;
        let path = entry.path();
        if path.extension().and_then(|ext| ext.to_str()) == Some("yaml") {
            yaml_paths.push(path);
        }
    }
    yaml_paths.sort();

    if yaml_paths.len() > MAX_CATALOG_PLAYBOOKS {
        return Err(playbook_invalid(
            "Playbook catalog exceeds maximum allowed file count.",
        ));
    }

    let mut seen_ids: BTreeSet<String> = BTreeSet::new();
    let mut playbooks = Vec::new();

    for path in yaml_paths {
        let sym_meta = fs::symlink_metadata(&path)
            .map_err(|_| playbook_invalid("Failed to inspect playbook catalog entry metadata."))?;
        if sym_meta.file_type().is_symlink() {
            continue;
        }
        let Some(raw_yaml) = open_regular_nofollow(&path, MAX_PLAYBOOK_FILE_BYTES, true, false)?
        else {
            continue;
        };
        let playbook = Playbook::from_yaml(&raw_yaml).map_err(SafeUiError::from_app_error)?;
        if !seen_ids.insert(playbook.id.clone()) {
            return Err(playbook_invalid(
                "Duplicate playbook identifier found in local catalog.",
            ));
        }
        playbooks.push(playbook);
    }

    playbooks.sort_by(|a, b| a.id.cmp(&b.id));
    Ok(playbooks)
}

/// Scans `dir` for regular `.yaml` playbook files and returns the unique match for `playbook_id`.
///
/// Symlinks are ignored and never followed. Missing directories or missing matches return
/// [`ErrorCode::NotFound`]. Invalid IDs, duplicate IDs, oversized files, or malformed YAML return
/// [`ErrorCode::PlaybookInvalid`].
pub(crate) fn load_playbook_by_id(dir: &Path, playbook_id: &str) -> Result<Playbook, SafeUiError> {
    let target_id = validate_playbook_id(playbook_id)?;
    let playbooks = load_all_playbooks(dir)?;
    playbooks
        .into_iter()
        .find(|playbook| playbook.id == target_id)
        .ok_or_else(|| {
            SafeUiError::new(
                ErrorCode::NotFound,
                "Requested playbook was not found in the local catalog.",
                false,
                None::<&str>,
                CORRELATION_ID,
            )
        })
}

fn playbook_invalid(message: impl Into<String>) -> SafeUiError {
    SafeUiError::new(
        ErrorCode::PlaybookInvalid,
        message,
        false,
        None::<&str>,
        CORRELATION_ID,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::symlink;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    const VALID_KEY_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "linux-doctor-trust-test-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");
        dir
    }

    fn valid_key_json(key_id: &str, algorithm: &str, revoked: bool) -> String {
        format!(
            r#"[{{"key_id":"{key_id}","algorithm":"{algorithm}","public_key_hex":"{VALID_KEY_HEX}","revoked":{revoked},"expires_at":4102444800000}}]"#
        )
    }

    fn sample_playbook_yaml(id: &str) -> String {
        format!(
            r#"id: {id}
version: "1.0.0"
title: "Sample test playbook"
description: "Used in unit tests for catalog resolution."
platforms:
  distro_ids: ["ubuntu", "debian"]
  architectures: ["x86_64"]
  init_systems: ["systemd"]
risk: low
requires_reboot: false
review_status: verified
operations:
  - id: inspect_step
    operation_id: systemd.user_service.inspect
    arguments:
      service_name: pipewire
    timeout_seconds: 15
    backup: none
"#
        )
    }

    #[test]
    fn from_cli_overrides_replaces_when_trusted_keys_set_and_merges_when_only_revoked_set() {
        let keys = PathBuf::from("/tmp/keys.json");
        let revoked = PathBuf::from("/tmp/revoked.json");

        let only_keys = TrustStoreConfig::from_cli_overrides(Some(keys.clone()), None);
        assert!(!only_keys.system_paths_enabled);
        assert_eq!(only_keys.override_keys_path, Some(keys.clone()));
        assert_eq!(only_keys.override_revocations_path, None);

        let both = TrustStoreConfig::from_cli_overrides(Some(keys.clone()), Some(revoked.clone()));
        assert!(!both.system_paths_enabled);
        assert_eq!(both.override_keys_path, Some(keys));
        assert_eq!(both.override_revocations_path, Some(revoked.clone()));

        let only_revoked = TrustStoreConfig::from_cli_overrides(None, Some(revoked.clone()));
        assert!(only_revoked.system_paths_enabled);
        assert_eq!(only_revoked.override_keys_path, None);
        assert_eq!(only_revoked.override_revocations_path, Some(revoked));

        let defaults = TrustStoreConfig::default();
        assert!(defaults.system_paths_enabled);
        assert_eq!(defaults.override_keys_path, None);
        assert_eq!(defaults.override_revocations_path, None);

        let repair_defaults = RepairPathsConfig::default();
        assert_eq!(repair_defaults.trust, defaults);
        assert_eq!(
            repair_defaults.playbooks_dir,
            PathBuf::from(SYSTEM_PLAYBOOKS_CATALOG_DIR)
        );
    }

    #[test]
    fn validate_trust_override_files_checks_each_explicit_override_strictly() {
        let dir = unique_temp_dir("override-validate");

        assert!(validate_trust_override_files(None, None).is_empty());

        let valid_keys = dir.join("trusted-keys.json");
        fs::write(&valid_keys, valid_key_json("k1", "ed25519", false)).expect("write valid keys");
        let valid_rev = dir.join("revoked-keys.json");
        fs::write(&valid_rev, r#"{"revoked_key_ids":["k1"]}"#).expect("write valid revocations");
        assert!(
            validate_trust_override_files(Some(&valid_keys), Some(&valid_rev)).is_empty(),
            "valid override files must produce no errors"
        );

        let missing = dir.join("missing.json");
        let link_keys = dir.join("link-keys.json");
        symlink(&valid_keys, &link_keys).expect("create symlink");
        let oversized = dir.join("oversized.json");
        let pad = " ".repeat(usize::try_from(MAX_TRUST_FILE_BYTES).expect("fits in usize") + 1);
        fs::write(&oversized, pad).expect("write oversized file");
        let bad_json = dir.join("bad.json");
        fs::write(&bad_json, r#"{"secret":"SUPER_SECRET_SENTINEL""#).expect("write bad json");
        let wrong_alg = dir.join("wrong-alg.json");
        fs::write(&wrong_alg, valid_key_json("k1", "rsa", false)).expect("write wrong alg");
        let bad_hex = dir.join("bad-hex.json");
        fs::write(
            &bad_hex,
            format!(
                r#"[{{"key_id":"k1","algorithm":"ed25519","public_key_hex":"{}","revoked":false,"expires_at":4102444800000}}]"#,
                VALID_KEY_HEX.to_ascii_uppercase()
            ),
        )
        .expect("write uppercase hex");
        let unknown_rev = dir.join("unknown-rev.json");
        fs::write(&unknown_rev, r#"{"unknown_field":["SECRET_REV"]}"#)
            .expect("write unknown field revocations");

        for bad_path in [
            &missing, &link_keys, &oversized, &bad_json, &wrong_alg, &bad_hex,
        ] {
            let errs = validate_trust_override_files(Some(bad_path), Some(&valid_rev));
            assert_eq!(errs.len(), 1, "expected 1 error for {bad_path:?}");
            assert_eq!(errs[0].0, "--trusted-keys");
            assert_eq!(errs[0].1.code, ErrorCode::PlaybookInvalid);
            assert!(!errs[0].1.message.contains("SUPER_SECRET_SENTINEL"));
            assert!(!errs[0].1.message.contains(VALID_KEY_HEX));
        }

        let rev_errs = validate_trust_override_files(Some(&valid_keys), Some(&unknown_rev));
        assert_eq!(rev_errs.len(), 1);
        assert_eq!(rev_errs[0].0, "--revoked-keys");
        assert_eq!(rev_errs[0].1.code, ErrorCode::PlaybookInvalid);
        assert!(!rev_errs[0].1.message.contains("SECRET_REV"));

        let both_errs = validate_trust_override_files(Some(&missing), Some(&unknown_rev));
        assert_eq!(both_errs.len(), 2);
        assert_eq!(both_errs[0].0, "--trusted-keys");
        assert_eq!(both_errs[1].0, "--revoked-keys");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_trusted_keys_returns_empty_when_no_sources_present() {
        let config = TrustStoreConfig {
            system_paths_enabled: false,
            override_keys_path: None,
            override_revocations_path: None,
        };
        let keys = load_trusted_keys(&config).expect("empty config should succeed");
        assert!(keys.is_empty());
    }

    #[test]
    fn load_trusted_keys_rejects_symlinks_oversized_and_bad_json() {
        let dir = unique_temp_dir("reject");

        let real_keys = dir.join("real-keys.json");
        fs::write(&real_keys, valid_key_json("k1", "ed25519", false)).expect("write real keys");
        let link_keys = dir.join("link-keys.json");
        symlink(&real_keys, &link_keys).expect("create symlink");
        let err = load_trusted_keys(&TrustStoreConfig::from_cli_overrides(Some(link_keys), None))
            .expect_err("symlink must be rejected");
        assert_eq!(err.code, ErrorCode::PlaybookInvalid);

        let oversized = dir.join("oversized.json");
        let pad = " ".repeat(usize::try_from(MAX_TRUST_FILE_BYTES).expect("fits in usize") + 1);
        fs::write(&oversized, pad).expect("write oversized file");
        let err = load_trusted_keys(&TrustStoreConfig::from_cli_overrides(Some(oversized), None))
            .expect_err("oversized file must be rejected");
        assert_eq!(err.code, ErrorCode::PlaybookInvalid);

        let bad_json = dir.join("bad.json");
        fs::write(&bad_json, "{not valid json").expect("write bad json");
        let err = load_trusted_keys(&TrustStoreConfig::from_cli_overrides(Some(bad_json), None))
            .expect_err("invalid json must be rejected");
        assert_eq!(err.code, ErrorCode::PlaybookInvalid);

        let wrong_alg = dir.join("wrong-alg.json");
        fs::write(&wrong_alg, valid_key_json("k1", "rsa", false)).expect("write wrong alg");
        let err = load_trusted_keys(&TrustStoreConfig::from_cli_overrides(Some(wrong_alg), None))
            .expect_err("non-ed25519 algorithm must be rejected");
        assert_eq!(err.code, ErrorCode::PlaybookInvalid);

        let bad_hex = dir.join("bad-hex.json");
        fs::write(
            &bad_hex,
            format!(
                r#"[{{"key_id":"k1","algorithm":"ed25519","public_key_hex":"{}","revoked":false,"expires_at":4102444800000}}]"#,
                VALID_KEY_HEX.to_ascii_uppercase()
            ),
        )
        .expect("write uppercase hex");
        let err = load_trusted_keys(&TrustStoreConfig::from_cli_overrides(Some(bad_hex), None))
            .expect_err("uppercase hex must be rejected");
        assert_eq!(err.code, ErrorCode::PlaybookInvalid);

        let missing = dir.join("does-not-exist.json");
        let err = load_trusted_keys(&TrustStoreConfig::from_cli_overrides(Some(missing), None))
            .expect_err("missing explicit override must fail closed");
        assert_eq!(err.code, ErrorCode::PlaybookInvalid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_trusted_keys_sticky_revocation_wins_over_override() {
        let dir = unique_temp_dir("revoke");
        let keys_path = dir.join("keys.json");
        let rev_path = dir.join("revoked.json");
        fs::write(&keys_path, valid_key_json("k1", "ed25519", false)).expect("write keys");
        fs::write(&rev_path, r#"{"revoked_key_ids":["k1"]}"#).expect("write revocations");

        let config = TrustStoreConfig::from_cli_overrides(Some(keys_path), Some(rev_path));
        let keys = load_trusted_keys(&config).expect("load keys with revocation");
        assert_eq!(keys.len(), 1);
        assert_eq!(keys[0].key_id, "k1");
        assert!(keys[0].revoked, "revocation must win over revoked:false");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_trusted_keys_rejects_duplicate_public_key_hex_across_distinct_key_ids() {
        let dir = unique_temp_dir("alias-reject");
        let aliased_path = dir.join("aliased.json");
        fs::write(
            &aliased_path,
            format!(
                r#"[
                    {{"key_id":"k1","algorithm":"ed25519","public_key_hex":"{VALID_KEY_HEX}","revoked":true,"expires_at":4102444800000}},
                    {{"key_id":"k2","algorithm":"ed25519","public_key_hex":"{VALID_KEY_HEX}","revoked":false,"expires_at":4102444800000}}
                ]"#
            ),
        )
        .expect("write aliased keys");

        let err = load_trusted_keys(&TrustStoreConfig::from_cli_overrides(
            Some(aliased_path),
            None,
        ))
        .expect_err("duplicate public_key_hex across distinct key_ids must fail");
        assert_eq!(err.code, ErrorCode::PlaybookInvalid);
        assert!(!err.message.contains(VALID_KEY_HEX));

        // Same key_id with matching algorithm and public_key_hex still merges with sticky revocation.
        let earlier = dir.join("earlier.json");
        let later = dir.join("later.json");
        fs::write(&earlier, valid_key_json("k1", "ed25519", true)).expect("write earlier keys");
        fs::write(&later, valid_key_json("k1", "ed25519", false)).expect("write later keys");
        let merged = load_trusted_keys_with_paths(
            EMBEDDED_TRUSTED_KEYS,
            &[earlier.as_path(), later.as_path()],
            &[],
            false,
        )
        .expect("same key_id merge must succeed");
        assert_eq!(merged.len(), 1);
        assert_eq!(merged[0].key_id, "k1");
        assert!(
            merged[0].revoked,
            "revoked:true must remain sticky on merge"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_system_file_metadata_rejects_non_root_and_group_or_world_writable() {
        assert!(validate_system_file_attrs(0, 0o100_644, true).is_ok());
        assert!(validate_system_file_attrs(0, 0o100_444, true).is_ok());

        for (uid, mode, is_file) in [
            (1000, 0o100_644, true),
            (0, 0o100_664, true),
            (0, 0o100_646, true),
            (0, 0o100_666, true),
            (0, 0o040_755, false),
        ] {
            let err = validate_system_file_attrs(uid, mode, is_file)
                .expect_err("unsafe metadata must be rejected");
            assert_eq!(err.code, ErrorCode::PlaybookInvalid);
        }
    }

    #[test]
    fn load_trusted_keys_fails_entire_store_when_one_system_file_is_invalid() {
        let dir = unique_temp_dir("fail-closed");
        let valid_keys = dir.join("trusted-keys.json");
        let invalid_revocations = dir.join("revoked-keys.json");
        fs::write(&valid_keys, valid_key_json("k1", "ed25519", false)).expect("write valid keys");
        fs::write(&invalid_revocations, r#"{"unknown_field":[]}"#).expect("write bad revocations");

        let err = load_trusted_keys_with_paths(
            EMBEDDED_TRUSTED_KEYS,
            &[valid_keys.as_path()],
            &[invalid_revocations.as_path()],
            false,
        )
        .expect_err("invalid revocation file must fail entire trust store");
        assert_eq!(err.code, ErrorCode::PlaybookInvalid);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn validate_playbook_id_rejects_traversal_and_invalid_chars() {
        for bad in ["", "../foo", "a/b", "a\0b", "a b", "UPPER", "a\\b", "a..b"] {
            let err = validate_playbook_id(bad).expect_err("invalid playbook id must fail");
            assert_eq!(err.code, ErrorCode::PlaybookInvalid, "id={bad:?}");
        }

        assert_eq!(
            validate_playbook_id("audio.restart_pipewire_user_service").expect("valid id"),
            "audio.restart_pipewire_user_service"
        );
    }

    #[test]
    fn load_playbook_by_id_finds_match_ignores_symlinks_and_rejects_duplicates() {
        let dir = unique_temp_dir("catalog");
        let external = unique_temp_dir("external");

        let valid_file = dir.join("01-valid.yaml");
        fs::write(&valid_file, sample_playbook_yaml("audio.test_valid")).expect("write valid yaml");

        let ext_file = external.join("sym.yaml");
        fs::write(&ext_file, sample_playbook_yaml("audio.symlink_only")).expect("write ext yaml");
        let sym_link = dir.join("02-sym.yaml");
        symlink(&ext_file, &sym_link).expect("create yaml symlink");

        let loaded = load_playbook_by_id(&dir, "audio.test_valid").expect("load valid playbook");
        assert_eq!(loaded.id, "audio.test_valid");

        let sym_err = load_playbook_by_id(&dir, "audio.symlink_only")
            .expect_err("symlinked playbook must be ignored");
        assert_eq!(sym_err.code, ErrorCode::NotFound);

        let missing_err = load_playbook_by_id(&dir, "audio.does_not_exist")
            .expect_err("missing playbook must return NotFound");
        assert_eq!(missing_err.code, ErrorCode::NotFound);

        let dup_file = dir.join("03-dup.yaml");
        fs::write(&dup_file, sample_playbook_yaml("audio.test_valid")).expect("write dup yaml");
        let dup_err = load_playbook_by_id(&dir, "audio.test_valid")
            .expect_err("duplicate playbook id must be rejected");
        assert_eq!(dup_err.code, ErrorCode::PlaybookInvalid);

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&external);
    }
}
