//! Public trust-store schema validation and persistence helpers for `ld-playbook-signer`.

use crate::io;
use ld_domain::UnixMillis;
use ld_playbooks::{TrustStore, TrustedKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

const MAX_KEY_ID_BYTES: usize = 128;

/// Public Ed25519 trust-store entry matching `ld-app-service`'s `TrustedKeyDto` schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedKeyEntry {
    /// Key identifier referenced by playbook signatures (`[a-z0-9._-]+`).
    pub key_id: String,
    /// Signature algorithm identifier (must be `"ed25519"`).
    pub algorithm: String,
    /// Lowercase 64-character hex-encoded Ed25519 public key (32 bytes).
    pub public_key_hex: String,
    /// Explicit revocation flag.
    pub revoked: bool,
    /// Expiry timestamp (UTC Unix ms).
    pub expires_at: UnixMillis,
}

/// Validates that `key_id` is trimmed, non-empty, at most 128 bytes, contains no `..`,
/// and consists strictly of `[a-z0-9._-]`.
///
/// # Errors
///
/// Returns a static error message if `key_id` violates any constraint.
pub fn validate_key_id(key_id: &str) -> Result<(), String> {
    let trimmed = key_id.trim();
    if trimmed.is_empty()
        || trimmed != key_id
        || key_id.len() > MAX_KEY_ID_BYTES
        || key_id.contains("..")
        || !key_id.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        })
    {
        return Err(
            "Key identifier must be trimmed, 1..=128 bytes, without '..', using [a-z0-9._-]."
                .to_owned(),
        );
    }
    Ok(())
}

/// Loads and validates a trust-store JSON array from `path`.
///
/// Requires `path` to be an existing regular non-symlink file `<= 64 KiB` containing a valid JSON
/// array of [`TrustedKeyEntry`] objects with unique `key_id`, `algorithm == "ed25519"`, and
/// lowercase 64-character hex `public_key_hex`.
///
/// # Errors
///
/// Returns a static error message if reading, parsing, or entry validation fails.
pub fn load_trust_file(path: &Path) -> Result<Vec<TrustedKeyEntry>, String> {
    let raw = io::read_regular_nofollow(path, io::MAX_TRUST_FILE_BYTES)?;
    let entries: Vec<TrustedKeyEntry> = serde_json::from_str(&raw)
        .map_err(|_| "Trust store file contains malformed JSON or invalid schema.".to_owned())?;

    validate_entries(&entries)?;

    Ok(entries)
}

/// Validates schema, key identifiers, algorithm, hex encoding, and uniqueness of both `key_id`
/// and `public_key_hex` across `entries`.
fn validate_entries(entries: &[TrustedKeyEntry]) -> Result<(), String> {
    let mut seen_ids = BTreeSet::new();
    let mut seen_pubkeys = BTreeSet::new();
    for entry in entries {
        validate_key_id(&entry.key_id)?;
        if entry.algorithm != "ed25519" {
            return Err("Trusted key algorithm must be \"ed25519\".".to_owned());
        }
        if io::decode_hex_exact::<32>(&entry.public_key_hex).is_none() {
            return Err(
                "Trusted key public_key_hex must be 64 lowercase hex characters.".to_owned(),
            );
        }
        if !seen_ids.insert(entry.key_id.as_str()) {
            return Err("Duplicate key_id found in trust store file.".to_owned());
        }
        if !seen_pubkeys.insert(entry.public_key_hex.as_str()) {
            return Err(
                "Duplicate public_key_hex found across distinct key_id entries in trust store file."
                    .to_owned(),
            );
        }
    }
    Ok(())
}

/// Sorts `entries` by `key_id`, pretty-prints JSON with a trailing newline, and writes atomically
/// to `path` with mode `0o644`.
///
/// # Errors
///
/// Returns a static error message if validation, serialization, or atomic file writing fails.
pub fn save_trust_file(path: &Path, entries: &[TrustedKeyEntry]) -> Result<(), String> {
    validate_entries(entries)?;

    let mut sorted = entries.to_vec();
    sorted.sort_by(|left, right| left.key_id.cmp(&right.key_id));

    let mut json = serde_json::to_string_pretty(&sorted)
        .map_err(|_| "Failed to serialize trust store entries to JSON.".to_owned())?;
    json.push('\n');

    io::write_atomic(path, json.as_bytes(), 0o644)
}

/// Converts validated trust-store entries into an [`ld_playbooks::TrustStore`].
///
/// # Errors
///
/// Returns an error string if duplicate `key_id` or aliased `public_key_hex` entries are present.
pub fn to_playbooks_trust_store(entries: &[TrustedKeyEntry]) -> Result<TrustStore, String> {
    TrustStore::new(entries.iter().map(|entry| TrustedKey {
        key_id: entry.key_id.clone(),
        algorithm: entry.algorithm.clone(),
        public_key_hex: entry.public_key_hex.clone(),
        revoked: entry.revoked,
        expires_at: entry.expires_at,
    }))
    .map_err(|err| err.message)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_domain::UnixMillis;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    const KEY_HEX_A: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const KEY_HEX_B: &str = "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210";

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-playbook-signer-trust-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn validate_key_id_accepts_safe_ids_and_rejects_invalid() {
        assert!(validate_key_id("release-2027-01").is_ok());
        assert!(validate_key_id("k_1.a").is_ok());

        let too_long = "a".repeat(129);
        for bad in [
            "",
            " padded",
            "padded ",
            "UPPER",
            "a..b",
            "a/b",
            too_long.as_str(),
        ] {
            assert!(
                validate_key_id(bad).is_err(),
                "expected key_id {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn load_trust_file_validates_schema_duplicates_and_hex() {
        let dir = unique_temp_dir("schema");

        // Missing file must fail.
        let missing = dir.join("missing.json");
        assert!(load_trust_file(&missing).is_err());

        // Empty array is valid.
        let empty = dir.join("empty.json");
        fs::write(&empty, "[]\n").expect("write empty");
        assert_eq!(load_trust_file(&empty).expect("empty ok"), vec![]);

        // Malformed JSON rejected.
        let bad_json = dir.join("bad.json");
        fs::write(&bad_json, "{not-json").expect("write bad json");
        assert!(load_trust_file(&bad_json).is_err());

        // Unknown field rejected.
        let unknown = dir.join("unknown.json");
        fs::write(
            &unknown,
            format!(
                r#"[{{"key_id":"k1","algorithm":"ed25519","public_key_hex":"{KEY_HEX_A}","revoked":false,"expires_at":4102444800000,"extra":true}}]"#
            ),
        )
        .expect("write unknown");
        assert!(load_trust_file(&unknown).is_err());

        // Non-ed25519 algorithm rejected.
        let wrong_alg = dir.join("wrong-alg.json");
        fs::write(
            &wrong_alg,
            format!(
                r#"[{{"key_id":"k1","algorithm":"rsa","public_key_hex":"{KEY_HEX_A}","revoked":false,"expires_at":4102444800000}}]"#
            ),
        )
        .expect("write wrong alg");
        assert!(load_trust_file(&wrong_alg).is_err());

        // Uppercase hex rejected.
        let upper_hex = dir.join("upper-hex.json");
        fs::write(
            &upper_hex,
            format!(
                r#"[{{"key_id":"k1","algorithm":"ed25519","public_key_hex":"{}","revoked":false,"expires_at":4102444800000}}]"#,
                KEY_HEX_A.to_ascii_uppercase()
            ),
        )
        .expect("write upper hex");
        assert!(load_trust_file(&upper_hex).is_err());

        // Short hex rejected.
        let short_hex = dir.join("short-hex.json");
        fs::write(
            &short_hex,
            r#"[{"key_id":"k1","algorithm":"ed25519","public_key_hex":"deadbeef","revoked":false,"expires_at":4102444800000}]"#,
        )
        .expect("write short hex");
        assert!(load_trust_file(&short_hex).is_err());

        // Duplicate key_id rejected.
        let dup = dir.join("dup.json");
        fs::write(
            &dup,
            format!(
                r#"[
                    {{"key_id":"k1","algorithm":"ed25519","public_key_hex":"{KEY_HEX_A}","revoked":false,"expires_at":4102444800000}},
                    {{"key_id":"k1","algorithm":"ed25519","public_key_hex":"{KEY_HEX_B}","revoked":false,"expires_at":4102444800000}}
                ]"#
            ),
        )
        .expect("write dup");
        assert!(load_trust_file(&dup).is_err());

        // save_trust_file sorts by key_id, writes trailing newline, sets mode 0o644.
        let entries = vec![
            TrustedKeyEntry {
                key_id: "release-2027-02".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_hex: KEY_HEX_B.to_owned(),
                revoked: true,
                expires_at: UnixMillis(4_102_444_800_000),
            },
            TrustedKeyEntry {
                key_id: "release-2027-01".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_hex: KEY_HEX_A.to_owned(),
                revoked: false,
                expires_at: UnixMillis(4_102_444_800_000),
            },
        ];
        let out = dir.join("saved.json");
        save_trust_file(&out, &entries).expect("save trust file");
        let mode = fs::metadata(&out).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o644, "trust file mode must be 0o644");
        let raw = fs::read_to_string(&out).expect("read saved");
        assert!(
            raw.ends_with('\n'),
            "saved trust file must end with newline"
        );

        let loaded = load_trust_file(&out).expect("reload saved");
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].key_id, "release-2027-01");
        assert_eq!(loaded[1].key_id, "release-2027-02");

        // Conversion to ld_playbooks::TrustStore succeeds and preserves entries.
        let _store = to_playbooks_trust_store(&loaded).expect("valid trust store");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_and_save_reject_duplicate_public_key_hex_across_distinct_key_ids() {
        let dir = unique_temp_dir("dup-pubkey");
        let aliased = vec![
            TrustedKeyEntry {
                key_id: "release-2027-01".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_hex: KEY_HEX_A.to_owned(),
                revoked: true,
                expires_at: UnixMillis(4_102_444_800_000),
            },
            TrustedKeyEntry {
                key_id: "release-2027-alias".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_hex: KEY_HEX_A.to_owned(),
                revoked: false,
                expires_at: UnixMillis(4_102_444_800_000),
            },
        ];

        let saved_path = dir.join("aliased-save.json");
        let err = save_trust_file(&saved_path, &aliased).expect_err("save must reject alias");
        assert!(!err.contains(KEY_HEX_A), "error must not echo key hex");
        assert!(!saved_path.exists(), "rejected save must not write file");

        let loaded_path = dir.join("aliased-load.json");
        fs::write(
            &loaded_path,
            format!(
                r#"[
                    {{"key_id":"release-2027-01","algorithm":"ed25519","public_key_hex":"{KEY_HEX_A}","revoked":true,"expires_at":4102444800000}},
                    {{"key_id":"release-2027-alias","algorithm":"ed25519","public_key_hex":"{KEY_HEX_A}","revoked":false,"expires_at":4102444800000}}
                ]"#
            ),
        )
        .expect("write aliased json");
        let err = load_trust_file(&loaded_path).expect_err("load must reject alias");
        assert!(!err.contains(KEY_HEX_A), "error must not echo key hex");

        let _ = fs::remove_dir_all(&dir);
    }
}
