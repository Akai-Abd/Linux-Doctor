//! Content signature verification, trust store, and playbook/article validation (`ADR-007`).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use ld_domain::{AppError, ErrorCode, RepairRisk, ReviewStatus, UnixMillis};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::protocol::KnowledgeArticle;

/// Allowlisted signature algorithms for trusted remote content (`ADR-007`).
pub const ALLOWED_SIGNATURE_ALGORITHMS: &[&str] = &["ed25519"];

/// Detached cryptographic signature metadata attached to reviewed remote content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ContentSignature {
    /// Signature algorithm (must be in [`ALLOWED_SIGNATURE_ALGORITHMS`]).
    pub algorithm: String,
    /// Signing key ID matching a trusted entry in [`ContentTrustStore`].
    pub key_id: String,
    /// Base64-encoded signature bytes.
    pub signature_b64: String,
    /// Signing timestamp (UTC Unix ms).
    pub signed_at: UnixMillis,
    /// Optional signature expiry timestamp (UTC Unix ms).
    pub expires_at: Option<UnixMillis>,
}

/// Optional deprecation notice blocking automatic execution of superseded content.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeprecationNotice {
    /// Human-readable reason for deprecation.
    pub reason: String,
    /// Optional replacement playbook/article ID.
    pub replacement_id: Option<String>,
    /// Deprecation timestamp (UTC Unix ms).
    pub deprecated_at: UnixMillis,
}

/// Signed remote playbook envelope fetched from `GET /api/v1/playbooks/{id}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedPlaybookEnvelope {
    /// Playbook identifier.
    pub id: String,
    /// Semantic version string.
    pub version: String,
    /// Declarative YAML playbook body.
    pub content_yaml: String,
    /// Lowercase hex SHA-256 digest of `content_yaml`.
    pub content_hash: String,
    /// Review status (`ReviewStatus::Verified` required).
    pub review_status: ReviewStatus,
    /// Optional deprecation notice (blocks use when present).
    pub deprecation: Option<DeprecationNotice>,
    /// Playbook risk level.
    pub risk: RepairRisk,
    /// Supported distribution IDs.
    pub compatible_platforms: Vec<String>,
    /// Detached signature covering `content_hash`.
    pub signature: ContentSignature,
    /// Fetch timestamp (UTC Unix ms).
    pub fetched_at: UnixMillis,
    /// Optional cache expiry timestamp (UTC Unix ms).
    pub expires_at: Option<UnixMillis>,
}

/// Trusted public signing key record with validity window and revocation flag.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// Unique key identifier.
    pub key_id: String,
    /// Algorithm identifier (e.g., `"ed25519"`).
    pub algorithm: String,
    /// Raw public key bytes.
    pub public_key_bytes: Vec<u8>,
    /// Start of key validity window (UTC Unix ms).
    pub not_before: UnixMillis,
    /// Optional end of key validity window (UTC Unix ms).
    pub not_after: Option<UnixMillis>,
    /// Whether this key has been revoked.
    pub revoked: bool,
}

/// In-memory trust store supporting key rotation, expiry windows, and revocations.
#[derive(Debug, Clone, Default)]
pub struct ContentTrustStore {
    keys: HashMap<String, TrustedKey>,
    revoked_ids: HashSet<String>,
}

impl ContentTrustStore {
    /// Creates an empty trust store (fails closed until trusted release keys are loaded).
    pub fn new() -> Self {
        Self::default()
    }

    /// Inserts or replaces a trusted public key.
    pub fn add_key(&mut self, key: TrustedKey) {
        if key.revoked {
            self.revoked_ids.insert(key.key_id.clone());
        }
        self.keys.insert(key.key_id.clone(), key);
    }

    /// Marks a key ID as revoked.
    pub fn revoke_key(&mut self, key_id: &str) {
        self.revoked_ids.insert(key_id.to_owned());
        if let Some(key) = self.keys.get_mut(key_id) {
            key.revoked = true;
        }
    }

    /// Resolves a key if it exists, matches algorithm, is not revoked, and is valid at `now`.
    ///
    /// # Errors
    ///
    /// Returns `ErrorCode::PlaybookInvalid` when the key is unknown, weak, revoked, or expired.
    pub fn lookup_valid_key(
        &self,
        signature: &ContentSignature,
        now: UnixMillis,
    ) -> Result<&TrustedKey, AppError> {
        if !ALLOWED_SIGNATURE_ALGORITHMS.contains(&signature.algorithm.as_str()) {
            return Err(playbook_invalid(
                "Unsupported or disallowed signature algorithm.",
            ));
        }
        if signature.signature_b64.trim().is_empty() {
            return Err(playbook_invalid("Content signature is missing or empty."));
        }
        if let Some(expires_at) = signature.expires_at
            && now.0 >= expires_at.0
        {
            return Err(playbook_invalid("Content signature has expired."));
        }
        if self.revoked_ids.contains(&signature.key_id) {
            return Err(playbook_invalid("Signing key has been revoked."));
        }
        let key = self
            .keys
            .get(&signature.key_id)
            .ok_or_else(|| playbook_invalid("Signing key is not in the trust store."))?;
        if key.revoked {
            return Err(playbook_invalid("Signing key has been revoked."));
        }
        if key.algorithm != signature.algorithm {
            return Err(playbook_invalid(
                "Signature algorithm does not match trusted key.",
            ));
        }
        if now.0 < key.not_before.0 {
            return Err(playbook_invalid("Signing key is not yet valid."));
        }
        if let Some(not_after) = key.not_after
            && now.0 >= not_after.0
        {
            return Err(playbook_invalid("Signing key has expired."));
        }
        Ok(key)
    }
}

/// Cryptographic signature verification trait.
///
/// The workspace intentionally ships [`DenyAllSignatureVerifier`] as the fail-closed
/// production default until an audited Ed25519 dependency is approved and locked.
pub trait SignatureVerifier: Send + Sync {
    /// Verifies `signature` over `content_hash_hex` using `key`.
    ///
    /// # Errors
    ///
    /// Returns `ErrorCode::PlaybookInvalid` if cryptographic verification fails.
    fn verify(
        &self,
        key: &TrustedKey,
        content_hash_hex: &str,
        signature: &ContentSignature,
    ) -> Result<(), AppError>;
}

/// Fail-closed default verifier rejecting all remote signatures until Ed25519 is wired.
#[derive(Debug, Clone, Copy, Default)]
pub struct DenyAllSignatureVerifier;

impl SignatureVerifier for DenyAllSignatureVerifier {
    fn verify(
        &self,
        _key: &TrustedKey,
        _content_hash_hex: &str,
        _signature: &ContentSignature,
    ) -> Result<(), AppError> {
        Err(playbook_invalid(
            "Remote signature verification is disabled until an Ed25519 verifier is configured.",
        ))
    }
}

/// Computes the lowercase hexadecimal SHA-256 digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Validates review status, deprecation, content hash, signature, and YAML structure of a playbook.
///
/// # Errors
///
/// Returns `ErrorCode::PlaybookDeprecated` if deprecated, or `ErrorCode::PlaybookInvalid`
/// on hash mismatch, unverified status, untrusted/expired/revoked key, failed signature, or invalid YAML.
pub fn verify_playbook_envelope<V: SignatureVerifier>(
    envelope: &SignedPlaybookEnvelope,
    expected_id: &str,
    trust_store: &ContentTrustStore,
    verifier: &V,
    now: UnixMillis,
) -> Result<(), AppError> {
    if envelope.id != expected_id {
        return Err(playbook_invalid(
            "Playbook identifier does not match requested ID.",
        ));
    }
    if envelope.review_status == ReviewStatus::Deprecated || envelope.deprecation.is_some() {
        return Err(AppError {
            code: ErrorCode::PlaybookDeprecated,
            message: "Playbook is deprecated and blocked from automated use.".to_owned(),
            retryable: false,
            user_action: Some("Review documentation for a newer verified replacement.".to_owned()),
            correlation_id: "ld-knowledge-trust".to_owned(),
            details: None,
        });
    }
    if envelope.review_status != ReviewStatus::Verified {
        return Err(playbook_invalid("Only verified playbooks may be accepted."));
    }
    if let Some(expires_at) = envelope.expires_at
        && now.0 >= expires_at.0
    {
        return Err(playbook_invalid("Playbook envelope has expired."));
    }

    let computed_hash = sha256_hex(envelope.content_yaml.as_bytes());
    if !constant_time_eq_ascii(computed_hash.as_bytes(), envelope.content_hash.as_bytes()) {
        return Err(playbook_invalid("Playbook content hash mismatch."));
    }

    let key = trust_store.lookup_valid_key(&envelope.signature, now)?;
    verifier.verify(key, &computed_hash, &envelope.signature)?;

    validate_playbook_yaml(&envelope.content_yaml, &envelope.id, &envelope.version)
}

/// Validates review status, SHA-256 content hash, and optional signature of a knowledge article.
///
/// # Errors
///
/// Returns `ErrorCode::PlaybookInvalid` if unverified, hash-mismatched, or signature fails.
pub fn verify_article_trust<V: SignatureVerifier>(
    article: &KnowledgeArticle,
    expected_id: &str,
    trust_store: &ContentTrustStore,
    verifier: &V,
    now: UnixMillis,
) -> Result<(), AppError> {
    if article.id != expected_id {
        return Err(playbook_invalid(
            "Article identifier does not match requested ID.",
        ));
    }
    if article.review_status == ReviewStatus::Deprecated {
        return Err(AppError {
            code: ErrorCode::PlaybookDeprecated,
            message: "Knowledge article is deprecated.".to_owned(),
            retryable: false,
            user_action: None,
            correlation_id: "ld-knowledge-trust".to_owned(),
            details: None,
        });
    }
    if article.review_status != ReviewStatus::Verified {
        return Err(playbook_invalid(
            "Only verified knowledge articles may be trusted.",
        ));
    }
    let computed_hash = sha256_hex(article.body_markdown.as_bytes());
    if !constant_time_eq_ascii(computed_hash.as_bytes(), article.content_hash.as_bytes()) {
        return Err(playbook_invalid("Article content hash mismatch."));
    }
    if let Some(sig) = &article.signature {
        let key = trust_store.lookup_valid_key(sig, now)?;
        verifier.verify(key, &computed_hash, sig)?;
    }
    Ok(())
}

fn validate_playbook_yaml(
    yaml: &str,
    expected_id: &str,
    expected_version: &str,
) -> Result<(), AppError> {
    let parsed: serde_yaml_ng::Value = serde_yaml_ng::from_str(yaml)
        .map_err(|_| playbook_invalid("Playbook YAML could not be parsed."))?;
    let map = parsed
        .as_mapping()
        .ok_or_else(|| playbook_invalid("Playbook YAML root must be a mapping."))?;
    let id = map
        .get(serde_yaml_ng::Value::String("id".to_owned()))
        .and_then(serde_yaml_ng::Value::as_str)
        .ok_or_else(|| playbook_invalid("Playbook YAML missing string 'id'."))?;
    let version = map
        .get(serde_yaml_ng::Value::String("version".to_owned()))
        .and_then(serde_yaml_ng::Value::as_str)
        .ok_or_else(|| playbook_invalid("Playbook YAML missing string 'version'."))?;
    if id != expected_id || version != expected_version {
        return Err(playbook_invalid(
            "Playbook YAML id/version does not match envelope.",
        ));
    }
    let ops = map
        .get(serde_yaml_ng::Value::String("operations".to_owned()))
        .and_then(serde_yaml_ng::Value::as_sequence)
        .ok_or_else(|| playbook_invalid("Playbook YAML missing 'operations' sequence."))?;
    if ops.is_empty() {
        return Err(playbook_invalid(
            "Playbook YAML must declare at least one operation.",
        ));
    }
    Ok(())
}

fn constant_time_eq_ascii(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (a, b) in left.iter().zip(right.iter()) {
        diff |= a ^ b;
    }
    diff == 0
}

fn playbook_invalid(message: &str) -> AppError {
    AppError {
        code: ErrorCode::PlaybookInvalid,
        message: message.to_owned(),
        retryable: false,
        user_action: Some(
            "Do not execute untrusted content; verify repository updates.".to_owned(),
        ),
        correlation_id: "ld-knowledge-trust".to_owned(),
        details: None,
    }
}
