//! Content signature verification, trust store, and playbook/article validation (`ADR-007`).

use std::collections::{HashMap, HashSet};
use std::fmt::Write as _;

use ed25519_dalek::{Signature, VerifyingKey};
use ld_domain::{AppError, ErrorCode, RepairRisk, ReviewStatus, UnixMillis};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::protocol::{KnowledgeArticle, validate_base_url};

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
    /// Detached signature covering [`canonical_playbook_digest`] (not just raw YAML).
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

    /// Inserts a trusted public key, rejecting duplicate `key_id` or duplicate public key bytes.
    ///
    /// # Errors
    ///
    /// Returns `ErrorCode::PlaybookInvalid` if `key_id` is already present (or revoked) or if
    /// `public_key_bytes` already exists under another `key_id`.
    pub fn add_key(&mut self, key: TrustedKey) -> Result<(), AppError> {
        if self.keys.contains_key(&key.key_id) || self.revoked_ids.contains(&key.key_id) {
            return Err(playbook_invalid(
                "Duplicate or previously revoked signing key_id is rejected.",
            ));
        }
        if self
            .keys
            .values()
            .any(|existing| existing.public_key_bytes == key.public_key_bytes)
        {
            return Err(playbook_invalid(
                "Duplicate public key bytes found across distinct signing key_id entries.",
            ));
        }
        if key.revoked {
            self.revoked_ids.insert(key.key_id.clone());
        }
        self.keys.insert(key.key_id.clone(), key);
        Ok(())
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
    /// Verifies `signature` over `signed_digest_hex` using `key`.
    ///
    /// For playbooks, callers pass [`canonical_playbook_digest`] so envelope metadata
    /// (`id`, `version`, `content_hash`, `review_status`, `risk`, `compatible_platforms`,
    /// `expires_at`, and signature metadata) is bound to the signature. For articles,
    /// callers pass `content_hash`.
    ///
    /// # Errors
    ///
    /// Returns `ErrorCode::PlaybookInvalid` if cryptographic verification fails.
    fn verify(
        &self,
        key: &TrustedKey,
        signed_digest_hex: &str,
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

/// Pure-Rust strict Ed25519 signature verifier (`ADR-007`).
///
/// The signed message is the UTF-8 bytes of `signed_digest_hex` (for playbooks,
/// [`canonical_playbook_digest`]; for articles, `content_hash`). Requires
/// `algorithm == "ed25519"`, a 32-byte raw public key, and a strict RFC 4648 padded
/// standard base64-encoded 64-byte signature (no whitespace, no URL-safe alphabet, and
/// canonical zero padding bits). Verifies with [`VerifyingKey::verify_strict`] to reject
/// malleable signatures and small-order keys.
#[derive(Debug, Clone, Copy, Default)]
pub struct Ed25519SignatureVerifier;

impl SignatureVerifier for Ed25519SignatureVerifier {
    fn verify(
        &self,
        key: &TrustedKey,
        signed_digest_hex: &str,
        signature: &ContentSignature,
    ) -> Result<(), AppError> {
        if key.revoked {
            return Err(playbook_invalid("Signing key has been revoked."));
        }
        if key.algorithm != "ed25519" || signature.algorithm != "ed25519" {
            return Err(playbook_invalid(
                "Ed25519 verifier only accepts algorithm \"ed25519\".",
            ));
        }
        let pk_bytes: [u8; 32] = key.public_key_bytes.as_slice().try_into().map_err(|_| {
            playbook_invalid("Trusted Ed25519 public key must be exactly 32 bytes.")
        })?;
        let sig_vec = decode_base64_strict(&signature.signature_b64)
            .ok_or_else(|| playbook_invalid("Content signature is not strict RFC 4648 base64."))?;
        let sig_bytes: [u8; 64] = sig_vec
            .as_slice()
            .try_into()
            .map_err(|_| playbook_invalid("Ed25519 signature must decode to exactly 64 bytes."))?;
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
            .map_err(|_| playbook_invalid("Trusted Ed25519 public key bytes are invalid."))?;
        let parsed_sig = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(signed_digest_hex.as_bytes(), &parsed_sig)
            .map_err(|_| playbook_invalid("Ed25519 content signature verification failed."))
    }
}

fn decode_base64_char(byte: u8) -> Option<u8> {
    match byte {
        b'A'..=b'Z' => Some(byte - b'A'),
        b'a'..=b'z' => Some(byte - b'a' + 26),
        b'0'..=b'9' => Some(byte - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

fn decode_base64_strict(input: &str) -> Option<Vec<u8>> {
    let bytes = input.as_bytes();
    if bytes.is_empty() || !bytes.len().is_multiple_of(4) {
        return None;
    }
    let last_idx = bytes.len() / 4 - 1;
    let mut out = Vec::with_capacity((bytes.len() / 4) * 3);

    for (idx, chunk) in bytes.chunks_exact(4).enumerate() {
        let is_last = idx == last_idx;
        let c0 = decode_base64_char(chunk[0])?;
        let c1 = decode_base64_char(chunk[1])?;
        match (chunk[2], chunk[3]) {
            (b'=', b'=') if is_last => {
                if c1 & 0x0f != 0 {
                    return None;
                }
                out.push((c0 << 2) | (c1 >> 4));
            }
            (b2, b'=') if is_last => {
                let c2 = decode_base64_char(b2)?;
                if c2 & 0x03 != 0 {
                    return None;
                }
                out.push((c0 << 2) | (c1 >> 4));
                out.push((c1 << 4) | (c2 >> 2));
            }
            (b2, b3) => {
                let c2 = decode_base64_char(b2)?;
                let c3 = decode_base64_char(b3)?;
                out.push((c0 << 2) | (c1 >> 4));
                out.push((c1 << 4) | (c2 >> 2));
                out.push((c2 << 6) | c3);
            }
        }
    }
    Some(out)
}

/// Computes a deterministic SHA-256 hex digest binding playbook metadata and `content_hash`.
///
/// Excludes `fetched_at` (client-observed time) while binding `id`, `version`,
/// `content_hash`, `review_status`, `deprecation`, `risk`, `compatible_platforms`, `expires_at`,
/// and signature metadata (`key_id`, `algorithm`, `signed_at`, `signature_expires_at`).
///
/// # Panics
///
/// Panics only if `serde_json` fails to serialize plain string/integer/enum fields.
pub fn canonical_playbook_digest(envelope: &SignedPlaybookEnvelope) -> String {
    #[derive(Serialize)]
    struct CanonicalPlaybookSigningPayload<'a> {
        id: &'a str,
        version: &'a str,
        content_hash: &'a str,
        review_status: ReviewStatus,
        deprecation: Option<&'a DeprecationNotice>,
        risk: RepairRisk,
        compatible_platforms: &'a [String],
        expires_at: Option<UnixMillis>,
        key_id: &'a str,
        algorithm: &'a str,
        signed_at: UnixMillis,
        signature_expires_at: Option<UnixMillis>,
    }

    let payload = CanonicalPlaybookSigningPayload {
        id: &envelope.id,
        version: &envelope.version,
        content_hash: &envelope.content_hash,
        review_status: envelope.review_status,
        deprecation: envelope.deprecation.as_ref(),
        risk: envelope.risk,
        compatible_platforms: &envelope.compatible_platforms,
        expires_at: envelope.expires_at,
        key_id: &envelope.signature.key_id,
        algorithm: &envelope.signature.algorithm,
        signed_at: envelope.signature.signed_at,
        signature_expires_at: envelope.signature.expires_at,
    };
    let canonical_json =
        serde_json::to_vec(&payload).expect("canonical playbook signing payload serializes");
    sha256_hex(&canonical_json)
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

    let signing_digest = canonical_playbook_digest(envelope);
    let key = trust_store.lookup_valid_key(&envelope.signature, now)?;
    verifier.verify(key, &signing_digest, &envelope.signature)?;

    validate_playbook_yaml(&envelope.content_yaml, envelope)
}

/// Computes a deterministic SHA-256 hex digest binding article metadata, `content_hash`, and signature metadata.
///
/// # Panics
///
/// Panics only if `serde_json` fails to serialize plain string/integer/enum/value fields.
pub fn canonical_article_digest(
    article: &KnowledgeArticle,
    signature: &ContentSignature,
) -> String {
    #[derive(Serialize)]
    struct CanonicalArticleSigningPayload<'a> {
        id: &'a str,
        title: &'a str,
        summary: &'a str,
        content_hash: &'a str,
        source: &'a str,
        source_url: Option<&'a str>,
        license: Option<&'a str>,
        review_status: ReviewStatus,
        updated_at: UnixMillis,
        compatibility: &'a serde_json::Value,
        key_id: &'a str,
        algorithm: &'a str,
        signed_at: UnixMillis,
        signature_expires_at: Option<UnixMillis>,
    }

    let payload = CanonicalArticleSigningPayload {
        id: &article.id,
        title: &article.title,
        summary: &article.summary,
        content_hash: &article.content_hash,
        source: &article.source,
        source_url: article.source_url.as_deref(),
        license: article.license.as_deref(),
        review_status: article.review_status,
        updated_at: article.updated_at,
        compatibility: &article.compatibility,
        key_id: &signature.key_id,
        algorithm: &signature.algorithm,
        signed_at: signature.signed_at,
        signature_expires_at: signature.expires_at,
    };
    let canonical_json =
        serde_json::to_vec(&payload).expect("canonical article signing payload serializes");
    sha256_hex(&canonical_json)
}

/// Validates review status, SHA-256 content hash, and required signature of a knowledge article.
///
/// # Errors
///
/// Returns `ErrorCode::PlaybookInvalid` if unverified, unsigned, hash-mismatched, or signature fails.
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
    if let Some(source_url) = &article.source_url {
        validate_base_url(source_url).map_err(|_| {
            playbook_invalid(
                "Article source_url must be a valid https:// URL without userinfo, query, fragment, trailing slash, or control characters.",
            )
        })?;
    }
    let computed_hash = sha256_hex(article.body_markdown.as_bytes());
    if !constant_time_eq_ascii(computed_hash.as_bytes(), article.content_hash.as_bytes()) {
        return Err(playbook_invalid("Article content hash mismatch."));
    }
    let sig = article.signature.as_ref().ok_or_else(|| {
        playbook_invalid(
            "Verified knowledge article is missing a required cryptographic signature.",
        )
    })?;
    let signing_digest = canonical_article_digest(article, sig);
    let key = trust_store.lookup_valid_key(sig, now)?;
    verifier.verify(key, &signing_digest, sig)?;
    Ok(())
}

const DISALLOWED_SHELL_FIELDS: &[&str] = &[
    "shell",
    "command",
    "cmd",
    "script",
    "exec",
    "bash",
    "sh",
    "raw_command",
];

fn validate_playbook_yaml(yaml: &str, envelope: &SignedPlaybookEnvelope) -> Result<(), AppError> {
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
    if id != envelope.id || version != envelope.version {
        return Err(playbook_invalid(
            "Playbook YAML id/version does not match envelope.",
        ));
    }
    if let Some(yaml_risk) = map.get(serde_yaml_ng::Value::String("risk".to_owned())) {
        let parsed_risk: RepairRisk = serde_yaml_ng::from_value(yaml_risk.clone())
            .map_err(|_| playbook_invalid("Playbook YAML has invalid 'risk' value."))?;
        if parsed_risk != envelope.risk {
            return Err(playbook_invalid(
                "Playbook YAML risk does not match envelope metadata.",
            ));
        }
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
    for op in ops {
        let op_map = op
            .as_mapping()
            .ok_or_else(|| playbook_invalid("Each playbook operation entry must be a mapping."))?;
        if op_map.keys().any(|key| {
            key.as_str().is_some_and(|name| {
                let lower = name.to_ascii_lowercase();
                DISALLOWED_SHELL_FIELDS.contains(&lower.as_str())
            })
        }) {
            return Err(playbook_invalid(
                "Playbook operations must not include arbitrary shell or script fields.",
            ));
        }
        let step_id = op_map
            .get(serde_yaml_ng::Value::String("id".to_owned()))
            .and_then(serde_yaml_ng::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| playbook_invalid("Playbook operation missing non-empty 'id'."))?;
        let operation_id = op_map
            .get(serde_yaml_ng::Value::String("operation_id".to_owned()))
            .and_then(serde_yaml_ng::Value::as_str)
            .filter(|s| !s.trim().is_empty())
            .ok_or_else(|| {
                playbook_invalid("Playbook operation missing non-empty 'operation_id' (ADR-007).")
            })?;
        if step_id.chars().any(char::is_control) || operation_id.chars().any(char::is_control) {
            return Err(playbook_invalid(
                "Playbook operation identifiers must not contain control characters.",
            ));
        }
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
