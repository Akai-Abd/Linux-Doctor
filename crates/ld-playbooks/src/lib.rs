//! Declarative YAML playbook schema, trust store, signature gate, and plan digest (ADR-007).

use ed25519_dalek::{Signature, VerifyingKey};
use ld_agent_protocol::is_valid_operation_id;
use ld_domain::{AppError, ErrorCode, InitSystem, RepairRisk, ReviewStatus, UnixMillis};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

/// Explicitly prohibited generic execution operation identifiers (ADR-003, TDD §8.2).
const PROHIBITED_OPERATIONS: &[&str] = &[
    "shell.run",
    "command.execute",
    "write_arbitrary_file",
    "delete_path",
];

/// Canonical declarative repair playbook matching `playbooks/schemas/playbook.schema.json`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Playbook {
    /// Stable playbook identifier (`[a-z0-9._-]+`).
    pub id: String,
    /// Semantic version string.
    pub version: String,
    /// Human-readable title.
    pub title: String,
    /// Human-readable summary of expected changes.
    pub description: String,
    /// Supported target platforms.
    pub platforms: PlaybookPlatforms,
    /// Highest risk level among included operations.
    pub risk: RepairRisk,
    /// Whether a reboot is required after verification.
    pub requires_reboot: bool,
    /// Review/publication status (`ADR-009`).
    pub review_status: ReviewStatus,
    /// Optional deprecation metadata.
    #[serde(default)]
    pub deprecation: Option<DeprecationInfo>,
    /// Evidence freshness requirements justifying this playbook.
    #[serde(default)]
    pub evidence_requirements: Vec<EvidenceRequirement>,
    /// Ordered allowlisted operations.
    pub operations: Vec<PlaybookStep>,
    /// Detached metadata signature over canonical playbook bytes (without `signature`).
    #[serde(default)]
    pub signature: Option<PlaybookSignature>,
}

impl Playbook {
    /// Parses a YAML playbook document strictly (rejecting unknown fields).
    ///
    /// # Errors
    ///
    /// Returns `PlaybookInvalid` if YAML syntax or schema structure is invalid.
    pub fn from_yaml(input: &str) -> Result<Self, AppError> {
        serde_yaml_ng::from_str(input).map_err(|_| {
            playbook_error(
                ErrorCode::PlaybookInvalid,
                "Playbook YAML is malformed or contains unknown fields.",
            )
        })
    }
}

/// Platform compatibility constraints declared by a playbook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybookPlatforms {
    /// Supported `/etc/os-release` IDs (e.g., `"fedora"`, `"ubuntu"`).
    pub distro_ids: Vec<String>,
    /// Supported CPU architectures (e.g., `"x86_64"`, `"aarch64"`).
    pub architectures: Vec<String>,
    /// Supported init systems.
    pub init_systems: Vec<InitSystem>,
    /// Optional minimum kernel version prefix (numeric dot-separated).
    #[serde(default)]
    pub min_kernel: Option<String>,
    /// Optional maximum kernel version prefix (numeric dot-separated).
    #[serde(default)]
    pub max_kernel: Option<String>,
}

/// Observed host platform attributes checked against [`PlaybookPlatforms`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformTarget {
    /// Host distro ID.
    pub distro_id: String,
    /// Host CPU architecture.
    pub architecture: String,
    /// Host init system.
    pub init_system: InitSystem,
    /// Optional host kernel release string.
    pub kernel_version: Option<String>,
}

/// Deprecation and supersession metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DeprecationInfo {
    /// Reason the playbook was deprecated.
    pub reason: String,
    /// Optional replacement playbook identifier.
    #[serde(default)]
    pub superseded_by: Option<String>,
    /// Deprecation timestamp (UTC Unix ms).
    pub deprecated_at: UnixMillis,
}

/// Evidence requirement declared by a playbook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EvidenceRequirement {
    /// Evidence key.
    pub key: String,
    /// Maximum acceptable evidence age in seconds.
    pub max_age_seconds: u64,
}

/// Single step within a declarative playbook.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybookStep {
    /// Step identifier unique within the playbook.
    pub id: String,
    /// Registered allowlisted operation identifier.
    pub operation_id: String,
    /// Operation arguments (revalidated by `ld-operation-registry`).
    pub arguments: Value,
    /// Step timeout in seconds (`1..=600`).
    pub timeout_seconds: u32,
    /// Declarative preconditions.
    #[serde(default)]
    pub preconditions: Vec<StepPrecondition>,
    /// Backup requirement before mutating.
    pub backup: BackupRequirement,
    /// Optional postcondition verification step.
    #[serde(default)]
    pub verify: Option<StepVerification>,
    /// Optional rollback step.
    #[serde(default)]
    pub rollback: Option<StepRollback>,
}

/// Allowlisted declarative step preconditions.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub enum StepPrecondition {
    /// Required host/session capability.
    Capability {
        /// Capability identifier.
        capability: String,
    },
    /// Earlier step must have succeeded.
    PreviousStepSucceeded {
        /// Prior step ID.
        previous_step_succeeded: String,
    },
}

/// Declarative backup requirement for a step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BackupRequirement {
    /// No config backup required before this step.
    None,
    /// Require a verified backup of an allowlisted config ID before mutating.
    Required {
        /// Allowlisted config ID.
        config_id: String,
    },
}

/// Postcondition verification definition referencing a registered operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepVerification {
    /// Registered verification operation identifier.
    pub operation_id: String,
    /// Verification operation arguments.
    pub arguments: Value,
    /// Expected boolean verification result.
    pub expected_ok: bool,
}

/// Rollback definition referencing a registered operation.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StepRollback {
    /// Registered rollback operation identifier.
    pub operation_id: String,
    /// Rollback operation arguments.
    pub arguments: Value,
}

/// Metadata signature attached to a playbook document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybookSignature {
    /// Key ID matching a [`TrustedKey`] in [`TrustStore`].
    pub key_id: String,
    /// Signature algorithm identifier (must match the trusted key entry).
    pub algorithm: String,
    /// Lowercase hex-encoded signature bytes.
    pub signature_hex: String,
    /// Signing timestamp (UTC Unix ms).
    pub signed_at: UnixMillis,
}

/// Trusted signing key entry with explicit revocation and expiry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedKey {
    /// Key identifier.
    pub key_id: String,
    /// Algorithm identifier (e.g., `"ed25519"`).
    pub algorithm: String,
    /// Lowercase hex-encoded public key bytes.
    pub public_key_hex: String,
    /// Explicit revocation flag.
    pub revoked: bool,
    /// Expiry timestamp (UTC Unix ms).
    pub expires_at: UnixMillis,
}

/// Local trust store enforcing key lookup, algorithm match, revocation, and expiry.
#[derive(Debug, Clone, Default)]
pub struct TrustStore {
    keys: BTreeMap<String, TrustedKey>,
}

impl TrustStore {
    /// Builds a trust store indexed by `key_id`, rejecting duplicate IDs or public key aliases.
    ///
    /// # Errors
    ///
    /// Returns `PlaybookInvalid` if duplicate `key_id` entries or duplicate `public_key_hex`
    /// values (compared ASCII case-insensitively) are present.
    pub fn new(keys: impl IntoIterator<Item = TrustedKey>) -> Result<Self, AppError> {
        let mut map = BTreeMap::new();
        let mut seen_public_keys = std::collections::BTreeSet::new();
        for key in keys {
            if map.contains_key(&key.key_id) {
                return Err(playbook_error(
                    ErrorCode::PlaybookInvalid,
                    "Duplicate trusted signing key_id entries are rejected.",
                ));
            }
            let normalized_pk = key.public_key_hex.to_ascii_lowercase();
            if !seen_public_keys.insert(normalized_pk) {
                return Err(playbook_error(
                    ErrorCode::PlaybookInvalid,
                    "Duplicate public_key_hex found across distinct trusted key_id entries.",
                ));
            }
            map.insert(key.key_id.clone(), key);
        }
        Ok(Self { keys: map })
    }

    /// Validates that `signature` references a known, unrevoked, unexpired key with matching algorithm.
    ///
    /// # Errors
    ///
    /// Returns `PlaybookInvalid` if the key is unknown, mismatched, revoked, expired, or signature hex is malformed.
    pub fn validate_key_for_signature(
        &self,
        signature: &PlaybookSignature,
        now: UnixMillis,
    ) -> Result<&TrustedKey, AppError> {
        if signature.signature_hex.is_empty()
            || !signature
                .signature_hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(playbook_error(
                ErrorCode::PlaybookInvalid,
                "Playbook signature hex is empty or malformed.",
            ));
        }
        let key = self.keys.get(&signature.key_id).ok_or_else(|| {
            playbook_error(
                ErrorCode::PlaybookInvalid,
                "Playbook signer key_id is not present in the local trust store.",
            )
        })?;
        if key.algorithm != signature.algorithm {
            return Err(playbook_error(
                ErrorCode::PlaybookInvalid,
                "Playbook signature algorithm does not match trusted key metadata.",
            ));
        }
        if key.revoked {
            return Err(playbook_error(
                ErrorCode::PlaybookInvalid,
                "Playbook signing key has been revoked.",
            ));
        }
        if now >= key.expires_at {
            return Err(playbook_error(
                ErrorCode::PlaybookInvalid,
                "Playbook signing key has expired.",
            ));
        }
        Ok(key)
    }
}

/// Pluggable signature verifier contract (`ADR-007`).
pub trait SignatureVerifier: Send + Sync {
    /// Verifies `signature` over `canonical_payload` against `trust_store` at `now`.
    ///
    /// # Errors
    ///
    /// Returns `PlaybookInvalid` on any missing, invalid, revoked, expired, or unsupported signature.
    fn verify_signature(
        &self,
        canonical_payload: &[u8],
        signature: &PlaybookSignature,
        trust_store: &TrustStore,
        now: UnixMillis,
    ) -> Result<(), AppError>;
}

/// Production fail-closed default verifier (real asymmetric Ed25519 crate not yet approved/cached).
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyAllSignatureVerifier;

impl SignatureVerifier for DenyAllSignatureVerifier {
    fn verify_signature(
        &self,
        _canonical_payload: &[u8],
        signature: &PlaybookSignature,
        trust_store: &TrustStore,
        now: UnixMillis,
    ) -> Result<(), AppError> {
        let _ = trust_store.validate_key_for_signature(signature, now)?;
        Err(playbook_error(
            ErrorCode::PlaybookInvalid,
            "No cryptographic playbook signature verifier is configured; refusing execution (fail-closed).",
        ))
    }
}

/// Pure-Rust strict Ed25519 signature verifier (`ADR-007`).
///
/// Requires `algorithm == "ed25519"`, a lowercase 64-character hex public key (32 bytes),
/// a lowercase 128-character hex signature (64 bytes), and verifies with
/// [`VerifyingKey::verify_strict`] to reject malleable signatures and small-order keys.
#[derive(Debug, Default, Clone, Copy)]
pub struct Ed25519SignatureVerifier;

impl SignatureVerifier for Ed25519SignatureVerifier {
    fn verify_signature(
        &self,
        canonical_payload: &[u8],
        signature: &PlaybookSignature,
        trust_store: &TrustStore,
        now: UnixMillis,
    ) -> Result<(), AppError> {
        let key = trust_store.validate_key_for_signature(signature, now)?;
        if key.algorithm != "ed25519" {
            return Err(playbook_error(
                ErrorCode::PlaybookInvalid,
                "Ed25519 verifier only accepts algorithm \"ed25519\".",
            ));
        }
        let pk_bytes = decode_hex_exact::<32>(&key.public_key_hex).ok_or_else(|| {
            playbook_error(
                ErrorCode::PlaybookInvalid,
                "Trusted Ed25519 public key hex must be 64 lowercase hex characters.",
            )
        })?;
        let sig_bytes = decode_hex_exact::<64>(&signature.signature_hex).ok_or_else(|| {
            playbook_error(
                ErrorCode::PlaybookInvalid,
                "Ed25519 signature hex must be 128 lowercase hex characters.",
            )
        })?;
        let verifying_key = VerifyingKey::from_bytes(&pk_bytes).map_err(|_| {
            playbook_error(
                ErrorCode::PlaybookInvalid,
                "Trusted Ed25519 public key bytes are invalid.",
            )
        })?;
        let parsed_sig = Signature::from_bytes(&sig_bytes);
        verifying_key
            .verify_strict(canonical_payload, &parsed_sig)
            .map_err(|_| {
                playbook_error(
                    ErrorCode::PlaybookInvalid,
                    "Ed25519 playbook signature verification failed.",
                )
            })
    }
}

fn decode_hex_nibble_lower(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn decode_hex_exact<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0_u8; N];
    for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = decode_hex_nibble_lower(pair[0])?;
        let lo = decode_hex_nibble_lower(pair[1])?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

/// Result of full playbook validation containing the immutable SHA-256 `plan_digest`.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidatedPlaybook {
    /// Validated playbook copy.
    pub playbook: Playbook,
    /// Canonical immutable plan digest (`sha256:<64 lowercase hex>`).
    pub plan_digest: String,
    /// Ordered step identifiers covered by `plan_digest`.
    pub step_ids: Vec<String>,
}

/// Serializes `playbook` without `signature` into deterministic canonical JSON bytes.
///
/// # Errors
///
/// Returns `PlaybookInvalid` if serialization fails.
pub fn canonical_playbook_payload(playbook: &Playbook) -> Result<Vec<u8>, AppError> {
    let mut unsigned = playbook.clone();
    unsigned.signature = None;
    serde_json::to_vec(&unsigned).map_err(|_| {
        playbook_error(
            ErrorCode::PlaybookInvalid,
            "Failed to serialize canonical playbook payload.",
        )
    })
}

/// Computes canonical plan digest formatted as `"sha256:<64 lowercase hex>"`.
///
/// # Errors
///
/// Returns `PlaybookInvalid` if canonical serialization fails.
pub fn compute_plan_digest(
    playbook: &Playbook,
    selected_step_ids: &[String],
) -> Result<String, AppError> {
    let unsigned_bytes = canonical_playbook_payload(playbook)?;
    let payload: Value = serde_json::from_slice(&unsigned_bytes).map_err(|_| {
        playbook_error(
            ErrorCode::PlaybookInvalid,
            "Failed to normalize playbook payload for digest.",
        )
    })?;
    let digest_input = serde_json::json!({
        "playbook": payload,
        "selected_step_ids": selected_step_ids,
    });
    let canonical = serde_json::to_vec(&digest_input).map_err(|_| {
        playbook_error(
            ErrorCode::PlaybookInvalid,
            "Failed to serialize normalized plan digest input.",
        )
    })?;
    let digest = Sha256::digest(&canonical);
    let mut hex = String::with_capacity(7 + digest.len() * 2);
    hex.push_str("sha256:");
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

/// Validates schema invariants, review status, deprecation, signature, trust store,
/// operation allowlist, step dependencies, and platform compatibility.
///
/// # Errors
///
/// Returns `PlaybookDeprecated`, `PlaybookInvalid`, `UnsafeOperation`, or `PlatformUnsupported`.
pub fn validate_playbook(
    playbook: &Playbook,
    platform: &PlatformTarget,
    allowed_operation_ids: &[&str],
    verifier: &dyn SignatureVerifier,
    trust_store: &TrustStore,
    now: UnixMillis,
) -> Result<ValidatedPlaybook, AppError> {
    if !is_valid_operation_id(&playbook.id)
        || playbook.version.trim().is_empty()
        || playbook.title.trim().is_empty()
        || playbook.operations.is_empty()
    {
        return Err(playbook_error(
            ErrorCode::PlaybookInvalid,
            "Playbook id, version, title, and operations must be valid and non-empty.",
        ));
    }

    if playbook.review_status == ReviewStatus::Deprecated || playbook.deprecation.is_some() {
        return Err(playbook_error(
            ErrorCode::PlaybookDeprecated,
            "Playbook is deprecated and blocked from execution.",
        ));
    }
    if playbook.review_status != ReviewStatus::Verified {
        return Err(playbook_error(
            ErrorCode::PlaybookInvalid,
            "Only reviewed and verified playbooks may execute.",
        ));
    }

    let signature = playbook.signature.as_ref().ok_or_else(|| {
        playbook_error(
            ErrorCode::PlaybookInvalid,
            "Playbook signature is missing; unsigned playbooks are rejected.",
        )
    })?;
    let payload = canonical_playbook_payload(playbook)?;
    verifier.verify_signature(&payload, signature, trust_store, now)?;

    validate_platform(&playbook.platforms, platform)?;

    let mut seen_steps = BTreeSet::new();
    let mut step_ids = Vec::with_capacity(playbook.operations.len());
    for step in &playbook.operations {
        if !is_valid_operation_id(&step.id) || !seen_steps.insert(step.id.as_str()) {
            return Err(playbook_error(
                ErrorCode::PlaybookInvalid,
                "Playbook step IDs must be unique and match [a-z0-9._-]+.",
            ));
        }
        if step.timeout_seconds == 0 || step.timeout_seconds > 600 {
            return Err(playbook_error(
                ErrorCode::PlaybookInvalid,
                "Playbook step timeout_seconds must be within 1..=600.",
            ));
        }
        check_operation_allowed(&step.operation_id, allowed_operation_ids)?;
        if let Some(verify) = &step.verify {
            check_operation_allowed(&verify.operation_id, allowed_operation_ids)?;
        }
        if let Some(rollback) = &step.rollback {
            check_operation_allowed(&rollback.operation_id, allowed_operation_ids)?;
        }
        for pre in &step.preconditions {
            if let StepPrecondition::PreviousStepSucceeded {
                previous_step_succeeded,
            } = pre
                && !step_ids
                    .iter()
                    .any(|prior| prior == previous_step_succeeded)
            {
                return Err(playbook_error(
                    ErrorCode::PlaybookInvalid,
                    "previous_step_succeeded must reference an earlier step in the playbook.",
                ));
            }
        }
        step_ids.push(step.id.clone());
    }

    let plan_digest = compute_plan_digest(playbook, &step_ids)?;
    Ok(ValidatedPlaybook {
        playbook: playbook.clone(),
        plan_digest,
        step_ids,
    })
}

fn check_operation_allowed(op_id: &str, allowed: &[&str]) -> Result<(), AppError> {
    if PROHIBITED_OPERATIONS.contains(&op_id) {
        return Err(playbook_error(
            ErrorCode::UnsafeOperation,
            "Playbook references a prohibited generic execution operation.",
        ));
    }
    if !is_valid_operation_id(op_id) || !allowed.contains(&op_id) {
        return Err(playbook_error(
            ErrorCode::PlaybookInvalid,
            "Playbook references an unregistered or disallowed operation_id.",
        ));
    }
    Ok(())
}

fn validate_platform(req: &PlaybookPlatforms, host: &PlatformTarget) -> Result<(), AppError> {
    if !req
        .distro_ids
        .iter()
        .any(|d| d.eq_ignore_ascii_case(&host.distro_id))
    {
        return Err(playbook_error(
            ErrorCode::PlatformUnsupported,
            "Playbook does not support this distribution.",
        ));
    }
    if !req
        .architectures
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&host.architecture))
    {
        return Err(playbook_error(
            ErrorCode::PlatformUnsupported,
            "Playbook does not support this CPU architecture.",
        ));
    }
    if !req.init_systems.contains(&host.init_system) {
        return Err(playbook_error(
            ErrorCode::PlatformUnsupported,
            "Playbook does not support this init system.",
        ));
    }
    if let (Some(min_k), Some(actual_k)) = (&req.min_kernel, &host.kernel_version)
        && compare_kernel(actual_k, min_k) == std::cmp::Ordering::Less
    {
        return Err(playbook_error(
            ErrorCode::PlatformUnsupported,
            "Host kernel version is below playbook min_kernel.",
        ));
    }
    if let (Some(max_k), Some(actual_k)) = (&req.max_kernel, &host.kernel_version)
        && compare_kernel(actual_k, max_k) == std::cmp::Ordering::Greater
    {
        return Err(playbook_error(
            ErrorCode::PlatformUnsupported,
            "Host kernel version exceeds playbook max_kernel.",
        ));
    }
    Ok(())
}

fn compare_kernel(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| -> Vec<u64> {
        s.split(['-', '+'])
            .next()
            .unwrap_or(s)
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let pa = parse(a);
    let pb = parse(b);
    for i in 0..pa.len().max(pb.len()) {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => {}
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

fn playbook_error(code: ErrorCode, message: &str) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable: false,
        user_action: Some("Use a reviewed, signed, compatible playbook.".to_owned()),
        correlation_id: "ld-playbooks".to_owned(),
        details: None,
    }
}

/// Non-cryptographic test harness verifier — **NOT FOR PRODUCTION**.
///
/// Only compiled under `#[cfg(test)]` or the opt-in `test-verifier` feature so
/// integration tests can exercise [`TrustStore`] expiry, revocation, unknown-key,
/// algorithm-mismatch, and tampered-payload paths without faking Ed25519.
#[cfg(any(test, feature = "test-verifier"))]
pub mod test_support {
    use super::{
        AppError, ErrorCode, Playbook, PlaybookSignature, Sha256, SignatureVerifier, TrustStore,
        UnixMillis, canonical_playbook_payload, playbook_error,
    };
    use sha2::Digest as _;
    use std::fmt::Write as _;

    /// Test-only algorithm label (distinct from real asymmetric algorithms like `ed25519`).
    pub const TEST_ALGORITHM: &str = "test-hmac-mock-not-for-prod";

    /// Non-cryptographic mock signature verifier for unit/integration tests ONLY.
    #[derive(Debug, Default, Clone, Copy)]
    pub struct TestOnlyMockSignatureVerifier;

    impl TestOnlyMockSignatureVerifier {
        /// Produces a deterministic mock tag bound to `key_id` and key material (NOT cryptographic).
        ///
        /// # Panics
        ///
        /// Panics if `key_id` is absent from `trust_store` or canonical serialization fails.
        pub fn sign_for_test(
            playbook: &Playbook,
            key_id: &str,
            trust_store: &TrustStore,
            signed_at: UnixMillis,
        ) -> PlaybookSignature {
            let key = trust_store
                .keys
                .get(key_id)
                .expect("test key must exist in trust store");
            let payload = canonical_playbook_payload(playbook).expect("canonical payload");
            PlaybookSignature {
                key_id: key_id.to_owned(),
                algorithm: key.algorithm.clone(),
                signature_hex: mock_tag(&key.key_id, &key.public_key_hex, &payload),
                signed_at,
            }
        }
    }

    impl SignatureVerifier for TestOnlyMockSignatureVerifier {
        fn verify_signature(
            &self,
            canonical_payload: &[u8],
            signature: &PlaybookSignature,
            trust_store: &TrustStore,
            now: UnixMillis,
        ) -> Result<(), AppError> {
            let key = trust_store.validate_key_for_signature(signature, now)?;
            if signature.algorithm != TEST_ALGORITHM {
                return Err(playbook_error(
                    ErrorCode::PlaybookInvalid,
                    "Test verifier only accepts TEST_ALGORITHM.",
                ));
            }
            let expected = mock_tag(&key.key_id, &key.public_key_hex, canonical_payload);
            if expected != signature.signature_hex {
                return Err(playbook_error(
                    ErrorCode::PlaybookInvalid,
                    "Playbook signature does not match canonical payload.",
                ));
            }
            Ok(())
        }
    }

    fn mock_tag(key_id: &str, public_key_hex: &str, payload: &[u8]) -> String {
        let mut hasher = Sha256::new();
        hasher.update(b"LD-TEST-ONLY-NOT-PROD:");
        hasher.update(key_id.as_bytes());
        hasher.update(b":");
        hasher.update(public_key_hex.as_bytes());
        hasher.update(b":");
        hasher.update(payload);
        let digest = hasher.finalize();
        let mut out = String::with_capacity(digest.len() * 2);
        for b in digest {
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}
