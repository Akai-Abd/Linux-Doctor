//! Consent-gated, strictly redacted diagnostic report payload builder (`ADR-005`, `TDD §4.5`).

use std::collections::HashMap;

use ld_config::{is_sensitive_key, redact_text};
use ld_domain::{
    AppError, Confidence, ErrorCode, Evidence, EvidenceId, EvidenceSource, RedactionLevel,
    Severity, UnixMillis,
};
use ld_reporting::ReportPreview;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Schema version for diagnostic report uploads (`TDD §4.5`).
pub const REPORT_SCHEMA_VERSION: u32 = 1;
/// Required redaction profile name for remote uploads.
pub const STRICT_REDACTION_PROFILE: &str = "strict";
/// Required consent scope allowing diagnostic report upload.
pub const DIAGNOSTIC_UPLOAD_SCOPE: &str = "diagnostic_report_upload";
/// Maximum allowed length for an opaque consent receipt identifier.
pub const MAX_CONSENT_RECEIPT_LEN: usize = 128;

const FORBIDDEN_KEY_SUBSTRINGS: &[&str] = &[
    "serial",
    "hostname",
    "host_name",
    "username",
    "command",
    "output",
    "journal",
    "stderr",
    "stdout",
    "cmdline",
    "machine_id",
    "dmi",
];

const FORBIDDEN_KEY_SEGMENTS: &[&str] = &["user", "home", "mac", "ip", "ipv4", "ipv6"];
/// Exact verified non-PII keys containing a `"user"` segment (systemd user-session booleans).
const ALLOWLISTED_NON_PII_KEYS: &[&str] = &[
    "service.user.pipewire.active",
    "service.pipewire.user.active",
];

/// Explicit user consent metadata required before building or uploading a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConsentReceipt {
    /// Opaque user-granted consent identifier (non-empty, ASCII, no whitespace).
    pub receipt_id: String,
    /// Consent grant timestamp (UTC Unix ms).
    pub granted_at: UnixMillis,
    /// Approved consent scopes (must include [`DIAGNOSTIC_UPLOAD_SCOPE`]).
    pub scope: Vec<String>,
    /// Approved redaction profile (must equal [`STRICT_REDACTION_PROFILE`]).
    pub redaction_profile: String,
}

/// Strictly allowlisted platform fields included in an uploaded diagnostic report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPlatform {
    /// Distribution ID (e.g., `"fedora"`).
    pub distribution_id: String,
    /// Distribution version ID (e.g., `"42"`).
    pub version_id: String,
    /// Kernel release normalized to `major.minor` or `major.x`.
    pub kernel_release_major_minor: String,
    /// CPU architecture (e.g., `"x86_64"`).
    pub architecture: String,
}

/// Single strictly redacted evidence item allowed in an upload payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedEvidenceItem {
    /// Allowlisted evidence key.
    pub key: String,
    /// Redacted structured value.
    pub value: Value,
}

/// Strictly allowlisted finding summary included in an upload payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RedactedFindingPayload {
    /// Stable diagnostic rule ID.
    pub rule_id: String,
    /// Impact severity.
    pub severity: Severity,
    /// Qualitative confidence.
    pub confidence: Confidence,
    /// Strictly scrubbed supporting evidence items.
    pub evidence: Vec<RedactedEvidenceItem>,
}

/// Canonical payload for `POST /api/v1/diagnostic-reports` (`TDD §4.5`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DiagnosticReportPayload {
    /// Opaque user consent receipt ID.
    pub consent_receipt: String,
    /// Upload schema version (must equal [`REPORT_SCHEMA_VERSION`]).
    pub report_schema_version: u32,
    /// Redaction profile (must equal [`STRICT_REDACTION_PROFILE`]).
    pub redaction_profile: String,
    /// Allowlisted normalized platform metadata.
    pub platform: ReportPlatform,
    /// Redacted findings list.
    pub findings: Vec<RedactedFindingPayload>,
}

impl DiagnosticReportPayload {
    /// Builds a strictly scrubbed upload payload from a [`ReportPreview`] and explicit consent.
    ///
    /// Drops `EvidenceSource::Journal`, `EvidenceSource::Command`, non-`Public` evidence,
    /// sensitive credential keys, and keys referencing serials, hostnames, usernames/users,
    /// MAC/IP addresses, home paths, commands, outputs, journals, stdout, or stderr.
    ///
    /// # Errors
    ///
    /// Returns `ErrorCode::InvalidArgument` if consent or platform metadata is invalid,
    /// or `ErrorCode::UnsafeOperation` if post-redaction safety checks fail.
    pub fn from_preview(
        consent: &ConsentReceipt,
        platform: &ReportPlatform,
        preview: &ReportPreview,
    ) -> Result<Self, AppError> {
        validate_consent_receipt(consent)?;

        let normalized_platform = ReportPlatform {
            distribution_id: sanitize_platform_token(&platform.distribution_id, "distribution_id")?,
            version_id: sanitize_platform_token(&platform.version_id, "version_id")?,
            kernel_release_major_minor: normalize_kernel_major_minor(
                &platform.kernel_release_major_minor,
            )?,
            architecture: sanitize_platform_token(&platform.architecture, "architecture")?,
        };

        let evidence_by_id: HashMap<EvidenceId, &Evidence> =
            preview.evidence.iter().map(|ev| (ev.id, ev)).collect();

        let mut findings = Vec::with_capacity(preview.findings.len());
        for finding in &preview.findings {
            let mut items = Vec::new();
            for ev_id in &finding.evidence_ids {
                let Some(ev) = evidence_by_id.get(ev_id) else {
                    continue;
                };
                if !is_evidence_allowed(ev) {
                    continue;
                }
                let Some(clean_value) = scrub_json_value(&ev.value) else {
                    continue;
                };
                let (clean_key, _) = redact_text(&ev.key);
                if is_forbidden_key(&clean_key) {
                    continue;
                }
                items.push(RedactedEvidenceItem {
                    key: clean_key,
                    value: clean_value,
                });
            }
            findings.push(RedactedFindingPayload {
                rule_id: finding.rule_id.clone(),
                severity: finding.severity,
                confidence: finding.confidence,
                evidence: items,
            });
        }

        let payload = Self {
            consent_receipt: consent.receipt_id.clone(),
            report_schema_version: REPORT_SCHEMA_VERSION,
            redaction_profile: STRICT_REDACTION_PROFILE.to_owned(),
            platform: normalized_platform,
            findings,
        };
        payload.verify_safe_for_upload()?;
        Ok(payload)
    }

    /// Re-verifies consent presence, strict profile, and absence of unredacted sensitive data.
    ///
    /// # Errors
    ///
    /// Returns `ErrorCode::AuthorizationRequired` if consent receipt is missing, or
    /// `ErrorCode::UnsafeOperation` if sensitive keys or unredacted patterns remain.
    pub fn verify_safe_for_upload(&self) -> Result<(), AppError> {
        if self.consent_receipt.is_empty() || !is_valid_receipt_id(&self.consent_receipt) {
            return Err(AppError {
                code: ErrorCode::AuthorizationRequired,
                message: "Explicit user consent receipt is required before uploading diagnostics."
                    .to_owned(),
                retryable: false,
                user_action: Some(
                    "Review the redacted report and grant upload consent.".to_owned(),
                ),
                correlation_id: "ld-knowledge-consent".to_owned(),
                details: None,
            });
        }
        if self.report_schema_version != REPORT_SCHEMA_VERSION
            || self.redaction_profile != STRICT_REDACTION_PROFILE
        {
            return Err(unsafe_payload(
                "Only strict schema-v1 diagnostic uploads are permitted.",
            ));
        }
        let _ = sanitize_platform_token(&self.platform.distribution_id, "distribution_id")?;
        let _ = sanitize_platform_token(&self.platform.version_id, "version_id")?;
        let _ = normalize_kernel_major_minor(&self.platform.kernel_release_major_minor)?;
        let _ = sanitize_platform_token(&self.platform.architecture, "architecture")?;
        for finding in &self.findings {
            assert_redacted_string(&finding.rule_id, "finding rule_id")?;
            for item in &finding.evidence {
                if is_forbidden_key(&item.key) {
                    return Err(unsafe_payload(
                        "Diagnostic payload contains a disallowed evidence key.",
                    ));
                }
                assert_redacted_string(&item.key, "evidence key")?;
                assert_json_clean(&item.value)?;
            }
        }
        Ok(())
    }
}

/// Normalizes a kernel release string (e.g., `"6.11.4-201.fc42.x86_64"`) to `"6.11"` or `"6.x"`.
///
/// # Errors
///
/// Returns `ErrorCode::InvalidArgument` if the string does not begin with a numeric major version.
pub fn normalize_kernel_major_minor(raw: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    let mut parts = trimmed.split('.');
    let major = parts
        .next()
        .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
        .ok_or_else(|| {
            invalid_consent("Kernel release must start with a numeric major version.")
        })?;
    let minor = parts.next().unwrap_or("x");
    if minor == "x" {
        return Ok(format!("{major}.x"));
    }
    let digits: String = minor
        .bytes()
        .take_while(u8::is_ascii_digit)
        .map(char::from)
        .collect();
    if digits.is_empty() {
        return Ok(format!("{major}.x"));
    }
    Ok(format!("{major}.{digits}"))
}

fn validate_consent_receipt(consent: &ConsentReceipt) -> Result<(), AppError> {
    if !is_valid_receipt_id(&consent.receipt_id) {
        return Err(invalid_consent(
            "Consent receipt ID must be non-empty, <= 128 ASCII chars, and free of whitespace.",
        ));
    }
    if !consent.scope.iter().any(|s| s == DIAGNOSTIC_UPLOAD_SCOPE) {
        return Err(invalid_consent(
            "Consent receipt does not authorize diagnostic_report_upload.",
        ));
    }
    if consent.redaction_profile != STRICT_REDACTION_PROFILE {
        return Err(invalid_consent(
            "Only strict redaction profile is allowed for diagnostic report uploads.",
        ));
    }
    Ok(())
}

fn is_valid_receipt_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= MAX_CONSENT_RECEIPT_LEN
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

fn sanitize_platform_token(raw: &str, field: &str) -> Result<String, AppError> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.len() > 64
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
    {
        return Err(invalid_consent(&format!(
            "Platform field '{field}' contains invalid characters."
        )));
    }
    Ok(trimmed.to_owned())
}

fn is_evidence_allowed(ev: &Evidence) -> bool {
    ev.redaction == RedactionLevel::Public
        && !matches!(ev.source, EvidenceSource::Journal | EvidenceSource::Command)
        && !is_forbidden_key(&ev.key)
}

fn is_forbidden_key(key: &str) -> bool {
    if is_sensitive_key(key) {
        return true;
    }
    let lower = key.to_ascii_lowercase();
    if ALLOWLISTED_NON_PII_KEYS.contains(&lower.as_str()) {
        return false;
    }
    if FORBIDDEN_KEY_SUBSTRINGS
        .iter()
        .any(|needle| lower.contains(needle))
    {
        return true;
    }
    lower
        .split(['.', '_', '-', '/', ':'])
        .any(|seg| FORBIDDEN_KEY_SEGMENTS.contains(&seg))
}

fn scrub_json_value(value: &Value) -> Option<Value> {
    match value {
        Value::String(text) => {
            if text == "[EXCLUDED_BY_POLICY]" {
                return None;
            }
            let (clean, _) = redact_text(text);
            Some(Value::String(clean))
        }
        Value::Array(items) => {
            let cleaned: Vec<Value> = items.iter().filter_map(scrub_json_value).collect();
            Some(Value::Array(cleaned))
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                if is_forbidden_key(k) {
                    continue;
                }
                if let Some(clean_v) = scrub_json_value(v) {
                    let (clean_k, _) = redact_text(k);
                    out.insert(clean_k, clean_v);
                }
            }
            Some(Value::Object(out))
        }
        other => Some(other.clone()),
    }
}

fn assert_redacted_string(text: &str, field: &str) -> Result<(), AppError> {
    let (re_redacted, _) = redact_text(text);
    if re_redacted != text {
        return Err(unsafe_payload(&format!(
            "Diagnostic payload contains unredacted sensitive patterns in {field}."
        )));
    }
    Ok(())
}

fn assert_json_clean(value: &Value) -> Result<(), AppError> {
    match value {
        Value::String(text) => assert_redacted_string(text, "evidence value"),
        Value::Array(items) => {
            for item in items {
                assert_json_clean(item)?;
            }
            Ok(())
        }
        Value::Object(map) => {
            for (k, v) in map {
                if is_forbidden_key(k) {
                    return Err(unsafe_payload(
                        "Diagnostic payload contains a disallowed nested key.",
                    ));
                }
                assert_redacted_string(k, "nested evidence key")?;
                assert_json_clean(v)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn invalid_consent(message: &str) -> AppError {
    AppError {
        code: ErrorCode::InvalidArgument,
        message: message.to_owned(),
        retryable: false,
        user_action: Some("Provide a valid strict consent receipt and platform info.".to_owned()),
        correlation_id: "ld-knowledge-consent".to_owned(),
        details: None,
    }
}

fn unsafe_payload(message: &str) -> AppError {
    AppError {
        code: ErrorCode::UnsafeOperation,
        message: message.to_owned(),
        retryable: false,
        user_action: Some("Inspect and re-redact the report before retrying upload.".to_owned()),
        correlation_id: "ld-knowledge-consent".to_owned(),
        details: None,
    }
}
