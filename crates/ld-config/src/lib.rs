//! Typed TOML configuration, safe offline-first defaults, and redaction primitives.

use ld_domain::{AppError, ErrorCode};
use regex::Regex;
use serde::{Deserialize, Serialize};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::LazyLock;

/// Minimum allowed retention window for repair audit events (`ADR-004`).
pub const MIN_AUDIT_RETENTION_DAYS: u32 = 180;

/// Top-level local application configuration (safe offline-first defaults per `ADR-004`/`ADR-005`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
#[allow(clippy::struct_excessive_bools)]
pub struct AppConfig {
    /// Default scan timeout budget in milliseconds.
    pub scan_timeout_ms: u64,
    /// Retention window for raw collected evidence in days (`ADR-004`).
    pub raw_evidence_retention_days: u32,
    /// Retention window for repair audit events in days (`>= 180` per `ADR-004`).
    pub audit_retention_days: u32,
    /// Whether optional remote knowledge/API access is enabled (default `false`).
    pub remote_knowledge_enabled: bool,
    /// Whether optional remote AI assistance is enabled (default `false`).
    pub remote_ai_enabled: bool,
    /// Whether opt-in crash/telemetry upload is enabled (always default `false`).
    pub telemetry_enabled: bool,
    /// Strict export redaction enabled by default.
    pub strict_redaction: bool,
}

impl Default for AppConfig {
    fn default() -> Self {
        Self {
            scan_timeout_ms: 30_000,
            raw_evidence_retention_days: 30,
            audit_retention_days: MIN_AUDIT_RETENTION_DAYS,
            remote_knowledge_enabled: false,
            remote_ai_enabled: false,
            telemetry_enabled: false,
            strict_redaction: true,
        }
    }
}

impl AppConfig {
    /// Parses and validates TOML configuration text.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument` on malformed TOML or unsafe values (e.g., `audit_retention_days < 180`).
    pub fn from_toml(input: &str) -> Result<Self, AppError> {
        let cfg: Self = toml::from_str(input).map_err(|_| {
            config_error("Configuration file contains invalid TOML syntax or types.")
        })?;
        if cfg.scan_timeout_ms == 0 {
            return Err(config_error("scan_timeout_ms must be greater than zero."));
        }
        if cfg.audit_retention_days < MIN_AUDIT_RETENTION_DAYS {
            return Err(config_error(&format!(
                "audit_retention_days must be at least {MIN_AUDIT_RETENTION_DAYS}."
            )));
        }
        Ok(cfg)
    }
}

/// Summary counts produced by [`redact_text`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct RedactionCounts {
    /// Number of home directory paths masked.
    pub home_paths: usize,
    /// Number of IPv4 or IPv6 addresses masked.
    pub ip_addresses: usize,
    /// Number of MAC addresses masked.
    pub mac_addresses: usize,
    /// Number of secret tokens/keys masked.
    pub secrets: usize,
}

/// Returns whether a JSON/config key name represents a secret credential field.
pub fn is_sensitive_key(key: &str) -> bool {
    let lower = key.to_ascii_lowercase();
    [
        "token",
        "secret",
        "password",
        "passwd",
        "passphrase",
        "api_key",
        "apikey",
        "api-key",
        "private_key",
        "authorization",
    ]
    .iter()
    .any(|needle| lower.contains(needle))
}

/// Redacts home/root paths, IPv6 (including compressed/IPv4-mapped), IPv4, MACs, and secrets.
pub fn redact_text(input: &str) -> (String, RedactionCounts) {
    static PEM_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.*?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        )
        .expect("valid pem regex")
    });
    static HOME_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?:/home/[A-Za-z0-9._-]+|/root(?:/[^\s,;'\x22]*)?)").expect("valid home regex")
    });
    static AUTH_HEADER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)(\bAuthorization\s*:\s*[A-Za-z][A-Za-z0-9!#$%&'*+\-.^_`|~]*\s+)(?:(?:[A-Za-z0-9_-]+=(?:"[^"]*"|'[^']*'|[^\s,;]+)(?:\s*,\s*)?)+|[A-Za-z0-9._\-+/=]+)"#,
        )
        .expect("valid auth header regex")
    });
    static AUTH_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(Bearer|Basic)\s+[A-Za-z0-9._\-+/=]+").expect("valid auth regex")
    });
    static SECRET_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(
            r#"(?i)([\x22']?[a-z0-9_-]*(?:api[_-]?key|authorization[_-]?token|token|secret|password|passwd|passphrase|private[_-]?key)[a-z0-9_-]*[\x22']?\s*[:=]\s*)(?:"[^"]*"|'[^']*'|[^\s,;'\x22]+)"#,
        )
        .expect("valid secret regex")
    });
    static MAC_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:[0-9a-f]{2}[:\-]){5}[0-9a-f]{2}\b").expect("valid mac regex")
    });
    // Candidate IPv6 tokens validated via std::net::Ipv6Addr (handles ::, %zone, IPv4-mapped)
    static IPV6_CANDIDATE_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)[0-9a-f:.]{2,}(?:%[0-9a-zA-Z._-]+)?").expect("valid ipv6")
    });
    static IPV4_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid ipv4 regex"));

    let mut counts = RedactionCounts::default();

    let (text, c) = replace_and_count(&PEM_RE, input, "[PRIVATE_KEY_REDACTED]");
    counts.secrets += c;
    let (text, c) = replace_and_count(&HOME_RE, &text, "[HOME_PATH]");
    counts.home_paths += c;
    let (text, c) = replace_and_count(&AUTH_HEADER_RE, &text, "${1}[REDACTED]");
    counts.secrets += c;
    let (text, c) = replace_and_count(&AUTH_RE, &text, "$1 [REDACTED]");
    counts.secrets += c;
    let (text, c) = replace_and_count(&SECRET_KV_RE, &text, "${1}[REDACTED]");
    counts.secrets += c;
    let (text, c) = replace_and_count(&MAC_RE, &text, "[MAC]");
    counts.mac_addresses += c;
    let (text, c) = redact_ipv6_candidates(&IPV6_CANDIDATE_RE, &text);
    counts.ip_addresses += c;
    let (text, c) = redact_ipv4_candidates(&IPV4_RE, &text);
    counts.ip_addresses += c;

    (text, counts)
}

fn redact_ipv4_candidates(re: &Regex, input: &str) -> (String, usize) {
    let mut count = 0;
    let replaced = re.replace_all(input, |caps: &regex::Captures<'_>| {
        let mat = caps.get(0).expect("full ipv4 match");
        let matched = mat.as_str();
        if matched.parse::<Ipv4Addr>().is_err()
            && is_preceded_by_version_label(&input[..mat.start()])
        {
            matched.to_owned()
        } else {
            count += 1;
            "[IP]".to_owned()
        }
    });
    if count == 0 {
        (input.to_owned(), 0)
    } else {
        (replaced.into_owned(), count)
    }
}

fn is_preceded_by_version_label(prefix: &str) -> bool {
    let trimmed = prefix.trim_end_matches([' ', '\t']);
    if trimmed.len() == prefix.len() {
        return false;
    }
    let label_len = "version".len();
    if trimmed.len() < label_len || !trimmed.is_char_boundary(trimmed.len() - label_len) {
        return false;
    }
    let start = trimmed.len() - label_len;
    if !trimmed[start..].eq_ignore_ascii_case("version") {
        return false;
    }
    trimmed[..start]
        .chars()
        .next_back()
        .is_none_or(|ch| !ch.is_alphanumeric() && ch != '_')
}

fn redact_ipv6_candidates(re: &Regex, input: &str) -> (String, usize) {
    let mut count = 0;
    let replaced = re.replace_all(input, |caps: &regex::Captures<'_>| {
        let token = &caps[0];
        let base = token.split('%').next().unwrap_or(token);
        if base.contains(':') && base.parse::<Ipv6Addr>().is_ok() {
            count += 1;
            return "[IP]".to_owned();
        }
        let trimmed = token.trim_end_matches(['.', ':']);
        let suffix = &token[trimmed.len()..];
        let trimmed_base = trimmed.split('%').next().unwrap_or(trimmed);
        if !suffix.is_empty()
            && trimmed_base.contains(':')
            && trimmed_base.parse::<Ipv6Addr>().is_ok()
        {
            count += 1;
            format!("[IP]{suffix}")
        } else {
            token.to_owned()
        }
    });
    if count == 0 {
        (input.to_owned(), 0)
    } else {
        (replaced.into_owned(), count)
    }
}

fn replace_and_count(re: &Regex, input: &str, replacement: &str) -> (String, usize) {
    let count = re.find_iter(input).count();
    if count == 0 {
        return (input.to_owned(), 0);
    }
    (re.replace_all(input, replacement).into_owned(), count)
}

fn config_error(message: &str) -> AppError {
    AppError {
        code: ErrorCode::InvalidArgument,
        message: message.to_owned(),
        retryable: false,
        user_action: Some("Update local configuration and retry.".to_owned()),
        correlation_id: "ld-config".to_owned(),
        details: None,
    }
}
