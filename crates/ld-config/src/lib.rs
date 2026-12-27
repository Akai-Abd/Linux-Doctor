//! Typed TOML configuration, safe offline-first defaults, and redaction primitives.

use ld_domain::{AppError, ErrorCode};
use regex::Regex;
use serde::{Deserialize, Serialize};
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

/// Redacts home paths, IPv4/IPv6 addresses, MAC addresses, and detectable secrets from `input`.
pub fn redact_text(input: &str) -> (String, RedactionCounts) {
    static HOME_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"/home/[A-Za-z0-9._-]+").expect("valid home regex"));
    static BEARER_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\bBearer\s+[A-Za-z0-9._\-+/=]+").expect("valid bearer regex")
    });
    static SECRET_KV_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(api[_-]?key|token|secret|password)\s*[:=]\s*[^\s,;'\x22]+")
            .expect("valid secret regex")
    });
    static MAC_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b").expect("valid mac regex")
    });
    static IPV4_RE: LazyLock<Regex> =
        LazyLock::new(|| Regex::new(r"\b(?:\d{1,3}\.){3}\d{1,3}\b").expect("valid ipv4 regex"));
    static IPV6_RE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)\b(?:[0-9a-f]{1,4}:){2,7}[0-9a-f]{1,4}\b").expect("valid ipv6 regex")
    });

    let mut counts = RedactionCounts::default();

    let (text, c) = replace_and_count(&HOME_RE, input, "/home/[USER]");
    counts.home_paths += c;
    let (text, c) = replace_and_count(&BEARER_RE, &text, "Bearer [REDACTED]");
    counts.secrets += c;
    let (text, c) = replace_and_count(&SECRET_KV_RE, &text, "$1=[REDACTED]");
    counts.secrets += c;
    let (text, c) = replace_and_count(&MAC_RE, &text, "[MAC]");
    counts.mac_addresses += c;
    let (text, c) = replace_and_count(&IPV4_RE, &text, "[IP]");
    counts.ip_addresses += c;
    let (text, c) = replace_and_count(&IPV6_RE, &text, "[IP]");
    counts.ip_addresses += c;

    (text, counts)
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
