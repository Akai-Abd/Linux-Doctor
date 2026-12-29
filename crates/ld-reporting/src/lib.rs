//! Diagnostic report preview and automatic redaction pipeline (`ADR-005`, `TDD-017`).

use ld_config::{RedactionCounts, is_sensitive_key, redact_text};
use ld_domain::{Evidence, Finding, RedactionLevel, ScanSummary, UnixMillis};
use serde::Serialize;
use serde_json::Value;

/// Redacted report preview suitable for user inspection before export or consented upload.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ReportPreview {
    /// Export schema version.
    pub schema_version: u32,
    /// Scan summary metadata.
    pub summary: ScanSummary,
    /// Findings with sensitive strings redacted.
    pub findings: Vec<Finding>,
    /// Public evidence redacted; `LocalOnly` and `Sensitive` values replaced with policy marker.
    pub evidence: Vec<Evidence>,
    /// Aggregate redaction counts applied across the report.
    pub redaction_counts: RedactionCountsSummary,
    /// Generation timestamp (UTC Unix milliseconds).
    pub generated_at: UnixMillis,
}

/// Serializable aggregate counts of redaction actions applied to a report.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize)]
pub struct RedactionCountsSummary {
    /// Home directory paths masked.
    pub home_paths: usize,
    /// IP addresses masked.
    pub ip_addresses: usize,
    /// MAC addresses masked.
    pub mac_addresses: usize,
    /// Detectable tokens/secrets masked.
    pub secrets: usize,
    /// Non-public evidence entries excluded by redaction policy.
    pub excluded_evidence: usize,
}

impl RedactionCountsSummary {
    fn add(&mut self, counts: RedactionCounts) {
        self.home_paths += counts.home_paths;
        self.ip_addresses += counts.ip_addresses;
        self.mac_addresses += counts.mac_addresses;
        self.secrets += counts.secrets;
    }
}

/// Builds a redacted [`ReportPreview`] without performing network or filesystem I/O.
pub fn build_redacted_report(
    summary: &ScanSummary,
    findings: &[Finding],
    evidence: &[Evidence],
    generated_at: UnixMillis,
) -> ReportPreview {
    let mut totals = RedactionCountsSummary::default();

    let redacted_findings = findings
        .iter()
        .map(|f| redact_finding(f, &mut totals))
        .collect();

    let redacted_evidence = evidence
        .iter()
        .map(|ev| redact_evidence(ev, &mut totals))
        .collect();

    ReportPreview {
        schema_version: 1,
        summary: summary.clone(),
        findings: redacted_findings,
        evidence: redacted_evidence,
        redaction_counts: totals,
        generated_at,
    }
}

fn redact_finding(finding: &Finding, totals: &mut RedactionCountsSummary) -> Finding {
    let mut out = finding.clone();
    out.title = apply_redaction(&out.title, totals);
    out.summary = apply_redaction(&out.summary, totals);
    out.explanation = apply_redaction(&out.explanation, totals);
    out.limitations = out
        .limitations
        .iter()
        .map(|line| apply_redaction(line, totals))
        .collect();
    out
}

fn redact_evidence(ev: &Evidence, totals: &mut RedactionCountsSummary) -> Evidence {
    let mut out = ev.clone();
    out.key = apply_redaction(&out.key, totals);
    out.unit = out.unit.as_deref().map(|u| apply_redaction(u, totals));
    if ev.redaction == RedactionLevel::Public {
        out.value = redact_json_value(&ev.value, totals);
    } else {
        out.value = Value::String("[EXCLUDED_BY_POLICY]".to_owned());
        totals.excluded_evidence += 1;
    }
    out
}

/// Recursively redacts strings, keys, and sensitive key values inside a JSON value.
pub fn redact_json_value(value: &Value, totals: &mut RedactionCountsSummary) -> Value {
    match value {
        Value::String(text) => Value::String(apply_redaction(text, totals)),
        Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| redact_json_value(item, totals))
                .collect(),
        ),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(k, v)| {
                    let clean_key = apply_redaction(k, totals);
                    let clean_val = if is_sensitive_key(k) {
                        totals.secrets += 1;
                        Value::String("[REDACTED]".to_owned())
                    } else {
                        redact_json_value(v, totals)
                    };
                    (clean_key, clean_val)
                })
                .collect(),
        ),
        other => other.clone(),
    }
}

fn apply_redaction(input: &str, totals: &mut RedactionCountsSummary) -> String {
    let (redacted, counts) = redact_text(input);
    totals.add(counts);
    redacted
}
