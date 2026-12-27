//! Severity, qualitative confidence, finding status, result status, and availability enums.

use serde::{Deserialize, Serialize};

/// Impact severity of a finding (stored separately from confidence).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    /// Informational observation with no immediate fault.
    Info,
    /// Low-impact issue.
    Low,
    /// Moderate issue affecting a subsystem or workflow.
    Medium,
    /// High-impact issue impairing stability, security, or usability.
    High,
    /// Critical issue threatening data safety, bootability, or security.
    Critical,
}

/// Evidence-backed qualitative confidence (never invented numeric percentages).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    /// Heuristic, stale, or potentially ambiguous evidence.
    Low,
    /// Direct but incomplete evidence, or one reliable indirect signal.
    Medium,
    /// Fresh, direct, authoritative evidence.
    High,
}

/// Lifecycle state of a diagnostic finding (ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FindingStatus {
    /// Active, unresolved finding.
    Open,
    /// Reviewed and acknowledged by the user.
    Acknowledged,
    /// Verified as resolved.
    Resolved,
    /// Explicitly dismissed by the user.
    Dismissed,
    /// Could not verify current condition.
    UnableToVerify,
    /// Supporting evidence exceeded its freshness threshold.
    Stale,
}

/// Honesty-preserving outcome of evaluating a diagnostic check or rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResultStatus {
    /// Evidence directly confirms the condition.
    Detected,
    /// Evidence is suggestive but incomplete.
    Suspected,
    /// Check completed and did not detect the condition.
    NotDetected,
    /// Check could not run or evidence is inconclusive/stale.
    Unknown,
    /// Check was intentionally skipped.
    Skipped,
}

/// Host capability or collector observation availability state (ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Availability {
    /// Data source or capability is available.
    Available,
    /// Required tool, sensor, or interface is absent.
    Unavailable,
    /// Access was denied due to permissions.
    PermissionDenied,
    /// Not applicable on this host configuration.
    NotApplicable,
    /// Availability could not be determined.
    Unknown,
}
