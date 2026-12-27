//! Evidence records and diagnostic findings.

use crate::ids::{EvidenceId, FindingId, ScanId, UnixMillis};
use crate::severity::{Confidence, FindingStatus, ResultStatus, Severity};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Single timestamped observation collected from a bounded read-only source.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Evidence {
    /// Opaque evidence identifier.
    pub id: EvidenceId,
    /// Owning diagnostic scan identifier.
    pub scan_id: ScanId,
    /// Collector identifier that produced this observation.
    pub collector_id: String,
    /// Normalized evidence key (e.g., `"service.user.pipewire.active"`).
    pub key: String,
    /// Structured observation payload.
    pub value: Value,
    /// Optional measurement unit (e.g., `"bytes"`, `"ms"`, `"celsius"`).
    pub unit: Option<String>,
    /// Observation timestamp (UTC Unix milliseconds).
    pub observed_at: UnixMillis,
    /// Source category for provenance tracking.
    pub source: EvidenceSource,
    /// Redaction classification controlling export/upload behavior.
    pub redaction: RedactionLevel,
}

/// Origin category for collected evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EvidenceSource {
    /// Read from `/proc`.
    Procfs,
    /// Read from `/sys`.
    Sysfs,
    /// Read from system or user journal.
    Journal,
    /// Output from a reviewed, fixed-argument read-only command.
    Command,
    /// Read over D-Bus.
    Dbus,
    /// Read from a distribution package database.
    PackageDb,
    /// Explicitly provided by the user.
    UserInput,
    /// Retrieved from reviewed knowledge cache.
    RemoteKnowledge,
}

/// Privacy classification for evidence records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedactionLevel {
    /// Safe to include in redacted exports by default.
    Public,
    /// Retained locally unless explicitly opted in for export.
    LocalOnly,
    /// Must be redacted or excluded before export/upload.
    Sensitive,
}

/// Diagnostic conclusion backed by one or more evidence IDs.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Finding {
    /// Opaque finding identifier.
    pub id: FindingId,
    /// Owning diagnostic scan identifier.
    pub scan_id: ScanId,
    /// Stable rule identifier that generated this finding.
    pub rule_id: String,
    /// Semantic version of the generating rule.
    pub rule_version: String,
    /// Concise human-readable title.
    pub title: String,
    /// Short summary safe for lists and notifications.
    pub summary: String,
    /// Detailed explanation distinguishing facts from hypotheses.
    pub explanation: String,
    /// Impact severity (stored independently from confidence).
    pub severity: Severity,
    /// Evidence-backed qualitative confidence.
    pub confidence: Confidence,
    /// Lifecycle status of the finding.
    pub status: FindingStatus,
    /// Outcome status indicating certainty or unavailability.
    pub result: ResultStatus,
    /// IDs of supporting evidence records.
    pub evidence_ids: Vec<EvidenceId>,
    /// Compatible reviewed remediation playbook IDs.
    pub remediation_ids: Vec<String>,
    /// Initial detection timestamp (UTC Unix milliseconds).
    pub detected_at: UnixMillis,
    /// Last update timestamp (UTC Unix milliseconds).
    pub updated_at: UnixMillis,
    /// Stable hash key over rule ID, normalized device ID, and scope.
    pub deduplication_key: String,
    /// Explicit limitations when confidence is below `High` or checks were incomplete.
    pub limitations: Vec<String>,
}
