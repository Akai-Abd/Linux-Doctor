//! Repair plans, risk classifications, review states, and durable transaction models.

use crate::ids::{
    BackupId, FindingId, RepairPlanId, RepairStepId, RepairTransactionId, UnixMillis,
};
use serde::{Deserialize, Serialize};
use std::fmt;

/// Immutable preview of a repair plan presented to the user before execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairPlan {
    /// Opaque plan identifier.
    pub id: RepairPlanId,
    /// Reviewed playbook identifier.
    pub playbook_id: String,
    /// Semantic version of the playbook.
    pub playbook_version: String,
    /// Findings addressed by this plan.
    pub finding_ids: Vec<FindingId>,
    /// Human-readable plan title.
    pub title: String,
    /// Explanation of expected changes and scope.
    pub description: String,
    /// Highest risk level among included steps.
    pub risk: RepairRisk,
    /// Ordered preview of allowlisted steps.
    pub steps: Vec<RepairStepPreview>,
    /// Whether a reboot is required after verification.
    pub requires_reboot: bool,
    /// Optional duration estimate in seconds.
    pub estimated_duration_seconds: Option<u32>,
}

/// Preview metadata for a single allowlisted repair step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairStepPreview {
    /// Opaque step identifier.
    pub id: RepairStepId,
    /// Step title.
    pub title: String,
    /// Step impact description.
    pub description: String,
    /// Compiled operation ID registered in `ld-operation-registry`.
    pub operation_id: String,
    /// Step-level risk classification.
    pub risk: RepairRisk,
    /// Whether a tested rollback path exists for this step.
    pub reversible: bool,
}

/// Canonical repair risk levels (ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairRisk {
    /// Read-only inspection; no system change.
    Informational,
    /// Reversible user-level or low-impact service action.
    Low,
    /// System configuration or package change.
    Medium,
    /// Boot, kernel, driver, filesystem, or security change.
    High,
    /// Potentially irreversible operation; excluded from unattended automation.
    Critical,
}

/// Review and publication status for playbooks and community knowledge (ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReviewStatus {
    /// Local draft; not eligible for automated repair.
    Draft,
    /// Submitted for review; untrusted.
    Submitted,
    /// Running automated schema/static checks.
    AutomatedChecks,
    /// Running disposable-VM sandbox tests.
    SandboxTests,
    /// Awaiting maintainer approval.
    MaintainerReview,
    /// Reviewed, verified, and signed.
    Verified,
    /// Rejected during review.
    Rejected,
    /// Superseded or unsafe; blocked from automated repair.
    Deprecated,
}

/// User approval paired with a short-lived in-memory authorization capability.
///
/// `authorization_token` is intentionally masked in `Debug` output and MUST NOT
/// be persisted in `SQLite` or written to logs.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairApproval {
    /// Approved plan identifier.
    pub plan_id: RepairPlanId,
    /// Exact step IDs approved by the user.
    pub approved_step_ids: Vec<RepairStepId>,
    /// Required confirmation phrase for high/critical risk operations.
    pub typed_confirmation: Option<String>,
    /// Short-lived opaque Polkit capability token (in-memory only).
    pub authorization_token: String,
}

impl fmt::Debug for RepairApproval {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RepairApproval")
            .field("plan_id", &self.plan_id)
            .field("approved_step_ids", &self.approved_step_ids)
            .field("typed_confirmation", &self.typed_confirmation)
            .field("authorization_token", &"[REDACTED]")
            .finish()
    }
}

/// Durable record of a single repair execution attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairTransaction {
    /// Opaque transaction identifier.
    pub id: RepairTransactionId,
    /// Associated repair plan identifier.
    pub plan_id: RepairPlanId,
    /// Current durable lifecycle state.
    pub state: RepairTransactionState,
    /// Creation timestamp (UTC Unix milliseconds).
    pub created_at: UnixMillis,
    /// Last state-transition timestamp (UTC Unix milliseconds).
    pub updated_at: UnixMillis,
    /// Per-step execution outcomes.
    pub steps: Vec<RepairStepResult>,
    /// Correlation ID linking logs, agent calls, backups, and audit records.
    pub audit_correlation_id: String,
}

/// Canonical durable transaction state machine (ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairTransactionState {
    /// Plan generated; preflight not yet started.
    Planned,
    /// Running non-mutating precondition checks.
    Preflight,
    /// Waiting for explicit user approval.
    AwaitingApproval,
    /// Approved and authorized; pending execution start.
    Approved,
    /// Executing allowlisted operations.
    Executing,
    /// Running postcondition verification checks.
    Verifying,
    /// Completed and all required postconditions verified.
    Succeeded,
    /// Mixed outcomes across optional steps.
    PartiallySucceeded,
    /// Failed before completion or verification failed.
    Failed,
    /// Cancelled at a safe step boundary.
    Cancelled,
    /// Actively reversing prior reversible changes.
    RollingBack,
    /// Rollback completed cleanly.
    RolledBack,
    /// Rollback attempted and failed.
    RollbackFailed,
    /// Requires manual user/recovery intervention.
    NeedsManualIntervention,
    /// Interrupted mid-execution (restart/crash); must be reconciled before any mutation.
    NeedsRecovery,
}

/// Persisted result for an individual step within a repair transaction.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairStepResult {
    /// Step identifier matching `RepairStepPreview.id`.
    pub step_id: RepairStepId,
    /// Current step lifecycle state.
    pub state: RepairStepState,
    /// Step start timestamp, if started.
    pub started_at: Option<UnixMillis>,
    /// Step completion timestamp, if completed.
    pub completed_at: Option<UnixMillis>,
    /// Safe, redacted summary of the outcome.
    pub output_summary: Option<String>,
    /// Stable machine-readable error code, if failed.
    pub error_code: Option<String>,
    /// Result of postcondition verification (`None` if not yet verified).
    pub verification_passed: Option<bool>,
    /// Associated backup record, if created before mutation.
    pub backup_id: Option<BackupId>,
}

/// Lifecycle state for an individual repair step.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RepairStepState {
    /// Not yet started.
    Pending,
    /// Revalidating preconditions.
    Checking,
    /// Preconditions passed; awaiting execution.
    Ready,
    /// Executing registered operation.
    Executing,
    /// Running postcondition verification.
    Verifying,
    /// Step executed and verified.
    Succeeded,
    /// Step failed.
    Failed,
    /// Step skipped due to earlier failure or user choice.
    Skipped,
    /// Step rollback in progress.
    RollingBack,
    /// Step successfully rolled back.
    RolledBack,
    /// Step rollback failed.
    RollbackFailed,
}
