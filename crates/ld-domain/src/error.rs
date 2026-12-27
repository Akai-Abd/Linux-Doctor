//! Structured application error type and canonical error codes (ADR-009).

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Safe, structured error exchanged across crate, IPC, and UI boundaries.
///
/// Messages MUST be safe to display to end users; never place passwords, tokens,
/// full home paths, or raw stderr inside `message`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AppError {
    /// Stable machine-readable error code.
    pub code: ErrorCode,
    /// Safe user-facing error explanation.
    pub message: String,
    /// Whether retrying the operation later may succeed.
    pub retryable: bool,
    /// Optional safe guidance describing what the user can do next.
    pub user_action: Option<String>,
    /// Correlation identifier linking logs and audit events.
    pub correlation_id: String,
    /// Optional redacted structured details.
    pub details: Option<Value>,
}

/// Canonical error codes across desktop, agent, and remote APIs (ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    /// Invalid or malformed request argument.
    InvalidArgument,
    /// Host distribution, version, arch, or init system is unsupported.
    PlatformUnsupported,
    /// Required tool, sensor, or capability is unavailable.
    CapabilityUnavailable,
    /// Caller lacks required permissions.
    PermissionDenied,
    /// Privileged authorization is required before proceeding.
    AuthorizationRequired,
    /// Short-lived Polkit capability token has expired.
    AuthorizationExpired,
    /// One or more operation preconditions failed.
    PreconditionFailed,
    /// Distribution package manager is locked by another transaction.
    PackageManagerLocked,
    /// Requested hardware device was not found.
    DeviceNotFound,
    /// Requested entity was not found.
    NotFound,
    /// Conflicting operation or state transition.
    Conflict,
    /// Operation or collector exceeded its timeout budget.
    OperationTimeout,
    /// Operation or scan was cancelled.
    OperationCancelled,
    /// Privileged agent could not be reached.
    AgentUnavailable,
    /// Read-only collector failed.
    CollectorFailed,
    /// Diagnostic rule evaluation failed.
    RuleEvaluationFailed,
    /// Operation blocked as unsafe.
    UnsafeOperation,
    /// Backup creation or integrity check failed.
    BackupFailed,
    /// Registered operation failed during execution.
    OperationFailed,
    /// Postcondition verification failed after execution.
    VerificationFailed,
    /// Rollback attempt failed.
    RollbackFailed,
    /// Playbook failed schema, signature, or allowlist validation.
    PlaybookInvalid,
    /// Playbook is deprecated and blocked from automated execution.
    PlaybookDeprecated,
    /// Local database unavailable or corrupted.
    DatabaseUnavailable,
    /// Database migration or checksum verification failed.
    DatabaseMigrationFailed,
    /// Local network connectivity unavailable.
    NetworkUnavailable,
    /// Optional remote knowledge or API service unavailable.
    RemoteServiceUnavailable,
    /// Remote endpoint rate limit reached.
    RateLimited,
    /// Unexpected internal error.
    InternalError,
}
