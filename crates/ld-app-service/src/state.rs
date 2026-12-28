//! Async UI action states, indeterminate progress, cancellation, safe errors, and confirmation gating.

use crate::labels::{required_confirmation_phrase, risk_display};
use ld_config::redact_text;
use ld_diagnostics::ScanCancellation;
use ld_domain::{AppError, ErrorCode, RepairPlan};
use serde::{Deserialize, Serialize};
use std::sync::atomic::AtomicBool;

/// Safe, redacted error DTO exposed to desktop view models (never contains raw SQLite/stderr).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SafeUiError {
    /// Stable machine-readable error code.
    pub code: ErrorCode,
    /// User-safe error summary.
    pub message: String,
    /// Whether retrying later may succeed.
    pub retryable: bool,
    /// Optional safe user recovery guidance.
    pub user_action: Option<String>,
    /// Correlation identifier linking logs and audit events.
    pub correlation_id: String,
}

impl SafeUiError {
    /// Builds a safe error from a domain [`AppError`], scrubbing any accidental paths/tokens.
    pub fn from_app_error(err: AppError) -> Self {
        let (clean_msg, _) = redact_text(&err.message);
        let safe_msg = if matches!(
            err.code,
            ErrorCode::DatabaseUnavailable | ErrorCode::DatabaseMigrationFailed
        ) && clean_msg.to_ascii_lowercase().contains("sqlite_")
        {
            "Local diagnostic database operation failed safely.".to_owned()
        } else {
            clean_msg
        };
        let user_action = err.user_action.map(|action| redact_text(&action).0);
        Self {
            code: err.code,
            message: safe_msg,
            retryable: err.retryable,
            user_action,
            correlation_id: err.correlation_id,
        }
    }

    /// Constructs a safe error directly.
    pub fn new(
        code: ErrorCode,
        message: impl Into<String>,
        retryable: bool,
        user_action: Option<impl Into<String>>,
        correlation_id: impl Into<String>,
    ) -> Self {
        Self {
            code,
            message: redact_text(&message.into()).0,
            retryable,
            user_action: user_action.map(|a| redact_text(&a.into()).0),
            correlation_id: correlation_id.into(),
        }
    }
}

/// Progress indicator state avoiding fabricated percentages (`TDD §6.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum ProgressState {
    /// Percentage is unknown; UI MUST render an indeterminate indicator.
    Indeterminate {
        /// Human-readable status text.
        label: String,
    },
    /// Percentage is grounded in known `completed / total` counts (`total > 0`).
    Determinate {
        /// Completed units of work.
        completed: u32,
        /// Total known units of work.
        total: u32,
        /// Whole percentage `0..=100` computed from `completed / total`.
        percent: u8,
        /// Human-readable status text.
        label: String,
    },
}

impl ProgressState {
    /// Builds indeterminate progress when total count is zero or unknown.
    pub fn from_counts(completed: u32, total: Option<u32>, label: impl Into<String>) -> Self {
        let label = label.into();
        let Some(total) = total.filter(|&count| count > 0) else {
            return Self::Indeterminate { label };
        };
        let clamped = completed.min(total);
        let pct_u64 = u64::from(clamped).saturating_mul(100) / u64::from(total);
        let percent = u8::try_from(pct_u64.min(100)).unwrap_or(100);
        Self::Determinate {
            completed: clamped,
            total,
            percent,
            label,
        }
    }

    /// Returns `true` when the UI must display an indeterminate progress bar.
    pub fn is_indeterminate(&self) -> bool {
        matches!(self, Self::Indeterminate { .. })
    }

    /// Returns the percentage only when determinate; `None` when indeterminate.
    pub fn percent(&self) -> Option<u8> {
        match self {
            Self::Determinate { percent, .. } => Some(*percent),
            Self::Indeterminate { .. } => None,
        }
    }
}

/// Lifecycle state required for every asynchronous UI action (`TDD §6.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum AsyncActionState<T> {
    /// No action currently active.
    Idle,
    /// Action running asynchronously with honest progress state.
    Loading {
        /// Determinate or indeterminate progress.
        progress: ProgressState,
    },
    /// Action completed successfully.
    Success {
        /// Completed payload.
        data: T,
    },
    /// Action failed with a safe user-facing error.
    Failure {
        /// Redacted error DTO.
        error: SafeUiError,
    },
    /// Action was cancelled cleanly at a safe boundary.
    Cancelled {
        /// Explanation shown to the user.
        message: String,
    },
}

/// Cooperative cancellation handle shared between the GUI thread and async tasks.
#[derive(Debug, Clone, Default)]
pub struct CancellationHandle {
    inner: ScanCancellation,
}

impl CancellationHandle {
    /// Creates a new active cancellation handle.
    pub fn new() -> Self {
        Self::default()
    }

    /// Signals cooperative cancellation.
    pub fn cancel(&self) {
        self.inner.cancel();
    }

    /// Returns `true` once cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.inner.is_cancelled()
    }

    /// Resolves when cancellation is requested.
    pub async fn cancelled(&self) {
        self.inner.cancelled().await;
    }

    pub(crate) fn as_scan_cancellation(&self) -> &ScanCancellation {
        &self.inner
    }

    pub(crate) fn raw_flag(&self) -> &AtomicBool {
        self.inner.raw_flag()
    }
}

/// Outcome of validating user approval controls before requesting privileged repair.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprovalGateResult {
    /// All required acknowledgments and typed confirmation matched.
    Allowed,
    /// Blocked before crossing any privileged boundary.
    Blocked {
        /// Safe user-facing explanation.
        reason: String,
        /// Required phrase when typed confirmation was missing or mismatched.
        required_phrase: Option<String>,
    },
}

/// Enforces separate review confirmation, typed phrase gating, and no bulk "fix all" for `High`/`Critical`.
pub fn evaluate_repair_approval(
    plan: &RepairPlan,
    review_acknowledged: bool,
    typed_confirmation: Option<&str>,
    is_bulk_fix_all: bool,
) -> ApprovalGateResult {
    let risk_meta = risk_display(plan.risk);
    if is_bulk_fix_all && risk_meta.requires_typed_confirmation {
        return ApprovalGateResult::Blocked {
            reason: format!(
                "{} risk repairs cannot be included in bulk \"fix all\" actions.",
                risk_meta.label
            ),
            required_phrase: required_confirmation_phrase(plan.risk, &plan.playbook_id),
        };
    }

    if risk_meta.requires_separate_step && !review_acknowledged {
        return ApprovalGateResult::Blocked {
            reason: "Review the plan details and complete the separate confirmation step first."
                .to_owned(),
            required_phrase: required_confirmation_phrase(plan.risk, &plan.playbook_id),
        };
    }

    if let Some(expected) = required_confirmation_phrase(plan.risk, &plan.playbook_id) {
        let provided = typed_confirmation.map(str::trim).unwrap_or_default();
        if provided != expected {
            return ApprovalGateResult::Blocked {
                reason: format!(
                    "Exact typed confirmation phrase is required for {} risk repairs.",
                    risk_meta.label
                ),
                required_phrase: Some(expected),
            };
        }
    }

    ApprovalGateResult::Allowed
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn cancellation_handle_raw_flag_flips_synchronously() {
        let handle = CancellationHandle::new();
        assert!(!handle.raw_flag().load(Ordering::SeqCst));
        handle.cancel();
        assert!(handle.raw_flag().load(Ordering::SeqCst));
    }
}
