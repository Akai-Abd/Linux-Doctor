//! Canonical `ADR-009` and `TDD §1.1` user-facing honesty labels and metric formatting.

use ld_domain::{
    Confidence, FindingStatus, RepairRisk, RepairStepState, RepairTransaction,
    RepairTransactionState, ResultStatus, Severity,
};
use serde::{Deserialize, Serialize};

/// Display text required whenever a measurement or source is absent (`TDD §6.5`).
pub const UNAVAILABLE_LABEL: &str = "Unavailable";

pub use ld_repair::REQUIRED_HIGH_RISK_PHRASE;

/// Non-color-only risk presentation metadata (`TDD §6.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RiskDisplay {
    /// Text label (e.g., `"High"`).
    pub label: String,
    /// Icon identifier (never color alone).
    pub icon: String,
    /// Whether a separate review/confirmation step is required.
    pub requires_separate_step: bool,
    /// Whether an exact typed confirmation phrase is required.
    pub requires_typed_confirmation: bool,
}

/// Non-color-only severity presentation metadata (`TDD §6.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeverityDisplay {
    /// Text label.
    pub label: String,
    /// Icon identifier (never color alone).
    pub icon: String,
}

/// Whether a measurement is sampled over time or instantaneous (`TDD §6.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SamplingMode {
    /// Single point-in-time reading.
    Instantaneous,
    /// Aggregated or sampled over a bounded window.
    Sampled,
}

/// Honest metric representation ensuring unknown values never render as zero (`TDD §6.5`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub enum MetricDisplay {
    /// Reading was obtained from a bounded source.
    Available {
        /// Human-readable formatted value.
        value: String,
        /// Optional measurement unit.
        unit: Option<String>,
        /// Sampled vs instantaneous provenance.
        sampling: SamplingMode,
    },
    /// Reading could not be obtained; always displays `"Unavailable"` with an explicit reason.
    Unavailable {
        /// Always `"Unavailable"`.
        display: String,
        /// Non-empty explanation of why the value is unavailable.
        reason: String,
    },
}

impl MetricDisplay {
    /// Constructs an available metric display value.
    pub fn available(
        value: impl Into<String>,
        unit: Option<impl Into<String>>,
        sampling: SamplingMode,
    ) -> Self {
        Self::Available {
            value: value.into(),
            unit: unit.map(Into::into),
            sampling,
        }
    }

    /// Constructs an unavailable metric display value with explicit reason (never zero).
    pub fn unavailable(reason: impl Into<String>) -> Self {
        let raw = reason.into();
        let clean = if raw.trim().is_empty() {
            "No observation was collected for this metric.".to_owned()
        } else {
            raw
        };
        Self::Unavailable {
            display: UNAVAILABLE_LABEL.to_owned(),
            reason: clean,
        }
    }

    /// Returns the primary display text (`"Unavailable"` when absent, never `"0"`).
    pub fn display_text(&self) -> &str {
        match self {
            Self::Available { value, .. } => value.as_str(),
            Self::Unavailable { display, .. } => display.as_str(),
        }
    }

    /// Returns the explicit reason when unavailable.
    pub fn unavailable_reason(&self) -> Option<&str> {
        match self {
            Self::Available { .. } => None,
            Self::Unavailable { reason, .. } => Some(reason.as_str()),
        }
    }
}

/// Maps [`ResultStatus`] to canonical `TDD §1.1` diagnostic honesty labels.
pub fn result_status_label(status: ResultStatus) -> &'static str {
    match status {
        ResultStatus::Detected => "Detected",
        ResultStatus::Suspected => "Suspected",
        ResultStatus::NotDetected => "Not detected",
        ResultStatus::Unknown => "Unknown",
        ResultStatus::Skipped => "Skipped",
    }
}

/// Maps [`RepairTransactionState`] and verification flag to canonical `TDD §1.1` repair honesty labels.
///
/// Only `Succeeded` paired with `all_required_verified == true` yields `"Repaired and verified"`.
pub fn repair_outcome_label(
    state: RepairTransactionState,
    all_required_verified: bool,
) -> &'static str {
    match state {
        RepairTransactionState::Succeeded if all_required_verified => "Repaired and verified",
        RepairTransactionState::Succeeded | RepairTransactionState::PartiallySucceeded => {
            "Repair attempted, not verified"
        }
        RepairTransactionState::Failed
        | RepairTransactionState::RolledBack
        | RepairTransactionState::RollbackFailed
        | RepairTransactionState::NeedsManualIntervention
        | RepairTransactionState::NeedsRecovery => "Repair failed / rolled back",
        RepairTransactionState::Planned => "Planned",
        RepairTransactionState::Preflight => "Running preflight checks",
        RepairTransactionState::AwaitingApproval => "Awaiting approval",
        RepairTransactionState::Approved => "Approved",
        RepairTransactionState::Executing => "Executing",
        RepairTransactionState::Verifying => "Verifying",
        RepairTransactionState::Cancelled => "Cancelled",
        RepairTransactionState::RollingBack => "Rolling back",
    }
}

/// Computes the canonical honesty label for a [`RepairTransaction`].
///
/// Requires at least one step and `verification_passed == Some(true)` on every step
/// before reporting `"Repaired and verified"`.
pub fn transaction_outcome_label(tx: &RepairTransaction) -> &'static str {
    let all_required_verified = !tx.steps.is_empty()
        && tx
            .steps
            .iter()
            .all(|step| step.verification_passed == Some(true));
    repair_outcome_label(tx.state, all_required_verified)
}

/// Maps [`RepairStepState`] to a concise display label.
pub fn step_state_label(state: RepairStepState) -> &'static str {
    match state {
        RepairStepState::Pending => "Pending",
        RepairStepState::Checking => "Checking",
        RepairStepState::Ready => "Ready",
        RepairStepState::Executing => "Executing",
        RepairStepState::Verifying => "Verifying",
        RepairStepState::Succeeded => "Completed",
        RepairStepState::Failed => "Failed",
        RepairStepState::Skipped => "Skipped",
        RepairStepState::RollingBack => "Rolling back",
        RepairStepState::RolledBack => "Rolled back",
        RepairStepState::RollbackFailed => "Rollback failed",
    }
}

/// Maps [`RepairRisk`] to text + icon metadata and confirmation requirements.
pub fn risk_display(risk: RepairRisk) -> RiskDisplay {
    let (label, icon, requires_separate_step, requires_typed_confirmation) = match risk {
        RepairRisk::Informational => ("Informational", "info-circle", false, false),
        RepairRisk::Low => ("Low", "shield-check", true, false),
        RepairRisk::Medium => ("Medium", "warning-triangle", true, false),
        RepairRisk::High => ("High", "alert-octagon", true, true),
        RepairRisk::Critical => ("Critical", "danger-stop", true, true),
    };
    RiskDisplay {
        label: label.to_owned(),
        icon: icon.to_owned(),
        requires_separate_step,
        requires_typed_confirmation,
    }
}

/// Maps [`Severity`] to text + icon metadata (never color alone).
pub fn severity_display(severity: Severity) -> SeverityDisplay {
    let (label, icon) = match severity {
        Severity::Info => ("Info", "info-circle"),
        Severity::Low => ("Low", "flag-low"),
        Severity::Medium => ("Medium", "warning-triangle"),
        Severity::High => ("High", "alert-octagon"),
        Severity::Critical => ("Critical", "danger-stop"),
    };
    SeverityDisplay {
        label: label.to_owned(),
        icon: icon.to_owned(),
    }
}

/// Maps [`Confidence`] to a human-readable qualitative label.
pub fn confidence_label(confidence: Confidence) -> &'static str {
    match confidence {
        Confidence::Low => "Low",
        Confidence::Medium => "Medium",
        Confidence::High => "High",
    }
}

/// Maps [`FindingStatus`] to a human-readable lifecycle label.
pub fn finding_status_label(status: FindingStatus) -> &'static str {
    match status {
        FindingStatus::Open => "Open",
        FindingStatus::Acknowledged => "Acknowledged",
        FindingStatus::Resolved => "Resolved",
        FindingStatus::Dismissed => "Dismissed",
        FindingStatus::UnableToVerify => "Unable to verify",
        FindingStatus::Stale => "Stale",
    }
}

/// Returns the required typed confirmation phrase for `High` or `Critical` repair plans.
pub fn required_confirmation_phrase(risk: RepairRisk, _playbook_id: &str) -> Option<String> {
    match risk {
        RepairRisk::High | RepairRisk::Critical => Some(REQUIRED_HIGH_RISK_PHRASE.to_owned()),
        RepairRisk::Informational | RepairRisk::Low | RepairRisk::Medium => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_confirmation_phrase_matches_ld_repair_constant() {
        assert_eq!(
            required_confirmation_phrase(RepairRisk::High, "storage.offline_check"),
            Some(ld_repair::REQUIRED_HIGH_RISK_PHRASE.to_owned())
        );
        assert_eq!(
            required_confirmation_phrase(RepairRisk::Critical, "boot.rebuild_grub"),
            Some(ld_repair::REQUIRED_HIGH_RISK_PHRASE.to_owned())
        );
        assert_eq!(
            required_confirmation_phrase(RepairRisk::Low, "audio.restart_pipewire_user_service"),
            None
        );
        assert_eq!(
            required_confirmation_phrase(RepairRisk::Medium, "service.restart"),
            None
        );
        assert_eq!(
            required_confirmation_phrase(RepairRisk::Informational, "info.check"),
            None
        );
    }
}
