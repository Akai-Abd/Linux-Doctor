//! Canonical domain model for Linux Doctor.
//!
//! This crate is the innermost dependency layer (ADR-008, ADR-009) and MUST NOT
//! depend on operating-system, GUI, database, or network libraries.

pub mod error;
pub mod finding;
pub mod ids;
pub mod platform;
pub mod repair;
pub mod scan;
pub mod severity;

pub use error::{AppError, ErrorCode};
pub use finding::{Evidence, EvidenceSource, Finding, RedactionLevel};
pub use ids::{
    AuditEventId, BackupId, DeviceId, EvidenceId, FindingId, NotificationId, OperationId,
    ProfileId, RepairPlanId, RepairStepId, RepairTransactionId, ScanId, SchemaVersion, UnixMillis,
};
pub use platform::{Device, DeviceClass, InitSystem, OsInfo, PackageManagerKind};
pub use repair::{
    RepairApproval, RepairPlan, RepairRisk, RepairStepPreview, RepairStepResult, RepairStepState,
    RepairTransaction, RepairTransactionState, ReviewStatus,
};
pub use scan::{DiagnosticCategory, ScanCoverage, ScanRequest, ScanScope, ScanStatus, ScanSummary};
pub use severity::{Availability, Confidence, FindingStatus, ResultStatus, Severity};
