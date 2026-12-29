//! Pure UI-facing application service facade for Linux Doctor (`TDD §6.4`, `ADR-006`).
//!
//! Exposes strictly typed presentation DTOs and safe user-facing errors.
//! MUST NOT expose `ld-storage`, `rusqlite`, `ld-agent-protocol`, or `zbus` types.

pub mod dto;
mod knowledge;
pub mod labels;
mod recommendations;
pub mod screens;
pub mod service;
pub mod state;
mod trust;

pub use dto::{
    AppSnapshotDto, AudioScreenDto, BlockDeviceSummaryVm, BootKernelScreenDto, CorrelationChainVm,
    CorrelationReportVm, CorrelationRoleVm, CorrelationStepVm, CpuMemoryScreenDto,
    DeviceSummaryDto, DiagnosticsScreenDto, EvidenceItemDto, FindingDetailDto, FindingListItemDto,
    GpuDisplayScreenDto, HardwareScreenDto, InstalledKernelVm, KnowledgeSearchResponseVm,
    KnowledgeSearchResultVm, KnowledgeSourceKind, NetworkScreenDto, NotificationDto, OverviewDto,
    PackagesScreenDto, RecommendationBundleVm, RecommendationCompatibility,
    RecommendationTargetKind, RecommendationsReportVm, RecommendedArticleVm, RecommendedGuideVm,
    RecommendedPlaybookVm, RecoveryGuideVm, RepairApprovalDto, RepairHistoryScreenDto,
    RepairPlaybookOptionDto, RepairProgressScreenDto, RepairReviewDto, RepairStepDisplayDto,
    RepairTransactionDto, ReportPreviewDto, ReportsScreenDto, ScanHistoryItemDto, ScanRunDto,
    ScreenId, SettingsScreenDto, StorageScreenDto, SystemFileCheckVm, TrustedKeyDto,
};
pub use labels::{
    MetricDisplay, REQUIRED_HIGH_RISK_PHRASE, RiskDisplay, SamplingMode, SeverityDisplay,
    confidence_label, finding_status_label, repair_outcome_label, required_confirmation_phrase,
    result_status_label, risk_display, severity_display, transaction_outcome_label,
};
pub use service::{
    AppService, ScanProfile, default_db_path, is_running_as_root, is_running_as_root_from_status,
};
pub use state::{
    ApprovalGateResult, AsyncActionState, CancellationHandle, ProgressState, SafeUiError,
    evaluate_repair_approval,
};
pub use trust::{RepairPathsConfig, TrustStoreConfig, validate_trust_override_files};
