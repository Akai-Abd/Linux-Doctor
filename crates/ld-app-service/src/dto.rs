//! Pure presentation DTOs for all 16 `TDD §6.2` screens (no `SQLite` or D-Bus types).

use crate::labels::{MetricDisplay, RiskDisplay, SeverityDisplay};
use crate::state::ProgressState;
use ld_domain::{
    DiagnosticCategory, RepairPlan, RepairTransactionState, ScanCoverage, ScanId, ScanStatus,
    UnixMillis,
};
use serde::{Deserialize, Serialize};

/// Canonical identifiers for all 16 `TDD §6.2` screens.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ScreenId {
    /// Overview dashboard.
    Overview,
    /// Scoped diagnostics and scan history.
    Diagnostics,
    /// Detailed finding explanation and evidence.
    FindingDetail,
    /// Discovered hardware inventory.
    Hardware,
    /// CPU and memory metrics.
    CpuMemory,
    /// GPU and display topology.
    GpuDisplay,
    /// Audio stack status.
    Audio,
    /// Filesystems, mounts, and SMART status.
    Storage,
    /// Network interfaces and routes.
    Network,
    /// Package manager status.
    Packages,
    /// Boot and kernel metadata.
    BootKernel,
    /// Repair plan review and approval gating.
    RepairReview,
    /// Live/latest repair transaction progress.
    RepairProgress,
    /// Read-only repair transaction history.
    RepairHistory,
    /// Redacted report preview and export.
    Reports,
    /// Privacy, retention, and update settings.
    Settings,
}

impl ScreenId {
    /// All 16 canonical screens in navigation order.
    pub const ALL: [Self; 16] = [
        Self::Overview,
        Self::Diagnostics,
        Self::FindingDetail,
        Self::Hardware,
        Self::CpuMemory,
        Self::GpuDisplay,
        Self::Audio,
        Self::Storage,
        Self::Network,
        Self::Packages,
        Self::BootKernel,
        Self::RepairReview,
        Self::RepairProgress,
        Self::RepairHistory,
        Self::Reports,
        Self::Settings,
    ];

    /// Human-readable navigation title.
    pub fn title(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Diagnostics => "Diagnostics",
            Self::FindingDetail => "Finding detail",
            Self::Hardware => "Hardware",
            Self::CpuMemory => "CPU & Memory",
            Self::GpuDisplay => "GPU & Display",
            Self::Audio => "Audio",
            Self::Storage => "Storage",
            Self::Network => "Network",
            Self::Packages => "Packages",
            Self::BootKernel => "Boot & Kernel",
            Self::RepairReview => "Repair review",
            Self::RepairProgress => "Repair progress",
            Self::RepairHistory => "Repair history",
            Self::Reports => "Reports",
            Self::Settings => "Settings",
        }
    }
}

/// Summary DTO for a finding row in overview/list views.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingListItemDto {
    /// Opaque finding ID string.
    pub id: String,
    /// Owning rule ID.
    pub rule_id: String,
    /// Concise title.
    pub title: String,
    /// Text severity label.
    pub severity_label: String,
    /// Icon identifier (never color alone).
    pub severity_icon: String,
    /// Text confidence label.
    pub confidence_label: String,
    /// Honesty status label (`Detected`, `Suspected`, `Not detected`, `Unknown`, `Skipped`).
    pub status_label: String,
    /// Lifecycle status label.
    pub lifecycle_label: String,
    /// Short summary.
    pub summary: String,
    /// Detection timestamp (UTC Unix milliseconds).
    pub detected_at: UnixMillis,
}

/// Redacted evidence record displayed inside Finding detail.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceItemDto {
    /// Opaque evidence ID string.
    pub id: String,
    /// Collector identifier.
    pub collector_id: String,
    /// Normalized evidence key.
    pub key: String,
    /// Safe display string (redacted if non-public).
    pub value_display: String,
    /// Optional unit.
    pub unit: Option<String>,
    /// Observation timestamp (UTC Unix milliseconds).
    pub observed_at: UnixMillis,
    /// Source category label.
    pub source_label: String,
    /// Redaction policy label.
    pub redaction_label: String,
}

/// Full presentation DTO for the `Finding detail` screen (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FindingDetailDto {
    /// List item header fields.
    pub header: FindingListItemDto,
    /// Detailed explanation distinguishing facts from uncertainty.
    pub explanation: String,
    /// Explicit limitations when confidence is below High or checks were incomplete.
    pub limitations: Vec<String>,
    /// Cited evidence records supporting this finding.
    pub evidence: Vec<EvidenceItemDto>,
    /// Compatible remediation playbook IDs (require plan review before running).
    pub remediation_ids: Vec<String>,
    /// Notice explaining repair engine readiness.
    pub repair_availability_note: String,
}

/// Notification banner DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationDto {
    /// Opaque notification ID.
    pub id: String,
    /// Notification kind.
    pub kind: String,
    /// Severity label.
    pub severity_label: String,
    /// Short title.
    pub title: String,
    /// Body text.
    pub body: String,
    /// Creation timestamp (UTC Unix milliseconds).
    pub created_at: UnixMillis,
    /// Whether read.
    pub is_read: bool,
}

/// Scan history row DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanHistoryItemDto {
    /// Opaque scan ID string.
    pub id: String,
    /// Scan status.
    pub status: ScanStatus,
    /// Human-readable status label.
    pub status_label: String,
    /// Start timestamp (UTC Unix milliseconds).
    pub started_at: UnixMillis,
    /// Completion timestamp, when finished.
    pub completed_at: Option<UnixMillis>,
    /// Total collectors requested.
    pub collectors_total: u32,
    /// Collectors completed cleanly.
    pub collectors_completed: u32,
    /// Findings recorded.
    pub findings_total: u32,
    /// Errors recorded.
    pub errors_total: u32,
}

/// Output DTO of a completed read-only scan run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScanRunDto {
    /// Scan ID string.
    pub scan_id: ScanId,
    /// Persisted summary item.
    pub summary: ScanHistoryItemDto,
    /// Separate coverage counters (never conflates unknown with healthy).
    pub coverage: ScanCoverage,
    /// Findings formatted for UI lists.
    pub findings: Vec<FindingListItemDto>,
    /// Full finding detail DTOs for immediate inspection.
    pub finding_details: Vec<FindingDetailDto>,
    /// Deterministic offline root-cause correlation report.
    pub correlations: CorrelationReportVm,
    /// Deterministic offline evidence-based recommendations report.
    pub recommendations: RecommendationsReportVm,
    /// Whether process was running as unprivileged user.
    pub running_as_root: bool,
}

/// Discovered device summary DTO.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeviceSummaryDto {
    /// Opaque device ID string.
    pub id: String,
    /// Device class label.
    pub class_label: String,
    /// Reported vendor or `"Unavailable"`.
    pub vendor: MetricDisplay,
    /// Reported model or `"Unavailable"`.
    pub model: MetricDisplay,
    /// Bound driver or `"Unavailable"`.
    pub driver: MetricDisplay,
    /// Source freshness note.
    pub source_freshness: String,
}

/// Overview screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OverviewDto {
    /// Display OS/system name.
    pub system_name: String,
    /// Last scan age/status label.
    pub last_scan_label: String,
    /// Total findings in latest scan.
    pub findings_total: u32,
    /// Count of High/Critical findings.
    pub high_or_critical_total: u32,
    /// Count of Unknown checks/findings.
    pub unknown_checks_total: u32,
    /// Count of discovered hardware devices.
    pub devices_total: u32,
    /// Whether a scan is currently running.
    pub scan_running: bool,
    /// Whether incomplete checks exist in the latest scan.
    pub has_incomplete_checks: bool,
    /// Recent findings.
    pub recent_findings: Vec<FindingListItemDto>,
    /// Recent notifications / activity.
    pub recent_activity: Vec<NotificationDto>,
}

/// Diagnostics screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticsScreenDto {
    /// Available diagnostic categories.
    pub available_categories: Vec<DiagnosticCategory>,
    /// Current progress state (indeterminate when total unknown).
    pub progress: ProgressState,
    /// Whether cancellation is available.
    pub can_cancel: bool,
    /// Scan history items.
    pub scan_history: Vec<ScanHistoryItemDto>,
}

/// Hardware screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardwareScreenDto {
    /// Discovered hardware devices.
    pub devices: Vec<DeviceSummaryDto>,
    /// Overall freshness note.
    pub freshness_note: String,
}

/// CPU & Memory screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CpuMemoryScreenDto {
    /// CPU model metric.
    pub cpu_model: MetricDisplay,
    /// Logical core count metric.
    pub logical_cores: MetricDisplay,
    /// Total memory metric.
    pub memory_total: MetricDisplay,
    /// Available memory metric.
    pub memory_available: MetricDisplay,
    /// Swap total metric.
    pub swap_total: MetricDisplay,
    /// Swap free metric.
    pub swap_free: MetricDisplay,
    /// Pressure indicator metric (unavailable if PSI not collected).
    pub pressure_indicator: MetricDisplay,
    /// Usage history series note (never fabricated).
    pub usage_history_status: MetricDisplay,
}

/// GPU & Display screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GpuDisplayScreenDto {
    /// Detected GPU count metric.
    pub device_count: MetricDisplay,
    /// Unbound GPU card count metric.
    pub unbound_card_count: MetricDisplay,
    /// Bound drivers list.
    pub bound_drivers: Vec<String>,
    /// Display topology availability note.
    pub display_topology: MetricDisplay,
    /// Explicit note on unavailable proprietary telemetry.
    pub proprietary_telemetry: MetricDisplay,
}

/// Audio screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AudioScreenDto {
    /// Audio server status metric.
    pub audio_server_status: MetricDisplay,
    /// ALSA card count metric.
    pub alsa_cards_count: MetricDisplay,
    /// Honest test guidance (never claims audible output verified automatically).
    pub test_guidance: String,
}

/// Summary view model for a discovered physical block device (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockDeviceSummaryVm {
    /// Kernel device name (for example, `"sda"` or `"nvme0n1"`).
    pub name: String,
    /// Redacted device model string, if exposed.
    pub model: Option<String>,
    /// Reported size in bytes, if exposed.
    pub size_bytes: Option<u64>,
    /// Whether the device is marked removable.
    pub removable: bool,
    /// Whether the device is rotational (HDD vs SSD/NVMe).
    pub rotational: bool,
    /// Whether the device is marked read-only.
    pub read_only: bool,
}

/// Summary DTO for a locally discovered repair playbook selectable in `Repair review`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairPlaybookOptionDto {
    /// Stable playbook identifier.
    pub id: String,
    /// Semantic version string.
    pub version: String,
    /// Human-readable playbook title.
    pub title: String,
    /// Concise playbook description.
    pub description: String,
    /// Non-color-only risk presentation metadata.
    pub risk: RiskDisplay,
    /// Whether reboot is required after verification.
    pub requires_reboot: bool,
    /// Whether the playbook carries a signature block.
    pub is_signed: bool,
}

/// Storage screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StorageScreenDto {
    /// Mount count metric.
    pub mount_count: MetricDisplay,
    /// Non-virtual read-only mounts detected.
    pub readonly_mounts: Vec<String>,
    /// Capacity chart metric.
    pub capacity_status: MetricDisplay,
    /// SMART health metric.
    pub smart_status: MetricDisplay,
    /// Physical block devices discovered read-only from sysfs/lsblk.
    #[serde(default)]
    pub block_devices: Vec<BlockDeviceSummaryVm>,
    /// Discovered partition device names.
    #[serde(default)]
    pub partitions: Vec<String>,
    /// Summary of complex storage layouts (LVM, RAID, Btrfs, LUKS).
    #[serde(default)]
    pub complex_layouts_summary: Option<String>,
    /// Summary of storage I/O error indicators.
    #[serde(default)]
    pub io_error_summary: Option<String>,
    /// Explicit safety notice for read-only default.
    pub safety_notice: String,
}

/// Network screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkScreenDto {
    /// Non-loopback interface count metric.
    pub interface_count: MetricDisplay,
    /// Interface names.
    pub interfaces: Vec<String>,
    /// Route table metric.
    pub route_table: MetricDisplay,
    /// DNS status metric.
    pub dns_status: MetricDisplay,
    /// Privacy note reminding addresses are redacted in shareable reports.
    pub redaction_notice: String,
}

/// Packages screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackagesScreenDto {
    /// Detected package manager labels.
    pub detected_managers: Vec<String>,
    /// Broken dependency finding metric.
    pub broken_dependency_status: MetricDisplay,
    /// Safety note about previewing package transactions before applying.
    pub preview_notice: String,
}

/// Presentation view model for an installed kernel discovered under `/boot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledKernelVm {
    /// Kernel release version string.
    pub version: String,
    /// Whether a matching readable initramfs/initrd image was found.
    pub has_initramfs: bool,
    /// Whether this kernel matches the currently running kernel.
    pub is_running: bool,
}

/// Presentation view model for a critical `/etc` system file check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemFileCheckVm {
    /// Logical absolute path under `/` (for example, `"/etc/fstab"`).
    pub path: String,
    /// Normalized check status label/code.
    pub status: String,
    /// Count of detected issues for this file.
    pub issue_count: u64,
    /// Redacted summary of the inspection outcome.
    pub summary: String,
    /// Whether any remediation requires a verified backup.
    pub backup_required: bool,
}

/// Presentation view model for a built-in offline recovery guide.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecoveryGuideVm {
    /// Stable guide identifier.
    pub id: String,
    /// Guide title.
    pub title: String,
    /// Condition where the guide applies.
    pub applies_when: String,
    /// Prominent safety warning shown before steps.
    pub risk_notice: String,
    /// Whether offline live recovery media is typically required.
    pub requires_live_media: bool,
    /// Ordered recovery steps.
    pub steps: Vec<String>,
    /// Actions the operator must avoid.
    pub do_not_do: Vec<String>,
    /// Distribution-specific guidance notes.
    pub distro_notes: String,
}

/// Canonical source categories returned by offline knowledge search.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum KnowledgeSourceKind {
    /// Built-in offline emergency/boot recovery guide from `ld-collectors`.
    BundledGuide,
    /// Curated verified offline article bundled in `ld-knowledge`.
    BundledArticle,
    /// Persisted local diagnostic finding (redacted before matching/display).
    LocalFinding,
    /// Unexpired verified entry stored in `knowledge_cache` (redacted before matching/display).
    LocalCache,
}

impl KnowledgeSourceKind {
    /// Human-readable source label shown in search results.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::BundledGuide => "Bundled recovery guide",
            Self::BundledArticle => "Bundled offline article",
            Self::LocalFinding => "Local diagnostic finding",
            Self::LocalCache => "Cached knowledge entry",
        }
    }

    /// Deterministic tie-breaking priority (lower sorts first).
    #[must_use]
    pub const fn priority(self) -> u8 {
        match self {
            Self::LocalFinding => 0,
            Self::BundledGuide => 1,
            Self::BundledArticle => 2,
            Self::LocalCache => 3,
        }
    }
}

/// Single ranked result returned by offline unified knowledge search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeSearchResultVm {
    /// Stable entry or finding identifier.
    pub id: String,
    /// Originating local knowledge source.
    pub source: KnowledgeSourceKind,
    /// Human-readable label for `source`.
    pub source_label: String,
    /// Entry title (redacted for local sources).
    pub title: String,
    /// Concise summary (redacted for local sources).
    pub summary: String,
    /// Markdown body or ordered recovery steps (redacted for local sources).
    pub body_or_steps: String,
    /// Associated canonical diagnostic rule IDs.
    pub rule_ids: Vec<String>,
    /// Optional distribution-specific notes.
    pub distro_notes: Option<String>,
    /// Optional safety/risk notice shown before guidance.
    pub risk_notice: Option<String>,
    /// Whether live recovery media is typically required.
    pub requires_live_media: bool,
    /// Review/provenance label for display.
    pub review_status_label: String,
    /// Number of unique query terms matched across searchable fields.
    pub match_count: usize,
    /// Optional content digest for integrity display.
    pub content_hash: Option<String>,
}

/// Response envelope for offline unified knowledge search.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeSearchResponseVm {
    /// Trimmed query string that was evaluated.
    pub query: String,
    /// Matching mode (always `"substring_like"`).
    pub match_mode: String,
    /// Whether search executed strictly offline (always `true`).
    pub offline_only: bool,
    /// Total matched items across all sources before `limit` truncation.
    pub total_matches: usize,
    /// Ranked, deduplicated results truncated to `limit`.
    pub results: Vec<KnowledgeSearchResultVm>,
    /// Explicit disclosure of matching semantics and limitations.
    pub limitation_note: String,
}

/// Boot & Kernel screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BootKernelScreenDto {
    /// Kernel release metric.
    pub kernel_release: MetricDisplay,
    /// Architecture metric.
    pub architecture: MetricDisplay,
    /// Init system metric.
    pub init_system: MetricDisplay,
    /// Boot entry inventory metric.
    pub boot_entries: MetricDisplay,
    /// Module status metric.
    pub module_status: MetricDisplay,
    /// Firmware mode metric (`"UEFI"`, `"Legacy BIOS"`, or `"Unavailable"`).
    pub firmware_mode: MetricDisplay,
    /// Secure Boot state metric (`"Enabled"`, `"Disabled"`, or `"Unavailable"`).
    pub secure_boot: MetricDisplay,
    /// DKMS status metric (`"Available"` or `"Unavailable"` with reason).
    pub dkms_status: MetricDisplay,
    /// Installed kernels discovered under `/boot`.
    pub installed_kernels: Vec<InstalledKernelVm>,
    /// DKMS/out-of-tree driver mismatches affecting the running kernel.
    pub driver_mismatches: Vec<String>,
    /// Critical `/etc` system file integrity checks.
    pub system_file_checks: Vec<SystemFileCheckVm>,
    /// Built-in offline emergency and boot recovery guides.
    pub recovery_guides: Vec<RecoveryGuideVm>,
    /// Honest kernel downgrade safety summary (never auto-executes).
    pub downgrade_safety_note: String,
    /// Explicit notice that bootloader writes require backup and typed confirmation.
    pub safety_notice: String,
}

/// Pure UI DTO describing a trusted Ed25519 playbook signing key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedKeyDto {
    /// Key identifier referenced by playbook signatures.
    pub key_id: String,
    /// Signature algorithm identifier (must be `"ed25519"`).
    pub algorithm: String,
    /// Lowercase 64-character hex-encoded Ed25519 public key (32 bytes).
    pub public_key_hex: String,
    /// Explicit revocation flag.
    pub revoked: bool,
    /// Expiry timestamp (UTC Unix ms).
    pub expires_at: UnixMillis,
}

/// Pure UI DTO carrying user approval inputs for executing a signed repair playbook.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairApprovalDto {
    /// Step IDs explicitly approved by the user.
    pub approved_step_ids: Vec<String>,
    /// Typed confirmation phrase required for `High`/`Critical` risk operations.
    pub typed_confirmation: Option<String>,
    /// Whether impact disclosure was presented and acknowledged (`Medium`/`High`).
    pub impact_disclosed: bool,
    /// Offline/manual recovery guidance required for `High` risk operations.
    pub recovery_guidance: Option<String>,
    /// True when invoked from an automated / "fix all" action (`Low` only).
    pub is_fix_all: bool,
    /// Redacted actor label recorded in metadata/audit logs.
    pub actor: String,
}

/// Display DTO for a single repair step.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairStepDisplayDto {
    /// Step ID string.
    pub step_id: String,
    /// Operation ID.
    pub operation_id: String,
    /// Step title/description.
    pub title: String,
    /// Risk label + icon (never color alone).
    pub risk: RiskDisplay,
    /// Whether rollback is supported.
    pub reversible: bool,
    /// Step state label.
    pub state_label: String,
    /// Redacted output summary if available.
    pub output_summary: Option<String>,
    /// Verification outcome (`None` if unverified).
    pub verification_passed: Option<bool>,
}

/// Repair review screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairReviewDto {
    /// Reviewed plan ID.
    pub plan_id: String,
    /// Playbook ID.
    pub playbook_id: String,
    /// Playbook version.
    pub playbook_version: String,
    /// Title.
    pub title: String,
    /// Description.
    pub description: String,
    /// Risk text + icon metadata.
    pub risk: RiskDisplay,
    /// Ordered step previews.
    pub steps: Vec<RepairStepDisplayDto>,
    /// Whether reboot is required.
    pub requires_reboot: bool,
    /// Required exact typed confirmation phrase for `High`/`Critical`.
    pub required_confirmation_phrase: Option<String>,
    /// Whether bulk "fix all" is allowed (`false` for `High`/`Critical`).
    pub bulk_fix_all_allowed: bool,
    /// Backup and rollback limitation notice.
    pub backup_notice: String,
    /// Current backend availability notice.
    pub execution_availability: String,
    /// Whether this repair plan is currently eligible to execute.
    #[serde(default)]
    pub can_execute: bool,
    /// Human-readable execution mode label (for example, `"Unprivileged user session"`, `"Privileged root agent (Polkit required)"`, or `"Blocked"`).
    #[serde(default)]
    pub execution_mode_label: String,
}

/// Repair transaction display DTO shared by progress and history screens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairTransactionDto {
    /// Transaction ID string.
    pub id: String,
    /// Plan ID string.
    pub plan_id: String,
    /// Persisted playbook ID (`"Unavailable"` if absent).
    pub playbook_id: String,
    /// Persisted transaction risk display (`"Unavailable"` if unrecognized — never defaults to `Informational`).
    pub risk: RiskDisplay,
    /// Underlying lifecycle state.
    pub state: RepairTransactionState,
    /// Canonical `TDD §1.1` honesty label.
    pub outcome_label: String,
    /// Creation timestamp (UTC Unix milliseconds).
    pub created_at: UnixMillis,
    /// Last updated timestamp (UTC Unix milliseconds).
    pub updated_at: UnixMillis,
    /// Step details.
    pub steps: Vec<RepairStepDisplayDto>,
    /// Audit correlation ID.
    pub audit_correlation_id: String,
    /// Rollback status summary.
    pub rollback_status: String,
}

/// Repair progress screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairProgressScreenDto {
    /// Active or most recent transaction, if any.
    pub active_transaction: Option<RepairTransactionDto>,
    /// Derived lifecycle banner status (`"idle"`, `"loading"`, `"success"`, `"failure"`, `"cancelled"`).
    pub banner_status: String,
    /// Progress indicator (indeterminate when step count/percent unknown).
    pub progress: ProgressState,
    /// Whether safe cancellation is currently allowed.
    pub can_cancel: bool,
    /// Explicit availability note.
    pub backend_status: String,
}

/// Repair history screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairHistoryScreenDto {
    /// Immutable historical transactions read-only from storage.
    pub transactions: Vec<RepairTransactionDto>,
    /// Explicit availability note.
    pub notice: String,
}

/// Redacted report preview DTO (`TDD §6.2`, `TDD-017`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportPreviewDto {
    /// Schema version.
    pub schema_version: u32,
    /// Scan ID string.
    pub scan_id: String,
    /// Redacted findings JSON.
    pub findings_json: Vec<serde_json::Value>,
    /// Redacted evidence JSON (`LocalOnly`/`Sensitive` excluded).
    pub evidence_json: Vec<serde_json::Value>,
    /// Home paths masked.
    pub redacted_home_paths: usize,
    /// IP addresses masked.
    pub redacted_ip_addresses: usize,
    /// MAC addresses masked.
    pub redacted_mac_addresses: usize,
    /// Secrets/tokens masked.
    pub redacted_secrets: usize,
    /// Non-public evidence records excluded by policy.
    pub excluded_evidence_count: usize,
    /// Generation timestamp (UTC Unix milliseconds).
    pub generated_at: UnixMillis,
}

/// Reports screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportsScreenDto {
    /// Preview of what would leave the machine if exported/uploaded.
    pub preview: Option<ReportPreviewDto>,
    /// Plain-language redaction summary.
    pub redaction_summary: String,
    /// Whether automatic upload is enabled (always `false` by default).
    pub auto_upload_enabled: bool,
}

/// Settings screen DTO (`TDD §6.2`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[allow(clippy::struct_excessive_bools)]
pub struct SettingsScreenDto {
    /// Remote knowledge opt-in flag (default `false`).
    pub remote_knowledge_enabled: bool,
    /// Remote AI opt-in flag (default `false`).
    pub remote_ai_enabled: bool,
    /// Telemetry opt-in flag (default `false`).
    pub telemetry_enabled: bool,
    /// Strict redaction flag (default `true`).
    pub strict_redaction: bool,
    /// Raw evidence retention in days.
    pub raw_evidence_retention_days: u32,
    /// Audit retention in days (`>= 180`).
    pub audit_retention_days: u32,
    /// Update channel name.
    pub update_channel: String,
    /// Whether the process is currently running as root (must be `false`).
    pub running_as_root: bool,
    /// Qt 6 / QML frontend runtime status disclosure.
    pub ui_runtime_status: String,
}

/// Structural role of a step within a deterministic root-cause correlation chain.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CorrelationRoleVm {
    /// Primary hypothesized root trigger of the chain.
    PrimaryTrigger,
    /// Secondary condition amplifying or contributing to the issue.
    ContributingFactor,
    /// Observable effect potentially downstream of the trigger.
    DownstreamSymptom,
    /// Read-only safety guard or measurement disclaimer attached for context.
    SafetyGuard,
}

/// Ordered redacted step within a [`CorrelationChainVm`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationStepVm {
    /// 1-based position in the hypothesized causal sequence.
    pub order: usize,
    /// Structural role identifier (`snake_case`).
    pub role: CorrelationRoleVm,
    /// Human-readable role label.
    pub role_label: String,
    /// Referenced finding ID when backed by a finding.
    pub finding_id: Option<String>,
    /// Rule ID associated with `finding_id`, when applicable.
    pub rule_id: Option<String>,
    /// Redacted evidence key when backed directly by an evidence record.
    pub evidence_key: Option<String>,
    /// Redacted concise step title.
    pub label: String,
    /// Redacted explanation of why this step is linked to the chain.
    pub rationale: String,
}

/// Single redacted deterministic hypothesis linking co-occurring findings and evidence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationChainVm {
    /// Stable correlation rule identifier.
    pub id: String,
    /// Redacted human-readable chain title.
    pub title: String,
    /// Redacted summary of the co-occurring signals.
    pub summary: String,
    /// Redacted plain-language root-cause hypothesis statement.
    pub root_hypothesis: String,
    /// Text severity label (never color alone).
    pub severity_label: String,
    /// Icon identifier matching `severity_label`.
    pub severity_icon: String,
    /// Qualitative confidence label.
    pub confidence_label: String,
    /// Redacted non-causal uncertainty label.
    pub uncertainty_label: String,
    /// Ordered redacted causal hypothesis steps.
    pub steps: Vec<CorrelationStepVm>,
    /// Deduplicated supporting finding IDs.
    pub supporting_finding_ids: Vec<String>,
    /// Deduplicated supporting evidence IDs.
    pub supporting_evidence_ids: Vec<String>,
    /// Redacted plausible alternative explanations.
    pub alternative_explanations: Vec<String>,
    /// Redacted evidence gaps and analytical limitations.
    pub limitations: Vec<String>,
}

/// Response envelope for deterministic offline root-cause correlation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CorrelationReportVm {
    /// Always `true`; correlation runs strictly offline.
    pub offline_only: bool,
    /// Correlation engine mode identifier.
    pub engine_mode: String,
    /// Redacted global disclaimer explaining that correlation is not causation.
    pub causation_disclaimer: String,
    /// Matched redacted correlation chains sorted deterministically.
    pub chains: Vec<CorrelationChainVm>,
    /// Active finding IDs not referenced in any chain.
    pub uncorrelated_finding_ids: Vec<String>,
}

/// Platform compatibility assessment for a recommended article or playbook.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendationCompatibility {
    /// Reported host platform satisfies declared compatibility constraints.
    Compatible,
    /// Reported host platform does not satisfy one or more declared constraints.
    Incompatible,
    /// Host platform metadata was unavailable, so compatibility could not be checked.
    Unknown,
}

/// Target kind to which a [`RecommendationBundleVm`] is attached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RecommendationTargetKind {
    /// Attached to a deterministic correlation chain hypothesis.
    CorrelationChain,
    /// Attached to an active diagnostic finding.
    Finding,
}

/// Curated bundled offline article linked by canonical diagnostic rule ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendedArticleVm {
    /// Stable bundled article identifier.
    pub id: String,
    /// Redacted human-readable article title.
    pub title: String,
    /// Redacted concise article summary.
    pub summary: String,
    /// Sorted, deduplicated rule IDs shared between the article and target.
    pub matched_rule_ids: Vec<String>,
    /// Redacted distribution-specific notes.
    pub distro_notes: String,
    /// Redacted safety and risk notice.
    pub risk_notice: String,
    /// Review provenance label (`"Verified (bundled)"`).
    pub review_status_label: String,
    /// Platform compatibility status against observed host OS info.
    pub compatibility: RecommendationCompatibility,
    /// Redacted explanation of the compatibility status.
    pub compatibility_note: String,
    /// SHA-256 hex digest of the bundled article body.
    pub content_hash: String,
    /// Redacted explanation of why this article was linked.
    pub match_basis: String,
}

/// Curated bundled offline recovery guide linked to a chain or rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendedGuideVm {
    /// Stable recovery guide identifier.
    pub id: String,
    /// Redacted human-readable guide title.
    pub title: String,
    /// Redacted condition describing when the guide applies.
    pub applies_when: String,
    /// Redacted safety warning shown before steps.
    pub risk_notice: String,
    /// Whether live recovery media is normally required.
    pub requires_live_media: bool,
    /// Redacted distribution-specific notes.
    pub distro_notes: String,
    /// Redacted ordered recovery steps.
    pub steps: Vec<String>,
    /// Redacted actions the operator must avoid.
    pub do_not_do: Vec<String>,
    /// Redacted explanation of why this guide was linked.
    pub match_basis: String,
}

/// Verified bundled catalog playbook metadata linked to a chain or finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendedPlaybookVm {
    /// Stable playbook identifier.
    pub id: String,
    /// Semantic version string.
    pub version: String,
    /// Redacted human-readable playbook title.
    pub title: String,
    /// Redacted playbook description.
    pub description: String,
    /// Non-color-only risk presentation metadata.
    pub risk: RiskDisplay,
    /// Whether a reboot is required after verification.
    pub requires_reboot: bool,
    /// Review provenance label (`"Verified metadata (bundled catalog)"`).
    pub review_status_label: String,
    /// Whether the playbook carries a signature structure.
    pub is_signed: bool,
    /// Honest execution gating status disclosure.
    pub execution_status_label: String,
    /// Platform compatibility status against observed host OS info.
    pub compatibility: RecommendationCompatibility,
    /// Redacted explanation of the compatibility status.
    pub compatibility_note: String,
    /// Redacted distribution IDs declared by the playbook.
    pub supported_distros: Vec<String>,
    /// Redacted explanation of why this playbook was linked.
    pub match_basis: String,
}

/// Deterministic offline recommendations attached to a correlation chain or active finding.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendationBundleVm {
    /// Kind of target (`correlation_chain` or `finding`).
    pub target_kind: RecommendationTargetKind,
    /// Stable target identifier (chain ID or finding ID).
    pub target_id: String,
    /// Redacted target title.
    pub title: String,
    /// Sorted, deduplicated rule IDs associated with the target.
    pub rule_ids: Vec<String>,
    /// Linked bundled articles sorted by `id` ascending.
    pub articles: Vec<RecommendedArticleVm>,
    /// Linked bundled recovery guides sorted by `id` ascending.
    pub recovery_guides: Vec<RecommendedGuideVm>,
    /// Linked verified catalog playbooks sorted by `id` ascending.
    pub playbooks: Vec<RecommendedPlaybookVm>,
    /// Non-empty caveats, compatibility notices, and execution boundaries.
    pub limitations: Vec<String>,
}

/// Response envelope for deterministic offline evidence-based recommendations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecommendationsReportVm {
    /// Always `true`; linking executes strictly offline.
    pub offline_only: bool,
    /// Deterministic linking engine mode identifier.
    pub engine_mode: String,
    /// Redacted global disclaimer explaining offline non-AI, non-executing scope.
    pub disclaimer: String,
    /// Bundles for correlation chains in the input report's order.
    pub chain_recommendations: Vec<RecommendationBundleVm>,
    /// Bundles for active (`Detected`/`Suspected`) findings sorted deterministically.
    pub finding_recommendations: Vec<RecommendationBundleVm>,
    /// Total curated bundled offline articles loaded.
    pub catalog_articles_total: usize,
    /// Total curated bundled offline recovery guides loaded.
    pub catalog_guides_total: usize,
    /// Total bundled catalog YAML playbooks loaded.
    pub catalog_playbooks_total: usize,
}

/// Complete snapshot holding all 16 `TDD §6.2` screen DTOs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSnapshotDto {
    /// Overview screen DTO.
    pub overview: OverviewDto,
    /// Diagnostics screen DTO.
    pub diagnostics: DiagnosticsScreenDto,
    /// Finding detail screen DTO for the most notable finding (if any).
    pub selected_finding_detail: Option<FindingDetailDto>,
    /// All finding detail DTOs from the latest scan.
    pub finding_details: Vec<FindingDetailDto>,
    /// Deterministic offline root-cause correlation report for the latest scan.
    pub correlations: CorrelationReportVm,
    /// Deterministic offline evidence-based recommendations report for the latest scan.
    pub recommendations: RecommendationsReportVm,
    /// Hardware screen DTO.
    pub hardware: HardwareScreenDto,
    /// CPU & Memory screen DTO.
    pub cpu_memory: CpuMemoryScreenDto,
    /// GPU & Display screen DTO.
    pub gpu_display: GpuDisplayScreenDto,
    /// Audio screen DTO.
    pub audio: AudioScreenDto,
    /// Storage screen DTO.
    pub storage: StorageScreenDto,
    /// Network screen DTO.
    pub network: NetworkScreenDto,
    /// Packages screen DTO.
    pub packages: PackagesScreenDto,
    /// Boot & Kernel screen DTO.
    pub boot_kernel: BootKernelScreenDto,
    /// Repair review sample/placeholder DTO.
    pub repair_review: Option<RepairReviewDto>,
    /// Repair progress screen DTO.
    pub repair_progress: RepairProgressScreenDto,
    /// Repair history screen DTO.
    pub repair_history: RepairHistoryScreenDto,
    /// Reports screen DTO.
    pub reports: ReportsScreenDto,
    /// Settings screen DTO.
    pub settings: SettingsScreenDto,
}

impl AppSnapshotDto {
    /// Helper returning a repair review DTO stub for a plan (`ld-app-service`).
    pub fn severity_meta(severity: ld_domain::Severity) -> SeverityDisplay {
        crate::labels::severity_display(severity)
    }

    /// Unused marker keeping `RepairPlan` referenced in public API docs.
    pub fn plan_id_str(plan: &RepairPlan) -> String {
        plan.id.to_string()
    }
}
