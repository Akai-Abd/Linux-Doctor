//! Unprivileged application service orchestrating platform discovery, scans, storage, and reporting.

use crate::dto::{
    AppSnapshotDto, RepairReviewDto, RepairTransactionDto, ReportPreviewDto, ScanRunDto,
};
use crate::screens::{
    REPAIR_BACKEND_STATUS, SnapshotInput, build_snapshot, finding_to_detail, finding_to_list_item,
    plan_to_review_dto, report_to_dto, scan_to_history_item,
};
use crate::state::{
    ApprovalGateResult, AsyncActionState, CancellationHandle, SafeUiError, evaluate_repair_approval,
};
use ld_collectors::{
    AudioCollector, Collector, CpuMemoryCollector, GpuCollector, NetworkCollector, OsCollector,
    ServicesCollector, StorageCollector,
};
use ld_config::{AppConfig, MIN_AUDIT_RETENTION_DAYS};
use ld_diagnostics::run_scan_cancellable;
use ld_domain::{
    DiagnosticCategory, ErrorCode, RepairPlan, ScanId, ScanRequest, ScanScope, UnixMillis,
};
use ld_platform::{LinuxPlatformProvider, PlatformProvider, read_bounded_file};
use ld_reporting::build_redacted_report;
use ld_rules::yaml::YamlRule;
use ld_rules::{DiagnosticRule, LowAvailableMemoryRule, UnsupportedDistributionRule};
use ld_storage::{AppReadRepository, ScanRepository, SqliteStorage};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LIST_ITEMS: u32 = 50;

const CATALOG_RULES: &[(DiagnosticCategory, &str)] = &[
    (
        DiagnosticCategory::Audio,
        include_str!("../../../rules/catalog/audio.alsa.no_cards_detected.yaml"),
    ),
    (
        DiagnosticCategory::Audio,
        include_str!("../../../rules/catalog/audio.pipewire.user_service_inactive.yaml"),
    ),
    (
        DiagnosticCategory::GpuDisplay,
        include_str!("../../../rules/catalog/gpu.drm.no_devices_detected.yaml"),
    ),
    (
        DiagnosticCategory::GpuDisplay,
        include_str!("../../../rules/catalog/gpu.drm.no_driver_bound.yaml"),
    ),
    (
        DiagnosticCategory::Network,
        include_str!("../../../rules/catalog/network.interface.none_detected.yaml"),
    ),
    (
        DiagnosticCategory::Storage,
        include_str!("../../../rules/catalog/storage.mount.readonly_detected.yaml"),
    ),
    (
        DiagnosticCategory::System,
        include_str!("../../../rules/catalog/system.init.unknown.yaml"),
    ),
    (
        DiagnosticCategory::CpuMemory,
        include_str!("../../../rules/catalog/system.memory.no_swap_configured.yaml"),
    ),
];

/// Unprivileged application service facade consumed by `apps/desktop`.
#[derive(Debug)]
pub struct AppService {
    storage: SqliteStorage,
    platform: LinuxPlatformProvider,
    root: PathBuf,
    architecture: String,
    default_config: AppConfig,
}

/// Preset read-only scan scopes exposed cleanly to desktop shell launchers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanProfile {
    /// Appendix B vertical slice: OS discovery + CPU/memory collection and rules.
    VerticalSlice,
    /// Full read-only scan across all implemented collectors and catalog rules.
    FullReadOnly,
}

impl AppService {
    /// Opens the service backed by a local `SQLite` database path and custom filesystem root.
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] if the database cannot be opened or fails integrity checks.
    pub fn open(
        db_path: &Path,
        root: PathBuf,
        architecture: impl Into<String>,
    ) -> Result<Self, SafeUiError> {
        let storage = SqliteStorage::open(db_path).map_err(SafeUiError::from_app_error)?;
        let arch = architecture.into();
        let platform = LinuxPlatformProvider::with_root(&root, &arch);
        Ok(Self {
            storage,
            platform,
            root,
            architecture: arch,
            default_config: AppConfig::default(),
        })
    }

    /// Opens the service backed by the host filesystem root (`/`).
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] if the database cannot be opened or fails integrity checks.
    pub fn open_host(db_path: &Path) -> Result<Self, SafeUiError> {
        Self::open(db_path, PathBuf::from("/"), std::env::consts::ARCH)
    }

    /// Opens the service backed by an isolated in-memory `SQLite` database and custom fixture root.
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] if storage initialization fails.
    pub fn open_in_memory(
        root: PathBuf,
        architecture: impl Into<String>,
    ) -> Result<Self, SafeUiError> {
        let storage = SqliteStorage::open_in_memory().map_err(SafeUiError::from_app_error)?;
        let arch = architecture.into();
        let platform = LinuxPlatformProvider::with_root(&root, &arch);
        Ok(Self {
            storage,
            platform,
            root,
            architecture: arch,
            default_config: AppConfig::default(),
        })
    }

    /// Runs a preset read-only scan profile without requiring callers to construct domain requests.
    pub async fn run_profile_scan(
        &self,
        profile: ScanProfile,
        timeout_ms: u64,
        cancel: Option<&CancellationHandle>,
    ) -> AsyncActionState<ScanRunDto> {
        let categories = match profile {
            ScanProfile::VerticalSlice => {
                vec![DiagnosticCategory::System, DiagnosticCategory::CpuMemory]
            }
            ScanProfile::FullReadOnly => Vec::new(),
        };
        let request = ScanRequest {
            profile_id: None,
            scope: ScanScope {
                categories,
                device_ids: Vec::new(),
            },
            requested_collectors: Vec::new(),
            timeout_ms,
            include_sensitive_local_evidence: false,
        };
        self.run_readonly_scan(&request, cancel).await
    }

    /// Runs a bounded, read-only diagnostic scan with cooperative cancellation.
    pub async fn run_readonly_scan(
        &self,
        request: &ScanRequest,
        cancel: Option<&CancellationHandle>,
    ) -> AsyncActionState<ScanRunDto> {
        if cancel.is_some_and(CancellationHandle::is_cancelled) {
            return AsyncActionState::Cancelled {
                message: "Scan cancelled before collectors started.".to_owned(),
            };
        }

        let platform_id = self
            .platform
            .os_info()
            .await
            .map_or_else(|_| "unknown".to_owned(), |os| os.id);

        if cancel.is_some_and(CancellationHandle::is_cancelled) {
            return AsyncActionState::Cancelled {
                message: "Scan cancelled after platform discovery.".to_owned(),
            };
        }

        let collectors = self.build_collectors();
        let rules = match build_rules(&request.scope.categories) {
            Ok(rules) => rules,
            Err(error) => return AsyncActionState::Failure { error },
        };

        let scan_cancel = cancel.map(CancellationHandle::as_scan_cancellation);
        let output = match run_scan_cancellable(
            request,
            &collectors,
            &rules,
            &self.storage,
            &platform_id,
            scan_cancel,
        )
        .await
        {
            Ok(output) => output,
            Err(err) if err.code == ErrorCode::OperationCancelled => {
                return AsyncActionState::Cancelled {
                    message: err.message,
                };
            }
            Err(err) => {
                return AsyncActionState::Failure {
                    error: SafeUiError::from_app_error(err),
                };
            }
        };

        let evidence = self
            .storage
            .list_evidence(output.summary.id)
            .await
            .unwrap_or_default();
        let ev_map: HashMap<String, &_> =
            evidence.iter().map(|ev| (ev.id.to_string(), ev)).collect();

        let findings = output.findings.iter().map(finding_to_list_item).collect();
        let finding_details = output
            .findings
            .iter()
            .map(|f| finding_to_detail(f, &ev_map))
            .collect();

        AsyncActionState::Success {
            data: ScanRunDto {
                scan_id: output.summary.id,
                summary: scan_to_history_item(&output.summary),
                coverage: output.coverage,
                findings,
                finding_details,
                running_as_root: is_running_as_root(),
            },
        }
    }

    /// Loads a full snapshot covering all 16 `TDD §6.2` screens.
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] if local queries fail.
    pub async fn load_snapshot(&self) -> Result<AppSnapshotDto, SafeUiError> {
        let os_info = self.platform.os_info().await.ok();
        let devices = self.platform.enumerate_devices().await.unwrap_or_default();
        let scans = self
            .storage
            .list_scans(MAX_LIST_ITEMS)
            .await
            .map_err(SafeUiError::from_app_error)?;

        let (latest_evidence, latest_findings, report_preview) = match scans.first() {
            Some(latest) => {
                let ev = self
                    .storage
                    .list_evidence(latest.id)
                    .await
                    .map_err(SafeUiError::from_app_error)?;
                let findings = self
                    .storage
                    .list_findings(latest.id)
                    .await
                    .map_err(SafeUiError::from_app_error)?;
                let preview = build_redacted_report(latest, &findings, &ev, now_unix_millis());
                (ev, findings, Some(preview))
            }
            None => (Vec::new(), Vec::new(), None),
        };

        let transactions = self
            .storage
            .list_repair_transaction_summaries(MAX_LIST_ITEMS)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let notifications = self
            .storage
            .list_notifications(MAX_LIST_ITEMS)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let config = self.load_effective_config().await;

        Ok(build_snapshot(&SnapshotInput {
            os_info,
            devices,
            scans,
            latest_evidence,
            latest_findings,
            transactions,
            notifications,
            config,
            report_preview,
            running_as_root: is_running_as_root(),
        }))
    }

    /// Builds a redacted report preview for `scan_id` (or the latest scan when `None`).
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] if the requested scan is missing or storage fails.
    pub async fn build_report_preview(
        &self,
        scan_id: Option<ScanId>,
    ) -> Result<ReportPreviewDto, SafeUiError> {
        let summary = match scan_id {
            Some(id) => self
                .storage
                .get_scan(id)
                .await
                .map_err(SafeUiError::from_app_error)?,
            None => self
                .storage
                .list_scans(1)
                .await
                .map_err(SafeUiError::from_app_error)?
                .into_iter()
                .next(),
        }
        .ok_or_else(|| {
            SafeUiError::new(
                ErrorCode::NotFound,
                "No diagnostic scan found to generate a report preview.",
                false,
                Some("Run a diagnostic scan first."),
                "ld-app-service",
            )
        })?;

        let findings = self
            .storage
            .list_findings(summary.id)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let evidence = self
            .storage
            .list_evidence(summary.id)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let preview = build_redacted_report(&summary, &findings, &evidence, now_unix_millis());
        Ok(report_to_dto(&preview))
    }

    /// Saves a validated application setting without exposing `SQLite` errors.
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] on unknown keys, invalid values, or storage errors.
    pub async fn save_setting(
        &self,
        key: &str,
        value: serde_json::Value,
    ) -> Result<(), SafeUiError> {
        match key {
            "remote_knowledge_enabled"
            | "remote_ai_enabled"
            | "telemetry_enabled"
            | "strict_redaction" => {
                if !value.is_boolean() {
                    return Err(SafeUiError::new(
                        ErrorCode::InvalidArgument,
                        "Setting value must be a boolean.",
                        false,
                        None::<&str>,
                        "ld-app-service",
                    ));
                }
            }
            "raw_evidence_retention_days" => {
                let valid = value
                    .as_u64()
                    .and_then(|days| u32::try_from(days).ok())
                    .is_some_and(|days| days >= 1);
                if !valid {
                    return Err(SafeUiError::new(
                        ErrorCode::InvalidArgument,
                        "Raw evidence retention must be an integer between 1 and 4294967295 days.",
                        false,
                        None::<&str>,
                        "ld-app-service",
                    ));
                }
            }
            "audit_retention_days" => {
                let valid = value
                    .as_u64()
                    .and_then(|days| u32::try_from(days).ok())
                    .is_some_and(|days| days >= MIN_AUDIT_RETENTION_DAYS);
                if !valid {
                    return Err(SafeUiError::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "Audit retention must be an integer between {MIN_AUDIT_RETENTION_DAYS} and 4294967295 days."
                        ),
                        false,
                        None::<&str>,
                        "ld-app-service",
                    ));
                }
            }
            _ => {
                return Err(SafeUiError::new(
                    ErrorCode::InvalidArgument,
                    "Unknown application setting key.",
                    false,
                    None::<&str>,
                    "ld-app-service",
                ));
            }
        }

        self.storage
            .set_setting(key, &value, now_unix_millis())
            .await
            .map_err(SafeUiError::from_app_error)
    }

    /// Builds a review DTO disclosing risk, backup limits, and typed confirmation requirements.
    pub fn review_repair_plan(&self, plan: &RepairPlan) -> RepairReviewDto {
        plan_to_review_dto(plan)
    }

    /// Validates confirmation gating and honestly reports privileged repair unavailability.
    pub fn submit_repair_approval(
        &self,
        plan: &RepairPlan,
        review_acknowledged: bool,
        typed_confirmation: Option<&str>,
        is_bulk_fix_all: bool,
    ) -> AsyncActionState<RepairTransactionDto> {
        if let ApprovalGateResult::Blocked { reason, .. } = evaluate_repair_approval(
            plan,
            review_acknowledged,
            typed_confirmation,
            is_bulk_fix_all,
        ) {
            return AsyncActionState::Failure {
                error: SafeUiError::new(
                    ErrorCode::PreconditionFailed,
                    reason,
                    false,
                    Some("Complete the required plan review and confirmation step."),
                    "ld-app-service",
                ),
            };
        }

        AsyncActionState::Failure {
            error: SafeUiError::new(
                ErrorCode::CapabilityUnavailable,
                REPAIR_BACKEND_STATUS,
                false,
                Some(
                    "Review findings and wait for Task 7 repair engine and Polkit VM verification.",
                ),
                "ld-app-service",
            ),
        }
    }

    fn build_collectors(&self) -> Vec<Arc<dyn Collector>> {
        let max_bytes = ld_platform::DEFAULT_MAX_FILE_BYTES;
        vec![
            Arc::new(OsCollector::with_root(&self.root, &self.architecture)),
            Arc::new(CpuMemoryCollector::with_root(&self.root, max_bytes)),
            Arc::new(StorageCollector::with_root(&self.root, max_bytes)),
            Arc::new(ServicesCollector::with_root(&self.root)),
            Arc::new(AudioCollector::with_root(&self.root, max_bytes)),
            Arc::new(GpuCollector::with_root(&self.root, max_bytes)),
            Arc::new(NetworkCollector::with_root(&self.root, max_bytes)),
        ]
    }

    async fn load_effective_config(&self) -> AppConfig {
        let mut cfg = self.default_config.clone();
        if let Ok(Some(rec)) = self.storage.get_setting("remote_knowledge_enabled").await
            && let Some(val) = rec.value.as_bool()
        {
            cfg.remote_knowledge_enabled = val;
        }
        if let Ok(Some(rec)) = self.storage.get_setting("remote_ai_enabled").await
            && let Some(val) = rec.value.as_bool()
        {
            cfg.remote_ai_enabled = val;
        }
        if let Ok(Some(rec)) = self.storage.get_setting("telemetry_enabled").await
            && let Some(val) = rec.value.as_bool()
        {
            cfg.telemetry_enabled = val;
        }
        if let Ok(Some(rec)) = self.storage.get_setting("strict_redaction").await
            && let Some(val) = rec.value.as_bool()
        {
            cfg.strict_redaction = val;
        }
        if let Ok(Some(rec)) = self
            .storage
            .get_setting("raw_evidence_retention_days")
            .await
            && let Some(val) = rec.value.as_u64().and_then(|v| u32::try_from(v).ok())
            && val >= 1
        {
            cfg.raw_evidence_retention_days = val;
        }
        if let Ok(Some(rec)) = self.storage.get_setting("audit_retention_days").await
            && let Some(val) = rec.value.as_u64().and_then(|v| u32::try_from(v).ok())
            && val >= MIN_AUDIT_RETENTION_DAYS
        {
            cfg.audit_retention_days = val;
        }
        cfg
    }
}

fn build_rules(
    categories: &[DiagnosticCategory],
) -> Result<Vec<Arc<dyn DiagnosticRule>>, SafeUiError> {
    let includes = |cat: DiagnosticCategory| categories.is_empty() || categories.contains(&cat);
    let mut rules: Vec<Arc<dyn DiagnosticRule>> = Vec::new();

    if includes(DiagnosticCategory::System) {
        rules.push(Arc::new(UnsupportedDistributionRule::default_policy()));
    }
    if includes(DiagnosticCategory::CpuMemory) {
        rules.push(Arc::new(LowAvailableMemoryRule::default_thresholds()));
    }

    for &(cat, yaml_src) in CATALOG_RULES {
        if includes(cat) {
            let parsed = YamlRule::from_yaml(yaml_src).map_err(SafeUiError::from_app_error)?;
            rules.push(Arc::new(parsed));
        }
    }
    Ok(rules)
}

/// Resolves `${XDG_STATE_HOME:-~/.local/state}/linux-doctor/linux-doctor.db`.
///
/// # Errors
///
/// Returns `InvalidArgument` if neither `XDG_STATE_HOME` nor `HOME` is set.
pub fn default_db_path() -> Result<PathBuf, SafeUiError> {
    if let Some(xdg) = std::env::var_os("XDG_STATE_HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(xdg)
            .join("linux-doctor")
            .join("linux-doctor.db"));
    }
    if let Some(home) = std::env::var_os("HOME").filter(|v| !v.is_empty()) {
        return Ok(PathBuf::from(home)
            .join(".local/state")
            .join("linux-doctor")
            .join("linux-doctor.db"));
    }
    Err(SafeUiError::new(
        ErrorCode::InvalidArgument,
        "Unable to resolve local database path because neither XDG_STATE_HOME nor HOME is set.",
        false,
        Some("Pass --db <path> or set XDG_STATE_HOME."),
        "ld-app-service",
    ))
}

/// Parses Linux `/proc/self/status` text and returns `true` if effective UID is `0`.
pub fn is_running_as_root_from_status(proc_self_status: &str) -> bool {
    for line in proc_self_status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            let mut fields = rest.split_whitespace();
            let _real = fields.next();
            let effective = fields.next();
            return effective == Some("0");
        }
    }
    false
}

/// Returns `true` if the current process has effective UID `0` (reads `/proc/self/status`, no `unsafe`).
pub fn is_running_as_root() -> bool {
    read_bounded_file(Path::new("/proc/self/status"), 16 * 1024)
        .is_ok_and(|content| is_running_as_root_from_status(&content))
}

fn now_unix_millis() -> UnixMillis {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_millis()).ok())
        .unwrap_or(0);
    UnixMillis(millis)
}
