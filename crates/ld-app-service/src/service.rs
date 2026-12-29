//! Unprivileged application service orchestrating platform discovery, scans, storage, and reporting.

use crate::dto::{
    AppSnapshotDto, CorrelationReportVm, FindingDetailDto, KnowledgeSearchResponseVm,
    RecommendationsReportVm, RepairApprovalDto, RepairPlaybookOptionDto, RepairProgressScreenDto,
    RepairReviewDto, RepairTransactionDto, ReportPreviewDto, ScanRunDto, TrustedKeyDto,
};
use crate::recommendations::build_recommendations;
use crate::screens::{
    SnapshotInput, build_snapshot, correlation_report_to_dto, finding_to_detail,
    finding_to_list_item, plan_to_review_dto, playbook_to_review_dto, progress_event_to_screen_dto,
    report_to_dto, scan_to_history_item, transaction_to_dto,
};
use crate::state::{
    ApprovalGateResult, AsyncActionState, CancellationHandle, SafeUiError, evaluate_repair_approval,
};
use crate::trust::{RepairPathsConfig, load_all_playbooks, load_playbook_by_id, load_trusted_keys};
use async_trait::async_trait;
use ld_agent_client::{AgentClient, DbusAgentClient};
use ld_collectors::network::{DisabledNetworkProbe, detect_proxy_env};
use ld_collectors::packages::MAX_DPKG_STATUS_BYTES;
use ld_collectors::probe::{NoopProbeRunner, ProbeRunner, SystemProbeRunner};
use ld_collectors::{
    AudioCollector, Collector, CpuMemoryCollector, GpuCollector, HardwareCollector,
    KernelBootCollector, NetworkCollector, OsCollector, PackagesCollector, ServicesCollector,
    StorageCollector, SystemFilesCollector,
};
use ld_config::{AppConfig, MIN_AUDIT_RETENTION_DAYS};
use ld_diagnostics::{correlate_findings, run_scan_cancellable};
use ld_domain::{
    AppError, DiagnosticCategory, ErrorCode, InitSystem, RepairPlan, RepairRisk,
    RepairTransactionState, ScanId, ScanRequest, ScanScope, UnixMillis,
};
use ld_knowledge::KnowledgeCacheStore;
use ld_knowledge::protocol::MAX_SEARCH_LIMIT;
use ld_operation_registry::{DirectHostExecutor, OperationRegistry};
use ld_platform::{LinuxPlatformProvider, PlatformProvider, read_bounded_file};
use ld_playbooks::{
    BackupRequirement, Ed25519SignatureVerifier, PlatformTarget, Playbook, PlaybookPlatforms,
    SignatureVerifier, TrustStore, TrustedKey, canonical_playbook_payload,
};
use ld_repair::{
    NoopFaultInjector, RepairApprovalInput, RepairEngine, RepairOutcome, RepairProgressSink,
    RiskPolicy,
};
use ld_reporting::build_redacted_report;
use ld_rules::yaml::YamlRule;
use ld_rules::{
    DiagnosticRule, LowAvailableMemoryRule, UnsupportedDistributionRule, core_rules_for_category,
};
use ld_storage::{AppReadRepository, ScanRepository, SqliteStorage};
use std::collections::HashMap;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const MAX_LIST_ITEMS: u32 = 50;
const DEFERRED_PACKAGE_OPS: &[&str] = &[
    "package.apt.refresh_metadata",
    "package.dnf.refresh_metadata",
];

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
pub struct AppService {
    storage: Arc<SqliteStorage>,
    platform: LinuxPlatformProvider,
    root: PathBuf,
    architecture: String,
    default_config: AppConfig,
    agent_client: Option<Arc<dyn AgentClient>>,
    repair_paths: RepairPathsConfig,
}

impl fmt::Debug for AppService {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppService")
            .field("storage", &self.storage)
            .field("platform", &self.platform)
            .field("root", &self.root)
            .field("architecture", &self.architecture)
            .field("default_config", &self.default_config)
            .field("has_custom_agent_client", &self.agent_client.is_some())
            .field("repair_paths", &self.repair_paths)
            .finish()
    }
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
            storage: Arc::new(storage),
            platform,
            root,
            architecture: arch,
            default_config: AppConfig::default(),
            agent_client: None,
            repair_paths: RepairPathsConfig::default(),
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
            storage: Arc::new(storage),
            platform,
            root,
            architecture: arch,
            default_config: AppConfig::default(),
            agent_client: None,
            repair_paths: RepairPathsConfig::default(),
        })
    }

    /// Overrides the local trusted-key and playbook catalog paths used for repair review and execution.
    #[must_use]
    pub fn with_repair_paths(mut self, config: RepairPathsConfig) -> Self {
        self.repair_paths = config;
        self
    }

    /// Overrides the privileged agent client (used by integration tests).
    #[doc(hidden)]
    #[must_use]
    pub fn with_agent_client(mut self, client: Arc<dyn AgentClient>) -> Self {
        self.agent_client = Some(client);
        self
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
        let request = readonly_scan_request(categories, timeout_ms);
        self.run_readonly_scan(&request, cancel).await
    }

    /// Runs a read-only diagnostic scan scoped to the requested snake-case category IDs.
    ///
    /// An empty `categories` slice delegates to [`ScanProfile::FullReadOnly`].
    /// Unrecognized category names fail closed with [`ErrorCode::InvalidArgument`].
    pub async fn run_categories_scan(
        &self,
        categories: &[String],
        timeout_ms: u64,
        cancel: Option<&CancellationHandle>,
    ) -> AsyncActionState<ScanRunDto> {
        if categories.is_empty() {
            return self
                .run_profile_scan(ScanProfile::FullReadOnly, timeout_ms, cancel)
                .await;
        }

        let mut parsed_categories = Vec::with_capacity(categories.len());
        for raw in categories {
            let trimmed = raw.trim();
            match serde_json::from_value::<DiagnosticCategory>(serde_json::Value::String(
                trimmed.to_owned(),
            )) {
                Ok(category) => parsed_categories.push(category),
                Err(_) => {
                    return AsyncActionState::Failure {
                        error: SafeUiError::new(
                            ErrorCode::InvalidArgument,
                            format!("Unknown diagnostic category: '{trimmed}'."),
                            false,
                            Some("Provide valid snake_case diagnostic category IDs."),
                            "ld-app-service",
                        ),
                    };
                }
            }
        }

        let request = readonly_scan_request(parsed_categories, timeout_ms);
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

        let os_info = self.platform.os_info().await.ok();
        let platform_id = os_info
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |os| os.id.clone());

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
            self.storage.as_ref(),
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
        let correlation_report = correlate_findings(&output.findings, &evidence);
        let correlations = correlation_report_to_dto(&correlation_report);
        let recommendations =
            build_recommendations(&correlation_report, &output.findings, os_info.as_ref());

        AsyncActionState::Success {
            data: ScanRunDto {
                scan_id: output.summary.id,
                summary: scan_to_history_item(&output.summary),
                coverage: output.coverage,
                findings,
                finding_details,
                correlations,
                recommendations,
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

    /// Loads a redacted [`FindingDetailDto`] for `finding_id` from the latest persisted scan.
    ///
    /// Returns `Ok(None)` when no scan exists yet or when `finding_id` is not present in the
    /// latest scan.
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] if local storage queries fail.
    pub async fn load_finding_detail(
        &self,
        finding_id: &str,
    ) -> Result<Option<FindingDetailDto>, SafeUiError> {
        let Some(latest) = self
            .storage
            .list_scans(1)
            .await
            .map_err(SafeUiError::from_app_error)?
            .into_iter()
            .next()
        else {
            return Ok(None);
        };

        let findings = self
            .storage
            .list_findings(latest.id)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let Some(finding) = findings.iter().find(|f| f.id.to_string() == finding_id) else {
            return Ok(None);
        };

        let evidence = self
            .storage
            .list_evidence(latest.id)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let ev_map: HashMap<String, &_> =
            evidence.iter().map(|ev| (ev.id.to_string(), ev)).collect();

        Ok(Some(finding_to_detail(finding, &ev_map)))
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

    /// Computes the deterministic, redacted root-cause correlation report for the latest scan.
    ///
    /// Returns an honest empty report preserving `offline_only: true`, `engine_mode`, and
    /// `causation_disclaimer` when no scan exists yet.
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] if local storage queries fail.
    pub async fn correlate_latest_scan(&self) -> Result<CorrelationReportVm, SafeUiError> {
        let Some(latest) = self
            .storage
            .list_scans(1)
            .await
            .map_err(SafeUiError::from_app_error)?
            .into_iter()
            .next()
        else {
            return Ok(correlation_report_to_dto(&correlate_findings(&[], &[])));
        };

        let findings = self
            .storage
            .list_findings(latest.id)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let evidence = self
            .storage
            .list_evidence(latest.id)
            .await
            .map_err(SafeUiError::from_app_error)?;

        Ok(correlation_report_to_dto(&correlate_findings(
            &findings, &evidence,
        )))
    }

    /// Computes deterministic, redacted offline recommendations for the latest scan.
    ///
    /// Returns an empty offline report preserving `offline_only: true`, `engine_mode`,
    /// `disclaimer`, and catalog totals (`15` articles, `7` guides, `3` playbooks) when
    /// no scan exists yet.
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] if local storage queries fail.
    pub async fn recommend_for_latest_scan(&self) -> Result<RecommendationsReportVm, SafeUiError> {
        let os_info = self.platform.os_info().await.ok();
        let Some(latest) = self
            .storage
            .list_scans(1)
            .await
            .map_err(SafeUiError::from_app_error)?
            .into_iter()
            .next()
        else {
            return Ok(build_recommendations(
                &correlate_findings(&[], &[]),
                &[],
                os_info.as_ref(),
            ));
        };

        let findings = self
            .storage
            .list_findings(latest.id)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let evidence = self
            .storage
            .list_evidence(latest.id)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let correlation = correlate_findings(&findings, &evidence);

        Ok(build_recommendations(
            &correlation,
            &findings,
            os_info.as_ref(),
        ))
    }

    /// Searches all 4 offline knowledge sources (bundled guides, bundled articles,
    /// persisted redacted findings, and unexpired verified `knowledge_cache` entries).
    ///
    /// # Errors
    ///
    /// Returns [`SafeUiError`] with [`ErrorCode::InvalidArgument`] if the trimmed query
    /// exceeds [`ld_knowledge::protocol::MAX_QUERY_LEN`], or a storage error if local queries fail.
    pub async fn search_offline_knowledge(
        &self,
        query: &str,
        limit: usize,
    ) -> Result<KnowledgeSearchResponseVm, SafeUiError> {
        let prepared = crate::knowledge::prepare_search_query(query, limit)?;
        if prepared.should_short_circuit() {
            return Ok(crate::knowledge::empty_response(prepared.trimmed));
        }

        let findings = self
            .storage
            .list_all_findings(crate::knowledge::MAX_FINDING_SEARCH_SCAN)
            .await
            .map_err(SafeUiError::from_app_error)?;
        let cached = self
            .storage
            .search_knowledge(
                prepared.trimmed,
                MAX_SEARCH_LIMIT as usize,
                now_unix_millis(),
            )
            .await;

        Ok(crate::knowledge::merge_and_rank_sources(
            &prepared, &findings, &cached,
        ))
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
                "Legacy repair plan execution is unavailable; review and execute a signed playbook instead.",
                false,
                Some(
                    "Select a finding and review a signed repair playbook to check trust and authorization requirements.",
                ),
                "ld-app-service",
            ),
        }
    }

    /// Lists metadata for all declarative playbooks discovered in the configured catalog directory.
    ///
    /// Returns an empty vector when the catalog directory is absent so read-only views remain honest.
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] only if the directory exists but contains invalid or duplicate playbooks.
    pub fn list_available_playbooks(&self) -> Result<Vec<RepairPlaybookOptionDto>, SafeUiError> {
        let playbooks = match load_all_playbooks(&self.repair_paths.playbooks_dir) {
            Ok(items) => items,
            Err(err) if err.code == ErrorCode::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(err),
        };
        let registry = build_app_operation_registry();
        Ok(playbooks
            .into_iter()
            .map(|playbook| {
                let (effective_risk, _, _) = inspect_playbook_risk(&playbook, &registry);
                RepairPlaybookOptionDto {
                    id: playbook.id,
                    version: playbook.version,
                    title: playbook.title,
                    description: playbook.description,
                    risk: crate::labels::risk_display(effective_risk),
                    requires_reboot: playbook.requires_reboot,
                    is_signed: playbook.signature.is_some(),
                }
            })
            .collect())
    }

    /// Loads a playbook from the configured local catalog and returns a review DTO with honest
    /// fail-closed availability status.
    ///
    /// Missing/invalid signatures, empty trust stores, deferred operations, unsupported platforms,
    /// and `High`/`Critical` risk playbooks still return `Ok(RepairReviewDto)` with
    /// `can_execute: false` and the blocking reason in `execution_availability`.
    ///
    /// # Errors
    ///
    /// Returns a safe [`SafeUiError`] only if `playbook_id` is invalid, missing from the catalog,
    /// or cannot be parsed safely.
    pub async fn prepare_repair_review(
        &self,
        playbook_id: &str,
    ) -> Result<RepairReviewDto, SafeUiError> {
        let playbook = load_playbook_by_id(&self.repair_paths.playbooks_dir, playbook_id)?;
        let trust_keys_result = load_trusted_keys(&self.repair_paths.trust);
        let platform = self.load_platform_target().await;
        let now = now_unix_millis();
        let registry = build_app_operation_registry();
        let (effective_risk, step_risks, has_unknown_op) =
            inspect_playbook_risk(&playbook, &registry);

        match evaluate_playbook_availability(
            &playbook,
            effective_risk,
            has_unknown_op,
            &trust_keys_result,
            &platform,
            now,
        ) {
            PlaybookAvailability::Ready {
                mode_label,
                message,
                ..
            } => Ok(playbook_to_review_dto(
                &playbook,
                effective_risk,
                &step_risks,
                true,
                mode_label,
                message,
            )),
            PlaybookAvailability::Blocked { message, .. } => Ok(playbook_to_review_dto(
                &playbook,
                effective_risk,
                &step_risks,
                false,
                "Blocked",
                &message,
            )),
        }
    }

    /// Loads a playbook from the configured catalog, enforces all fail-closed availability and
    /// signature checks, and executes it while streaming live [`RepairProgressScreenDto`] updates.
    pub async fn execute_playbook_repair_with_progress(
        &self,
        playbook_id: &str,
        approval: RepairApprovalDto,
        cancel: Option<&CancellationHandle>,
        progress_tx: tokio::sync::mpsc::UnboundedSender<RepairProgressScreenDto>,
    ) -> AsyncActionState<RepairTransactionDto> {
        let playbook = match load_playbook_by_id(&self.repair_paths.playbooks_dir, playbook_id) {
            Ok(playbook) => playbook,
            Err(error) => return AsyncActionState::Failure { error },
        };
        let trust_keys_result = load_trusted_keys(&self.repair_paths.trust);
        let platform = self.load_platform_target().await;
        let now = now_unix_millis();

        let registry = Arc::new(build_app_operation_registry());
        let (effective_risk, _, has_unknown_op) = inspect_playbook_risk(&playbook, &registry);

        let (trust_store, needs_root_agent) = match evaluate_playbook_availability(
            &playbook,
            effective_risk,
            has_unknown_op,
            &trust_keys_result,
            &platform,
            now,
        ) {
            PlaybookAvailability::Ready {
                trust_store,
                needs_root_agent,
                ..
            } => (trust_store, needs_root_agent),
            PlaybookAvailability::Blocked {
                code,
                message,
                user_action,
            } => {
                return AsyncActionState::Failure {
                    error: SafeUiError::new(code, message, false, user_action, "ld-app-service"),
                };
            }
        };

        if cancel.is_some_and(CancellationHandle::is_cancelled) {
            return AsyncActionState::Cancelled {
                message: "Repair cancelled before execution started.".to_owned(),
            };
        }

        let progress_sink: RepairProgressSink = Arc::new(move |event| {
            let dto = progress_event_to_screen_dto(&event);
            let _ = progress_tx.send(dto);
        });

        self.run_verified_playbook(
            &playbook,
            trust_store,
            registry,
            needs_root_agent,
            &platform,
            approval,
            now,
            cancel,
            Some(progress_sink),
        )
        .await
    }

    /// Validates an Ed25519-signed declarative playbook and executes it across the
    /// unprivileged user-session vs privileged root-agent boundary.
    ///
    /// - Empty `trust_store_keys` and unsigned/invalid playbooks fail closed with
    ///   `ErrorCode::PlaybookInvalid`.
    /// - Deferred package operations (`package.{apt,dnf}.refresh_metadata`) fail honestly
    ///   with `ErrorCode::CapabilityUnavailable`.
    /// - `systemd.user_service.*` runs unprivileged in the caller's session without D-Bus.
    /// - The 7 offline root operations lazily connect via `DbusAgentClient::connect_system_with_exec_timeout()`.
    pub async fn execute_playbook_repair(
        &self,
        playbook_yaml: &str,
        trust_store_keys: &[TrustedKeyDto],
        approval: RepairApprovalDto,
    ) -> AsyncActionState<RepairTransactionDto> {
        let now = now_unix_millis();
        let (playbook, trust_store) =
            match parse_and_verify_playbook(playbook_yaml, trust_store_keys, now) {
                Ok(verified) => verified,
                Err(error) => return AsyncActionState::Failure { error },
            };

        if let Err(error) = check_deferred_package_ops(&playbook) {
            return AsyncActionState::Failure { error };
        }

        let platform = self.load_platform_target().await;
        let registry = Arc::new(build_app_operation_registry());
        let needs_root_agent = playbook_needs_root_agent(&playbook);
        self.run_verified_playbook(
            &playbook,
            trust_store,
            registry,
            needs_root_agent,
            &platform,
            approval,
            now,
            None,
            None,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_verified_playbook(
        &self,
        playbook: &Playbook,
        trust_store: TrustStore,
        registry: Arc<OperationRegistry>,
        needs_root_agent: bool,
        platform: &PlatformTarget,
        approval: RepairApprovalDto,
        now: UnixMillis,
        cancel: Option<&CancellationHandle>,
        progress_sink: Option<RepairProgressSink>,
    ) -> AsyncActionState<RepairTransactionDto> {
        let agent = match self.resolve_agent_client(needs_root_agent).await {
            Ok(client) => client,
            Err(error) => return AsyncActionState::Failure { error },
        };

        let repository: Arc<dyn ld_storage::RepairRepository> = self.storage.clone();
        let engine = RepairEngine::new_local_user_session(
            registry,
            repository,
            agent,
            Arc::new(Ed25519SignatureVerifier),
            trust_store,
            Arc::new(NoopFaultInjector),
            RiskPolicy::default(),
        );
        let approval_input = RepairApprovalInput {
            approved_step_ids: approval.approved_step_ids,
            typed_confirmation: trim_confirmation(approval.typed_confirmation),
            impact_disclosed: approval.impact_disclosed,
            recovery_guidance: approval.recovery_guidance,
            is_fix_all: approval.is_fix_all,
            actor: approval.actor,
        };

        let outcome = match engine
            .execute_playbook_with_progress(
                playbook,
                platform,
                &approval_input,
                now,
                cancel.map(CancellationHandle::raw_flag),
                progress_sink,
            )
            .await
        {
            Ok(outcome) => outcome,
            Err(err) => {
                return AsyncActionState::Failure {
                    error: SafeUiError::from_app_error(err),
                };
            }
        };

        self.outcome_to_action_state(&outcome).await
    }

    async fn resolve_agent_client(
        &self,
        needs_root_agent: bool,
    ) -> Result<Arc<dyn AgentClient>, SafeUiError> {
        if !needs_root_agent {
            return Ok(Arc::new(UnconnectedAgentClient));
        }
        if let Some(client) = &self.agent_client {
            return Ok(Arc::clone(client));
        }
        let client = DbusAgentClient::connect_system_with_exec_timeout(privileged_exec_timeout())
            .await
            .map_err(SafeUiError::from_app_error)?;
        Ok(Arc::new(client))
    }

    async fn load_platform_target(&self) -> PlatformTarget {
        if let Ok(os) = self.platform.os_info().await {
            PlatformTarget {
                distro_id: os.id,
                architecture: os.architecture,
                init_system: os.init_system,
                kernel_version: Some(os.kernel_release),
            }
        } else {
            PlatformTarget {
                distro_id: "unknown".to_owned(),
                architecture: self.architecture.clone(),
                init_system: InitSystem::Unknown,
                kernel_version: None,
            }
        }
    }

    async fn outcome_to_action_state(
        &self,
        outcome: &RepairOutcome,
    ) -> AsyncActionState<RepairTransactionDto> {
        match outcome.state {
            RepairTransactionState::Succeeded => {
                let summaries = match self
                    .storage
                    .list_repair_transaction_summaries(MAX_LIST_ITEMS)
                    .await
                {
                    Ok(items) => items,
                    Err(err) => {
                        return AsyncActionState::Failure {
                            error: SafeUiError::from_app_error(err),
                        };
                    }
                };
                if let Some(summary) = summaries.iter().find(|s| s.id == outcome.transaction_id) {
                    AsyncActionState::Success {
                        data: transaction_to_dto(summary),
                    }
                } else {
                    AsyncActionState::Failure {
                        error: SafeUiError::new(
                            ErrorCode::InternalError,
                            "Repair transaction completed but could not be reloaded from local storage.",
                            false,
                            Some("Refresh repair history and inspect audit logs."),
                            outcome.transaction_id.to_string(),
                        ),
                    }
                }
            }
            RepairTransactionState::Cancelled => AsyncActionState::Cancelled {
                message: outcome.result_label.clone(),
            },
            _ => {
                let code = outcome
                    .failure_code
                    .as_deref()
                    .and_then(|label| {
                        serde_json::from_value::<ErrorCode>(serde_json::Value::String(
                            label.to_owned(),
                        ))
                        .ok()
                    })
                    .unwrap_or(ErrorCode::OperationFailed);
                AsyncActionState::Failure {
                    error: SafeUiError::new(
                        code,
                        outcome.result_label.clone(),
                        false,
                        outcome.recovery_guidance.as_deref(),
                        outcome.transaction_id.to_string(),
                    ),
                }
            }
        }
    }

    fn build_collectors(&self) -> Vec<Arc<dyn Collector>> {
        let max_bytes = ld_platform::DEFAULT_MAX_FILE_BYTES;
        let is_host_root = self.root == Path::new("/");
        let runner: Arc<dyn ProbeRunner> = if is_host_root {
            Arc::new(SystemProbeRunner)
        } else {
            Arc::new(NoopProbeRunner)
        };
        let gpu = {
            let collector =
                GpuCollector::with_probe_runner(&self.root, max_bytes, Arc::clone(&runner));
            if is_host_root {
                collector.with_display_env(
                    std::env::var("XDG_SESSION_TYPE").ok().as_deref(),
                    std::env::var("WAYLAND_DISPLAY").ok().as_deref(),
                    std::env::var("DISPLAY").ok().as_deref(),
                )
            } else {
                collector
            }
        };
        let network = {
            // Option A: always default to DisabledNetworkProbe (zero external targets).
            let collector = NetworkCollector::with_probes(
                &self.root,
                max_bytes,
                Arc::clone(&runner),
                Arc::new(DisabledNetworkProbe),
            );
            if is_host_root {
                collector.with_proxy_configured(detect_proxy_env(std::env::vars()))
            } else {
                collector
            }
        };
        vec![
            Arc::new(OsCollector::with_root(&self.root, &self.architecture)),
            Arc::new(HardwareCollector::with_root(&self.root, max_bytes)),
            Arc::new(CpuMemoryCollector::with_probe_runner(
                &self.root,
                max_bytes,
                Arc::clone(&runner),
            )),
            Arc::new(StorageCollector::with_probe_runner(
                &self.root,
                max_bytes,
                Arc::clone(&runner),
            )),
            Arc::new(ServicesCollector::with_probe_runner(
                &self.root,
                Arc::clone(&runner),
            )),
            Arc::new(AudioCollector::with_probe_runner(
                &self.root,
                max_bytes,
                Arc::clone(&runner),
            )),
            Arc::new(gpu),
            Arc::new(network),
            Arc::new(PackagesCollector::with_probe_runner(
                &self.root,
                MAX_DPKG_STATUS_BYTES,
                Arc::clone(&runner),
            )),
            Arc::new(SystemFilesCollector::with_probe_runner(
                &self.root,
                max_bytes,
                Arc::clone(&runner),
            )),
            Arc::new(KernelBootCollector::with_probe_runner(
                &self.root, max_bytes, runner,
            )),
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

fn readonly_scan_request(categories: Vec<DiagnosticCategory>, timeout_ms: u64) -> ScanRequest {
    ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories,
            device_ids: Vec::new(),
        },
        requested_collectors: Vec::new(),
        timeout_ms,
        include_sensitive_local_evidence: false,
        allow_network_probes: false,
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
    for cat in [
        DiagnosticCategory::System,
        DiagnosticCategory::BootKernel,
        DiagnosticCategory::CpuMemory,
        DiagnosticCategory::Audio,
        DiagnosticCategory::Storage,
        DiagnosticCategory::Services,
        DiagnosticCategory::Packages,
        DiagnosticCategory::GpuDisplay,
    ] {
        if includes(cat) {
            rules.extend(core_rules_for_category(cat));
        }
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

enum PlaybookAvailability {
    Ready {
        trust_store: TrustStore,
        mode_label: &'static str,
        message: &'static str,
        needs_root_agent: bool,
    },
    Blocked {
        code: ErrorCode,
        message: String,
        user_action: Option<&'static str>,
    },
}

fn trim_confirmation(raw: Option<String>) -> Option<String> {
    raw.map(|phrase| phrase.trim().to_owned())
}

fn build_trust_store(keys: &[TrustedKeyDto]) -> Result<TrustStore, SafeUiError> {
    let validated = crate::trust::validate_caller_keys(keys)?;
    TrustStore::new(validated.into_iter().map(|key| TrustedKey {
        key_id: key.key_id,
        algorithm: key.algorithm,
        public_key_hex: key.public_key_hex,
        revoked: key.revoked,
        expires_at: key.expires_at,
    }))
    .map_err(SafeUiError::from_app_error)
}

fn compare_kernel(a: &str, b: &str) -> std::cmp::Ordering {
    let parse = |s: &str| -> Vec<u64> {
        s.split(['-', '+'])
            .next()
            .unwrap_or(s)
            .split('.')
            .map(|p| p.parse::<u64>().unwrap_or(0))
            .collect()
    };
    let pa = parse(a);
    let pb = parse(b);
    for i in 0..pa.len().max(pb.len()) {
        let va = pa.get(i).copied().unwrap_or(0);
        let vb = pb.get(i).copied().unwrap_or(0);
        match va.cmp(&vb) {
            std::cmp::Ordering::Equal => {}
            ord => return ord,
        }
    }
    std::cmp::Ordering::Equal
}

fn is_platform_compatible(req: &PlaybookPlatforms, host: &PlatformTarget) -> bool {
    if !req
        .distro_ids
        .iter()
        .any(|d| d.eq_ignore_ascii_case(&host.distro_id))
    {
        return false;
    }
    if !req
        .architectures
        .iter()
        .any(|a| a.eq_ignore_ascii_case(&host.architecture))
    {
        return false;
    }
    if !req.init_systems.contains(&host.init_system) {
        return false;
    }
    if let (Some(min_k), Some(actual_k)) = (&req.min_kernel, &host.kernel_version)
        && compare_kernel(actual_k, min_k) == std::cmp::Ordering::Less
    {
        return false;
    }
    if let (Some(max_k), Some(actual_k)) = (&req.max_kernel, &host.kernel_version)
        && compare_kernel(actual_k, max_k) == std::cmp::Ordering::Greater
    {
        return false;
    }
    true
}

fn inspect_playbook_risk(
    playbook: &Playbook,
    registry: &OperationRegistry,
) -> (RepairRisk, Vec<RepairRisk>, bool) {
    let mut effective = playbook.risk;
    let mut has_unknown_op = false;
    let mut step_risks = Vec::with_capacity(playbook.operations.len());
    for step in &playbook.operations {
        if let Ok(op) = registry.get(&step.operation_id) {
            let step_risk = playbook.risk.max(op.metadata().risk);
            effective = effective.max(step_risk);
            step_risks.push(step_risk);
        } else {
            has_unknown_op = true;
            step_risks.push(playbook.risk);
        }
    }
    (effective, step_risks, has_unknown_op)
}

/// Evaluates playbook execution availability in fail-closed priority order:
/// 1. Deferred package operations
/// 2. Unregistered operation IDs
/// 3. `Critical` effective risk
/// 4. `High` effective risk
/// 5. Platform compatibility
/// 6. Trust store load error or empty store
/// 7. Missing, invalid, expired, or revoked Ed25519 signature
/// 8. Ready (unprivileged user session vs privileged root agent)
#[allow(clippy::too_many_lines)]
fn evaluate_playbook_availability(
    playbook: &Playbook,
    effective_risk: RepairRisk,
    has_unknown_op: bool,
    trust_keys_result: &Result<Vec<TrustedKeyDto>, SafeUiError>,
    platform: &PlatformTarget,
    now: UnixMillis,
) -> PlaybookAvailability {
    if let Err(err) = check_deferred_package_ops(playbook) {
        return PlaybookAvailability::Blocked {
            code: err.code,
            message: err.message,
            user_action: Some("Package metadata refresh operations are not enabled in this build."),
        };
    }

    if has_unknown_op {
        return PlaybookAvailability::Blocked {
            code: ErrorCode::UnsafeOperation,
            message: "Blocked: playbook references an unregistered operation (fail-closed)."
                .to_owned(),
            user_action: Some("Use only playbooks built from registered operations."),
        };
    }

    if effective_risk == RepairRisk::Critical {
        return PlaybookAvailability::Blocked {
            code: ErrorCode::UnsafeOperation,
            message: "Blocked: critical-risk repairs are disabled in this build.".to_owned(),
            user_action: Some("Critical-risk repairs are excluded from desktop automation."),
        };
    }

    if effective_risk == RepairRisk::High {
        return PlaybookAvailability::Blocked {
            code: ErrorCode::PreconditionFailed,
            message: "Blocked: high-risk repairs require operator recovery guidance review, which is not yet exposed in the desktop UI.".to_owned(),
            user_action: Some("Perform this high-risk repair using reviewed recovery documentation."),
        };
    }

    if !is_platform_compatible(&playbook.platforms, platform) {
        return PlaybookAvailability::Blocked {
            code: ErrorCode::PlatformUnsupported,
            message: "Blocked: this playbook does not support the detected OS, architecture, or init system.".to_owned(),
            user_action: Some("Use a playbook targeting this distribution, architecture, and init system."),
        };
    }

    let trust_keys = match trust_keys_result {
        Ok(keys) if keys.is_empty() => {
            return PlaybookAvailability::Blocked {
                code: ErrorCode::PlaybookInvalid,
                message: "Blocked: no trusted playbook signing keys are configured (fail-closed)."
                    .to_owned(),
                user_action: Some(
                    "Provision valid Ed25519 trusted signing keys before executing playbooks.",
                ),
            };
        }
        Ok(keys) => keys,
        Err(err) => {
            return PlaybookAvailability::Blocked {
                code: err.code,
                message: format!("Blocked: {} (fail-closed).", err.message),
                user_action: Some(
                    "Fix or remove invalid trusted key or revocation files before executing playbooks.",
                ),
            };
        }
    };

    let Some(signature) = playbook.signature.as_ref() else {
        return PlaybookAvailability::Blocked {
            code: ErrorCode::PlaybookInvalid,
            message: "Blocked: playbook signature is missing or invalid (fail-closed).".to_owned(),
            user_action: Some("Use a reviewed, Ed25519-signed playbook."),
        };
    };

    let trust_store = match build_trust_store(trust_keys) {
        Ok(store) => store,
        Err(err) => {
            return PlaybookAvailability::Blocked {
                code: err.code,
                message: format!(
                    "Blocked: trusted signing key store is invalid (fail-closed). {}",
                    err.message
                ),
                user_action: Some("Fix the local trusted-keys configuration and retry."),
            };
        }
    };
    let payload = match canonical_playbook_payload(playbook) {
        Ok(bytes) => bytes,
        Err(err) => {
            return PlaybookAvailability::Blocked {
                code: err.code,
                message: format!(
                    "Blocked: playbook signature is missing or invalid (fail-closed). {}",
                    err.message
                ),
                user_action: Some("Use a reviewed, Ed25519-signed playbook."),
            };
        }
    };

    if let Err(err) =
        Ed25519SignatureVerifier.verify_signature(&payload, signature, &trust_store, now)
    {
        return PlaybookAvailability::Blocked {
            code: err.code,
            message: format!(
                "Blocked: playbook signature is missing or invalid (fail-closed). {}",
                err.message
            ),
            user_action: Some("Use a reviewed playbook signed by a trusted, unexpired key."),
        };
    }

    if playbook_needs_root_agent(playbook) {
        PlaybookAvailability::Ready {
            trust_store,
            mode_label: "Privileged root agent (Polkit required)",
            message: "Ready: requires Polkit authorization via the privileged root agent.",
            needs_root_agent: true,
        }
    } else {
        PlaybookAvailability::Ready {
            trust_store,
            mode_label: "Unprivileged user session",
            message: "Ready: runs unprivileged in your user session after approval.",
            needs_root_agent: false,
        }
    }
}

fn parse_and_verify_playbook(
    playbook_yaml: &str,
    trust_store_keys: &[TrustedKeyDto],
    now: UnixMillis,
) -> Result<(Playbook, TrustStore), SafeUiError> {
    if trust_store_keys.is_empty() {
        return Err(SafeUiError::new(
            ErrorCode::PlaybookInvalid,
            "Trusted signing key store is empty; refusing playbook execution (fail-closed).",
            false,
            Some("Configure at least one valid Ed25519 trusted key before running a playbook."),
            "ld-app-service",
        ));
    }

    let playbook = Playbook::from_yaml(playbook_yaml).map_err(SafeUiError::from_app_error)?;
    let signature = playbook.signature.as_ref().ok_or_else(|| {
        SafeUiError::new(
            ErrorCode::PlaybookInvalid,
            "Playbook signature is missing; unsigned playbooks are rejected.",
            false,
            Some("Use a reviewed, Ed25519-signed playbook."),
            "ld-app-service",
        )
    })?;

    let trust_store = build_trust_store(trust_store_keys)?;
    let payload = canonical_playbook_payload(&playbook).map_err(SafeUiError::from_app_error)?;
    Ed25519SignatureVerifier
        .verify_signature(&payload, signature, &trust_store, now)
        .map_err(SafeUiError::from_app_error)?;

    Ok((playbook, trust_store))
}

fn check_deferred_package_ops(playbook: &Playbook) -> Result<(), SafeUiError> {
    for step in &playbook.operations {
        let candidate_ids = [
            Some(step.operation_id.as_str()),
            step.verify.as_ref().map(|v| v.operation_id.as_str()),
            step.rollback.as_ref().map(|r| r.operation_id.as_str()),
        ];
        for op_id in candidate_ids.into_iter().flatten() {
            if DEFERRED_PACKAGE_OPS.contains(&op_id) {
                return Err(SafeUiError::new(
                    ErrorCode::CapabilityUnavailable,
                    "Blocked: package metadata refresh operations are deferred in this build.",
                    false,
                    Some("Package metadata refresh operations are not enabled in this build."),
                    "ld-app-service",
                ));
            }
        }
    }
    Ok(())
}

fn playbook_needs_root_agent(playbook: &Playbook) -> bool {
    playbook.operations.iter().any(|step| {
        if matches!(step.backup, BackupRequirement::Required { .. }) {
            return true;
        }
        let is_user = |op_id: &str| op_id.starts_with("systemd.user_service.");
        !is_user(&step.operation_id)
            || step
                .verify
                .as_ref()
                .is_some_and(|v| !is_user(&v.operation_id))
            || step
                .rollback
                .as_ref()
                .is_some_and(|r| !is_user(&r.operation_id))
    })
}

fn privileged_exec_timeout() -> std::time::Duration {
    let max_op_timeout =
        OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor))
            .list_metadata()
            .into_iter()
            .map(|meta| meta.timeout_seconds)
            .max()
            .unwrap_or(30);
    DbusAgentClient::execution_timeout_for(max_op_timeout)
}

fn build_app_operation_registry() -> OperationRegistry {
    let executor = Arc::new(DirectHostExecutor);
    let mut registry = OperationRegistry::with_user_session_operations(executor.clone());
    let privileged = OperationRegistry::with_privileged_offline_operations(executor);
    for id in privileged.ids() {
        if let Ok(op) = privileged.get(id) {
            let _ = registry.register(op);
        }
    }
    registry
}

struct UnconnectedAgentClient;

fn unconnected_agent_error() -> AppError {
    AppError {
        code: ErrorCode::AgentUnavailable,
        message: "Privileged root agent is not connected for this user-session operation."
            .to_owned(),
        retryable: false,
        user_action: None,
        correlation_id: "ld-app-service".to_owned(),
        details: None,
    }
}

#[async_trait]
impl AgentClient for UnconnectedAgentClient {
    async fn get_agent_info(&self) -> Result<ld_agent_protocol::AgentInfoResponse, AppError> {
        Err(unconnected_agent_error())
    }

    async fn get_system_snapshot(
        &self,
        _categories: Vec<String>,
    ) -> Result<serde_json::Value, AppError> {
        Err(unconnected_agent_error())
    }

    async fn check_operation(
        &self,
        _req: ld_agent_protocol::CheckOperationRequest,
    ) -> Result<ld_agent_protocol::CheckOperationResponse, AppError> {
        Err(unconnected_agent_error())
    }

    async fn authorize_plan(
        &self,
        _req: ld_agent_protocol::AuthorizePlanRequest,
    ) -> Result<ld_agent_protocol::AuthorizePlanResponse, AppError> {
        Err(unconnected_agent_error())
    }

    async fn execute_operation(
        &self,
        _req: ld_agent_protocol::ExecuteOperationRequest,
    ) -> Result<ld_agent_protocol::ExecuteOperationResponse, AppError> {
        Err(unconnected_agent_error())
    }

    async fn verify_operation(
        &self,
        _transaction_id: String,
        _operation_id: String,
        _arguments: serde_json::Value,
    ) -> Result<bool, AppError> {
        Err(unconnected_agent_error())
    }

    async fn rollback_operation(
        &self,
        _req: ld_agent_protocol::RollbackOperationRequest,
    ) -> Result<(), AppError> {
        Err(unconnected_agent_error())
    }

    async fn get_operation_status(
        &self,
        _transaction_id: String,
    ) -> Result<serde_json::Value, AppError> {
        Err(unconnected_agent_error())
    }

    async fn cancel_transaction(&self, _transaction_id: String) -> Result<bool, AppError> {
        Err(unconnected_agent_error())
    }

    async fn get_audit_events(
        &self,
        _cursor: u64,
        _limit: u32,
    ) -> Result<ld_agent_protocol::AuditPage, AppError> {
        Err(unconnected_agent_error())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_domain::{
        Confidence, Evidence, EvidenceId, EvidenceSource, Finding, FindingId, FindingStatus,
        RedactionLevel, ResultStatus, ScanStatus, ScanSummary, Severity,
    };
    use serde_json::json;

    fn sample_finding(
        scan_id: ScanId,
        rule_id: &str,
        title: &str,
        severity: Severity,
        evidence_ids: Vec<EvidenceId>,
        dedup_key: &str,
        now: UnixMillis,
    ) -> Finding {
        Finding {
            id: FindingId::new(),
            scan_id,
            rule_id: rule_id.to_owned(),
            rule_version: "1.0.0".to_owned(),
            title: title.to_owned(),
            summary: "Memory pressure summary".to_owned(),
            explanation: "Observed during test.".to_owned(),
            severity,
            confidence: Confidence::High,
            result: ResultStatus::Detected,
            status: FindingStatus::Open,
            evidence_ids,
            remediation_ids: Vec::new(),
            limitations: Vec::new(),
            deduplication_key: dedup_key.to_owned(),
            detected_at: now,
            updated_at: now,
        }
    }

    #[tokio::test]
    async fn correlate_latest_scan_returns_empty_report_on_empty_db() {
        let service = AppService::open_in_memory(PathBuf::from("/nonexistent"), "x86_64")
            .expect("open in-memory service");

        let empty = service
            .correlate_latest_scan()
            .await
            .expect("correlate empty db");
        assert!(empty.offline_only);
        assert_eq!(empty.engine_mode, ld_diagnostics::CORRELATION_ENGINE_MODE);
        assert_eq!(
            empty.causation_disclaimer,
            ld_diagnostics::CAUSATION_DISCLAIMER
        );
        assert!(empty.chains.is_empty());
        assert!(empty.uncorrelated_finding_ids.is_empty());
    }

    #[tokio::test]
    async fn correlate_latest_scan_returns_redacted_chain_after_scan() {
        let service = AppService::open_in_memory(PathBuf::from("/nonexistent"), "x86_64")
            .expect("open in-memory service");
        let scan_id = ScanId::new();
        let now = UnixMillis(1_760_000_000_000);
        let summary = ScanSummary {
            id: scan_id,
            status: ScanStatus::Completed,
            started_at: now,
            completed_at: Some(now),
            collectors_total: 1,
            collectors_completed: 1,
            findings_total: 2,
            errors_total: 0,
        };
        service
            .storage
            .create_scan(&summary)
            .await
            .expect("create scan");
        let oom_ev = Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "system.cpu_memory".to_owned(),
            key: "memory.oom_killer_events".to_owned(),
            value: json!(1),
            unit: None,
            observed_at: now,
            source: EvidenceSource::Journal,
            redaction: RedactionLevel::Public,
        };
        service
            .storage
            .save_evidence(std::slice::from_ref(&oom_ev))
            .await
            .expect("save evidence");
        let low_mem = sample_finding(
            scan_id,
            "system.memory.low_available",
            "Low memory for /home/alice",
            Severity::High,
            vec![oom_ev.id],
            "low_mem",
            now,
        );
        let no_swap = sample_finding(
            scan_id,
            "system.memory.no_swap_configured",
            "No swap configured",
            Severity::Medium,
            Vec::new(),
            "no_swap",
            now,
        );
        service
            .storage
            .save_findings(&[low_mem, no_swap])
            .await
            .expect("save findings");
        service
            .storage
            .finish_scan(&summary)
            .await
            .expect("finish scan");

        let report = service
            .correlate_latest_scan()
            .await
            .expect("correlate post-scan db");
        assert!(report.offline_only);
        assert_eq!(report.chains.len(), 1);
        assert_eq!(report.chains[0].id, "corr.memory.pressure_oom_services");
        assert!(
            report.chains[0]
                .steps
                .iter()
                .all(|step| !step.label.contains("/home/alice"))
        );
        assert!(report.uncorrelated_finding_ids.is_empty());
    }

    #[tokio::test]
    async fn recommend_for_latest_scan_returns_empty_report_on_empty_db() {
        let service = AppService::open_in_memory(PathBuf::from("/nonexistent"), "x86_64")
            .expect("open in-memory service");

        let empty = service
            .recommend_for_latest_scan()
            .await
            .expect("recommend empty db");
        assert!(empty.offline_only);
        assert_eq!(empty.engine_mode, "deterministic_evidence_links_v1");
        assert!(!empty.disclaimer.is_empty());
        assert!(empty.chain_recommendations.is_empty());
        assert!(empty.finding_recommendations.is_empty());
        assert_eq!(empty.catalog_articles_total, 15);
        assert_eq!(empty.catalog_guides_total, 7);
        assert_eq!(empty.catalog_playbooks_total, 3);
    }

    #[tokio::test]
    async fn recommend_for_latest_scan_returns_redacted_bundles_after_scan() {
        let service = AppService::open_in_memory(PathBuf::from("/nonexistent"), "x86_64")
            .expect("open in-memory service");
        let scan_id = ScanId::new();
        let now = UnixMillis(1_760_000_000_000);
        let summary = ScanSummary {
            id: scan_id,
            status: ScanStatus::Completed,
            started_at: now,
            completed_at: Some(now),
            collectors_total: 1,
            collectors_completed: 1,
            findings_total: 2,
            errors_total: 0,
        };
        service
            .storage
            .create_scan(&summary)
            .await
            .expect("create scan");
        let low_mem = sample_finding(
            scan_id,
            "system.memory.low_available",
            "Low memory for /home/alice",
            Severity::High,
            Vec::new(),
            "low_mem",
            now,
        );
        let no_swap = sample_finding(
            scan_id,
            "system.memory.no_swap_configured",
            "No swap configured",
            Severity::Medium,
            Vec::new(),
            "no_swap",
            now,
        );
        service
            .storage
            .save_findings(&[low_mem, no_swap])
            .await
            .expect("save findings");
        service
            .storage
            .finish_scan(&summary)
            .await
            .expect("finish scan");

        let report = service
            .recommend_for_latest_scan()
            .await
            .expect("recommend post-scan db");
        assert!(report.offline_only);
        assert_eq!(report.chain_recommendations.len(), 1);
        assert_eq!(
            report.chain_recommendations[0].target_id,
            "corr.memory.pressure_oom_services"
        );
        assert_eq!(report.finding_recommendations.len(), 2);
        let rendered = serde_json::to_string(&report).expect("serialize recommendations");
        assert!(!rendered.contains("/home/alice"));
        assert!(rendered.contains("[HOME_PATH]"));
    }

    #[test]
    fn privileged_exec_timeout_covers_initramfs_rebuild() {
        assert_eq!(
            privileged_exec_timeout(),
            std::time::Duration::from_secs(130)
        );
    }

    struct TempFixtureRoot(PathBuf);

    impl TempFixtureRoot {
        fn new(label: &str) -> Self {
            static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!(
                "ld-app-service-{label}-{}-{seq}",
                std::process::id()
            ));
            std::fs::create_dir_all(&dir).expect("create temp fixture dir");
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) {
            let target = self.0.join(rel);
            if let Some(parent) = target.parent() {
                std::fs::create_dir_all(parent).expect("create parent dirs");
            }
            std::fs::write(target, content).expect("write fixture file");
        }
    }

    impl Drop for TempFixtureRoot {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn ubuntu_fixture(label: &str) -> TempFixtureRoot {
        let root = TempFixtureRoot::new(label);
        root.write(
            "etc/os-release",
            "ID=ubuntu\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
        );
        root.write("proc/sys/kernel/osrelease", "6.8.0-generic\n");
        root.write("run/systemd/system/.keep", "");
        root
    }

    #[tokio::test]
    async fn run_categories_scan_with_empty_slice_runs_full_readonly_scan() {
        let root = ubuntu_fixture("empty-categories");
        let service =
            AppService::open_in_memory(root.0.clone(), "x86_64").expect("open in-memory service");

        let full_dto = match service
            .run_profile_scan(ScanProfile::FullReadOnly, 5_000, None)
            .await
        {
            AsyncActionState::Success { data } => data,
            other => panic!("expected FullReadOnly success, got {other:?}"),
        };

        let empty_dto = match service.run_categories_scan(&[], 5_000, None).await {
            AsyncActionState::Success { data } => data,
            other => panic!("expected empty-categories scan success, got {other:?}"),
        };

        assert_eq!(
            empty_dto.summary.collectors_total,
            full_dto.summary.collectors_total
        );
        assert!(empty_dto.summary.collectors_total > 2);
    }

    #[tokio::test]
    async fn run_categories_scan_with_valid_categories_scopes_scan() {
        let root = ubuntu_fixture("scoped-categories");
        let service =
            AppService::open_in_memory(root.0.clone(), "x86_64").expect("open in-memory service");

        let full_dto = match service
            .run_profile_scan(ScanProfile::FullReadOnly, 5_000, None)
            .await
        {
            AsyncActionState::Success { data } => data,
            other => panic!("expected FullReadOnly success, got {other:?}"),
        };

        let scoped_dto = match service
            .run_categories_scan(
                &["system".to_owned(), " cpu_memory ".to_owned()],
                5_000,
                None,
            )
            .await
        {
            AsyncActionState::Success { data } => data,
            other => panic!("expected scoped scan success, got {other:?}"),
        };

        assert!(scoped_dto.summary.collectors_total > 0);
        assert!(scoped_dto.summary.collectors_total < full_dto.summary.collectors_total);
    }

    #[tokio::test]
    async fn run_categories_scan_with_invalid_category_returns_failure() {
        let service = AppService::open_in_memory(PathBuf::from("/nonexistent"), "x86_64")
            .expect("open in-memory service");

        match service
            .run_categories_scan(&["bogus".to_owned()], 5_000, None)
            .await
        {
            AsyncActionState::Failure { error } => {
                assert_eq!(error.code, ErrorCode::InvalidArgument);
            }
            other => panic!("expected Failure on bogus category, got {other:?}"),
        }

        match service
            .run_categories_scan(&["system".to_owned(), "bogus".to_owned()], 5_000, None)
            .await
        {
            AsyncActionState::Failure { error } => {
                assert_eq!(error.code, ErrorCode::InvalidArgument);
            }
            other => panic!("expected Failure on mixed invalid category, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn load_finding_detail_handles_empty_missing_and_matching_finding() {
        let service = AppService::open_in_memory(PathBuf::from("/nonexistent"), "x86_64")
            .expect("open in-memory service");

        let empty = service
            .load_finding_detail("does-not-exist")
            .await
            .expect("query empty db");
        assert!(empty.is_none());

        let scan_id = ScanId::new();
        let now = UnixMillis(1_760_000_000_000);
        let summary = ScanSummary {
            id: scan_id,
            status: ScanStatus::Completed,
            started_at: now,
            completed_at: Some(now),
            collectors_total: 1,
            collectors_completed: 1,
            findings_total: 1,
            errors_total: 0,
        };
        service
            .storage
            .create_scan(&summary)
            .await
            .expect("create scan");
        let ev = Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "system.cpu_memory".to_owned(),
            key: "memory.available_kib".to_owned(),
            value: json!(65_536),
            unit: Some("KiB".to_owned()),
            observed_at: now,
            source: EvidenceSource::Procfs,
            redaction: RedactionLevel::Public,
        };
        service
            .storage
            .save_evidence(std::slice::from_ref(&ev))
            .await
            .expect("save evidence");
        let mut finding = sample_finding(
            scan_id,
            "system.memory.low_available",
            "Low available memory",
            Severity::High,
            vec![ev.id],
            "low_mem",
            now,
        );
        finding.explanation = "Observed under /home/alice during test.".to_owned();
        let finding_id = finding.id;
        service
            .storage
            .save_findings(&[finding])
            .await
            .expect("save finding");
        service
            .storage
            .finish_scan(&summary)
            .await
            .expect("finish scan");

        let missing = service
            .load_finding_detail("missing-id")
            .await
            .expect("query missing id");
        assert!(missing.is_none());

        let found = service
            .load_finding_detail(&finding_id.to_string())
            .await
            .expect("query matching id")
            .expect("expected finding detail");
        assert_eq!(found.header.id, finding_id.to_string());
        assert_eq!(found.evidence.len(), 1);
        assert_eq!(found.evidence[0].id, ev.id.to_string());
        assert!(!found.explanation.contains("/home/alice"));
    }

    fn lower_hex(bytes: &[u8]) -> String {
        use std::fmt::Write;
        let mut out = String::with_capacity(bytes.len() * 2);
        for byte in bytes {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    fn test_ed25519_keypair(seed_byte: u8) -> (ed25519_dalek::SigningKey, TrustedKeyDto) {
        let signing_key = ed25519_dalek::SigningKey::from_bytes(&[seed_byte; 32]);
        let verifying_key = signing_key.verifying_key();
        let dto = TrustedKeyDto {
            key_id: format!("test-ed25519-{seed_byte}"),
            algorithm: "ed25519".to_owned(),
            public_key_hex: lower_hex(verifying_key.as_bytes()),
            revoked: false,
            expires_at: UnixMillis(4_102_444_800_000),
        };
        (signing_key, dto)
    }

    fn write_keys_file(root: &TempFixtureRoot, rel: &str, keys: &[TrustedKeyDto]) -> PathBuf {
        let json = serde_json::to_string(keys).expect("serialize keys");
        root.write(rel, &json);
        root.0.join(rel)
    }

    fn build_test_playbook(
        id: &str,
        risk: ld_domain::RepairRisk,
        distros: Vec<&str>,
        steps: Vec<ld_playbooks::PlaybookStep>,
        signing: Option<(&ed25519_dalek::SigningKey, &str)>,
    ) -> String {
        let mut pb = Playbook {
            id: id.to_owned(),
            version: "1.0.0".to_owned(),
            title: format!("Test playbook {id}"),
            description: "Unit test playbook description.".to_owned(),
            platforms: ld_playbooks::PlaybookPlatforms {
                distro_ids: distros.into_iter().map(str::to_owned).collect(),
                architectures: vec!["x86_64".to_owned()],
                init_systems: vec![InitSystem::Systemd],
                min_kernel: None,
                max_kernel: None,
            },
            risk,
            requires_reboot: false,
            review_status: ld_domain::ReviewStatus::Verified,
            deprecation: None,
            evidence_requirements: Vec::new(),
            operations: steps,
            signature: None,
        };
        if let Some((signing_key, key_id)) = signing {
            use ed25519_dalek::Signer;
            let payload = canonical_playbook_payload(&pb).expect("canonical payload");
            let sig = signing_key.sign(&payload);
            pb.signature = Some(ld_playbooks::PlaybookSignature {
                key_id: key_id.to_owned(),
                algorithm: "ed25519".to_owned(),
                signature_hex: lower_hex(&sig.to_bytes()),
                signed_at: UnixMillis(1_760_000_000_000),
            });
        }
        serde_yaml_ng::to_string(&pb).expect("serialize playbook yaml")
    }

    fn user_inspect_step() -> ld_playbooks::PlaybookStep {
        ld_playbooks::PlaybookStep {
            id: "inspect_pipewire".to_owned(),
            operation_id: "systemd.user_service.inspect".to_owned(),
            arguments: json!({ "service_name": "pipewire" }),
            timeout_seconds: 15,
            preconditions: Vec::new(),
            backup: BackupRequirement::None,
            verify: None,
            rollback: None,
        }
    }

    fn system_restart_step() -> ld_playbooks::PlaybookStep {
        ld_playbooks::PlaybookStep {
            id: "restart_resolved".to_owned(),
            operation_id: "systemd.system_service.restart".to_owned(),
            arguments: json!({ "service_name": "systemd-resolved" }),
            timeout_seconds: 30,
            preconditions: Vec::new(),
            backup: BackupRequirement::Required {
                config_id: "resolved_conf".to_owned(),
            },
            verify: None,
            rollback: None,
        }
    }

    use crate::trust::TrustStoreConfig;

    struct StubAgentClient;

    #[async_trait]
    impl AgentClient for StubAgentClient {
        async fn get_agent_info(&self) -> Result<ld_agent_protocol::AgentInfoResponse, AppError> {
            Ok(ld_agent_protocol::AgentInfoResponse {
                protocol_version: 1,
                agent_version: "0.1.0-stub".to_owned(),
                capabilities: vec![
                    "file.backup_config".to_owned(),
                    "systemd.system_service.restart".to_owned(),
                ],
            })
        }

        async fn get_system_snapshot(
            &self,
            _categories: Vec<String>,
        ) -> Result<serde_json::Value, AppError> {
            Ok(json!({}))
        }

        async fn check_operation(
            &self,
            _req: ld_agent_protocol::CheckOperationRequest,
        ) -> Result<ld_agent_protocol::CheckOperationResponse, AppError> {
            Ok(ld_agent_protocol::CheckOperationResponse {
                allowed: true,
                risk: ld_domain::RepairRisk::High,
                reasons: Vec::new(),
                requires_backup: true,
            })
        }

        async fn authorize_plan(
            &self,
            _req: ld_agent_protocol::AuthorizePlanRequest,
        ) -> Result<ld_agent_protocol::AuthorizePlanResponse, AppError> {
            Ok(ld_agent_protocol::AuthorizePlanResponse {
                authorization_token: "fake-ephemeral-token-do-not-persist".to_owned(),
                expires_at_ms: 4_102_444_800_000,
            })
        }

        async fn execute_operation(
            &self,
            req: ld_agent_protocol::ExecuteOperationRequest,
        ) -> Result<ld_agent_protocol::ExecuteOperationResponse, AppError> {
            let rollback_handle = if req.operation_id == "file.backup_config" {
                Some(json!({
                    "backup_id": "11111111-1111-4111-8111-111111111111",
                    "checksum_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
                    "size_bytes": 128u64,
                }))
            } else {
                Some(json!({
                    "service_name": "systemd-resolved",
                    "previous_state": "active",
                }))
            };
            Ok(ld_agent_protocol::ExecuteOperationResponse {
                summary: format!("Executed {}", req.operation_id),
                changed_resources: vec![req.operation_id],
                rollback_handle,
            })
        }

        async fn verify_operation(
            &self,
            _transaction_id: String,
            _operation_id: String,
            _arguments: serde_json::Value,
        ) -> Result<bool, AppError> {
            Ok(true)
        }

        async fn rollback_operation(
            &self,
            _req: ld_agent_protocol::RollbackOperationRequest,
        ) -> Result<(), AppError> {
            Ok(())
        }

        async fn get_operation_status(
            &self,
            _transaction_id: String,
        ) -> Result<serde_json::Value, AppError> {
            Ok(json!({}))
        }

        async fn cancel_transaction(&self, _transaction_id: String) -> Result<bool, AppError> {
            Ok(false)
        }

        async fn get_audit_events(
            &self,
            _cursor: u64,
            _limit: u32,
        ) -> Result<ld_agent_protocol::AuditPage, AppError> {
            Ok(ld_agent_protocol::AuditPage {
                items: Vec::new(),
                next_cursor: None,
            })
        }
    }

    #[tokio::test]
    async fn prepare_repair_review_returns_readonly_blocked_review_for_unsigned_playbook_or_empty_keys()
     {
        let root = ubuntu_fixture("review-unsigned-empty");
        let pb_yaml = build_test_playbook(
            "audio.inspect_unsigned",
            ld_domain::RepairRisk::Low,
            vec!["ubuntu"],
            vec![user_inspect_step()],
            None,
        );
        root.write("playbooks/audio.inspect_unsigned.yaml", &pb_yaml);
        let playbooks_dir = root.0.join("playbooks");

        // Case 1: Empty trust store.
        let empty_cfg = RepairPathsConfig {
            trust: TrustStoreConfig {
                system_paths_enabled: false,
                override_keys_path: None,
                override_revocations_path: None,
            },
            playbooks_dir: playbooks_dir.clone(),
        };
        let empty_service = AppService::open_in_memory(root.0.clone(), "x86_64")
            .expect("open service")
            .with_repair_paths(empty_cfg);
        let empty_review = empty_service
            .prepare_repair_review("audio.inspect_unsigned")
            .await
            .expect("unsigned playbook review should return Ok");
        assert!(!empty_review.can_execute);
        assert_eq!(empty_review.execution_mode_label, "Blocked");
        assert_eq!(empty_review.steps.len(), 1);
        assert!(
            empty_review
                .execution_availability
                .contains("no trusted playbook signing keys"),
            "unexpected availability: {}",
            empty_review.execution_availability
        );

        // Case 2: Valid trust store, unsigned playbook.
        let (_sk, trusted_key) = test_ed25519_keypair(11);
        let keys_path = write_keys_file(&root, "trusted-keys.json", &[trusted_key]);
        let valid_cfg = RepairPathsConfig {
            trust: TrustStoreConfig::from_cli_overrides(Some(keys_path), None),
            playbooks_dir,
        };
        let service = AppService::open_in_memory(root.0.clone(), "x86_64")
            .expect("open service")
            .with_repair_paths(valid_cfg);
        let review = service
            .prepare_repair_review("audio.inspect_unsigned")
            .await
            .expect("unsigned playbook review should return Ok");
        assert!(!review.can_execute);
        assert_eq!(review.execution_mode_label, "Blocked");
        assert_eq!(review.steps.len(), 1);
        assert!(
            review
                .execution_availability
                .contains("signature is missing"),
            "unexpected availability: {}",
            review.execution_availability
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn prepare_repair_review_blocks_high_risk_critical_deferred_and_platform_mismatch() {
        let root = ubuntu_fixture("review-gates");
        let (sk, trusted_key) = test_ed25519_keypair(12);
        let keys_path = write_keys_file(
            &root,
            "trusted-keys.json",
            std::slice::from_ref(&trusted_key),
        );
        let key_id = trusted_key.key_id.as_str();

        let deferred_step = ld_playbooks::PlaybookStep {
            id: "refresh".to_owned(),
            operation_id: "package.apt.refresh_metadata".to_owned(),
            arguments: json!({}),
            timeout_seconds: 60,
            preconditions: Vec::new(),
            backup: BackupRequirement::None,
            verify: None,
            rollback: None,
        };
        let fixtures = [
            (
                "01-deferred.yaml",
                build_test_playbook(
                    "pkg.deferred_refresh",
                    ld_domain::RepairRisk::Low,
                    vec!["ubuntu"],
                    vec![deferred_step],
                    Some((&sk, key_id)),
                ),
            ),
            (
                "02-critical.yaml",
                build_test_playbook(
                    "sys.critical_test",
                    ld_domain::RepairRisk::Critical,
                    vec!["fedora"],
                    vec![user_inspect_step()],
                    Some((&sk, key_id)),
                ),
            ),
            (
                "03-high.yaml",
                build_test_playbook(
                    "sys.high_test",
                    ld_domain::RepairRisk::High,
                    vec!["ubuntu"],
                    vec![system_restart_step()],
                    Some((&sk, key_id)),
                ),
            ),
            (
                "04-mismatch.yaml",
                build_test_playbook(
                    "sys.platform_mismatch",
                    ld_domain::RepairRisk::Low,
                    vec!["fedora"],
                    vec![user_inspect_step()],
                    Some((&sk, key_id)),
                ),
            ),
            (
                "05-understated-risk.yaml",
                build_test_playbook(
                    "boot.understated_risk",
                    ld_domain::RepairRisk::Low,
                    vec!["ubuntu"],
                    vec![ld_playbooks::PlaybookStep {
                        id: "rebuild".to_owned(),
                        operation_id: "boot.initramfs.rebuild".to_owned(),
                        arguments: json!({}),
                        timeout_seconds: 120,
                        preconditions: Vec::new(),
                        backup: BackupRequirement::None,
                        verify: None,
                        rollback: None,
                    }],
                    Some((&sk, key_id)),
                ),
            ),
        ];
        for (name, yaml) in fixtures {
            root.write(&format!("playbooks/{name}"), &yaml);
        }

        let service = AppService::open_in_memory(root.0.clone(), "x86_64")
            .expect("open service")
            .with_repair_paths(RepairPathsConfig {
                trust: TrustStoreConfig::from_cli_overrides(Some(keys_path), None),
                playbooks_dir: root.0.join("playbooks"),
            });

        let expected = [
            ("pkg.deferred_refresh", "Blocked: package metadata"),
            ("sys.critical_test", "Blocked: critical-risk"),
            ("sys.high_test", "Blocked: high-risk"),
            ("boot.understated_risk", "Blocked: high-risk"),
            (
                "sys.platform_mismatch",
                "Blocked: this playbook does not support",
            ),
        ];
        for (id, prefix) in expected {
            let review = service
                .prepare_repair_review(id)
                .await
                .expect("review should return Ok");
            assert!(!review.can_execute, "expected {id} blocked");
            assert!(
                review.execution_availability.starts_with(prefix),
                "unexpected availability for {id}: {}",
                review.execution_availability
            );
            if id == "boot.understated_risk" {
                assert_eq!(review.risk.label, "High");
                assert_eq!(review.steps[0].risk.label, "High");
                assert!(!review.bulk_fix_all_allowed);
                assert_eq!(
                    review.required_confirmation_phrase.as_deref(),
                    Some(crate::labels::REQUIRED_HIGH_RISK_PHRASE)
                );
            }
        }
    }

    #[tokio::test]
    async fn prepare_repair_review_marks_valid_signed_user_session_playbook_ready() {
        let root = ubuntu_fixture("review-ready-user");
        let (sk, trusted_key) = test_ed25519_keypair(13);
        let keys_path = write_keys_file(
            &root,
            "trusted-keys.json",
            std::slice::from_ref(&trusted_key),
        );
        let yaml = build_test_playbook(
            "audio.inspect_signed",
            ld_domain::RepairRisk::Low,
            vec!["ubuntu"],
            vec![user_inspect_step()],
            Some((&sk, &trusted_key.key_id)),
        );
        root.write("playbooks/audio.inspect_signed.yaml", &yaml);

        let service = AppService::open_in_memory(root.0.clone(), "x86_64")
            .expect("open service")
            .with_repair_paths(RepairPathsConfig {
                trust: TrustStoreConfig::from_cli_overrides(Some(keys_path), None),
                playbooks_dir: root.0.join("playbooks"),
            });

        let review = service
            .prepare_repair_review("audio.inspect_signed")
            .await
            .expect("ready user-session review");
        assert!(review.can_execute);
        assert_eq!(review.execution_mode_label, "Unprivileged user session");
        assert!(
            review.execution_availability.starts_with("Ready:"),
            "unexpected availability: {}",
            review.execution_availability
        );
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn execute_playbook_repair_with_progress_streams_events_and_rejects_high_risk() {
        let root = ubuntu_fixture("exec-progress");
        let (sk, trusted_key) = test_ed25519_keypair(14);
        let keys_path = write_keys_file(
            &root,
            "trusted-keys.json",
            std::slice::from_ref(&trusted_key),
        );
        let user_yaml = build_test_playbook(
            "audio.inspect_progress",
            ld_domain::RepairRisk::Low,
            vec!["ubuntu"],
            vec![user_inspect_step()],
            Some((&sk, &trusted_key.key_id)),
        );
        let high_yaml = build_test_playbook(
            "sys.high_blocked",
            ld_domain::RepairRisk::High,
            vec!["ubuntu"],
            vec![ld_playbooks::PlaybookStep {
                id: "restart_resolved".to_owned(),
                operation_id: "systemd.system_service.restart".to_owned(),
                arguments: json!({ "service_name": "systemd-resolved" }),
                timeout_seconds: 30,
                preconditions: Vec::new(),
                backup: BackupRequirement::Required {
                    config_id: "resolved_conf".to_owned(),
                },
                verify: None,
                rollback: None,
            }],
            Some((&sk, &trusted_key.key_id)),
        );
        root.write("playbooks/user.yaml", &user_yaml);
        root.write("playbooks/high.yaml", &high_yaml);

        let service = AppService::open_in_memory(root.0.clone(), "x86_64")
            .expect("open service")
            .with_repair_paths(RepairPathsConfig {
                trust: TrustStoreConfig::from_cli_overrides(Some(keys_path), None),
                playbooks_dir: root.0.join("playbooks"),
            });

        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let approval = RepairApprovalDto {
            approved_step_ids: vec!["inspect_pipewire".to_owned()],
            typed_confirmation: None,
            impact_disclosed: true,
            recovery_guidance: None,
            is_fix_all: false,
            actor: "test-user".to_owned(),
        };
        let cancel = CancellationHandle::new();
        let _outcome = service
            .execute_playbook_repair_with_progress(
                "audio.inspect_progress",
                approval,
                Some(&cancel),
                tx,
            )
            .await;

        let mut events = Vec::new();
        while let Ok(evt) = rx.try_recv() {
            events.push(evt);
        }
        assert!(
            events.len() >= 3,
            "expected at least 3 progress events, got {}",
            events.len()
        );
        let last_state = events
            .last()
            .and_then(|evt| evt.active_transaction.as_ref())
            .map(|t| t.state)
            .expect("last event must contain active_transaction");
        assert!(
            matches!(
                last_state,
                RepairTransactionState::Succeeded
                    | RepairTransactionState::PartiallySucceeded
                    | RepairTransactionState::Failed
                    | RepairTransactionState::RolledBack
                    | RepairTransactionState::RollbackFailed
                    | RepairTransactionState::NeedsRecovery
                    | RepairTransactionState::Cancelled
            ),
            "expected terminal last state, got {last_state:?}"
        );

        let (high_tx, _high_rx) = tokio::sync::mpsc::unbounded_channel();
        let high_approval = RepairApprovalDto {
            approved_step_ids: vec!["restart_resolved".to_owned()],
            typed_confirmation: Some(crate::labels::REQUIRED_HIGH_RISK_PHRASE.to_owned()),
            impact_disclosed: true,
            recovery_guidance: Some("Restore from backup.".to_owned()),
            is_fix_all: false,
            actor: "test-user".to_owned(),
        };
        match service
            .execute_playbook_repair_with_progress("sys.high_blocked", high_approval, None, high_tx)
            .await
        {
            AsyncActionState::Failure { error } => {
                assert_eq!(error.code, ErrorCode::PreconditionFailed);
            }
            other => panic!("expected PreconditionFailed for high-risk playbook, got {other:?}"),
        }
    }

    #[tokio::test]
    async fn execute_playbook_repair_trims_typed_confirmation() {
        let root = ubuntu_fixture("trim-confirmation");
        let (sk, trusted_key) = test_ed25519_keypair(15);
        let service = AppService::open_in_memory(root.0.clone(), "x86_64")
            .expect("open service")
            .with_agent_client(Arc::new(StubAgentClient));
        let yaml = build_test_playbook(
            "sys.high_trim_test",
            ld_domain::RepairRisk::High,
            vec!["ubuntu"],
            vec![ld_playbooks::PlaybookStep {
                id: "restart_resolved".to_owned(),
                operation_id: "systemd.system_service.restart".to_owned(),
                arguments: json!({ "service_name": "systemd-resolved" }),
                timeout_seconds: 30,
                preconditions: Vec::new(),
                backup: BackupRequirement::Required {
                    config_id: "resolved_conf".to_owned(),
                },
                verify: None,
                rollback: None,
            }],
            Some((&sk, &trusted_key.key_id)),
        );
        let approval = RepairApprovalDto {
            approved_step_ids: vec!["restart_resolved".to_owned()],
            typed_confirmation: Some(format!("  {}  ", crate::labels::REQUIRED_HIGH_RISK_PHRASE)),
            impact_disclosed: true,
            recovery_guidance: Some("Boot live media and restore backup.".to_owned()),
            is_fix_all: false,
            actor: "test-user".to_owned(),
        };

        match service
            .execute_playbook_repair(&yaml, &[trusted_key], approval)
            .await
        {
            AsyncActionState::Success { data } => {
                assert_eq!(data.state, RepairTransactionState::Succeeded);
            }
            other => panic!("expected trimmed typed confirmation to succeed, got {other:?}"),
        }
    }

    #[test]
    fn list_available_playbooks_returns_empty_for_missing_dir_and_sorted_metadata_when_present() {
        let missing_root = ubuntu_fixture("pb-list-missing");
        let missing_service = AppService::open_in_memory(missing_root.0.clone(), "x86_64")
            .unwrap()
            .with_repair_paths(RepairPathsConfig {
                trust: crate::trust::TrustStoreConfig::default(),
                playbooks_dir: missing_root.0.join("does-not-exist"),
            });
        assert!(
            missing_service
                .list_available_playbooks()
                .unwrap()
                .is_empty()
        );

        let present_root = ubuntu_fixture("pb-list-present");
        let pb_dir = present_root.0.join("playbooks");
        std::fs::create_dir_all(&pb_dir).unwrap();
        let pb_b = build_test_playbook(
            "z.second_playbook",
            RepairRisk::Low,
            vec!["ubuntu"],
            vec![ld_playbooks::PlaybookStep {
                id: "s1".to_owned(),
                operation_id: "systemd.user_service.inspect".to_owned(),
                arguments: json!({ "service_name": "pipewire" }),
                timeout_seconds: 15,
                preconditions: Vec::new(),
                backup: BackupRequirement::None,
                verify: None,
                rollback: None,
            }],
            None,
        );
        let pb_a = build_test_playbook(
            "a.first_playbook",
            RepairRisk::Informational,
            vec!["ubuntu"],
            vec![ld_playbooks::PlaybookStep {
                id: "s1".to_owned(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "resolved_conf" }),
                timeout_seconds: 15,
                preconditions: Vec::new(),
                backup: BackupRequirement::None,
                verify: None,
                rollback: None,
            }],
            None,
        );
        std::fs::write(pb_dir.join("z.yaml"), pb_b).unwrap();
        std::fs::write(pb_dir.join("a.yaml"), pb_a).unwrap();

        let service = AppService::open_in_memory(present_root.0.clone(), "x86_64")
            .unwrap()
            .with_repair_paths(RepairPathsConfig {
                trust: crate::trust::TrustStoreConfig::default(),
                playbooks_dir: pb_dir,
            });
        let listed = service.list_available_playbooks().unwrap();
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, "a.first_playbook");
        assert!(!listed[0].is_signed);
        assert_eq!(listed[1].id, "z.second_playbook");
        assert_eq!(listed[1].risk.label, "Low");
    }

    #[tokio::test]
    async fn execute_playbook_repair_rejects_aliased_and_duplicate_caller_keys() {
        let root = ubuntu_fixture("alias-caller-keys");
        let (sk, trusted_key) = test_ed25519_keypair(22);
        let yaml = build_test_playbook(
            "audio.inspect_alias",
            ld_domain::RepairRisk::Low,
            vec!["ubuntu"],
            vec![user_inspect_step()],
            Some((&sk, &trusted_key.key_id)),
        );
        let mut alias_key = trusted_key.clone();
        alias_key.key_id = "alias-key-id".to_owned();

        let service = AppService::open_in_memory(root.0.clone(), "x86_64").expect("open service");
        let approval = RepairApprovalDto {
            approved_step_ids: vec!["inspect_pipewire".to_owned()],
            typed_confirmation: None,
            impact_disclosed: true,
            recovery_guidance: None,
            is_fix_all: false,
            actor: "local-user".to_owned(),
        };

        let result = service
            .execute_playbook_repair(&yaml, &[trusted_key.clone(), alias_key], approval.clone())
            .await;
        match result {
            AsyncActionState::Failure { error } => {
                assert_eq!(error.code, ErrorCode::PlaybookInvalid);
            }
            other => panic!("expected PlaybookInvalid for aliased keys, got {other:?}"),
        }

        let mut revoked = trusted_key.clone();
        revoked.revoked = true;
        let dup_result = service
            .execute_playbook_repair(&yaml, &[revoked, trusted_key], approval)
            .await;
        match dup_result {
            AsyncActionState::Failure { error } => {
                assert_eq!(error.code, ErrorCode::PlaybookInvalid);
            }
            other => panic!("expected PlaybookInvalid for duplicate key_id, got {other:?}"),
        }
    }
}
