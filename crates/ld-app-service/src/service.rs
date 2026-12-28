//! Unprivileged application service orchestrating platform discovery, scans, storage, and reporting.

use crate::dto::{
    AppSnapshotDto, CorrelationReportVm, FindingDetailDto, KnowledgeSearchResponseVm,
    RecommendationsReportVm, RepairApprovalDto, RepairReviewDto, RepairTransactionDto,
    ReportPreviewDto, ScanRunDto, TrustedKeyDto,
};
use crate::recommendations::build_recommendations;
use crate::screens::{
    SnapshotInput, build_snapshot, correlation_report_to_dto, finding_to_detail,
    finding_to_list_item, plan_to_review_dto, report_to_dto, scan_to_history_item,
    transaction_to_dto,
};
use crate::state::{
    ApprovalGateResult, AsyncActionState, CancellationHandle, SafeUiError, evaluate_repair_approval,
};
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
    AppError, DiagnosticCategory, ErrorCode, InitSystem, RepairPlan, RepairTransactionState,
    ScanId, ScanRequest, ScanScope, UnixMillis,
};
use ld_knowledge::KnowledgeCacheStore;
use ld_knowledge::protocol::MAX_SEARCH_LIMIT;
use ld_operation_registry::{DirectHostExecutor, OperationRegistry};
use ld_platform::{LinuxPlatformProvider, PlatformProvider, read_bounded_file};
use ld_playbooks::{
    BackupRequirement, Ed25519SignatureVerifier, PlatformTarget, Playbook, SignatureVerifier,
    TrustStore, TrustedKey, canonical_playbook_payload,
};
use ld_repair::{NoopFaultInjector, RepairApprovalInput, RepairEngine, RepairOutcome, RiskPolicy};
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
        })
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
                Some("Select a finding and review a signed repair playbook to check trust and authorization requirements."),
                "ld-app-service",
            ),
        }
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

        let agent = match self
            .resolve_agent_client(playbook_needs_root_agent(&playbook))
            .await
        {
            Ok(client) => client,
            Err(error) => return AsyncActionState::Failure { error },
        };

        let platform = self.load_platform_target().await;
        let registry = Arc::new(build_app_operation_registry());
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
            typed_confirmation: approval.typed_confirmation,
            impact_disclosed: approval.impact_disclosed,
            recovery_guidance: approval.recovery_guidance,
            is_fix_all: approval.is_fix_all,
            actor: approval.actor,
        };

        let outcome = match engine
            .execute_playbook(&playbook, &platform, &approval_input, now)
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

    let trust_store = TrustStore::new(trust_store_keys.iter().map(|key| TrustedKey {
        key_id: key.key_id.clone(),
        algorithm: key.algorithm.clone(),
        public_key_hex: key.public_key_hex.clone(),
        revoked: key.revoked,
        expires_at: key.expires_at,
    }));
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
                    format!(
                        "Operation '{op_id}' is deferred from the offline privileged root agent."
                    ),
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
}
