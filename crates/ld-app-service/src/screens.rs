//! Screen DTO builders translating domain/storage records into presentation DTOs.

use crate::dto::{
    AppSnapshotDto, AudioScreenDto, BootKernelScreenDto, CorrelationChainVm, CorrelationReportVm,
    CorrelationRoleVm, CorrelationStepVm, CpuMemoryScreenDto, DeviceSummaryDto,
    DiagnosticsScreenDto, EvidenceItemDto, FindingDetailDto, FindingListItemDto,
    GpuDisplayScreenDto, HardwareScreenDto, InstalledKernelVm, NetworkScreenDto, NotificationDto,
    OverviewDto, PackagesScreenDto, RecoveryGuideVm, RepairHistoryScreenDto,
    RepairProgressScreenDto, RepairReviewDto, RepairStepDisplayDto, RepairTransactionDto,
    ReportPreviewDto, ReportsScreenDto, ScanHistoryItemDto, SettingsScreenDto, StorageScreenDto,
    SystemFileCheckVm,
};
use crate::labels::{
    MetricDisplay, RiskDisplay, SamplingMode, UNAVAILABLE_LABEL, confidence_label,
    finding_status_label, repair_outcome_label, required_confirmation_phrase, result_status_label,
    risk_display, severity_display, step_state_label,
};
use crate::recommendations::build_recommendations;
use crate::state::ProgressState;
use ld_collectors::{
    InstalledKernel, KernelDowngradeStatus, offline_recovery_guides, plan_kernel_downgrade,
};
use ld_config::{AppConfig, redact_text};
use ld_diagnostics::{CorrelationReport, CorrelationRole, correlate_findings};
use ld_domain::{
    Device, DiagnosticCategory, Evidence, EvidenceSource, Finding, InitSystem, OsInfo,
    PackageManagerKind, RedactionLevel, RepairPlan, ResultStatus, ScanStatus, ScanSummary,
    Severity,
};
use ld_playbooks::Playbook;
use ld_repair::RepairProgressEvent;
use ld_reporting::ReportPreview;
use ld_storage::{NotificationRecord, RepairTransactionSummaryRecord};
use std::collections::HashMap;

/// UI runtime disclosure explaining current Qt 6/QML build status (`ADR-006`).
pub const UI_RUNTIME_STATUS: &str = "Qt 6/QML component tree and view models are implemented, \
    but native Qt 6/QML linking, cxx-qt bridge pinning, and live Wayland/X11/high-DPI/AT-SPI \
    rendering are not yet compiled or visually verified on this host (qt6-base-dev and \
    qt6-declarative-dev headers absent).";

/// Guidance shown on finding details before a repair plan review is opened.
pub const FINDING_REPAIR_GUIDANCE: &str = "Review a repair plan to check signature trust, platform compatibility, and Polkit authorization requirements.";

const BACKUP_NOTICE: &str = "Backups reduce risk before supported mutations but are not a universal rollback guarantee.";
const NOT_COLLECTED_REASON: &str = "No fresh observation was collected in the latest scan.";

/// Input bundle used to build an [`AppSnapshotDto`] without leaking storage types.
pub(crate) struct SnapshotInput {
    pub os_info: Option<OsInfo>,
    pub devices: Vec<Device>,
    pub scans: Vec<ScanSummary>,
    pub latest_evidence: Vec<Evidence>,
    pub latest_findings: Vec<Finding>,
    pub transactions: Vec<RepairTransactionSummaryRecord>,
    pub notifications: Vec<NotificationRecord>,
    pub config: AppConfig,
    pub report_preview: Option<ReportPreview>,
    pub running_as_root: bool,
}

/// Converts a [`Finding`] into a redacted [`FindingListItemDto`].
pub(crate) fn finding_to_list_item(finding: &Finding) -> FindingListItemDto {
    let sev = severity_display(finding.severity);
    FindingListItemDto {
        id: finding.id.to_string(),
        rule_id: finding.rule_id.clone(),
        title: redact_text(&finding.title).0,
        severity_label: sev.label,
        severity_icon: sev.icon,
        confidence_label: confidence_label(finding.confidence).to_owned(),
        status_label: result_status_label(finding.result).to_owned(),
        lifecycle_label: finding_status_label(finding.status).to_owned(),
        summary: redact_text(&finding.summary).0,
        detected_at: finding.detected_at,
    }
}

/// Converts a [`Finding`] plus matching evidence map into a [`FindingDetailDto`].
pub(crate) fn finding_to_detail(
    finding: &Finding,
    evidence_by_id: &HashMap<String, &Evidence>,
) -> FindingDetailDto {
    let mut evidence = Vec::with_capacity(finding.evidence_ids.len());
    for id in &finding.evidence_ids {
        let key = id.to_string();
        if let Some(ev) = evidence_by_id.get(&key) {
            evidence.push(evidence_to_dto(ev));
        }
    }
    FindingDetailDto {
        header: finding_to_list_item(finding),
        explanation: redact_text(&finding.explanation).0,
        limitations: finding
            .limitations
            .iter()
            .map(|line| redact_text(line).0)
            .collect(),
        evidence,
        remediation_ids: finding.remediation_ids.clone(),
        repair_availability_note: FINDING_REPAIR_GUIDANCE.to_owned(),
    }
}

/// Converts a [`ScanSummary`] into a [`ScanHistoryItemDto`].
pub(crate) fn scan_to_history_item(scan: &ScanSummary) -> ScanHistoryItemDto {
    ScanHistoryItemDto {
        id: scan.id.to_string(),
        status: scan.status,
        status_label: scan_status_label(scan.status).to_owned(),
        started_at: scan.started_at,
        completed_at: scan.completed_at,
        collectors_total: scan.collectors_total,
        collectors_completed: scan.collectors_completed,
        findings_total: scan.findings_total,
        errors_total: scan.errors_total,
    }
}

/// Converts a [`RepairPlan`] into a review screen DTO.
pub(crate) fn plan_to_review_dto(plan: &RepairPlan) -> RepairReviewDto {
    let risk = risk_display(plan.risk);
    let steps = plan
        .steps
        .iter()
        .map(|step| RepairStepDisplayDto {
            step_id: step.id.to_string(),
            operation_id: step.operation_id.clone(),
            title: step.title.clone(),
            risk: risk_display(step.risk),
            reversible: step.reversible,
            state_label: "Pending review".to_owned(),
            output_summary: None,
            verification_passed: None,
        })
        .collect();

    RepairReviewDto {
        plan_id: plan.id.to_string(),
        playbook_id: plan.playbook_id.clone(),
        playbook_version: plan.playbook_version.clone(),
        title: plan.title.clone(),
        description: plan.description.clone(),
        risk: risk.clone(),
        steps,
        requires_reboot: plan.requires_reboot,
        required_confirmation_phrase: required_confirmation_phrase(plan.risk, &plan.playbook_id),
        bulk_fix_all_allowed: !risk.requires_typed_confirmation,
        backup_notice: BACKUP_NOTICE.to_owned(),
        execution_availability:
            "Legacy repair plan preview only; select a signed playbook to review and execute."
                .to_owned(),
        can_execute: false,
        execution_mode_label: "Blocked".to_owned(),
    }
}

/// Converts a declarative [`Playbook`] into a review screen DTO.
#[cfg_attr(not(test), allow(dead_code))] // Wired into AppService in Task 4.
pub(crate) fn playbook_to_review_dto(
    playbook: &Playbook,
    can_execute: bool,
    execution_mode_label: &str,
    availability: &str,
) -> RepairReviewDto {
    let risk = risk_display(playbook.risk);
    let steps = playbook
        .operations
        .iter()
        .map(|step| RepairStepDisplayDto {
            step_id: step.id.clone(),
            operation_id: step.operation_id.clone(),
            title: step.operation_id.clone(),
            risk: risk.clone(),
            reversible: step.rollback.is_some(),
            state_label: "Pending review".to_owned(),
            output_summary: None,
            verification_passed: None,
        })
        .collect();

    RepairReviewDto {
        plan_id: format!("preview-{}", playbook.id),
        playbook_id: playbook.id.clone(),
        playbook_version: playbook.version.clone(),
        title: playbook.title.clone(),
        description: playbook.description.clone(),
        risk: risk.clone(),
        steps,
        requires_reboot: playbook.requires_reboot,
        required_confirmation_phrase: required_confirmation_phrase(playbook.risk, &playbook.id),
        bulk_fix_all_allowed: !risk.requires_typed_confirmation,
        backup_notice: BACKUP_NOTICE.to_owned(),
        execution_availability: availability.to_owned(),
        can_execute,
        execution_mode_label: execution_mode_label.to_owned(),
    }
}

/// Maps a durable [`RepairProgressEvent`] into a [`RepairProgressScreenDto`] without exposing `ld-repair` types.
#[cfg_attr(not(test), allow(dead_code))] // Wired into AppService in Task 4.
pub(crate) fn progress_event_to_screen_dto(
    event: &RepairProgressEvent,
) -> RepairProgressScreenDto {
    let all_required_verified = !event.steps.is_empty()
        && event
            .steps
            .iter()
            .all(|step| step.verification_passed == Some(true));
    let outcome_label = repair_outcome_label(event.state, all_required_verified).to_owned();
    let risk = risk_display(event.risk_level);
    let rollback_status = if event.steps.iter().any(|s| s.backup_id.is_some()) {
        "Backup recorded (not a rollback guarantee)".to_owned()
    } else {
        "No backup recorded".to_owned()
    };
    let steps = event
        .steps
        .iter()
        .map(|s| {
            let op_id = if s.operation_id.trim().is_empty() {
                UNAVAILABLE_LABEL.to_owned()
            } else {
                s.operation_id.clone()
            };
            RepairStepDisplayDto {
                step_id: s.step_id.to_string(),
                operation_id: op_id.clone(),
                title: op_id,
                risk: risk.clone(),
                reversible: s.rollback_supported,
                state_label: step_state_label(s.state).to_owned(),
                output_summary: s.output_summary.as_deref().map(|msg| redact_text(msg).0),
                verification_passed: s.verification_passed,
            }
        })
        .collect();

    let completed = u32::try_from(
        event
            .steps
            .iter()
            .filter(|s| is_terminal_step_state(s.state))
            .count(),
    )
    .unwrap_or(u32::MAX);
    let total = u32::try_from(event.steps.len()).unwrap_or(u32::MAX);
    let progress = ProgressState::from_counts(
        completed,
        (!event.steps.is_empty()).then_some(total),
        outcome_label.clone(),
    );
    let banner_status = repair_banner_status(event.state, &outcome_label).to_owned();
    let active_transaction = RepairTransactionDto {
        id: event.transaction_id.to_string(),
        plan_id: event.plan_id.to_string(),
        playbook_id: if event.playbook_id.trim().is_empty() {
            UNAVAILABLE_LABEL.to_owned()
        } else {
            event.playbook_id.clone()
        },
        risk,
        state: event.state,
        outcome_label: outcome_label.clone(),
        created_at: event.created_at,
        updated_at: event.updated_at,
        steps,
        audit_correlation_id: event.audit_correlation_id.clone(),
        rollback_status,
    };

    RepairProgressScreenDto {
        active_transaction: Some(active_transaction),
        banner_status,
        progress,
        can_cancel: event.can_cancel,
        backend_status: outcome_label,
    }
}

#[cfg_attr(not(test), allow(dead_code))] // Used by progress_event_to_screen_dto.
fn is_terminal_step_state(state: ld_domain::RepairStepState) -> bool {
    matches!(
        state,
        ld_domain::RepairStepState::Succeeded
            | ld_domain::RepairStepState::Failed
            | ld_domain::RepairStepState::Skipped
            | ld_domain::RepairStepState::RolledBack
            | ld_domain::RepairStepState::RollbackFailed
    )
}

/// Converts a [`ReportPreview`] into a serializable [`ReportPreviewDto`].
pub(crate) fn report_to_dto(preview: &ReportPreview) -> ReportPreviewDto {
    let findings_json = preview
        .findings
        .iter()
        .filter_map(|f| serde_json::to_value(f).ok())
        .collect();
    let evidence_json = preview
        .evidence
        .iter()
        .filter_map(|ev| serde_json::to_value(ev).ok())
        .collect();
    ReportPreviewDto {
        schema_version: preview.schema_version,
        scan_id: preview.summary.id.to_string(),
        findings_json,
        evidence_json,
        redacted_home_paths: preview.redaction_counts.home_paths,
        redacted_ip_addresses: preview.redaction_counts.ip_addresses,
        redacted_mac_addresses: preview.redaction_counts.mac_addresses,
        redacted_secrets: preview.redaction_counts.secrets,
        excluded_evidence_count: preview.redaction_counts.excluded_evidence,
        generated_at: preview.generated_at,
    }
}

/// Converts a [`CorrelationReport`] into a redacted [`CorrelationReportVm`].
pub(crate) fn correlation_report_to_dto(report: &CorrelationReport) -> CorrelationReportVm {
    let chains = report
        .chains
        .iter()
        .map(|chain| {
            let sev = severity_display(chain.severity);
            let steps = chain
                .steps
                .iter()
                .map(|step| CorrelationStepVm {
                    order: step.order,
                    role: map_correlation_role(step.role),
                    role_label: step.role.label().to_owned(),
                    finding_id: step.finding_id.map(|id| id.to_string()),
                    rule_id: step.rule_id.clone(),
                    evidence_key: step.evidence_key.as_deref().map(|key| redact_text(key).0),
                    label: redact_text(&step.label).0,
                    rationale: redact_text(&step.rationale).0,
                })
                .collect();

            CorrelationChainVm {
                id: chain.id.clone(),
                title: redact_text(&chain.title).0,
                summary: redact_text(&chain.summary).0,
                root_hypothesis: redact_text(&chain.root_hypothesis).0,
                severity_label: sev.label,
                severity_icon: sev.icon,
                confidence_label: confidence_label(chain.confidence).to_owned(),
                uncertainty_label: redact_text(&chain.uncertainty_label).0,
                steps,
                supporting_finding_ids: chain
                    .supporting_finding_ids
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                supporting_evidence_ids: chain
                    .supporting_evidence_ids
                    .iter()
                    .map(ToString::to_string)
                    .collect(),
                alternative_explanations: chain
                    .alternative_explanations
                    .iter()
                    .map(|line| redact_text(line).0)
                    .collect(),
                limitations: chain
                    .limitations
                    .iter()
                    .map(|line| redact_text(line).0)
                    .collect(),
            }
        })
        .collect();

    CorrelationReportVm {
        offline_only: report.offline_only,
        engine_mode: report.engine_mode.clone(),
        causation_disclaimer: redact_text(&report.causation_disclaimer).0,
        chains,
        uncorrelated_finding_ids: report
            .uncorrelated_finding_ids
            .iter()
            .map(ToString::to_string)
            .collect(),
    }
}

fn map_correlation_role(role: CorrelationRole) -> CorrelationRoleVm {
    match role {
        CorrelationRole::PrimaryTrigger => CorrelationRoleVm::PrimaryTrigger,
        CorrelationRole::ContributingFactor => CorrelationRoleVm::ContributingFactor,
        CorrelationRole::DownstreamSymptom => CorrelationRoleVm::DownstreamSymptom,
        CorrelationRole::SafetyGuard => CorrelationRoleVm::SafetyGuard,
    }
}

/// Builds the full 16-screen [`AppSnapshotDto`] from loaded inputs.
pub(crate) fn build_snapshot(input: &SnapshotInput) -> AppSnapshotDto {
    let ev_map: HashMap<String, &Evidence> = input
        .latest_evidence
        .iter()
        .map(|ev| (ev.id.to_string(), ev))
        .collect();
    let ev_by_key: HashMap<&str, &Evidence> = input
        .latest_evidence
        .iter()
        .map(|ev| (ev.key.as_str(), ev))
        .collect();

    let finding_items: Vec<FindingListItemDto> = input
        .latest_findings
        .iter()
        .map(finding_to_list_item)
        .collect();
    let finding_details: Vec<FindingDetailDto> = input
        .latest_findings
        .iter()
        .map(|f| finding_to_detail(f, &ev_map))
        .collect();
    let correlation_report = correlate_findings(&input.latest_findings, &input.latest_evidence);
    let correlations = correlation_report_to_dto(&correlation_report);
    let recommendations = build_recommendations(
        &correlation_report,
        &input.latest_findings,
        input.os_info.as_ref(),
    );
    let devices = build_device_summaries(&input.devices);
    let overview = build_overview(input, finding_items, devices.len());
    let diagnostics = build_diagnostics(input, overview.scan_running);
    let (repair_progress, repair_history) = build_repair_screens(&input.transactions);
    let reports = build_reports(input.report_preview.as_ref());

    AppSnapshotDto {
        overview,
        diagnostics,
        selected_finding_detail: finding_details.first().cloned(),
        finding_details,
        correlations,
        recommendations,
        hardware: HardwareScreenDto {
            devices,
            freshness_note: "Hardware metadata comes from bounded read-only procfs/sysfs reads."
                .to_owned(),
        },
        cpu_memory: build_cpu_memory(&ev_by_key),
        gpu_display: build_gpu_display(&ev_by_key),
        audio: build_audio(&ev_by_key),
        storage: build_storage(&ev_by_key),
        network: build_network(&ev_by_key),
        packages: build_packages(input.os_info.as_ref()),
        boot_kernel: build_boot_kernel(input.os_info.as_ref(), &ev_by_key),
        repair_review: None,
        repair_progress,
        repair_history,
        reports,
        settings: build_settings(&input.config, input.running_as_root),
    }
}

fn build_device_summaries(devices: &[Device]) -> Vec<DeviceSummaryDto> {
    devices
        .iter()
        .map(|dev| DeviceSummaryDto {
            id: dev.id.to_string(),
            class_label: format!("{:?}", dev.class),
            vendor: opt_metric(dev.vendor.as_deref(), "Vendor metadata not exposed."),
            model: opt_metric(dev.model.as_deref(), "Model metadata not exposed."),
            driver: opt_metric(dev.driver.as_deref(), "Driver binding not exposed."),
            source_freshness: "Collected read-only from procfs/sysfs".to_owned(),
        })
        .collect()
}

fn build_overview(
    input: &SnapshotInput,
    recent_findings: Vec<FindingListItemDto>,
    device_count: usize,
) -> OverviewDto {
    let high_or_critical_total = u32::try_from(
        input
            .latest_findings
            .iter()
            .filter(|f| matches!(f.severity, Severity::High | Severity::Critical))
            .count(),
    )
    .unwrap_or(u32::MAX);
    let unknown_checks_total = u32::try_from(
        input
            .latest_findings
            .iter()
            .filter(|f| f.result == ResultStatus::Unknown)
            .count(),
    )
    .unwrap_or(u32::MAX);
    let scan_running = input
        .scans
        .first()
        .is_some_and(|scan| matches!(scan.status, ScanStatus::Queued | ScanStatus::Running));
    let has_incomplete_checks = unknown_checks_total > 0
        || input
            .scans
            .first()
            .is_some_and(|s| s.errors_total > 0 || s.status == ScanStatus::Partial);

    let system_name = input.os_info.as_ref().map_or_else(
        || "Unavailable".to_owned(),
        |os| os.pretty_name.clone().unwrap_or_else(|| os.name.clone()),
    );
    let last_scan_label = input.scans.first().map_or_else(
        || "No scans completed yet".to_owned(),
        |s| format!("{} (scan recorded)", scan_status_label(s.status)),
    );
    let recent_activity = input
        .notifications
        .iter()
        .map(|n| NotificationDto {
            id: n.id.to_string(),
            kind: n.kind.clone(),
            severity_label: severity_display(n.severity).label,
            title: redact_text(&n.title).0,
            body: redact_text(&n.body).0,
            created_at: n.created_at,
            is_read: n.read_at.is_some(),
        })
        .collect();

    OverviewDto {
        system_name,
        last_scan_label,
        findings_total: u32::try_from(recent_findings.len()).unwrap_or(u32::MAX),
        high_or_critical_total,
        unknown_checks_total,
        devices_total: u32::try_from(device_count).unwrap_or(u32::MAX),
        scan_running,
        has_incomplete_checks,
        recent_findings,
        recent_activity,
    }
}

fn build_diagnostics(input: &SnapshotInput, scan_running: bool) -> DiagnosticsScreenDto {
    DiagnosticsScreenDto {
        available_categories: vec![
            DiagnosticCategory::System,
            DiagnosticCategory::CpuMemory,
            DiagnosticCategory::GpuDisplay,
            DiagnosticCategory::Audio,
            DiagnosticCategory::Storage,
            DiagnosticCategory::Network,
            DiagnosticCategory::Services,
        ],
        progress: ProgressState::Indeterminate {
            label: if scan_running {
                "Diagnostic scan in progress..."
            } else {
                "Ready to run a read-only diagnostic scan"
            }
            .to_owned(),
        },
        can_cancel: scan_running,
        scan_history: input.scans.iter().map(scan_to_history_item).collect(),
    }
}

fn build_cpu_memory(ev_by_key: &HashMap<&str, &Evidence>) -> CpuMemoryScreenDto {
    CpuMemoryScreenDto {
        cpu_model: ev_text(ev_by_key, "cpu.model", None, SamplingMode::Instantaneous),
        logical_cores: ev_text(
            ev_by_key,
            "cpu.logical_cores",
            None,
            SamplingMode::Instantaneous,
        ),
        memory_total: ev_bytes(ev_by_key, "memory.total_bytes"),
        memory_available: ev_bytes(ev_by_key, "memory.available_bytes"),
        swap_total: ev_bytes(ev_by_key, "memory.swap_total_bytes"),
        swap_free: ev_bytes(ev_by_key, "memory.swap_free_bytes"),
        pressure_indicator: MetricDisplay::unavailable(
            "PSI pressure metrics are not collected by the current read-only collector.",
        ),
        usage_history_status: MetricDisplay::unavailable(
            "Time-series usage history has not been sampled yet.",
        ),
    }
}

fn build_gpu_display(ev_by_key: &HashMap<&str, &Evidence>) -> GpuDisplayScreenDto {
    GpuDisplayScreenDto {
        device_count: ev_text(
            ev_by_key,
            "gpu.device_count",
            None,
            SamplingMode::Instantaneous,
        ),
        unbound_card_count: ev_text(
            ev_by_key,
            "gpu.unbound_card_count",
            None,
            SamplingMode::Instantaneous,
        ),
        bound_drivers: ev_string_vec(ev_by_key, "gpu.drivers_bound"),
        display_topology: MetricDisplay::unavailable(
            "Display connector topology requires compositor/DRM query integration.",
        ),
        proprietary_telemetry: MetricDisplay::unavailable(
            "Proprietary GPU telemetry is not exposed without vendor-specific read-only tooling.",
        ),
    }
}

fn build_audio(ev_by_key: &HashMap<&str, &Evidence>) -> AudioScreenDto {
    AudioScreenDto {
        audio_server_status: ev_text(
            ev_by_key,
            "service.user.pipewire.active",
            None,
            SamplingMode::Instantaneous,
        ),
        alsa_cards_count: ev_text(
            ev_by_key,
            "audio.alsa_cards_count",
            None,
            SamplingMode::Instantaneous,
        ),
        test_guidance: "Linux Doctor does not change default audio devices automatically or claim audible output without user confirmation.".to_owned(),
    }
}

fn build_storage(ev_by_key: &HashMap<&str, &Evidence>) -> StorageScreenDto {
    StorageScreenDto {
        mount_count: ev_text(
            ev_by_key,
            "storage.mount_count",
            None,
            SamplingMode::Instantaneous,
        ),
        readonly_mounts: ev_string_vec(ev_by_key, "storage.readonly_mounts"),
        capacity_status: MetricDisplay::unavailable(
            "Filesystem capacity charting requires a dedicated statvfs collector.",
        ),
        smart_status: MetricDisplay::unavailable(
            "SMART health requires optional read-only smartctl integration.",
        ),
        safety_notice: "Storage checks are read-only by default; destructive operations remain isolated behind explicit recovery workflows.".to_owned(),
    }
}

fn build_network(ev_by_key: &HashMap<&str, &Evidence>) -> NetworkScreenDto {
    NetworkScreenDto {
        interface_count: ev_text(
            ev_by_key,
            "network.interface_count",
            None,
            SamplingMode::Instantaneous,
        ),
        interfaces: ev_string_vec(ev_by_key, "network.interfaces"),
        route_table: MetricDisplay::unavailable("Route table inspection is not yet collected."),
        dns_status: MetricDisplay::unavailable("DNS resolver probe is not yet collected."),
        redaction_notice: "IP and MAC addresses are automatically masked in shareable reports."
            .to_owned(),
    }
}

fn build_packages(os_info: Option<&OsInfo>) -> PackagesScreenDto {
    let detected_managers = os_info.map_or_else(Vec::new, |os| {
        os.package_managers
            .iter()
            .map(|pm| package_manager_label(*pm).to_owned())
            .collect()
    });
    PackagesScreenDto {
        detected_managers,
        broken_dependency_status: MetricDisplay::unavailable(
            "Package database consistency checks are not yet enabled in this read-only build.",
        ),
        preview_notice: "Package transactions must always be previewed before applying; locks are never forcibly cleared.".to_owned(),
    }
}

fn build_boot_kernel(
    os_info: Option<&OsInfo>,
    ev_by_key: &HashMap<&str, &Evidence>,
) -> BootKernelScreenDto {
    let installed_kernels = parse_installed_kernels(ev_by_key);
    let system_file_checks = parse_system_file_checks(ev_by_key);
    let recovery_guides = offline_recovery_guides()
        .into_iter()
        .map(|guide| RecoveryGuideVm {
            id: guide.id.to_owned(),
            title: guide.title.to_owned(),
            applies_when: guide.applies_when.to_owned(),
            risk_notice: guide.risk_notice.to_owned(),
            requires_live_media: guide.requires_live_media,
            steps: guide.steps.into_iter().map(str::to_owned).collect(),
            do_not_do: guide.do_not_do.into_iter().map(str::to_owned).collect(),
            distro_notes: guide.distro_notes.to_owned(),
        })
        .collect();
    let downgrade_safety_note = build_downgrade_safety_note(os_info, ev_by_key, &installed_kernels);

    BootKernelScreenDto {
        kernel_release: os_info.map_or_else(
            || {
                let fallback = ev_text(
                    ev_by_key,
                    "boot.kernel.running",
                    None,
                    SamplingMode::Instantaneous,
                );
                if fallback.unavailable_reason().is_some() {
                    MetricDisplay::unavailable("Kernel release could not be read.")
                } else {
                    fallback
                }
            },
            |os| {
                MetricDisplay::available(
                    &os.kernel_release,
                    None::<&str>,
                    SamplingMode::Instantaneous,
                )
            },
        ),
        architecture: os_info.map_or_else(
            || MetricDisplay::unavailable("Architecture could not be determined."),
            |os| {
                MetricDisplay::available(
                    &os.architecture,
                    None::<&str>,
                    SamplingMode::Instantaneous,
                )
            },
        ),
        init_system: os_info.map_or_else(
            || MetricDisplay::unavailable("Init system could not be determined."),
            |os| {
                MetricDisplay::available(
                    init_system_label(os.init_system),
                    None::<&str>,
                    SamplingMode::Instantaneous,
                )
            },
        ),
        boot_entries: map_boot_entries(ev_by_key),
        module_status: map_module_status(ev_by_key),
        firmware_mode: map_firmware_mode(ev_by_key),
        secure_boot: map_secure_boot(ev_by_key),
        dkms_status: map_dkms_status(ev_by_key),
        installed_kernels,
        driver_mismatches: ev_string_vec(ev_by_key, "boot.driver_mismatches"),
        system_file_checks,
        recovery_guides,
        downgrade_safety_note,
        safety_notice: "Bootloader writes are disabled without verified backups and explicit typed confirmation.".to_owned(),
    }
}

fn map_firmware_mode(ev_by_key: &HashMap<&str, &Evidence>) -> MetricDisplay {
    match ev_public_str(ev_by_key, "boot.firmware_mode").as_deref() {
        Some("uefi") => MetricDisplay::available("UEFI", None::<&str>, SamplingMode::Instantaneous),
        Some("legacy_bios") => {
            MetricDisplay::available("Legacy BIOS", None::<&str>, SamplingMode::Instantaneous)
        }
        None => MetricDisplay::unavailable(NOT_COLLECTED_REASON),
        Some(_) => MetricDisplay::unavailable("Firmware mode could not be determined."),
    }
}

fn map_secure_boot(ev_by_key: &HashMap<&str, &Evidence>) -> MetricDisplay {
    match ev_public_str(ev_by_key, "boot.secure_boot.status").as_deref() {
        Some("enabled") => {
            MetricDisplay::available("Enabled", None::<&str>, SamplingMode::Instantaneous)
        }
        Some("disabled") => {
            MetricDisplay::available("Disabled", None::<&str>, SamplingMode::Instantaneous)
        }
        Some("permission_denied") => {
            MetricDisplay::unavailable("Permission denied reading Secure Boot state.")
        }
        None => MetricDisplay::unavailable(NOT_COLLECTED_REASON),
        Some(_) => MetricDisplay::unavailable("Secure Boot state could not be verified."),
    }
}

fn map_dkms_status(ev_by_key: &HashMap<&str, &Evidence>) -> MetricDisplay {
    match ev_public_str(ev_by_key, "boot.dkms.status").as_deref() {
        Some("available") => {
            MetricDisplay::available("Available", None::<&str>, SamplingMode::Instantaneous)
        }
        Some("tool_missing") => MetricDisplay::unavailable("DKMS tool not installed."),
        Some("permission_denied") => {
            MetricDisplay::unavailable("Permission denied reading DKMS status.")
        }
        None => MetricDisplay::unavailable(NOT_COLLECTED_REASON),
        Some(_) => MetricDisplay::unavailable("DKMS status could not be verified."),
    }
}

fn map_boot_entries(ev_by_key: &HashMap<&str, &Evidence>) -> MetricDisplay {
    let kind = ev_public_str(ev_by_key, "boot.bootloader.kind");
    let status = ev_public_str(ev_by_key, "boot.bootloader.status");
    let entry_count = ev_public_u64(ev_by_key, "boot.bootloader.entry_count");

    let label = match kind.as_deref() {
        Some("systemd-boot") => Some("systemd-boot".to_owned()),
        Some("grub") => Some("GRUB".to_owned()),
        Some("efibootmgr_only") => Some("UEFI Boot Manager".to_owned()),
        Some("unknown") | None => None,
        Some(other) if !other.trim().is_empty() => Some(redact_text(other).0),
        Some(_) => None,
    };

    if let Some(bootloader_label) = label {
        let display = match entry_count {
            Some(1) => format!("{bootloader_label} (1 entry)"),
            Some(count) => format!("{bootloader_label} ({count} entries)"),
            None if status.as_deref() == Some("permission_denied") => {
                format!("{bootloader_label} (permission denied)")
            }
            None => format!("{bootloader_label} (entry count unavailable)"),
        };
        return MetricDisplay::available(display, None::<&str>, SamplingMode::Instantaneous);
    }

    if let Some(count) = entry_count {
        let unit = if count == 1 { "entry" } else { "entries" };
        return MetricDisplay::available(
            count.to_string(),
            Some(unit),
            SamplingMode::Instantaneous,
        );
    }

    match status.as_deref() {
        Some("permission_denied") => {
            MetricDisplay::unavailable("Permission denied reading bootloader entries.")
        }
        None if kind.is_none() => MetricDisplay::unavailable(NOT_COLLECTED_REASON),
        _ => MetricDisplay::unavailable("Bootloader entry enumeration was not available."),
    }
}

fn map_module_status(ev_by_key: &HashMap<&str, &Evidence>) -> MetricDisplay {
    match ev_public_str(ev_by_key, "boot.modules.status").as_deref() {
        Some("available") => {
            let Some(loaded_count) = ev_public_u64(ev_by_key, "boot.modules.loaded_count") else {
                return MetricDisplay::unavailable("Loaded kernel module count was unavailable.");
            };
            let taint_flags = ev_string_vec(ev_by_key, "boot.kernel.taint_flags");
            let taint_summary = if taint_flags.is_empty() {
                "taint unavailable".to_owned()
            } else {
                taint_flags.join(", ")
            };
            MetricDisplay::available(
                format!("{loaded_count} loaded ({taint_summary})"),
                None::<&str>,
                SamplingMode::Instantaneous,
            )
        }
        Some("permission_denied") => {
            MetricDisplay::unavailable("Permission denied reading loaded kernel modules.")
        }
        None => MetricDisplay::unavailable(NOT_COLLECTED_REASON),
        Some(_) => MetricDisplay::unavailable("Kernel module diagnostics were not available."),
    }
}

fn parse_installed_kernels(ev_by_key: &HashMap<&str, &Evidence>) -> Vec<InstalledKernelVm> {
    let Some(ev) = ev_by_key.get("boot.kernels.installed") else {
        return Vec::new();
    };
    if ev.redaction != RedactionLevel::Public {
        return Vec::new();
    }
    let Some(items) = ev.value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let version = item.get("version")?.as_str()?;
            let has_initramfs = item.get("has_initramfs")?.as_bool()?;
            let is_running = item.get("is_running")?.as_bool()?;
            Some(InstalledKernelVm {
                version: redact_text(version).0,
                has_initramfs,
                is_running,
            })
        })
        .collect()
}

fn parse_system_file_checks(ev_by_key: &HashMap<&str, &Evidence>) -> Vec<SystemFileCheckVm> {
    let Some(ev) = ev_by_key.get("system.files.checks") else {
        return Vec::new();
    };
    if ev.redaction != RedactionLevel::Public {
        return Vec::new();
    }
    let Some(items) = ev.value.as_array() else {
        return Vec::new();
    };
    items
        .iter()
        .filter_map(|item| {
            let path = item.get("path")?.as_str()?;
            let status = item.get("status")?.as_str()?;
            let issue_count = item.get("issue_count")?.as_u64()?;
            let summary = item.get("summary")?.as_str()?;
            let backup_required = item
                .get("backup_required")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(true);
            Some(SystemFileCheckVm {
                path: redact_text(path).0,
                status: redact_text(status).0,
                issue_count,
                summary: redact_text(summary).0,
                backup_required,
            })
        })
        .collect()
}

fn build_downgrade_safety_note(
    os_info: Option<&OsInfo>,
    ev_by_key: &HashMap<&str, &Evidence>,
    installed_kernels: &[InstalledKernelVm],
) -> String {
    if installed_kernels.is_empty() {
        return "Kernel inventory unavailable; verify installed kernels and initramfs images in /boot before planning any kernel change. Automatic execution is disabled.".to_owned();
    }
    let installed: Vec<InstalledKernel> = installed_kernels
        .iter()
        .map(|kernel| InstalledKernel {
            version: kernel.version.clone(),
            has_initramfs: kernel.has_initramfs,
            is_running: kernel.is_running,
        })
        .collect();
    let running = ev_public_str(ev_by_key, "boot.kernel.running")
        .or_else(|| os_info.map(|os| os.kernel_release.clone()))
        .unwrap_or_default();
    let distro_id = os_info.map_or("", |os| os.id.as_str());
    let target = installed
        .iter()
        .find(|kernel| kernel.has_initramfs && kernel.version != running)
        .or_else(|| installed.first())
        .map_or("", |kernel| kernel.version.as_str());
    let plan = plan_kernel_downgrade(&running, &installed, target, &[], distro_id, false);
    let viable_count = installed
        .iter()
        .filter(|kernel| kernel.has_initramfs)
        .count();
    let fallback_count = plan.fallback_kernels.len();
    let target_display = &plan.target_kernel;

    match plan.status {
        KernelDowngradeStatus::Unsupported => format!(
            "Kernel downgrade planning is unsupported for this distribution ({viable_count} viable kernel(s) with initramfs detected). Keep a fallback kernel, create a verified /boot backup, and require explicit approval; automatic execution is disabled."
        ),
        KernelDowngradeStatus::Blocked => {
            let reason = if plan.blocked_reasons.is_empty() {
                "Safety preconditions are not yet met.".to_owned()
            } else {
                plan.blocked_reasons.join(" ")
            };
            format!(
                "{viable_count} viable kernel(s) with initramfs detected ({fallback_count} fallback relative to '{target_display}'). {reason} Automatic execution is disabled."
            )
        }
        KernelDowngradeStatus::ReadyForReview => format!(
            "{viable_count} viable kernel(s) with initramfs detected ({fallback_count} fallback relative to '{target_display}'). Manual review and explicit approval remain required; automatic execution is disabled."
        ),
    }
}

fn build_repair_screens(
    transactions: &[RepairTransactionSummaryRecord],
) -> (RepairProgressScreenDto, RepairHistoryScreenDto) {
    let tx_dtos: Vec<RepairTransactionDto> = transactions.iter().map(transaction_to_dto).collect();
    let active_tx = tx_dtos.first().cloned();
    let banner_status = active_tx.as_ref().map_or("idle", |tx| {
        repair_banner_status(tx.state, tx.outcome_label.as_str())
    });
    let progress = ProgressState::Indeterminate {
        label: active_tx.as_ref().map_or_else(
            || "No repair transaction active".to_owned(),
            |tx| tx.outcome_label.clone(),
        ),
    };
    let backend_status = active_tx.as_ref().map_or_else(
        || "No repair transaction active. Select a finding and review a signed playbook to begin.".to_owned(),
        |tx| tx.outcome_label.clone(),
    );
    (
        RepairProgressScreenDto {
            active_transaction: active_tx,
            banner_status: banner_status.to_owned(),
            progress,
            can_cancel: false,
            backend_status,
        },
        RepairHistoryScreenDto {
            transactions: tx_dtos,
            notice: "Read-only audit history of persisted repair transactions and verification outcomes.".to_owned(),
        },
    )
}

fn repair_banner_status(
    state: ld_domain::RepairTransactionState,
    outcome_label: &str,
) -> &'static str {
    use ld_domain::RepairTransactionState;
    match state {
        RepairTransactionState::Preflight
        | RepairTransactionState::Executing
        | RepairTransactionState::Verifying
        | RepairTransactionState::RollingBack => "loading",
        RepairTransactionState::Succeeded if outcome_label == "Repaired and verified" => "success",
        RepairTransactionState::Succeeded
        | RepairTransactionState::PartiallySucceeded
        | RepairTransactionState::Failed
        | RepairTransactionState::RolledBack
        | RepairTransactionState::RollbackFailed
        | RepairTransactionState::NeedsManualIntervention
        | RepairTransactionState::NeedsRecovery => "failure",
        RepairTransactionState::Cancelled => "cancelled",
        RepairTransactionState::Planned
        | RepairTransactionState::AwaitingApproval
        | RepairTransactionState::Approved => "idle",
    }
}

fn build_reports(preview: Option<&ReportPreview>) -> ReportsScreenDto {
    let preview_dto = preview.map(report_to_dto);
    let redaction_summary = preview_dto.as_ref().map_or_else(
        || "Run a scan to preview automatic redaction before exporting or sharing.".to_owned(),
        |report| {
            format!(
                "Masked {} home path(s), {} IP(s), {} MAC(s), {} secret(s); excluded {} non-public record(s).",
                report.redacted_home_paths,
                report.redacted_ip_addresses,
                report.redacted_mac_addresses,
                report.redacted_secrets,
                report.excluded_evidence_count
            )
        },
    );
    ReportsScreenDto {
        preview: preview_dto,
        redaction_summary,
        auto_upload_enabled: false,
    }
}

fn build_settings(config: &AppConfig, running_as_root: bool) -> SettingsScreenDto {
    SettingsScreenDto {
        remote_knowledge_enabled: config.remote_knowledge_enabled,
        remote_ai_enabled: config.remote_ai_enabled,
        telemetry_enabled: config.telemetry_enabled,
        strict_redaction: config.strict_redaction,
        raw_evidence_retention_days: config.raw_evidence_retention_days,
        audit_retention_days: config.audit_retention_days,
        update_channel: "stable".to_owned(),
        running_as_root,
        ui_runtime_status: UI_RUNTIME_STATUS.to_owned(),
    }
}

pub(crate) fn transaction_to_dto(tx: &RepairTransactionSummaryRecord) -> RepairTransactionDto {
    let all_required_verified = !tx.steps.is_empty()
        && tx
            .steps
            .iter()
            .all(|step| step.verification_passed == Some(true));
    let outcome_label = repair_outcome_label(tx.state, all_required_verified).to_owned();
    let risk = tx
        .risk_level
        .map_or_else(unavailable_risk_display, risk_display);
    let rollback_status = if tx.steps.iter().any(|s| s.backup_id.is_some()) {
        "Backup recorded (not a rollback guarantee)".to_owned()
    } else {
        "No backup recorded".to_owned()
    };
    let steps = tx
        .steps
        .iter()
        .map(|s| {
            let op_id = if s.operation_id.trim().is_empty() {
                UNAVAILABLE_LABEL.to_owned()
            } else {
                s.operation_id.clone()
            };
            RepairStepDisplayDto {
                step_id: s.step_id.to_string(),
                operation_id: op_id.clone(),
                title: op_id,
                risk: risk.clone(),
                reversible: s.backup_id.is_some(),
                state_label: step_state_label(s.state).to_owned(),
                output_summary: s.output_summary.as_deref().map(|msg| redact_text(msg).0),
                verification_passed: s.verification_passed,
            }
        })
        .collect();

    RepairTransactionDto {
        id: tx.id.to_string(),
        plan_id: tx.plan_id.to_string(),
        playbook_id: if tx.playbook_id.trim().is_empty() {
            UNAVAILABLE_LABEL.to_owned()
        } else {
            tx.playbook_id.clone()
        },
        risk,
        state: tx.state,
        outcome_label,
        created_at: tx.created_at,
        updated_at: tx.updated_at,
        steps,
        audit_correlation_id: tx.audit_correlation_id.clone(),
        rollback_status,
    }
}

fn unavailable_risk_display() -> RiskDisplay {
    RiskDisplay {
        label: UNAVAILABLE_LABEL.to_owned(),
        icon: "info-circle".to_owned(),
        requires_separate_step: true,
        requires_typed_confirmation: true,
    }
}

fn evidence_to_dto(ev: &Evidence) -> EvidenceItemDto {
    let value_display = if ev.redaction == RedactionLevel::Public {
        let raw = match &ev.value {
            serde_json::Value::String(s) => s.clone(),
            other => other.to_string(),
        };
        redact_text(&raw).0
    } else {
        "[EXCLUDED_BY_POLICY]".to_owned()
    };
    EvidenceItemDto {
        id: ev.id.to_string(),
        collector_id: ev.collector_id.clone(),
        key: redact_text(&ev.key).0,
        value_display,
        unit: ev.unit.as_deref().map(|u| redact_text(u).0),
        observed_at: ev.observed_at,
        source_label: evidence_source_label(ev.source).to_owned(),
        redaction_label: redaction_label(ev.redaction).to_owned(),
    }
}

fn opt_metric(val: Option<&str>, reason: &str) -> MetricDisplay {
    match val {
        Some(text) if !text.trim().is_empty() => {
            MetricDisplay::available(text, None::<&str>, SamplingMode::Instantaneous)
        }
        _ => MetricDisplay::unavailable(reason),
    }
}

fn ev_text(
    ev_by_key: &HashMap<&str, &Evidence>,
    key: &str,
    unit: Option<&str>,
    sampling: SamplingMode,
) -> MetricDisplay {
    let Some(ev) = ev_by_key.get(key) else {
        return MetricDisplay::unavailable(NOT_COLLECTED_REASON);
    };
    if ev.redaction != RedactionLevel::Public {
        return MetricDisplay::unavailable("Excluded by redaction policy.");
    }
    let text = match &ev.value {
        serde_json::Value::String(s) => redact_text(s).0,
        serde_json::Value::Bool(flag) => {
            if *flag {
                "Active".to_owned()
            } else {
                "Inactive".to_owned()
            }
        }
        other => other.to_string(),
    };
    MetricDisplay::available(text, unit.or(ev.unit.as_deref()), sampling)
}

fn ev_bytes(ev_by_key: &HashMap<&str, &Evidence>, key: &str) -> MetricDisplay {
    let Some(ev) = ev_by_key.get(key) else {
        return MetricDisplay::unavailable(NOT_COLLECTED_REASON);
    };
    if ev.redaction != RedactionLevel::Public {
        return MetricDisplay::unavailable("Excluded by redaction policy.");
    }
    let Some(bytes) = ev.value.as_u64() else {
        return MetricDisplay::unavailable("Observed memory value was malformed.");
    };
    MetricDisplay::available(
        bytes.to_string(),
        Some("bytes"),
        SamplingMode::Instantaneous,
    )
}

fn ev_public_str(ev_by_key: &HashMap<&str, &Evidence>, key: &str) -> Option<String> {
    let ev = ev_by_key.get(key)?;
    if ev.redaction != RedactionLevel::Public {
        return None;
    }
    ev.value.as_str().map(|s| redact_text(s).0)
}

fn ev_public_u64(ev_by_key: &HashMap<&str, &Evidence>, key: &str) -> Option<u64> {
    let ev = ev_by_key.get(key)?;
    if ev.redaction != RedactionLevel::Public {
        return None;
    }
    ev.value.as_u64()
}

fn ev_string_vec(ev_by_key: &HashMap<&str, &Evidence>, key: &str) -> Vec<String> {
    let Some(ev) = ev_by_key.get(key) else {
        return Vec::new();
    };
    if ev.redaction != RedactionLevel::Public {
        return Vec::new();
    }
    ev.value
        .as_array()
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(|s| redact_text(s).0))
                .collect()
        })
        .unwrap_or_default()
}

fn scan_status_label(status: ScanStatus) -> &'static str {
    match status {
        ScanStatus::Queued => "Queued",
        ScanStatus::Running => "Running",
        ScanStatus::Completed => "Completed",
        ScanStatus::Partial => "Completed with gaps",
        ScanStatus::Cancelled => "Cancelled",
        ScanStatus::Failed => "Failed",
    }
}

fn evidence_source_label(source: EvidenceSource) -> &'static str {
    match source {
        EvidenceSource::Procfs => "procfs",
        EvidenceSource::Sysfs => "sysfs",
        EvidenceSource::Journal => "journal",
        EvidenceSource::Command => "command",
        EvidenceSource::Dbus => "dbus",
        EvidenceSource::PackageDb => "package_db",
        EvidenceSource::UserInput => "user_input",
        EvidenceSource::RemoteKnowledge => "remote_knowledge",
    }
}

fn redaction_label(level: RedactionLevel) -> &'static str {
    match level {
        RedactionLevel::Public => "Public",
        RedactionLevel::LocalOnly => "Local only",
        RedactionLevel::Sensitive => "Sensitive",
    }
}

fn init_system_label(init: InitSystem) -> &'static str {
    match init {
        InitSystem::Systemd => "systemd",
        InitSystem::OpenRc => "OpenRC",
        InitSystem::SysV => "SysVinit",
        InitSystem::Unknown => "Unknown",
    }
}

fn package_manager_label(pm: PackageManagerKind) -> &'static str {
    match pm {
        PackageManagerKind::Apt => "APT",
        PackageManagerKind::Dnf => "DNF",
        PackageManagerKind::Zypper => "Zypper",
        PackageManagerKind::Pacman => "Pacman",
        PackageManagerKind::Apk => "APK",
        PackageManagerKind::Nix => "Nix",
        PackageManagerKind::Portage => "Portage",
        PackageManagerKind::Flatpak => "Flatpak",
        PackageManagerKind::Snap => "Snap",
        PackageManagerKind::AppImage => "AppImage",
        PackageManagerKind::Unknown => "Unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_domain::{
        RepairPlanId, RepairRisk, RepairStepId, RepairStepState, RepairTransactionId,
        RepairTransactionState, UnixMillis,
    };
    use ld_storage::RepairStepSummaryRecord;

    #[test]
    fn transaction_to_dto_preserves_persisted_risk_operation_id_and_handles_unknown() {
        let now = UnixMillis(1_760_000_000_000);
        let high_tx = RepairTransactionSummaryRecord {
            id: RepairTransactionId::new(),
            plan_id: RepairPlanId::new(),
            playbook_id: "boot.rebuild_initramfs".to_owned(),
            playbook_version: "1.0.0".to_owned(),
            state: RepairTransactionState::Succeeded,
            risk_level: Some(RepairRisk::High),
            created_at: now,
            updated_at: now,
            audit_correlation_id: "corr-high".to_owned(),
            steps: vec![RepairStepSummaryRecord {
                step_id: RepairStepId::new(),
                operation_id: "initramfs.rebuild".to_owned(),
                state: RepairStepState::Succeeded,
                started_at: Some(now),
                completed_at: Some(now),
                output_summary: Some("done".to_owned()),
                error_code: None,
                verification_passed: Some(true),
                backup_id: None,
            }],
        };
        let high_dto = transaction_to_dto(&high_tx);
        assert_eq!(high_dto.risk.label, "High");
        assert_eq!(high_dto.playbook_id, "boot.rebuild_initramfs");
        assert_eq!(high_dto.steps[0].risk.label, "High");
        assert_eq!(high_dto.steps[0].operation_id, "initramfs.rebuild");
        assert_eq!(high_dto.outcome_label, "Repaired and verified");

        let unknown_tx = RepairTransactionSummaryRecord {
            risk_level: None,
            playbook_id: String::new(),
            steps: vec![RepairStepSummaryRecord {
                operation_id: String::new(),
                verification_passed: None,
                ..high_tx.steps[0].clone()
            }],
            ..high_tx
        };
        let unknown_dto = transaction_to_dto(&unknown_tx);
        assert_eq!(unknown_dto.risk.label, "Unavailable");
        assert_eq!(unknown_dto.steps[0].risk.label, "Unavailable");
        assert_eq!(unknown_dto.steps[0].operation_id, "Unavailable");
        assert_eq!(unknown_dto.playbook_id, "Unavailable");
        assert_eq!(unknown_dto.outcome_label, "Repair attempted, not verified");
    }

    #[test]
    fn evidence_helpers_exclude_local_only_and_sensitive_records() {
        use ld_domain::{EvidenceId, ScanId};
        use serde_json::json;

        let scan_id = ScanId::new();
        let now = UnixMillis(1_760_000_000_000);
        let mk_ev = |key: &str, value: serde_json::Value, redaction: RedactionLevel| Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "test".to_owned(),
            key: key.to_owned(),
            value,
            unit: None,
            observed_at: now,
            source: EvidenceSource::Sysfs,
            redaction,
        };

        let samples = [
            mk_ev(
                "k.text.local",
                json!("secret-local"),
                RedactionLevel::LocalOnly,
            ),
            mk_ev(
                "k.text.sens",
                json!("secret-sens"),
                RedactionLevel::Sensitive,
            ),
            mk_ev("k.text.pub", json!("ok-text"), RedactionLevel::Public),
            mk_ev("k.bytes.local", json!(4096), RedactionLevel::LocalOnly),
            mk_ev("k.bytes.sens", json!(8192), RedactionLevel::Sensitive),
            mk_ev("k.bytes.pub", json!(1024), RedactionLevel::Public),
            mk_ev("k.vec.local", json!(["a"]), RedactionLevel::LocalOnly),
            mk_ev("k.vec.sens", json!(["b"]), RedactionLevel::Sensitive),
            mk_ev("k.vec.pub", json!(["ok"]), RedactionLevel::Public),
        ];
        let map: HashMap<&str, &Evidence> =
            samples.iter().map(|ev| (ev.key.as_str(), ev)).collect();

        assert_eq!(
            ev_text(&map, "k.text.local", None, SamplingMode::Instantaneous).display_text(),
            "Unavailable"
        );
        assert_eq!(
            ev_text(&map, "k.text.sens", None, SamplingMode::Instantaneous).display_text(),
            "Unavailable"
        );
        assert_eq!(
            ev_text(&map, "k.text.pub", None, SamplingMode::Instantaneous).display_text(),
            "ok-text"
        );

        assert_eq!(
            ev_bytes(&map, "k.bytes.local").display_text(),
            "Unavailable"
        );
        assert_eq!(ev_bytes(&map, "k.bytes.sens").display_text(), "Unavailable");
        assert_eq!(ev_bytes(&map, "k.bytes.pub").display_text(), "1024");

        assert!(ev_string_vec(&map, "k.vec.local").is_empty());
        assert!(ev_string_vec(&map, "k.vec.sens").is_empty());
        assert_eq!(ev_string_vec(&map, "k.vec.pub"), vec!["ok".to_owned()]);
    }

    #[test]
    fn build_boot_kernel_maps_unavailable_and_permission_denied_honestly() {
        use ld_domain::{EvidenceId, ScanId};
        use serde_json::json;

        let scan_id = ScanId::new();
        let now = UnixMillis(1_760_000_000_000);
        let mk_ev = |key: &str, value: serde_json::Value, redaction: RedactionLevel| Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "system.boot_kernel".to_owned(),
            key: key.to_owned(),
            value,
            unit: None,
            observed_at: now,
            source: EvidenceSource::Sysfs,
            redaction,
        };

        let samples = [
            mk_ev(
                "boot.firmware_mode",
                json!("legacy_bios"),
                RedactionLevel::Public,
            ),
            mk_ev(
                "boot.secure_boot.status",
                json!("permission_denied"),
                RedactionLevel::Public,
            ),
            mk_ev(
                "boot.dkms.status",
                json!("tool_missing"),
                RedactionLevel::Public,
            ),
            mk_ev(
                "boot.modules.status",
                json!("permission_denied"),
                RedactionLevel::Public,
            ),
            mk_ev(
                "boot.modules.loaded_count",
                json!(0),
                RedactionLevel::Public,
            ),
            mk_ev(
                "boot.bootloader.status",
                json!("permission_denied"),
                RedactionLevel::Public,
            ),
            mk_ev(
                "boot.bootloader.kind",
                json!("unknown"),
                RedactionLevel::Public,
            ),
            mk_ev(
                "boot.kernels.installed",
                json!([{"version": "6.8.0", "has_initramfs": true, "is_running": true}]),
                RedactionLevel::LocalOnly,
            ),
        ];
        let map: HashMap<&str, &Evidence> =
            samples.iter().map(|ev| (ev.key.as_str(), ev)).collect();

        let dto = build_boot_kernel(None, &map);
        assert_eq!(dto.firmware_mode.display_text(), "Legacy BIOS");
        assert_eq!(dto.secure_boot.display_text(), "Unavailable");
        assert!(
            dto.secure_boot
                .unavailable_reason()
                .is_some_and(|r| r.contains("Permission denied"))
        );
        assert_eq!(dto.dkms_status.display_text(), "Unavailable");
        assert!(
            dto.dkms_status
                .unavailable_reason()
                .is_some_and(|r| r.contains("not installed"))
        );
        assert_eq!(dto.module_status.display_text(), "Unavailable");
        assert_eq!(dto.boot_entries.display_text(), "Unavailable");
        assert!(dto.installed_kernels.is_empty());
        assert_eq!(dto.recovery_guides.len(), 7);
        assert!(dto.downgrade_safety_note.contains("unavailable"));
    }

    #[test]
    fn map_boot_entries_distinguishes_permission_denied_for_known_bootloader() {
        use ld_domain::{EvidenceId, ScanId};
        use serde_json::json;

        let scan_id = ScanId::new();
        let now = UnixMillis(1_760_000_000_000);
        let mk_ev = |key: &str, value: serde_json::Value| Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "system.boot_kernel".to_owned(),
            key: key.to_owned(),
            value,
            unit: None,
            observed_at: now,
            source: EvidenceSource::Sysfs,
            redaction: RedactionLevel::Public,
        };

        let denied_samples = [
            mk_ev("boot.bootloader.kind", json!("grub")),
            mk_ev("boot.bootloader.status", json!("permission_denied")),
        ];
        let denied_map: HashMap<&str, &Evidence> = denied_samples
            .iter()
            .map(|ev| (ev.key.as_str(), ev))
            .collect();
        assert_eq!(
            map_boot_entries(&denied_map).display_text(),
            "GRUB (permission denied)"
        );

        let unavailable_samples = [
            mk_ev("boot.bootloader.kind", json!("grub")),
            mk_ev("boot.bootloader.status", json!("unavailable")),
        ];
        let unavailable_map: HashMap<&str, &Evidence> = unavailable_samples
            .iter()
            .map(|ev| (ev.key.as_str(), ev))
            .collect();
        assert_eq!(
            map_boot_entries(&unavailable_map).display_text(),
            "GRUB (entry count unavailable)"
        );
    }

    #[test]
    fn build_downgrade_safety_note_joins_all_blocked_reasons() {
        use ld_domain::PackageManagerKind;

        let os_info = OsInfo {
            id: "ubuntu".to_owned(),
            name: "Ubuntu".to_owned(),
            pretty_name: Some("Ubuntu 24.04".to_owned()),
            version_id: Some("24.04".to_owned()),
            kernel_release: "6.8.0-45-generic".to_owned(),
            architecture: "x86_64".to_owned(),
            init_system: InitSystem::Systemd,
            package_managers: vec![PackageManagerKind::Apt],
        };
        let installed = [InstalledKernelVm {
            version: "6.8.0-45-generic".to_owned(),
            has_initramfs: true,
            is_running: true,
        }];
        let map = HashMap::new();
        let note = build_downgrade_safety_note(Some(&os_info), &map, &installed);
        assert!(
            note.contains("At least 2 viable kernels"),
            "expected fallback blocker in note: {note}"
        );
        assert!(
            note.contains("verified /boot and bootloader configuration backup"),
            "expected backup blocker in note: {note}"
        );
        assert!(note.contains("Automatic execution is disabled."));
    }

    #[test]
    fn correlation_report_to_dto_redacts_secrets_home_paths_and_ips() {
        use ld_diagnostics::{CorrelationChain, CorrelationStep};
        use ld_domain::{Confidence, EvidenceId, FindingId};

        let finding_id = FindingId::new();
        let evidence_id = EvidenceId::new();
        let report = CorrelationReport {
            offline_only: true,
            engine_mode: "deterministic_rules_v1".to_owned(),
            causation_disclaimer: "Contact /home/alice/notes at 192.0.2.42 token=supersecret123"
                .to_owned(),
            chains: vec![CorrelationChain {
                id: "corr.test.redaction".to_owned(),
                title: "Chain for /home/alice/project".to_owned(),
                summary: "Host 198.51.100.7 failed auth".to_owned(),
                root_hypothesis: "api_key=abc123def caused failure on 2001:db8::1".to_owned(),
                severity: Severity::High,
                confidence: Confidence::Medium,
                uncertainty_label: "Uncertain at /home/alice/.config".to_owned(),
                steps: vec![CorrelationStep {
                    order: 1,
                    role: CorrelationRole::PrimaryTrigger,
                    finding_id: Some(finding_id),
                    rule_id: Some("boot.kernel.health".to_owned()),
                    evidence_key: Some("secret_key=/home/alice/file".to_owned()),
                    label: "Step /home/alice/app 203.0.113.9".to_owned(),
                    rationale: "Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig seen at 192.0.2.8"
                        .to_owned(),
                }],
                supporting_finding_ids: vec![finding_id],
                supporting_evidence_ids: vec![evidence_id],
                alternative_explanations: vec!["Password=hunter2 on /home/bob/work".to_owned()],
                limitations: vec!["Log missing for 192.0.2.99 secret=topsecret".to_owned()],
            }],
            uncorrelated_finding_ids: Vec::new(),
        };

        let dto = correlation_report_to_dto(&report);
        assert!(dto.offline_only);
        assert_eq!(dto.engine_mode, "deterministic_rules_v1");
        assert!(!dto.causation_disclaimer.contains("/home/alice"));
        assert!(!dto.causation_disclaimer.contains("192.0.2.42"));
        assert!(!dto.causation_disclaimer.contains("supersecret123"));

        let chain = &dto.chains[0];
        assert_eq!(chain.severity_label, "High");
        assert_eq!(chain.severity_icon, "alert-octagon");
        assert_eq!(chain.confidence_label, "Medium");
        assert!(!chain.title.contains("/home/alice"));
        assert!(!chain.summary.contains("198.51.100.7"));
        assert!(!chain.root_hypothesis.contains("abc123def"));
        assert!(!chain.root_hypothesis.contains("2001:db8::1"));
        assert_eq!(chain.uncertainty_label, "Uncertain at [HOME_PATH]/.config");
        assert!(!chain.alternative_explanations[0].contains("hunter2"));
        assert!(!chain.alternative_explanations[0].contains("/home/bob"));
        assert!(!chain.limitations[0].contains("192.0.2.99"));
        assert!(!chain.limitations[0].contains("topsecret"));
        assert_eq!(chain.supporting_finding_ids, vec![finding_id.to_string()]);
        assert_eq!(chain.supporting_evidence_ids, vec![evidence_id.to_string()]);

        let step = &chain.steps[0];
        assert_eq!(step.role, CorrelationRoleVm::PrimaryTrigger);
        assert_eq!(step.role_label, "Primary trigger hypothesis");
        assert_eq!(
            step.finding_id.as_deref(),
            Some(finding_id.to_string().as_str())
        );
        assert!(
            !step
                .evidence_key
                .as_deref()
                .unwrap_or_default()
                .contains("/home/alice")
        );
        assert!(!step.label.contains("/home/alice"));
        assert!(!step.label.contains("203.0.113.9"));
        assert!(!step.rationale.contains("eyJhbGciOiJIUzI1NiJ9"));
        assert!(!step.rationale.contains("192.0.2.8"));
    }

    #[test]
    fn build_snapshot_populates_correlations_for_empty_and_chained_inputs() {
        use ld_domain::{Confidence, EvidenceId, FindingId, FindingStatus, ScanId};
        use serde_json::json;

        let empty_input = SnapshotInput {
            os_info: None,
            devices: Vec::new(),
            scans: Vec::new(),
            latest_evidence: Vec::new(),
            latest_findings: Vec::new(),
            transactions: Vec::new(),
            notifications: Vec::new(),
            config: AppConfig::default(),
            report_preview: None,
            running_as_root: false,
        };
        let empty_snapshot = build_snapshot(&empty_input);
        assert!(empty_snapshot.correlations.offline_only);
        assert_eq!(
            empty_snapshot.correlations.engine_mode,
            ld_diagnostics::CORRELATION_ENGINE_MODE
        );
        assert!(!empty_snapshot.correlations.causation_disclaimer.is_empty());
        assert!(empty_snapshot.correlations.chains.is_empty());
        assert!(
            empty_snapshot
                .correlations
                .uncorrelated_finding_ids
                .is_empty()
        );

        let scan_id = ScanId::new();
        let now = UnixMillis(1_760_000_000_000);
        let oom_ev = Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "system.cpu_memory".to_owned(),
            key: "memory.oom_killer_events".to_owned(),
            value: json!(2),
            unit: None,
            observed_at: now,
            source: EvidenceSource::Journal,
            redaction: RedactionLevel::Public,
        };
        let low_mem_finding = Finding {
            id: FindingId::new(),
            scan_id,
            rule_id: "system.memory.low_available".to_owned(),
            rule_version: "1.0.0".to_owned(),
            title: "Low available memory".to_owned(),
            summary: "Memory pressure detected".to_owned(),
            explanation: "Available RAM dropped below threshold.".to_owned(),
            severity: Severity::High,
            confidence: Confidence::High,
            result: ResultStatus::Detected,
            status: FindingStatus::Open,
            evidence_ids: vec![oom_ev.id],
            remediation_ids: Vec::new(),
            limitations: Vec::new(),
            deduplication_key: "low_mem".to_owned(),
            detected_at: now,
            updated_at: now,
        };
        let no_swap_finding = Finding {
            id: FindingId::new(),
            scan_id,
            rule_id: "system.memory.no_swap_configured".to_owned(),
            rule_version: "1.0.0".to_owned(),
            title: "No swap configured".to_owned(),
            summary: "Swap space is zero".to_owned(),
            explanation: "No swap reduces headroom.".to_owned(),
            severity: Severity::Medium,
            confidence: Confidence::High,
            result: ResultStatus::Detected,
            status: FindingStatus::Open,
            evidence_ids: Vec::new(),
            remediation_ids: Vec::new(),
            limitations: Vec::new(),
            deduplication_key: "no_swap".to_owned(),
            detected_at: now,
            updated_at: now,
        };
        let chained_input = SnapshotInput {
            latest_evidence: vec![oom_ev],
            latest_findings: vec![low_mem_finding, no_swap_finding],
            ..empty_input
        };
        let chained_snapshot = build_snapshot(&chained_input);
        assert_eq!(chained_snapshot.correlations.chains.len(), 1);
        assert_eq!(
            chained_snapshot.correlations.chains[0].id,
            "corr.memory.pressure_oom_services"
        );
        assert!(
            chained_snapshot
                .correlations
                .uncorrelated_finding_ids
                .is_empty()
        );
        assert_snapshot_recommendations(&empty_snapshot, &chained_snapshot);
    }

    fn assert_snapshot_recommendations(
        empty_snapshot: &AppSnapshotDto,
        chained_snapshot: &AppSnapshotDto,
    ) {
        assert!(empty_snapshot.recommendations.offline_only);
        assert_eq!(
            empty_snapshot.recommendations.engine_mode,
            "deterministic_evidence_links_v1"
        );
        assert!(
            empty_snapshot
                .recommendations
                .chain_recommendations
                .is_empty()
        );
        assert!(
            empty_snapshot
                .recommendations
                .finding_recommendations
                .is_empty()
        );
        assert_eq!(empty_snapshot.recommendations.catalog_articles_total, 15);
        assert_eq!(empty_snapshot.recommendations.catalog_guides_total, 7);
        assert_eq!(empty_snapshot.recommendations.catalog_playbooks_total, 3);

        assert_eq!(
            chained_snapshot.recommendations.chain_recommendations.len(),
            1
        );
        assert_eq!(
            chained_snapshot.recommendations.chain_recommendations[0].target_id,
            "corr.memory.pressure_oom_services"
        );
        assert_eq!(
            chained_snapshot
                .recommendations
                .finding_recommendations
                .len(),
            2
        );
    }

    #[test]
    fn repair_availability_copy_does_not_mention_task_7() {
        use ld_domain::{FindingId, RepairStepPreview};

        let plan = RepairPlan {
            id: RepairPlanId::new(),
            playbook_id: "audio.restart_pipewire_user_service".to_owned(),
            playbook_version: "1.0.0".to_owned(),
            title: "Restart PipeWire".to_owned(),
            description: "Restarts the user audio service.".to_owned(),
            finding_ids: vec![FindingId::new()],
            risk: RepairRisk::Low,
            steps: vec![RepairStepPreview {
                id: RepairStepId::new(),
                operation_id: "systemd.user_service.restart".to_owned(),
                title: "Restart PipeWire".to_owned(),
                description: "Restarts the PipeWire user unit.".to_owned(),
                risk: RepairRisk::Low,
                reversible: true,
            }],
            requires_reboot: false,
            estimated_duration_seconds: Some(15),
        };

        assert!(!FINDING_REPAIR_GUIDANCE.contains("Task 7"));
        let review = plan_to_review_dto(&plan);
        assert!(!review.execution_availability.contains("Task 7"));
        assert!(!review.can_execute);
        assert_eq!(review.execution_mode_label, "Blocked");

        let (progress, history) = build_repair_screens(&[]);
        assert!(!progress.backend_status.contains("Task 7"));
        assert!(!history.notice.contains("Task 7"));
    }

    #[test]
    fn progress_event_to_screen_dto_computes_determinate_progress_and_honest_outcome() {
        use ld_repair::{RepairProgressEvent, RepairProgressStepSnapshot};

        let now = UnixMillis(1_760_000_000_000);
        let step_one_id = RepairStepId::new();
        let step_two_id = RepairStepId::new();
        let running_event = RepairProgressEvent {
            transaction_id: RepairTransactionId::new(),
            plan_id: RepairPlanId::new(),
            playbook_id: "audio.restart_pipewire_user_service".to_owned(),
            playbook_version: "1.0.0".to_owned(),
            risk_level: RepairRisk::Low,
            state: RepairTransactionState::Executing,
            created_at: now,
            updated_at: now,
            audit_correlation_id: "corr-run".to_owned(),
            steps: vec![
                RepairProgressStepSnapshot {
                    step_id: step_one_id,
                    ordinal: 0,
                    operation_id: "systemd.user_service.restart".to_owned(),
                    state: RepairStepState::Succeeded,
                    output_summary: Some("restarted".to_owned()),
                    verification_passed: Some(true),
                    rollback_supported: true,
                    backup_id: None,
                },
                RepairProgressStepSnapshot {
                    step_id: step_two_id,
                    ordinal: 1,
                    operation_id: "systemd.user_service.verify".to_owned(),
                    state: RepairStepState::Executing,
                    output_summary: None,
                    verification_passed: None,
                    rollback_supported: false,
                    backup_id: None,
                },
            ],
            can_cancel: true,
        };

        let screen = progress_event_to_screen_dto(&running_event);
        assert_eq!(screen.banner_status, "loading");
        assert!(screen.can_cancel);
        assert!(matches!(
            screen.progress,
            ProgressState::Determinate {
                completed: 1,
                total: 2,
                percent: 50,
                ..
            }
        ));
        let tx = screen
            .active_transaction
            .expect("active transaction should be present");
        assert_eq!(tx.steps.len(), 2);
        assert_eq!(tx.steps[0].state_label, "Completed");
        assert_eq!(tx.steps[1].state_label, "Executing");

        let unverified_event = RepairProgressEvent {
            state: RepairTransactionState::Succeeded,
            can_cancel: false,
            steps: vec![
                RepairProgressStepSnapshot {
                    state: RepairStepState::Succeeded,
                    verification_passed: Some(true),
                    ..running_event.steps[0].clone()
                },
                RepairProgressStepSnapshot {
                    state: RepairStepState::Succeeded,
                    verification_passed: Some(false),
                    ..running_event.steps[1].clone()
                },
            ],
            ..running_event
        };
        let unverified_screen = progress_event_to_screen_dto(&unverified_event);
        assert_eq!(unverified_screen.banner_status, "failure");
        assert!(!unverified_screen.can_cancel);
        assert!(matches!(
            unverified_screen.progress,
            ProgressState::Determinate {
                completed: 2,
                total: 2,
                percent: 100,
                ..
            }
        ));
        let unverified_tx = unverified_screen
            .active_transaction
            .expect("terminal transaction should be present");
        assert_ne!(unverified_tx.outcome_label, "Repaired and verified");
        assert_eq!(
            unverified_tx.outcome_label,
            "Repair attempted, not verified"
        );
    }

    #[test]
    fn playbook_to_review_dto_maps_metadata_steps_and_confirmation_phrase() {
        use ld_domain::ReviewStatus;
        use ld_playbooks::{BackupRequirement, PlaybookPlatforms, PlaybookStep};

        let playbook = Playbook {
            id: "storage.offline_check".to_owned(),
            version: "1.2.0".to_owned(),
            title: "Offline storage check".to_owned(),
            description: "Checks filesystem metadata.".to_owned(),
            platforms: PlaybookPlatforms {
                distro_ids: vec!["ubuntu".to_owned()],
                architectures: vec!["x86_64".to_owned()],
                init_systems: vec![InitSystem::Systemd],
                min_kernel: None,
                max_kernel: None,
            },
            risk: RepairRisk::High,
            requires_reboot: true,
            review_status: ReviewStatus::Verified,
            deprecation: None,
            evidence_requirements: Vec::new(),
            operations: vec![PlaybookStep {
                id: "step-1".to_owned(),
                operation_id: "storage.fsck.preview".to_owned(),
                arguments: serde_json::json!({}),
                timeout_seconds: 30,
                preconditions: Vec::new(),
                backup: BackupRequirement::None,
                verify: None,
                rollback: None,
            }],
            signature: None,
        };

        let dto = playbook_to_review_dto(&playbook, false, "Blocked", "High risk blocked");
        assert_eq!(dto.plan_id, "preview-storage.offline_check");
        assert_eq!(dto.playbook_id, "storage.offline_check");
        assert_eq!(dto.playbook_version, "1.2.0");
        assert!(!dto.can_execute);
        assert_eq!(dto.execution_mode_label, "Blocked");
        assert_eq!(dto.execution_availability, "High risk blocked");
        assert!(dto.requires_reboot);
        assert!(!dto.bulk_fix_all_allowed);
        assert_eq!(
            dto.required_confirmation_phrase.as_deref(),
            Some(ld_repair::REQUIRED_HIGH_RISK_PHRASE)
        );
        assert_eq!(dto.steps.len(), 1);
        assert_eq!(dto.steps[0].step_id, "step-1");
        assert_eq!(dto.steps[0].operation_id, "storage.fsck.preview");
        assert!(!dto.steps[0].reversible);
        assert_eq!(dto.steps[0].state_label, "Pending review");
    }

    #[test]
    fn repair_review_dto_defaults_can_execute_false_on_legacy_json() {
        let legacy = serde_json::json!({
            "plan_id": "plan-1",
            "playbook_id": "pb-1",
            "playbook_version": "1.0.0",
            "title": "Sample repair",
            "description": "Legacy DTO without execution fields.",
            "risk": {
                "label": "Low",
                "icon": "shield-check",
                "requires_separate_step": true,
                "requires_typed_confirmation": false
            },
            "steps": [],
            "requires_reboot": false,
            "required_confirmation_phrase": null,
            "bulk_fix_all_allowed": true,
            "backup_notice": "Backup notice",
            "execution_availability": "Unavailable"
        });
        let dto: RepairReviewDto =
            serde_json::from_value(legacy).expect("legacy JSON should deserialize");
        assert!(!dto.can_execute);
        assert!(dto.execution_mode_label.is_empty());
    }
}
