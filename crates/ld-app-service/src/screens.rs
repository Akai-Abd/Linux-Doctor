//! Screen DTO builders translating domain/storage records into presentation DTOs.

use crate::dto::{
    AppSnapshotDto, AudioScreenDto, BootKernelScreenDto, CpuMemoryScreenDto, DeviceSummaryDto,
    DiagnosticsScreenDto, EvidenceItemDto, FindingDetailDto, FindingListItemDto,
    GpuDisplayScreenDto, HardwareScreenDto, NetworkScreenDto, NotificationDto, OverviewDto,
    PackagesScreenDto, RepairHistoryScreenDto, RepairProgressScreenDto, RepairReviewDto,
    RepairStepDisplayDto, RepairTransactionDto, ReportPreviewDto, ReportsScreenDto,
    ScanHistoryItemDto, SettingsScreenDto, StorageScreenDto,
};
use crate::labels::{
    MetricDisplay, RiskDisplay, SamplingMode, UNAVAILABLE_LABEL, confidence_label,
    finding_status_label, repair_outcome_label, required_confirmation_phrase, result_status_label,
    risk_display, severity_display, step_state_label,
};
use crate::state::ProgressState;
use ld_config::{AppConfig, redact_text};
use ld_domain::{
    Device, DiagnosticCategory, Evidence, EvidenceSource, Finding, InitSystem, OsInfo,
    PackageManagerKind, RedactionLevel, RepairPlan, ResultStatus, ScanStatus, ScanSummary,
    Severity,
};
use ld_reporting::ReportPreview;
use ld_storage::{NotificationRecord, RepairTransactionSummaryRecord};
use std::collections::HashMap;

/// UI runtime disclosure explaining current Qt 6/QML build status (`ADR-006`).
pub const UI_RUNTIME_STATUS: &str = "Qt 6/QML component tree and view models are implemented, \
    but native Qt 6/QML linking, cxx-qt bridge pinning, and live Wayland/X11/high-DPI/AT-SPI \
    rendering are not yet compiled or visually verified on this host (qt6-base-dev and \
    qt6-declarative-dev headers absent).";

/// Repair backend disclosure explaining Task 7 / Polkit VM gate status.
pub const REPAIR_BACKEND_STATUS: &str = "Unavailable: privileged repair execution is not \
    connected in this build (requires Task 7 repair engine and Polkit VM gate verification).";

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
        repair_availability_note: REPAIR_BACKEND_STATUS.to_owned(),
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
        backup_notice: "Backups reduce risk before supported mutations but are not a universal rollback guarantee.".to_owned(),
        execution_availability: REPAIR_BACKEND_STATUS.to_owned(),
    }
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
        boot_kernel: build_boot_kernel(input.os_info.as_ref()),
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

fn build_boot_kernel(os_info: Option<&OsInfo>) -> BootKernelScreenDto {
    BootKernelScreenDto {
        kernel_release: os_info.map_or_else(
            || MetricDisplay::unavailable("Kernel release could not be read."),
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
        boot_entries: MetricDisplay::unavailable(
            "Bootloader entry enumeration is not yet collected.",
        ),
        module_status: MetricDisplay::unavailable(
            "Kernel module diagnostics are not yet collected.",
        ),
        safety_notice: "Bootloader writes are disabled without verified backups and explicit typed confirmation.".to_owned(),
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
    (
        RepairProgressScreenDto {
            active_transaction: active_tx,
            banner_status: banner_status.to_owned(),
            progress,
            can_cancel: false,
            backend_status: REPAIR_BACKEND_STATUS.to_owned(),
        },
        RepairHistoryScreenDto {
            transactions: tx_dtos,
            notice: "Read-only audit history. Live privileged repairs are unavailable until Task 7 and Polkit VM gates complete.".to_owned(),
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
}
