//! Integration & contract tests for Task 8 (`TDD-009`, `TDD-010`, `TDD-013`, Appendix B).
//!
//! Runs against `ld-app-service` only (verifying the strict `TDD §6.4` facade boundary).

use async_trait::async_trait;
use ed25519_dalek::{Signer, SigningKey};
use ld_agent_client::AgentClient;
use ld_agent_protocol::{
    AgentInfoResponse, AuditPage, AuthorizePlanRequest, AuthorizePlanResponse,
    CheckOperationRequest, CheckOperationResponse, ExecuteOperationRequest,
    ExecuteOperationResponse, RollbackOperationRequest,
};
use ld_app_service::{
    AppService, ApprovalGateResult, AsyncActionState, CancellationHandle, CorrelationReportVm,
    KnowledgeSourceKind, MetricDisplay, ProgressState, REQUIRED_HIGH_RISK_PHRASE,
    RecommendationCompatibility, RecommendationsReportVm, RepairApprovalDto, SamplingMode,
    ScanProfile, ScreenId, TrustedKeyDto, evaluate_repair_approval, is_running_as_root_from_status,
    repair_outcome_label, required_confirmation_phrase, result_status_label, risk_display,
    severity_display, transaction_outcome_label,
};
use ld_domain::{
    AppError, Confidence, DiagnosticCategory, ErrorCode, Finding, FindingId, FindingStatus,
    InitSystem, RepairPlan, RepairPlanId, RepairRisk, RepairStepId, RepairStepPreview,
    RepairStepResult, RepairStepState, RepairTransaction, RepairTransactionId,
    RepairTransactionState, ResultStatus, ReviewStatus, ScanId, ScanRequest, ScanScope, Severity,
    UnixMillis,
};
use ld_knowledge::{KnowledgeCacheEntry, KnowledgeCacheStore, offline_articles};
use ld_playbooks::{
    BackupRequirement, Playbook, PlaybookPlatforms, PlaybookSignature, PlaybookStep,
    canonical_playbook_payload,
};
use ld_storage::{ScanRepository, SqliteStorage};
use serde_json::{Value, json};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicU64, Ordering},
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

struct FixtureRoot(PathBuf);

impl FixtureRoot {
    fn new(label: &str) -> Self {
        let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("ld-gui-slice-{label}-{}-{seq}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let target = self.0.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(target, content).unwrap();
    }

    fn write_bytes(&self, rel: &str, content: &[u8]) {
        let target = self.0.join(rel);
        if let Some(parent) = target.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(target, content).unwrap();
    }
}

impl Drop for FixtureRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_plan(risk: RepairRisk, playbook_id: &str) -> RepairPlan {
    RepairPlan {
        id: RepairPlanId::new(),
        playbook_id: playbook_id.to_owned(),
        playbook_version: "1.0.0".to_owned(),
        finding_ids: vec![FindingId::new()],
        title: "Sample repair plan".to_owned(),
        description: "Test repair plan description.".to_owned(),
        risk,
        steps: vec![RepairStepPreview {
            id: RepairStepId::new(),
            title: "Apply config change".to_owned(),
            description: "Updates an allowlisted configuration.".to_owned(),
            operation_id: "file.restore_config_backup".to_owned(),
            risk,
            reversible: true,
        }],
        requires_reboot: false,
        estimated_duration_seconds: Some(15),
    }
}

fn sample_tx(
    state: RepairTransactionState,
    verification_passed: Option<bool>,
) -> RepairTransaction {
    RepairTransaction {
        id: RepairTransactionId::new(),
        plan_id: RepairPlanId::new(),
        state,
        created_at: UnixMillis(1_760_000_000_000),
        updated_at: UnixMillis(1_760_000_005_000),
        steps: vec![RepairStepResult {
            step_id: RepairStepId::new(),
            state: RepairStepState::Succeeded,
            started_at: Some(UnixMillis(1_760_000_000_000)),
            completed_at: Some(UnixMillis(1_760_000_005_000)),
            output_summary: Some("Step completed.".to_owned()),
            error_code: None,
            verification_passed,
            backup_id: None,
        }],
        audit_correlation_id: "corr-test-001".to_owned(),
    }
}

#[test]
fn unavailable_metric_displays_unavailable_with_reason_never_zero() {
    let missing = MetricDisplay::unavailable("Sensor interface is not exposed by this hardware.");
    assert_eq!(missing.display_text(), "Unavailable");
    assert_ne!(missing.display_text(), "0");
    assert!(missing.unavailable_reason().is_some_and(|r| !r.is_empty()));

    let avail = MetricDisplay::available("16", Some("GiB"), SamplingMode::Instantaneous);
    assert_eq!(avail.display_text(), "16");
    assert_eq!(avail.unavailable_reason(), None);
}

#[test]
fn progress_state_is_indeterminate_when_total_unknown_or_zero() {
    let unknown = ProgressState::from_counts(2, None, "Scanning hardware...");
    assert!(unknown.is_indeterminate());
    assert_eq!(unknown.percent(), None);

    let zero_total = ProgressState::from_counts(0, Some(0), "Preparing...");
    assert!(zero_total.is_indeterminate());
    assert_eq!(zero_total.percent(), None);

    let known = ProgressState::from_counts(1, Some(4), "Running collectors...");
    assert!(!known.is_indeterminate());
    assert_eq!(known.percent(), Some(25));

    let clamped = ProgressState::from_counts(10, Some(4), "Finishing...");
    assert_eq!(clamped.percent(), Some(100));
}

#[test]
fn repair_honesty_labels_never_claim_verified_without_passing_verification() {
    assert_eq!(result_status_label(ResultStatus::Detected), "Detected");
    assert_eq!(result_status_label(ResultStatus::Suspected), "Suspected");
    assert_eq!(
        result_status_label(ResultStatus::NotDetected),
        "Not detected"
    );
    assert_eq!(result_status_label(ResultStatus::Unknown), "Unknown");
    assert_eq!(result_status_label(ResultStatus::Skipped), "Skipped");

    assert_eq!(
        repair_outcome_label(RepairTransactionState::Succeeded, true),
        "Repaired and verified"
    );
    assert_eq!(
        repair_outcome_label(RepairTransactionState::Succeeded, false),
        "Repair attempted, not verified"
    );
    assert_eq!(
        repair_outcome_label(RepairTransactionState::PartiallySucceeded, true),
        "Repair attempted, not verified"
    );
    for failed_state in [
        RepairTransactionState::Failed,
        RepairTransactionState::RolledBack,
        RepairTransactionState::RollbackFailed,
        RepairTransactionState::NeedsManualIntervention,
        RepairTransactionState::NeedsRecovery,
    ] {
        assert_eq!(
            repair_outcome_label(failed_state, false),
            "Repair failed / rolled back"
        );
    }

    assert_eq!(
        transaction_outcome_label(&sample_tx(RepairTransactionState::Succeeded, Some(true))),
        "Repaired and verified"
    );
    assert_eq!(
        transaction_outcome_label(&sample_tx(RepairTransactionState::Succeeded, None)),
        "Repair attempted, not verified"
    );
    assert_eq!(
        transaction_outcome_label(&sample_tx(RepairTransactionState::Succeeded, Some(false))),
        "Repair attempted, not verified"
    );
    let mut empty_steps_tx = sample_tx(RepairTransactionState::Succeeded, Some(true));
    empty_steps_tx.steps.clear();
    assert_eq!(
        transaction_outcome_label(&empty_steps_tx),
        "Repair attempted, not verified"
    );
}

#[test]
fn risk_and_severity_always_include_text_and_icon_not_color_alone() {
    for risk in [
        RepairRisk::Informational,
        RepairRisk::Low,
        RepairRisk::Medium,
        RepairRisk::High,
        RepairRisk::Critical,
    ] {
        let meta = risk_display(risk);
        assert!(!meta.label.is_empty());
        assert!(!meta.icon.is_empty());
    }
    for sev in [
        Severity::Info,
        Severity::Low,
        Severity::Medium,
        Severity::High,
        Severity::Critical,
    ] {
        let meta = severity_display(sev);
        assert!(!meta.label.is_empty());
        assert!(!meta.icon.is_empty());
    }
}

#[test]
fn high_and_critical_repairs_require_separate_step_typed_phrase_and_block_bulk_fix() {
    let critical = sample_plan(RepairRisk::Critical, "boot.rebuild_grub");
    let phrase = required_confirmation_phrase(critical.risk, &critical.playbook_id)
        .expect("critical plan must require confirmation phrase");
    assert_eq!(phrase, REQUIRED_HIGH_RISK_PHRASE);

    assert!(matches!(
        evaluate_repair_approval(&critical, true, Some(&phrase), true),
        ApprovalGateResult::Blocked { .. }
    ));
    assert!(matches!(
        evaluate_repair_approval(&critical, false, Some(&phrase), false),
        ApprovalGateResult::Blocked { .. }
    ));
    assert!(matches!(
        evaluate_repair_approval(&critical, true, Some("wrong phrase"), false),
        ApprovalGateResult::Blocked { .. }
    ));
    assert_eq!(
        evaluate_repair_approval(&critical, true, Some(&phrase), false),
        ApprovalGateResult::Allowed
    );

    let high = sample_plan(RepairRisk::High, "storage.offline_check");
    let high_phrase = required_confirmation_phrase(high.risk, &high.playbook_id)
        .expect("high plan must require confirmation phrase");
    assert_eq!(high_phrase, REQUIRED_HIGH_RISK_PHRASE);
    assert!(matches!(
        evaluate_repair_approval(&high, true, None, false),
        ApprovalGateResult::Blocked { .. }
    ));
    assert_eq!(
        evaluate_repair_approval(&high, true, Some(&high_phrase), false),
        ApprovalGateResult::Allowed
    );
}

#[tokio::test]
async fn scan_cancellation_and_repair_unavailability_surface_honest_states() {
    let root = FixtureRoot::new("cancel");
    let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();

    let cancel = CancellationHandle::new();
    assert!(!cancel.is_cancelled());
    cancel.cancel();
    assert!(cancel.is_cancelled());

    let req = ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::System, DiagnosticCategory::CpuMemory],
            device_ids: Vec::new(),
        },
        requested_collectors: Vec::new(),
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
        allow_network_probes: false,
    };
    let state = service.run_readonly_scan(&req, Some(&cancel)).await;
    assert!(matches!(state, AsyncActionState::Cancelled { .. }));

    let low_plan = sample_plan(RepairRisk::Low, "audio.restart_pipewire_user_service");
    let repair_state = service.submit_repair_approval(&low_plan, true, None, false);
    match repair_state {
        AsyncActionState::Failure { error } => {
            assert_eq!(error.code, ErrorCode::CapabilityUnavailable);
            assert!(!error.message.contains("Repaired and verified"));
        }
        other => panic!("expected honest CapabilityUnavailable failure, got {other:?}"),
    }
}

#[tokio::test]
async fn appendix_b_vertical_slice_runs_non_root_and_populates_all_16_screens() {
    assert!(!is_running_as_root_from_status(
        "Name:\ttest\nUid:\t1000\t1000\t1000\t1000\n"
    ));
    assert!(is_running_as_root_from_status(
        "Name:\ttest\nUid:\t0\t0\t0\t0\n"
    ));

    let root = FixtureRoot::new("slice");
    root.write(
        "etc/os-release",
        "ID=customos\nNAME=\"CustomOS\"\nVERSION_ID=\"2026\"\nPRETTY_NAME=\"CustomOS 2026\"\n",
    );
    root.write("proc/sys/kernel/osrelease", "6.12.1-test\n");
    root.write(
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Test CPU X1\nprocessor\t: 1\n",
    );
    root.write(
        "proc/meminfo",
        "MemTotal:       1000000 kB\nMemAvailable:     50000 kB\nSwapTotal:            0 kB\n",
    );
    root.write("run/systemd/system/.keep", "");

    let db_path = root.0.join("state/linux-doctor.db");
    let service = AppService::open(&db_path, root.0.clone(), "x86_64").unwrap();

    let req = ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::System, DiagnosticCategory::CpuMemory],
            device_ids: Vec::new(),
        },
        requested_collectors: Vec::new(),
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
        allow_network_probes: false,
    };

    let scan_dto = match service.run_readonly_scan(&req, None).await {
        AsyncActionState::Success { data } => data,
        other => panic!("expected vertical-slice scan success, got {other:?}"),
    };

    assert!(
        scan_dto
            .findings
            .iter()
            .any(|f| f.rule_id == "system.os.unsupported_distribution"
                && f.status_label == "Detected")
    );
    assert!(
        scan_dto
            .findings
            .iter()
            .any(|f| f.rule_id == "system.memory.low_available" && f.severity_label == "High")
    );

    let snapshot = service.load_snapshot().await.unwrap();
    assert_eq!(ScreenId::ALL.len(), 16);
    assert!(snapshot.overview.system_name.contains("CustomOS"));
    assert!(snapshot.overview.findings_total >= 2);
    assert!(snapshot.selected_finding_detail.is_some());
    assert_eq!(snapshot.cpu_memory.cpu_model.display_text(), "Test CPU X1");
    assert_eq!(
        snapshot.cpu_memory.pressure_indicator.display_text(),
        "Unavailable"
    );
    assert_eq!(
        snapshot.audio.alsa_cards_count.display_text(),
        "Unavailable"
    );
    assert_eq!(
        snapshot.gpu_display.proprietary_telemetry.display_text(),
        "Unavailable"
    );
    assert!(!snapshot.diagnostics.available_categories.is_empty());
    assert!(!snapshot.hardware.freshness_note.is_empty());
    assert!(!snapshot.storage.safety_notice.is_empty());
    assert!(!snapshot.network.redaction_notice.is_empty());
    assert!(!snapshot.packages.preview_notice.is_empty());
    assert!(!snapshot.boot_kernel.safety_notice.is_empty());
    assert!(!snapshot.repair_progress.backend_status.is_empty());
    assert!(!snapshot.repair_history.notice.is_empty());
    assert!(!snapshot.reports.redaction_summary.is_empty());
    assert!(!snapshot.settings.ui_runtime_status.is_empty());
    assert!(!snapshot.settings.telemetry_enabled);
}

#[tokio::test]
async fn missing_and_malformed_fixture_files_yield_unknown_and_db_error_is_safe() {
    let root = FixtureRoot::new("malformed");
    root.write("etc/os-release", "INVALID_NO_EQUALS\nID=\n");
    root.write("proc/meminfo", "MemTotal: NOT_A_NUMBER kB\n");
    // Provide valid baseline system files so Phase 4's SystemFilesCollector does not emit
    // unrelated missing-file findings while etc/os-release and proc/meminfo stay malformed.
    root.write(
        "etc/fstab",
        "UUID=11111111-2222-3333-4444-555555555555 / ext4 defaults 0 1\n",
    );
    root.write("etc/hosts", "127.0.0.1 localhost\n");
    root.write("etc/resolv.conf", "nameserver 127.0.0.53\n");
    root.write("etc/nsswitch.conf", "hosts: files dns\n");
    root.write("etc/ld.so.conf", "/usr/local/lib\n");
    root.write("etc/machine-id", "0123456789abcdef0123456789abcdef\n");

    let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
    let req = ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::System, DiagnosticCategory::CpuMemory],
            device_ids: Vec::new(),
        },
        requested_collectors: Vec::new(),
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
        allow_network_probes: false,
    };

    let snapshot_before = service.load_snapshot().await.unwrap();
    assert_eq!(snapshot_before.overview.system_name, "Unavailable");

    let state = service.run_readonly_scan(&req, None).await;
    match state {
        AsyncActionState::Success { data } => {
            assert!(
                data.findings
                    .iter()
                    .all(|f| f.status_label == "Unknown" || f.status_label == "Skipped")
            );
            assert!(data.coverage.unknown_checks > 0);
        }
        AsyncActionState::Failure { error } => {
            assert!(!error.message.is_empty());
        }
        other => panic!("unexpected scan outcome for malformed fixture: {other:?}"),
    }

    // Pointing DB path at an existing directory must fail safely with no raw SQLite details.
    let err = AppService::open(&root.0, root.0.clone(), "x86_64").unwrap_err();
    assert_eq!(err.code, ErrorCode::DatabaseUnavailable);
    assert!(!err.message.to_ascii_lowercase().contains("sqlite_error"));
    assert!(!err.message.contains("/tmp/"));
}

#[tokio::test]
async fn report_preview_redacts_secrets_paths_and_excludes_sensitive_evidence() {
    let root = FixtureRoot::new("report");
    root.write(
        "etc/os-release",
        "ID=ubuntu\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\n",
    );
    root.write("proc/sys/kernel/osrelease", "6.8.0\n");
    root.write(
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: /home/alice token=secret123 CPU\n",
    );
    root.write(
        "proc/meminfo",
        "MemTotal:       8000000 kB\nMemAvailable:   4000000 kB\n",
    );

    let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
    let req = ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::System, DiagnosticCategory::CpuMemory],
            device_ids: Vec::new(),
        },
        requested_collectors: Vec::new(),
        timeout_ms: 5_000,
        include_sensitive_local_evidence: true,
        allow_network_probes: false,
    };

    let scan_dto = match service.run_readonly_scan(&req, None).await {
        AsyncActionState::Success { data } => data,
        other => panic!("expected scan success, got {other:?}"),
    };

    let preview = service
        .build_report_preview(Some(scan_dto.scan_id))
        .await
        .unwrap();
    let rendered = serde_json::to_string(&preview).unwrap();
    assert!(!rendered.contains("/home/alice"));
    assert!(!rendered.contains("secret123"));
    assert!(preview.redacted_home_paths >= 1);
    assert!(preview.redacted_secrets >= 1);
}

#[tokio::test]
async fn settings_reject_invalid_retention_and_persist_valid_updates() {
    let root = FixtureRoot::new("settings");
    let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();

    let err = service
        .save_setting("audit_retention_days", serde_json::json!(30))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    let unknown = service
        .save_setting("nonexistent_key", serde_json::json!(true))
        .await
        .unwrap_err();
    assert_eq!(unknown.code, ErrorCode::InvalidArgument);

    let overflow_audit = service
        .save_setting("audit_retention_days", serde_json::json!(5_000_000_000u64))
        .await
        .unwrap_err();
    assert_eq!(overflow_audit.code, ErrorCode::InvalidArgument);

    let overflow_raw = service
        .save_setting(
            "raw_evidence_retention_days",
            serde_json::json!(5_000_000_000u64),
        )
        .await
        .unwrap_err();
    assert_eq!(overflow_raw.code, ErrorCode::InvalidArgument);

    service
        .save_setting("audit_retention_days", serde_json::json!(240))
        .await
        .unwrap();
    service
        .save_setting("raw_evidence_retention_days", serde_json::json!(14))
        .await
        .unwrap();
    let overflow_after_valid = service
        .save_setting("audit_retention_days", serde_json::json!(5_000_000_000u64))
        .await
        .unwrap_err();
    assert_eq!(overflow_after_valid.code, ErrorCode::InvalidArgument);

    let snapshot = service.load_snapshot().await.unwrap();
    assert_eq!(snapshot.settings.audit_retention_days, 240);
    assert_eq!(snapshot.settings.raw_evidence_retention_days, 14);
    assert!(!snapshot.settings.telemetry_enabled);
}

#[test]
fn qml_tree_matches_tdd_6_2_and_6_3_with_accessibility_and_no_privileged_leaks() {
    let qml_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/desktop/qml");
    let required_files = [
        "Main.qml",
        "AppShell.qml",
        "components/HeaderBar.qml",
        "components/GlobalSearch.qml",
        "components/NotificationButton.qml",
        "components/SettingsButton.qml",
        "components/NavigationRail.qml",
        "components/RiskBadge.qml",
        "components/MetricCard.qml",
        "components/AsyncStateBanner.qml",
        "components/HealthSummary.qml",
        "components/FindingList.qml",
        "components/RecentActivity.qml",
        "components/CategoryGrid.qml",
        "components/ScanControls.qml",
        "components/ScanProgress.qml",
        "components/FindingHeader.qml",
        "components/EvidenceTable.qml",
        "components/ExplanationPanel.qml",
        "components/RepairOptionList.qml",
        "components/PlanSummary.qml",
        "components/RepairStepList.qml",
        "components/RiskDisclosure.qml",
        "components/ApprovalFooter.qml",
        "components/TransactionTimeline.qml",
        "components/VerificationSummary.qml",
        "pages/OverviewPage.qml",
        "pages/DiagnosticsPage.qml",
        "pages/FindingDetailPage.qml",
        "pages/HardwarePage.qml",
        "pages/CpuMemoryPage.qml",
        "pages/GpuDisplayPage.qml",
        "pages/AudioPage.qml",
        "pages/StoragePage.qml",
        "pages/NetworkPage.qml",
        "pages/PackagesPage.qml",
        "pages/BootKernelPage.qml",
        "pages/RepairReviewPage.qml",
        "pages/RepairProgressPage.qml",
        "pages/RepairHistoryPage.qml",
        "pages/ReportsPage.qml",
        "pages/SettingsPage.qml",
    ];

    for rel in required_files {
        let path = qml_root.join(rel);
        let content = fs::read_to_string(&path)
            .unwrap_or_else(|e| panic!("missing or unreadable QML file {}: {e}", path.display()));
        assert!(
            content.contains("Accessible.name"),
            "QML file {rel} must declare Accessible.name"
        );
        let lower = content.to_ascii_lowercase();
        for forbidden in [
            "rusqlite",
            "sqlite",
            "org.linuxdoctor.agent1",
            "zbus",
            "qprocess",
        ] {
            assert!(
                !lower.contains(forbidden),
                "QML file {rel} must not reference forbidden direct backend token '{forbidden}'"
            );
        }
    }
}

#[test]
fn qml_approval_gating_frame_layouts_and_signals_are_honest() {
    let qml_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/desktop/qml");

    // Finding #4: ApprovalFooter fails closed on empty requiredPhrase and resets on planId/requiredPhrase change.
    let approval_footer =
        fs::read_to_string(qml_root.join("components/ApprovalFooter.qml")).unwrap();
    assert!(approval_footer.contains("property bool requiresTypedConfirmation"));
    assert!(
        approval_footer
            .contains("requiredPhrase !== \"\" && typedPhrase.trim() === requiredPhrase")
    );
    assert!(approval_footer.contains("text: footer.typedPhrase"));
    assert!(approval_footer.contains("id: phraseField"));
    assert!(
        approval_footer
            .contains("phraseField.text = Qt.binding(function() { return footer.typedPhrase })")
    );
    assert!(approval_footer.contains("onPlanIdChanged: resetConfirmation()"));
    assert!(approval_footer.contains("onRequiredPhraseChanged: resetConfirmation()"));

    let review_page = fs::read_to_string(qml_root.join("pages/RepairReviewPage.qml")).unwrap();
    assert!(review_page.contains("requiresTypedConfirmation:"));
    assert!(review_page.contains("planId: page.viewModel.plan_id"));
    assert!(review_page.contains("label: \"Unavailable\""));
    assert!(!review_page.contains("label: \"Informational\""));
    assert!(
        review_page.contains("signal proceedToProgress(bool acknowledged, string typedPhrase)")
    );
    assert!(review_page.contains("page.proceedToProgress(acknowledged, typedPhrase)"));

    let risk_disclosure =
        fs::read_to_string(qml_root.join("components/RiskDisclosure.qml")).unwrap();
    assert!(risk_disclosure.contains("label: \"Unavailable\""));
    assert!(risk_disclosure.contains("qsTr(\"Unavailable\")"));
    assert!(!risk_disclosure.contains("Informational"));

    // Finding #5: Scan ALL .qml files under apps/desktop/qml/ so every Frame block uses contentItem:.
    let mut checked_frames = 0usize;
    let mut qml_files = Vec::new();
    collect_qml_files(&qml_root, &mut qml_files);
    assert!(
        !qml_files.is_empty(),
        "expected QML files under apps/desktop/qml/"
    );
    for path in qml_files {
        let content = fs::read_to_string(&path).unwrap();
        let rel = path.strip_prefix(&qml_root).unwrap_or(&path).display();
        for (idx, block) in extract_frame_blocks(&content).into_iter().enumerate() {
            checked_frames += 1;
            assert!(
                has_top_level_content_item(&block),
                "Frame #{idx} in {rel} must assign its child via top-level contentItem:"
            );
            assert!(
                !block.contains("anchors.fill: parent"),
                "Frame #{idx} in {rel} must not use anchors.fill: parent"
            );
        }
    }
    assert!(
        checked_frames >= 19,
        "expected at least 19 Frame blocks across apps/desktop/qml/, found {checked_frames}"
    );

    // Finding #6: Signals propagated and AsyncStateBanner status bound dynamically.
    let app_shell = fs::read_to_string(qml_root.join("AppShell.qml")).unwrap();
    assert!(app_shell.contains("signal findingSelected(string findingId)"));
    assert!(
        app_shell.contains("signal repairApprovalSubmitted(bool acknowledged, string typedPhrase)")
    );
    assert!(app_shell.contains("shell.findingSelected(findingId)"));
    assert!(app_shell.contains("shell.repairApprovalSubmitted(acknowledged, typedPhrase)"));

    let category_grid = fs::read_to_string(qml_root.join("components/CategoryGrid.qml")).unwrap();
    assert!(category_grid.contains("signal categoryToggled(string category, bool enabled)"));
    assert!(category_grid.contains("onToggled: grid.categoryToggled"));
    assert!(!category_grid.contains("checked: true"));

    let diagnostics_page = fs::read_to_string(qml_root.join("pages/DiagnosticsPage.qml")).unwrap();
    assert!(diagnostics_page.contains("onCategoryToggled:"));
    assert!(
        diagnostics_page
            .contains("onStartRequested: page.startScanClicked(page.selectedCategories)")
    );

    let progress_page = fs::read_to_string(qml_root.join("pages/RepairProgressPage.qml")).unwrap();
    assert!(!progress_page.contains("status: \"idle\""));
    assert!(progress_page.contains("status: page.derivedBannerStatus()"));
    assert!(progress_page.contains("tx.outcome_label === \"Repaired and verified\""));
    assert!(
        progress_page.contains("case \"partially_succeeded\":\n            return \"failure\"")
    );
}

#[test]
fn qml_feedback_wiring_non_eager_nav_and_mnemonic_escaping() {
    let qml_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../apps/desktop/qml");

    let main_qml = fs::read_to_string(qml_root.join("Main.qml")).unwrap();
    for needle in [
        "bridge.is_scanning",
        "bridge.status_message",
        "bridge.search_results_json",
        "bridge.report_preview_json",
        "bridge.approval_message",
        "onError_occurred",
        "onDismissErrorRequested",
        "onClearSearchResultsRequested",
    ] {
        assert!(main_qml.contains(needle), "Main.qml must bind '{needle}'");
    }

    let app_shell = fs::read_to_string(qml_root.join("AppShell.qml")).unwrap();
    assert!(
        !app_shell.contains("; shell.navigateRequested(\"finding_detail\")"),
        "AppShell.qml must not navigate eagerly to finding_detail"
    );
    assert!(
        !app_shell.contains("; shell.navigateRequested(\"repair_progress\")"),
        "AppShell.qml must not navigate eagerly to repair_progress"
    );
    for needle in [
        "property bool isScanning",
        "property string statusMessage",
        "property var searchResults",
        "property var reportPreview",
        "property string approvalMessage",
        "property string errorMessage",
        "signal dismissErrorRequested()",
        "signal clearSearchResultsRequested()",
        "Layout.leftMargin: 16",
        "Layout.rightMargin: 16",
        "Layout.topMargin: 12",
        "Layout.bottomMargin: 12",
    ] {
        assert!(
            app_shell.contains(needle),
            "AppShell.qml must contain '{needle}'"
        );
    }

    let nav_rail = fs::read_to_string(qml_root.join("components/NavigationRail.qml")).unwrap();
    assert!(
        nav_rail.contains(".replace(/&/g, \"&&\")"),
        "NavigationRail.qml must escape '&' mnemonics as '&&'"
    );

    let header_bar = fs::read_to_string(qml_root.join("components/HeaderBar.qml")).unwrap();
    assert!(
        header_bar.contains("Layout.preferredWidth: 320"),
        "HeaderBar.qml must widen GlobalSearch to 320px"
    );
    assert!(
        header_bar.contains("AppIcon"),
        "HeaderBar.qml must render AppIcon"
    );
    assert!(
        header_bar.contains("unreadCount: bar.unreadCount"),
        "HeaderBar.qml must forward unreadCount to NotificationButton"
    );

    let scan_controls = fs::read_to_string(qml_root.join("components/ScanControls.qml")).unwrap();
    assert!(scan_controls.contains("property bool isScanning: false"));
    assert!(scan_controls.contains("enabled: !controls.isScanning"));
    assert!(scan_controls.contains("property bool canStart: true"));

    let overview_page = fs::read_to_string(qml_root.join("pages/OverviewPage.qml")).unwrap();
    assert!(overview_page.contains("property bool isScanning: false"));
    assert!(overview_page.contains("enabled: !page.isScanning"));

    let diagnostics_page = fs::read_to_string(qml_root.join("pages/DiagnosticsPage.qml")).unwrap();
    assert!(diagnostics_page.contains("property bool isScanning: false"));
    assert!(diagnostics_page.contains("readonly property bool scanActive:"));
    assert!(
        diagnostics_page
            .contains("canStart: !page.categoriesInitialized || page.hasSelectedCategory")
    );
    assert!(
        !diagnostics_page.contains("page.selectedCategories ="),
        "DiagnosticsPage should avoid overwriting the selectedCategories QML binding"
    );

    let reports_page = fs::read_to_string(qml_root.join("pages/ReportsPage.qml")).unwrap();
    assert!(reports_page.contains("property var reportPreview"));
    assert!(reports_page.contains("JSON.stringify(page.reportPreview, null, 2)"));

    let repair_review_page =
        fs::read_to_string(qml_root.join("pages/RepairReviewPage.qml")).unwrap();
    assert!(repair_review_page.contains("property string approvalMessage"));
    assert!(repair_review_page.contains("visible: page.approvalMessage !== \"\""));
}

fn collect_qml_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap()
        .map(|res| res.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_qml_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("qml") {
            out.push(path);
        }
    }
}

fn extract_frame_blocks(source: &str) -> Vec<String> {
    let mut blocks = Vec::new();
    let mut offset = 0;
    while let Some(rel_idx) = source[offset..].find("Frame {") {
        let start = offset + rel_idx;
        let is_word_start = source[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !c.is_ascii_alphanumeric() && c != '_');
        offset = start + "Frame {".len();
        if !is_word_start {
            continue;
        }
        let mut depth = 1usize;
        let mut end = offset;
        for (i, ch) in source[offset..].char_indices() {
            match ch {
                '{' => depth += 1,
                '}' => {
                    depth -= 1;
                    if depth == 0 {
                        end = offset + i + 1;
                        break;
                    }
                }
                _ => {}
            }
        }
        assert_eq!(depth, 0, "unterminated Frame block in QML file");
        blocks.push(source[start..end].to_owned());
    }
    blocks
}

fn has_top_level_content_item(frame_block: &str) -> bool {
    let inner_start = frame_block.find('{').unwrap() + 1;
    let inner_end = frame_block.rfind('}').unwrap();
    let inner = &frame_block[inner_start..inner_end];
    let mut depth = 0usize;
    let mut found_content_item = false;
    for raw_line in inner.lines() {
        let line = raw_line.trim();
        if depth == 0 {
            if line.starts_with("contentItem:") {
                found_content_item = true;
            }
            assert!(
                !line.starts_with("ColumnLayout {")
                    && !line.starts_with("RowLayout {")
                    && !line.starts_with("GridLayout {")
                    && !line.starts_with("Label {"),
                "bare layout/label child found directly inside Frame (expected contentItem:): {line}"
            );
            assert!(
                !line.starts_with("anchors.fill:"),
                "anchors.fill found directly inside Frame: {line}"
            );
        }
        for ch in line.chars() {
            match ch {
                '{' => depth += 1,
                '}' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
    }
    found_content_item
}

fn lower_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn test_ed25519_keypair(seed_byte: u8) -> (SigningKey, TrustedKeyDto) {
    let signing_key = SigningKey::from_bytes(&[seed_byte; 32]);
    let verifying_key = signing_key.verifying_key();
    let dto = TrustedKeyDto {
        key_id: format!("test-ed25519-{seed_byte}"),
        algorithm: "ed25519".to_owned(),
        public_key_hex: lower_hex(verifying_key.as_bytes()),
        revoked: false,
        expires_at: UnixMillis(4_102_444_800_000), // 2100-01-01T00:00:00Z
    };
    (signing_key, dto)
}

fn ubuntu_fixture(label: &str) -> FixtureRoot {
    let root = FixtureRoot::new(label);
    root.write(
        "etc/os-release",
        "ID=ubuntu\nNAME=\"Ubuntu\"\nVERSION_ID=\"24.04\"\nPRETTY_NAME=\"Ubuntu 24.04 LTS\"\n",
    );
    root.write("proc/sys/kernel/osrelease", "6.8.0-generic\n");
    root.write("run/systemd/system/.keep", "");
    root
}

fn build_signed_playbook_yaml(
    id: &str,
    risk: RepairRisk,
    steps: Vec<PlaybookStep>,
    signing_key: &SigningKey,
    key_id: &str,
) -> String {
    let mut pb = Playbook {
        id: id.to_owned(),
        version: "1.0.0".to_owned(),
        title: format!("Test playbook {id}"),
        description: "Integration test playbook for ld-app-service.".to_owned(),
        platforms: PlaybookPlatforms {
            distro_ids: vec!["ubuntu".to_owned()],
            architectures: vec!["x86_64".to_owned()],
            init_systems: vec![InitSystem::Systemd],
            min_kernel: None,
            max_kernel: None,
        },
        risk,
        requires_reboot: false,
        review_status: ReviewStatus::Verified,
        deprecation: None,
        evidence_requirements: Vec::new(),
        operations: steps,
        signature: None,
    };
    let payload = canonical_playbook_payload(&pb).expect("canonical payload");
    let sig = signing_key.sign(&payload);
    pb.signature = Some(PlaybookSignature {
        key_id: key_id.to_owned(),
        algorithm: "ed25519".to_owned(),
        signature_hex: lower_hex(&sig.to_bytes()),
        signed_at: UnixMillis(1_760_000_000_000),
    });
    serde_yaml_ng::to_string(&pb).expect("serialize playbook yaml")
}

#[derive(Default)]
struct FakeAgentClient {
    calls: Mutex<Vec<String>>,
    last_authorized_ops: Mutex<Vec<String>>,
    verify_result: bool,
}

impl FakeAgentClient {
    fn new(verify_result: bool) -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
            last_authorized_ops: Mutex::new(Vec::new()),
            verify_result,
        }
    }

    fn recorded_calls(&self) -> Vec<String> {
        self.calls.lock().unwrap().clone()
    }

    fn authorized_ops(&self) -> Vec<String> {
        self.last_authorized_ops.lock().unwrap().clone()
    }
}

#[async_trait]
impl AgentClient for FakeAgentClient {
    async fn get_agent_info(&self) -> Result<AgentInfoResponse, AppError> {
        self.calls.lock().unwrap().push("get_agent_info".to_owned());
        Ok(AgentInfoResponse {
            protocol_version: 1,
            agent_version: "0.1.0-fake".to_owned(),
            capabilities: vec![
                "file.backup_config".to_owned(),
                "file.restore_config_backup".to_owned(),
                "systemd.system_service.restart".to_owned(),
                "network.dns.flush_cache".to_owned(),
            ],
        })
    }

    async fn get_system_snapshot(&self, _categories: Vec<String>) -> Result<Value, AppError> {
        Ok(json!({}))
    }

    async fn check_operation(
        &self,
        req: CheckOperationRequest,
    ) -> Result<CheckOperationResponse, AppError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("check:{}", req.operation_id));
        Ok(CheckOperationResponse {
            allowed: true,
            risk: RepairRisk::Low,
            reasons: Vec::new(),
            requires_backup: false,
        })
    }

    async fn authorize_plan(
        &self,
        req: AuthorizePlanRequest,
    ) -> Result<AuthorizePlanResponse, AppError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("authorize:{}", req.operation_ids.join(",")));
        *self.last_authorized_ops.lock().unwrap() = req.operation_ids;
        Ok(AuthorizePlanResponse {
            authorization_token: "fake-ephemeral-token-do-not-persist".to_owned(),
            expires_at_ms: 4_102_444_800_000,
        })
    }

    async fn execute_operation(
        &self,
        req: ExecuteOperationRequest,
    ) -> Result<ExecuteOperationResponse, AppError> {
        assert_eq!(
            req.authorization_token,
            "fake-ephemeral-token-do-not-persist"
        );
        self.calls
            .lock()
            .unwrap()
            .push(format!("execute:{}", req.operation_id));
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
        Ok(ExecuteOperationResponse {
            summary: format!("Executed {}", req.operation_id),
            changed_resources: vec![req.operation_id],
            rollback_handle,
        })
    }

    async fn verify_operation(
        &self,
        _transaction_id: String,
        operation_id: String,
        _arguments: Value,
    ) -> Result<bool, AppError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("verify:{operation_id}"));
        Ok(self.verify_result)
    }

    async fn rollback_operation(&self, req: RollbackOperationRequest) -> Result<(), AppError> {
        self.calls
            .lock()
            .unwrap()
            .push(format!("rollback:{}", req.operation_id));
        Ok(())
    }

    async fn get_operation_status(&self, _transaction_id: String) -> Result<Value, AppError> {
        Ok(json!({}))
    }

    async fn cancel_transaction(&self, _transaction_id: String) -> Result<bool, AppError> {
        Ok(false)
    }

    async fn get_audit_events(&self, _cursor: u64, _limit: u32) -> Result<AuditPage, AppError> {
        Ok(AuditPage {
            items: Vec::new(),
            next_cursor: None,
        })
    }
}

#[tokio::test]
async fn execute_playbook_repair_rejects_unsigned_and_empty_trust_store_fail_closed() {
    let root = ubuntu_fixture("unsigned");
    let fake_agent = Arc::new(FakeAgentClient::new(true));
    let service = AppService::open_in_memory(root.0.clone(), "x86_64")
        .unwrap()
        .with_agent_client(fake_agent.clone());

    let (signing_key, trusted_key) = test_ed25519_keypair(7);
    let unsigned_pb = Playbook {
        id: "net.flush_dns_unsigned".to_owned(),
        version: "1.0.0".to_owned(),
        title: "Unsigned flush DNS".to_owned(),
        description: "Must be rejected.".to_owned(),
        platforms: PlaybookPlatforms {
            distro_ids: vec!["ubuntu".to_owned()],
            architectures: vec!["x86_64".to_owned()],
            init_systems: vec![InitSystem::Systemd],
            min_kernel: None,
            max_kernel: None,
        },
        risk: RepairRisk::Low,
        requires_reboot: false,
        review_status: ReviewStatus::Verified,
        deprecation: None,
        evidence_requirements: Vec::new(),
        operations: vec![PlaybookStep {
            id: "flush".to_owned(),
            operation_id: "network.dns.flush_cache".to_owned(),
            arguments: json!({ "backend_id": "systemd-resolved" }),
            timeout_seconds: 15,
            preconditions: Vec::new(),
            backup: BackupRequirement::None,
            verify: None,
            rollback: None,
        }],
        signature: None,
    };
    let unsigned_yaml = serde_yaml_ng::to_string(&unsigned_pb).unwrap();
    let approval = RepairApprovalDto {
        approved_step_ids: vec!["flush".to_owned()],
        typed_confirmation: None,
        impact_disclosed: true,
        recovery_guidance: None,
        is_fix_all: false,
        actor: "test-user".to_owned(),
    };

    // Unsigned playbook with non-empty trust store -> PlaybookInvalid
    match service
        .execute_playbook_repair(
            &unsigned_yaml,
            std::slice::from_ref(&trusted_key),
            approval.clone(),
        )
        .await
    {
        AsyncActionState::Failure { error } => assert_eq!(error.code, ErrorCode::PlaybookInvalid),
        other => panic!("expected PlaybookInvalid for unsigned playbook, got {other:?}"),
    }

    // Signed playbook with EMPTY trust store -> PlaybookInvalid (fail-closed)
    let signed_yaml = build_signed_playbook_yaml(
        "net.flush_dns_signed",
        RepairRisk::Low,
        unsigned_pb.operations,
        &signing_key,
        &trusted_key.key_id,
    );
    match service
        .execute_playbook_repair(&signed_yaml, &[], approval)
        .await
    {
        AsyncActionState::Failure { error } => assert_eq!(error.code, ErrorCode::PlaybookInvalid),
        other => panic!("expected PlaybookInvalid for empty trust store, got {other:?}"),
    }

    assert!(fake_agent.recorded_calls().is_empty());
}

#[tokio::test]
async fn execute_playbook_repair_returns_capability_unavailable_for_deferred_package_ops() {
    let root = ubuntu_fixture("deferred-pkg");
    let fake_agent = Arc::new(FakeAgentClient::new(true));
    let service = AppService::open_in_memory(root.0.clone(), "x86_64")
        .unwrap()
        .with_agent_client(fake_agent.clone());
    let (signing_key, trusted_key) = test_ed25519_keypair(9);

    for (id, op_id) in [
        ("pkg.apt_refresh", "package.apt.refresh_metadata"),
        ("pkg.dnf_refresh", "package.dnf.refresh_metadata"),
    ] {
        let yaml = build_signed_playbook_yaml(
            id,
            RepairRisk::Low,
            vec![PlaybookStep {
                id: "refresh".to_owned(),
                operation_id: op_id.to_owned(),
                arguments: json!({}),
                timeout_seconds: 60,
                preconditions: Vec::new(),
                backup: BackupRequirement::None,
                verify: None,
                rollback: None,
            }],
            &signing_key,
            &trusted_key.key_id,
        );
        let approval = RepairApprovalDto {
            approved_step_ids: vec!["refresh".to_owned()],
            typed_confirmation: None,
            impact_disclosed: true,
            recovery_guidance: None,
            is_fix_all: false,
            actor: "test-user".to_owned(),
        };
        match service
            .execute_playbook_repair(&yaml, std::slice::from_ref(&trusted_key), approval)
            .await
        {
            AsyncActionState::Failure { error } => {
                assert_eq!(error.code, ErrorCode::CapabilityUnavailable);
                assert!(error.message.contains("deferred") || error.message.contains("offline"));
            }
            other => {
                panic!("expected CapabilityUnavailable for deferred op {op_id}, got {other:?}")
            }
        }
    }

    assert!(fake_agent.recorded_calls().is_empty());
}

#[tokio::test]
async fn execute_playbook_repair_succeeds_end_to_end_with_ed25519_playbook_and_fake_agent() {
    let root = ubuntu_fixture("e2e-ed25519");
    let fake_agent = Arc::new(FakeAgentClient::new(true));
    let service = AppService::open_in_memory(root.0.clone(), "x86_64")
        .unwrap()
        .with_agent_client(fake_agent.clone());
    let (signing_key, trusted_key) = test_ed25519_keypair(42);

    let yaml = build_signed_playbook_yaml(
        "network.restart_resolved_with_backup",
        RepairRisk::Low,
        vec![PlaybookStep {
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
        &signing_key,
        &trusted_key.key_id,
    );
    let approval = RepairApprovalDto {
        approved_step_ids: vec!["restart_resolved".to_owned()],
        typed_confirmation: None,
        impact_disclosed: true,
        recovery_guidance: None,
        is_fix_all: false,
        actor: "test-user".to_owned(),
    };

    let tx_dto = match service
        .execute_playbook_repair(&yaml, &[trusted_key], approval)
        .await
    {
        AsyncActionState::Success { data } => data,
        other => panic!("expected end-to-end repair success, got {other:?}"),
    };

    assert_eq!(tx_dto.state, RepairTransactionState::Succeeded);
    assert_eq!(tx_dto.outcome_label, "Repaired and verified");
    assert_eq!(tx_dto.playbook_id, "network.restart_resolved_with_backup");
    assert_eq!(tx_dto.steps.len(), 1);
    assert_eq!(
        tx_dto.steps[0].operation_id,
        "systemd.system_service.restart"
    );
    assert_eq!(tx_dto.steps[0].verification_passed, Some(true));

    let calls = fake_agent.recorded_calls();
    assert!(calls.iter().any(|c| c.starts_with("authorize:")));
    let auth_idx = calls
        .iter()
        .position(|c| c.starts_with("authorize:"))
        .unwrap();
    let backup_idx = calls
        .iter()
        .position(|c| c == "execute:file.backup_config")
        .unwrap();
    let exec_idx = calls
        .iter()
        .position(|c| c == "execute:systemd.system_service.restart")
        .unwrap();
    let verify_idx = calls
        .iter()
        .position(|c| c == "verify:systemd.system_service.restart")
        .unwrap();
    assert!(auth_idx < backup_idx && backup_idx < exec_idx && exec_idx < verify_idx);
    assert_eq!(
        fake_agent.authorized_ops(),
        vec![
            "file.backup_config".to_owned(),
            "systemd.system_service.restart".to_owned(),
        ]
    );

    let snapshot = service.load_snapshot().await.unwrap();
    assert_eq!(snapshot.repair_history.transactions.len(), 1);
    assert_eq!(
        snapshot.repair_history.transactions[0].outcome_label,
        "Repaired and verified"
    );
}

#[tokio::test]
async fn offline_read_only_startup_succeeds_without_system_dbus_or_agent() {
    let root = ubuntu_fixture("offline-startup");
    root.write(
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Offline CPU\n",
    );
    root.write(
        "proc/meminfo",
        "MemTotal:       4000000 kB\nMemAvailable:   2000000 kB\n",
    );

    let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
    let snapshot = service.load_snapshot().await.unwrap();
    assert!(snapshot.overview.system_name.contains("Ubuntu"));

    let req = ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::System, DiagnosticCategory::CpuMemory],
            device_ids: Vec::new(),
        },
        requested_collectors: Vec::new(),
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
        allow_network_probes: false,
    };
    match service.run_readonly_scan(&req, None).await {
        AsyncActionState::Success { data } => assert!(!data.running_as_root),
        other => panic!("expected offline read-only scan success, got {other:?}"),
    }
}

#[test]
fn public_api_does_not_leak_backend_crate_types() {
    let src_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let forbidden = [
        "ld_storage",
        "rusqlite",
        "ld_agent_protocol",
        "zbus",
        "ld_agent::",
        "ld_operation_registry",
    ];
    for file in ["lib.rs", "dto.rs", "state.rs", "labels.rs"] {
        let content: String = fs::read_to_string(src_dir.join(file))
            .unwrap()
            .lines()
            .filter(|line| !line.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        for token in forbidden {
            assert!(
                !content.contains(token),
                "public module {file} must not reference backend crate token '{token}'"
            );
        }
    }
    let service_src = fs::read_to_string(src_dir.join("service.rs")).unwrap();
    let mut pub_sigs = Vec::new();
    let mut current: Option<String> = None;
    for raw_line in service_src.lines() {
        let trimmed = raw_line.trim();
        if trimmed.starts_with("//") {
            continue;
        }
        if let Some(buf) = current.as_mut() {
            if let Some(end_idx) = trimmed.find(['{', ';']) {
                buf.push(' ');
                buf.push_str(&trimmed[..=end_idx]);
                pub_sigs.push(current.take().unwrap());
            } else if !trimmed.is_empty() {
                buf.push(' ');
                buf.push_str(trimmed);
            }
            continue;
        }
        let is_pub_item = trimmed.starts_with("pub fn ")
            || trimmed.starts_with("pub async fn ")
            || trimmed.starts_with("pub struct ")
            || trimmed.starts_with("pub enum ")
            || trimmed.starts_with("pub type ");
        if is_pub_item {
            if let Some(end_idx) = trimmed.find(['{', ';']) {
                pub_sigs.push(trimmed[..=end_idx].to_owned());
            } else {
                current = Some(trimmed.to_owned());
            }
        }
    }
    assert!(
        current.is_none(),
        "unterminated public item signature in service.rs"
    );
    assert!(!pub_sigs.is_empty());
    assert!(
        pub_sigs
            .iter()
            .any(|sig| sig.contains("execute_playbook_repair")
                && sig.contains("AsyncActionState<RepairTransactionDto>")),
        "expected full multi-line execute_playbook_repair signature to be inspected"
    );
    for sig in &pub_sigs {
        for token in forbidden {
            assert!(
                !sig.contains(token),
                "public item in service.rs leaks backend crate token '{token}': {sig}"
            );
        }
    }
    let lib_src = fs::read_to_string(src_dir.join("lib.rs")).unwrap();
    assert!(!lib_src.contains("ld_agent_client"));
    assert!(!lib_src.contains("ld_playbooks"));
    assert!(!lib_src.contains("ld_repair"));
}

fn phase_2_ubuntu_fixture(label: &str) -> FixtureRoot {
    let root = ubuntu_fixture(label);
    root.write("sys/class/dmi/id/sys_vendor", "ExampleVendor\n");
    root.write("sys/class/dmi/id/product_name", "Workstation-X\n");
    root.write("sys/class/dmi/id/product_serial", "SECRET-SERIAL-123\n");
    root.write(
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Phase2 CPU\nprocessor\t: 1\n",
    );
    root.write(
        "proc/meminfo",
        "MemTotal:       16000000 kB\nMemAvailable:    8000000 kB\nSwapTotal:       2000000 kB\n",
    );
    root.write("proc/mounts", "/dev/sda1 / ext4 rw,relatime 0 0\n");
    root.write(
        "proc/asound/cards",
        " 0 [PCH            ]: HDA-Intel - HDA Intel PCH\n",
    );
    root.write(
        "sys/class/drm/card0/device/uevent",
        "DRIVER=i915\nPCI_CLASS=30000\n",
    );
    root.write(
        "proc/net/dev",
        "Inter-|   Receive\n face |bytes\n    lo: 0 0\n  eth0: 100 0\n",
    );
    root.write(
        "var/lib/dpkg/status",
        "Package: bash\nStatus: install ok installed\nVersion: 5.2.21-2ubuntu4\n\n",
    );
    // Present an allowlisted probe binary under the fixture root so ServicesCollector
    // actually calls ProbeRunner, making the NoopProbeRunner assertion falsifiable.
    root.write("usr/bin/systemctl", "");
    root
}

fn assert_phase_2_evidence(evidence_json: &[Value]) {
    let find_evidence = |key: &str| -> Option<&Value> {
        evidence_json
            .iter()
            .find(|ev| ev.get("key").and_then(Value::as_str) == Some(key))
    };

    let collectors_seen: std::collections::BTreeSet<&str> = evidence_json
        .iter()
        .filter_map(|ev| ev.get("collector_id").and_then(Value::as_str))
        .collect();
    for expected in [
        "system.os",
        "system.hardware",
        "system.cpu_memory",
        "system.storage",
        "system.services",
        "system.audio",
        "system.gpu",
        "system.network",
        "system.packages",
    ] {
        assert!(
            collectors_seen.contains(expected),
            "expected collector '{expected}' in stored evidence; got {collectors_seen:?}"
        );
    }

    for (key, expected) in [
        ("network.active_probes_enabled", json!(false)),
        (
            "network.layer.gateway.status",
            json!("skipped_offline_default"),
        ),
        ("network.layer.dns.status", json!("skipped_offline_default")),
        (
            "network.layer.external.status",
            json!("skipped_offline_default"),
        ),
        // Fixture roots must use NoopProbeRunner and never execute host binaries.
        (
            "probe.services.failed_units.reason",
            json!("Probe execution is disabled for fixture roots."),
        ),
        ("service.failed_units_status", json!("tool_missing")),
        ("memory.physical_ram_health_proven", json!(false)),
        ("audio.audible_output_verified", json!(false)),
        ("gpu.driver_switch_performed", json!(false)),
    ] {
        assert_eq!(
            find_evidence(key).and_then(|ev| ev.get("value")),
            Some(&expected),
            "unexpected value for evidence key '{key}'"
        );
    }

    let unsupported_adapters = find_evidence("package.adapters.unsupported")
        .and_then(|ev| ev.get("value"))
        .and_then(Value::as_array)
        .expect("package.adapters.unsupported array evidence");
    assert!(!unsupported_adapters.is_empty());
}

#[tokio::test]
async fn phase_2_full_readonly_scan_wires_all_9_collectors_core_rules_and_offline_defaults() {
    let root = phase_2_ubuntu_fixture("phase2-full");
    let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
    let scan_dto = match service
        .run_profile_scan(ScanProfile::FullReadOnly, 5_000, None)
        .await
    {
        AsyncActionState::Success { data } => data,
        other => panic!("expected FullReadOnly scan success, got {other:?}"),
    };

    // Phase 4 added system.files and system.boot_kernel to the FullReadOnly collector set (9 -> 11).
    assert_eq!(scan_dto.coverage.requested_checks, 11);
    assert_eq!(scan_dto.coverage.completed_checks, 11);
    assert_eq!(scan_dto.coverage.failed_checks, 0);
    assert_eq!(scan_dto.coverage.skipped_checks, 0);

    let preview = service
        .build_report_preview(Some(scan_dto.scan_id))
        .await
        .unwrap();
    let rendered = serde_json::to_string(&preview).unwrap();
    assert!(!rendered.contains("SECRET-SERIAL-123"));
    assert_phase_2_evidence(&preview.evidence_json);

    // Deterministic core rules must run and preserve honesty invariants.
    for rule_id in [
        "system.memory.snapshot_disclaimer",
        "audio.output.unverified",
        "services.systemd.failed_units",
        "storage.health.summary",
        "packages.apt.health",
    ] {
        assert!(
            scan_dto.findings.iter().any(|f| f.rule_id == rule_id),
            "expected core rule '{rule_id}' finding in scan output; got {:?}",
            scan_dto
                .findings
                .iter()
                .map(|f| (&f.rule_id, &f.status_label))
                .collect::<Vec<_>>()
        );
    }
    assert!(
        scan_dto
            .findings
            .iter()
            .filter(|f| f.rule_id == "services.systemd.failed_units")
            .all(|f| f.status_label == "Unknown"),
        "disabled/unavailable systemd units must never produce Detected failure findings"
    );
}

#[tokio::test]
async fn phase_4_full_readonly_scan_wires_system_files_kernel_boot_and_recovery_guides() {
    const MACHINE_ID_CANARY: &str = "CANARY-MACHINE-ID-DO-NOT-LEAK-987654";

    let root = phase_2_ubuntu_fixture("phase4-full");
    // Valid line plus a malformed line (only 2 fields) so /etc/fstab reports an issue.
    root.write(
        "etc/fstab",
        "UUID=11111111-2222-3333-4444-555555555555 / ext4 defaults 0 1\nBROKEN_LINE /mnt/bad\n",
    );
    root.write("etc/hosts", "127.0.0.1 localhost\n");
    root.write("etc/resolv.conf", "nameserver 127.0.0.53\n");
    root.write("etc/nsswitch.conf", "hosts: files dns\n");
    root.write("etc/ld.so.conf", "/usr/local/lib\n");
    root.write("etc/machine-id", &format!("{MACHINE_ID_CANARY}\n"));
    root.write("boot/vmlinuz-6.8.0-generic", "fake-kernel");
    root.write("boot/initrd.img-6.8.0-generic", "fake-initramfs");
    root.write("boot/vmlinuz-6.6.0-fallback", "fake-fallback-kernel");
    root.write("boot/initrd.img-6.6.0-fallback", "fake-fallback-initramfs");
    root.write("boot/loader/loader.conf", "default ubuntu.conf\n");
    root.write("boot/loader/entries/ubuntu.conf", "title Ubuntu\n");
    root.write("proc/modules", "ext4 1048576 1 - Live 0xffffffffc0000000\n");
    root.write("proc/sys/kernel/tainted", "0\n");
    // UEFI SecureBoot efivar: 4-byte attributes + 1-byte value (1 = enabled).
    root.write_bytes(
        "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        &[0x06, 0x00, 0x00, 0x00, 0x01],
    );

    let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
    let scan_dto = match service
        .run_profile_scan(ScanProfile::FullReadOnly, 5_000, None)
        .await
    {
        AsyncActionState::Success { data } => data,
        other => panic!("expected Phase 4 FullReadOnly scan success, got {other:?}"),
    };

    assert_eq!(scan_dto.summary.collectors_total, 11);
    assert_eq!(scan_dto.summary.collectors_completed, 11);
    assert_eq!(scan_dto.coverage.requested_checks, 11);
    assert_eq!(scan_dto.coverage.completed_checks, 11);
    assert_eq!(scan_dto.coverage.failed_checks, 0);
    assert_eq!(scan_dto.coverage.skipped_checks, 0);

    let snapshot = service.load_snapshot().await.unwrap();
    let snapshot_json = serde_json::to_string(&snapshot).unwrap();
    assert!(
        !snapshot_json.contains(MACHINE_ID_CANARY),
        "/etc/machine-id contents must never appear in AppSnapshotDto JSON"
    );

    let bk = &snapshot.boot_kernel;
    assert_eq!(bk.firmware_mode.display_text(), "UEFI");
    assert_eq!(bk.secure_boot.display_text(), "Enabled");
    assert_eq!(bk.dkms_status.display_text(), "Unavailable");
    assert!(bk.boot_entries.display_text().contains("systemd-boot"));
    assert!(bk.boot_entries.display_text().contains('1'));
    assert!(bk.module_status.display_text().contains('1'));
    assert!(bk.module_status.display_text().contains("untainted"));
    assert_eq!(bk.installed_kernels.len(), 2);
    assert!(
        bk.installed_kernels
            .iter()
            .any(|k| k.version == "6.8.0-generic" && k.is_running && k.has_initramfs)
    );
    assert!(
        bk.installed_kernels
            .iter()
            .any(|k| k.version == "6.6.0-fallback" && !k.is_running && k.has_initramfs)
    );
    assert!(
        bk.system_file_checks
            .iter()
            .any(|c| c.path == "/etc/fstab" && c.issue_count >= 1),
        "expected /etc/fstab check with issue_count >= 1; got {:?}",
        bk.system_file_checks
    );
    assert_eq!(bk.recovery_guides.len(), 7);
    assert!(bk.downgrade_safety_note.contains("2 viable kernel(s)"));
    assert!(bk.downgrade_safety_note.contains("backup"));
    assert!(
        bk.downgrade_safety_note
            .contains("Automatic execution is disabled")
    );

    // Phase 4 rules wired: integrity issue and bootloader write guard fire;
    // downgrade safety stays quiet when 2 viable kernels with initramfs are present.
    assert!(
        scan_dto
            .findings
            .iter()
            .any(|f| f.rule_id == "system.files.integrity" && f.status_label == "Detected"),
        "expected system.files.integrity Detected finding for broken /etc/fstab"
    );
    assert!(
        scan_dto
            .findings
            .iter()
            .any(|f| f.rule_id == "boot.bootloader.write_guard"),
        "expected boot.bootloader.write_guard finding in scan output"
    );
    assert!(
        !scan_dto
            .findings
            .iter()
            .any(|f| f.rule_id == "boot.kernel.downgrade_safety"),
        "boot.kernel.downgrade_safety must not trigger when 2 viable kernels exist"
    );

    assert_degraded_boot_rules_wired().await;
    assert_boot_kernel_qml_contract();
}

async fn assert_degraded_boot_rules_wired() {
    // Verify boot.kernel.health and boot.kernel.downgrade_safety are also wired via a
    // single-kernel fixture missing its initramfs.
    let degraded_root = ubuntu_fixture("phase4-degraded-boot");
    degraded_root.write("boot/vmlinuz-6.8.0-generic", "fake-kernel");
    let degraded_service = AppService::open_in_memory(degraded_root.0.clone(), "x86_64").unwrap();
    let degraded_scan = match degraded_service
        .run_profile_scan(ScanProfile::FullReadOnly, 5_000, None)
        .await
    {
        AsyncActionState::Success { data } => data,
        other => panic!("expected degraded boot scan success, got {other:?}"),
    };
    for rule_id in ["boot.kernel.health", "boot.kernel.downgrade_safety"] {
        assert!(
            degraded_scan
                .findings
                .iter()
                .any(|f| f.rule_id == rule_id && f.status_label == "Detected"),
            "expected Phase 4 rule '{rule_id}' in degraded boot scan; got {:?}",
            degraded_scan
                .findings
                .iter()
                .map(|f| (&f.rule_id, &f.status_label))
                .collect::<Vec<_>>()
        );
    }
}

fn assert_boot_kernel_qml_contract() {
    // BootKernelPage.qml contract: binds all new DTO fields, uses Frame contentItem:, and leaks nothing.
    let qml_path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../apps/desktop/qml/pages/BootKernelPage.qml");
    let qml = fs::read_to_string(&qml_path).unwrap();
    for required in [
        "Accessible.name",
        "firmware_mode",
        "secure_boot",
        "dkms_status",
        "installed_kernels",
        "driver_mismatches",
        "system_file_checks",
        "recovery_guides",
        "downgrade_safety_note",
    ] {
        assert!(
            qml.contains(required),
            "BootKernelPage.qml must reference '{required}'"
        );
    }
    let lower = qml.to_ascii_lowercase();
    for forbidden in [
        "rusqlite",
        "sqlite",
        "org.linuxdoctor.agent1",
        "zbus",
        "qprocess",
    ] {
        assert!(
            !lower.contains(forbidden),
            "BootKernelPage.qml must not reference forbidden token '{forbidden}'"
        );
    }
    for (idx, block) in extract_frame_blocks(&qml).into_iter().enumerate() {
        assert!(
            has_top_level_content_item(&block),
            "Frame #{idx} in BootKernelPage.qml must use top-level contentItem:"
        );
    }
}

async fn seed_offline_search_cache(db_path: &Path) {
    let storage = SqliteStorage::open(db_path).expect("open sqlite storage");
    assert_eq!(storage.applied_migrations().unwrap(), vec![1, 2, 3, 4]);

    let fetched_at = UnixMillis(1_700_000_000_000);
    // Unexpired verified cache entry containing sensitive path/secret/IP to verify redaction.
    storage
        .put_knowledge(KnowledgeCacheEntry {
            id: "kb.cache.test_custom".to_owned(),
            content_type: "article".to_owned(),
            title: "Custom cached zeronine guide for /home/cacheuser".to_owned(),
            summary: "Check token=cachesecret1234567890 and host 192.168.10.20".to_owned(),
            content_json: json!({
                "body_markdown": "Steps for zeronine recovery using /home/cacheuser/config",
                "rule_ids": ["system.files.integrity"],
            }),
            source_url: None,
            review_status: ReviewStatus::Verified,
            compatibility_json: json!({"distribution_ids": ["ubuntu"]}),
            content_hash: "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
                .to_owned(),
            fetched_at,
            expires_at: Some(UnixMillis(4_102_444_800_000)),
        })
        .await
        .expect("insert unexpired cache entry");

    // Expired verified cache entry MUST NOT appear in search results.
    storage
        .put_knowledge(KnowledgeCacheEntry {
            id: "kb.cache.expired".to_owned(),
            content_type: "article".to_owned(),
            title: "Expired cached expiremarker entry".to_owned(),
            summary: "Should never be returned for expiremarker".to_owned(),
            content_json: json!({
                "body_markdown": "Stale expiremarker content",
            }),
            source_url: None,
            review_status: ReviewStatus::Verified,
            compatibility_json: json!({"distribution_ids": ["ubuntu"]}),
            content_hash: "fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210"
                .to_owned(),
            fetched_at,
            expires_at: Some(UnixMillis(1_000)),
        })
        .await
        .expect("insert expired cache entry");

    // Round-trip a real bundled article into knowledge_cache and read it back cleanly.
    let kernel_article = offline_articles()
        .into_iter()
        .find(|article| article.id == "kb.boot.kernel_recovery")
        .expect("kb.boot.kernel_recovery must exist in offline_articles()");
    let expected_entry = kernel_article.to_cache_entry(fetched_at);
    storage
        .put_knowledge(expected_entry.clone())
        .await
        .expect("store bundled article in knowledge_cache");
    let round_tripped = storage
        .get_knowledge("kb.boot.kernel_recovery", fetched_at)
        .await
        .expect("round-trip kb.boot.kernel_recovery");
    assert_eq!(round_tripped, expected_entry);
}

async fn seed_sensitive_finding(db_path: &Path, scan_id: ScanId) {
    let storage = SqliteStorage::open(db_path).expect("open sqlite storage for finding");
    let now = UnixMillis(1_700_000_000_000);
    let finding = Finding {
        id: FindingId::new(),
        scan_id,
        rule_id: "offline.redaction.check".to_owned(),
        rule_version: "1.0.0".to_owned(),
        title: "Redactioncheck finding for /home/testuser/profile".to_owned(),
        summary: "Found token=sk-secret9876543210 on host 10.20.30.40".to_owned(),
        explanation: "Observed /home/testuser/app token=sk-secret9876543210 at 10.20.30.40"
            .to_owned(),
        severity: Severity::Medium,
        confidence: Confidence::High,
        status: FindingStatus::Open,
        result: ResultStatus::Detected,
        evidence_ids: Vec::new(),
        remediation_ids: Vec::new(),
        detected_at: now,
        updated_at: now,
        deduplication_key: "offline.redaction.check:synthetic".to_owned(),
        limitations: Vec::new(),
    };
    storage
        .save_findings(&[finding])
        .await
        .expect("persist synthetic finding with redactable tokens");
}

#[tokio::test]
async fn offline_knowledge_search_covers_all_four_sources_redacts_and_skips_expired_cache() {
    let root = phase_2_ubuntu_fixture("offline-kb-search");
    root.write(
        "proc/meminfo",
        "MemTotal:       1000000 kB\nMemAvailable:     50000 kB\nSwapTotal:            0 kB\n",
    );
    root.write(
        "etc/fstab",
        "UUID=11111111-2222-3333-4444-555555555555 / ext4 defaults 0 1\nBROKEN_LINE /mnt/bad\n",
    );

    let db_path = root.0.join("state/offline-search.db");
    seed_offline_search_cache(&db_path).await;

    let service = AppService::open(&db_path, root.0.clone(), "x86_64").expect("open app service");
    let scan_dto = match service
        .run_profile_scan(ScanProfile::FullReadOnly, 5_000, None)
        .await
    {
        AsyncActionState::Success { data } => data,
        other => panic!("expected FullReadOnly scan success, got {other:?}"),
    };
    seed_sensitive_finding(&db_path, scan_dto.scan_id).await;

    // 1. BundledGuide hit.
    let guide_res = service
        .search_offline_knowledge("fstab", 10)
        .await
        .expect("search fstab");
    assert_eq!(guide_res.match_mode, "substring_like");
    assert!(guide_res.offline_only);
    assert!(!guide_res.limitation_note.is_empty());
    assert!(
        guide_res
            .results
            .iter()
            .any(|item| item.source == KnowledgeSourceKind::BundledGuide)
    );

    // 2. BundledArticle hit.
    let article_res = service
        .search_offline_knowledge("system.files.integrity", 10)
        .await
        .expect("search bundled article");
    assert!(
        article_res
            .results
            .iter()
            .any(|item| item.source == KnowledgeSourceKind::BundledArticle
                && item.id == "kb.system.files_integrity")
    );

    // 3. LocalFinding hit (persisted finding containing real path/secret/IP, redacted on output).
    let finding_res = service
        .search_offline_knowledge("offline.redaction.check", 10)
        .await
        .expect("search local finding");
    let finding_hit = finding_res
        .results
        .iter()
        .find(|item| {
            item.source == KnowledgeSourceKind::LocalFinding
                && item.rule_ids == vec!["offline.redaction.check".to_owned()]
        })
        .expect("expected synthetic LocalFinding hit");
    assert!(!finding_hit.title.contains("testuser"));
    assert!(finding_hit.title.contains("[HOME_PATH]"));
    assert!(!finding_hit.summary.contains("sk-secret9876543210"));
    assert!(!finding_hit.summary.contains("10.20.30.40"));
    assert!(finding_hit.summary.contains("[REDACTED]"));
    assert!(finding_hit.summary.contains("[IP]"));
    assert!(!finding_hit.body_or_steps.contains("testuser"));
    assert!(!finding_hit.body_or_steps.contains("sk-secret9876543210"));
    assert!(!finding_hit.body_or_steps.contains("10.20.30.40"));
    assert!(finding_hit.body_or_steps.contains("[HOME_PATH]"));
    assert!(finding_hit.body_or_steps.contains("[REDACTED]"));
    assert!(finding_hit.body_or_steps.contains("[IP]"));

    // 4. LocalCache hit (unexpired, redacted) and expired entry excluded.
    let cache_res = service
        .search_offline_knowledge("zeronine", 10)
        .await
        .expect("search cache");
    let cache_hit = cache_res
        .results
        .iter()
        .find(|item| {
            item.source == KnowledgeSourceKind::LocalCache && item.id == "kb.cache.test_custom"
        })
        .expect("expected unexpired LocalCache hit");
    assert!(!cache_hit.title.contains("cacheuser"));
    assert!(!cache_hit.summary.contains("cachesecret1234567890"));
    assert!(!cache_hit.summary.contains("192.168.10.20"));
    assert!(!cache_hit.body_or_steps.contains("cacheuser"));

    let expired_res = service
        .search_offline_knowledge("expiremarker", 10)
        .await
        .expect("search expired cache");
    assert!(expired_res.results.is_empty());

    assert_search_redaction_and_wildcards(&service).await;
}

async fn assert_search_redaction_and_wildcards(service: &AppService) {
    // 5. Raw sensitive values must not be probeable across findings or cache.
    for sensitive_probe in [
        "testuser",
        "sk-secret9876543210",
        "10.20.30.40",
        "cacheuser",
        "cachesecret1234567890",
        "192.168.10.20",
    ] {
        let probe = service
            .search_offline_knowledge(sensitive_probe, 10)
            .await
            .expect("sensitive probe query");
        assert!(
            probe.results.is_empty(),
            "sensitive value '{sensitive_probe}' must not match redacted search results"
        );
    }

    // 6. SQL LIKE wildcards must not match arbitrary rows.
    for wildcard in ["%%", "__"] {
        let wildcard_res = service
            .search_offline_knowledge(wildcard, 10)
            .await
            .expect("wildcard query");
        assert_eq!(wildcard_res.match_mode, "substring_like");
        assert!(wildcard_res.offline_only);
        assert!(
            wildcard_res.results.is_empty(),
            "SQL LIKE wildcard '{wildcard}' must return empty results"
        );
    }
}

fn run_desktop_correlate_cli(db_path: &Path, root: &Path) -> CorrelationReportVm {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = std::process::Command::new(env!("CARGO"))
        .args([
            "run",
            "--quiet",
            "--offline",
            "-p",
            "ld-desktop",
            "--bin",
            "linux-doctor-desktop",
            "--",
            "--correlate",
            "--db",
        ])
        .arg(db_path)
        .arg("--root")
        .arg(root)
        .arg("--json")
        .current_dir(workspace_root)
        .output()
        .expect("spawn linux-doctor-desktop --correlate");
    assert!(
        output.status.success(),
        "linux-doctor-desktop --correlate failed (status {:?}): stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse CorrelationReportVm JSON from stdout")
}

#[tokio::test]
async fn correlate_latest_scan_and_cli_on_empty_db_return_empty_offline_report() {
    let root = ubuntu_fixture("phase5-empty");
    let db_path = root.0.join("state/doctor.db");
    let service = AppService::open(&db_path, root.0.clone(), "x86_64").expect("open app service");

    let report = service
        .correlate_latest_scan()
        .await
        .expect("correlate empty db");
    let snapshot = service.load_snapshot().await.expect("load empty snapshot");
    let cli_report = run_desktop_correlate_cli(&db_path, &root.0);

    for (label, current) in [
        ("correlate_latest_scan", &report),
        ("load_snapshot", &snapshot.correlations),
        ("desktop_cli", &cli_report),
    ] {
        assert!(current.offline_only, "{label} must stay offline_only");
        assert_eq!(
            current.engine_mode, "deterministic_rules_v1",
            "{label} engine_mode mismatch"
        );
        assert!(
            !current.causation_disclaimer.is_empty(),
            "{label} must include non-empty causation_disclaimer"
        );
        assert!(current.chains.is_empty(), "{label} must have zero chains");
        assert!(
            current.uncorrelated_finding_ids.is_empty(),
            "{label} must have zero uncorrelated findings"
        );
    }
    assert_eq!(cli_report, report);
    assert_eq!(snapshot.correlations, report);
}

#[tokio::test]
async fn correlate_fixture_scan_chains_redacts_and_matches_desktop_cli() {
    const MACHINE_ID_CANARY: &str = "CANARY-MACHINE-ID-CORRELATE-987654";

    let root = phase_2_ubuntu_fixture("phase5-correlate");
    root.write(
        "proc/meminfo",
        "MemTotal:       1000000 kB\nMemAvailable:     50000 kB\nSwapTotal:            0 kB\n",
    );
    root.write(
        "var/lib/dpkg/status",
        "Package: bash\nStatus: install ok installed\nVersion: 5.2.21-2ubuntu4\n\n\
         Package: broken-pkg\nStatus: install ok half-configured\nVersion: 1.0\n\n",
    );
    root.write("boot/vmlinuz-6.8.0-generic", "fake-kernel");
    root.write(
        "etc/fstab",
        "UUID=11111111-2222-3333-4444-555555555555 / ext4 defaults 0 1\n",
    );
    root.write("etc/hosts", "127.0.0.1 localhost\n");
    root.write("etc/resolv.conf", "nameserver 127.0.0.53\n");
    root.write("etc/nsswitch.conf", "hosts: files dns\n");
    root.write("etc/ld.so.conf", "/usr/local/lib\n");
    root.write("etc/machine-id", &format!("{MACHINE_ID_CANARY}\n"));

    let db_path = root.0.join("state/doctor.db");
    let service = AppService::open(&db_path, root.0.clone(), std::env::consts::ARCH)
        .expect("open app service");
    let scan_dto = match service
        .run_profile_scan(ScanProfile::FullReadOnly, 5_000, None)
        .await
    {
        AsyncActionState::Success { data } => data,
        other => panic!("expected FullReadOnly scan success, got {other:?}"),
    };

    for rule_id in [
        "boot.kernel.health",
        "packages.apt.health",
        "system.memory.low_available",
        "system.memory.no_swap_configured",
    ] {
        assert!(
            scan_dto.findings.iter().any(|f| f.rule_id == rule_id),
            "expected real Phase 2/4 rule '{rule_id}' finding in scan output"
        );
    }

    let snapshot = service.load_snapshot().await.expect("load snapshot");
    let correlated = service
        .correlate_latest_scan()
        .await
        .expect("correlate latest scan");
    let cli_report = run_desktop_correlate_cli(&db_path, &root.0);

    assert_eq!(ScreenId::ALL.len(), 16);
    assert_eq!(snapshot.correlations, correlated);
    assert_eq!(scan_dto.correlations, correlated);
    assert_eq!(cli_report, correlated);
    assert!(correlated.offline_only);
    assert_eq!(correlated.engine_mode, "deterministic_rules_v1");
    assert!(!correlated.causation_disclaimer.is_empty());

    let chain_ids: Vec<&str> = correlated
        .chains
        .iter()
        .map(|chain| chain.id.as_str())
        .collect();
    for expected_chain in [
        "corr.boot.initramfs_dkms_chain",
        "corr.packages.dpkg_boot_interruption",
        "corr.memory.pressure_oom_services",
    ] {
        assert!(
            chain_ids.contains(&expected_chain),
            "expected chain '{expected_chain}' in {chain_ids:?}"
        );
    }

    let initial_json = serde_json::to_string(&correlated).expect("serialize correlation report");
    assert!(!initial_json.contains("SECRET-SERIAL-123"));
    assert!(!initial_json.contains(MACHINE_ID_CANARY));

    assert_correlation_redaction_with_sensitive_finding(
        &service,
        &db_path,
        &root.0,
        scan_dto.scan_id,
    )
    .await;
}

async fn assert_correlation_redaction_with_sensitive_finding(
    service: &AppService,
    db_path: &Path,
    root: &Path,
    scan_id: ScanId,
) {
    // Persist a finding tied to a real chain rule containing sensitive tokens to verify non-vacuous redaction.
    let storage = SqliteStorage::open(db_path).expect("open sqlite storage for redaction test");
    let now = UnixMillis(1_760_000_000_000);
    let sensitive_finding = Finding {
        id: FindingId::new(),
        scan_id,
        rule_id: "packages.apt.health".to_owned(),
        rule_version: "1.0.0".to_owned(),
        title: "APT fault for /home/corruser/app token=sk-corrsecret9876543210 at 10.20.30.40"
            .to_owned(),
        summary: "Summary /home/corruser/cfg token=sk-corrsecret9876543210 10.20.30.40".to_owned(),
        explanation: "Observed /home/corruser/app token=sk-corrsecret9876543210 at 10.20.30.40"
            .to_owned(),
        severity: Severity::High,
        confidence: Confidence::High,
        status: FindingStatus::Open,
        result: ResultStatus::Detected,
        evidence_ids: Vec::new(),
        remediation_ids: Vec::new(),
        detected_at: now,
        updated_at: now,
        deduplication_key: "packages.apt.health:redaction-canary".to_owned(),
        limitations: Vec::new(),
    };
    storage
        .save_findings(&[sensitive_finding])
        .await
        .expect("persist sensitive packages.apt.health finding");

    let redacted_service = service
        .correlate_latest_scan()
        .await
        .expect("correlate with sensitive finding");
    let redacted_snapshot = service
        .load_snapshot()
        .await
        .expect("load snapshot with sensitive finding");
    let redacted_cli = run_desktop_correlate_cli(db_path, root);
    assert_eq!(redacted_snapshot.correlations, redacted_service);
    assert_eq!(redacted_cli, redacted_service);

    let redacted_json = serde_json::to_string(&redacted_cli).expect("serialize redacted report");
    for raw_secret in [
        "corruser",
        "/home/corruser",
        "sk-corrsecret9876543210",
        "10.20.30.40",
    ] {
        assert!(
            !redacted_json.contains(raw_secret),
            "CorrelationReportVm JSON must redact '{raw_secret}'"
        );
    }

    let pkg_chain = redacted_cli
        .chains
        .iter()
        .find(|chain| chain.id == "corr.packages.dpkg_boot_interruption")
        .expect("corr.packages.dpkg_boot_interruption must remain present");
    let redacted_step = pkg_chain
        .steps
        .iter()
        .find(|step| {
            step.rule_id.as_deref() == Some("packages.apt.health")
                && step.label.starts_with("APT fault for ")
        })
        .expect("sensitive packages.apt.health step must be included in chain");
    assert!(redacted_step.label.contains("[HOME_PATH]"));
    assert!(redacted_step.label.contains("[REDACTED]"));
    assert!(redacted_step.label.contains("[IP]"));
}

fn run_desktop_recommend_cli(db_path: &Path, root: &Path) -> RecommendationsReportVm {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let output = std::process::Command::new(env!("CARGO"))
        .args([
            "run",
            "--quiet",
            "--offline",
            "-p",
            "ld-desktop",
            "--bin",
            "linux-doctor-desktop",
            "--",
            "--recommend",
            "--db",
        ])
        .arg(db_path)
        .arg("--root")
        .arg(root)
        .arg("--json")
        .current_dir(workspace_root)
        .output()
        .expect("spawn linux-doctor-desktop --recommend");
    assert!(
        output.status.success(),
        "linux-doctor-desktop --recommend failed (status {:?}): stderr={}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).expect("parse RecommendationsReportVm JSON from stdout")
}

#[tokio::test]
async fn recommend_latest_scan_and_cli_on_empty_db_return_empty_offline_report() {
    let root = ubuntu_fixture("phase5-rec-empty");
    let db_path = root.0.join("state/doctor.db");
    let service = AppService::open(&db_path, root.0.clone(), std::env::consts::ARCH)
        .expect("open app service");

    let report = service
        .recommend_for_latest_scan()
        .await
        .expect("recommend empty db");
    let snapshot = service.load_snapshot().await.expect("load empty snapshot");
    let cli_report = run_desktop_recommend_cli(&db_path, &root.0);

    for (label, current) in [
        ("recommend_for_latest_scan", &report),
        ("load_snapshot", &snapshot.recommendations),
        ("desktop_cli", &cli_report),
    ] {
        assert!(current.offline_only, "{label} must stay offline_only");
        assert_eq!(
            current.engine_mode, "deterministic_evidence_links_v1",
            "{label} engine_mode mismatch"
        );
        assert!(
            !current.disclaimer.is_empty(),
            "{label} must include non-empty disclaimer"
        );
        assert!(
            current.chain_recommendations.is_empty(),
            "{label} must have zero chain recommendations"
        );
        assert!(
            current.finding_recommendations.is_empty(),
            "{label} must have zero finding recommendations"
        );
        assert_eq!(
            (
                current.catalog_articles_total,
                current.catalog_guides_total,
                current.catalog_playbooks_total
            ),
            (15, 7, 3),
            "{label} catalog totals mismatch"
        );
    }
    assert_eq!(cli_report, report);
    assert_eq!(snapshot.recommendations, report);
}

#[tokio::test]
async fn recommend_fixture_scan_links_articles_guides_playbooks_and_redacts() {
    const MACHINE_ID_CANARY: &str = "CANARY-MACHINE-ID-RECOMMEND-987654";

    let root = phase_2_ubuntu_fixture("phase5-recommend");
    root.write(
        "proc/meminfo",
        "MemTotal:       1000000 kB\nMemAvailable:     50000 kB\nSwapTotal:            0 kB\n",
    );
    root.write(
        "var/lib/dpkg/status",
        "Package: bash\nStatus: install ok installed\nVersion: 5.2.21-2ubuntu4\n\n\
         Package: broken-pkg\nStatus: install ok half-configured\nVersion: 1.0\n\n",
    );
    root.write("boot/vmlinuz-6.8.0-generic", "fake-kernel");
    root.write(
        "etc/fstab",
        "UUID=11111111-2222-3333-4444-555555555555 / ext4 defaults 0 1\n",
    );
    root.write("etc/hosts", "127.0.0.1 localhost\n");
    root.write("etc/resolv.conf", "nameserver 127.0.0.53\n");
    root.write("etc/nsswitch.conf", "hosts: files dns\n");
    root.write("etc/ld.so.conf", "/usr/local/lib\n");
    root.write("etc/machine-id", &format!("{MACHINE_ID_CANARY}\n"));

    let db_path = root.0.join("state/doctor.db");
    let service = AppService::open(&db_path, root.0.clone(), std::env::consts::ARCH)
        .expect("open app service");
    let scan_dto = match service
        .run_profile_scan(ScanProfile::FullReadOnly, 5_000, None)
        .await
    {
        AsyncActionState::Success { data } => data,
        other => panic!("expected FullReadOnly scan success, got {other:?}"),
    };

    let snapshot = service.load_snapshot().await.expect("load snapshot");
    let recommended = service
        .recommend_for_latest_scan()
        .await
        .expect("recommend latest scan");
    let cli_report = run_desktop_recommend_cli(&db_path, &root.0);

    assert_eq!(ScreenId::ALL.len(), 16);
    assert_eq!(snapshot.recommendations, recommended);
    assert_eq!(scan_dto.recommendations, recommended);
    assert_eq!(cli_report, recommended);
    assert!(recommended.offline_only);
    assert_eq!(recommended.engine_mode, "deterministic_evidence_links_v1");
    assert!(!recommended.disclaimer.is_empty());
    assert_eq!(
        (
            recommended.catalog_articles_total,
            recommended.catalog_guides_total,
            recommended.catalog_playbooks_total
        ),
        (15, 7, 3)
    );
    assert!(!recommended.chain_recommendations.is_empty());
    assert!(!recommended.finding_recommendations.is_empty());

    let boot_bundle = recommended
        .chain_recommendations
        .iter()
        .find(|bundle| bundle.target_id == "corr.boot.initramfs_dkms_chain")
        .expect("expected corr.boot.initramfs_dkms_chain recommendation bundle");
    assert!(
        boot_bundle
            .articles
            .iter()
            .any(|article| article.id == "kb.boot.kernel_recovery")
    );
    assert!(
        boot_bundle
            .recovery_guides
            .iter()
            .any(|guide| guide.id == "missing_initramfs")
    );

    let pkg_bundle = recommended
        .chain_recommendations
        .iter()
        .find(|bundle| bundle.target_id == "corr.packages.dpkg_boot_interruption")
        .expect("expected corr.packages.dpkg_boot_interruption recommendation bundle");
    assert!(
        pkg_bundle
            .articles
            .iter()
            .any(|article| article.id == "kb.packages.apt_health")
    );
    assert!(
        pkg_bundle
            .recovery_guides
            .iter()
            .any(|guide| guide.id == "interrupted_package_update")
    );

    let initial_json = serde_json::to_string(&recommended).expect("serialize recommendations");
    assert!(!initial_json.contains("SECRET-SERIAL-123"));
    assert!(!initial_json.contains(MACHINE_ID_CANARY));

    assert_recommendation_redaction_and_playbook_link(
        &service,
        &db_path,
        &root.0,
        scan_dto.scan_id,
    )
    .await;
}

async fn assert_recommendation_redaction_and_playbook_link(
    service: &AppService,
    db_path: &Path,
    root: &Path,
    scan_id: ScanId,
) {
    let storage = SqliteStorage::open(db_path).expect("open sqlite storage for rec test");
    let now = UnixMillis(1_760_000_000_000);
    let audio_finding = Finding {
        id: FindingId::new(),
        scan_id,
        rule_id: "audio.pipewire.user_service_inactive".to_owned(),
        rule_version: "1.0.0".to_owned(),
        title: "PipeWire inactive for /home/recuser token=sk-recsecret9876543210 at 10.20.30.40"
            .to_owned(),
        summary: "Summary /home/recuser token=sk-recsecret9876543210 10.20.30.40".to_owned(),
        explanation: "Observed /home/recuser token=sk-recsecret9876543210 at 10.20.30.40"
            .to_owned(),
        severity: Severity::Medium,
        confidence: Confidence::High,
        status: FindingStatus::Open,
        result: ResultStatus::Detected,
        evidence_ids: Vec::new(),
        remediation_ids: Vec::new(),
        detected_at: now,
        updated_at: now,
        deduplication_key: "audio.pipewire.user_service_inactive:rec-canary".to_owned(),
        limitations: Vec::new(),
    };
    let audio_finding_id = audio_finding.id.to_string();
    storage
        .save_findings(&[audio_finding])
        .await
        .expect("persist active audio.pipewire.user_service_inactive finding");

    let service_report = service
        .recommend_for_latest_scan()
        .await
        .expect("recommend with audio finding");
    let snapshot = service
        .load_snapshot()
        .await
        .expect("load snapshot with audio finding");
    let cli_report = run_desktop_recommend_cli(db_path, root);
    assert_eq!(snapshot.recommendations, service_report);
    assert_eq!(cli_report, service_report);

    let audio_bundle = cli_report
        .finding_recommendations
        .iter()
        .find(|bundle| bundle.target_id == audio_finding_id)
        .expect("expected finding recommendation bundle for active PipeWire finding");
    assert!(
        audio_bundle
            .articles
            .iter()
            .any(|article| article.id == "kb.audio.pipewire_inactive")
    );
    let playbook = audio_bundle
        .playbooks
        .iter()
        .find(|pb| pb.id == "audio.restart_pipewire_user_service")
        .expect("expected audio.restart_pipewire_user_service playbook metadata");
    assert!(playbook.is_signed);
    assert_eq!(
        playbook.compatibility,
        RecommendationCompatibility::Compatible
    );
    assert!(audio_bundle.title.contains("[HOME_PATH]"));
    assert!(audio_bundle.title.contains("[REDACTED]"));
    assert!(audio_bundle.title.contains("[IP]"));

    let redacted_json = serde_json::to_string(&cli_report).expect("serialize redacted report");
    for raw_secret in [
        "recuser",
        "/home/recuser",
        "sk-recsecret9876543210",
        "10.20.30.40",
    ] {
        assert!(
            !redacted_json.contains(raw_secret),
            "RecommendationsReportVm JSON must redact '{raw_secret}'"
        );
    }
}
