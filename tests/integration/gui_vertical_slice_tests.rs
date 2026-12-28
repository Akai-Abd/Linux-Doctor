//! Integration & contract tests for Task 8 (`TDD-009`, `TDD-010`, `TDD-013`, Appendix B).
//!
//! Runs against `ld-app-service` only (verifying the strict `TDD §6.4` facade boundary).

use ld_app_service::{
    AppService, ApprovalGateResult, AsyncActionState, CancellationHandle, MetricDisplay,
    ProgressState, SamplingMode, ScreenId, evaluate_repair_approval,
    is_running_as_root_from_status, repair_outcome_label, required_confirmation_phrase,
    result_status_label, risk_display, severity_display, transaction_outcome_label,
};
use ld_domain::{
    DiagnosticCategory, ErrorCode, FindingId, RepairPlan, RepairPlanId, RepairRisk, RepairStepId,
    RepairStepPreview, RepairStepResult, RepairStepState, RepairTransaction, RepairTransactionId,
    RepairTransactionState, ResultStatus, ScanRequest, ScanScope, Severity, UnixMillis,
};
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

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
    assert!(approval_footer.contains("phraseField.clear()"));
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
