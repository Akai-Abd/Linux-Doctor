//! Unit tests for deterministic Phase 4 safety and honesty rules (`ld-rules::recovery_rules`).

use ld_domain::{
    Confidence, DiagnosticCategory, Evidence, EvidenceId, EvidenceSource, FindingStatus,
    RedactionLevel, ResultStatus, ScanId, Severity, UnixMillis,
};
use ld_rules::{
    BootloaderWriteSafetyRule, DiagnosticRule, KernelBootHealthRule, KernelDowngradeSafetyRule,
    RuleContext, SystemFileIntegrityRule, core_rules_for_category,
};
use serde_json::{Value, json};
use std::collections::BTreeSet;

fn evidence(scan_id: ScanId, key: &str, value: Value, observed_at: i64) -> Evidence {
    Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "test".to_owned(),
        key: key.to_owned(),
        value,
        unit: None,
        observed_at: UnixMillis(observed_at),
        source: EvidenceSource::Procfs,
        redaction: RedactionLevel::Public,
    }
}

fn ctx(scan_id: ScanId, now: i64) -> RuleContext {
    RuleContext {
        scan_id,
        now: UnixMillis(now),
        platform_id: "ubuntu".to_owned(),
    }
}

fn finding_text(finding: &ld_domain::Finding) -> String {
    format!(
        "{}\n{}\n{}\n{}",
        finding.title,
        finding.summary,
        finding.explanation,
        finding.limitations.join("\n")
    )
    .to_ascii_lowercase()
}

#[tokio::test]
async fn system_file_integrity_rule_handles_missing_malformed_and_permission_denied() {
    let rule = SystemFileIntegrityRule;
    assert_eq!(rule.id(), "system.files.integrity");
    let scan_id = ScanId::new();
    let now = 50_000;

    // Missing system.files.checks -> Unknown
    let missing = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].rule_id, "system.files.integrity");
    assert_eq!(missing[0].result, ResultStatus::Unknown);
    assert_eq!(missing[0].status, FindingStatus::UnableToVerify);
    assert_eq!(missing[0].severity, Severity::Info);
    assert_eq!(missing[0].confidence, Confidence::Low);

    // Malformed system.files.checks (non-array) -> Unknown
    let malformed = rule
        .evaluate(
            &[evidence(scan_id, "system.files.checks", json!("bad"), now)],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(malformed.len(), 1);
    assert_eq!(malformed[0].result, ResultStatus::Unknown);

    // Permission-denied / unreadable file check -> Unknown (cannot claim healthy or corrupt)
    let denied = rule
        .evaluate(
            &[evidence(
                scan_id,
                "system.files.checks",
                json!([
                    {
                        "path": "/etc/fstab",
                        "status": "permission_denied",
                        "issue_count": 1,
                        "summary": "Permission denied while reading file contents.",
                        "backup_required": true
                    }
                ]),
                now,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0].result, ResultStatus::Unknown);

    // Unexpected recursive_permission_changes_allowed == true -> High Detected guard warning
    let recursive_guard = rule
        .evaluate(
            &[
                evidence(scan_id, "system.files.checks", json!([]), now),
                evidence(
                    scan_id,
                    "system.files.recursive_permission_changes_allowed",
                    json!(true),
                    now,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(recursive_guard.len(), 1);
    assert_eq!(recursive_guard[0].result, ResultStatus::Detected);
    assert_eq!(recursive_guard[0].severity, Severity::High);
}

#[tokio::test]
async fn system_file_integrity_rule_clean_checks_return_empty() {
    let rule = SystemFileIntegrityRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    let clean = rule
        .evaluate(
            &[
                evidence(
                    scan_id,
                    "system.files.checks",
                    json!([
                        {
                            "path": "/etc/fstab",
                            "status": "ok",
                            "issue_count": 0,
                            "summary": "Valid syntax and permissions.",
                            "backup_required": true
                        },
                        {
                            "path": "/etc/hosts",
                            "status": "ok",
                            "issue_count": 0,
                            "summary": "Valid syntax and permissions.",
                            "backup_required": true
                        }
                    ]),
                    now,
                ),
                evidence(scan_id, "system.files.issue_count", json!(0), now),
                evidence(scan_id, "system.files.broken_symlink_count", json!(0), now),
                evidence(
                    scan_id,
                    "system.files.permission_anomaly_count",
                    json!(0),
                    now,
                ),
                evidence(
                    scan_id,
                    "system.files.recursive_permission_changes_allowed",
                    json!(false),
                    now,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(clean.is_empty());
}

#[tokio::test]
async fn system_file_integrity_rule_detects_faults_with_honest_severities() {
    let rule = SystemFileIntegrityRule;
    let scan_id = ScanId::new();
    let now = 50_000;

    let checks_ev = evidence(
        scan_id,
        "system.files.checks",
        json!([
            {
                "path": "/etc/fstab",
                "status": "issues",
                "issue_count": 2,
                "summary": "Line 4 has invalid field count.",
                "backup_required": true
            },
            {
                "path": "/etc/resolv.conf",
                "status": "broken_symlink",
                "issue_count": 1,
                "summary": "Symlink target is missing or invalid.",
                "backup_required": true
            },
            {
                "path": "/etc/nsswitch.conf",
                "status": "insecure_permissions",
                "issue_count": 1,
                "summary": "File is world-writable (insecure permissions).",
                "backup_required": true
            }
        ]),
        now,
    );
    let checks_id = checks_ev.id;
    let faults = rule
        .evaluate(&[checks_ev], &ctx(scan_id, now))
        .await
        .unwrap();
    assert_eq!(faults.len(), 3);
    assert!(faults.iter().all(|f| f.result == ResultStatus::Detected));
    assert!(faults.iter().all(|f| f.evidence_ids.contains(&checks_id)));

    let keys: BTreeSet<&str> = faults
        .iter()
        .map(|f| f.deduplication_key.as_str())
        .collect();
    assert_eq!(keys.len(), 3);

    let fstab = faults
        .iter()
        .find(|f| finding_text(f).contains("/etc/fstab"))
        .expect("expected /etc/fstab finding");
    assert_eq!(fstab.severity, Severity::Medium);

    let resolv = faults
        .iter()
        .find(|f| finding_text(f).contains("/etc/resolv.conf"))
        .expect("expected /etc/resolv.conf finding");
    assert_eq!(resolv.severity, Severity::Medium);

    let nsswitch = faults
        .iter()
        .find(|f| finding_text(f).contains("/etc/nsswitch.conf"))
        .expect("expected /etc/nsswitch.conf finding");
    assert_eq!(nsswitch.severity, Severity::High);
    assert!(finding_text(nsswitch).contains("backup"));
    assert!(finding_text(nsswitch).contains("recursive"));
}

#[tokio::test]
async fn kernel_boot_health_rule_reports_missing_initramfs_driver_mismatch_taint_and_unknowns() {
    let rule = KernelBootHealthRule;
    assert_eq!(rule.id(), "boot.kernel.health");
    let scan_id = ScanId::new();
    let now = 50_000;

    // Missing evidence -> Unknown
    let missing = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].rule_id, "boot.kernel.health");
    assert_eq!(missing[0].result, ResultStatus::Unknown);
    assert_eq!(missing[0].status, FindingStatus::UnableToVerify);

    // Clean kernel/boot evidence -> empty findings
    let clean = rule
        .evaluate(
            &[
                evidence(
                    scan_id,
                    "boot.kernels.missing_initramfs_count",
                    json!(0),
                    now,
                ),
                evidence(scan_id, "boot.driver_mismatch_count", json!(0), now),
                evidence(scan_id, "boot.kernel.taint_value", json!(0), now),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(clean.is_empty());

    // Combined faults: missing initramfs (High), driver mismatch (Medium), non-zero taint (Info)
    let initramfs_ev = evidence(
        scan_id,
        "boot.kernels.missing_initramfs_count",
        json!(1),
        now,
    );
    let mismatch_ev = evidence(scan_id, "boot.driver_mismatch_count", json!(1), now);
    let taint_ev = evidence(scan_id, "boot.kernel.taint_value", json!(4096), now);
    let findings = rule
        .evaluate(
            &[
                initramfs_ev,
                evidence(
                    scan_id,
                    "boot.kernels.installed",
                    json!([
                        { "version": "6.8.0-45-generic", "has_initramfs": true, "is_running": true },
                        { "version": "6.8.0-44-generic", "has_initramfs": false, "is_running": false }
                    ]),
                    now,
                ),
                mismatch_ev,
                evidence(
                    scan_id,
                    "boot.driver_mismatches",
                    json!(["nvidia/550.100 (missing installed build for running kernel 6.8.0-45-generic)"]),
                    now,
                ),
                taint_ev,
                evidence(
                    scan_id,
                    "boot.kernel.taint_flags",
                    json!(["out_of_tree_module"]),
                    now,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();

    assert_eq!(findings.len(), 3);
    assert!(findings.iter().all(|f| f.result == ResultStatus::Detected));
    let keys: BTreeSet<&str> = findings
        .iter()
        .map(|f| f.deduplication_key.as_str())
        .collect();
    assert_eq!(keys.len(), 3);

    let initramfs = findings
        .iter()
        .find(|f| finding_text(f).contains("initramfs"))
        .expect("expected missing initramfs finding");
    assert_eq!(initramfs.severity, Severity::High);
    assert!(finding_text(initramfs).contains("6.8.0-44-generic"));

    let mismatch = findings
        .iter()
        .find(|f| finding_text(f).contains("nvidia/550.100"))
        .expect("expected driver mismatch finding");
    assert_eq!(mismatch.severity, Severity::Medium);

    let taint = findings
        .iter()
        .find(|f| finding_text(f).contains("taint"))
        .expect("expected kernel taint finding");
    assert_eq!(taint.severity, Severity::Info);
    assert!(finding_text(taint).contains("out_of_tree_module"));
}

#[tokio::test]
async fn kernel_downgrade_safety_rule_checks_viable_fallback_kernels() {
    let rule = KernelDowngradeSafetyRule;
    assert_eq!(rule.id(), "boot.kernel.downgrade_safety");
    let scan_id = ScanId::new();
    let now = 50_000;

    // Missing boot.kernels.installed -> Unknown
    let missing = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].rule_id, "boot.kernel.downgrade_safety");
    assert_eq!(missing[0].result, ResultStatus::Unknown);

    // Malformed boot.kernels.installed -> Unknown
    let malformed = rule
        .evaluate(
            &[evidence(
                scan_id,
                "boot.kernels.installed",
                json!("bad"),
                now,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(malformed.len(), 1);
    assert_eq!(malformed[0].result, ResultStatus::Unknown);

    // Only 1 viable kernel (second kernel lacks initramfs) -> Detected Medium
    let one_viable_ev = evidence(
        scan_id,
        "boot.kernels.installed",
        json!([
            { "version": "6.8.0-45-generic", "has_initramfs": true, "is_running": true },
            { "version": "6.8.0-44-generic", "has_initramfs": false, "is_running": false }
        ]),
        now,
    );
    let one_viable_id = one_viable_ev.id;
    let one_viable = rule
        .evaluate(&[one_viable_ev], &ctx(scan_id, now))
        .await
        .unwrap();
    assert_eq!(one_viable.len(), 1);
    assert_eq!(one_viable[0].result, ResultStatus::Detected);
    assert_eq!(one_viable[0].severity, Severity::Medium);
    assert_eq!(one_viable[0].evidence_ids, vec![one_viable_id]);
    assert!(finding_text(&one_viable[0]).contains("fallback"));

    // 0 viable kernels -> Detected Medium
    let zero_viable = rule
        .evaluate(
            &[evidence(scan_id, "boot.kernels.installed", json!([]), now)],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(zero_viable.len(), 1);
    assert_eq!(zero_viable[0].result, ResultStatus::Detected);
    assert_eq!(zero_viable[0].severity, Severity::Medium);

    // Duplicate version entries only count as 1 distinct viable kernel -> Detected Medium
    let duplicate_viable = rule
        .evaluate(
            &[evidence(
                scan_id,
                "boot.kernels.installed",
                json!([
                    { "version": "6.8.0-45-generic", "has_initramfs": true, "is_running": true },
                    { "version": "6.8.0-45-generic", "has_initramfs": true, "is_running": true }
                ]),
                now,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(duplicate_viable.len(), 1);
    assert_eq!(duplicate_viable[0].result, ResultStatus::Detected);
    assert_eq!(duplicate_viable[0].severity, Severity::Medium);

    // 2+ distinct viable kernels -> empty findings
    let two_viable = rule
        .evaluate(
            &[evidence(
                scan_id,
                "boot.kernels.installed",
                json!([
                    { "version": "6.8.0-45-generic", "has_initramfs": true, "is_running": true },
                    { "version": "6.8.0-44-generic", "has_initramfs": true, "is_running": false }
                ]),
                now,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(two_viable.is_empty());
}

#[tokio::test]
async fn bootloader_write_safety_rule_confirms_no_writes_or_warns_when_absent_or_true() {
    let rule = BootloaderWriteSafetyRule;
    assert_eq!(rule.id(), "boot.bootloader.write_guard");
    let scan_id = ScanId::new();
    let now = 50_000;

    // boot.bootloader_write_performed == false -> Info Detected confirming guard & requirements
    let safe_ev = evidence(
        scan_id,
        "boot.bootloader_write_performed",
        json!(false),
        now,
    );
    let safe_id = safe_ev.id;
    let safe = rule.evaluate(&[safe_ev], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(safe.len(), 1);
    assert_eq!(safe[0].rule_id, "boot.bootloader.write_guard");
    assert_eq!(safe[0].result, ResultStatus::Detected);
    assert_eq!(safe[0].severity, Severity::Info);
    assert_eq!(safe[0].evidence_ids, vec![safe_id]);
    let safe_text = finding_text(&safe[0]);
    assert!(
        safe_text.contains("no bootloader")
            && safe_text.contains("backup")
            && safe_text.contains("typed confirmation")
            && safe_text.contains("recovery"),
        "expected guard confirmation and safety requirements: {safe_text}"
    );

    // Absent -> Unknown warning
    let absent = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(absent.len(), 1);
    assert_eq!(absent[0].result, ResultStatus::Unknown);

    // Unexpected true -> High Detected warning
    let unexpected = rule
        .evaluate(
            &[evidence(
                scan_id,
                "boot.bootloader_write_performed",
                json!(true),
                now,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(unexpected.len(), 1);
    assert_eq!(unexpected[0].result, ResultStatus::Detected);
    assert_eq!(unexpected[0].severity, Severity::High);
}

#[test]
fn core_rules_for_category_wires_system_and_boot_kernel_rules() {
    let system_rules = core_rules_for_category(DiagnosticCategory::System);
    assert_eq!(system_rules.len(), 1);
    assert_eq!(system_rules[0].id(), "system.files.integrity");

    let boot_rules = core_rules_for_category(DiagnosticCategory::BootKernel);
    assert_eq!(boot_rules.len(), 3);
    let boot_ids: BTreeSet<&str> = boot_rules.iter().map(|rule| rule.id()).collect();
    assert_eq!(
        boot_ids,
        BTreeSet::from([
            "boot.kernel.health",
            "boot.kernel.downgrade_safety",
            "boot.bootloader.write_guard",
        ])
    );
}

#[tokio::test]
async fn kernel_rules_emit_unknown_when_boot_kernels_status_is_not_available() {
    let scan_id = ScanId::new();
    let now = 50_000;
    let downgrade_rule = KernelDowngradeSafetyRule;
    let health_rule = KernelBootHealthRule;

    for status in [json!("permission_denied"), json!("unavailable"), json!(42)] {
        let status_ev = evidence(scan_id, "boot.kernels.status", status, now);
        let status_id = status_ev.id;

        let downgrade_findings = downgrade_rule
            .evaluate(
                &[
                    status_ev.clone(),
                    evidence(scan_id, "boot.kernels.installed", json!([]), now),
                ],
                &ctx(scan_id, now),
            )
            .await
            .unwrap();
        assert_eq!(downgrade_findings.len(), 1);
        assert_eq!(downgrade_findings[0].result, ResultStatus::Unknown);
        assert_eq!(downgrade_findings[0].evidence_ids, vec![status_id]);

        let health_findings = health_rule
            .evaluate(
                &[
                    status_ev,
                    evidence(
                        scan_id,
                        "boot.kernels.missing_initramfs_count",
                        json!(0),
                        now,
                    ),
                    evidence(scan_id, "boot.driver_mismatch_count", json!(1), now),
                    evidence(scan_id, "boot.kernel.taint_value", json!(0), now),
                ],
                &ctx(scan_id, now),
            )
            .await
            .unwrap();
        let unknown = health_findings
            .iter()
            .find(|f| f.result == ResultStatus::Unknown)
            .expect("expected Unknown finding when boot.kernels.status != available");
        assert_eq!(unknown.evidence_ids, vec![status_id]);
        assert!(
            health_findings
                .iter()
                .any(|f| f.result == ResultStatus::Detected
                    && finding_text(f).contains("mismatch")),
            "driver mismatch check must still run when /boot status is unavailable"
        );
    }
}
