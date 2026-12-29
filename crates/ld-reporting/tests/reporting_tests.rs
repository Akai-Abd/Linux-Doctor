//! Automated redaction tests verifying zero secret or private-data leaks in exported reports.

use ld_domain::{
    Confidence, Evidence, EvidenceId, EvidenceSource, Finding, FindingId, FindingStatus,
    RedactionLevel, ResultStatus, ScanId, ScanStatus, ScanSummary, Severity, UnixMillis,
};
use ld_reporting::build_redacted_report;
use serde_json::json;

#[test]
fn redacts_secrets_paths_ips_macs_and_excludes_sensitive_evidence() {
    let scan_id = ScanId::new();
    let summary = ScanSummary {
        id: scan_id,
        status: ScanStatus::Completed,
        started_at: UnixMillis(1_000),
        completed_at: Some(UnixMillis(2_000)),
        collectors_total: 1,
        collectors_completed: 1,
        findings_total: 1,
        errors_total: 0,
    };
    let finding = Finding {
        id: FindingId::new(),
        scan_id,
        rule_id: "test.rule".to_owned(),
        rule_version: "1.0.0".to_owned(),
        title: "Issue for /home/bob/config".to_owned(),
        summary: "Failed connecting to 10.0.0.42 with Bearer abcdef123456".to_owned(),
        explanation: "Adapter mac=11:22:33:44:55:66 reported token=my_secret_tok".to_owned(),
        severity: Severity::Medium,
        confidence: Confidence::High,
        status: FindingStatus::Open,
        result: ResultStatus::Detected,
        evidence_ids: vec![],
        remediation_ids: vec![],
        detected_at: UnixMillis(1_500),
        updated_at: UnixMillis(1_500),
        deduplication_key: "k1".to_owned(),
        limitations: vec!["Check /home/bob/.config/app".to_owned()],
    };
    let evidence = vec![
        Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "c1".to_owned(),
            key: "net.note".to_owned(),
            value: json!("peer 192.168.10.5"),
            unit: None,
            observed_at: UnixMillis(1_500),
            source: EvidenceSource::Procfs,
            redaction: RedactionLevel::Public,
        },
        Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "c2".to_owned(),
            key: "auth.raw".to_owned(),
            value: json!("SUPER_PRIVATE_CREDENTIAL"),
            unit: None,
            observed_at: UnixMillis(1_500),
            source: EvidenceSource::Journal,
            redaction: RedactionLevel::Sensitive,
        },
    ];

    let report = build_redacted_report(&summary, &[finding], &evidence, UnixMillis(3_000));
    let encoded = serde_json::to_string(&report).unwrap();

    assert_eq!(report.schema_version, 1);
    assert!(!encoded.contains("bob"));
    assert!(!encoded.contains("10.0.0.42"));
    assert!(!encoded.contains("192.168.10.5"));
    assert!(!encoded.contains("11:22:33:44:55:66"));
    assert!(!encoded.contains("abcdef123456"));
    assert!(!encoded.contains("my_secret_tok"));
    assert!(!encoded.contains("SUPER_PRIVATE_CREDENTIAL"));
    assert_eq!(report.redaction_counts.excluded_evidence, 1);
    assert!(report.redaction_counts.home_paths >= 2);
    assert!(report.redaction_counts.ip_addresses >= 2);
    assert!(report.redaction_counts.mac_addresses >= 1);
    assert!(report.redaction_counts.secrets >= 2);
}

#[test]
fn redacts_json_object_keys_sensitive_key_names_and_excludes_local_only_evidence() {
    let scan_id = ScanId::new();
    let summary = ScanSummary {
        id: scan_id,
        status: ScanStatus::Completed,
        started_at: UnixMillis(1),
        completed_at: Some(UnixMillis(2)),
        collectors_total: 1,
        collectors_completed: 1,
        findings_total: 0,
        errors_total: 0,
    };
    let evidence = vec![
        Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "c1".to_owned(),
            key: "audit./home/carol/file".to_owned(),
            value: json!({
                "/home/dave/.ssh/id_ed25519": "192.0.2.7",
                "authorization_token": "RAW_CAP_TOKEN_ABC"
            }),
            unit: None,
            observed_at: UnixMillis(1),
            source: EvidenceSource::Procfs,
            redaction: RedactionLevel::Public,
        },
        Evidence {
            id: EvidenceId::new(),
            scan_id,
            collector_id: "c2".to_owned(),
            key: "local.detail".to_owned(),
            value: json!("LOCAL_ONLY_SECRET_XYZ"),
            unit: None,
            observed_at: UnixMillis(1),
            source: EvidenceSource::Procfs,
            redaction: RedactionLevel::LocalOnly,
        },
    ];
    let report = build_redacted_report(&summary, &[], &evidence, UnixMillis(3));
    let encoded = serde_json::to_string(&report).unwrap();
    for leaked in [
        "carol",
        "dave",
        "192.0.2.7",
        "RAW_CAP_TOKEN_ABC",
        "LOCAL_ONLY_SECRET_XYZ",
    ] {
        assert!(!encoded.contains(leaked), "leaked '{leaked}' in: {encoded}");
    }
    assert_eq!(report.redaction_counts.excluded_evidence, 1);
    assert!(report.redaction_counts.secrets >= 1);
}

#[test]
fn redacts_key_and_unit_for_non_public_evidence() {
    let scan_id = ScanId::new();
    let summary = ScanSummary {
        id: scan_id,
        status: ScanStatus::Completed,
        started_at: UnixMillis(1),
        completed_at: Some(UnixMillis(2)),
        collectors_total: 1,
        collectors_completed: 1,
        findings_total: 0,
        errors_total: 0,
    };
    let evidence = vec![Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "c1".to_owned(),
        key: "secret./home/eve/token=XYZ_123".to_owned(),
        value: json!("MUST_BE_EXCLUDED"),
        unit: Some("peer 192.168.1.50".to_owned()),
        observed_at: UnixMillis(1),
        source: EvidenceSource::Journal,
        redaction: RedactionLevel::Sensitive,
    }];
    let report = build_redacted_report(&summary, &[], &evidence, UnixMillis(3));
    let encoded = serde_json::to_string(&report).unwrap();
    for leaked in ["eve", "XYZ_123", "192.168.1.50", "MUST_BE_EXCLUDED"] {
        assert!(!encoded.contains(leaked), "leaked '{leaked}' in: {encoded}");
    }
    assert_eq!(report.redaction_counts.excluded_evidence, 1);
    assert!(report.redaction_counts.home_paths >= 1);
    assert!(report.redaction_counts.secrets >= 1);
    assert!(report.redaction_counts.ip_addresses >= 1);
}
