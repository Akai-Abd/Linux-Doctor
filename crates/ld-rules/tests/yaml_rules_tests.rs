//! Tests for declarative YAML rules, unknown operator rejection, and catalog integrity.

use ld_domain::{
    Confidence, ErrorCode, Evidence, EvidenceId, EvidenceSource, RedactionLevel, ResultStatus,
    ScanId, Severity, UnixMillis,
};
use ld_rules::{DiagnosticRule, RuleContext, yaml::YamlRule};
use serde_json::json;
use std::fs;

#[tokio::test]
async fn evaluates_yaml_rule_positive_negative_missing_and_stale() {
    let yaml = r#"
id: audio.pipewire.user_service_inactive
version: "1.0.0"
category: audio
requires:
  - key: service.user.pipewire.active
    max_age_seconds: 30
when:
  all:
    - key: service.user.pipewire.active
      equals: false
severity: medium
confidence: high
result: detected
finding:
  title: "PipeWire user service is inactive"
  summary: "The user audio service is not active."
"#;
    let rule = YamlRule::from_yaml(yaml).unwrap();
    let scan_id = ScanId::new();
    let ctx = RuleContext {
        scan_id,
        now: UnixMillis(100_000),
        platform_id: "fedora".to_owned(),
    };
    let make_ev = |val: serde_json::Value, ts: i64| Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "test".to_owned(),
        key: "service.user.pipewire.active".to_owned(),
        value: val,
        unit: None,
        observed_at: UnixMillis(ts),
        source: EvidenceSource::Procfs,
        redaction: RedactionLevel::Public,
    };

    let detected = rule
        .evaluate(&[make_ev(json!(false), 90_000)], &ctx)
        .await
        .unwrap();
    assert_eq!(detected.len(), 1);
    assert_eq!(detected[0].result, ResultStatus::Detected);
    assert_eq!(detected[0].severity, Severity::Medium);
    assert_eq!(detected[0].confidence, Confidence::High);

    let healthy = rule
        .evaluate(&[make_ev(json!(true), 90_000)], &ctx)
        .await
        .unwrap();
    assert!(healthy.is_empty());

    let stale = rule
        .evaluate(&[make_ev(json!(false), 10_000)], &ctx)
        .await
        .unwrap();
    assert_eq!(stale[0].result, ResultStatus::Unknown);

    let missing = rule.evaluate(&[], &ctx).await.unwrap();
    assert_eq!(missing[0].result, ResultStatus::Unknown);
}

#[test]
fn rejects_unknown_yaml_operator() {
    let bad = r#"
id: evil.rule
version: "1.0.0"
category: system
requires:
  - key: os.id
    max_age_seconds: 60
when:
  all:
    - key: os.id
      shell_exec: "rm -rf /"
severity: high
confidence: high
result: detected
finding:
  title: "Bad"
  summary: "Bad"
"#;
    assert_eq!(
        YamlRule::from_yaml(bad).unwrap_err().code,
        ErrorCode::RuleEvaluationFailed
    );
}

#[test]
fn all_checked_in_catalog_yaml_rules_parse_cleanly() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../rules/catalog");
    let mut count = 0;
    for entry in fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().and_then(|s| s.to_str()) == Some("yaml") {
            let content = fs::read_to_string(&path).unwrap();
            YamlRule::from_yaml(&content)
                .unwrap_or_else(|e| panic!("failed parsing {}: {}", path.display(), e.message));
            count += 1;
        }
    }
    assert_eq!(count, 8, "expected 8 YAML rules (+ 2 compiled = 10 total)");
}

#[tokio::test]
async fn rejects_nan_contradictory_and_undeclared_when_keys_and_handles_type_mismatch() {
    let nan_rule = r#"
id: bad.nan
version: "1.0.0"
category: system
requires: [{ key: cpu.load, max_age_seconds: 10 }]
when: { key: cpu.load, gt: .nan }
severity: high
confidence: high
result: detected
finding: { title: "t", summary: "s" }
"#;
    assert_eq!(
        YamlRule::from_yaml(nan_rule).unwrap_err().code,
        ErrorCode::RuleEvaluationFailed
    );

    let contra = r#"
id: bad.contra
version: "1.0.0"
category: system
requires: [{ key: os.id, max_age_seconds: 10 }]
when: { key: os.id, exists: false, equals: "ubuntu" }
severity: low
confidence: high
result: detected
finding: { title: "t", summary: "s" }
"#;
    assert_eq!(
        YamlRule::from_yaml(contra).unwrap_err().code,
        ErrorCode::RuleEvaluationFailed
    );

    let undeclared = r#"
id: bad.undeclared
version: "1.0.0"
category: system
requires: [{ key: os.id, max_age_seconds: 10 }]
when: { not: { key: other.key, equals: true } }
severity: low
confidence: high
result: detected
finding: { title: "t", summary: "s" }
"#;
    assert_eq!(
        YamlRule::from_yaml(undeclared).unwrap_err().code,
        ErrorCode::RuleEvaluationFailed
    );

    // not_equals: [] must NOT treat null/string malformed evidence as a Detected match
    let ro_rule = YamlRule::from_yaml(
        r#"
id: storage.mount.readonly_detected
version: "1.0.0"
category: storage
requires: [{ key: storage.readonly_mounts, max_age_seconds: 60 }]
when: { key: storage.readonly_mounts, not_equals: [] }
severity: high
confidence: high
result: detected
finding: { title: "ro", summary: "ro" }
"#,
    )
    .unwrap();
    let scan_id = ScanId::new();
    let ctx = RuleContext {
        scan_id,
        now: UnixMillis(100_000),
        platform_id: "ubuntu".to_owned(),
    };
    let null_ev = Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: "c".to_owned(),
        key: "storage.readonly_mounts".to_owned(),
        value: serde_json::Value::Null,
        unit: None,
        observed_at: UnixMillis(99_000),
        source: EvidenceSource::Procfs,
        redaction: RedactionLevel::Public,
    };
    assert!(ro_rule.evaluate(&[null_ev], &ctx).await.unwrap().is_empty());
}
