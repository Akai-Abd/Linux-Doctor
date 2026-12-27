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
