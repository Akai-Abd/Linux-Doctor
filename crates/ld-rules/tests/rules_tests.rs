//! Golden tests for deterministic Appendix B rules (`ld-rules`).

use ld_domain::{
    Confidence, Evidence, EvidenceId, EvidenceSource, RedactionLevel, ResultStatus, ScanId,
    Severity, UnixMillis,
};
use ld_rules::{
    DiagnosticRule, LowAvailableMemoryRule, RuleContext, UnsupportedDistributionRule,
    deduplication_key, is_fresh,
};
use serde_json::json;

fn evidence(scan_id: ScanId, key: &str, value: serde_json::Value, observed_at: i64) -> Evidence {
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
        platform_id: "test".to_owned(),
    }
}

#[test]
fn freshness_and_deduplication_are_deterministic() {
    assert!(is_fresh(UnixMillis(10_000), UnixMillis(14_000), 5_000));
    assert!(!is_fresh(UnixMillis(10_000), UnixMillis(16_000), 5_000));
    assert!(!is_fresh(UnixMillis(20_000), UnixMillis(10_000), 5_000));

    let k1 = deduplication_key("system.memory.low_available", "host");
    let k2 = deduplication_key("system.memory.low_available", "host");
    let k3 = deduplication_key("system.memory.low_available", "other");
    assert!(!k1.is_empty());
    assert_eq!(k1, k2);
    assert_ne!(k1, k3);
}

#[tokio::test]
async fn unsupported_distribution_rule_handles_supported_unsupported_missing_and_stale() {
    let rule = UnsupportedDistributionRule::default_policy();
    let scan_id = ScanId::new();
    let now = 100_000_000;

    // Supported distro -> no finding
    let ok = rule
        .evaluate(
            &[evidence(scan_id, "os.id", json!("fedora"), now - 1_000)],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(ok.is_empty());

    // Unsupported distro -> Detected finding citing exact evidence ID
    let ev = evidence(scan_id, "os.id", json!("customos"), now - 1_000);
    let ev_id = ev.id;
    let found = rule.evaluate(&[ev], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].rule_id, "system.os.unsupported_distribution");
    assert_eq!(found[0].result, ResultStatus::Detected);
    assert_eq!(found[0].confidence, Confidence::High);
    assert_eq!(found[0].severity, Severity::Medium);
    assert_eq!(found[0].evidence_ids, vec![ev_id]);

    // Missing evidence -> Unknown (never silently healthy)
    let missing = rule.evaluate(&[], &ctx(scan_id, now)).await.unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].result, ResultStatus::Unknown);
    assert_eq!(missing[0].confidence, Confidence::Low);
    assert!(!missing[0].limitations.is_empty());

    // Stale evidence (> 24h) -> Unknown
    let stale = rule
        .evaluate(
            &[evidence(
                scan_id,
                "os.id",
                json!("fedora"),
                now - 90_000_000,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].result, ResultStatus::Unknown);
}

#[tokio::test]
async fn low_available_memory_rule_handles_thresholds_missing_and_stale() {
    let rule = LowAvailableMemoryRule::default_thresholds();
    let scan_id = ScanId::new();
    let now = 50_000;

    // 50% available -> healthy (no finding)
    let healthy = rule
        .evaluate(
            &[
                evidence(scan_id, "memory.total_bytes", json!(1000_u64), now - 1_000),
                evidence(
                    scan_id,
                    "memory.available_bytes",
                    json!(500_u64),
                    now - 1_000,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert!(healthy.is_empty());

    // 15% available -> Medium Detected
    let med_total = evidence(scan_id, "memory.total_bytes", json!(1000_u64), now - 500);
    let med_avail = evidence(scan_id, "memory.available_bytes", json!(150_u64), now - 500);
    let med_ids = vec![med_total.id, med_avail.id];
    let med = rule
        .evaluate(&[med_total, med_avail], &ctx(scan_id, now))
        .await
        .unwrap();
    assert_eq!(med.len(), 1);
    assert_eq!(med[0].result, ResultStatus::Detected);
    assert_eq!(med[0].severity, Severity::Medium);
    assert_eq!(med[0].confidence, Confidence::High);
    assert_eq!(med[0].evidence_ids, med_ids);

    // 5% available -> High Detected with hardware disclaimer limitation
    let high = rule
        .evaluate(
            &[
                evidence(scan_id, "memory.total_bytes", json!(1000_u64), now - 500),
                evidence(scan_id, "memory.available_bytes", json!(50_u64), now - 500),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(high.len(), 1);
    assert_eq!(high[0].severity, Severity::High);
    assert!(!high[0].limitations.is_empty());

    // Stale (> 5s) -> Unknown
    let stale = rule
        .evaluate(
            &[
                evidence(scan_id, "memory.total_bytes", json!(1000_u64), now - 10_000),
                evidence(
                    scan_id,
                    "memory.available_bytes",
                    json!(500_u64),
                    now - 10_000,
                ),
            ],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].result, ResultStatus::Unknown);

    // Missing MemAvailable -> Unknown
    let missing = rule
        .evaluate(
            &[evidence(
                scan_id,
                "memory.total_bytes",
                json!(1000_u64),
                now - 500,
            )],
            &ctx(scan_id, now),
        )
        .await
        .unwrap();
    assert_eq!(missing.len(), 1);
    assert_eq!(missing[0].result, ResultStatus::Unknown);
}
