//! Integration tests for `ld-diagnostics` scan orchestration, partial isolation, and persistence.

use async_trait::async_trait;
use ld_collectors::{Collector, CollectorContext};
use ld_diagnostics::{default_concurrency, run_scan};
use ld_domain::{
    AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceId, EvidenceSource, RedactionLevel,
    ResultStatus, ScanRequest, ScanScope, ScanStatus, UnixMillis,
};
use ld_rules::{DiagnosticRule, LowAvailableMemoryRule};
use ld_storage::{ScanRepository, SqliteStorage};
use serde_json::json;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

struct FixedMemoryCollector {
    total: u64,
    avail: u64,
}

#[async_trait]
impl Collector for FixedMemoryCollector {
    fn id(&self) -> &'static str {
        "test.mem"
    }
    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::CpuMemory
    }
    async fn collect(
        &self,
        _request: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let now = UnixMillis(
            i64::try_from(
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_millis(),
            )
            .unwrap(),
        );
        Ok(vec![
            Evidence {
                id: EvidenceId::new(),
                scan_id: ctx.scan_id,
                collector_id: "test.mem".to_owned(),
                key: "memory.total_bytes".to_owned(),
                value: json!(self.total),
                unit: Some("bytes".to_owned()),
                observed_at: now,
                source: EvidenceSource::Procfs,
                redaction: RedactionLevel::Public,
            },
            Evidence {
                id: EvidenceId::new(),
                scan_id: ctx.scan_id,
                collector_id: "test.mem".to_owned(),
                key: "memory.available_bytes".to_owned(),
                value: json!(self.avail),
                unit: Some("bytes".to_owned()),
                observed_at: now,
                source: EvidenceSource::Procfs,
                redaction: RedactionLevel::Public,
            },
        ])
    }
}

struct FailingCollector;

#[async_trait]
impl Collector for FailingCollector {
    fn id(&self) -> &'static str {
        "test.fail"
    }
    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::CpuMemory
    }
    async fn collect(
        &self,
        _request: &ScanRequest,
        _ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        Err(AppError {
            code: ErrorCode::PermissionDenied,
            message: "denied".to_owned(),
            retryable: false,
            user_action: None,
            correlation_id: "test.fail".to_owned(),
            details: None,
        })
    }
}

#[test]
fn default_concurrency_is_bounded_between_4_and_8() {
    let c = default_concurrency();
    assert!((4..=8).contains(&c));
}

#[tokio::test]
async fn partial_collector_failure_retains_evidence_findings_and_reports_partial() {
    let repo = SqliteStorage::open_in_memory().unwrap();
    let req = ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::CpuMemory],
            device_ids: vec![],
        },
        requested_collectors: vec![],
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
    };
    let collectors: Vec<Arc<dyn Collector>> = vec![
        Arc::new(FixedMemoryCollector {
            total: 1000,
            avail: 100,
        }),
        Arc::new(FailingCollector),
    ];
    let rules: Vec<Arc<dyn DiagnosticRule>> = vec![Arc::new(LowAvailableMemoryRule::default())];

    let out = run_scan(&req, &collectors, &rules, &repo, "fedora")
        .await
        .unwrap();

    assert_eq!(out.summary.status, ScanStatus::Partial);
    assert_eq!(out.summary.collectors_total, 2);
    assert_eq!(out.summary.collectors_completed, 1);
    assert_eq!(out.summary.errors_total, 1);
    assert_eq!(out.coverage.failed_checks, 1);
    assert_eq!(out.findings.len(), 1);
    assert_eq!(out.findings[0].result, ResultStatus::Detected);

    let stored = repo.get_scan(out.summary.id).await.unwrap().unwrap();
    assert_eq!(stored.status, ScanStatus::Partial);
    assert_eq!(repo.list_findings(out.summary.id).await.unwrap().len(), 1);
}

#[tokio::test]
async fn deduplicates_unknown_findings_distinctly_by_missing_key_and_counts_after_dedupe() {
    let repo = SqliteStorage::open_in_memory().unwrap();
    let req = ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![],
            device_ids: vec![],
        },
        requested_collectors: vec![],
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
    };
    let r1: Arc<dyn DiagnosticRule> = Arc::new(ld_rules::UnsupportedDistributionRule::default());
    let r2: Arc<dyn DiagnosticRule> = Arc::new(ld_rules::LowAvailableMemoryRule::default());
    let out = run_scan(&req, &[], &[r1, r2], &repo, "fedora")
        .await
        .unwrap();

    assert_eq!(out.findings.len(), 2);
    assert_eq!(out.coverage.unknown_checks, 2);
}
