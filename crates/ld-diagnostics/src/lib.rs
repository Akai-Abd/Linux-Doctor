//! Bounded async diagnostic scan orchestrator and coverage tracking (TDD §7.1–§7.7).

use ld_collectors::{Collector, CollectorContext};
use ld_domain::{
    AppError, ErrorCode, Evidence, Finding, ScanCoverage, ScanId, ScanRequest, ScanStatus,
    ScanSummary, UnixMillis,
};
use ld_rules::{DiagnosticRule, RuleContext};
use ld_storage::ScanRepository;
use std::collections::HashSet;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;

/// Output of a completed, partial, or failed diagnostic scan run.
#[derive(Debug, Clone)]
pub struct ScanOutput {
    /// Persisted scan summary record.
    pub summary: ScanSummary,
    /// Separate diagnostic coverage counters.
    pub coverage: ScanCoverage,
    /// Deduplicated findings produced during evaluation.
    pub findings: Vec<Finding>,
}

/// Returns default bounded collector concurrency: `max(4, min(8, available_parallelism))`.
pub fn default_concurrency() -> usize {
    std::thread::available_parallelism()
        .map_or(4, NonZeroUsize::get)
        .clamp(4, 8)
}

/// Executes a bounded read-only scan, persisting initial `Running`, evidence, findings, and final status.
///
/// # Errors
///
/// Returns `InvalidArgument` on zero timeout or repository persistence errors.
pub async fn run_scan(
    request: &ScanRequest,
    collectors: &[Arc<dyn Collector>],
    rules: &[Arc<dyn DiagnosticRule>],
    repo: &dyn ScanRepository,
    platform_id: &str,
) -> Result<ScanOutput, AppError> {
    if request.timeout_ms == 0 {
        return Err(AppError {
            code: ErrorCode::InvalidArgument,
            message: "Scan timeout must be greater than zero milliseconds.".to_owned(),
            retryable: false,
            user_action: None,
            correlation_id: "ld-diagnostics".to_owned(),
            details: None,
        });
    }

    let scan_id = ScanId::new();
    let started_at = now_unix_millis();
    let selected = select_collectors(request, collectors);
    let selected_len = selected.len();
    let collectors_total = u32::try_from(selected_len).unwrap_or(u32::MAX);

    let initial = ScanSummary {
        id: scan_id,
        status: ScanStatus::Running,
        started_at,
        completed_at: None,
        collectors_total,
        collectors_completed: 0,
        findings_total: 0,
        errors_total: 0,
    };
    repo.create_scan(&initial).await?;

    let (all_evidence, completed, mut failed) =
        run_collectors_bounded(scan_id, request, selected).await;
    if let Err(err) = repo.save_evidence(&all_evidence).await {
        mark_scan_failed(repo, initial, failed.saturating_add(1)).await;
        return Err(err);
    }

    let rule_ctx = RuleContext {
        scan_id,
        now: now_unix_millis(),
        platform_id: platform_id.to_owned(),
    };
    let (raw_findings, rule_errors) = evaluate_rules(rules, &all_evidence, &rule_ctx).await;
    failed = failed.saturating_add(rule_errors);

    let findings = deduplicate_findings(raw_findings);
    let unknown_checks = u32::try_from(
        findings
            .iter()
            .filter(|f| f.result == ld_domain::ResultStatus::Unknown)
            .count(),
    )
    .unwrap_or(u32::MAX);

    if let Err(err) = repo.save_findings(&findings).await {
        mark_scan_failed(repo, initial, failed.saturating_add(1)).await;
        return Err(err);
    }

    let status = if collectors_total > 0 && completed == 0 {
        ScanStatus::Failed
    } else if failed > 0 {
        ScanStatus::Partial
    } else {
        ScanStatus::Completed
    };

    let summary = ScanSummary {
        id: scan_id,
        status,
        started_at,
        completed_at: Some(now_unix_millis()),
        collectors_total,
        collectors_completed: completed,
        findings_total: u32::try_from(findings.len()).unwrap_or(u32::MAX),
        errors_total: failed,
    };
    if let Err(err) = repo.finish_scan(&summary).await {
        mark_scan_failed(repo, initial, failed.saturating_add(1)).await;
        return Err(err);
    }

    let coverage = ScanCoverage {
        requested_checks: collectors_total,
        completed_checks: completed,
        skipped_checks: u32::try_from(collectors.len().saturating_sub(selected_len))
            .unwrap_or(u32::MAX),
        failed_checks: failed,
        unknown_checks,
    };

    Ok(ScanOutput {
        summary,
        coverage,
        findings,
    })
}

async fn mark_scan_failed(repo: &dyn ScanRepository, initial: ScanSummary, errors_total: u32) {
    let failed_summary = ScanSummary {
        status: ScanStatus::Failed,
        completed_at: Some(now_unix_millis()),
        errors_total,
        ..initial
    };
    let _ = repo.finish_scan(&failed_summary).await;
}

async fn run_collectors_bounded(
    scan_id: ScanId,
    request: &ScanRequest,
    selected: Vec<Arc<dyn Collector>>,
) -> (Vec<Evidence>, u32, u32) {
    let semaphore = Arc::new(Semaphore::new(default_concurrency()));
    let mut handles = Vec::with_capacity(selected.len());
    for collector in selected {
        let permit = Arc::clone(&semaphore);
        let req_clone = request.clone();
        let ctx = CollectorContext {
            scan_id,
            timeout_ms: request.timeout_ms,
            local_sensitive_collection: request.include_sensitive_local_evidence,
        };
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await;
            collector.collect(&req_clone, &ctx).await
        }));
    }

    let mut all_evidence = Vec::new();
    let mut completed: u32 = 0;
    let mut failed: u32 = 0;
    for handle in handles {
        match handle.await {
            Ok(Ok(records)) => {
                completed = completed.saturating_add(1);
                all_evidence.extend(records);
            }
            Ok(Err(_)) | Err(_) => {
                failed = failed.saturating_add(1);
            }
        }
    }
    (all_evidence, completed, failed)
}

async fn evaluate_rules(
    rules: &[Arc<dyn DiagnosticRule>],
    evidence: &[Evidence],
    ctx: &RuleContext,
) -> (Vec<Finding>, u32) {
    let mut raw_findings = Vec::new();
    let mut errors: u32 = 0;
    for rule in rules {
        match rule.evaluate(evidence, ctx).await {
            Ok(found) => raw_findings.extend(found),
            Err(_) => {
                errors = errors.saturating_add(1);
            }
        }
    }
    (raw_findings, errors)
}

fn select_collectors(
    request: &ScanRequest,
    collectors: &[Arc<dyn Collector>],
) -> Vec<Arc<dyn Collector>> {
    collectors
        .iter()
        .filter(|collector| {
            let category_match = request.scope.categories.is_empty()
                || request.scope.categories.contains(&collector.category());
            let id_match = request.requested_collectors.is_empty()
                || request
                    .requested_collectors
                    .iter()
                    .any(|id| id == collector.id());
            category_match && id_match
        })
        .cloned()
        .collect()
}

fn deduplicate_findings(findings: Vec<Finding>) -> Vec<Finding> {
    let mut seen = HashSet::new();
    findings
        .into_iter()
        .filter(|f| seen.insert(f.deduplication_key.clone()))
        .collect()
}

fn now_unix_millis() -> UnixMillis {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_millis()).ok())
        .unwrap_or(0);
    UnixMillis(millis)
}
