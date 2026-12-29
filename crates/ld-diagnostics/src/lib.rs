//! Bounded async diagnostic scan orchestrator and coverage tracking (TDD §7.1–§7.7).

pub mod correlation;

pub use correlation::{
    CAUSATION_DISCLAIMER, CORRELATION_ENGINE_MODE, CorrelationChain, CorrelationReport,
    CorrelationRole, CorrelationStep, correlate_findings,
};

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
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::{Notify, Semaphore};

/// Cooperative cancellation token passed into [`run_scan_cancellable`].
#[derive(Debug, Clone, Default)]
pub struct ScanCancellation {
    cancelled: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl ScanCancellation {
    /// Creates a new active cancellation signal.
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests cooperative cancellation of the associated scan.
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
        self.notify.notify_waiters();
    }

    /// Returns `true` once cancellation has been requested.
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Acquire)
    }

    /// Exposes the underlying atomic cancellation flag for synchronous cooperative checks.
    pub fn raw_flag(&self) -> &AtomicBool {
        &self.cancelled
    }

    /// Waits until cancellation has been requested without losing concurrent wakeups.
    pub async fn cancelled(&self) {
        loop {
            let notified = self.notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.is_cancelled() {
                return;
            }
            notified.await;
        }
    }
}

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
    run_scan_cancellable(request, collectors, rules, repo, platform_id, None).await
}

/// Executes a bounded read-only scan with cooperative mid-flight cancellation.
///
/// When cancelled after creating the initial `Running` row, aborts remaining spawned
/// collector tasks and persists `ScanStatus::Cancelled` before returning `OperationCancelled`.
///
/// # Errors
///
/// Returns `InvalidArgument` on zero timeout, `OperationCancelled` when cancelled,
/// or repository persistence errors.
pub async fn run_scan_cancellable(
    request: &ScanRequest,
    collectors: &[Arc<dyn Collector>],
    rules: &[Arc<dyn DiagnosticRule>],
    repo: &dyn ScanRepository,
    platform_id: &str,
    cancel: Option<&ScanCancellation>,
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
    if cancel.is_some_and(ScanCancellation::is_cancelled) {
        return Err(cancelled_error("Scan cancelled before collectors started."));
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

    let (all_evidence, completed, mut failed, was_cancelled) =
        run_collectors_bounded(scan_id, request, selected, cancel).await;
    if was_cancelled || cancel.is_some_and(ScanCancellation::is_cancelled) {
        mark_scan_cancelled(repo, initial, completed, failed).await;
        return Err(cancelled_error("Scan cancelled safely before completion."));
    }
    if let Err(err) = repo.save_evidence(&all_evidence).await {
        mark_scan_failed(repo, initial, failed.saturating_add(1)).await;
        return Err(err);
    }
    if cancel.is_some_and(ScanCancellation::is_cancelled) {
        mark_scan_cancelled(repo, initial, completed, failed).await;
        return Err(cancelled_error("Scan cancelled before rule evaluation."));
    }

    let eval_now = now_unix_millis();
    let (raw_findings, rule_errors) = evaluate_rules(
        rules,
        scan_id,
        platform_id,
        &all_evidence,
        started_at,
        eval_now,
    )
    .await;
    failed = failed.saturating_add(rule_errors);
    if cancel.is_some_and(ScanCancellation::is_cancelled) {
        mark_scan_cancelled(repo, initial, completed, failed).await;
        return Err(cancelled_error(
            "Scan cancelled before persisting findings.",
        ));
    }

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

    finalize_scan(
        repo,
        initial,
        collectors.len().saturating_sub(selected_len),
        completed,
        failed,
        unknown_checks,
        findings,
    )
    .await
}

async fn finalize_scan(
    repo: &dyn ScanRepository,
    initial: ScanSummary,
    skipped_len: usize,
    completed: u32,
    failed: u32,
    unknown_checks: u32,
    findings: Vec<Finding>,
) -> Result<ScanOutput, AppError> {
    let status = if initial.collectors_total > 0 && completed == 0 {
        ScanStatus::Failed
    } else if failed > 0 {
        ScanStatus::Partial
    } else {
        ScanStatus::Completed
    };

    let summary = ScanSummary {
        status,
        completed_at: Some(now_unix_millis()),
        collectors_completed: completed,
        findings_total: u32::try_from(findings.len()).unwrap_or(u32::MAX),
        errors_total: failed,
        ..initial
    };
    if let Err(err) = repo.finish_scan(&summary).await {
        mark_scan_failed(repo, initial, failed.saturating_add(1)).await;
        return Err(err);
    }

    let coverage = ScanCoverage {
        requested_checks: initial.collectors_total,
        completed_checks: completed,
        skipped_checks: u32::try_from(skipped_len).unwrap_or(u32::MAX),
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

async fn mark_scan_cancelled(
    repo: &dyn ScanRepository,
    initial: ScanSummary,
    collectors_completed: u32,
    errors_total: u32,
) {
    let cancelled_summary = ScanSummary {
        status: ScanStatus::Cancelled,
        completed_at: Some(now_unix_millis()),
        collectors_completed,
        errors_total,
        ..initial
    };
    let _ = repo.finish_scan(&cancelled_summary).await;
}

fn cancelled_error(message: &str) -> AppError {
    AppError {
        code: ErrorCode::OperationCancelled,
        message: message.to_owned(),
        retryable: true,
        user_action: Some("Start a new scan when ready.".to_owned()),
        correlation_id: "ld-diagnostics".to_owned(),
        details: None,
    }
}

async fn run_collectors_bounded(
    scan_id: ScanId,
    request: &ScanRequest,
    selected: Vec<Arc<dyn Collector>>,
    cancel: Option<&ScanCancellation>,
) -> (Vec<Evidence>, u32, u32, bool) {
    let semaphore = Arc::new(Semaphore::new(default_concurrency()));
    let mut handles = Vec::with_capacity(selected.len());
    for collector in selected {
        let permit = Arc::clone(&semaphore);
        let req_clone = request.clone();
        let ctx = CollectorContext {
            scan_id,
            timeout_ms: request.timeout_ms,
            local_sensitive_collection: request.include_sensitive_local_evidence,
            allow_network_probes: request.allow_network_probes,
        };
        handles.push(tokio::spawn(async move {
            let _guard = permit.acquire().await;
            collector.collect(&req_clone, &ctx).await
        }));
    }

    let mut all_evidence = Vec::new();
    let mut completed: u32 = 0;
    let mut failed: u32 = 0;
    for idx in 0..handles.len() {
        let outcome = if let Some(token) = cancel {
            let mut cancelled = false;
            let res = tokio::select! {
                () = token.cancelled() => {
                    cancelled = true;
                    None
                }
                result = &mut handles[idx] => Some(result),
            };
            if cancelled {
                for remaining in &handles[idx..] {
                    remaining.abort();
                }
                return (all_evidence, completed, failed, true);
            }
            match res {
                Some(result) => result,
                None => continue,
            }
        } else {
            (&mut handles[idx]).await
        };
        match outcome {
            Ok(Ok(records)) => {
                completed = completed.saturating_add(1);
                all_evidence.extend(records);
            }
            Ok(Err(_)) | Err(_) => {
                failed = failed.saturating_add(1);
            }
        }
    }
    (all_evidence, completed, failed, false)
}

async fn evaluate_rules(
    rules: &[Arc<dyn DiagnosticRule>],
    scan_id: ScanId,
    platform_id: &str,
    evidence: &[Evidence],
    started_at: UnixMillis,
    eval_now: UnixMillis,
) -> (Vec<Finding>, u32) {
    let mut raw_findings = Vec::new();
    let mut errors: u32 = 0;
    for rule in rules {
        // Measure freshness against the latest in-scan observation for this rule's keys so slow
        // sibling collectors do not age out fresh evidence, while pre-scan stale data still fails.
        let now = rule_evaluation_now(rule.as_ref(), evidence, started_at, eval_now);
        let ctx = RuleContext {
            scan_id,
            now,
            platform_id: platform_id.to_owned(),
        };
        match rule.evaluate(evidence, &ctx).await {
            Ok(found) => raw_findings.extend(found),
            Err(_) => {
                errors = errors.saturating_add(1);
            }
        }
    }
    (raw_findings, errors)
}

fn rule_evaluation_now(
    rule: &dyn DiagnosticRule,
    evidence: &[Evidence],
    started_at: UnixMillis,
    eval_now: UnixMillis,
) -> UnixMillis {
    rule.required_evidence_keys()
        .into_iter()
        .filter_map(|key| {
            evidence
                .iter()
                .filter(|ev| ev.key == key)
                .max_by_key(|ev| ev.observed_at.0)
        })
        .map(|ev| ev.observed_at)
        .filter(|ts| ts.0 >= started_at.0 && ts.0 <= eval_now.0)
        .max()
        .unwrap_or(eval_now)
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

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use ld_domain::{EvidenceId, EvidenceSource, RedactionLevel};
    use serde_json::json;

    struct DummyRule(&'static [&'static str]);

    #[async_trait]
    impl DiagnosticRule for DummyRule {
        fn id(&self) -> &'static str {
            "test.dummy"
        }
        fn version(&self) -> &'static str {
            "1.0.0"
        }
        fn required_evidence_keys(&self) -> Vec<&str> {
            self.0.to_vec()
        }
        async fn evaluate(
            &self,
            _evidence: &[Evidence],
            _ctx: &RuleContext,
        ) -> Result<Vec<Finding>, AppError> {
            Ok(Vec::new())
        }
    }

    fn make_ev(key: &str, observed_at: i64) -> Evidence {
        Evidence {
            id: EvidenceId::new(),
            scan_id: ScanId::new(),
            collector_id: "system.cpu_memory".to_owned(),
            key: key.to_owned(),
            value: json!(1),
            unit: None,
            observed_at: UnixMillis(observed_at),
            source: EvidenceSource::Procfs,
            redaction: RedactionLevel::Public,
        }
    }

    #[test]
    fn rule_evaluation_now_uses_in_scan_timestamp_and_rejects_prescan_stale() {
        let rule = DummyRule(&["memory.total_bytes", "memory.available_bytes"]);
        let started = UnixMillis(10_000);
        let eval_now = UnixMillis(25_000);

        let fresh = vec![
            make_ev("memory.total_bytes", 10_050),
            make_ev("memory.available_bytes", 10_050),
        ];
        assert_eq!(
            rule_evaluation_now(&rule, &fresh, started, eval_now),
            UnixMillis(10_050)
        );

        let stale = vec![
            make_ev("memory.total_bytes", 2_000),
            make_ev("memory.available_bytes", 2_000),
        ];
        assert_eq!(
            rule_evaluation_now(&rule, &stale, started, eval_now),
            eval_now
        );

        let skewed = vec![
            make_ev("memory.total_bytes", 10_050),
            make_ev("memory.available_bytes", 20_000),
        ];
        assert_eq!(
            rule_evaluation_now(&rule, &skewed, started, eval_now),
            UnixMillis(20_000)
        );
    }
}
