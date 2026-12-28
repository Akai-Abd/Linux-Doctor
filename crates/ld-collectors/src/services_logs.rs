//! Bounded, read-only service manager and journal warning diagnostics.

use crate::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeOutput, ProbeRequest, ProbeRunner,
    ProbeStatus, SystemProbeRunner, emit_probe_evidence, resolve_allowlisted_binary,
};
use crate::system_collectors::run_bounded;
use crate::{
    Collector, CollectorContext, make_evidence_with_redaction, make_evidence_with_source,
    now_unix_millis, run_probe_bounded,
};
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{
    AppError, DiagnosticCategory, Evidence, EvidenceSource, RedactionLevel, ScanId, ScanRequest,
    UnixMillis,
};
use ld_platform::detect_init_system;
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Maximum number of warning lines retained from `journalctl`.
pub const MAX_JOURNAL_LINES: usize = 50;

const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Collects init-system markers, failed vs disabled systemd units, and bounded redacted journal warnings.
#[derive(Clone)]
pub struct ServicesCollector {
    root: PathBuf,
    runner: Arc<dyn ProbeRunner>,
}

impl fmt::Debug for ServicesCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ServicesCollector")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl ServicesCollector {
    /// Creates a collector targeting `/` with [`SystemProbeRunner`].
    pub fn new() -> Self {
        Self::with_probe_runner("/", Arc::new(SystemProbeRunner))
    }

    /// Creates a fixture-isolated collector targeting `root` with [`NoopProbeRunner`].
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self::with_probe_runner(root, Arc::new(NoopProbeRunner))
    }

    /// Creates a collector with an explicit [`ProbeRunner`] for mock or host execution.
    pub fn with_probe_runner(root: impl Into<PathBuf>, runner: Arc<dyn ProbeRunner>) -> Self {
        Self {
            root: root.into(),
            runner,
        }
    }
}

impl Default for ServicesCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for ServicesCollector {
    fn id(&self) -> &'static str {
        "system.services"
    }

    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::Services
    }

    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let started = Instant::now();
        let root = self.root.clone();
        let scan_id = ctx.scan_id;
        let observed_at = now_unix_millis();

        let mut records = run_bounded(ctx.timeout_ms, move || {
            let init = detect_init_system(&root);
            Ok(vec![make_evidence_with_source(
                scan_id,
                "system.services",
                "service.init_system",
                serde_json::to_value(init).unwrap_or_else(|_| json!("unknown")),
                None,
                observed_at,
                EvidenceSource::Procfs,
            )])
        })
        .await?;

        self.collect_systemd_units(scan_id, observed_at, started, ctx.timeout_ms, &mut records)
            .await;
        self.collect_journal_warnings(scan_id, observed_at, started, ctx.timeout_ms, &mut records)
            .await;

        Ok(records)
    }
}

impl ServicesCollector {
    async fn collect_systemd_units(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) {
        let Some(systemctl) = resolve_allowlisted_binary(&self.root, &["/usr/bin/systemctl"])
        else {
            records.push(make_evidence_with_source(
                scan_id,
                self.id(),
                "service.failed_units_status",
                json!("tool_missing"),
                None,
                observed_at,
                EvidenceSource::Command,
            ));
            records.push(make_evidence_with_source(
                scan_id,
                self.id(),
                "service.disabled_units_status",
                json!("tool_missing"),
                None,
                observed_at,
                EvidenceSource::Command,
            ));
            return;
        };

        let failed_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: systemctl,
                args: vec![
                    "list-units".to_owned(),
                    "--state=failed".to_owned(),
                    "--plain".to_owned(),
                    "--no-legend".to_owned(),
                    "--no-pager".to_owned(),
                ],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            "services.failed_units",
            &failed_out,
            observed_at,
        );
        emit_unit_list(
            records,
            scan_id,
            self.id(),
            "service.failed_units",
            &failed_out,
            observed_at,
        );

        let disabled_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: systemctl,
                args: vec![
                    "list-unit-files".to_owned(),
                    "--state=disabled".to_owned(),
                    "--plain".to_owned(),
                    "--no-legend".to_owned(),
                    "--no-pager".to_owned(),
                ],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: None,
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            "services.disabled_units",
            &disabled_out,
            observed_at,
        );
        emit_unit_list(
            records,
            scan_id,
            self.id(),
            "service.disabled_units",
            &disabled_out,
            observed_at,
        );
    }

    async fn collect_journal_warnings(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) {
        let Some(journalctl) = resolve_allowlisted_binary(&self.root, &["/usr/bin/journalctl"])
        else {
            records.push(make_evidence_with_source(
                scan_id,
                self.id(),
                "service.journal_status",
                json!("tool_missing"),
                None,
                observed_at,
                EvidenceSource::Journal,
            ));
            return;
        };

        let out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: journalctl,
                args: vec![
                    "--no-pager".to_owned(),
                    "-n".to_owned(),
                    MAX_JOURNAL_LINES.to_string(),
                    "-p".to_owned(),
                    "warning".to_owned(),
                    "--output=short-iso".to_owned(),
                ],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            "services.journal_warnings",
            &out,
            observed_at,
        );

        let status = classify_access_status(&out);
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "service.journal_status",
            json!(status),
            None,
            observed_at,
            EvidenceSource::Journal,
        ));
        if out.status == ProbeStatus::Ok {
            let lines: Vec<String> = out
                .stdout
                .lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .take(MAX_JOURNAL_LINES)
                .map(|line| redact_text(line).0)
                .collect();
            records.push(make_evidence_with_redaction(
                scan_id,
                self.id(),
                "service.journal_warnings",
                json!(lines),
                None,
                observed_at,
                EvidenceSource::Journal,
                RedactionLevel::LocalOnly,
            ));
        }
    }
}

fn emit_unit_list(
    records: &mut Vec<Evidence>,
    scan_id: ScanId,
    collector_id: &str,
    key: &str,
    output: &ProbeOutput,
    observed_at: UnixMillis,
) {
    let status = classify_access_status(output);
    records.push(make_evidence_with_source(
        scan_id,
        collector_id,
        &format!("{key}_status"),
        json!(status),
        None,
        observed_at,
        EvidenceSource::Command,
    ));
    if output.status == ProbeStatus::Ok {
        let units: BTreeSet<String> = output
            .stdout
            .lines()
            .filter_map(|line| line.split_whitespace().next())
            .filter(|name| !name.is_empty())
            .map(|name| redact_text(name).0)
            .collect();
        let list: Vec<String> = units.into_iter().collect();
        records.push(make_evidence_with_source(
            scan_id,
            collector_id,
            key,
            json!(list),
            None,
            observed_at,
            EvidenceSource::Command,
        ));
    }
}

fn classify_access_status(output: &ProbeOutput) -> &'static str {
    match output.status {
        ProbeStatus::Ok => "available",
        ProbeStatus::PermissionDenied => "permission_denied",
        ProbeStatus::NonZeroExit => {
            let lower = output.stderr.to_ascii_lowercase();
            if lower.contains("permission")
                || lower.contains("denied")
                || lower.contains("insufficient")
                || lower.contains("systemd-journal")
            {
                "permission_denied"
            } else {
                "unavailable"
            }
        }
        other => other.as_str(),
    }
}
