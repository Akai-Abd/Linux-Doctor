//! Bounded, read-only diagnostic evidence collectors for Linux Doctor.

use crate::probe::{ProbeOutput, ProbeRequest, ProbeRunner, ProbeStatus};
use async_trait::async_trait;
use ld_domain::{
    AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceId, EvidenceSource, RedactionLevel,
    ScanId, ScanRequest, UnixMillis,
};
use ld_platform::read_bounded_file_contained;
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

pub mod audio;
pub mod cpu_memory;
pub mod gpu_display;
pub mod hardware;
pub mod kernel_boot;
pub mod network;
pub mod packages;
pub mod probe;
pub mod recovery_plan;
pub mod services_logs;
pub mod storage;
pub mod system_collectors;
pub mod system_files;

pub use audio::AudioCollector;
pub use cpu_memory::{CpuInfo, CpuMemoryCollector, MemoryInfo, parse_cpuinfo, parse_meminfo};
pub use gpu_display::GpuCollector;
pub use hardware::HardwareCollector;
pub use kernel_boot::{
    DkmsEntry, InstalledKernel, KernelBootCollector, decode_kernel_taint, parse_dkms_status,
    parse_secure_boot_efivar,
};
pub use network::NetworkCollector;
pub use packages::PackagesCollector;
pub use recovery_plan::{
    DriverRecoveryPlan, DriverRecoveryStatus, FilesystemRecoveryPlan, KernelDowngradePlan,
    KernelDowngradeStatus, RecoveryGuide, offline_recovery_guides, plan_driver_recovery,
    plan_filesystem_recovery, plan_kernel_downgrade,
};
pub use services_logs::ServicesCollector;
pub use storage::{
    FilesystemRepairPrecondition, StorageCollector, check_filesystem_repair_preconditions,
};
pub use system_collectors::OsCollector;
pub use system_files::{
    ALLOWLISTED_CONFIG_PATHS, ConfigDiffPreview, ConfigDiffRequest, MAX_DIFF_LINES,
    SystemFileCheck, SystemFilesCollector, build_config_diff_preview, validate_fstab,
    validate_hosts, validate_ld_so_conf, validate_nsswitch, validate_resolved_conf,
};

/// Execution context passed to every collector run (TDD §3.2).
#[derive(Debug, Clone)]
pub struct CollectorContext {
    /// Owning diagnostic scan identifier.
    pub scan_id: ScanId,
    /// Deadline in milliseconds for this collector invocation.
    pub timeout_ms: u64,
    /// Whether sensitive local evidence may be retained locally.
    pub local_sensitive_collection: bool,
    /// Whether opt-in active network probes are permitted (always default `false`).
    pub allow_network_probes: bool,
}

/// Read-only collector interface producing normalized [`Evidence`] records (TDD §3.2).
#[async_trait]
pub trait Collector: Send + Sync {
    /// Stable collector identifier.
    fn id(&self) -> &'static str;
    /// Diagnostic category owned by this collector.
    fn category(&self) -> DiagnosticCategory;
    /// Collects bounded read-only evidence without mutating host state.
    async fn collect(
        &self,
        request: &ScanRequest,
        context: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError>;
}

pub(crate) enum DirEntries {
    Ready(Vec<(String, PathBuf)>),
    NotFound,
    PermissionDenied,
    Failed,
}

pub(crate) fn read_dir_sorted(dir: &Path, max_entries: usize) -> DirEntries {
    let entries = match fs::read_dir(dir) {
        Ok(iter) => iter,
        Err(err) if err.kind() == ErrorKind::NotFound => return DirEntries::NotFound,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return DirEntries::PermissionDenied;
        }
        Err(_) => return DirEntries::Failed,
    };

    let mut out = Vec::new();
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        out.push((name, entry.path()));
    }
    out.sort_by(|left, right| left.0.cmp(&right.0));
    out.truncate(max_entries);
    DirEntries::Ready(out)
}

pub(crate) fn read_optional_trimmed(
    root: &Path,
    path: &Path,
    max_bytes: usize,
) -> Result<Option<String>, AppError> {
    match read_bounded_file_contained(root, path, max_bytes) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                Ok(None)
            } else {
                Ok(Some(trimmed.to_owned()))
            }
        }
        Err(err) if err.code == ErrorCode::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

pub(crate) async fn run_probe_bounded(
    runner: &dyn ProbeRunner,
    mut request: ProbeRequest,
    started: Instant,
    timeout_ms: u64,
) -> ProbeOutput {
    let remaining = Duration::from_millis(timeout_ms).saturating_sub(started.elapsed());
    if remaining.is_zero() {
        return ProbeOutput {
            status: ProbeStatus::TimedOut,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            duration_ms: 0,
            tool_version: None,
            reason: Some("Collector timeout budget exhausted before probe execution.".to_owned()),
        };
    }
    request.timeout = request.timeout.min(remaining);
    tokio::time::timeout(remaining, runner.run(request))
        .await
        .unwrap_or_else(|_| ProbeOutput {
            status: ProbeStatus::TimedOut,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            duration_ms: u64::try_from(remaining.as_millis()).unwrap_or(u64::MAX),
            tool_version: None,
            reason: Some("Collector timeout budget expired while waiting for probe.".to_owned()),
        })
}

pub(crate) fn make_evidence_with_source(
    scan_id: ScanId,
    collector_id: &str,
    key: &str,
    value: serde_json::Value,
    unit: Option<&str>,
    observed_at: UnixMillis,
    source: EvidenceSource,
) -> Evidence {
    Evidence {
        id: EvidenceId::new(),
        scan_id,
        collector_id: collector_id.to_owned(),
        key: key.to_owned(),
        value,
        unit: unit.map(str::to_owned),
        observed_at,
        source,
        redaction: RedactionLevel::Public,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn make_evidence_with_redaction(
    scan_id: ScanId,
    collector_id: &str,
    key: &str,
    value: serde_json::Value,
    unit: Option<&str>,
    observed_at: UnixMillis,
    source: EvidenceSource,
    redaction: RedactionLevel,
) -> Evidence {
    let mut ev =
        make_evidence_with_source(scan_id, collector_id, key, value, unit, observed_at, source);
    ev.redaction = redaction;
    ev
}

pub(crate) fn now_unix_millis() -> UnixMillis {
    let millis = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_millis()).ok())
        .unwrap_or(0);
    UnixMillis(millis)
}

pub(crate) fn collector_error(code: ErrorCode, message: &str, retryable: bool) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable,
        user_action: Some("Check /proc readability and retry the scan.".to_owned()),
        correlation_id: "system.cpu_memory".to_owned(),
        details: None,
    }
}
