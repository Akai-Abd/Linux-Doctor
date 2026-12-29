//! Bounded, read-only CPU and memory evidence collector with honesty disclaimers.

use crate::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeRequest, ProbeRunner, ProbeStatus,
    SystemProbeRunner, emit_probe_evidence, resolve_allowlisted_binary,
};
use crate::system_collectors::run_bounded;
use crate::{
    Collector, CollectorContext, DirEntries, collector_error, make_evidence_with_source,
    now_unix_millis, read_dir_sorted, read_optional_trimmed, run_probe_bounded,
};
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{
    AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceSource, ScanId, ScanRequest,
    UnixMillis,
};
use ld_platform::{DEFAULT_MAX_FILE_BYTES, read_bounded_file_contained};
use serde_json::{Value, json};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_SYSFS_ENTRIES: usize = 256;
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Parsed CPU summary from `/proc/cpuinfo`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CpuInfo {
    /// Reported CPU model name, when present.
    pub model: Option<String>,
    /// Number of logical processors enumerated.
    pub logical_cores: u32,
}

/// Parsed memory summary from `/proc/meminfo` (converted from KiB to bytes).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryInfo {
    /// Total physical RAM in bytes.
    pub total_bytes: u64,
    /// Available memory estimate in bytes, when exposed by the kernel.
    pub available_bytes: Option<u64>,
    /// Total swap space in bytes, when present.
    pub swap_total_bytes: Option<u64>,
    /// Free swap space in bytes, when present.
    pub swap_free_bytes: Option<u64>,
}

/// Parses bounded `/proc/cpuinfo` text across `x86_64` and `aarch64` layouts.
///
/// # Errors
///
/// Returns `AppError` with `CollectorFailed` if no processor entries are found.
pub fn parse_cpuinfo(content: &str) -> Result<CpuInfo, AppError> {
    let mut logical_cores: u32 = 0;
    let mut model: Option<String> = None;

    for raw_line in content.lines() {
        let Some((raw_key, raw_value)) = raw_line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let value = raw_value.trim();
        if key == "processor" {
            logical_cores = logical_cores.saturating_add(1);
        } else if model.is_none()
            && matches!(key, "model name" | "Model" | "Hardware")
            && !value.is_empty()
        {
            model = Some(value.to_owned());
        }
    }

    if logical_cores == 0 {
        return Err(collector_error(
            ErrorCode::CollectorFailed,
            "No logical CPU entries could be parsed from /proc/cpuinfo.",
            false,
        ));
    }

    Ok(CpuInfo {
        model,
        logical_cores,
    })
}

/// Parses bounded `/proc/meminfo` text using checked `KiB -> bytes` arithmetic.
///
/// # Errors
///
/// Returns `AppError` with `CollectorFailed` if `MemTotal` is absent or malformed.
pub fn parse_meminfo(content: &str) -> Result<MemoryInfo, AppError> {
    let mut total_bytes = None;
    let mut available_bytes = None;
    let mut swap_total_bytes = None;
    let mut swap_free_bytes = None;

    for raw_line in content.lines() {
        let Some((raw_key, raw_value)) = raw_line.split_once(':') else {
            continue;
        };
        let key = raw_key.trim();
        let parsed = parse_kib_to_bytes(raw_value.trim());
        match key {
            "MemTotal" => total_bytes = parsed,
            "MemAvailable" => available_bytes = parsed,
            "SwapTotal" => swap_total_bytes = parsed,
            "SwapFree" => swap_free_bytes = parsed,
            _ => {}
        }
    }

    let Some(total_bytes) = total_bytes else {
        return Err(collector_error(
            ErrorCode::CollectorFailed,
            "Required MemTotal value could not be parsed from /proc/meminfo.",
            false,
        ));
    };

    Ok(MemoryInfo {
        total_bytes,
        available_bytes,
        swap_total_bytes,
        swap_free_bytes,
    })
}

/// Read-only collector gathering bounded CPU and memory observations from `procfs`, `sysfs`,
/// and an optional read-only `journalctl` OOM probe.
#[derive(Clone)]
pub struct CpuMemoryCollector {
    root: PathBuf,
    max_file_bytes: usize,
    runner: Arc<dyn ProbeRunner>,
}

impl fmt::Debug for CpuMemoryCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CpuMemoryCollector")
            .field("root", &self.root)
            .field("max_file_bytes", &self.max_file_bytes)
            .finish_non_exhaustive()
    }
}

impl CpuMemoryCollector {
    /// Creates a collector reading from the live host root (`/`) with [`SystemProbeRunner`].
    pub fn new() -> Self {
        Self::with_probe_runner("/", DEFAULT_MAX_FILE_BYTES, Arc::new(SystemProbeRunner))
    }

    /// Creates a fixture-isolated collector reading from `root` with [`NoopProbeRunner`].
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self::with_probe_runner(root, max_file_bytes, Arc::new(NoopProbeRunner))
    }

    /// Creates a collector with an explicit [`ProbeRunner`] for mock or host execution.
    pub fn with_probe_runner(
        root: impl Into<PathBuf>,
        max_file_bytes: usize,
        runner: Arc<dyn ProbeRunner>,
    ) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
            runner,
        }
    }

    fn collect_fs(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
    ) -> Result<Vec<Evidence>, AppError> {
        let cpu_raw = read_bounded_file_contained(
            &self.root,
            &self.root.join("proc/cpuinfo"),
            self.max_file_bytes,
        )?;
        let mem_raw = read_bounded_file_contained(
            &self.root,
            &self.root.join("proc/meminfo"),
            self.max_file_bytes,
        )?;

        let cpu = parse_cpuinfo(&cpu_raw)?;
        let mem = parse_meminfo(&mem_raw)?;

        let mut records = Vec::with_capacity(20);
        push_base_cpu_mem_records(&mut records, scan_id, observed_at, cpu, &mem);
        collect_load_average(
            &self.root,
            self.max_file_bytes,
            scan_id,
            observed_at,
            &mut records,
        );
        collect_cpufreq(
            &self.root,
            self.max_file_bytes,
            scan_id,
            observed_at,
            &mut records,
        );
        collect_pressure(
            &self.root,
            self.max_file_bytes,
            scan_id,
            observed_at,
            &mut records,
        );
        records.push(make_procfs(
            scan_id,
            "memory.zram_devices",
            read_zram_devices(&self.root),
            None,
            observed_at,
        ));
        records.push(make_procfs(
            scan_id,
            "cpu.thermal_throttle_events",
            read_thermal_throttle_events(&self.root, self.max_file_bytes),
            None,
            observed_at,
        ));
        records.push(make_procfs(
            scan_id,
            "memory.physical_ram_health_proven",
            json!(false),
            None,
            observed_at,
        ));
        records.push(make_procfs(
            scan_id,
            "memory.stress_test_opt_in_only",
            json!(true),
            None,
            observed_at,
        ));

        Ok(records)
    }
}

fn push_base_cpu_mem_records(
    records: &mut Vec<Evidence>,
    scan_id: ScanId,
    observed_at: UnixMillis,
    cpu: CpuInfo,
    mem: &MemoryInfo,
) {
    if let Some(model) = cpu.model {
        records.push(make_procfs(
            scan_id,
            "cpu.model",
            json!(model),
            None,
            observed_at,
        ));
    }
    records.push(make_procfs(
        scan_id,
        "cpu.logical_cores",
        json!(cpu.logical_cores),
        None,
        observed_at,
    ));
    records.push(make_procfs(
        scan_id,
        "memory.total_bytes",
        json!(mem.total_bytes),
        Some("bytes"),
        observed_at,
    ));
    for (key, value) in [
        ("memory.available_bytes", mem.available_bytes),
        ("memory.swap_total_bytes", mem.swap_total_bytes),
        ("memory.swap_free_bytes", mem.swap_free_bytes),
    ] {
        if let Some(bytes) = value {
            records.push(make_procfs(
                scan_id,
                key,
                json!(bytes),
                Some("bytes"),
                observed_at,
            ));
        }
    }
}

impl Default for CpuMemoryCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for CpuMemoryCollector {
    fn id(&self) -> &'static str {
        "system.cpu_memory"
    }

    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::CpuMemory
    }

    async fn collect(
        &self,
        _request: &ScanRequest,
        context: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let started = Instant::now();
        let collector = self.clone();
        let scan_id = context.scan_id;
        let observed_at = now_unix_millis();

        let mut records = run_bounded(context.timeout_ms, move || {
            collector.collect_fs(scan_id, observed_at)
        })
        .await?;

        if let Some(journalctl) = resolve_allowlisted_binary(&self.root, &["/usr/bin/journalctl"]) {
            let output = run_probe_bounded(
                self.runner.as_ref(),
                ProbeRequest {
                    program: journalctl,
                    args: vec![
                        "-k".to_owned(),
                        "--no-pager".to_owned(),
                        "-n".to_owned(),
                        "100".to_owned(),
                    ],
                    timeout: DEFAULT_PROBE_TIMEOUT,
                    max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                    capture_version_args: Some(&["--version"]),
                },
                started,
                context.timeout_ms,
            )
            .await;
            emit_probe_evidence(
                &mut records,
                scan_id,
                self.id(),
                "cpu_memory.oom_journal",
                &output,
                observed_at,
            );
            let value = classify_oom_probe(&output);
            records.push(make_evidence_with_source(
                scan_id,
                self.id(),
                "memory.oom_killer_events",
                value,
                None,
                observed_at,
                EvidenceSource::Journal,
            ));
        } else {
            // Keep Procfs source when no subprocess probe is available so fixture-root
            // consumers without journalctl retain uniform Procfs/Public evidence.
            records.push(make_procfs(
                scan_id,
                "memory.oom_killer_events",
                json!("tool_missing"),
                None,
                observed_at,
            ));
        }

        Ok(records)
    }
}

fn collect_load_average(
    root: &Path,
    max_bytes: usize,
    scan_id: ScanId,
    observed_at: UnixMillis,
    out: &mut Vec<Evidence>,
) {
    let Ok(Some(raw)) = read_optional_trimmed(root, &root.join("proc/loadavg"), max_bytes) else {
        return;
    };
    let mut parts = raw.split_whitespace();
    let (Some(one), Some(five), Some(fifteen)) = (
        parts.next().and_then(|s| s.parse::<f64>().ok()),
        parts.next().and_then(|s| s.parse::<f64>().ok()),
        parts.next().and_then(|s| s.parse::<f64>().ok()),
    ) else {
        return;
    };
    if one.is_finite() && five.is_finite() && fifteen.is_finite() {
        out.push(make_procfs(
            scan_id,
            "cpu.load_avg_1m",
            json!(one),
            None,
            observed_at,
        ));
        out.push(make_procfs(
            scan_id,
            "cpu.load_avg_5m",
            json!(five),
            None,
            observed_at,
        ));
        out.push(make_procfs(
            scan_id,
            "cpu.load_avg_15m",
            json!(fifteen),
            None,
            observed_at,
        ));
    }
}

fn collect_cpufreq(
    root: &Path,
    max_bytes: usize,
    scan_id: ScanId,
    observed_at: UnixMillis,
    out: &mut Vec<Evidence>,
) {
    let cpufreq = root.join("sys/devices/system/cpu/cpu0/cpufreq");
    if let Ok(Some(gov)) = read_optional_trimmed(root, &cpufreq.join("scaling_governor"), max_bytes)
    {
        out.push(make_procfs(
            scan_id,
            "cpu.scaling_governor",
            json!(redact_text(&gov).0),
            None,
            observed_at,
        ));
    }
    let freq_raw = read_optional_trimmed(root, &cpufreq.join("scaling_cur_freq"), max_bytes)
        .ok()
        .flatten()
        .or_else(|| {
            read_optional_trimmed(root, &cpufreq.join("cpuinfo_cur_freq"), max_bytes)
                .ok()
                .flatten()
        });
    if let Some(freq_khz) = freq_raw.and_then(|s| s.parse::<u64>().ok()) {
        out.push(make_procfs(
            scan_id,
            "cpu.freq_khz",
            json!(freq_khz),
            Some("kHz"),
            observed_at,
        ));
    }
}

fn collect_pressure(
    root: &Path,
    max_bytes: usize,
    scan_id: ScanId,
    observed_at: UnixMillis,
    out: &mut Vec<Evidence>,
) {
    for (rel, key) in [
        ("proc/pressure/cpu", "cpu.pressure_some_avg10"),
        ("proc/pressure/memory", "memory.pressure_some_avg10"),
    ] {
        if let Ok(Some(raw)) = read_optional_trimmed(root, &root.join(rel), max_bytes)
            && let Some(avg10) = parse_psi_some_avg10(&raw)
        {
            out.push(make_procfs(scan_id, key, json!(avg10), None, observed_at));
        }
    }
}

fn parse_psi_some_avg10(content: &str) -> Option<f64> {
    let line = content.lines().find(|l| l.starts_with("some "))?;
    let token = line
        .split_whitespace()
        .find_map(|part| part.strip_prefix("avg10="))?;
    let value = token.parse::<f64>().ok()?;
    value.is_finite().then_some(value)
}

fn read_zram_devices(root: &Path) -> Value {
    match read_dir_sorted(&root.join("sys/block"), MAX_SYSFS_ENTRIES) {
        DirEntries::Ready(entries) => {
            let zram: Vec<String> = entries
                .into_iter()
                .filter_map(|(name, _)| name.starts_with("zram").then_some(name))
                .collect();
            json!(zram)
        }
        DirEntries::NotFound => json!("not_detected"),
        DirEntries::PermissionDenied => json!("permission_denied"),
        DirEntries::Failed => json!("failed"),
    }
}

fn read_thermal_throttle_events(root: &Path, max_bytes: usize) -> Value {
    let entries = match read_dir_sorted(&root.join("sys/devices/system/cpu"), MAX_SYSFS_ENTRIES) {
        DirEntries::Ready(list) => list,
        DirEntries::NotFound => return json!("not_detected"),
        DirEntries::PermissionDenied => return json!("permission_denied"),
        DirEntries::Failed => return json!("failed"),
    };

    let mut found_any = false;
    let mut denied_any = false;
    let mut core_sum: u64 = 0;
    let mut pkg_max: u64 = 0;

    for (name, path) in entries {
        if !name
            .strip_prefix("cpu")
            .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
        {
            continue;
        }
        let throttle_dir = path.join("thermal_throttle");
        match read_optional_trimmed(root, &throttle_dir.join("core_throttle_count"), max_bytes) {
            Ok(Some(raw)) => {
                if let Ok(count) = raw.parse::<u64>() {
                    found_any = true;
                    core_sum = core_sum.saturating_add(count);
                }
            }
            Err(err) if err.code == ErrorCode::PermissionDenied => denied_any = true,
            Ok(None) | Err(_) => {}
        }
        match read_optional_trimmed(
            root,
            &throttle_dir.join("package_throttle_count"),
            max_bytes,
        ) {
            Ok(Some(raw)) => {
                if let Ok(count) = raw.parse::<u64>() {
                    found_any = true;
                    pkg_max = pkg_max.max(count);
                }
            }
            Err(err) if err.code == ErrorCode::PermissionDenied => denied_any = true,
            Ok(None) | Err(_) => {}
        }
    }

    if found_any {
        // Use max(core_sum, pkg_max) so a single core event also reflected in package count is not doubled.
        json!(core_sum.max(pkg_max))
    } else if denied_any {
        json!("permission_denied")
    } else {
        json!("not_detected")
    }
}

fn classify_oom_probe(output: &crate::probe::ProbeOutput) -> Value {
    match output.status {
        ProbeStatus::Ok => {
            let count = output
                .stdout
                .lines()
                .filter(|line| {
                    let lower = line.to_ascii_lowercase();
                    lower.contains("out of memory") || lower.contains("killed process")
                })
                .count();
            json!(count)
        }
        ProbeStatus::PermissionDenied => json!("permission_denied"),
        ProbeStatus::ToolMissing => json!("tool_missing"),
        ProbeStatus::TimedOut => json!("timed_out"),
        ProbeStatus::NonZeroExit => {
            let lower = output.stderr.to_ascii_lowercase();
            if lower.contains("permission")
                || lower.contains("insufficient")
                || lower.contains("denied")
            {
                json!("permission_denied")
            } else {
                json!("unavailable")
            }
        }
        ProbeStatus::Unsupported | ProbeStatus::Failed => json!("failed"),
    }
}

fn parse_kib_to_bytes(raw_value: &str) -> Option<u64> {
    let mut parts = raw_value.split_whitespace();
    let number = parts.next()?.parse::<u64>().ok()?;
    let unit = parts.next();
    match unit {
        Some("kB" | "KiB") | None => number.checked_mul(1024),
        Some("B") => Some(number),
        Some(_) => None,
    }
}

fn make_procfs(
    scan_id: ScanId,
    key: &str,
    value: Value,
    unit: Option<&str>,
    observed_at: UnixMillis,
) -> Evidence {
    make_evidence_with_source(
        scan_id,
        "system.cpu_memory",
        key,
        value,
        unit,
        observed_at,
        EvidenceSource::Procfs,
    )
}
