//! Bounded, read-only diagnostic evidence collectors for Linux Doctor.

use async_trait::async_trait;
use ld_domain::{
    AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceId, EvidenceSource, RedactionLevel,
    ScanId, ScanRequest, UnixMillis,
};
use ld_platform::{DEFAULT_MAX_FILE_BYTES, read_bounded_file};
use serde_json::json;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

pub mod probe;
pub mod system_collectors;
pub use system_collectors::{
    AudioCollector, GpuCollector, NetworkCollector, OsCollector, ServicesCollector,
    StorageCollector,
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

/// Read-only collector gathering bounded CPU model and memory observations from `procfs`.
#[derive(Debug, Clone)]
pub struct CpuMemoryCollector {
    root: PathBuf,
    max_file_bytes: usize,
}

impl CpuMemoryCollector {
    /// Creates a collector reading from the live host root (`/`).
    pub fn new() -> Self {
        Self::with_root("/", DEFAULT_MAX_FILE_BYTES)
    }

    /// Creates a collector reading from a custom root directory for fixture tests.
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
        }
    }

    fn collect_blocking(&self, scan_id: ScanId) -> Result<Vec<Evidence>, AppError> {
        let cpu_raw = read_bounded_file(&self.root.join("proc/cpuinfo"), self.max_file_bytes)?;
        let mem_raw = read_bounded_file(&self.root.join("proc/meminfo"), self.max_file_bytes)?;

        let cpu = parse_cpuinfo(&cpu_raw)?;
        let mem = parse_meminfo(&mem_raw)?;
        let observed_at = now_unix_millis();

        let mut records = Vec::with_capacity(6);
        if let Some(model) = cpu.model {
            records.push(make_evidence(
                scan_id,
                "cpu.model",
                json!(model),
                None,
                observed_at,
            ));
        }
        records.push(make_evidence(
            scan_id,
            "cpu.logical_cores",
            json!(cpu.logical_cores),
            None,
            observed_at,
        ));
        records.push(make_evidence(
            scan_id,
            "memory.total_bytes",
            json!(mem.total_bytes),
            Some("bytes"),
            observed_at,
        ));
        if let Some(available) = mem.available_bytes {
            records.push(make_evidence(
                scan_id,
                "memory.available_bytes",
                json!(available),
                Some("bytes"),
                observed_at,
            ));
        }
        if let Some(swap_total) = mem.swap_total_bytes {
            records.push(make_evidence(
                scan_id,
                "memory.swap_total_bytes",
                json!(swap_total),
                Some("bytes"),
                observed_at,
            ));
        }
        if let Some(swap_free) = mem.swap_free_bytes {
            records.push(make_evidence(
                scan_id,
                "memory.swap_free_bytes",
                json!(swap_free),
                Some("bytes"),
                observed_at,
            ));
        }

        Ok(records)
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
        if context.timeout_ms == 0 {
            return Err(collector_error(
                ErrorCode::InvalidArgument,
                "Collector timeout must be greater than zero milliseconds.",
                false,
            ));
        }

        let collector = self.clone();
        let scan_id = context.scan_id;
        let deadline = Duration::from_millis(context.timeout_ms);

        let result =
            tokio::time::timeout(deadline, async move { collector.collect_blocking(scan_id) })
                .await;

        result.unwrap_or_else(|_| {
            Err(collector_error(
                ErrorCode::OperationTimeout,
                "CPU and memory collection exceeded its timeout budget.",
                true,
            ))
        })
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

fn make_evidence(
    scan_id: ScanId,
    key: &str,
    value: serde_json::Value,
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
