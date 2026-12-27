//! Additional bounded read-only collectors (`os`, `storage`, `services`, `audio`, `gpu`, `network`).

use crate::{
    Collector, CollectorContext, collector_error, make_evidence_with_source, now_unix_millis,
};
use async_trait::async_trait;
use ld_domain::{AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceSource, ScanRequest};
use ld_platform::{
    DEFAULT_MAX_FILE_BYTES, LinuxPlatformProvider, PlatformProvider, detect_init_system,
    read_bounded_file,
};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::time::Duration;

async fn run_bounded<F>(timeout_ms: u64, task: F) -> Result<Vec<Evidence>, AppError>
where
    F: FnOnce() -> Result<Vec<Evidence>, AppError> + Send + 'static,
{
    if timeout_ms == 0 {
        return Err(collector_error(
            ErrorCode::InvalidArgument,
            "Collector timeout must be greater than zero milliseconds.",
            false,
        ));
    }
    let join = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::task::spawn_blocking(task),
    )
    .await;

    match join {
        Ok(Ok(result)) => result,
        Ok(Err(_)) => Err(collector_error(
            ErrorCode::CollectorFailed,
            "Collector worker task terminated unexpectedly.",
            false,
        )),
        Err(_) => Err(collector_error(
            ErrorCode::OperationTimeout,
            "Collector execution exceeded its timeout budget.",
            true,
        )),
    }
}

/// Collects normalized OS, kernel, architecture, and init-system evidence.
#[derive(Debug, Clone)]
pub struct OsCollector {
    provider: LinuxPlatformProvider,
}

impl OsCollector {
    /// Creates a collector targeting `/`.
    pub fn new() -> Self {
        Self {
            provider: LinuxPlatformProvider::new(),
        }
    }

    /// Creates a collector targeting a custom fixture root.
    pub fn with_root(root: impl Into<PathBuf>, architecture: impl Into<String>) -> Self {
        Self {
            provider: LinuxPlatformProvider::with_root(root, architecture),
        }
    }
}

impl Default for OsCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for OsCollector {
    fn id(&self) -> &'static str {
        "system.os"
    }
    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::System
    }
    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        if ctx.timeout_ms == 0 {
            return Err(collector_error(
                ErrorCode::InvalidArgument,
                "Collector timeout must be greater than zero milliseconds.",
                false,
            ));
        }
        let info = tokio::time::timeout(
            Duration::from_millis(ctx.timeout_ms),
            self.provider.os_info(),
        )
        .await
        .map_err(|_| {
            collector_error(
                ErrorCode::OperationTimeout,
                "OS discovery exceeded its timeout budget.",
                true,
            )
        })??;

        let ts = now_unix_millis();
        let mut out = vec![
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.id",
                json!(info.id),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.name",
                json!(info.name),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.kernel_release",
                json!(info.kernel_release),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.architecture",
                json!(info.architecture),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.init_system",
                serde_json::to_value(info.init_system).unwrap_or_else(|_| json!("unknown")),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
        ];
        if let Some(version_id) = info.version_id {
            out.push(make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "os.version_id",
                json!(version_id),
                None,
                ts,
                EvidenceSource::Procfs,
            ));
        }
        Ok(out)
    }
}

/// Collects read-only mount inventory from `/proc/mounts` (never modifies filesystems).
#[derive(Debug, Clone)]
pub struct StorageCollector {
    root: PathBuf,
    max_file_bytes: usize,
}
impl StorageCollector {
    /// Creates a collector targeting `/`.
    pub fn new() -> Self {
        Self::with_root("/", DEFAULT_MAX_FILE_BYTES)
    }
    /// Creates a collector targeting a fixture root.
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
        }
    }
}
impl Default for StorageCollector {
    fn default() -> Self {
        Self::new()
    }
}
#[async_trait]
impl Collector for StorageCollector {
    fn id(&self) -> &'static str {
        "system.storage"
    }
    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::Storage
    }
    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let root = self.root.clone();
        let max_bytes = self.max_file_bytes;
        let scan_id = ctx.scan_id;
        run_bounded(ctx.timeout_ms, move || {
            let raw = read_bounded_file(&root.join("proc/mounts"), max_bytes)?;
            let mut mount_count: u64 = 0;
            let mut readonly_mounts: Vec<String> = Vec::new();
            for line in raw.lines() {
                let parts: Vec<&str> = line.split_whitespace().collect();
                if parts.len() < 4 {
                    continue;
                }
                let (mountpoint, fstype, opts) = (parts[1], parts[2], parts[3]);
                mount_count += 1;
                if matches!(
                    fstype,
                    "proc" | "sysfs" | "tmpfs" | "squashfs" | "devtmpfs" | "cgroup2" | "overlay"
                ) {
                    continue;
                }
                if opts.split(',').any(|o| o == "ro") {
                    readonly_mounts.push(mountpoint.to_owned());
                }
            }
            let ts = now_unix_millis();
            Ok(vec![
                make_evidence_with_source(
                    scan_id,
                    "system.storage",
                    "storage.mount_count",
                    json!(mount_count),
                    None,
                    ts,
                    EvidenceSource::Procfs,
                ),
                make_evidence_with_source(
                    scan_id,
                    "system.storage",
                    "storage.readonly_mounts",
                    json!(readonly_mounts),
                    None,
                    ts,
                    EvidenceSource::Procfs,
                ),
            ])
        })
        .await
    }
}

/// Collects init-system marker state read-only.
#[derive(Debug, Clone)]
pub struct ServicesCollector {
    root: PathBuf,
}
impl ServicesCollector {
    /// Creates a collector targeting `/`.
    pub fn new() -> Self {
        Self::with_root("/")
    }
    /// Creates a collector targeting a fixture root.
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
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
        let root = self.root.clone();
        let scan_id = ctx.scan_id;
        run_bounded(ctx.timeout_ms, move || {
            let init = detect_init_system(&root);
            let ts = now_unix_millis();
            Ok(vec![make_evidence_with_source(
                scan_id,
                "system.services",
                "service.init_system",
                serde_json::to_value(init).unwrap_or_else(|_| json!("unknown")),
                None,
                ts,
                EvidenceSource::Procfs,
            )])
        })
        .await
    }
}

/// Collects ALSA card count from `/proc/asound/cards` (never claims audible output verified).
#[derive(Debug, Clone)]
pub struct AudioCollector {
    root: PathBuf,
    max_file_bytes: usize,
}
impl AudioCollector {
    /// Creates a collector targeting `/`.
    pub fn new() -> Self {
        Self::with_root("/", DEFAULT_MAX_FILE_BYTES)
    }
    /// Creates a collector targeting a fixture root.
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
        }
    }
}
impl Default for AudioCollector {
    fn default() -> Self {
        Self::new()
    }
}
#[async_trait]
impl Collector for AudioCollector {
    fn id(&self) -> &'static str {
        "system.audio"
    }
    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::Audio
    }
    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let root = self.root.clone();
        let max_bytes = self.max_file_bytes;
        let scan_id = ctx.scan_id;
        run_bounded(ctx.timeout_ms, move || {
            let raw = read_bounded_file(&root.join("proc/asound/cards"), max_bytes)?;
            let count = raw.lines().filter(|l| is_alsa_card_header(l)).count();
            let ts = now_unix_millis();
            Ok(vec![make_evidence_with_source(
                scan_id,
                "system.audio",
                "audio.alsa_cards_count",
                json!(count),
                None,
                ts,
                EvidenceSource::Procfs,
            )])
        })
        .await
    }
}

fn is_alsa_card_header(line: &str) -> bool {
    let trimmed = line.trim_start();
    let digits = trimmed.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return false;
    }
    let after_digits = &trimmed[digits..];
    let after_ws = after_digits.trim_start();
    after_ws.len() < after_digits.len() && after_ws.starts_with('[')
}

/// Collects bound GPU drivers and unbound card counts from `/sys/class/drm/card*/device/uevent`.
#[derive(Debug, Clone)]
pub struct GpuCollector {
    root: PathBuf,
    max_file_bytes: usize,
}
impl GpuCollector {
    /// Creates a collector targeting `/`.
    pub fn new() -> Self {
        Self::with_root("/", DEFAULT_MAX_FILE_BYTES)
    }
    /// Creates a collector targeting a fixture root.
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
        }
    }
}
impl Default for GpuCollector {
    fn default() -> Self {
        Self::new()
    }
}
#[async_trait]
impl Collector for GpuCollector {
    fn id(&self) -> &'static str {
        "system.gpu"
    }
    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::GpuDisplay
    }
    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let root = self.root.clone();
        let max_bytes = self.max_file_bytes;
        let scan_id = ctx.scan_id;
        run_bounded(ctx.timeout_ms, move || {
            let drm_dir = root.join("sys/class/drm");
            let entries = fs::read_dir(&drm_dir).map_err(|_| {
                collector_error(
                    ErrorCode::CapabilityUnavailable,
                    "DRM sysfs interface is unavailable.",
                    false,
                )
            })?;
            let mut device_count: u64 = 0;
            let mut unbound_card_count: u64 = 0;
            let mut drivers: Vec<String> = Vec::new();
            for entry_res in entries {
                let entry = entry_res.map_err(|_| {
                    collector_error(
                        ErrorCode::CollectorFailed,
                        "Failed to read DRM sysfs directory entry.",
                        false,
                    )
                })?;
                let name = entry.file_name().to_string_lossy().into_owned();
                if let Some(rest) = name.strip_prefix("card")
                    && !rest.is_empty()
                    && rest.chars().all(|c| c.is_ascii_digit())
                {
                    device_count += 1;
                    let uevent_path = entry.path().join("device/uevent");
                    match read_bounded_file(&uevent_path, max_bytes) {
                        Ok(uevent) => {
                            if let Some(drv) = uevent
                                .lines()
                                .find_map(|l| l.strip_prefix("DRIVER="))
                                .map(str::trim)
                                .filter(|s| !s.is_empty())
                            {
                                if !drivers.iter().any(|d| d == drv) {
                                    drivers.push(drv.to_owned());
                                }
                            } else {
                                unbound_card_count += 1;
                            }
                        }
                        Err(err) if err.code == ErrorCode::PermissionDenied => {
                            return Err(err);
                        }
                        Err(err) if err.code == ErrorCode::NotFound => {
                            unbound_card_count += 1;
                        }
                        Err(err) => return Err(err),
                    }
                }
            }
            drivers.sort();
            let ts = now_unix_millis();
            Ok(vec![
                make_evidence_with_source(
                    scan_id,
                    "system.gpu",
                    "gpu.device_count",
                    json!(device_count),
                    None,
                    ts,
                    EvidenceSource::Sysfs,
                ),
                make_evidence_with_source(
                    scan_id,
                    "system.gpu",
                    "gpu.unbound_card_count",
                    json!(unbound_card_count),
                    None,
                    ts,
                    EvidenceSource::Sysfs,
                ),
                make_evidence_with_source(
                    scan_id,
                    "system.gpu",
                    "gpu.drivers_bound",
                    json!(drivers),
                    None,
                    ts,
                    EvidenceSource::Sysfs,
                ),
            ])
        })
        .await
    }
}

/// Collects non-loopback network interface inventory from `/proc/net/dev`.
#[derive(Debug, Clone)]
pub struct NetworkCollector {
    root: PathBuf,
    max_file_bytes: usize,
}
impl NetworkCollector {
    /// Creates a collector targeting `/`.
    pub fn new() -> Self {
        Self::with_root("/", DEFAULT_MAX_FILE_BYTES)
    }
    /// Creates a collector targeting a fixture root.
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
        }
    }
}
impl Default for NetworkCollector {
    fn default() -> Self {
        Self::new()
    }
}
#[async_trait]
impl Collector for NetworkCollector {
    fn id(&self) -> &'static str {
        "system.network"
    }
    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::Network
    }
    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let root = self.root.clone();
        let max_bytes = self.max_file_bytes;
        let scan_id = ctx.scan_id;
        run_bounded(ctx.timeout_ms, move || {
            let raw = read_bounded_file(&root.join("proc/net/dev"), max_bytes)?;
            let mut interfaces: Vec<String> = raw
                .lines()
                .filter_map(|line| {
                    let (name, _) = line.split_once(':')?;
                    let trimmed = name.trim();
                    (!trimmed.is_empty() && trimmed != "lo").then(|| trimmed.to_owned())
                })
                .collect();
            interfaces.sort();
            let ts = now_unix_millis();
            Ok(vec![
                make_evidence_with_source(
                    scan_id,
                    "system.network",
                    "network.interface_count",
                    json!(interfaces.len()),
                    None,
                    ts,
                    EvidenceSource::Procfs,
                ),
                make_evidence_with_source(
                    scan_id,
                    "system.network",
                    "network.interfaces",
                    json!(interfaces),
                    None,
                    ts,
                    EvidenceSource::Procfs,
                ),
            ])
        })
        .await
    }
}
