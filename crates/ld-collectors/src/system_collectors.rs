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
        let info = self.provider.os_info().await?;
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
                serde_json::to_value(info.init_system).unwrap_or(json!("unknown")),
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
        let raw = read_bounded_file(&self.root.join("proc/mounts"), self.max_file_bytes)?;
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
                ctx.scan_id,
                self.id(),
                "storage.mount_count",
                json!(mount_count),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "storage.readonly_mounts",
                json!(readonly_mounts),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
        ])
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
        let init = detect_init_system(&self.root);
        let ts = now_unix_millis();
        Ok(vec![make_evidence_with_source(
            ctx.scan_id,
            self.id(),
            "service.init_system",
            serde_json::to_value(init).unwrap_or(json!("unknown")),
            None,
            ts,
            EvidenceSource::Procfs,
        )])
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
        let raw = read_bounded_file(&self.root.join("proc/asound/cards"), self.max_file_bytes)?;
        let count = raw
            .lines()
            .filter(|l| {
                l.trim_start()
                    .chars()
                    .next()
                    .is_some_and(|c| c.is_ascii_digit())
            })
            .count();
        let ts = now_unix_millis();
        Ok(vec![make_evidence_with_source(
            ctx.scan_id,
            self.id(),
            "audio.alsa_cards_count",
            json!(count),
            None,
            ts,
            EvidenceSource::Procfs,
        )])
    }
}

/// Collects bound GPU drivers from `/sys/class/drm/card*/device/uevent`.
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
        let drm_dir = self.root.join("sys/class/drm");
        let entries = fs::read_dir(&drm_dir).map_err(|_| {
            collector_error(
                ErrorCode::CapabilityUnavailable,
                "DRM sysfs interface is unavailable.",
                false,
            )
        })?;
        let mut device_count: u64 = 0;
        let mut drivers: Vec<String> = Vec::new();
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(rest) = name.strip_prefix("card")
                && !rest.is_empty()
                && rest.chars().all(|c| c.is_ascii_digit())
            {
                device_count += 1;
                if let Ok(uevent) =
                    read_bounded_file(&entry.path().join("device/uevent"), self.max_file_bytes)
                    && let Some(drv) = uevent.lines().find_map(|l| l.strip_prefix("DRIVER="))
                    && !drv.trim().is_empty()
                    && !drivers.iter().any(|d| d == drv.trim())
                {
                    drivers.push(drv.trim().to_owned());
                }
            }
        }
        drivers.sort();
        let ts = now_unix_millis();
        Ok(vec![
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "gpu.device_count",
                json!(device_count),
                None,
                ts,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "gpu.drivers_bound",
                json!(drivers),
                None,
                ts,
                EvidenceSource::Sysfs,
            ),
        ])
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
        let raw = read_bounded_file(&self.root.join("proc/net/dev"), self.max_file_bytes)?;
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
                ctx.scan_id,
                self.id(),
                "network.interface_count",
                json!(interfaces.len()),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                ctx.scan_id,
                self.id(),
                "network.interfaces",
                json!(interfaces),
                None,
                ts,
                EvidenceSource::Procfs,
            ),
        ])
    }
}
