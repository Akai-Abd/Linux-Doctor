//! Bounded, read-only GPU, DRM connector, EDID presence, and display-stack diagnostics.

use crate::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeRequest, ProbeRunner, ProbeStatus,
    SystemProbeRunner, emit_probe_evidence, resolve_allowlisted_binary,
};
use crate::{
    Collector, CollectorContext, collector_error, make_evidence_with_source, now_unix_millis,
    read_optional_trimmed, run_probe_bounded,
};
use async_trait::async_trait;
use ld_domain::{
    AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceSource, ScanId, ScanRequest,
    UnixMillis,
};
use ld_platform::{DEFAULT_MAX_FILE_BYTES, read_bounded_file_contained};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MIN_EDID_BYTES: u64 = 128;
const MAX_CONNECTOR_MODES: usize = 16;
const MAX_PCI_PARENT_DEPTH: usize = 4;
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Classifies the graphical session type purely from environment variables.
pub fn detect_session_type(
    xdg_session_type: Option<&str>,
    wayland_display: Option<&str>,
    display: Option<&str>,
) -> &'static str {
    if let Some(session) = xdg_session_type.map(|s| s.trim().to_ascii_lowercase()) {
        if session == "wayland" {
            return "wayland";
        }
        if session == "x11" {
            return "x11";
        }
    }
    if wayland_display.is_some_and(|v| !v.trim().is_empty()) {
        return "wayland";
    }
    if display.is_some_and(|v| !v.trim().is_empty()) {
        return "x11";
    }
    "unknown"
}

#[derive(Debug, Clone, Default)]
struct DisplayEnv {
    xdg_session_type: Option<String>,
    wayland_display: Option<String>,
    display: Option<String>,
}

impl DisplayEnv {
    fn from_host() -> Self {
        Self {
            xdg_session_type: std::env::var("XDG_SESSION_TYPE").ok(),
            wayland_display: std::env::var("WAYLAND_DISPLAY").ok(),
            display: std::env::var("DISPLAY").ok(),
        }
    }
}

/// Collects DRM GPU devices, hybrid status, connectors, EDID presence, and read-only graphics probes.
///
/// Always emits `gpu.driver_switch_performed = false`.
#[derive(Clone)]
pub struct GpuCollector {
    root: PathBuf,
    max_file_bytes: usize,
    runner: Arc<dyn ProbeRunner>,
    display_env: DisplayEnv,
}

impl fmt::Debug for GpuCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GpuCollector")
            .field("root", &self.root)
            .field("max_file_bytes", &self.max_file_bytes)
            .finish_non_exhaustive()
    }
}

impl GpuCollector {
    /// Creates a collector targeting `/` with [`SystemProbeRunner`] and host display environment.
    pub fn new() -> Self {
        let mut collector =
            Self::with_probe_runner("/", DEFAULT_MAX_FILE_BYTES, Arc::new(SystemProbeRunner));
        collector.display_env = DisplayEnv::from_host();
        collector
    }

    /// Creates a fixture-isolated collector targeting `root` with [`NoopProbeRunner`].
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self::with_probe_runner(root, max_file_bytes, Arc::new(NoopProbeRunner))
    }

    /// Creates a collector with an explicit [`ProbeRunner`] and empty display environment.
    pub fn with_probe_runner(
        root: impl Into<PathBuf>,
        max_file_bytes: usize,
        runner: Arc<dyn ProbeRunner>,
    ) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
            runner,
            display_env: DisplayEnv::default(),
        }
    }

    /// Sets explicit session environment values for deterministic display detection and `xrandr` gating.
    #[must_use]
    pub fn with_display_env(
        mut self,
        xdg_session_type: Option<&str>,
        wayland_display: Option<&str>,
        display: Option<&str>,
    ) -> Self {
        self.display_env = DisplayEnv {
            xdg_session_type: xdg_session_type.map(str::to_owned),
            wayland_display: wayland_display.map(str::to_owned),
            display: display.map(str::to_owned),
        };
        self
    }
}

impl Default for GpuCollector {
    fn default() -> Self {
        Self::new()
    }
}

struct DrmSnapshot {
    device_count: u64,
    unbound_card_count: u64,
    drivers_bound: Vec<String>,
    devices: Vec<Value>,
    hybrid_detected: bool,
    connectors: Vec<Value>,
    edid_present_count: u64,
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
        let started = Instant::now();
        let root = self.root.clone();
        let max_bytes = self.max_file_bytes;
        let scan_id = ctx.scan_id;
        let observed_at = now_unix_millis();

        let snapshot = collect_drm_bounded(root, max_bytes, ctx.timeout_ms).await?;
        let session_type = detect_session_type(
            self.display_env.xdg_session_type.as_deref(),
            self.display_env.wayland_display.as_deref(),
            self.display_env.display.as_deref(),
        );
        let mut records = snapshot.to_evidence(scan_id, observed_at, session_type);

        self.collect_graphics_probes(scan_id, observed_at, started, ctx.timeout_ms, &mut records)
            .await;

        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "gpu.driver_switch_performed",
            json!(false),
            None,
            observed_at,
            EvidenceSource::Sysfs,
        ));
        Ok(records)
    }
}

impl DrmSnapshot {
    fn to_evidence(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        session_type: &'static str,
    ) -> Vec<Evidence> {
        vec![
            make_evidence_with_source(
                scan_id,
                "system.gpu",
                "gpu.device_count",
                json!(self.device_count),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.gpu",
                "gpu.unbound_card_count",
                json!(self.unbound_card_count),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.gpu",
                "gpu.drivers_bound",
                json!(self.drivers_bound),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.gpu",
                "gpu.devices",
                json!(self.devices),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.gpu",
                "gpu.hybrid_detected",
                json!(self.hybrid_detected),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.gpu",
                "display.session_type",
                json!(session_type),
                None,
                observed_at,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.gpu",
                "display.connectors",
                json!(self.connectors),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.gpu",
                "display.edid_present_count",
                json!(self.edid_present_count),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
        ]
    }
}

async fn collect_drm_bounded(
    root: PathBuf,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<DrmSnapshot, AppError> {
    if timeout_ms == 0 {
        return Err(collector_error(
            ErrorCode::InvalidArgument,
            "Collector timeout must be greater than zero milliseconds.",
            false,
        ));
    }
    let join = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::task::spawn_blocking(move || read_drm_sysfs(&root, max_bytes)),
    )
    .await;
    match join {
        Ok(Ok(res)) => res,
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

fn read_drm_sysfs(root: &Path, max_bytes: usize) -> Result<DrmSnapshot, AppError> {
    let drm_dir = root.join("sys/class/drm");
    let entries_iter = fs::read_dir(&drm_dir).map_err(|_| {
        collector_error(
            ErrorCode::CapabilityUnavailable,
            "DRM sysfs interface is unavailable.",
            false,
        )
    })?;

    let mut entries = Vec::new();
    for entry_res in entries_iter {
        let entry = entry_res.map_err(|_| {
            collector_error(
                ErrorCode::CollectorFailed,
                "Failed to read DRM sysfs directory entry.",
                false,
            )
        })?;
        entries.push((
            entry.file_name().to_string_lossy().into_owned(),
            entry.path(),
        ));
    }
    entries.sort_by(|left, right| left.0.cmp(&right.0));

    let mut device_count: u64 = 0;
    let mut unbound_card_count: u64 = 0;
    let mut drivers = BTreeSet::new();
    let mut vendors = BTreeSet::new();
    let mut devices = Vec::new();
    let mut connectors = Vec::new();
    let mut edid_present_count: u64 = 0;

    for (name, path) in entries {
        if is_drm_card_name(&name) {
            device_count += 1;
            let device_dir = path.join("device");
            let (driver, driver_status) = match read_card_driver(root, &device_dir, max_bytes) {
                CardDriverState::Bound(drv) => {
                    drivers.insert(drv.clone());
                    (Some(drv), "available")
                }
                CardDriverState::Unbound => {
                    unbound_card_count += 1;
                    (None, "unbound")
                }
                CardDriverState::PermissionDenied => (None, "permission_denied"),
                CardDriverState::Failed => (None, "failed"),
            };
            let pci_dir = resolve_pci_attr_dir(&device_dir, root, max_bytes);
            let vendor_id = pci_dir.as_deref().and_then(|dir| {
                read_optional_trimmed(root, &dir.join("vendor"), max_bytes)
                    .ok()
                    .flatten()
            });
            if let Some(vendor) = &vendor_id {
                vendors.insert(vendor.to_ascii_lowercase());
            }
            let device_id = pci_dir.as_deref().and_then(|dir| {
                read_optional_trimmed(root, &dir.join("device"), max_bytes)
                    .ok()
                    .flatten()
            });
            let pci_class = pci_dir.as_deref().and_then(|dir| {
                read_optional_trimmed(root, &dir.join("class"), max_bytes)
                    .ok()
                    .flatten()
            });
            devices.push(json!({
                "card": name,
                "vendor_id": vendor_id,
                "device_id": device_id,
                "driver": driver,
                "driver_status": driver_status,
                "pci_class": pci_class,
            }));
        } else if is_drm_connector_name(&name) {
            let (connector, has_edid) = read_drm_connector(root, &name, &path, max_bytes);
            if has_edid {
                edid_present_count += 1;
            }
            connectors.push(connector);
        }
    }

    Ok(DrmSnapshot {
        device_count,
        unbound_card_count,
        drivers_bound: drivers.into_iter().collect(),
        devices,
        hybrid_detected: device_count >= 2 && vendors.len() >= 2,
        connectors,
        edid_present_count,
    })
}

fn read_drm_connector(root: &Path, name: &str, path: &Path, max_bytes: usize) -> (Value, bool) {
    let status = read_optional_trimmed(root, &path.join("status"), max_bytes)
        .ok()
        .flatten();
    let modes = read_optional_trimmed(root, &path.join("modes"), max_bytes)
        .ok()
        .flatten()
        .map(|raw| {
            raw.lines()
                .map(str::trim)
                .filter(|line| !line.is_empty())
                .take(MAX_CONNECTOR_MODES)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    // Inspect EDID file size only; never read or emit raw EDID bytes.
    let has_edid = fs::metadata(path.join("edid"))
        .is_ok_and(|meta| meta.is_file() && meta.len() >= MIN_EDID_BYTES);
    (
        json!({
            "name": name,
            "status": status,
            "modes": modes,
        }),
        has_edid,
    )
}

fn has_pci_display_attr_files(root: &Path, dir: &Path, max_bytes: usize) -> bool {
    if !dir.join("vendor").is_file() {
        return false;
    }
    read_optional_trimmed(root, &dir.join("class"), max_bytes)
        .ok()
        .flatten()
        .is_some_and(|class| class.to_ascii_lowercase().starts_with("0x03"))
}

fn resolve_pci_attr_dir(device_dir: &Path, root: &Path, max_bytes: usize) -> Option<PathBuf> {
    let canonical_root = fs::canonicalize(root).ok()?;
    let canonical_device = fs::canonicalize(device_dir).ok()?;
    if !canonical_device.starts_with(&canonical_root) {
        return None;
    }
    if canonical_device.join("vendor").is_file() {
        return Some(canonical_device);
    }
    let mut current = canonical_device.as_path();
    for _ in 0..MAX_PCI_PARENT_DEPTH {
        let parent = current.parent()?;
        if !parent.starts_with(&canonical_root) {
            return None;
        }
        if has_pci_display_attr_files(root, parent, max_bytes) {
            return Some(parent.to_path_buf());
        }
        current = parent;
    }
    None
}

enum CardDriverState {
    Bound(String),
    Unbound,
    PermissionDenied,
    Failed,
}

fn read_card_driver(root: &Path, device_dir: &Path, max_bytes: usize) -> CardDriverState {
    match read_bounded_file_contained(root, &device_dir.join("uevent"), max_bytes) {
        Ok(uevent) => match uevent
            .lines()
            .find_map(|l| l.strip_prefix("DRIVER="))
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
        {
            Some(name) => CardDriverState::Bound(name),
            None => CardDriverState::Unbound,
        },
        Err(err) if err.code == ErrorCode::PermissionDenied => CardDriverState::PermissionDenied,
        Err(err) if err.code == ErrorCode::NotFound => CardDriverState::Unbound,
        Err(_) => CardDriverState::Failed,
    }
}

fn is_drm_card_name(name: &str) -> bool {
    name.strip_prefix("card")
        .is_some_and(|rest| !rest.is_empty() && rest.chars().all(|c| c.is_ascii_digit()))
}

fn is_drm_connector_name(name: &str) -> bool {
    name.strip_prefix("card")
        .and_then(|rest| rest.split_once('-'))
        .is_some_and(|(idx, conn)| {
            !idx.is_empty() && idx.chars().all(|c| c.is_ascii_digit()) && !conn.is_empty()
        })
}

impl GpuCollector {
    async fn collect_graphics_probes(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) {
        let vulkan = self
            .run_availability_probe(
                "gpu.vulkaninfo",
                &["/usr/bin/vulkaninfo"],
                vec!["--summary".to_owned()],
                scan_id,
                observed_at,
                started,
                timeout_ms,
                records,
            )
            .await;
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "gpu.vulkan_available",
            vulkan,
            None,
            observed_at,
            EvidenceSource::Command,
        ));

        let opengl = self
            .run_availability_probe(
                "gpu.glxinfo",
                &["/usr/bin/glxinfo"],
                vec!["-B".to_owned()],
                scan_id,
                observed_at,
                started,
                timeout_ms,
                records,
            )
            .await;
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "gpu.opengl_available",
            opengl,
            None,
            observed_at,
            EvidenceSource::Command,
        ));

        let has_x11_display = self
            .display_env
            .display
            .as_deref()
            .is_some_and(|v| !v.trim().is_empty());
        let xrandr = if has_x11_display {
            self.run_availability_probe(
                "display.xrandr",
                &["/usr/bin/xrandr"],
                vec!["--query".to_owned()],
                scan_id,
                observed_at,
                started,
                timeout_ms,
                records,
            )
            .await
        } else {
            json!("skipped_no_x11_display")
        };
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "display.xrandr_available",
            xrandr,
            None,
            observed_at,
            EvidenceSource::Command,
        ));
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_availability_probe(
        &self,
        probe_id: &str,
        candidates: &[&'static str],
        args: Vec<String>,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) -> Value {
        let Some(program) = resolve_allowlisted_binary(&self.root, candidates) else {
            return json!("tool_missing");
        };
        let out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program,
                args,
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: None,
            },
            started,
            timeout_ms,
        )
        .await;
        emit_probe_evidence(records, scan_id, self.id(), probe_id, &out, observed_at);
        match out.status {
            ProbeStatus::Ok => json!(true),
            ProbeStatus::NonZeroExit => json!(false),
            other => json!(other.as_str()),
        }
    }
}
