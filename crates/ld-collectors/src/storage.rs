//! Bounded, read-only storage inventory, SMART health probes, and mount repair safety checks.

use crate::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeOutput, ProbeRequest, ProbeRunner,
    ProbeStatus, SystemProbeRunner, emit_probe_evidence, resolve_allowlisted_binary,
};
use crate::{
    Collector, CollectorContext, DirEntries, collector_error, make_evidence_with_source,
    now_unix_millis, read_dir_sorted, read_optional_trimmed, run_probe_bounded,
};
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{
    AppError, DiagnosticCategory, Evidence, EvidenceSource, ScanId, ScanRequest, UnixMillis,
};
use ld_platform::{DEFAULT_MAX_FILE_BYTES, read_bounded_file_contained};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_SYSFS_ENTRIES: usize = 256;
const MAX_SMART_DEVICES: usize = 16;
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Precondition result determining whether an offline filesystem check may even be considered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum FilesystemRepairPrecondition {
    /// Target filesystem (or a nested mountpoint beneath it) is currently mounted; online repair is refused.
    RefusedMounted {
        /// Mounted target path matching the request.
        mountpoint: String,
        /// Filesystem type reported by `/proc/mounts`.
        fstype: String,
        /// Safe offline recovery guidance emphasizing backup or read-only imaging.
        guidance: String,
    },
    /// Target mountpoint is not listed in `/proc/mounts`.
    NotMounted {
        /// Safe preparation guidance emphasizing backup or read-only imaging before offline checks.
        guidance: String,
    },
    /// Mount state could not be determined reliably.
    Unknown {
        /// Safe explanation describing why verification could not complete.
        reason: String,
    },
}

/// Evaluates whether a target mountpoint is mounted before considering any filesystem repair.
///
/// Mounted filesystems are always refused with backup/imaging guidance and never receive
/// destructive advice.
pub fn check_filesystem_repair_preconditions(
    mountpoint: &str,
    mounts_content: &str,
) -> FilesystemRepairPrecondition {
    let trimmed = mountpoint.trim();
    if trimmed.is_empty() || !trimmed.starts_with('/') {
        return FilesystemRepairPrecondition::Unknown {
            reason: "Target mountpoint is empty or not an absolute path.".to_owned(),
        };
    }
    if has_relative_path_segment(trimmed) {
        return FilesystemRepairPrecondition::Unknown {
            reason:
                "Target mountpoint contains '.' or '..' segments; mount state could not be verified safely."
                    .to_owned(),
        };
    }
    if mounts_content.trim().is_empty() {
        return FilesystemRepairPrecondition::Unknown {
            reason: "Mount table contents were empty; mount state could not be verified."
                .to_owned(),
        };
    }

    let target = normalize_mount_path(trimmed);
    let nested_prefix = if target == "/" {
        "/".to_owned()
    } else {
        format!("{target}/")
    };

    let mut parsed_entries = 0usize;
    for line in mounts_content.lines() {
        let mut parts = line.split_whitespace();
        let (Some(_source), Some(raw_mount), Some(fstype)) =
            (parts.next(), parts.next(), parts.next())
        else {
            continue;
        };
        parsed_entries += 1;
        let mounted = normalize_mount_path(&unescape_mount_field(raw_mount));
        if mounted == target || (target != "/" && mounted.starts_with(&nested_prefix)) {
            return FilesystemRepairPrecondition::RefusedMounted {
                mountpoint: mounted,
                fstype: fstype.to_owned(),
                guidance: "Online filesystem repair is refused while mounted. Create a verified backup or read-only disk image first, then unmount or boot a live recovery environment before running an offline read-only check.".to_owned(),
            };
        }
    }

    if parsed_entries == 0 {
        return FilesystemRepairPrecondition::Unknown {
            reason: "Mount table contained no valid entries; mount state could not be verified."
                .to_owned(),
        };
    }

    FilesystemRepairPrecondition::NotMounted {
        guidance: "Target is not listed as mounted. Create a verified backup or read-only disk image before attempting any offline filesystem check.".to_owned(),
    }
}

/// Collects read-only mount inventory, block devices, complex layout markers, SMART probes,
/// and I/O error indicators (never modifies filesystems).
#[derive(Clone)]
pub struct StorageCollector {
    root: PathBuf,
    max_file_bytes: usize,
    runner: Arc<dyn ProbeRunner>,
}

impl fmt::Debug for StorageCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StorageCollector")
            .field("root", &self.root)
            .field("max_file_bytes", &self.max_file_bytes)
            .finish_non_exhaustive()
    }
}

impl StorageCollector {
    /// Creates a collector targeting `/` with [`SystemProbeRunner`].
    pub fn new() -> Self {
        Self::with_probe_runner("/", DEFAULT_MAX_FILE_BYTES, Arc::new(SystemProbeRunner))
    }

    /// Creates a fixture-isolated collector targeting `root` with [`NoopProbeRunner`].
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
        let started = Instant::now();
        let scan_id = ctx.scan_id;
        let observed_at = now_unix_millis();

        let fs_snapshot =
            run_storage_fs_bounded(self.root.clone(), self.max_file_bytes, ctx.timeout_ms).await?;
        let mut records = fs_snapshot.to_evidence(scan_id, observed_at);
        let mut device_names = fs_snapshot.physical_device_names;

        self.collect_lsblk(
            &mut device_names,
            scan_id,
            observed_at,
            started,
            ctx.timeout_ms,
            &mut records,
        )
        .await;

        let (smart_status, smart_devices) = self
            .collect_smart(
                &device_names,
                scan_id,
                observed_at,
                started,
                ctx.timeout_ms,
                &mut records,
            )
            .await;
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "storage.smart_status",
            smart_status,
            None,
            observed_at,
            EvidenceSource::Command,
        ));
        if !smart_devices.is_empty() {
            records.push(make_evidence_with_source(
                scan_id,
                self.id(),
                "storage.smart_devices",
                json!(smart_devices),
                None,
                observed_at,
                EvidenceSource::Command,
            ));
        }

        let kernel_io_errors = self
            .collect_io_error_journal(scan_id, observed_at, started, ctx.timeout_ms, &mut records)
            .await;
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "storage.io_error_indicators",
            json!({
                "readonly_mount_count": fs_snapshot.readonly_mounts.len(),
                "raid_degraded_arrays": fs_snapshot.raid_degraded_arrays,
                "kernel_io_error_count": kernel_io_errors,
            }),
            None,
            observed_at,
            EvidenceSource::Procfs,
        ));

        Ok(records)
    }
}

async fn run_storage_fs_bounded(
    root: PathBuf,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<StorageFsSnapshot, AppError> {
    if timeout_ms == 0 {
        return Err(collector_error(
            ld_domain::ErrorCode::InvalidArgument,
            "Collector timeout must be greater than zero milliseconds.",
            false,
        ));
    }
    let join = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::task::spawn_blocking(move || collect_storage_fs(&root, max_bytes)),
    )
    .await;
    match join {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(collector_error(
            ld_domain::ErrorCode::CollectorFailed,
            "Collector worker task terminated unexpectedly.",
            false,
        )),
        Err(_) => Err(collector_error(
            ld_domain::ErrorCode::OperationTimeout,
            "Collector execution exceeded its timeout budget.",
            true,
        )),
    }
}

struct StorageFsSnapshot {
    mount_count: u64,
    readonly_mounts: Vec<String>,
    block_devices: Value,
    partitions: Value,
    complex_layouts: Value,
    raid_degraded_arrays: Vec<String>,
    physical_device_names: Vec<String>,
}

impl StorageFsSnapshot {
    fn to_evidence(&self, scan_id: ScanId, observed_at: UnixMillis) -> Vec<Evidence> {
        vec![
            make_evidence_with_source(
                scan_id,
                "system.storage",
                "storage.mount_count",
                json!(self.mount_count),
                None,
                observed_at,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.storage",
                "storage.readonly_mounts",
                json!(self.readonly_mounts),
                None,
                observed_at,
                EvidenceSource::Procfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.storage",
                "storage.block_devices",
                self.block_devices.clone(),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.storage",
                "storage.partitions",
                self.partitions.clone(),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.storage",
                "storage.complex_layouts",
                self.complex_layouts.clone(),
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ),
            make_evidence_with_source(
                scan_id,
                "system.storage",
                "storage.inodes_status",
                json!("unavailable"),
                None,
                observed_at,
                EvidenceSource::Procfs,
            ),
        ]
    }
}

fn collect_storage_fs(root: &Path, max_bytes: usize) -> Result<StorageFsSnapshot, AppError> {
    let raw_mounts = read_bounded_file_contained(root, &root.join("proc/mounts"), max_bytes)?;
    let (mount_count, readonly_mounts) = parse_mounts(&raw_mounts);
    let block_info = read_block_devices(root, max_bytes);
    let (raid_arrays, raid_degraded_arrays) = read_mdstat(root, max_bytes);
    let btrfs_fs_count = count_btrfs_filesystems(root);

    let complex_layouts = json!({
        "lvm_detected": !block_info.lvm_devices.is_empty(),
        "lvm_devices": block_info.lvm_devices,
        "raid_detected": !raid_arrays.is_empty(),
        "raid_arrays": raid_arrays,
        "btrfs_detected": btrfs_fs_count > 0,
        "btrfs_fs_count": btrfs_fs_count,
        "luks_detected": block_info.luks_detected,
    });

    Ok(StorageFsSnapshot {
        mount_count,
        readonly_mounts,
        block_devices: block_info.devices_json,
        partitions: block_info.partitions_json,
        complex_layouts,
        raid_degraded_arrays,
        physical_device_names: block_info.physical_names,
    })
}

fn parse_mounts(raw: &str) -> (u64, Vec<String>) {
    let mut mount_count: u64 = 0;
    let mut readonly_mounts = Vec::new();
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
        if opts.split(',').any(|opt| opt == "ro") {
            readonly_mounts.push(redact_text(&unescape_mount_field(mountpoint)).0);
        }
    }
    (mount_count, readonly_mounts)
}

struct BlockDeviceInfo {
    devices_json: Value,
    partitions_json: Value,
    physical_names: Vec<String>,
    lvm_devices: Vec<String>,
    luks_detected: bool,
}

fn read_block_devices(root: &Path, max_bytes: usize) -> BlockDeviceInfo {
    let entries = match read_dir_sorted(&root.join("sys/block"), MAX_SYSFS_ENTRIES) {
        DirEntries::Ready(list) => list,
        DirEntries::NotFound => {
            return BlockDeviceInfo {
                devices_json: json!("not_detected"),
                partitions_json: json!("not_detected"),
                physical_names: Vec::new(),
                lvm_devices: Vec::new(),
                luks_detected: false,
            };
        }
        DirEntries::PermissionDenied => {
            return BlockDeviceInfo {
                devices_json: json!("permission_denied"),
                partitions_json: json!("permission_denied"),
                physical_names: Vec::new(),
                lvm_devices: Vec::new(),
                luks_detected: false,
            };
        }
        DirEntries::Failed => {
            return BlockDeviceInfo {
                devices_json: json!("failed"),
                partitions_json: json!("failed"),
                physical_names: Vec::new(),
                lvm_devices: Vec::new(),
                luks_detected: false,
            };
        }
    };

    let mut devices = Vec::new();
    let mut partitions = BTreeSet::new();
    let mut physical_names = Vec::new();
    let mut lvm_devices = Vec::new();
    let mut luks_detected = false;

    for (name, path) in entries {
        if name.starts_with("loop") || name.starts_with("ram") {
            continue;
        }
        let size_bytes = read_optional_trimmed(root, &path.join("size"), max_bytes)
            .ok()
            .flatten()
            .and_then(|s| s.parse::<u64>().ok())
            .and_then(|sectors| sectors.checked_mul(512));
        let removable = read_bool_flag(root, &path.join("removable"), max_bytes);
        let read_only = read_bool_flag(root, &path.join("ro"), max_bytes);
        let rotational = read_bool_flag(root, &path.join("queue/rotational"), max_bytes);
        let model = read_optional_trimmed(root, &path.join("device/model"), max_bytes)
            .ok()
            .flatten()
            .map(|m| redact_text(&m).0);

        if name.starts_with("dm-") {
            // Inspect dm/uuid prefixes only; never emit raw dm/uuid values.
            if let Some(uuid) = read_optional_trimmed(root, &path.join("dm/uuid"), max_bytes)
                .ok()
                .flatten()
            {
                if uuid.starts_with("LVM-") {
                    let dm_name = read_optional_trimmed(root, &path.join("dm/name"), max_bytes)
                        .ok()
                        .flatten()
                        .map_or_else(|| name.clone(), |raw| redact_uuids(&redact_text(&raw).0));
                    lvm_devices.push(dm_name);
                } else if uuid.starts_with("CRYPT-") {
                    luks_detected = true;
                }
            }
        } else if !is_non_smart_device(&name) && is_safe_device_name(&name) {
            physical_names.push(name.clone());
        }

        if let DirEntries::Ready(children) = read_dir_sorted(&path, MAX_SYSFS_ENTRIES) {
            for (child_name, child_path) in children {
                if child_name.starts_with(&name) && child_path.join("partition").is_file() {
                    partitions.insert(child_name);
                }
            }
        }

        devices.push(json!({
            "name": name,
            "size_bytes": size_bytes,
            "removable": removable,
            "read_only": read_only,
            "rotational": rotational,
            "model": model,
        }));
    }

    let sorted_partitions: Vec<String> = partitions.into_iter().collect();
    BlockDeviceInfo {
        devices_json: json!(devices),
        partitions_json: json!(sorted_partitions),
        physical_names,
        lvm_devices,
        luks_detected,
    }
}

fn read_mdstat(root: &Path, max_bytes: usize) -> (Vec<String>, Vec<String>) {
    let Ok(Some(raw)) = read_optional_trimmed(root, &root.join("proc/mdstat"), max_bytes) else {
        return (Vec::new(), Vec::new());
    };
    let mut arrays = Vec::new();
    let mut degraded = Vec::new();
    let mut current_array: Option<String> = None;

    for line in raw.lines() {
        let trimmed = line.trim();
        if let Some((name, rest)) = trimmed.split_once(" : ")
            && (rest.starts_with("active") || rest.starts_with("inactive"))
        {
            let array_name = name.trim().to_owned();
            arrays.push(array_name.clone());
            current_array = Some(array_name);
        } else if let Some(array_name) = &current_array
            && is_mdstat_degraded_line(trimmed)
            && !degraded.iter().any(|item| item == array_name)
        {
            degraded.push(array_name.clone());
        }
    }
    (arrays, degraded)
}

fn is_mdstat_degraded_line(line: &str) -> bool {
    if line.to_ascii_lowercase().contains("degraded") {
        return true;
    }
    // mdstat reports member health brackets like [UU] or [U_].
    line.rsplit('[')
        .next()
        .and_then(|tail| tail.split_once(']'))
        .is_some_and(|(flags, _)| {
            flags.contains('_') && flags.chars().all(|c| c == 'U' || c == '_')
        })
}

fn count_btrfs_filesystems(root: &Path) -> usize {
    let DirEntries::Ready(entries) = read_dir_sorted(&root.join("sys/fs/btrfs"), MAX_SYSFS_ENTRIES)
    else {
        return 0;
    };
    // Count entries only; never emit Btrfs filesystem UUID directory names.
    entries
        .into_iter()
        .filter(|(name, path)| name != "features" && path.is_dir())
        .count()
}

fn merge_lsblk_devices(stdout: &str, physical_names: &mut Vec<String>) {
    let Ok(parsed) = serde_json::from_str::<Value>(stdout) else {
        return;
    };
    let Some(list) = parsed.get("blockdevices").and_then(Value::as_array) else {
        return;
    };
    for entry in list {
        let dev_type = entry.get("type").and_then(Value::as_str);
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            continue;
        };
        if dev_type == Some("disk")
            && !is_non_smart_device(name)
            && is_safe_device_name(name)
            && !physical_names.iter().any(|existing| existing == name)
        {
            physical_names.push(name.to_owned());
        }
    }
}

impl StorageCollector {
    async fn collect_lsblk(
        &self,
        device_names: &mut Vec<String>,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) {
        let Some(lsblk) = resolve_allowlisted_binary(&self.root, &["/usr/bin/lsblk"]) else {
            return;
        };
        let lsblk_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: lsblk,
                args: vec!["-J".to_owned(), "-b".to_owned()],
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
            "storage.lsblk",
            &lsblk_out,
            observed_at,
        );
        if lsblk_out.status == ProbeStatus::Ok {
            merge_lsblk_devices(&lsblk_out.stdout, device_names);
        }
    }

    async fn collect_smart(
        &self,
        device_names: &[String],
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) -> (Value, Vec<Value>) {
        let smartctl =
            resolve_allowlisted_binary(&self.root, &["/usr/sbin/smartctl", "/usr/bin/smartctl"]);
        let nvme = resolve_allowlisted_binary(&self.root, &["/usr/sbin/nvme", "/usr/bin/nvme"]);
        if smartctl.is_none() && nvme.is_none() {
            return (json!("tool_missing"), Vec::new());
        }
        if device_names.is_empty() {
            return (json!("not_detected"), Vec::new());
        }

        let mut statuses = Vec::new();
        let mut device_results = Vec::new();
        let mut smartctl_version_captured = false;
        let mut nvme_version_captured = false;
        for dev in device_names.iter().take(MAX_SMART_DEVICES) {
            if !is_safe_device_name(dev) {
                continue;
            }
            let dev_path = format!("/dev/{dev}");
            let (program, args, is_nvme) = if dev.starts_with("nvme") {
                if let Some(bin) = nvme {
                    (
                        bin,
                        vec![
                            "smart-log".to_owned(),
                            dev_path,
                            "-o".to_owned(),
                            "json".to_owned(),
                        ],
                        true,
                    )
                } else if let Some(bin) = smartctl {
                    (bin, vec!["-H".to_owned(), "-j".to_owned(), dev_path], false)
                } else {
                    statuses.push("tool_missing");
                    device_results.push(json!({ "device": dev, "status": "tool_missing" }));
                    continue;
                }
            } else if let Some(bin) = smartctl {
                (bin, vec!["-H".to_owned(), "-j".to_owned(), dev_path], false)
            } else {
                statuses.push("tool_missing");
                device_results.push(json!({ "device": dev, "status": "tool_missing" }));
                continue;
            };

            let version_args: Option<&'static [&'static str]> = if is_nvme {
                if nvme_version_captured {
                    None
                } else {
                    nvme_version_captured = true;
                    Some(&["version"])
                }
            } else if smartctl_version_captured {
                None
            } else {
                smartctl_version_captured = true;
                Some(&["--version"])
            };
            let output = run_probe_bounded(
                self.runner.as_ref(),
                ProbeRequest {
                    program,
                    args,
                    timeout: DEFAULT_PROBE_TIMEOUT,
                    max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                    capture_version_args: version_args,
                },
                started,
                timeout_ms,
            )
            .await;
            emit_probe_evidence(
                records,
                scan_id,
                self.id(),
                &format!("storage.smart.{dev}"),
                &output,
                observed_at,
            );
            let dev_status = classify_smart_output(&output, is_nvme);
            statuses.push(dev_status);
            device_results.push(json!({
                "device": dev,
                "status": dev_status,
            }));
        }

        let aggregate = aggregate_smart_statuses(&statuses);
        (json!(aggregate), device_results)
    }

    async fn collect_io_error_journal(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) -> Value {
        let Some(journalctl) = resolve_allowlisted_binary(&self.root, &["/usr/bin/journalctl"])
        else {
            return json!("tool_missing");
        };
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
            timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            scan_id,
            self.id(),
            "storage.io_journal",
            &output,
            observed_at,
        );
        match output.status {
            ProbeStatus::Ok => {
                let count = output
                    .stdout
                    .lines()
                    .filter(|line| is_kernel_io_error(line))
                    .count();
                json!(count)
            }
            ProbeStatus::PermissionDenied => json!("permission_denied"),
            ProbeStatus::ToolMissing => json!("tool_missing"),
            ProbeStatus::TimedOut => json!("timed_out"),
            ProbeStatus::NonZeroExit => {
                let lower = output.stderr.to_ascii_lowercase();
                if lower.contains("permission") || lower.contains("denied") {
                    json!("permission_denied")
                } else {
                    json!("unavailable")
                }
            }
            ProbeStatus::Unsupported | ProbeStatus::Failed => json!("failed"),
        }
    }
}

fn parse_json_object(stdout: &str) -> Option<Value> {
    if let Ok(parsed) = serde_json::from_str::<Value>(stdout) {
        return Some(parsed);
    }
    let start = stdout.find('{')?;
    let end = stdout.rfind('}')?;
    if start > end {
        return None;
    }
    serde_json::from_str::<Value>(&stdout[start..=end]).ok()
}

fn is_permission_text(text: &str) -> bool {
    let lower = text.to_ascii_lowercase();
    lower.contains("permission") || lower.contains("operation not permitted")
}

fn smartctl_json_indicates_permission_denied(parsed: &Value) -> bool {
    parsed
        .pointer("/smartctl/messages")
        .and_then(Value::as_array)
        .is_some_and(|messages| {
            messages.iter().any(|msg| {
                msg.get("string")
                    .and_then(Value::as_str)
                    .is_some_and(is_permission_text)
            })
        })
}

fn classify_smart_output(output: &ProbeOutput, is_nvme: bool) -> &'static str {
    let parsed = if matches!(output.status, ProbeStatus::Ok | ProbeStatus::NonZeroExit) {
        parse_json_object(&output.stdout)
    } else {
        None
    };

    if let Some(parsed_val) = &parsed {
        if is_nvme {
            if let Some(warning) = parsed_val.get("critical_warning").and_then(Value::as_u64) {
                return if warning == 0 {
                    "available"
                } else {
                    "hardware_failure"
                };
            }
        } else if let Some(passed) = parsed_val
            .get("smart_status")
            .and_then(|section| section.get("passed"))
            .and_then(Value::as_bool)
        {
            return if passed {
                "available"
            } else {
                "hardware_failure"
            };
        }
    }

    match output.status {
        ProbeStatus::PermissionDenied => "permission_denied",
        ProbeStatus::ToolMissing => "tool_missing",
        ProbeStatus::TimedOut => "timed_out",
        ProbeStatus::NonZeroExit => {
            if is_permission_text(&output.stderr)
                || (!is_nvme
                    && parsed
                        .as_ref()
                        .is_some_and(smartctl_json_indicates_permission_denied))
            {
                "permission_denied"
            } else {
                "failed"
            }
        }
        ProbeStatus::Ok => "unavailable",
        ProbeStatus::Unsupported | ProbeStatus::Failed => "failed",
    }
}

fn smart_status_rank(status: &str) -> (&'static str, u8) {
    match status {
        "hardware_failure" => ("hardware_failure", 7),
        "permission_denied" => ("permission_denied", 6),
        "timed_out" => ("timed_out", 5),
        "failed" => ("failed", 4),
        "tool_missing" => ("tool_missing", 3),
        "available" => ("available", 1),
        "not_detected" => ("not_detected", 0),
        // "unavailable" and any unexpected status share rank 2.
        _ => ("unavailable", 2),
    }
}

fn aggregate_smart_statuses(statuses: &[&'static str]) -> &'static str {
    statuses
        .iter()
        .map(|status| smart_status_rank(status))
        .max_by_key(|(_, rank)| *rank)
        .map_or("not_detected", |(canonical, _)| canonical)
}

fn is_uuid_at(bytes: &[u8], start: usize) -> bool {
    const UUID_LEN: usize = 36;
    if start + UUID_LEN > bytes.len() {
        return false;
    }
    if start > 0 && bytes[start - 1].is_ascii_hexdigit() {
        return false;
    }
    if start + UUID_LEN < bytes.len() && bytes[start + UUID_LEN].is_ascii_hexdigit() {
        return false;
    }
    for (offset, &byte) in bytes[start..start + UUID_LEN].iter().enumerate() {
        if matches!(offset, 8 | 13 | 18 | 23) {
            if byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn redact_uuids(input: &str) -> String {
    const UUID_LEN: usize = 36;
    let bytes = input.as_bytes();
    if bytes.len() < UUID_LEN {
        return input.to_owned();
    }
    let mut out = String::with_capacity(input.len());
    let mut index = 0;
    while index < bytes.len() {
        if is_uuid_at(bytes, index) {
            out.push_str("[UUID]");
            index += UUID_LEN;
        } else {
            let ch = input[index..].chars().next().expect("valid UTF-8 boundary");
            out.push(ch);
            index += ch.len_utf8();
        }
    }
    out
}

fn is_kernel_io_error(line: &str) -> bool {
    let lower = line.to_ascii_lowercase();
    [
        "i/o error",
        "blk_update_request",
        "buffer i/o error",
        "ext4-fs error",
        "btrfs error",
        "xfs corruption",
        "remounting filesystem read-only",
    ]
    .iter()
    .any(|pattern| lower.contains(pattern))
}

fn read_bool_flag(root: &Path, path: &Path, max_bytes: usize) -> Option<bool> {
    match read_optional_trimmed(root, path, max_bytes)
        .ok()
        .flatten()?
        .as_str()
    {
        "1" => Some(true),
        "0" => Some(false),
        _ => None,
    }
}

fn is_indexed_device(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|suffix| !suffix.is_empty() && suffix.bytes().all(|b| b.is_ascii_digit()))
}

fn is_non_smart_device(name: &str) -> bool {
    name.starts_with("zram")
        || name.starts_with("loop")
        || name.starts_with("ram")
        || is_indexed_device(name, "fd")
        || is_indexed_device(name, "sr")
}

fn is_safe_device_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && name.len() <= 64
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_' || byte == b'-')
}

fn has_relative_path_segment(path: &str) -> bool {
    path.split('/').any(|segment| matches!(segment, "." | ".."))
}

fn normalize_mount_path(path: &str) -> String {
    let mut normalized = String::new();
    for segment in path.split('/').filter(|seg| !seg.is_empty()) {
        normalized.push('/');
        normalized.push_str(segment);
    }
    if normalized.is_empty() {
        "/".to_owned()
    } else {
        normalized
    }
}

fn unescape_mount_field(field: &str) -> String {
    field
        .replace("\\040", " ")
        .replace("\\011", "\t")
        .replace("\\012", "\n")
        .replace("\\134", "\\")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aggregate_smart_statuses_ranks_blind_spots_ahead_of_available() {
        assert_eq!(aggregate_smart_statuses(&[]), "not_detected");
        assert_eq!(aggregate_smart_statuses(&["not_detected"]), "not_detected");
        assert_eq!(
            aggregate_smart_statuses(&["available", "not_detected"]),
            "available"
        );
        assert_eq!(
            aggregate_smart_statuses(&["available", "unavailable"]),
            "unavailable"
        );
        assert_eq!(
            aggregate_smart_statuses(&["available", "unknown_state"]),
            "unavailable"
        );
        assert_eq!(aggregate_smart_statuses(&["unknown_state"]), "unavailable");
        assert_eq!(
            aggregate_smart_statuses(&["tool_missing", "unavailable", "available"]),
            "tool_missing"
        );
        assert_eq!(
            aggregate_smart_statuses(&["failed", "tool_missing", "available"]),
            "failed"
        );
        assert_eq!(
            aggregate_smart_statuses(&["timed_out", "failed", "available"]),
            "timed_out"
        );
        assert_eq!(
            aggregate_smart_statuses(&["permission_denied", "timed_out", "available"]),
            "permission_denied"
        );
        assert_eq!(
            aggregate_smart_statuses(&["hardware_failure", "permission_denied", "available"]),
            "hardware_failure"
        );
    }

    #[test]
    fn redact_uuids_masks_hyphenated_uuids_case_insensitively() {
        assert_eq!(
            redact_uuids("vg0-luks-12345678-1234-1234-1234-123456789abc"),
            "vg0-luks-[UUID]"
        );
        assert_eq!(
            redact_uuids("pv-ABCDEF01-2345-6789-ABCD-EF0123456789-data"),
            "pv-[UUID]-data"
        );
        assert_eq!(
            redact_uuids("a12345678-1234-1234-1234-123456789abc"),
            "a12345678-1234-1234-1234-123456789abc"
        );
        assert_eq!(redact_uuids("vg0-root"), "vg0-root");
    }

    #[test]
    fn non_smart_device_filter_skips_virtual_floppy_and_optical_devices() {
        for skipped in ["zram0", "loop0", "ram0", "fd0", "fd1", "fd12", "sr0", "sr1"] {
            assert!(
                is_non_smart_device(skipped),
                "expected {skipped} to be filtered from SMART probing"
            );
        }
        for physical in [
            "sda", "vda", "vdb", "nvme0n1", "mmcblk0", "fd", "fda", "sr", "srx", "sra",
        ] {
            assert!(
                !is_non_smart_device(physical),
                "expected {physical} not to be treated as non-SMART"
            );
        }
    }
}
