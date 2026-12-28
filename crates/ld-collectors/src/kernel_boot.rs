//! Read-only collector for kernel, initramfs, modules, taint, DKMS, bootloader, and Secure Boot.

use crate::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeOutput, ProbeRequest, ProbeRunner,
    ProbeStatus, SystemProbeRunner, emit_probe_evidence, resolve_allowlisted_binary,
};
use crate::{
    Collector, CollectorContext, DirEntries, make_evidence_with_source, now_unix_millis,
    read_dir_sorted, run_probe_bounded,
};
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{
    AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceSource, ScanId, ScanRequest,
    UnixMillis,
};
use ld_platform::{DEFAULT_MAX_FILE_BYTES, read_bounded_file};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt;
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const COLLECTOR_ID: &str = "system.boot_kernel";
const MAX_OSRELEASE_BYTES: usize = 256;
const MAX_TAINT_BYTES: usize = 64;
const MAX_BOOT_DIR_ENTRIES: usize = 256;
const MAX_INSTALLED_KERNELS: usize = 64;
const MAX_MODULE_PREVIEW: usize = 64;
const MAX_EFIVARS_SCAN: usize = 2048;
const MAX_EFIVAR_BYTES: u64 = 64;
const STANDARD_SECURE_BOOT_EFIVAR: &str = "SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c";
const MAX_LOADER_ENTRIES: usize = 128;
const MAX_DKMS_ENTRIES: usize = 128;
const MAX_DKMS_DEPTH_ENTRIES: usize = 64;
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Linux kernel ABI taint bit definitions (`include/linux/panic.h`).
const TAINT_BITS: &[(u64, &str)] = &[
    (1 << 0, "proprietary_module"),
    (1 << 1, "forced_module"),
    (1 << 2, "cpu_out_of_spec"),
    (1 << 3, "forced_rmmod"),
    (1 << 4, "machine_check"),
    (1 << 5, "bad_page"),
    (1 << 6, "userspace_request"),
    (1 << 7, "kernel_die"),
    (1 << 8, "acpi_override"),
    (1 << 9, "kernel_warning"),
    (1 << 10, "staging_driver"),
    (1 << 11, "firmware_workaround"),
    (1 << 12, "out_of_tree_module"),
    (1 << 13, "unsigned_module"),
    (1 << 14, "softlockup"),
    (1 << 15, "livepatch"),
    (1 << 16, "auxiliary"),
    (1 << 17, "randstruct"),
    (1 << 18, "test_module"),
];

const KNOWN_TAINT_MASK: u64 = (1u64 << 19) - 1;

/// Installed kernel image discovered under `/boot` with initramfs pairing status.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InstalledKernel {
    /// Kernel release version extracted from `vmlinuz-<version>`.
    pub version: String,
    /// Whether a readable matching initramfs/initrd image exists in `/boot`.
    pub has_initramfs: bool,
    /// Whether `version` matches the currently running kernel release.
    pub is_running: bool,
}

/// Parsed DKMS module build/install entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkmsEntry {
    /// DKMS module name (for example, `"nvidia"`).
    pub module: String,
    /// DKMS module version (for example, `"550.100"`).
    pub version: String,
    /// Target kernel release string (empty for `added`-only entries).
    pub kernel: String,
    /// Target CPU architecture (empty for `added`-only entries).
    pub arch: String,
    /// Normalized entry status (for example, `"installed"`, `"built"`, `"added"`, `"unknown"`).
    pub status: String,
}

/// Read-only collector inspecting kernel, initramfs, modules, taint, DKMS, bootloader, and Secure Boot state.
///
/// Production callers should use [`KernelBootCollector::new`] (targeting `/` with
/// [`SystemProbeRunner`]). Fixture callers should use [`KernelBootCollector::with_root`] or
/// pass [`NoopProbeRunner`] / a mock runner to [`KernelBootCollector::with_probe_runner`].
#[derive(Clone)]
pub struct KernelBootCollector {
    root: PathBuf,
    max_bytes: usize,
    runner: Arc<dyn ProbeRunner>,
}

impl fmt::Debug for KernelBootCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KernelBootCollector")
            .field("root", &self.root)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl KernelBootCollector {
    /// Creates a collector targeting `/` with [`SystemProbeRunner`].
    pub fn new() -> Self {
        Self::with_probe_runner("/", DEFAULT_MAX_FILE_BYTES, Arc::new(SystemProbeRunner))
    }

    /// Creates a fixture-isolated collector targeting `root` with [`NoopProbeRunner`].
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        Self::with_probe_runner(root, DEFAULT_MAX_FILE_BYTES, Arc::new(NoopProbeRunner))
    }

    /// Creates a collector with an explicit root, read ceiling, and [`ProbeRunner`].
    pub fn with_probe_runner(
        root: impl Into<PathBuf>,
        max_bytes: usize,
        runner: Arc<dyn ProbeRunner>,
    ) -> Self {
        Self {
            root: root.into(),
            max_bytes,
            runner,
        }
    }
}

impl Default for KernelBootCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for KernelBootCollector {
    fn id(&self) -> &'static str {
        COLLECTOR_ID
    }

    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::BootKernel
    }

    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let started = Instant::now();
        let root = self.root.clone();
        let max_bytes = self.max_bytes;
        let scan_id = ctx.scan_id;
        let observed_at = now_unix_millis();

        let snapshot = run_bounded_snapshot(ctx.timeout_ms, move || {
            collect_fs_snapshot(&root, max_bytes)
        })
        .await?;

        let mut records = Vec::new();
        emit_fs_evidence(&mut records, scan_id, observed_at, &snapshot);

        let probe_ctx = ProbeRunContext {
            scan_id,
            observed_at,
            started,
            timeout_ms: ctx.timeout_ms,
        };

        self.collect_dkms(&probe_ctx, snapshot.running_kernel.as_deref(), &mut records)
            .await;
        self.collect_secure_boot(&probe_ctx, &snapshot.secure_boot_var, &mut records)
            .await;
        self.collect_bootloader(&probe_ctx, &snapshot.bootloader_fs, &mut records)
            .await;

        // Honest safety invariant: this collector never modifies bootloader state.
        records.push(make_evidence_with_source(
            scan_id,
            COLLECTOR_ID,
            "boot.bootloader_write_performed",
            json!(false),
            None,
            observed_at,
            EvidenceSource::Procfs,
        ));

        Ok(records)
    }
}

/// Parses the exact 5-byte UEFI `SecureBoot-*` efivar payload (4-byte attributes + 1-byte value).
pub fn parse_secure_boot_efivar(bytes: &[u8]) -> &'static str {
    if bytes.len() != 5 {
        return "unavailable";
    }
    match bytes[4] {
        1 => "enabled",
        0 => "disabled",
        _ => "unavailable",
    }
}

/// Decodes the Linux `/proc/sys/kernel/tainted` bitmask using standard kernel ABI bit positions.
pub fn decode_kernel_taint(taint: u64) -> Vec<&'static str> {
    if taint == 0 {
        return vec!["untainted"];
    }
    let mut flags = Vec::new();
    for &(mask, label) in TAINT_BITS {
        if taint & mask != 0 {
            flags.push(label);
        }
    }
    if taint & !KNOWN_TAINT_MASK != 0 {
        flags.push("unknown_taint_bit");
    }
    flags
}

/// Parses bounded, redacted entries from `dkms status` output.
pub fn parse_dkms_status(output: &str) -> Vec<DkmsEntry> {
    let mut entries = Vec::new();
    for raw_line in output.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((lhs, rhs)) = line.split_once(':') else {
            continue;
        };
        let status = normalize_dkms_status(rhs);
        let parts: Vec<&str> = lhs.split(',').map(str::trim).collect();
        let parsed = match parts.as_slice() {
            [mod_ver, kernel, arch] => mod_ver
                .split_once('/')
                .map(|(module, version)| (module, version, *kernel, *arch)),
            [module, version, kernel, arch] => Some((*module, *version, *kernel, *arch)),
            [mod_ver] => mod_ver
                .split_once('/')
                .map(|(module, version)| (module, version, "", "")),
            _ => None,
        };
        let Some((module, version, kernel, arch)) = parsed else {
            continue;
        };
        let module = redact_trimmed(module);
        let version = redact_trimmed(version);
        if module.is_empty() || version.is_empty() {
            continue;
        }
        entries.push(DkmsEntry {
            module,
            version,
            kernel: redact_trimmed(kernel),
            arch: redact_trimmed(arch),
            status,
        });
        if entries.len() >= MAX_DKMS_ENTRIES {
            break;
        }
    }
    entries.sort_by(|left, right| {
        (
            &left.module,
            &left.version,
            &left.kernel,
            &left.arch,
            &left.status,
        )
            .cmp(&(
                &right.module,
                &right.version,
                &right.kernel,
                &right.arch,
                &right.status,
            ))
    });
    entries
}

struct ProbeRunContext {
    scan_id: ScanId,
    observed_at: UnixMillis,
    started: Instant,
    timeout_ms: u64,
}

enum EfivarOutcome {
    Absent,
    PermissionDenied,
    Read(&'static str),
}

struct BootloaderFsState {
    kind: &'static str,
    entry_count: Option<u64>,
    status: &'static str,
    permission_denied: bool,
}

struct BootloaderState {
    kind: &'static str,
    entry_count: Option<u64>,
    entry_count_source: EvidenceSource,
    status: &'static str,
    permission_denied: bool,
    source: EvidenceSource,
}

struct FsSnapshot {
    running_kernel: Option<String>,
    kernel_status: &'static str,
    kernels_status: &'static str,
    installed_kernels: Vec<InstalledKernel>,
    modules_status: &'static str,
    modules_loaded_count: u64,
    modules_preview: Vec<String>,
    taint_value: Option<u64>,
    firmware_mode: &'static str,
    secure_boot_var: EfivarOutcome,
    bootloader_fs: BootloaderFsState,
}

async fn run_bounded_snapshot<F>(timeout_ms: u64, task: F) -> Result<FsSnapshot, AppError>
where
    F: FnOnce() -> FsSnapshot + Send + 'static,
{
    if timeout_ms == 0 {
        return Err(AppError {
            code: ErrorCode::InvalidArgument,
            message: "Collector timeout must be greater than zero milliseconds.".to_owned(),
            retryable: false,
            user_action: Some("Provide a positive collector timeout and retry.".to_owned()),
            correlation_id: COLLECTOR_ID.to_owned(),
            details: None,
        });
    }
    let join = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::task::spawn_blocking(task),
    )
    .await;

    match join {
        Ok(Ok(snapshot)) => Ok(snapshot),
        Ok(Err(_)) => Err(AppError {
            code: ErrorCode::CollectorFailed,
            message: "Collector worker task terminated unexpectedly.".to_owned(),
            retryable: false,
            user_action: Some("Retry the scan and inspect local diagnostics.".to_owned()),
            correlation_id: COLLECTOR_ID.to_owned(),
            details: None,
        }),
        Err(_) => Err(AppError {
            code: ErrorCode::OperationTimeout,
            message: "Collector execution exceeded its timeout budget.".to_owned(),
            retryable: true,
            user_action: Some("Retry with a longer scan timeout budget.".to_owned()),
            correlation_id: COLLECTOR_ID.to_owned(),
            details: None,
        }),
    }
}

fn collect_fs_snapshot(root: &Path, max_bytes: usize) -> FsSnapshot {
    let (running_kernel, kernel_status) = read_running_kernel(root);
    let (boot_dir_status, installed_kernels) =
        scan_installed_kernels(root, running_kernel.as_deref());
    let (modules_status, modules_loaded_count, modules_preview) = read_modules(root, max_bytes);
    let taint_value = read_kernel_taint(root);
    let firmware_mode = detect_firmware_mode(root);
    let secure_boot_var = read_secure_boot_efivar(root);
    let bootloader_fs = inspect_bootloader_markers(root, max_bytes);

    FsSnapshot {
        running_kernel,
        kernel_status,
        kernels_status: boot_dir_status,
        installed_kernels,
        modules_status,
        modules_loaded_count,
        modules_preview,
        taint_value,
        firmware_mode,
        secure_boot_var,
        bootloader_fs,
    }
}

fn push_ev(
    records: &mut Vec<Evidence>,
    scan_id: ScanId,
    observed_at: UnixMillis,
    key: &str,
    value: serde_json::Value,
    source: EvidenceSource,
) {
    records.push(make_evidence_with_source(
        scan_id,
        COLLECTOR_ID,
        key,
        value,
        None,
        observed_at,
        source,
    ));
}

fn emit_kernel_evidence(
    records: &mut Vec<Evidence>,
    scan_id: ScanId,
    observed_at: UnixMillis,
    snapshot: &FsSnapshot,
) {
    if let Some(running) = &snapshot.running_kernel {
        push_ev(
            records,
            scan_id,
            observed_at,
            "boot.kernel.running",
            json!(running),
            EvidenceSource::Procfs,
        );
    }
    push_ev(
        records,
        scan_id,
        observed_at,
        "boot.kernel.status",
        json!(snapshot.kernel_status),
        EvidenceSource::Procfs,
    );

    let missing_initramfs = count_to_u64(
        snapshot
            .installed_kernels
            .iter()
            .filter(|kernel| !kernel.has_initramfs)
            .count(),
    );
    let installed = serde_json::to_value(&snapshot.installed_kernels).unwrap_or_else(|_| json!([]));
    push_ev(
        records,
        scan_id,
        observed_at,
        "boot.kernels.status",
        json!(snapshot.kernels_status),
        EvidenceSource::Procfs,
    );
    push_ev(
        records,
        scan_id,
        observed_at,
        "boot.kernels.installed",
        installed,
        EvidenceSource::Procfs,
    );
    push_ev(
        records,
        scan_id,
        observed_at,
        "boot.kernels.missing_initramfs_count",
        json!(missing_initramfs),
        EvidenceSource::Procfs,
    );
}

fn emit_fs_evidence(
    records: &mut Vec<Evidence>,
    scan_id: ScanId,
    observed_at: UnixMillis,
    snapshot: &FsSnapshot,
) {
    emit_kernel_evidence(records, scan_id, observed_at, snapshot);

    push_ev(
        records,
        scan_id,
        observed_at,
        "boot.modules.status",
        json!(snapshot.modules_status),
        EvidenceSource::Procfs,
    );
    push_ev(
        records,
        scan_id,
        observed_at,
        "boot.modules.loaded_count",
        json!(snapshot.modules_loaded_count),
        EvidenceSource::Procfs,
    );
    push_ev(
        records,
        scan_id,
        observed_at,
        "boot.modules.preview",
        json!(snapshot.modules_preview),
        EvidenceSource::Procfs,
    );

    let taint_flags = snapshot
        .taint_value
        .map_or_else(Vec::new, decode_kernel_taint);
    if let Some(taint) = snapshot.taint_value {
        push_ev(
            records,
            scan_id,
            observed_at,
            "boot.kernel.taint_value",
            json!(taint),
            EvidenceSource::Procfs,
        );
    }
    push_ev(
        records,
        scan_id,
        observed_at,
        "boot.kernel.taint_flags",
        json!(taint_flags),
        EvidenceSource::Procfs,
    );
    push_ev(
        records,
        scan_id,
        observed_at,
        "boot.firmware_mode",
        json!(snapshot.firmware_mode),
        EvidenceSource::Sysfs,
    );
}

impl KernelBootCollector {
    async fn collect_dkms(
        &self,
        probe_ctx: &ProbeRunContext,
        running_kernel: Option<&str>,
        records: &mut Vec<Evidence>,
    ) {
        let (status, entries, source, allow_unverified_fallback) = if let Some(dkms_bin) =
            resolve_allowlisted_binary(&self.root, &["/usr/sbin/dkms", "/usr/bin/dkms"])
        {
            let out = run_probe_bounded(
                self.runner.as_ref(),
                ProbeRequest {
                    program: dkms_bin,
                    args: vec!["status".to_owned()],
                    timeout: DEFAULT_PROBE_TIMEOUT,
                    max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                    capture_version_args: Some(&["--version"]),
                },
                probe_ctx.started,
                probe_ctx.timeout_ms,
            )
            .await;
            emit_probe_evidence(
                records,
                probe_ctx.scan_id,
                COLLECTOR_ID,
                "dkms",
                &out,
                probe_ctx.observed_at,
            );
            map_dkms_probe_output(&self.root, &out)
        } else {
            push_ev(
                records,
                probe_ctx.scan_id,
                probe_ctx.observed_at,
                "probe.dkms.status",
                json!("tool_missing"),
                EvidenceSource::Command,
            );
            let (fallback_status, fallback_entries) = scan_dkms_dir_fallback(&self.root, false);
            (
                fallback_status,
                fallback_entries,
                EvidenceSource::Procfs,
                true,
            )
        };

        let mismatches =
            compute_driver_mismatches(&entries, running_kernel, allow_unverified_fallback);
        let entries_json = serde_json::to_value(&entries).unwrap_or_else(|_| json!([]));
        push_ev(
            records,
            probe_ctx.scan_id,
            probe_ctx.observed_at,
            "boot.dkms.status",
            json!(status),
            source,
        );
        push_ev(
            records,
            probe_ctx.scan_id,
            probe_ctx.observed_at,
            "boot.dkms.entries",
            entries_json,
            source,
        );
        push_ev(
            records,
            probe_ctx.scan_id,
            probe_ctx.observed_at,
            "boot.driver_mismatch_count",
            json!(count_to_u64(mismatches.len())),
            source,
        );
        push_ev(
            records,
            probe_ctx.scan_id,
            probe_ctx.observed_at,
            "boot.driver_mismatches",
            json!(mismatches),
            source,
        );
    }

    async fn collect_secure_boot(
        &self,
        probe_ctx: &ProbeRunContext,
        efivar_outcome: &EfivarOutcome,
        records: &mut Vec<Evidence>,
    ) {
        let (status, source) = match efivar_outcome {
            EfivarOutcome::Read(val) => (*val, EvidenceSource::Sysfs),
            EfivarOutcome::Absent | EfivarOutcome::PermissionDenied => {
                let efivar_denied = matches!(efivar_outcome, EfivarOutcome::PermissionDenied);
                self.collect_mokutil_fallback(probe_ctx, efivar_denied, records)
                    .await
            }
        };

        records.push(make_evidence_with_source(
            probe_ctx.scan_id,
            COLLECTOR_ID,
            "boot.secure_boot.status",
            json!(status),
            None,
            probe_ctx.observed_at,
            source,
        ));
    }

    async fn collect_mokutil_fallback(
        &self,
        probe_ctx: &ProbeRunContext,
        efivar_denied: bool,
        records: &mut Vec<Evidence>,
    ) -> (&'static str, EvidenceSource) {
        let Some(mokutil_bin) = resolve_allowlisted_binary(&self.root, &["/usr/bin/mokutil"])
        else {
            let status = if efivar_denied {
                "permission_denied"
            } else {
                "unavailable"
            };
            return (status, EvidenceSource::Sysfs);
        };

        let out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: mokutil_bin,
                args: vec!["--sb-state".to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            probe_ctx.started,
            probe_ctx.timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            probe_ctx.scan_id,
            COLLECTOR_ID,
            "mokutil",
            &out,
            probe_ctx.observed_at,
        );

        match out.status {
            ProbeStatus::Ok => {
                let parsed = parse_mokutil_sb_state(&out.stdout);
                if parsed == "unavailable" && efivar_denied {
                    ("permission_denied", EvidenceSource::Sysfs)
                } else {
                    (parsed, EvidenceSource::Command)
                }
            }
            ProbeStatus::PermissionDenied => ("permission_denied", EvidenceSource::Command),
            _ if efivar_denied => ("permission_denied", EvidenceSource::Sysfs),
            _ => ("unavailable", EvidenceSource::Command),
        }
    }

    async fn collect_bootloader(
        &self,
        probe_ctx: &ProbeRunContext,
        fs_state: &BootloaderFsState,
        records: &mut Vec<Evidence>,
    ) {
        let mut state = BootloaderState {
            kind: fs_state.kind,
            entry_count: fs_state.entry_count,
            entry_count_source: EvidenceSource::Sysfs,
            status: fs_state.status,
            permission_denied: fs_state.permission_denied,
            source: EvidenceSource::Sysfs,
        };

        self.probe_bootctl(probe_ctx, &mut state, records).await;
        self.probe_efibootmgr(probe_ctx, &mut state, records).await;

        if state.status == "unavailable" && state.permission_denied {
            state.status = "permission_denied";
        }

        push_ev(
            records,
            probe_ctx.scan_id,
            probe_ctx.observed_at,
            "boot.bootloader.kind",
            json!(state.kind),
            state.source,
        );
        if let Some(count) = state.entry_count {
            push_ev(
                records,
                probe_ctx.scan_id,
                probe_ctx.observed_at,
                "boot.bootloader.entry_count",
                json!(count),
                state.entry_count_source,
            );
        }
        push_ev(
            records,
            probe_ctx.scan_id,
            probe_ctx.observed_at,
            "boot.bootloader.status",
            json!(state.status),
            state.source,
        );
    }

    async fn probe_bootctl(
        &self,
        probe_ctx: &ProbeRunContext,
        state: &mut BootloaderState,
        records: &mut Vec<Evidence>,
    ) {
        let Some(bootctl_bin) = resolve_allowlisted_binary(&self.root, &["/usr/bin/bootctl"])
        else {
            return;
        };

        let status_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: bootctl_bin,
                args: vec!["status".to_owned(), "--no-pager".to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            probe_ctx.started,
            probe_ctx.timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            probe_ctx.scan_id,
            COLLECTOR_ID,
            "bootctl_status",
            &status_out,
            probe_ctx.observed_at,
        );
        if !status_out.truncated
            && state.kind == "unknown"
            && (status_out.status == ProbeStatus::Ok
                || (status_out.status == ProbeStatus::NonZeroExit
                    && is_permission_denied_output(&status_out)))
            && bootctl_reports_systemd_boot(&status_out.stdout)
        {
            state.kind = "systemd-boot";
            state.source = EvidenceSource::Command;
            if status_out.status == ProbeStatus::Ok {
                state.status = "available";
            } else {
                state.status = "permission_denied";
                state.permission_denied = true;
            }
        } else if is_permission_denied_output(&status_out) {
            state.permission_denied = true;
        }

        let list_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: bootctl_bin,
                args: vec!["list".to_owned(), "--no-pager".to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: None,
            },
            probe_ctx.started,
            probe_ctx.timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            probe_ctx.scan_id,
            COLLECTOR_ID,
            "bootctl_list",
            &list_out,
            probe_ctx.observed_at,
        );
        if list_out.status == ProbeStatus::Ok && !list_out.truncated && state.kind == "systemd-boot"
        {
            state.entry_count = Some(count_bootctl_entries(&list_out.stdout));
            state.entry_count_source = EvidenceSource::Command;
            if state.status == "unavailable" {
                state.status = "available";
            }
        } else if is_permission_denied_output(&list_out) {
            state.permission_denied = true;
        }
    }

    async fn probe_efibootmgr(
        &self,
        probe_ctx: &ProbeRunContext,
        state: &mut BootloaderState,
        records: &mut Vec<Evidence>,
    ) {
        let Some(efi_bin) = resolve_allowlisted_binary(&self.root, &["/usr/bin/efibootmgr"]) else {
            return;
        };

        let efi_out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: efi_bin,
                args: vec!["-v".to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            probe_ctx.started,
            probe_ctx.timeout_ms,
        )
        .await;
        emit_probe_evidence(
            records,
            probe_ctx.scan_id,
            COLLECTOR_ID,
            "efibootmgr",
            &efi_out,
            probe_ctx.observed_at,
        );
        if efi_out.status == ProbeStatus::Ok
            && !efi_out.truncated
            && matches!(state.kind, "unknown" | "efibootmgr_only")
        {
            // Count only; never retain raw device/partition paths from efibootmgr -v.
            state.kind = "efibootmgr_only";
            state.status = "available";
            state.source = EvidenceSource::Command;
            state.entry_count = Some(count_efibootmgr_entries(&efi_out.stdout));
            state.entry_count_source = EvidenceSource::Command;
        } else if efi_out.status == ProbeStatus::PermissionDenied {
            state.permission_denied = true;
        }
    }
}

fn read_running_kernel(root: &Path) -> (Option<String>, &'static str) {
    match read_bounded_file(&root.join("proc/sys/kernel/osrelease"), MAX_OSRELEASE_BYTES) {
        Ok(raw) => {
            let trimmed = redact_trimmed(&raw);
            if trimmed.is_empty() {
                (None, "unavailable")
            } else {
                (Some(trimmed), "available")
            }
        }
        Err(err) if err.code == ErrorCode::PermissionDenied => (None, "permission_denied"),
        Err(_) => (None, "unavailable"),
    }
}

fn scan_installed_kernels(
    root: &Path,
    running_kernel: Option<&str>,
) -> (&'static str, Vec<InstalledKernel>) {
    let boot_dir = root.join("boot");
    let entries = match read_dir_sorted(&boot_dir, MAX_BOOT_DIR_ENTRIES) {
        DirEntries::Ready(entries) => entries,
        DirEntries::PermissionDenied => return ("permission_denied", Vec::new()),
        DirEntries::NotFound | DirEntries::Failed => return ("unavailable", Vec::new()),
    };

    let mut kernels = Vec::new();
    for (name, path) in entries {
        let Some(version) = name.strip_prefix("vmlinuz-") else {
            continue;
        };
        if version.is_empty()
            || Path::new(version)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("old"))
        {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let has_initramfs = has_matching_initramfs(&boot_dir, version);
        kernels.push(InstalledKernel {
            version: redact_trimmed(version),
            has_initramfs,
            is_running: running_kernel == Some(version),
        });
        if kernels.len() >= MAX_INSTALLED_KERNELS {
            break;
        }
    }
    ("available", kernels)
}

fn has_matching_initramfs(boot_dir: &Path, version: &str) -> bool {
    [
        format!("initrd.img-{version}"),
        format!("initramfs-{version}.img"),
        format!("initramfs-{version}-fallback.img"),
    ]
    .iter()
    .any(|candidate| boot_dir.join(candidate).is_file())
}

fn read_modules(root: &Path, max_bytes: usize) -> (&'static str, u64, Vec<String>) {
    match read_bounded_file(&root.join("proc/modules"), max_bytes) {
        Ok(raw) => {
            let mut names = BTreeSet::new();
            for line in raw.lines() {
                if let Some(name) = line.split_whitespace().next() {
                    names.insert(redact_trimmed(name));
                }
            }
            let total = count_to_u64(names.len());
            let preview = names.into_iter().take(MAX_MODULE_PREVIEW).collect();
            ("available", total, preview)
        }
        Err(err) if err.code == ErrorCode::PermissionDenied => ("permission_denied", 0, Vec::new()),
        Err(_) => ("unavailable", 0, Vec::new()),
    }
}

fn read_kernel_taint(root: &Path) -> Option<u64> {
    let raw = read_bounded_file(&root.join("proc/sys/kernel/tainted"), MAX_TAINT_BYTES).ok()?;
    raw.trim().parse::<u64>().ok()
}

fn detect_firmware_mode(root: &Path) -> &'static str {
    match fs::metadata(root.join("sys/firmware/efi")) {
        Ok(meta) if meta.is_dir() => "uefi",
        Err(err) if err.kind() == ErrorKind::NotFound => {
            match fs::metadata(root.join("sys/firmware")) {
                Ok(meta) if meta.is_dir() => "legacy_bios",
                _ => "unavailable",
            }
        }
        _ => "unavailable",
    }
}

fn read_secure_boot_efivar(root: &Path) -> EfivarOutcome {
    let dir = root.join("sys/firmware/efi/efivars");
    let entries = match fs::read_dir(&dir) {
        Ok(iter) => iter,
        Err(err) if err.kind() == ErrorKind::NotFound => return EfivarOutcome::Absent,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return EfivarOutcome::PermissionDenied;
        }
        Err(_) => return EfivarOutcome::Absent,
    };

    let mut target: Option<PathBuf> = None;
    for entry in entries.take(MAX_EFIVARS_SCAN).flatten() {
        let name = entry.file_name();
        let name_lossy = name.to_string_lossy();
        if name_lossy == STANDARD_SECURE_BOOT_EFIVAR {
            target = Some(entry.path());
            break;
        }
        if target.is_none() && name_lossy.starts_with("SecureBoot-") {
            target = Some(entry.path());
        }
    }

    let Some(path) = target else {
        return EfivarOutcome::Absent;
    };

    // Bounded raw binary read: EFI variables contain binary attribute bytes + boolean value.
    let file = match File::open(&path) {
        Ok(file) => file,
        Err(err) if err.kind() == ErrorKind::NotFound => return EfivarOutcome::Absent,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return EfivarOutcome::PermissionDenied;
        }
        Err(_) => return EfivarOutcome::Read("unavailable"),
    };

    let mut bytes = Vec::new();
    match file.take(MAX_EFIVAR_BYTES).read_to_end(&mut bytes) {
        Ok(_) => EfivarOutcome::Read(parse_secure_boot_efivar(&bytes)),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => EfivarOutcome::PermissionDenied,
        Err(_) => EfivarOutcome::Read("unavailable"),
    }
}

fn inspect_bootloader_markers(root: &Path, max_bytes: usize) -> BootloaderFsState {
    let mut permission_denied = false;
    let loader_conf = root.join("boot/loader/loader.conf");
    match marker_presence(&loader_conf) {
        MarkerState::Present => {
            let entry_count = count_systemd_boot_entry_files(&root.join("boot/loader/entries"));
            return BootloaderFsState {
                kind: "systemd-boot",
                entry_count,
                status: "available",
                permission_denied: false,
            };
        }
        MarkerState::PermissionDenied => permission_denied = true,
        MarkerState::Absent => {}
    }

    for rel in ["boot/grub/grub.cfg", "boot/grub2/grub.cfg"] {
        let grub_cfg = root.join(rel);
        match marker_presence(&grub_cfg) {
            MarkerState::Present => {
                return match read_bounded_file(&grub_cfg, max_bytes) {
                    Ok(content) => BootloaderFsState {
                        kind: "grub",
                        entry_count: Some(count_grub_menu_entries(&content)),
                        status: "available",
                        permission_denied,
                    },
                    Err(err) if err.code == ErrorCode::PermissionDenied => BootloaderFsState {
                        kind: "grub",
                        entry_count: None,
                        status: "permission_denied",
                        permission_denied: true,
                    },
                    Err(_) => BootloaderFsState {
                        kind: "grub",
                        entry_count: None,
                        status: "unavailable",
                        permission_denied,
                    },
                };
            }
            MarkerState::PermissionDenied => permission_denied = true,
            MarkerState::Absent => {}
        }
    }

    BootloaderFsState {
        kind: "unknown",
        entry_count: None,
        status: if permission_denied {
            "permission_denied"
        } else {
            "unavailable"
        },
        permission_denied,
    }
}

enum MarkerState {
    Present,
    Absent,
    PermissionDenied,
}

fn marker_presence(path: &Path) -> MarkerState {
    match fs::symlink_metadata(path) {
        Ok(_) => MarkerState::Present,
        Err(err) if err.kind() == ErrorKind::NotFound => MarkerState::Absent,
        Err(err) if err.kind() == ErrorKind::PermissionDenied => MarkerState::PermissionDenied,
        Err(_) => MarkerState::Absent,
    }
}

fn count_systemd_boot_entry_files(dir: &Path) -> Option<u64> {
    let DirEntries::Ready(entries) = read_dir_sorted(dir, MAX_LOADER_ENTRIES) else {
        return None;
    };
    let count = entries
        .into_iter()
        .filter(|(name, path)| {
            Path::new(name)
                .extension()
                .is_some_and(|ext| ext.eq_ignore_ascii_case("conf"))
                && path.is_file()
        })
        .count();
    Some(count_to_u64(count))
}

fn count_grub_menu_entries(content: &str) -> u64 {
    let count = content
        .lines()
        .filter(|line| line.trim_start().starts_with("menuentry "))
        .count();
    count_to_u64(count)
}

fn count_bootctl_entries(output: &str) -> u64 {
    let id_count = output
        .lines()
        .filter(|line| line.trim_start().starts_with("id:"))
        .count();
    if id_count > 0 {
        return count_to_u64(id_count);
    }
    let title_count = output
        .lines()
        .filter(|line| line.trim_start().starts_with("title:"))
        .count();
    count_to_u64(title_count)
}

fn count_efibootmgr_entries(output: &str) -> u64 {
    let count = output
        .lines()
        .filter(|line| {
            let trimmed = line.trim_start();
            let Some(rest) = trimmed.strip_prefix("Boot") else {
                return false;
            };
            let bytes = rest.as_bytes();
            bytes.len() >= 5
                && bytes[..4].iter().all(u8::is_ascii_hexdigit)
                && matches!(bytes[4], b'*' | b' ')
        })
        .count();
    count_to_u64(count)
}

fn is_real_dir(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.file_type().is_dir())
}

fn scan_dkms_dir_fallback(root: &Path, binary_existed: bool) -> (&'static str, Vec<DkmsEntry>) {
    let dkms_dir = root.join("var/lib/dkms");
    let modules = match read_dir_sorted(&dkms_dir, MAX_DKMS_DEPTH_ENTRIES) {
        DirEntries::Ready(entries) => entries,
        DirEntries::PermissionDenied => return ("permission_denied", Vec::new()),
        DirEntries::Failed => return ("failed", Vec::new()),
        DirEntries::NotFound => {
            return (
                if binary_existed {
                    "tool_missing"
                } else {
                    "unavailable"
                },
                Vec::new(),
            );
        }
    };

    let mut out = Vec::new();
    for (module, module_path) in modules {
        if !is_real_dir(&module_path) {
            continue;
        }
        let DirEntries::Ready(versions) = read_dir_sorted(&module_path, MAX_DKMS_DEPTH_ENTRIES)
        else {
            continue;
        };
        for (version, version_path) in versions {
            if !is_real_dir(&version_path) || version.starts_with("kernel-") {
                continue;
            }
            let DirEntries::Ready(kernels) = read_dir_sorted(&version_path, MAX_DKMS_DEPTH_ENTRIES)
            else {
                continue;
            };
            for (kernel, kernel_path) in kernels {
                if !is_real_dir(&kernel_path) || kernel.starts_with("kernel-") {
                    continue;
                }
                let DirEntries::Ready(arches) =
                    read_dir_sorted(&kernel_path, MAX_DKMS_DEPTH_ENTRIES)
                else {
                    continue;
                };
                for (arch, arch_path) in arches {
                    if !is_real_dir(&arch_path) {
                        continue;
                    }
                    out.push(DkmsEntry {
                        module: redact_trimmed(&module),
                        version: redact_trimmed(&version),
                        kernel: redact_trimmed(&kernel),
                        arch: redact_trimmed(&arch),
                        status: "unknown".to_owned(),
                    });
                    if out.len() >= MAX_DKMS_ENTRIES {
                        return ("tool_missing", out);
                    }
                }
            }
        }
    }

    let status = if binary_existed || !out.is_empty() {
        "tool_missing"
    } else {
        "unavailable"
    };
    (status, out)
}

fn map_dkms_probe_output(
    root: &Path,
    out: &ProbeOutput,
) -> (&'static str, Vec<DkmsEntry>, EvidenceSource, bool) {
    match out.status {
        ProbeStatus::Ok if out.truncated => {
            ("unavailable", Vec::new(), EvidenceSource::Command, false)
        }
        ProbeStatus::Ok => (
            "available",
            parse_dkms_status(&out.stdout),
            EvidenceSource::Command,
            false,
        ),
        ProbeStatus::PermissionDenied => (
            "permission_denied",
            Vec::new(),
            EvidenceSource::Command,
            false,
        ),
        ProbeStatus::ToolMissing => {
            let (fallback_status, fallback_entries) = scan_dkms_dir_fallback(root, true);
            (
                fallback_status,
                fallback_entries,
                EvidenceSource::Procfs,
                true,
            )
        }
        ProbeStatus::NonZeroExit
        | ProbeStatus::Unsupported
        | ProbeStatus::TimedOut
        | ProbeStatus::Failed => ("failed", Vec::new(), EvidenceSource::Command, false),
    }
}

fn is_permission_denied_output(out: &ProbeOutput) -> bool {
    out.status == ProbeStatus::PermissionDenied
        || (out.status == ProbeStatus::NonZeroExit
            && out
                .stderr
                .to_ascii_lowercase()
                .contains("permission denied"))
}

fn bootctl_reports_systemd_boot(output: &str) -> bool {
    output.lines().any(|line| {
        let lower = line.trim().to_ascii_lowercase();
        lower.starts_with("product:") && lower.contains("systemd-boot")
    })
}

fn compute_driver_mismatches(
    entries: &[DkmsEntry],
    running_kernel: Option<&str>,
    allow_unverified_fallback: bool,
) -> Vec<String> {
    let Some(running) = running_kernel else {
        return Vec::new();
    };
    let mut pairs = BTreeSet::new();
    for entry in entries {
        pairs.insert((entry.module.as_str(), entry.version.as_str()));
    }

    let mut mismatches = Vec::new();
    for (module, version) in pairs {
        let covered_for_running = entries.iter().any(|entry| {
            entry.module == module
                && entry.version == version
                && entry.kernel == running
                && (entry.status == "installed"
                    || (allow_unverified_fallback && entry.status == "unknown"))
        });
        if !covered_for_running {
            let msg = format!(
                "{module}/{version} (missing installed build for running kernel {running})"
            );
            mismatches.push(redact_trimmed(&msg));
        }
    }
    mismatches
}

fn normalize_dkms_status(raw: &str) -> String {
    let trimmed = redact_trimmed(raw);
    let lower = trimmed.to_ascii_lowercase();
    for known in ["installed", "built", "added"] {
        if lower == known
            || lower
                .strip_prefix(known)
                .is_some_and(|rest| rest.starts_with(' ') || rest.starts_with('('))
        {
            return known.to_owned();
        }
    }
    if lower.is_empty() {
        "unknown".to_owned()
    } else {
        lower
    }
}

fn parse_mokutil_sb_state(output: &str) -> &'static str {
    let lower = output.to_ascii_lowercase();
    if lower.contains("secureboot enabled") {
        "enabled"
    } else if lower.contains("secureboot disabled") {
        "disabled"
    } else {
        "unavailable"
    }
}

fn redact_trimmed(input: &str) -> String {
    redact_text(input.trim()).0
}

fn count_to_u64(count: usize) -> u64 {
    u64::try_from(count).unwrap_or(u64::MAX)
}
