//! Ubuntu/Debian-only APT/dpkg read-only package adapter and unsupported-manager declarations.

use crate::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, LARGE_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeOutput,
    ProbeRequest, ProbeRunner, ProbeStatus, SystemProbeRunner, resolve_allowlisted_binary,
};
use crate::{
    Collector, CollectorContext, DirEntries, make_evidence_with_redaction,
    make_evidence_with_source, now_unix_millis, read_dir_sorted, run_probe_bounded,
};
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{
    AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceSource, OsInfo, PackageManagerKind,
    RedactionLevel, ScanRequest,
};
use ld_platform::{
    DEFAULT_MAX_FILE_BYTES, detect_init_system, detect_package_managers, parse_os_release,
    read_bounded_file_contained,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// Distribution IDs supported by [`AptDpkgAdapter`].
pub const DEBIAN_FAMILY_IDS: &[&str] = &["ubuntu", "debian", "linuxmint", "pop"];

/// Threshold after which APT package index metadata is reported as stale (7 days).
pub const STALE_APT_METADATA_SECONDS: u64 = 7 * 86_400;

/// Safety ceiling for reading `/var/lib/dpkg/status` into memory (8 MiB).
pub const MAX_DPKG_STATUS_BYTES: usize = 8 * 1024 * 1024;

const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_ADAPTER_TIMEOUT_MS: u64 = 20_000;
const MAX_APT_SOURCE_FILES: usize = 64;
const MAX_APT_SOURCE_BYTES: usize = 64 * 1024;
const MAX_DPKG_UPDATE_ENTRIES: usize = 256;
const MAX_PREVIEW_SUMMARY_BYTES: usize = 4096;
const MAX_PACKAGE_NAME_LEN: usize = 128;

/// Static capability metadata declared by every [`PackageManagerAdapter`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AdapterMetadata {
    /// Package manager family identifier.
    pub kind: PackageManagerKind,
    /// Distribution IDs for which this adapter is designed.
    pub supported_distro_ids: &'static [&'static str],
    /// Whether read-only health inspection and simulation are implemented.
    pub implemented: bool,
    /// Supported diagnostic checks exposed by this adapter.
    pub supported_diagnostics: &'static [&'static str],
    /// Explicit limitations and unimplemented behaviors.
    pub known_limitations: &'static [&'static str],
}

/// Detection outcome for a package manager on the inspected host.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "status")]
pub enum DetectionResult {
    /// Package manager appears present on the host.
    Detected {
        /// Optional redacted version string.
        version: Option<String>,
    },
    /// Package manager marker was not found.
    NotInstalled,
    /// Host distribution is outside this adapter's supported family.
    UnsupportedDistro {
        /// Lowercase distribution ID read from `os-release`.
        detected_id: String,
    },
}

/// Condensed record of a single read-only package probe invocation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeSummary {
    /// Stable probe identifier (e.g., `"dpkg.audit"`).
    pub probe_id: String,
    /// Outcome status of the probe.
    pub status: ProbeStatus,
    /// Process exit code when exited normally.
    pub exit_code: Option<i32>,
    /// Optional single-line redacted tool version.
    pub tool_version: Option<String>,
    /// Optional safe redacted reason when `status != ProbeStatus::Ok`.
    pub reason: Option<String>,
}

/// Read-only health snapshot returned by [`PackageManagerAdapter::inspect_health`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageHealth {
    /// Package manager family inspected.
    pub kind: PackageManagerKind,
    /// Whether pending/interrupted dpkg journal entries were detected.
    pub interrupted_transactions: bool,
    /// Packages in broken, half-installed, half-configured, or unpacked states.
    pub broken_packages: Vec<String>,
    /// Packages marked `hold`.
    pub held_packages: Vec<String>,
    /// Redacted unmet-dependency lines from read-only checks.
    pub unmet_dependencies: Vec<String>,
    /// Whether APT metadata index files are older than [`STALE_APT_METADATA_SECONDS`].
    pub stale_metadata_detected: Option<bool>,
    /// Age of the newest APT list file in seconds, when available.
    pub metadata_age_seconds: Option<u64>,
    /// Redacted GPG/signature error lines.
    pub signature_errors: Vec<String>,
    /// Redacted insecure repository warnings (credentials always stripped).
    pub repository_warnings: Vec<String>,
    /// Redacted package downgrade warnings.
    pub downgrade_warnings: Vec<String>,
    /// Summary of read-only probes executed.
    pub probe_statuses: Vec<ProbeSummary>,
    /// Explicit limitations when files were missing, oversized, or unreadable.
    pub limitations: Vec<String>,
}

/// Read-only simulation request accepted by [`PackageManagerAdapter::preview_transaction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "action")]
pub enum PackageChangeRequest {
    /// Simulate pending upgrades (`apt-get -s upgrade`).
    CheckUpgrade,
    /// Simulate installing validated Debian package names.
    Install {
        /// Package names validated against [`validate_package_name`].
        packages: Vec<String>,
    },
    /// Simulate removing validated Debian package names.
    Remove {
        /// Package names validated against [`validate_package_name`].
        packages: Vec<String>,
    },
    /// Simulate repairing broken dependencies (`apt-get -s -f install`).
    RepairBroken,
}

/// Non-mutating transaction preview produced by [`PackageManagerAdapter::preview_transaction`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageTransactionPreview {
    /// Package manager family.
    pub kind: PackageManagerKind,
    /// Whether simulation succeeded on this host.
    pub supported: bool,
    /// Packages that would be newly installed.
    pub would_install: Vec<String>,
    /// Packages that would be upgraded.
    pub would_upgrade: Vec<String>,
    /// Packages that would be removed or purged.
    pub would_remove: Vec<String>,
    /// Whether the simulated removal touches an `Essential: yes` package.
    pub essential_removal_warning: bool,
    /// Bounded, redacted summary of simulation output.
    pub summary_redacted: String,
    /// Explicit limitations recorded during simulation.
    pub limitations: Vec<String>,
}

/// Cross-distro package-manager abstraction (SAD §14.1).
#[async_trait]
pub trait PackageManagerAdapter: Send + Sync {
    /// Returns the package manager family owned by this adapter.
    fn kind(&self) -> PackageManagerKind;
    /// Returns static capability and limitation metadata.
    fn metadata(&self) -> AdapterMetadata;
    /// Checks whether this package manager is present and supported on `os`.
    async fn detect(&self, os: &OsInfo) -> DetectionResult;
    /// Inspects package database health strictly read-only.
    async fn inspect_health(&self, os: &OsInfo) -> Result<PackageHealth, AppError>;
    /// Previews a package change without mutating system state.
    async fn preview_transaction(
        &self,
        os: &OsInfo,
        request: &PackageChangeRequest,
    ) -> Result<PackageTransactionPreview, AppError>;
}

/// Validates a Debian package name strictly against `^[a-z0-9][a-z0-9+.:-]*$` (length `1..=128`).
///
/// # Errors
///
/// Returns `ErrorCode::InvalidArgument` for empty, oversized, flag-like, or non-matching names.
pub fn validate_package_name(name: &str) -> Result<(), AppError> {
    let bytes = name.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_PACKAGE_NAME_LEN {
        return Err(package_error(
            ErrorCode::InvalidArgument,
            "Package name length must be between 1 and 128 characters.",
        ));
    }
    let first = bytes[0];
    if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
        return Err(package_error(
            ErrorCode::InvalidArgument,
            "Package name must start with a lowercase ASCII letter or digit.",
        ));
    }
    if !bytes[1..].iter().all(|b| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'+' | b'.' | b':' | b'-')
    }) {
        return Err(package_error(
            ErrorCode::InvalidArgument,
            "Package name contains disallowed characters.",
        ));
    }
    Ok(())
}

/// Read-only APT/dpkg adapter scoped strictly to Debian-family distributions.
#[derive(Clone)]
pub struct AptDpkgAdapter {
    root: PathBuf,
    max_status_bytes: usize,
    runner: Arc<dyn ProbeRunner>,
}

impl fmt::Debug for AptDpkgAdapter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AptDpkgAdapter")
            .field("root", &self.root)
            .field("max_status_bytes", &self.max_status_bytes)
            .finish_non_exhaustive()
    }
}

impl AptDpkgAdapter {
    /// Creates an adapter targeting `/` with [`MAX_DPKG_STATUS_BYTES`] and [`SystemProbeRunner`].
    pub fn new() -> Self {
        Self::with_limits("/", MAX_DPKG_STATUS_BYTES, Arc::new(SystemProbeRunner))
    }

    /// Creates a fixture-isolated adapter targeting `root` with an explicit [`ProbeRunner`].
    pub fn with_root(root: impl Into<PathBuf>, runner: Arc<dyn ProbeRunner>) -> Self {
        Self::with_limits(root, MAX_DPKG_STATUS_BYTES, runner)
    }

    /// Creates an adapter with explicit root, dpkg status byte limit, and [`ProbeRunner`].
    pub fn with_limits(
        root: impl Into<PathBuf>,
        max_status_bytes: usize,
        runner: Arc<dyn ProbeRunner>,
    ) -> Self {
        Self {
            root: root.into(),
            max_status_bytes,
            runner,
        }
    }

    fn ensure_debian_family(os: &OsInfo) -> Result<(), AppError> {
        let normalized = os.id.trim().to_ascii_lowercase();
        if DEBIAN_FAMILY_IDS.contains(&normalized.as_str()) {
            Ok(())
        } else {
            Err(package_error(
                ErrorCode::PlatformUnsupported,
                "APT/dpkg adapter is restricted to Debian-family distributions.",
            ))
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_apt_probe(
        &self,
        probe_id: &str,
        program: &'static str,
        args: Vec<String>,
        capture_version_args: Option<&'static [&'static str]>,
        max_output_bytes: usize,
        started: Instant,
        timeout_ms: u64,
    ) -> (ProbeOutput, ProbeSummary) {
        let out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program,
                args,
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes,
                capture_version_args,
            },
            started,
            timeout_ms,
        )
        .await;
        let summary = ProbeSummary {
            probe_id: probe_id.to_owned(),
            status: out.status,
            exit_code: out.exit_code,
            tool_version: out.tool_version.clone(),
            reason: out.reason.clone(),
        };
        (out, summary)
    }
}

impl Default for AptDpkgAdapter {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PackageManagerAdapter for AptDpkgAdapter {
    fn kind(&self) -> PackageManagerKind {
        PackageManagerKind::Apt
    }

    fn metadata(&self) -> AdapterMetadata {
        AdapterMetadata {
            kind: PackageManagerKind::Apt,
            supported_distro_ids: DEBIAN_FAMILY_IDS,
            implemented: true,
            supported_diagnostics: &[
                "interrupted_transactions",
                "broken_packages",
                "held_packages",
                "unmet_dependencies",
                "stale_metadata",
                "signature_errors",
                "repository_warnings",
                "simulate_transaction",
            ],
            known_limitations: &[
                "Read-only diagnostics and apt-get -s simulation only; mutating package operations require the privileged agent.",
                "Non-Debian distributions are rejected with PlatformUnsupported.",
            ],
        }
    }

    async fn detect(&self, os: &OsInfo) -> DetectionResult {
        if !DEBIAN_FAMILY_IDS.contains(&os.id.trim().to_ascii_lowercase().as_str()) {
            return DetectionResult::UnsupportedDistro {
                detected_id: os.id.clone(),
            };
        }
        if resolve_allowlisted_binary(&self.root, &["/usr/bin/apt-get", "/usr/bin/dpkg"]).is_some()
            || os.package_managers.contains(&PackageManagerKind::Apt)
        {
            DetectionResult::Detected { version: None }
        } else {
            DetectionResult::NotInstalled
        }
    }

    async fn inspect_health(&self, os: &OsInfo) -> Result<PackageHealth, AppError> {
        self.inspect_health_with_budget(os, Instant::now(), DEFAULT_ADAPTER_TIMEOUT_MS)
            .await
    }

    async fn preview_transaction(
        &self,
        os: &OsInfo,
        request: &PackageChangeRequest,
    ) -> Result<PackageTransactionPreview, AppError> {
        self.preview_transaction_with_budget(
            os,
            request,
            Instant::now(),
            DEFAULT_ADAPTER_TIMEOUT_MS,
        )
        .await
    }
}

struct AptBinaries {
    dpkg: Option<&'static str>,
    dpkg_query: Option<&'static str>,
    apt_cache: Option<&'static str>,
    apt_get: Option<&'static str>,
}

struct AptFsSnapshot {
    interrupted_transactions: bool,
    broken: BTreeSet<String>,
    held: BTreeSet<String>,
    stale_metadata_detected: Option<bool>,
    metadata_age_seconds: Option<u64>,
    repository_warnings: Vec<String>,
    limitations: Vec<String>,
    bins: AptBinaries,
}

fn remaining_budget(started: Instant, timeout_ms: u64) -> Duration {
    Duration::from_millis(timeout_ms).saturating_sub(started.elapsed())
}

async fn run_fs_step<T, F>(
    started: Instant,
    timeout_ms: u64,
    timeout_msg: &str,
    task: F,
) -> Result<T, AppError>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let remaining = remaining_budget(started, timeout_ms);
    if remaining.is_zero() {
        return Err(package_error(ErrorCode::OperationTimeout, timeout_msg));
    }
    match tokio::time::timeout(remaining, tokio::task::spawn_blocking(task)).await {
        Ok(Ok(val)) => Ok(val),
        Ok(Err(_)) => Err(package_error(
            ErrorCode::CollectorFailed,
            "Package inspection worker task terminated unexpectedly.",
        )),
        Err(_) => Err(package_error(ErrorCode::OperationTimeout, timeout_msg)),
    }
}

fn collect_apt_fs_snapshot(root: &Path, max_status_bytes: usize) -> AptFsSnapshot {
    let mut limitations = Vec::new();
    let interrupted_transactions = has_interrupted_dpkg_updates(root, &mut limitations);
    let status_info = read_dpkg_status(root, max_status_bytes, &mut limitations);
    let (stale_metadata_detected, metadata_age_seconds) =
        check_apt_metadata_age(root, &mut limitations);
    let repository_warnings = scan_apt_repositories(root, &mut limitations);
    let bins = AptBinaries {
        dpkg: resolve_allowlisted_binary(root, &["/usr/bin/dpkg"]),
        dpkg_query: resolve_allowlisted_binary(root, &["/usr/bin/dpkg-query"]),
        apt_cache: resolve_allowlisted_binary(root, &["/usr/bin/apt-cache"]),
        apt_get: resolve_allowlisted_binary(root, &["/usr/bin/apt-get"]),
    };
    AptFsSnapshot {
        interrupted_transactions,
        broken: status_info.broken,
        held: status_info.held,
        stale_metadata_detected,
        metadata_age_seconds,
        repository_warnings,
        limitations,
        bins,
    }
}

fn discover_os_info_sync(root: &Path) -> Result<OsInfo, AppError> {
    let primary = root.join("etc/os-release");
    let content = match read_bounded_file_contained(root, &primary, DEFAULT_MAX_FILE_BYTES) {
        Ok(data) => data,
        Err(err) if err.code == ErrorCode::NotFound => read_bounded_file_contained(
            root,
            &root.join("usr/lib/os-release"),
            DEFAULT_MAX_FILE_BYTES,
        )?,
        Err(err) => return Err(err),
    };
    let release = parse_os_release(&content)?;
    let raw_kernel =
        read_bounded_file_contained(root, &root.join("proc/sys/kernel/osrelease"), 256)?;
    let kernel_release = raw_kernel.trim().to_owned();
    if kernel_release.is_empty() {
        return Err(package_error(
            ErrorCode::CapabilityUnavailable,
            "Kernel release string was empty.",
        ));
    }
    Ok(OsInfo {
        id: release.id,
        name: release.name,
        version_id: release.version_id,
        pretty_name: release.pretty_name,
        kernel_release,
        architecture: std::env::consts::ARCH.to_owned(),
        init_system: detect_init_system(root),
        package_managers: detect_package_managers(root),
    })
}

impl AptDpkgAdapter {
    pub(crate) async fn inspect_health_with_budget(
        &self,
        os: &OsInfo,
        started: Instant,
        timeout_ms: u64,
    ) -> Result<PackageHealth, AppError> {
        Self::ensure_debian_family(os)?;

        let root = self.root.clone();
        let max_status_bytes = self.max_status_bytes;
        let snapshot = run_fs_step(
            started,
            timeout_ms,
            "Package health inspection exceeded its timeout budget.",
            move || collect_apt_fs_snapshot(&root, max_status_bytes),
        )
        .await?;

        let mut broken = snapshot.broken;
        let mut held = snapshot.held;
        let mut limitations = snapshot.limitations;
        let mut unmet = BTreeSet::new();
        let mut signatures = BTreeSet::new();
        let mut downgrades = BTreeSet::new();
        let mut probe_statuses = Vec::new();

        self.run_health_probes(
            &snapshot.bins,
            started,
            timeout_ms,
            &mut broken,
            &mut held,
            &mut unmet,
            &mut signatures,
            &mut downgrades,
            &mut probe_statuses,
            &mut limitations,
        )
        .await;

        Ok(PackageHealth {
            kind: PackageManagerKind::Apt,
            interrupted_transactions: snapshot.interrupted_transactions,
            broken_packages: broken.into_iter().collect(),
            held_packages: held.into_iter().collect(),
            unmet_dependencies: unmet.into_iter().collect(),
            stale_metadata_detected: snapshot.stale_metadata_detected,
            metadata_age_seconds: snapshot.metadata_age_seconds,
            signature_errors: signatures.into_iter().collect(),
            repository_warnings: snapshot.repository_warnings,
            downgrade_warnings: downgrades.into_iter().collect(),
            probe_statuses,
            limitations,
        })
    }

    #[allow(clippy::too_many_arguments)]
    async fn run_health_probes(
        &self,
        bins: &AptBinaries,
        started: Instant,
        timeout_ms: u64,
        broken: &mut BTreeSet<String>,
        held: &mut BTreeSet<String>,
        unmet: &mut BTreeSet<String>,
        signatures: &mut BTreeSet<String>,
        downgrades: &mut BTreeSet<String>,
        probe_statuses: &mut Vec<ProbeSummary>,
        limitations: &mut Vec<String>,
    ) {
        if let Some(dpkg) = bins.dpkg {
            let (out, summary) = self
                .run_apt_probe(
                    "dpkg.audit",
                    dpkg,
                    vec!["--audit".to_owned()],
                    Some(&["--version"]),
                    DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                    started,
                    timeout_ms,
                )
                .await;
            probe_statuses.push(summary);
            parse_dpkg_audit(&out, broken, limitations);
        }

        if let Some(dpkg_query) = bins.dpkg_query {
            let (out, summary) = self
                .run_apt_probe(
                    "dpkg_query.status",
                    dpkg_query,
                    vec![
                        "-W".to_owned(),
                        "-f=${Package}\\t${db:Status-Want}\\t${db:Status-Status}\\n".to_owned(),
                    ],
                    None,
                    DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                    started,
                    timeout_ms,
                )
                .await;
            probe_statuses.push(summary);
            parse_dpkg_query(&out, broken, held, limitations);
        }

        if let Some(apt_cache) = bins.apt_cache {
            let (out, summary) = self
                .run_apt_probe(
                    "apt_cache.policy",
                    apt_cache,
                    vec!["policy".to_owned()],
                    None,
                    DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                    started,
                    timeout_ms,
                )
                .await;
            probe_statuses.push(summary);
            parse_apt_cache_policy(&out, downgrades);
        }

        if let Some(apt_get) = bins.apt_get {
            let (out, summary) = self
                .run_apt_probe(
                    "apt_get.check",
                    apt_get,
                    vec![
                        "-s".to_owned(),
                        "--no-download".to_owned(),
                        "check".to_owned(),
                    ],
                    Some(&["--version"]),
                    LARGE_PROBE_OUTPUT_BYTES,
                    started,
                    timeout_ms,
                )
                .await;
            probe_statuses.push(summary);
            parse_apt_check_output(&out, unmet, signatures, downgrades, limitations);
        }
    }

    pub(crate) async fn preview_transaction_with_budget(
        &self,
        os: &OsInfo,
        request: &PackageChangeRequest,
        started: Instant,
        timeout_ms: u64,
    ) -> Result<PackageTransactionPreview, AppError> {
        Self::ensure_debian_family(os)?;
        let args = build_apt_simulation_args(request)?;

        let root_for_bin = self.root.clone();
        let apt_get_opt = run_fs_step(
            started,
            timeout_ms,
            "Package simulation exceeded its timeout budget.",
            move || resolve_allowlisted_binary(&root_for_bin, &["/usr/bin/apt-get"]),
        )
        .await?;

        let Some(apt_get) = apt_get_opt else {
            return Ok(PackageTransactionPreview {
                kind: PackageManagerKind::Apt,
                supported: false,
                would_install: Vec::new(),
                would_upgrade: Vec::new(),
                would_remove: Vec::new(),
                essential_removal_warning: false,
                summary_redacted: String::new(),
                limitations: vec![
                    "apt-get binary is not available for read-only simulation.".to_owned(),
                ],
            });
        };

        let (out, _summary) = self
            .run_apt_probe(
                "apt_get.simulate",
                apt_get,
                args,
                Some(&["--version"]),
                LARGE_PROBE_OUTPUT_BYTES,
                started,
                timeout_ms,
            )
            .await;

        let combined = if out.stderr.trim().is_empty() {
            out.stdout.clone()
        } else {
            format!("{}\n{}", out.stdout, out.stderr)
        };
        let (would_install, would_upgrade, would_remove) = parse_apt_simulation(&out.stdout);

        let root_for_status = self.root.clone();
        let max_status_bytes = self.max_status_bytes;
        let (status_info, mut limitations) = match run_fs_step(
            started,
            timeout_ms,
            "Package status check exceeded its timeout budget.",
            move || {
                let mut lims = Vec::new();
                let info = read_dpkg_status(&root_for_status, max_status_bytes, &mut lims);
                (info, lims)
            },
        )
        .await
        {
            Ok(pair) => pair,
            Err(err) if err.code == ErrorCode::OperationTimeout => (
                DpkgStatusSummary::default(),
                vec!["Skipped /var/lib/dpkg/status essential check because timeout budget was exhausted.".to_owned()],
            ),
            Err(err) => return Err(err),
        };

        let requested_removal = match request {
            PackageChangeRequest::Remove { packages } => packages.as_slice(),
            _ => &[],
        };
        let essential_removal_warning = has_essential_removal_warning(
            &status_info.essential,
            &would_remove,
            requested_removal,
            &combined,
        );
        if out.truncated {
            limitations.push(
                "apt-get simulation output was truncated; preview lists and essential-package warnings may be incomplete."
                    .to_owned(),
            );
        }
        if out.status != ProbeStatus::Ok {
            limitations.push(format!(
                "apt-get simulation ended with status {}.",
                out.status.as_str()
            ));
        }
        let summary_redacted =
            truncate_utf8(&redact_repo_line(&combined), MAX_PREVIEW_SUMMARY_BYTES);

        Ok(PackageTransactionPreview {
            kind: PackageManagerKind::Apt,
            supported: matches!(out.status, ProbeStatus::Ok | ProbeStatus::NonZeroExit),
            would_install,
            would_upgrade,
            would_remove,
            essential_removal_warning,
            summary_redacted,
            limitations,
        })
    }
}

/// Explicit unimplemented declaration for non-APT package managers.
#[derive(Debug, Clone, Copy)]
pub struct UnsupportedPackageAdapter {
    kind: PackageManagerKind,
}

impl UnsupportedPackageAdapter {
    /// Creates an unimplemented adapter stub for `kind`.
    pub const fn new(kind: PackageManagerKind) -> Self {
        Self { kind }
    }

    fn supported_distros(self) -> &'static [&'static str] {
        match self.kind {
            PackageManagerKind::Dnf => &["fedora", "rhel", "rocky", "almalinux"],
            PackageManagerKind::Zypper => &["opensuse-tumbleweed", "opensuse-leap"],
            PackageManagerKind::Pacman => &["arch", "manjaro", "endeavouros"],
            PackageManagerKind::Apk => &["alpine"],
            PackageManagerKind::Nix => &["nixos"],
            PackageManagerKind::Portage => &["gentoo"],
            PackageManagerKind::Flatpak
            | PackageManagerKind::Snap
            | PackageManagerKind::AppImage
            | PackageManagerKind::Unknown => &[],
            PackageManagerKind::Apt => DEBIAN_FAMILY_IDS,
        }
    }

    fn unavailable_error(self) -> AppError {
        package_error(
            ErrorCode::CapabilityUnavailable,
            &format!(
                "Package manager adapter {:?} is not implemented in this release.",
                self.kind
            ),
        )
    }
}

#[async_trait]
impl PackageManagerAdapter for UnsupportedPackageAdapter {
    fn kind(&self) -> PackageManagerKind {
        self.kind
    }

    fn metadata(&self) -> AdapterMetadata {
        AdapterMetadata {
            kind: self.kind,
            supported_distro_ids: self.supported_distros(),
            implemented: false,
            supported_diagnostics: &[],
            known_limitations: &[
                "Adapter is declared for capability visibility only; inspection and simulation are not implemented.",
            ],
        }
    }

    async fn detect(&self, os: &OsInfo) -> DetectionResult {
        if os.package_managers.contains(&self.kind) {
            DetectionResult::Detected { version: None }
        } else {
            DetectionResult::NotInstalled
        }
    }

    async fn inspect_health(&self, _os: &OsInfo) -> Result<PackageHealth, AppError> {
        Err(self.unavailable_error())
    }

    async fn preview_transaction(
        &self,
        _os: &OsInfo,
        _request: &PackageChangeRequest,
    ) -> Result<PackageTransactionPreview, AppError> {
        Err(self.unavailable_error())
    }
}

/// Constructs explicit unsupported adapters for all 9 non-APT package managers.
pub fn build_unsupported_adapters() -> Vec<UnsupportedPackageAdapter> {
    [
        PackageManagerKind::Dnf,
        PackageManagerKind::Zypper,
        PackageManagerKind::Pacman,
        PackageManagerKind::Apk,
        PackageManagerKind::Nix,
        PackageManagerKind::Portage,
        PackageManagerKind::Flatpak,
        PackageManagerKind::Snap,
        PackageManagerKind::AppImage,
    ]
    .into_iter()
    .map(UnsupportedPackageAdapter::new)
    .collect()
}

/// Read-only collector exposing APT/dpkg health evidence and unsupported-adapter declarations.
#[derive(Clone)]
pub struct PackagesCollector {
    root: PathBuf,
    max_status_bytes: usize,
    runner: Arc<dyn ProbeRunner>,
}

impl fmt::Debug for PackagesCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PackagesCollector")
            .field("root", &self.root)
            .field("max_status_bytes", &self.max_status_bytes)
            .finish_non_exhaustive()
    }
}

impl PackagesCollector {
    /// Creates a collector targeting `/` with [`MAX_DPKG_STATUS_BYTES`] and [`SystemProbeRunner`].
    pub fn new() -> Self {
        Self::with_probe_runner("/", MAX_DPKG_STATUS_BYTES, Arc::new(SystemProbeRunner))
    }

    /// Creates a fixture-isolated collector targeting `root` with [`NoopProbeRunner`].
    pub fn with_root(root: impl Into<PathBuf>, max_status_bytes: usize) -> Self {
        Self::with_probe_runner(root, max_status_bytes, Arc::new(NoopProbeRunner))
    }

    /// Creates a collector with explicit root, dpkg status byte cap, and [`ProbeRunner`].
    pub fn with_probe_runner(
        root: impl Into<PathBuf>,
        max_status_bytes: usize,
        runner: Arc<dyn ProbeRunner>,
    ) -> Self {
        Self {
            root: root.into(),
            max_status_bytes,
            runner,
        }
    }
}

impl Default for PackagesCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for PackagesCollector {
    fn id(&self) -> &'static str {
        "system.packages"
    }

    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::Packages
    }

    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        if ctx.timeout_ms == 0 {
            return Err(package_error(
                ErrorCode::InvalidArgument,
                "Collector timeout must be greater than zero milliseconds.",
            ));
        }

        let started = Instant::now();
        let scan_id = ctx.scan_id;
        let observed_at = now_unix_millis();
        let unsupported_json = json!(
            build_unsupported_adapters()
                .into_iter()
                .map(|adapter| adapter.metadata())
                .collect::<Vec<_>>()
        );

        let os_root = self.root.clone();
        let os_res = run_fs_step(
            started,
            ctx.timeout_ms,
            "Package OS discovery exceeded its timeout budget.",
            move || discover_os_info_sync(&os_root),
        )
        .await?;

        let mut records = vec![make_evidence_with_source(
            scan_id,
            self.id(),
            "package.adapters.unsupported",
            unsupported_json,
            None,
            observed_at,
            EvidenceSource::PackageDb,
        )];

        let os = match os_res {
            Ok(info) => info,
            Err(err) => {
                push_unsupported_package_status(
                    &mut records,
                    scan_id,
                    observed_at,
                    "unavailable",
                    &err.message,
                );
                return Ok(records);
            }
        };

        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "package.distro_id",
            json!(os.id),
            None,
            observed_at,
            EvidenceSource::PackageDb,
        ));

        let adapter =
            AptDpkgAdapter::with_limits(&self.root, self.max_status_bytes, self.runner.clone());
        let health = match adapter
            .inspect_health_with_budget(&os, started, ctx.timeout_ms)
            .await
        {
            Ok(health) => health,
            Err(err) if err.code == ErrorCode::PlatformUnsupported => {
                push_unsupported_package_status(
                    &mut records,
                    scan_id,
                    observed_at,
                    "unsupported",
                    &err.message,
                );
                return Ok(records);
            }
            Err(err) => return Err(err),
        };

        push_package_health_evidence(&mut records, scan_id, observed_at, &health);
        Ok(records)
    }
}

fn push_unsupported_package_status(
    records: &mut Vec<Evidence>,
    scan_id: ld_domain::ScanId,
    observed_at: ld_domain::UnixMillis,
    status: &str,
    limitation: &str,
) {
    let cid = "system.packages";
    records.push(make_evidence_with_source(
        scan_id,
        cid,
        "package.adapter_supported",
        json!(false),
        None,
        observed_at,
        EvidenceSource::PackageDb,
    ));
    records.push(make_evidence_with_source(
        scan_id,
        cid,
        "package.status",
        json!(status),
        None,
        observed_at,
        EvidenceSource::PackageDb,
    ));
    records.push(make_evidence_with_source(
        scan_id,
        cid,
        "package.limitations",
        json!([limitation]),
        None,
        observed_at,
        EvidenceSource::PackageDb,
    ));
}

fn push_package_health_evidence(
    records: &mut Vec<Evidence>,
    scan_id: ld_domain::ScanId,
    observed_at: ld_domain::UnixMillis,
    health: &PackageHealth,
) {
    let cid = "system.packages";
    let push_db = |out: &mut Vec<Evidence>, key: &str, value: serde_json::Value| {
        out.push(make_evidence_with_source(
            scan_id,
            cid,
            key,
            value,
            None,
            observed_at,
            EvidenceSource::PackageDb,
        ));
    };

    push_db(records, "package.manager", json!("apt"));
    push_db(records, "package.adapter_supported", json!(true));
    push_db(
        records,
        "package.interrupted_transactions",
        json!(health.interrupted_transactions),
    );
    push_db(
        records,
        "package.broken_packages",
        json!(health.broken_packages),
    );
    push_db(
        records,
        "package.held_packages",
        json!(health.held_packages),
    );
    push_db(
        records,
        "package.unmet_dependencies",
        json!(health.unmet_dependencies),
    );
    push_db(
        records,
        "package.stale_metadata_detected",
        health
            .stale_metadata_detected
            .map_or_else(|| json!("unavailable"), |stale| json!(stale)),
    );
    if let Some(age) = health.metadata_age_seconds {
        records.push(make_evidence_with_source(
            scan_id,
            cid,
            "package.metadata_age_seconds",
            json!(age),
            Some("seconds"),
            observed_at,
            EvidenceSource::PackageDb,
        ));
    }
    push_db(
        records,
        "package.signature_errors",
        json!(health.signature_errors),
    );
    records.push(make_evidence_with_redaction(
        scan_id,
        cid,
        "package.repository_warnings",
        json!(health.repository_warnings),
        None,
        observed_at,
        EvidenceSource::PackageDb,
        RedactionLevel::LocalOnly,
    ));
    push_db(
        records,
        "package.downgrade_warnings",
        json!(health.downgrade_warnings),
    );
    records.push(make_evidence_with_source(
        scan_id,
        cid,
        "package.probe_statuses",
        json!(health.probe_statuses),
        None,
        observed_at,
        EvidenceSource::Command,
    ));
    push_db(records, "package.limitations", json!(health.limitations));
}

fn build_apt_simulation_args(request: &PackageChangeRequest) -> Result<Vec<String>, AppError> {
    // Omit `--no-download`: on uncached upgradable archives it fails with exit 100,
    // whereas `-s` simulates only and never performs network downloads.
    let mut args = vec!["-s".to_owned()];
    match request {
        PackageChangeRequest::CheckUpgrade => {
            args.push("upgrade".to_owned());
        }
        PackageChangeRequest::RepairBroken => {
            args.push("-f".to_owned());
            args.push("install".to_owned());
        }
        PackageChangeRequest::Install { packages } => {
            if packages.is_empty() {
                return Err(package_error(
                    ErrorCode::InvalidArgument,
                    "Install simulation requires at least one package name.",
                ));
            }
            for pkg in packages {
                validate_package_name(pkg)?;
            }
            args.push("install".to_owned());
            args.push("--".to_owned());
            args.extend(packages.iter().cloned());
        }
        PackageChangeRequest::Remove { packages } => {
            if packages.is_empty() {
                return Err(package_error(
                    ErrorCode::InvalidArgument,
                    "Remove simulation requires at least one package name.",
                ));
            }
            for pkg in packages {
                validate_package_name(pkg)?;
            }
            args.push("remove".to_owned());
            args.push("--".to_owned());
            args.extend(packages.iter().cloned());
        }
    }
    Ok(args)
}

fn has_interrupted_dpkg_updates(root: &Path, limitations: &mut Vec<String>) -> bool {
    match read_dir_sorted(&root.join("var/lib/dpkg/updates"), MAX_DPKG_UPDATE_ENTRIES) {
        DirEntries::Ready(entries) => entries.into_iter().any(|(name, path)| {
            !name.starts_with('.')
                && fs::metadata(path).is_ok_and(|meta| meta.is_file() && meta.len() > 0)
        }),
        DirEntries::NotFound => false,
        DirEntries::PermissionDenied => {
            limitations
                .push("Permission denied while inspecting /var/lib/dpkg/updates.".to_owned());
            false
        }
        DirEntries::Failed => {
            limitations.push("Unable to read /var/lib/dpkg/updates directory.".to_owned());
            false
        }
    }
}

#[derive(Default)]
struct DpkgStatusSummary {
    broken: BTreeSet<String>,
    held: BTreeSet<String>,
    essential: BTreeSet<String>,
}

fn read_dpkg_status(
    root: &Path,
    max_status_bytes: usize,
    limitations: &mut Vec<String>,
) -> DpkgStatusSummary {
    let path = root.join("var/lib/dpkg/status");
    let meta = match fs::metadata(&path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            limitations.push("/var/lib/dpkg/status was not found.".to_owned());
            return DpkgStatusSummary::default();
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
            limitations.push("Permission denied while reading /var/lib/dpkg/status.".to_owned());
            return DpkgStatusSummary::default();
        }
        Err(_) => {
            limitations.push("Unable to inspect /var/lib/dpkg/status metadata.".to_owned());
            return DpkgStatusSummary::default();
        }
    };

    if meta.len() > u64::try_from(max_status_bytes).unwrap_or(u64::MAX) {
        limitations.push(format!(
            "/var/lib/dpkg/status exceeded the {max_status_bytes}-byte read limit and was skipped."
        ));
        return DpkgStatusSummary::default();
    }

    let raw = match read_bounded_file_contained(root, &path, max_status_bytes) {
        Ok(content) => content,
        Err(err) => {
            limitations.push(format!(
                "Skipped /var/lib/dpkg/status because it could not be read within limit: {}",
                err.message
            ));
            return DpkgStatusSummary::default();
        }
    };

    parse_dpkg_status(&raw)
}

fn parse_dpkg_status(raw: &str) -> DpkgStatusSummary {
    let mut summary = DpkgStatusSummary::default();
    let mut current_pkg: Option<&str> = None;
    let mut current_want: Option<&str> = None;
    let mut current_flag: Option<&str> = None;
    let mut current_state: Option<&str> = None;
    let mut is_essential = false;

    let flush = |summary: &mut DpkgStatusSummary,
                 pkg: &mut Option<&str>,
                 want: &mut Option<&str>,
                 flag: &mut Option<&str>,
                 state: &mut Option<&str>,
                 essential: &mut bool| {
        if let Some(name) = pkg.take() {
            if *want == Some("hold") {
                summary.held.insert(name.to_owned());
            }
            if *flag == Some("reinstreq")
                || matches!(
                    *state,
                    Some(
                        "half-installed"
                            | "half-configured"
                            | "unpacked"
                            | "triggers-awaited"
                            | "triggers-pending"
                    )
                )
            {
                summary.broken.insert(name.to_owned());
            }
            if *essential {
                summary.essential.insert(name.to_owned());
            }
        }
        *want = None;
        *flag = None;
        *state = None;
        *essential = false;
    };

    for line in raw.lines() {
        if line.trim().is_empty() {
            flush(
                &mut summary,
                &mut current_pkg,
                &mut current_want,
                &mut current_flag,
                &mut current_state,
                &mut is_essential,
            );
            continue;
        }
        if let Some(name) = line.strip_prefix("Package:") {
            current_pkg = Some(name.trim());
        } else if let Some(status) = line.strip_prefix("Status:") {
            let mut parts = status.split_whitespace();
            current_want = parts.next();
            current_flag = parts.next();
            current_state = parts.next();
        } else if let Some(val) = line.strip_prefix("Essential:") {
            is_essential = val.trim().eq_ignore_ascii_case("yes");
        }
    }
    flush(
        &mut summary,
        &mut current_pkg,
        &mut current_want,
        &mut current_flag,
        &mut current_state,
        &mut is_essential,
    );
    summary
}

fn check_apt_metadata_age(
    root: &Path,
    limitations: &mut Vec<String>,
) -> (Option<bool>, Option<u64>) {
    let DirEntries::Ready(entries) = read_dir_sorted(&root.join("var/lib/apt/lists"), 1024) else {
        limitations.push("APT metadata lists directory is unavailable.".to_owned());
        return (None, None);
    };

    let mut newest: Option<SystemTime> = None;
    for (name, path) in entries {
        if name == "lock" || name == "partial" || name == "auxfiles" || name.starts_with('.') {
            continue;
        }
        let Ok(meta) = fs::metadata(path) else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        if let Ok(modified) = meta.modified()
            && newest.is_none_or(|prev| modified > prev)
        {
            newest = Some(modified);
        }
    }

    let Some(latest) = newest else {
        limitations.push("No APT index files found to evaluate metadata age.".to_owned());
        return (None, None);
    };
    let age_seconds = SystemTime::now()
        .duration_since(latest)
        .map_or(0, |dur| dur.as_secs());
    (
        Some(age_seconds > STALE_APT_METADATA_SECONDS),
        Some(age_seconds),
    )
}

fn scan_apt_repositories(root: &Path, limitations: &mut Vec<String>) -> Vec<String> {
    let mut warnings = BTreeSet::new();
    let mut paths = vec![root.join("etc/apt/sources.list")];
    if let DirEntries::Ready(entries) =
        read_dir_sorted(&root.join("etc/apt/sources.list.d"), MAX_APT_SOURCE_FILES)
    {
        for (name, path) in entries {
            if path.is_file()
                && (std::path::Path::new(&name)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("list"))
                    || std::path::Path::new(&name)
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("sources")))
            {
                paths.push(path);
            }
        }
    }

    for path in paths {
        let content = match read_bounded_file_contained(root, &path, MAX_APT_SOURCE_BYTES) {
            Ok(raw) => raw,
            Err(err) if err.code == ErrorCode::NotFound => continue,
            Err(err) if err.code == ErrorCode::PermissionDenied => {
                limitations
                    .push("Permission denied while reading APT repository config.".to_owned());
                continue;
            }
            Err(_) => {
                limitations
                    .push("Skipped unreadable or oversized APT repository config.".to_owned());
                continue;
            }
        };
        for line in content.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let lower = trimmed.to_ascii_lowercase();
            let insecure_http = lower.contains("http://");
            let trusted_yes = lower.contains("trusted=yes") || lower.contains("trusted: yes");
            let unsigned = lower.contains("allow-insecure=yes")
                || lower.contains("allow-insecure: yes")
                || lower.contains("allow-weak=yes")
                || lower.contains("unsigned");
            if insecure_http || trusted_yes || unsigned {
                let mut tags = Vec::new();
                if insecure_http {
                    tags.push("http");
                }
                if trusted_yes {
                    tags.push("trusted=yes");
                }
                if unsigned {
                    tags.push("unsigned");
                }
                warnings.insert(format!(
                    "[{}] {}",
                    tags.join(","),
                    redact_repo_line(trimmed)
                ));
            }
        }
    }
    warnings.into_iter().collect()
}

/// Strips RFC 3986 `userinfo@` embedded in URLs before applying `ld_config::redact_text`.
fn redact_repo_line(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(scheme_pos) = rest.find("://") {
        let after_scheme = scheme_pos + 3;
        out.push_str(&rest[..after_scheme]);
        let tail = &rest[after_scheme..];
        let end_rel = tail
            .find(|c: char| {
                c.is_whitespace() || matches!(c, '/' | '?' | '#' | '"' | '\'' | ']' | ')')
            })
            .unwrap_or(tail.len());
        let authority = &tail[..end_rel];
        if let Some(at_pos) = authority.rfind('@') {
            out.push_str("[REDACTED]@");
            out.push_str(&authority[at_pos + 1..]);
        } else {
            out.push_str(authority);
        }
        rest = &tail[end_rel..];
    }
    out.push_str(rest);
    redact_text(&out).0
}

fn is_valid_dpkg_package_token(token: &str) -> bool {
    let mut parts = token.split(':');
    let Some(name) = parts.next() else {
        return false;
    };
    let arch_opt = parts.next();
    if parts.next().is_some() {
        return false;
    }
    let valid_part = |part: &str, allow_plus_dot: bool| {
        let mut chars = part.bytes();
        let Some(first) = chars.next() else {
            return false;
        };
        if !first.is_ascii_alphanumeric() {
            return false;
        }
        chars.all(|b| {
            b.is_ascii_alphanumeric() || b == b'-' || (allow_plus_dot && (b == b'+' || b == b'.'))
        })
    };
    valid_part(name, true) && arch_opt.is_none_or(|arch| valid_part(arch, false))
}

fn parse_dpkg_audit(
    output: &ProbeOutput,
    broken: &mut BTreeSet<String>,
    limitations: &mut Vec<String>,
) {
    match output.status {
        ProbeStatus::PermissionDenied => {
            limitations.push("Permission denied while running dpkg --audit.".to_owned());
        }
        ProbeStatus::Ok | ProbeStatus::NonZeroExit => {
            if output.truncated {
                limitations.push(
                    "dpkg --audit output was truncated; broken package list may be incomplete."
                        .to_owned(),
                );
            }
            for line in output.stdout.lines() {
                let is_indented = line.starts_with([' ', '\t']);
                let trimmed = line.trim();
                if trimmed.is_empty() || trimmed.ends_with(':') {
                    continue;
                }
                let mut tokens = trimmed.split_whitespace();
                let Some(first) = tokens.next() else {
                    continue;
                };
                // Real dpkg --audit prints prose paragraphs at column 0 and indented package rows.
                let is_single_token = tokens.next().is_none();
                if (is_indented || is_single_token) && is_valid_dpkg_package_token(first) {
                    broken.insert(redact_text(first).0);
                }
            }
        }
        _ => {}
    }
}

fn parse_dpkg_query(
    output: &ProbeOutput,
    broken: &mut BTreeSet<String>,
    held: &mut BTreeSet<String>,
    limitations: &mut Vec<String>,
) {
    match output.status {
        ProbeStatus::PermissionDenied => {
            limitations.push("Permission denied while running dpkg-query.".to_owned());
        }
        ProbeStatus::Ok => {
            for line in output.stdout.lines() {
                let mut parts = line.split('\t');
                let (Some(pkg), Some(want), Some(status)) =
                    (parts.next(), parts.next(), parts.next())
                else {
                    continue;
                };
                let name = pkg.trim();
                if name.is_empty() {
                    continue;
                }
                if want.trim() == "hold" {
                    held.insert(name.to_owned());
                }
                if matches!(
                    status.trim(),
                    "half-installed"
                        | "half-configured"
                        | "unpacked"
                        | "triggers-awaited"
                        | "triggers-pending"
                ) {
                    broken.insert(name.to_owned());
                }
            }
        }
        _ => {}
    }
}

fn parse_apt_cache_policy(output: &ProbeOutput, downgrades: &mut BTreeSet<String>) {
    if output.status != ProbeStatus::Ok {
        return;
    }
    for line in output.stdout.lines() {
        let trimmed = line.trim();
        if let Some(first_token) = trimmed.split_whitespace().next()
            && let Ok(priority) = first_token.parse::<i32>()
            && priority > 1000
        {
            downgrades.insert(redact_repo_line(trimmed));
        }
    }
}

fn parse_apt_check_output(
    output: &ProbeOutput,
    unmet: &mut BTreeSet<String>,
    signatures: &mut BTreeSet<String>,
    downgrades: &mut BTreeSet<String>,
    limitations: &mut Vec<String>,
) {
    if output.status == ProbeStatus::PermissionDenied {
        limitations.push("Permission denied while running apt-get -s check.".to_owned());
        return;
    }
    if !matches!(output.status, ProbeStatus::Ok | ProbeStatus::NonZeroExit) {
        return;
    }
    for line in output.stdout.lines().chain(output.stderr.lines()) {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let lower = trimmed.to_ascii_lowercase();
        if lower.contains("unmet dependencies")
            || lower.contains("depends:")
            || lower.contains("conflicts:")
            || lower.contains("breaks:")
            || lower.contains("predepends:")
        {
            unmet.insert(redact_repo_line(trimmed));
        }
        if lower.contains("no_pubkey")
            || lower.contains("badsig")
            || lower.contains("expkeysig")
            || lower.contains("gpg error")
            || lower.contains("not signed")
            || lower.contains("signature")
        {
            signatures.insert(redact_repo_line(trimmed));
        }
        if lower.contains("downgrade") {
            downgrades.insert(redact_repo_line(trimmed));
        }
        if lower.contains("could not get lock") || lower.contains("unable to lock") {
            limitations.push("APT/dpkg lock is currently held by another process.".to_owned());
        }
    }
}

fn parse_apt_simulation(stdout: &str) -> (Vec<String>, Vec<String>, Vec<String>) {
    let mut install = BTreeSet::new();
    let mut upgrade = BTreeSet::new();
    let mut remove = BTreeSet::new();
    for line in stdout.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Inst ") {
            if let Some(pkg) = rest.split_whitespace().next() {
                let is_upgrade = rest
                    .split('(')
                    .next()
                    .is_some_and(|head| head.contains('['));
                if is_upgrade {
                    upgrade.insert(pkg.to_owned());
                } else {
                    install.insert(pkg.to_owned());
                }
            }
        } else if let Some(rest) = trimmed
            .strip_prefix("Remv ")
            .or_else(|| trimmed.strip_prefix("Purg "))
            && let Some(pkg) = rest.split_whitespace().next()
        {
            remove.insert(pkg.to_owned());
        }
    }
    (
        install.into_iter().collect(),
        upgrade.into_iter().collect(),
        remove.into_iter().collect(),
    )
}

fn has_essential_removal_warning(
    essential_pkgs: &BTreeSet<String>,
    would_remove: &[String],
    requested_removal: &[String],
    combined_output: &str,
) -> bool {
    let lower = combined_output.to_ascii_lowercase();
    if lower.contains("yes, do as i say!")
        || lower.contains("essential package")
        || lower.contains("essential: yes")
        || lower.contains("removing essential")
    {
        return true;
    }
    would_remove
        .iter()
        .chain(requested_removal.iter())
        .any(|pkg| essential_pkgs.contains(pkg))
}

fn truncate_utf8(input: &str, max_bytes: usize) -> String {
    if input.len() <= max_bytes {
        return input.to_owned();
    }
    let mut end = max_bytes;
    while end > 0 && !input.is_char_boundary(end) {
        end -= 1;
    }
    input[..end].to_owned()
}

fn package_error(code: ErrorCode, message: &str) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable: false,
        user_action: Some(
            "Verify distribution compatibility and package name arguments, then retry.".to_owned(),
        ),
        correlation_id: "system.packages".to_owned(),
        details: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_dpkg_audit_extracts_only_package_tokens_and_flags_truncation() {
        let output = ProbeOutput {
            status: ProbeStatus::NonZeroExit,
            exit_code: Some(1),
            stdout: "\
The following packages have been unpacked but not yet configured.
They must be configured using dpkg --configure or the configure
menu option in dselect for them to work:
 libssl3:amd64        Secure Sockets Layer toolkit
 broken-pkg+1.0       Short description
"
            .to_owned(),
            stderr: String::new(),
            truncated: true,
            duration_ms: 5,
            tool_version: None,
            reason: None,
        };
        let mut broken = BTreeSet::new();
        let mut limitations = Vec::new();
        parse_dpkg_audit(&output, &mut broken, &mut limitations);
        assert_eq!(
            broken,
            BTreeSet::from(["broken-pkg+1.0".to_owned(), "libssl3:amd64".to_owned()])
        );
        assert_eq!(limitations.len(), 1);
        assert!(limitations[0].contains("truncated"));
    }
}
