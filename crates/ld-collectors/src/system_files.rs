//! Read-only critical system file inspector and safe config diff preview helper.

use crate::probe::{
    LARGE_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeRequest, ProbeRunner, ProbeStatus,
    SystemProbeRunner, emit_probe_evidence, resolve_allowlisted_binary,
};
use crate::system_collectors::run_bounded;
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
use ld_platform::{DEFAULT_MAX_FILE_BYTES, read_bounded_file_contained};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fmt::{self, Write as _};
use std::fs;
use std::io::ErrorKind;
use std::net::{IpAddr, Ipv6Addr};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Allowlisted single-file critical system configuration paths permitted for diff previews.
pub const ALLOWLISTED_CONFIG_PATHS: &[&str] = &[
    "/etc/fstab",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/ld.so.conf",
    "/etc/systemd/resolved.conf",
];

/// Maximum number of lines emitted in a redacted unified diff preview.
pub const MAX_DIFF_LINES: usize = 200;

const MAX_LD_SO_CONF_D_FILES: usize = 64;
const DIFF_CONTEXT_LINES: usize = 3;
const MAX_LCS_CELLS: usize = 65_536;
const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Normalized per-file inspection record emitted under `system.files.checks`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemFileCheck {
    /// Logical path under `/` (for example, `"/etc/fstab"`).
    pub path: String,
    /// Status code (`"ok"`, `"issues"`, `"broken_symlink"`, `"insecure_permissions"`,
    /// `"permission_denied"`, `"missing"`, or `"unreadable"`).
    pub status: String,
    /// Number of detected syntax, symlink, or permission issues for this file.
    pub issue_count: u64,
    /// Safe redacted human-readable summary of the check outcome.
    pub summary: String,
    /// Whether any remediation touching this file requires a verified backup.
    pub backup_required: bool,
}

/// Request to build a safe, bounded, redacted config diff preview.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffRequest {
    /// Canonical absolute allowlisted single-file path (for example, `"/etc/fstab"`).
    pub target_path: String,
    /// Current configuration file contents.
    pub current_content: String,
    /// Proposed replacement configuration contents.
    pub proposed_content: String,
    /// Host distribution identifier (for example, `"ubuntu"`).
    pub host_distro_id: String,
    /// Host distribution version identifier (for example, `"24.04"`).
    pub host_version_id: String,
    /// Source distribution identifier associated with `proposed_content`.
    pub source_distro_id: String,
    /// Source distribution version identifier associated with `proposed_content`.
    pub source_version_id: String,
}

/// Bounded, redacted unified diff preview and integrity summary.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ConfigDiffPreview {
    /// Validated canonical allowlisted target path.
    pub target_path: String,
    /// Lowercase SHA-256 hex digest of `current_content`.
    pub current_sha256: String,
    /// Lowercase SHA-256 hex digest of `proposed_content`.
    pub proposed_sha256: String,
    /// Whether `current_content` and `proposed_content` differ.
    pub has_changes: bool,
    /// Bounded, redacted line-level unified diff preview.
    pub unified_diff: String,
    /// Whether `unified_diff` was truncated at [`MAX_DIFF_LINES`].
    pub truncated: bool,
    /// Whether a verified backup is required before any edit (always `true`).
    pub backup_required: bool,
}

/// Read-only collector inspecting critical `/etc` system files, symlinks, and permissions.
///
/// Production callers should use [`SystemFilesCollector::new`] (targeting `/` with
/// [`SystemProbeRunner`]). Fixture callers should use [`SystemFilesCollector::with_root`] or
/// pass [`NoopProbeRunner`] / a mock runner to [`SystemFilesCollector::with_probe_runner`].
#[derive(Clone)]
pub struct SystemFilesCollector {
    root: PathBuf,
    max_bytes: usize,
    runner: Arc<dyn ProbeRunner>,
}

impl fmt::Debug for SystemFilesCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SystemFilesCollector")
            .field("root", &self.root)
            .field("max_bytes", &self.max_bytes)
            .finish_non_exhaustive()
    }
}

impl SystemFilesCollector {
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

impl Default for SystemFilesCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for SystemFilesCollector {
    fn id(&self) -> &'static str {
        "system.files"
    }

    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::System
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

        let mut records = run_bounded(ctx.timeout_ms, move || {
            Ok(inspect_system_files(&root, max_bytes, scan_id, observed_at))
        })
        .await?;

        self.collect_ldconfig_probe(scan_id, observed_at, started, ctx.timeout_ms, &mut records)
            .await;

        Ok(records)
    }
}

impl SystemFilesCollector {
    async fn collect_ldconfig_probe(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) {
        let Some(ldconfig) =
            resolve_allowlisted_binary(&self.root, &["/usr/sbin/ldconfig", "/usr/bin/ldconfig"])
        else {
            records.push(make_evidence_with_source(
                scan_id,
                self.id(),
                "probe.ldconfig.status",
                json!("tool_missing"),
                None,
                observed_at,
                EvidenceSource::Command,
            ));
            return;
        };

        let out = run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program: ldconfig,
                args: vec!["-p".to_owned()],
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: LARGE_PROBE_OUTPUT_BYTES,
                capture_version_args: Some(&["--version"]),
            },
            started,
            timeout_ms,
        )
        .await;

        emit_probe_evidence(records, scan_id, self.id(), "ldconfig", &out, observed_at);
        if out.status == ProbeStatus::Ok && !out.truncated {
            let lib_count = out
                .stdout
                .lines()
                .filter(|line| line.contains(" => "))
                .count() as u64;
            records.push(make_evidence_with_source(
                scan_id,
                self.id(),
                "system.files.ldconfig_library_count",
                json!(lib_count),
                None,
                observed_at,
                EvidenceSource::Command,
            ));
        }
    }
}

struct FileOutcome {
    check: SystemFileCheck,
    broken_symlink: bool,
    permission_anomaly: bool,
}

fn inspect_system_files(
    root: &Path,
    max_bytes: usize,
    scan_id: ScanId,
    observed_at: UnixMillis,
) -> Vec<Evidence> {
    let outcomes = collect_file_outcomes(root, max_bytes);

    let mut issue_count: u64 = 0;
    let mut broken_symlink_count: u64 = 0;
    let mut permission_anomaly_count: u64 = 0;
    let mut checks = Vec::with_capacity(outcomes.len());

    for outcome in outcomes {
        issue_count = issue_count.saturating_add(outcome.check.issue_count);
        if outcome.broken_symlink {
            broken_symlink_count = broken_symlink_count.saturating_add(1);
        }
        if outcome.permission_anomaly {
            permission_anomaly_count = permission_anomaly_count.saturating_add(1);
        }
        checks.push(outcome.check);
    }

    vec![
        make_evidence_with_source(
            scan_id,
            "system.files",
            "system.files.checks",
            serde_json::to_value(&checks).unwrap_or_else(|_| json!([])),
            None,
            observed_at,
            EvidenceSource::Procfs,
        ),
        make_evidence_with_source(
            scan_id,
            "system.files",
            "system.files.issue_count",
            json!(issue_count),
            None,
            observed_at,
            EvidenceSource::Procfs,
        ),
        make_evidence_with_source(
            scan_id,
            "system.files",
            "system.files.broken_symlink_count",
            json!(broken_symlink_count),
            None,
            observed_at,
            EvidenceSource::Procfs,
        ),
        make_evidence_with_source(
            scan_id,
            "system.files",
            "system.files.permission_anomaly_count",
            json!(permission_anomaly_count),
            None,
            observed_at,
            EvidenceSource::Procfs,
        ),
        make_evidence_with_source(
            scan_id,
            "system.files",
            "system.files.recursive_permission_changes_allowed",
            json!(false),
            None,
            observed_at,
            EvidenceSource::Procfs,
        ),
    ]
}

fn collect_file_outcomes(root: &Path, max_bytes: usize) -> Vec<FileOutcome> {
    let mut outcomes = vec![
        check_config_file(
            root,
            "/etc/fstab",
            &root.join("etc/fstab"),
            max_bytes,
            validate_fstab,
        ),
        check_config_file(
            root,
            "/etc/hosts",
            &root.join("etc/hosts"),
            max_bytes,
            validate_hosts,
        ),
        check_config_file(
            root,
            "/etc/resolv.conf",
            &root.join("etc/resolv.conf"),
            max_bytes,
            validate_resolv_conf,
        ),
        check_config_file(
            root,
            "/etc/nsswitch.conf",
            &root.join("etc/nsswitch.conf"),
            max_bytes,
            validate_nsswitch,
        ),
        check_config_file(
            root,
            "/etc/ld.so.conf",
            &root.join("etc/ld.so.conf"),
            max_bytes,
            validate_ld_so_conf,
        ),
    ];

    match read_dir_sorted(&root.join("etc/ld.so.conf.d"), MAX_LD_SO_CONF_D_FILES) {
        DirEntries::Ready(entries) => {
            for (name, path) in entries {
                if Path::new(&name).extension() != Some(std::ffi::OsStr::new("conf")) {
                    continue;
                }
                let logical_path = format!("/etc/ld.so.conf.d/{}", redact_text(&name).0);
                outcomes.push(check_config_file(
                    root,
                    &logical_path,
                    &path,
                    max_bytes,
                    validate_ld_so_conf,
                ));
            }
        }
        DirEntries::NotFound => {}
        DirEntries::PermissionDenied => outcomes.push(simple_outcome(
            "/etc/ld.so.conf.d",
            "permission_denied",
            "Permission denied while enumerating directory.",
            false,
            false,
        )),
        DirEntries::Failed => outcomes.push(simple_outcome(
            "/etc/ld.so.conf.d",
            "unreadable",
            "Failed to enumerate directory.",
            false,
            false,
        )),
    }

    outcomes.push(check_machine_id_metadata(&root.join("etc/machine-id")));
    outcomes
}

fn resolve_target_metadata(logical_path: &str, path: &Path) -> Result<fs::Metadata, FileOutcome> {
    let sym_meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => {
            return Err(simple_outcome(
                logical_path,
                "missing",
                "File does not exist.",
                false,
                false,
            ));
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            return Err(simple_outcome(
                logical_path,
                "permission_denied",
                "Permission denied while inspecting file metadata.",
                false,
                false,
            ));
        }
        Err(_) => {
            return Err(simple_outcome(
                logical_path,
                "unreadable",
                "Failed to inspect file metadata.",
                false,
                false,
            ));
        }
    };

    if sym_meta.file_type().is_symlink() {
        // Inspect the resolved target so valid symlinks (mode 0o777 on Linux) are not flagged.
        return match fs::metadata(path) {
            Ok(target_meta) => Ok(target_meta),
            Err(err) if err.kind() == ErrorKind::PermissionDenied => Err(simple_outcome(
                logical_path,
                "permission_denied",
                "Permission denied while resolving symlink target.",
                false,
                false,
            )),
            Err(_) => Err(simple_outcome(
                logical_path,
                "broken_symlink",
                "Symlink target is missing or invalid.",
                true,
                false,
            )),
        };
    }

    Ok(sym_meta)
}

fn check_config_file(
    root: &Path,
    logical_path: &str,
    path: &Path,
    max_bytes: usize,
    validator: fn(&str) -> Vec<String>,
) -> FileOutcome {
    let meta = match resolve_target_metadata(logical_path, path) {
        Ok(meta) => meta,
        Err(outcome) => return outcome,
    };

    if !meta.is_file() {
        return simple_outcome(
            logical_path,
            "issues",
            "Expected a regular file.",
            false,
            false,
        );
    }

    let is_world_writable = meta.permissions().mode() & 0o002 != 0;
    let mut issues = Vec::new();
    if is_world_writable {
        issues.push("File is world-writable (insecure permissions).".to_owned());
    }

    let content = match read_bounded_file_contained(root, path, max_bytes) {
        Ok(raw) => raw,
        Err(err) if err.code == ErrorCode::PermissionDenied => {
            let count = if is_world_writable { 2 } else { 1 };
            let summary = if is_world_writable {
                "File is world-writable and permission was denied while reading contents."
            } else {
                "Permission denied while reading file contents."
            };
            return FileOutcome {
                check: SystemFileCheck {
                    path: logical_path.to_owned(),
                    status: "permission_denied".to_owned(),
                    issue_count: count,
                    summary: summary.to_owned(),
                    backup_required: true,
                },
                broken_symlink: false,
                permission_anomaly: is_world_writable,
            };
        }
        Err(err) => {
            issues.push(err.message);
            let status = if is_world_writable {
                "insecure_permissions"
            } else {
                "unreadable"
            };
            return FileOutcome {
                check: SystemFileCheck {
                    path: logical_path.to_owned(),
                    status: status.to_owned(),
                    issue_count: issues.len() as u64,
                    summary: redact_text(&issues.join(" ")).0,
                    backup_required: true,
                },
                broken_symlink: false,
                permission_anomaly: is_world_writable,
            };
        }
    };

    issues.extend(validator(&content));
    let status = if is_world_writable {
        "insecure_permissions"
    } else if !issues.is_empty() {
        "issues"
    } else {
        "ok"
    };
    let summary = if issues.is_empty() {
        "Valid syntax and permissions.".to_owned()
    } else {
        redact_text(&issues.join(" ")).0
    };

    FileOutcome {
        check: SystemFileCheck {
            path: logical_path.to_owned(),
            status: status.to_owned(),
            issue_count: issues.len() as u64,
            summary,
            backup_required: true,
        },
        broken_symlink: false,
        permission_anomaly: is_world_writable,
    }
}

fn check_machine_id_metadata(path: &Path) -> FileOutcome {
    let logical_path = "/etc/machine-id";
    // Metadata-only check: never open or read /etc/machine-id contents.
    let meta = match resolve_target_metadata(logical_path, path) {
        Ok(meta) => meta,
        Err(outcome) => return outcome,
    };

    if !meta.is_file() {
        return simple_outcome(
            logical_path,
            "issues",
            "Expected a regular file (contents not read).",
            false,
            false,
        );
    }

    let is_world_writable = meta.permissions().mode() & 0o002 != 0;
    let is_empty = meta.len() == 0;
    let mut issues = Vec::new();
    if is_world_writable {
        issues.push("File is world-writable (contents not read).");
    }
    if is_empty {
        issues.push("File is empty (contents not read).");
    }

    let status = if is_world_writable {
        "insecure_permissions"
    } else if is_empty {
        "issues"
    } else {
        "ok"
    };
    let summary = if issues.is_empty() {
        "Present and non-empty (contents not read).".to_owned()
    } else {
        issues.join(" ")
    };

    FileOutcome {
        check: SystemFileCheck {
            path: logical_path.to_owned(),
            status: status.to_owned(),
            issue_count: issues.len() as u64,
            summary,
            backup_required: true,
        },
        broken_symlink: false,
        permission_anomaly: is_world_writable,
    }
}

fn simple_outcome(
    logical_path: &str,
    status: &str,
    summary: &str,
    broken_symlink: bool,
    permission_anomaly: bool,
) -> FileOutcome {
    FileOutcome {
        check: SystemFileCheck {
            path: logical_path.to_owned(),
            status: status.to_owned(),
            issue_count: 1,
            summary: redact_text(summary).0,
            backup_required: true,
        },
        broken_symlink,
        permission_anomaly,
    }
}

/// Validates `/etc/fstab` syntax without echoing sensitive mount options.
pub fn validate_fstab(content: &str) -> Vec<String> {
    let mut issues = Vec::new();
    let mut seen_mounts = BTreeSet::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 6 {
            issues.push(format!(
                "Line {line_no} has {} fields (expected 6).",
                fields.len()
            ));
            continue;
        }
        let (fs_spec, mount_point, _vfs_type, _options, dump, pass) = (
            fields[0], fields[1], fields[2], fields[3], fields[4], fields[5],
        );
        for prefix in ["UUID=", "LABEL=", "PARTUUID=", "PARTLABEL="] {
            if let Some(value) = fs_spec.strip_prefix(prefix)
                && value.is_empty()
            {
                issues.push(format!("Line {line_no} has an empty {prefix} identifier."));
            }
        }
        if mount_point != "none"
            && mount_point != "swap"
            && !seen_mounts.insert(mount_point.to_owned())
        {
            issues.push(format!(
                "Line {line_no} duplicates mount point '{}'.",
                redact_text(mount_point).0
            ));
        }
        if dump.parse::<u32>().is_err() {
            issues.push(format!("Line {line_no} has an invalid dump field."));
        }
        if !pass.parse::<u32>().is_ok_and(|value| value <= 2) {
            issues.push(format!(
                "Line {line_no} has an invalid pass field (expected 0, 1, or 2)."
            ));
        }
    }

    issues
}

/// Validates `/etc/hosts` IP literals, host tokens, and loopback `localhost` presence.
pub fn validate_hosts(content: &str) -> Vec<String> {
    let mut issues = Vec::new();
    let mut has_localhost = false;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let body = raw_line.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens.len() < 2 {
            issues.push(format!(
                "Line {line_no} is missing hostnames after the IP address."
            ));
            continue;
        }
        match tokens[0].parse::<IpAddr>() {
            Ok(ip) => {
                if ip.is_loopback()
                    && tokens[1..]
                        .iter()
                        .any(|host| host.eq_ignore_ascii_case("localhost"))
                {
                    has_localhost = true;
                }
            }
            Err(_) => {
                issues.push(format!("Line {line_no} has an invalid IP address."));
            }
        }
    }

    if !has_localhost {
        issues.push("Missing loopback localhost entry.".to_owned());
    }

    issues
}

/// Validates `/etc/resolv.conf` nameserver entries and requires at least one valid IP.
pub(crate) fn validate_resolv_conf(content: &str) -> Vec<String> {
    let mut issues = Vec::new();
    let mut valid_nameservers: usize = 0;

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let body = raw_line.split(['#', ';']).next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = body.split_whitespace().collect();
        if tokens[0] != "nameserver" {
            continue;
        }
        if tokens.len() != 2 {
            issues.push(format!(
                "Line {line_no} nameserver directive must specify exactly one IP address."
            ));
            continue;
        }
        let is_valid = if let Some((addr, zone)) = tokens[1].split_once('%') {
            !zone.is_empty() && !zone.contains('%') && addr.parse::<Ipv6Addr>().is_ok()
        } else {
            tokens[1].parse::<IpAddr>().is_ok()
        };
        if is_valid {
            valid_nameservers += 1;
        } else {
            issues.push(format!(
                "Line {line_no} has an invalid nameserver IP address."
            ));
        }
    }

    if valid_nameservers == 0 {
        issues.push("No valid nameserver entries found.".to_owned());
    }

    issues
}

/// Validates `/etc/nsswitch.conf` `database: services` syntax.
pub fn validate_nsswitch(content: &str) -> Vec<String> {
    let mut issues = Vec::new();

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let body = raw_line.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        let Some((database, services)) = body.split_once(':') else {
            issues.push(format!("Line {line_no} is missing a ':' separator."));
            continue;
        };
        if database.trim().is_empty() || services.trim().is_empty() {
            issues.push(format!(
                "Line {line_no} has an empty database or service list."
            ));
        }
    }

    issues
}

const ALLOWED_LD_SO_LIB_PREFIXES: &[&str] = &[
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/usr/local/lib",
    "/usr/local/lib64",
];

const ALLOWED_LD_SO_INCLUDE_PREFIXES: &[&str] = &["/etc/ld.so.conf.d/", "/usr/lib/ld.so.conf.d/"];

fn has_path_prefix(path: &str, prefix: &str) -> bool {
    path == prefix
        || path
            .strip_prefix(prefix)
            .is_some_and(|rest| rest.starts_with('/'))
}

/// Validates `/etc/ld.so.conf` and `/etc/ld.so.conf.d/*.conf` directives.
pub fn validate_ld_so_conf(content: &str) -> Vec<String> {
    let mut issues = Vec::new();
    if content.contains('\0') {
        issues.push("File contains NUL bytes.".to_owned());
        return issues;
    }

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        let body = raw_line.split('#').next().unwrap_or("").trim();
        if body.is_empty() {
            continue;
        }
        if body == "include" {
            issues.push(format!("Line {line_no} has an empty include directive."));
            continue;
        }
        if let Some(pattern) = body.strip_prefix("include")
            && pattern.starts_with(char::is_whitespace)
        {
            let trimmed = pattern.trim();
            if trimmed.is_empty() {
                issues.push(format!("Line {line_no} has an empty include pattern."));
            } else if trimmed
                .split(|c: char| c.is_whitespace() || c == '/')
                .any(|seg| seg == "..")
            {
                issues.push(format!(
                    "Line {line_no} include pattern contains path traversal ('..')."
                ));
            } else if !trimmed.split_whitespace().all(|pat| {
                ALLOWED_LD_SO_INCLUDE_PREFIXES
                    .iter()
                    .any(|prefix| pat.starts_with(prefix))
            }) {
                issues.push(format!(
                    "Line {line_no} include pattern is outside trusted ld.so.conf.d prefixes."
                ));
            }
            continue;
        }
        if !body.starts_with('/') {
            issues.push(format!(
                "Line {line_no} is not an absolute library directory path."
            ));
        } else if body.split('/').any(|seg| seg == "..") {
            issues.push(format!(
                "Line {line_no} path contains path traversal ('..')."
            ));
        } else if !ALLOWED_LD_SO_LIB_PREFIXES
            .iter()
            .any(|prefix| has_path_prefix(body, prefix))
        {
            issues.push(format!(
                "Line {line_no} library directory is outside trusted system library prefixes."
            ));
        }
    }

    issues
}

/// Validates `/etc/systemd/resolved.conf` INI-style section headers and `key=value` directives.
pub fn validate_resolved_conf(content: &str) -> Vec<String> {
    let mut issues = Vec::new();
    if content.contains('\0') {
        issues.push("File contains NUL bytes.".to_owned());
        return issues;
    }

    for (idx, raw_line) in content.lines().enumerate() {
        let line_no = idx + 1;
        if raw_line
            .chars()
            .any(|c| c.is_control() && !matches!(c, '\n' | '\r' | '\t'))
        {
            issues.push(format!(
                "Line {line_no} contains disallowed control characters."
            ));
            continue;
        }

        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }

        if line.starts_with('[') {
            let Some(section) = line.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
                issues.push(format!("Line {line_no} has a malformed section header."));
                continue;
            };
            if section.is_empty()
                || !section
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
            {
                issues.push(format!("Line {line_no} has an invalid section header."));
            }
            continue;
        }

        let Some((key, _value)) = line.split_once('=') else {
            issues.push(format!(
                "Line {line_no} is missing a '=' key-value separator."
            ));
            continue;
        };
        if key.is_empty() || key.chars().any(char::is_whitespace) {
            issues.push(format!(
                "Line {line_no} has an empty or whitespace-containing key."
            ));
        }
    }

    issues
}

/// Builds a bounded, redacted unified diff preview with strict path and cross-distro guards.
///
/// # Errors
///
/// Returns [`ErrorCode::InvalidArgument`] for empty, relative, control-char, or trailing-slash
/// paths or missing distro/version metadata; returns [`ErrorCode::UnsafeOperation`] for
/// traversal segments, non-allowlisted target paths, or cross-distro/cross-version replacements.
pub fn build_config_diff_preview(
    request: &ConfigDiffRequest,
) -> Result<ConfigDiffPreview, AppError> {
    let target_path = validate_diff_target_path(&request.target_path)?;
    validate_matching_distro(request)?;

    let current_sha256 = sha256_hex(request.current_content.as_bytes());
    let proposed_sha256 = sha256_hex(request.proposed_content.as_bytes());
    let has_changes = request.current_content != request.proposed_content;

    if !has_changes {
        return Ok(ConfigDiffPreview {
            target_path: target_path.to_owned(),
            current_sha256,
            proposed_sha256,
            has_changes: false,
            unified_diff: String::new(),
            truncated: false,
            backup_required: true,
        });
    }

    let old_lines = mask_pem_lines(&request.current_content);
    let new_lines = mask_pem_lines(&request.proposed_content);
    let (unified_diff, truncated) = build_unified_diff(target_path, &old_lines, &new_lines);

    Ok(ConfigDiffPreview {
        target_path: target_path.to_owned(),
        current_sha256,
        proposed_sha256,
        has_changes: true,
        unified_diff,
        truncated,
        backup_required: true,
    })
}

fn validate_diff_target_path(path: &str) -> Result<&'static str, AppError> {
    if path.is_empty() {
        return Err(diff_error(
            ErrorCode::InvalidArgument,
            "Target configuration path must not be empty.",
        ));
    }
    if path.chars().any(|ch| ch == '\0' || ch.is_control()) {
        return Err(diff_error(
            ErrorCode::InvalidArgument,
            "Target configuration path contains forbidden control characters.",
        ));
    }
    if !path.starts_with('/') {
        return Err(diff_error(
            ErrorCode::InvalidArgument,
            "Target configuration path must be absolute.",
        ));
    }
    if path.len() > 1 && path.ends_with('/') {
        return Err(diff_error(
            ErrorCode::InvalidArgument,
            "Target configuration path must not end with a trailing slash.",
        ));
    }
    if path
        .split('/')
        .skip(1)
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return Err(diff_error(
            ErrorCode::UnsafeOperation,
            "Target configuration path contains traversal or non-canonical segments.",
        ));
    }
    ALLOWLISTED_CONFIG_PATHS
        .iter()
        .copied()
        .find(|allowed| *allowed == path)
        .ok_or_else(|| {
            diff_error(
                ErrorCode::UnsafeOperation,
                "Target configuration path is not in the config diff allowlist.",
            )
        })
}

fn validate_matching_distro(request: &ConfigDiffRequest) -> Result<(), AppError> {
    let host_distro = request.host_distro_id.trim().to_ascii_lowercase();
    let host_version = request.host_version_id.trim().to_ascii_lowercase();
    let source_distro = request.source_distro_id.trim().to_ascii_lowercase();
    let source_version = request.source_version_id.trim().to_ascii_lowercase();

    if host_distro.is_empty()
        || host_version.is_empty()
        || source_distro.is_empty()
        || source_version.is_empty()
    {
        return Err(diff_error(
            ErrorCode::InvalidArgument,
            "Host and source distribution ID and version must be provided.",
        ));
    }
    if source_distro != host_distro || source_version != host_version {
        return Err(diff_error(
            ErrorCode::UnsafeOperation,
            "Cross-distribution or cross-version configuration replacement is blocked.",
        ));
    }
    Ok(())
}

fn mask_pem_lines(content: &str) -> Vec<String> {
    let mut in_pem = false;
    content
        .lines()
        .map(|line| {
            let trimmed = line.trim();
            if trimmed.starts_with("-----BEGIN ") && trimmed.ends_with("PRIVATE KEY-----") {
                in_pem = true;
                return "[PRIVATE_KEY_REDACTED]".to_owned();
            }
            if in_pem {
                if trimmed.starts_with("-----END ") && trimmed.ends_with("PRIVATE KEY-----") {
                    in_pem = false;
                }
                return "[PRIVATE_KEY_REDACTED]".to_owned();
            }
            line.to_owned()
        })
        .collect()
}

enum DiffOp<'a> {
    Context(&'a str),
    Remove(&'a str),
    Add(&'a str),
}

fn build_unified_diff(
    target_path: &str,
    old_lines: &[String],
    new_lines: &[String],
) -> (String, bool) {
    let mut out_lines = vec![format!("--- a{target_path}"), format!("+++ b{target_path}")];
    let mut truncated = false;

    if old_lines == new_lines {
        out_lines.push("@@ -1,0 +1,0 @@".to_owned());
        out_lines.push(" # Line ending or trailing newline difference only.".to_owned());
        return (out_lines.join("\n"), false);
    }

    let prefix = old_lines
        .iter()
        .zip(new_lines.iter())
        .take_while(|(left, right)| left == right)
        .count();
    let max_suffix = (old_lines.len() - prefix).min(new_lines.len() - prefix);
    let suffix = old_lines
        .iter()
        .rev()
        .zip(new_lines.iter().rev())
        .take(max_suffix)
        .take_while(|(left, right)| left == right)
        .count();

    let ctx_start = prefix.saturating_sub(DIFF_CONTEXT_LINES);
    let old_mid_end = old_lines.len() - suffix;
    let new_mid_end = new_lines.len() - suffix;
    let ctx_after = suffix.min(DIFF_CONTEXT_LINES);

    let old_len = (old_mid_end + ctx_after) - ctx_start;
    let new_len = (new_mid_end + ctx_after) - ctx_start;
    let old_start = if old_len == 0 { 0 } else { ctx_start + 1 };
    let new_start = if new_len == 0 { 0 } else { ctx_start + 1 };
    out_lines.push(format!(
        "@@ -{old_start},{old_len} +{new_start},{new_len} @@"
    ));

    let mid_old = &old_lines[prefix..old_mid_end];
    let mid_new = &new_lines[prefix..new_mid_end];

    let mut push_diff_line = |marker: char, text: &str| -> bool {
        if out_lines.len() >= MAX_DIFF_LINES {
            truncated = true;
            return false;
        }
        let (redacted, _) = redact_text(text);
        out_lines.push(format!("{marker}{redacted}"));
        true
    };

    for line in &old_lines[ctx_start..prefix] {
        if !push_diff_line(' ', line) {
            return (out_lines.join("\n"), true);
        }
    }

    if !mid_old.is_empty()
        && !mid_new.is_empty()
        && mid_old.len().saturating_mul(mid_new.len()) <= MAX_LCS_CELLS
    {
        for op in lcs_diff(mid_old, mid_new) {
            let (marker, text) = match op {
                DiffOp::Context(line) => (' ', line),
                DiffOp::Remove(line) => ('-', line),
                DiffOp::Add(line) => ('+', line),
            };
            if !push_diff_line(marker, text) {
                return (out_lines.join("\n"), true);
            }
        }
    } else {
        for line in mid_old {
            if !push_diff_line('-', line) {
                return (out_lines.join("\n"), true);
            }
        }
        for line in mid_new {
            if !push_diff_line('+', line) {
                return (out_lines.join("\n"), true);
            }
        }
    }

    for line in &old_lines[old_mid_end..old_mid_end + ctx_after] {
        if !push_diff_line(' ', line) {
            return (out_lines.join("\n"), true);
        }
    }

    (out_lines.join("\n"), truncated)
}

fn lcs_diff<'a>(old_lines: &'a [String], new_lines: &'a [String]) -> Vec<DiffOp<'a>> {
    let rows = old_lines.len();
    let cols = new_lines.len();
    let stride = cols + 1;
    let mut table = vec![0u32; (rows + 1) * stride];

    for i in (0..rows).rev() {
        for j in (0..cols).rev() {
            table[i * stride + j] = if old_lines[i] == new_lines[j] {
                table[(i + 1) * stride + j + 1] + 1
            } else {
                table[(i + 1) * stride + j].max(table[i * stride + j + 1])
            };
        }
    }

    let mut ops = Vec::with_capacity(rows + cols);
    let mut i = 0;
    let mut j = 0;
    while i < rows && j < cols {
        if old_lines[i] == new_lines[j] {
            ops.push(DiffOp::Context(&old_lines[i]));
            i += 1;
            j += 1;
        } else if table[(i + 1) * stride + j] >= table[i * stride + j + 1] {
            ops.push(DiffOp::Remove(&old_lines[i]));
            i += 1;
        } else {
            ops.push(DiffOp::Add(&new_lines[j]));
            j += 1;
        }
    }
    while i < rows {
        ops.push(DiffOp::Remove(&old_lines[i]));
        i += 1;
    }
    while j < cols {
        ops.push(DiffOp::Add(&new_lines[j]));
        j += 1;
    }
    ops
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for byte in digest {
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn diff_error(code: ErrorCode, message: &str) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable: false,
        user_action: Some(
            "Select an allowlisted config file matching the host distro and version.".to_owned(),
        ),
        correlation_id: "system.files".to_owned(),
        details: None,
    }
}
