//! Allowlisted, bounded, read-only subprocess probe runner for diagnostic collectors.

use crate::make_evidence_with_source;
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{Evidence, EvidenceSource, ScanId, UnixMillis};
use rustix::process::{Pid, Signal, kill_process_group};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{self, ErrorKind, Read};
use std::os::unix::process::CommandExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Default per-stream capture ceiling for read-only diagnostic probes (64 KiB).
pub const DEFAULT_MAX_PROBE_OUTPUT_BYTES: usize = 64 * 1024;

/// Expanded per-stream capture ceiling for high-volume read-only probes such as `ldconfig -p`
/// and `apt-get -s` (1 MiB).
pub const LARGE_PROBE_OUTPUT_BYTES: usize = 1024 * 1024;

const VERSION_CAPTURE_TIMEOUT: Duration = Duration::from_secs(2);
const VERSION_CAPTURE_MAX_BYTES: usize = 1024;
const DISCARD_CHUNK_BYTES: usize = 8 * 1024;
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(10);
const READER_JOIN_TIMEOUT: Duration = Duration::from_millis(200);

/// Exact absolute binary paths permitted for unprivileged read-only probes.
pub const READ_ONLY_ALLOWED_BINARIES: &[&str] = &[
    "/usr/sbin/smartctl",
    "/usr/bin/smartctl",
    "/usr/sbin/nvme",
    "/usr/bin/nvme",
    "/usr/bin/lsblk",
    "/usr/bin/pactl",
    "/usr/bin/pw-cli",
    "/usr/bin/aplay",
    "/usr/bin/systemctl",
    "/usr/bin/journalctl",
    "/usr/bin/vulkaninfo",
    "/usr/bin/glxinfo",
    "/usr/bin/xrandr",
    "/usr/sbin/ip",
    "/usr/bin/ip",
    "/usr/bin/resolvectl",
    "/usr/bin/nmcli",
    "/usr/sbin/ufw",
    "/usr/bin/ufw",
    "/usr/bin/dpkg",
    "/usr/bin/dpkg-query",
    "/usr/bin/apt-cache",
    "/usr/bin/apt-config",
    "/usr/bin/apt-get",
    "/usr/sbin/dkms",
    "/usr/bin/dkms",
    "/usr/bin/bootctl",
    "/usr/bin/efibootmgr",
    "/usr/bin/mokutil",
    "/usr/sbin/ldconfig",
    "/usr/bin/ldconfig",
];

/// Outcome classification of a read-only probe execution.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeStatus {
    /// Process exited with status code 0.
    Ok,
    /// Process ran and exited with a non-zero status code or signal.
    NonZeroExit,
    /// Allowlisted binary was not present (or probes are disabled for fixture roots).
    ToolMissing,
    /// Executing the binary failed with permission denied.
    PermissionDenied,
    /// Request rejected by allowlist or read-only argument guards.
    Unsupported,
    /// Process exceeded its deadline and was killed and reaped.
    TimedOut,
    /// Unexpected execution error (e.g., zero timeout or spawn/wait failure).
    Failed,
}

impl ProbeStatus {
    /// Returns the canonical snake-case wire string for this status.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::NonZeroExit => "non_zero_exit",
            Self::ToolMissing => "tool_missing",
            Self::PermissionDenied => "permission_denied",
            Self::Unsupported => "unsupported",
            Self::TimedOut => "timed_out",
            Self::Failed => "failed",
        }
    }
}

/// Bounded, redacted output returned by [`ProbeRunner::run`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeOutput {
    /// Final execution status.
    pub status: ProbeStatus,
    /// Process exit code when exited normally.
    pub exit_code: Option<i32>,
    /// Bounded, redacted standard output.
    pub stdout: String,
    /// Bounded, redacted standard error.
    pub stderr: String,
    /// Whether either captured stream exceeded `max_output_bytes`.
    pub truncated: bool,
    /// Wall-clock duration of the primary probe execution in milliseconds.
    pub duration_ms: u64,
    /// Optional single-line redacted tool version string.
    pub tool_version: Option<String>,
    /// Safe redacted explanation when `status != ProbeStatus::Ok`.
    pub reason: Option<String>,
}

/// Request describing a single allowlisted read-only subprocess probe.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProbeRequest {
    /// Exact absolute path present in [`READ_ONLY_ALLOWED_BINARIES`].
    pub program: &'static str,
    /// Arguments passed directly via `execve` without a shell.
    pub args: Vec<String>,
    /// Maximum wall-clock runtime before the child is killed and reaped.
    pub timeout: Duration,
    /// Maximum retained bytes per output stream before truncation.
    pub max_output_bytes: usize,
    /// Optional arguments used to capture a single-line tool version string.
    pub capture_version_args: Option<&'static [&'static str]>,
}

/// Async boundary for running allowlisted read-only subprocess probes.
#[async_trait]
pub trait ProbeRunner: Send + Sync {
    /// Validates and executes `request`, returning bounded redacted output.
    async fn run(&self, request: ProbeRequest) -> ProbeOutput;
}

/// Production [`ProbeRunner`] executing allowlisted binaries directly via `std::process::Command`.
#[derive(Debug, Clone, Copy, Default)]
pub struct SystemProbeRunner;

#[async_trait]
impl ProbeRunner for SystemProbeRunner {
    async fn run(&self, request: ProbeRequest) -> ProbeOutput {
        if let Err(reason) = validate_probe_request(&request) {
            return ProbeOutput {
                status: ProbeStatus::Unsupported,
                exit_code: None,
                stdout: String::new(),
                stderr: String::new(),
                truncated: false,
                duration_ms: 0,
                tool_version: None,
                reason: Some(redact_text(&reason).0),
            };
        }

        let join = tokio::task::spawn_blocking(move || {
            run_with_optional_version(
                request.program,
                &request.args,
                request.timeout,
                request.max_output_bytes,
                request.capture_version_args,
            )
        })
        .await;

        join.unwrap_or_else(|_| ProbeOutput {
            status: ProbeStatus::Failed,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            duration_ms: 0,
            tool_version: None,
            reason: Some("Probe worker task terminated unexpectedly.".to_owned()),
        })
    }
}

/// Fixture-safe [`ProbeRunner`] that never spawns processes.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoopProbeRunner;

#[async_trait]
impl ProbeRunner for NoopProbeRunner {
    async fn run(&self, _request: ProbeRequest) -> ProbeOutput {
        ProbeOutput {
            status: ProbeStatus::ToolMissing,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            duration_ms: 0,
            tool_version: None,
            reason: Some("Probe execution is disabled for fixture roots.".to_owned()),
        }
    }
}

/// Validates that a probe request targets an allowlisted binary with safe read-only arguments.
///
/// # Errors
///
/// Returns a human-readable rejection reason when the binary is not allowlisted,
/// any argument contains NUL or control characters, or tool read-only guards fail.
pub fn validate_probe_request(request: &ProbeRequest) -> Result<(), String> {
    if !READ_ONLY_ALLOWED_BINARIES.contains(&request.program) {
        return Err("Binary is not in the read-only probe allowlist.".to_owned());
    }

    for arg in &request.args {
        if has_forbidden_char(arg) {
            return Err("Probe argument contains a forbidden control character.".to_owned());
        }
    }

    if let Some(version_args) = request.capture_version_args {
        for arg in version_args {
            if has_forbidden_char(arg) {
                return Err(
                    "Probe version argument contains a forbidden control character.".to_owned(),
                );
            }
        }
        if matches!(
            request.program,
            "/usr/bin/apt-get"
                | "/usr/bin/dpkg"
                | "/usr/sbin/dkms"
                | "/usr/bin/dkms"
                | "/usr/bin/bootctl"
                | "/usr/bin/efibootmgr"
                | "/usr/bin/mokutil"
                | "/usr/sbin/ldconfig"
                | "/usr/bin/ldconfig"
        ) && version_args != ["--version"]
        {
            return Err(
                "Only [\"--version\"] is allowed for guarded-tool version capture.".to_owned(),
            );
        }
    }

    match request.program {
        "/usr/bin/apt-get" => validate_apt_get_args(&request.args)?,
        "/usr/bin/dpkg" => validate_dpkg_args(&request.args)?,
        "/usr/sbin/dkms" | "/usr/bin/dkms" => validate_dkms_args(&request.args)?,
        "/usr/bin/bootctl" => validate_bootctl_args(&request.args)?,
        "/usr/bin/efibootmgr" => validate_efibootmgr_args(&request.args)?,
        "/usr/bin/mokutil" => validate_mokutil_args(&request.args)?,
        "/usr/sbin/ldconfig" | "/usr/bin/ldconfig" => validate_ldconfig_args(&request.args)?,
        _ => {}
    }

    Ok(())
}

/// Selects the first allowlisted candidate binary that exists as a regular file beneath `root`.
pub fn resolve_allowlisted_binary(
    root: &Path,
    candidates: &[&'static str],
) -> Option<&'static str> {
    candidates.iter().copied().find(|candidate| {
        READ_ONLY_ALLOWED_BINARIES.contains(candidate)
            && root.join(candidate.trim_start_matches('/')).is_file()
    })
}

/// Emits normalized `probe.<probe_id>.*` evidence records with redacted string values.
pub fn emit_probe_evidence(
    out: &mut Vec<Evidence>,
    scan_id: ScanId,
    collector_id: &str,
    probe_id: &str,
    result: &ProbeOutput,
    observed_at: UnixMillis,
) {
    let prefix = format!("probe.{probe_id}");
    out.push(make_evidence_with_source(
        scan_id,
        collector_id,
        &format!("{prefix}.status"),
        json!(result.status.as_str()),
        None,
        observed_at,
        EvidenceSource::Command,
    ));
    if let Some(code) = result.exit_code {
        out.push(make_evidence_with_source(
            scan_id,
            collector_id,
            &format!("{prefix}.exit_code"),
            json!(code),
            None,
            observed_at,
            EvidenceSource::Command,
        ));
    }
    out.push(make_evidence_with_source(
        scan_id,
        collector_id,
        &format!("{prefix}.duration_ms"),
        json!(result.duration_ms),
        Some("ms"),
        observed_at,
        EvidenceSource::Command,
    ));
    out.push(make_evidence_with_source(
        scan_id,
        collector_id,
        &format!("{prefix}.truncated"),
        json!(result.truncated),
        None,
        observed_at,
        EvidenceSource::Command,
    ));
    if let Some(version) = &result.tool_version {
        let (redacted, _) = redact_text(version);
        out.push(make_evidence_with_source(
            scan_id,
            collector_id,
            &format!("{prefix}.tool_version"),
            json!(redacted),
            None,
            observed_at,
            EvidenceSource::Command,
        ));
    }
    if let Some(reason) = &result.reason {
        let (redacted, _) = redact_text(reason);
        out.push(make_evidence_with_source(
            scan_id,
            collector_id,
            &format!("{prefix}.reason"),
            json!(redacted),
            None,
            observed_at,
            EvidenceSource::Command,
        ));
    }
}

/// Reads a stream into memory up to `max_bytes`, drains excess bytes to prevent pipe deadlock,
/// converts lossily to UTF-8, and redacts sensitive tokens/paths/addresses via `ld_config::redact_text`.
///
/// # Errors
///
/// Returns an `io::Error` if reading the initial bounded chunk fails.
pub fn read_stream_bounded<R: Read>(mut reader: R, max_bytes: usize) -> io::Result<(String, bool)> {
    let limit = max_bytes.saturating_add(1);
    let mut buffer = Vec::new();
    let mut chunk = [0u8; DISCARD_CHUNK_BYTES];

    while buffer.len() < limit {
        let remaining = limit - buffer.len();
        let to_read = remaining.min(chunk.len());
        match reader.read(&mut chunk[..to_read]) {
            Ok(0) => break,
            Ok(n) => buffer.extend_from_slice(&chunk[..n]),
            Err(err) if err.kind() == ErrorKind::Interrupted => {}
            Err(err) => return Err(err),
        }
    }

    let truncated = buffer.len() > max_bytes;
    if truncated {
        buffer.truncate(max_bytes);
        // Drain remaining bytes without retaining them so children exit cleanly instead of hitting SIGPIPE.
        loop {
            match reader.read(&mut chunk) {
                Ok(0) | Err(_) => break,
                Ok(_) => {}
            }
        }
    }

    let raw = String::from_utf8_lossy(&buffer);
    let (redacted, _) = redact_text(&raw);
    Ok((redacted, truncated))
}

fn has_forbidden_char(value: &str) -> bool {
    value.chars().any(|c| c == '\0' || c.is_control())
}

fn option_args_before_terminator(args: &[String]) -> &[String] {
    args.iter()
        .position(|arg| arg == "--")
        .map_or(args, |idx| &args[..idx])
}

fn validate_apt_get_args(args: &[String]) -> Result<(), String> {
    let option_args = option_args_before_terminator(args);
    let has_simulate = option_args
        .iter()
        .any(|arg| arg == "-s" || arg == "--simulate");
    if !has_simulate {
        return Err("apt-get probes must include -s or --simulate before --.".to_owned());
    }
    for arg in option_args {
        let is_option_override = arg == "--option"
            || arg.starts_with("--option=")
            || arg == "--config-file"
            || arg.starts_with("--config-file=")
            || (arg.starts_with('-')
                && !arg.starts_with("--")
                && arg.chars().skip(1).any(|c| matches!(c, 'o' | 'c')));
        let disables_simulate = matches!(
            arg.as_str(),
            "--no-simulate" | "--no-dry-run" | "--no-just-print" | "--no-recon" | "--no-no-act"
        ) || [
            "--simulate=",
            "--dry-run=",
            "--just-print=",
            "--recon=",
            "--no-act=",
        ]
        .iter()
        .any(|prefix| arg.strip_prefix(prefix).is_some_and(|val| val != "true"));
        if is_option_override || disables_simulate {
            return Err("apt-get argument is not permitted for read-only simulation.".to_owned());
        }
    }
    if args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "update" | "source" | "download" | "changelog" | "clean" | "autoclean"
        )
    }) {
        return Err("apt-get subcommand is not permitted for read-only simulation.".to_owned());
    }
    Ok(())
}

fn validate_dpkg_args(args: &[String]) -> Result<(), String> {
    let option_args = option_args_before_terminator(args);
    let has_read_only = option_args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--audit" | "-l" | "--list" | "-s" | "--status"
        )
    });
    if !has_read_only {
        return Err(
            "dpkg probes must include one of --audit, -l, --list, -s, or --status before --."
                .to_owned(),
        );
    }
    for arg in option_args {
        if arg.starts_with('-')
            && !matches!(
                arg.as_str(),
                "--audit" | "-l" | "--list" | "-s" | "--status"
            )
        {
            return Err("dpkg flag is not permitted for read-only inspection.".to_owned());
        }
    }
    Ok(())
}

fn validate_dkms_args(args: &[String]) -> Result<(), String> {
    if args == ["status"] {
        Ok(())
    } else {
        Err("dkms probes only allow [\"status\"].".to_owned())
    }
}

fn validate_bootctl_args(args: &[String]) -> Result<(), String> {
    if args == ["status", "--no-pager"] || args == ["list", "--no-pager"] {
        Ok(())
    } else {
        Err(
            "bootctl probes only allow [\"status\", \"--no-pager\"] or [\"list\", \"--no-pager\"]."
                .to_owned(),
        )
    }
}

fn validate_efibootmgr_args(args: &[String]) -> Result<(), String> {
    if args.is_empty() || args == ["-v"] {
        Ok(())
    } else {
        Err("efibootmgr probes only allow [] or [\"-v\"].".to_owned())
    }
}

fn validate_mokutil_args(args: &[String]) -> Result<(), String> {
    if args == ["--sb-state"] {
        Ok(())
    } else {
        Err("mokutil probes only allow [\"--sb-state\"].".to_owned())
    }
}

fn validate_ldconfig_args(args: &[String]) -> Result<(), String> {
    if args == ["-p"] {
        Ok(())
    } else {
        Err("ldconfig probes only allow [\"-p\"].".to_owned())
    }
}

fn first_non_empty_line(text: &str) -> Option<String> {
    text.lines()
        .map(str::trim)
        .find(|line| !line.is_empty())
        .map(str::to_owned)
}

fn elapsed_millis(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

type ProbeReaderHandle = (
    std::thread::JoinHandle<()>,
    std::sync::mpsc::Receiver<io::Result<(String, bool)>>,
);

fn spawn_reader(
    stream: Option<impl Read + Send + 'static>,
    max_output_bytes: usize,
) -> Option<ProbeReaderHandle> {
    let stream = stream?;
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let handle = std::thread::spawn(move || {
        let _ = tx.send(read_stream_bounded(stream, max_output_bytes));
    });
    Some((handle, rx))
}

fn join_reader(
    stream_name: &str,
    reader: Option<ProbeReaderHandle>,
    timeout: Option<Duration>,
) -> Result<(String, bool), String> {
    let Some((thread, rx)) = reader else {
        return Ok((String::new(), false));
    };
    let received = match timeout {
        Some(limit) => match rx.recv_timeout(limit) {
            Ok(result) => Some(result),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => None,
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                return Ok((String::new(), false));
            }
        },
        None => rx.recv().ok(),
    };
    let _ = thread.join();
    match received {
        Some(Ok(data)) => Ok(data),
        Some(Err(err)) => Err(format!(
            "Failed to read probe {stream_name}: {}",
            redact_text(&err.to_string()).0
        )),
        None => Err(format!("Probe {stream_name} reader panicked.")),
    }
}

fn combine_reader_errors(
    stdout_error: Option<String>,
    stderr_error: Option<String>,
) -> Option<String> {
    match (stdout_error, stderr_error) {
        (Some(out_err), Some(err_err)) => Some(format!("{out_err} {err_err}")),
        (Some(err), None) | (None, Some(err)) => Some(err),
        (None, None) => None,
    }
}

fn append_reason(base: String, extra: Option<String>) -> String {
    match extra {
        Some(note) => format!("{base} {note}"),
        None => base,
    }
}

pub(crate) fn run_with_optional_version(
    program: &str,
    args: &[String],
    timeout: Duration,
    max_output_bytes: usize,
    capture_version_args: Option<&[&str]>,
) -> ProbeOutput {
    let started = Instant::now();
    let mut output = run_command_bounded(program, args, timeout, max_output_bytes);
    if let Some(version_args) = capture_version_args
        && matches!(output.status, ProbeStatus::Ok | ProbeStatus::NonZeroExit)
    {
        let remaining = timeout.saturating_sub(started.elapsed());
        if !remaining.is_zero() {
            let owned_args: Vec<String> = version_args.iter().map(|s| (*s).to_owned()).collect();
            let ver_timeout = VERSION_CAPTURE_TIMEOUT.min(remaining);
            let ver_out =
                run_command_bounded(program, &owned_args, ver_timeout, VERSION_CAPTURE_MAX_BYTES);
            if ver_out.status == ProbeStatus::Ok {
                output.tool_version = first_non_empty_line(&ver_out.stdout)
                    .or_else(|| first_non_empty_line(&ver_out.stderr));
            }
        }
    }
    output
}

fn reap_child(child: &mut Child) {
    if let Ok(raw_pid) = i32::try_from(child.id())
        && let Some(pgid) = Pid::from_raw(raw_pid)
    {
        let _ = kill_process_group(pgid, Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn spawn_error_output(err: &io::Error, started: Instant) -> ProbeOutput {
    let (status, reason) = match err.kind() {
        ErrorKind::NotFound => (
            ProbeStatus::ToolMissing,
            "Probe binary is not installed at the allowlisted path.".to_owned(),
        ),
        ErrorKind::PermissionDenied => (
            ProbeStatus::PermissionDenied,
            "Permission denied while executing read-only probe.".to_owned(),
        ),
        _ => (
            ProbeStatus::Failed,
            format!(
                "Failed to execute probe: {}",
                redact_text(&err.to_string()).0
            ),
        ),
    };
    ProbeOutput {
        status,
        exit_code: None,
        stdout: String::new(),
        stderr: String::new(),
        truncated: false,
        duration_ms: elapsed_millis(started),
        tool_version: None,
        reason: Some(reason),
    }
}

fn is_user_session_probe(program: &str, args: &[String]) -> bool {
    let bin = Path::new(program)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("");
    match bin {
        "pactl" | "pw-cli" => true,
        "systemctl" | "journalctl" => args.iter().any(|arg| arg == "--user"),
        _ => false,
    }
}

pub(crate) fn run_command_bounded(
    program: &str,
    args: &[String],
    timeout: Duration,
    max_output_bytes: usize,
) -> ProbeOutput {
    let started = Instant::now();
    if timeout.is_zero() {
        return ProbeOutput {
            status: ProbeStatus::Failed,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            duration_ms: 0,
            tool_version: None,
            reason: Some("Probe timeout must be greater than zero.".to_owned()),
        };
    }

    let mut cmd = Command::new(program);
    cmd.args(args)
        .env_clear()
        .env(
            "PATH",
            "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        )
        .env("LC_ALL", "C")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    if is_user_session_probe(program, args) {
        for key in ["HOME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS"] {
            if let Some(val) = std::env::var_os(key) {
                cmd.env(key, val);
            }
        }
    }
    let mut child = match cmd.spawn() {
        Ok(child) => child,
        Err(err) => return spawn_error_output(&err, started),
    };

    let stdout_handle = spawn_reader(child.stdout.take(), max_output_bytes);
    let stderr_handle = spawn_reader(child.stderr.take(), max_output_bytes);

    let wait_result = wait_with_timeout(&mut child, started, timeout);
    let reader_timeout = match wait_result {
        WaitOutcome::Exited(_) => None,
        WaitOutcome::TimedOut | WaitOutcome::Failed(_) => Some(READER_JOIN_TIMEOUT),
    };
    let (stdout, stdout_truncated, stdout_error) =
        match join_reader("stdout", stdout_handle, reader_timeout) {
            Ok((text, trunc)) => (text, trunc, None),
            Err(msg) => (String::new(), false, Some(msg)),
        };
    let (stderr, stderr_truncated, stderr_error) =
        match join_reader("stderr", stderr_handle, reader_timeout) {
            Ok((text, trunc)) => (text, trunc, None),
            Err(msg) => (String::new(), false, Some(msg)),
        };
    let truncated = stdout_truncated || stderr_truncated;
    let reader_error = combine_reader_errors(stdout_error, stderr_error);
    let duration_ms = elapsed_millis(started);

    finalize_probe_output(
        wait_result,
        stdout,
        stderr,
        truncated,
        duration_ms,
        reader_error,
    )
}

fn finalize_probe_output(
    wait_result: WaitOutcome,
    stdout: String,
    stderr: String,
    truncated: bool,
    duration_ms: u64,
    reader_error: Option<String>,
) -> ProbeOutput {
    match wait_result {
        WaitOutcome::Exited(status) if status.success() => {
            if let Some(err_reason) = reader_error {
                ProbeOutput {
                    status: ProbeStatus::Failed,
                    exit_code: status.code(),
                    stdout,
                    stderr,
                    truncated,
                    duration_ms,
                    tool_version: None,
                    reason: Some(err_reason),
                }
            } else {
                ProbeOutput {
                    status: ProbeStatus::Ok,
                    exit_code: status.code(),
                    stdout,
                    stderr,
                    truncated,
                    duration_ms,
                    tool_version: None,
                    reason: None,
                }
            }
        }
        WaitOutcome::Exited(status) => {
            let exit_code = status.code();
            let code_label = exit_code.map_or_else(|| "signal".to_owned(), |code| code.to_string());
            ProbeOutput {
                status: ProbeStatus::NonZeroExit,
                exit_code,
                stdout,
                stderr,
                truncated,
                duration_ms,
                tool_version: None,
                reason: Some(append_reason(
                    format!("Probe exited with status {code_label}."),
                    reader_error,
                )),
            }
        }
        WaitOutcome::TimedOut => ProbeOutput {
            status: ProbeStatus::TimedOut,
            exit_code: None,
            stdout,
            stderr,
            truncated,
            duration_ms,
            tool_version: None,
            reason: Some(append_reason(
                "Probe exceeded its timeout budget and was terminated.".to_owned(),
                reader_error,
            )),
        },
        WaitOutcome::Failed(err) => ProbeOutput {
            status: ProbeStatus::Failed,
            exit_code: None,
            stdout,
            stderr,
            truncated,
            duration_ms,
            tool_version: None,
            reason: Some(append_reason(
                format!(
                    "Failed while waiting for probe: {}",
                    redact_text(&err.to_string()).0
                ),
                reader_error,
            )),
        },
    }
}

enum WaitOutcome {
    Exited(std::process::ExitStatus),
    TimedOut,
    Failed(io::Error),
}

fn wait_with_timeout(child: &mut Child, started: Instant, timeout: Duration) -> WaitOutcome {
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return WaitOutcome::Exited(status),
            Ok(None) => {
                let elapsed = started.elapsed();
                if elapsed >= timeout {
                    reap_child(child);
                    return WaitOutcome::TimedOut;
                }
                std::thread::sleep(WAIT_POLL_INTERVAL.min(timeout.saturating_sub(elapsed)));
            }
            Err(err) => {
                reap_child(child);
                return WaitOutcome::Failed(err);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TempDirGuard(PathBuf);

    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn run_with_optional_version_retrying_busy(
        program: &str,
        args: &[String],
        timeout: Duration,
        max_output_bytes: usize,
        capture_version_args: Option<&[&str]>,
    ) -> ProbeOutput {
        const MAX_ATTEMPTS: usize = 5;
        let mut last = None;
        for attempt in 0..MAX_ATTEMPTS {
            let output = run_with_optional_version(
                program,
                args,
                timeout,
                max_output_bytes,
                capture_version_args,
            );
            let is_busy = output.status == ProbeStatus::Failed
                && output
                    .reason
                    .as_deref()
                    .is_some_and(|r| r.contains("Text file busy") || r.contains("os error 26"));
            if !is_busy || attempt + 1 == MAX_ATTEMPTS {
                return output;
            }
            last = Some(output);
            std::thread::sleep(Duration::from_millis(15));
        }
        last.expect("at least one attempt ran")
    }

    fn first_existing(candidates: &[&'static str]) -> &'static str {
        candidates
            .iter()
            .copied()
            .find(|path| Path::new(path).is_file())
            .expect("expected standard POSIX utility to exist")
    }

    #[test]
    fn run_command_bounded_kills_and_reaps_timed_out_child() {
        let sleep_bin = first_existing(&["/bin/sleep", "/usr/bin/sleep"]);
        let started = Instant::now();
        let out = run_command_bounded(
            sleep_bin,
            &["5".to_owned()],
            Duration::from_millis(80),
            DEFAULT_MAX_PROBE_OUTPUT_BYTES,
        );
        assert_eq!(out.status, ProbeStatus::TimedOut);
        assert_eq!(out.exit_code, None);
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(out.reason.as_deref().unwrap_or("").contains("timeout"));
    }

    #[test]
    fn timed_out_probe_kills_grandchild_holding_stdout() {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("ld-probe-pgid-{}-{seq}", std::process::id())),
        );
        fs::create_dir_all(&dir.0).unwrap();
        let pid_file = dir.0.join("grandchild.pid");
        let sh_bin = first_existing(&["/bin/sh", "/usr/bin/sh"]);
        let script = format!("sleep 30 & echo $! > '{}'; wait", pid_file.display());

        let started = Instant::now();
        let out = run_command_bounded(
            sh_bin,
            &["-c".to_owned(), script],
            Duration::from_millis(200),
            DEFAULT_MAX_PROBE_OUTPUT_BYTES,
        );
        let elapsed = started.elapsed();

        let pid_text = fs::read_to_string(&pid_file).unwrap_or_default();
        let pid = pid_text.trim();
        let is_alive = |pid: &str| -> bool {
            let stat_path = format!("/proc/{pid}/stat");
            let Ok(stat) = fs::read_to_string(stat_path) else {
                return false;
            };
            // Treat zombie ('Z') as terminated while waiting for reaper.
            stat.rsplit_once(") ")
                .is_some_and(|(_, rest)| !rest.starts_with('Z'))
        };

        let mut alive_after_timeout = !pid.is_empty() && is_alive(pid);
        if alive_after_timeout {
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline && is_alive(pid) {
                std::thread::sleep(Duration::from_millis(20));
            }
            alive_after_timeout = is_alive(pid);
        }

        // Always clean up leaked grandchild on failure (RED run).
        if alive_after_timeout {
            let kill_bin = first_existing(&["/bin/kill", "/usr/bin/kill"]);
            let _ = Command::new(kill_bin).args(["-9", pid]).status();
        }

        assert_eq!(out.status, ProbeStatus::TimedOut);
        assert!(
            elapsed < Duration::from_secs(2),
            "timed out probe blocked on grandchild stdout: {elapsed:?}"
        );
        assert!(!pid.is_empty(), "expected grandchild PID in pid_file");
        assert!(
            !alive_after_timeout,
            "grandchild PID {pid} stayed alive after probe timeout"
        );
    }

    #[test]
    fn run_command_bounded_reports_non_zero_exit() {
        let false_bin = first_existing(&["/bin/false", "/usr/bin/false"]);
        let out = run_command_bounded(false_bin, &[], Duration::from_secs(2), 1024);
        assert_eq!(out.status, ProbeStatus::NonZeroExit);
        assert_eq!(out.exit_code, Some(1));
    }

    #[test]
    fn run_command_bounded_reports_tool_missing_and_permission_denied() {
        let missing = run_command_bounded(
            "/nonexistent/ld-probe-binary-absent",
            &[],
            Duration::from_secs(2),
            1024,
        );
        assert_eq!(missing.status, ProbeStatus::ToolMissing);

        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("ld-probe-nonexec-{}-{seq}", std::process::id()));
        fs::write(&path, "#!/bin/sh\n").unwrap();
        let mut perms = fs::metadata(&path).unwrap().permissions();
        perms.set_mode(0o644);
        fs::set_permissions(&path, perms).unwrap();

        let denied = run_command_bounded(path.to_str().unwrap(), &[], Duration::from_secs(2), 1024);
        let _ = fs::remove_file(&path);
        assert_eq!(denied.status, ProbeStatus::PermissionDenied);
    }

    #[test]
    fn run_command_bounded_truncates_and_redacts_stdout() {
        let printf_bin = first_existing(&["/usr/bin/printf", "/bin/printf"]);
        let payload = "home=/home/alice token=secret999 192.0.2.42 xxxxxxxxxxxxxxxx";
        let out = run_command_bounded(
            printf_bin,
            &["%s".to_owned(), payload.to_owned()],
            Duration::from_secs(2),
            42,
        );
        assert_eq!(out.status, ProbeStatus::Ok);
        assert!(out.truncated);
        assert!(!out.stdout.contains("/home/alice"));
        assert!(!out.stdout.contains("secret999"));
        assert!(!out.stdout.contains("192.0.2.42"));
        assert!(!out.stdout.contains("xxxx"));
        assert!(out.stdout.contains("[HOME_PATH]"));
        assert!(out.stdout.contains("[REDACTED]"));
        assert!(out.stdout.contains("[IP]"));
    }

    #[test]
    fn run_command_bounded_rejects_zero_timeout() {
        let out = run_command_bounded("/bin/true", &[], Duration::ZERO, 1024);
        assert_eq!(out.status, ProbeStatus::Failed);
        assert!(
            out.reason
                .as_deref()
                .unwrap_or("")
                .contains("greater than zero")
        );
    }

    #[test]
    fn run_command_bounded_pins_c_locale_and_removes_language() {
        if std::env::var_os("LD_TEST_LOCALE_CHILD").is_some() {
            let env_bin = first_existing(&["/usr/bin/env", "/bin/env"]);
            let out = run_command_bounded(
                env_bin,
                &[],
                Duration::from_secs(2),
                DEFAULT_MAX_PROBE_OUTPUT_BYTES,
            );
            assert_eq!(out.status, ProbeStatus::Ok);
            let lines: Vec<&str> = out.stdout.lines().collect();
            assert!(
                lines.contains(&"LC_ALL=C"),
                "expected LC_ALL=C in child env, got: {}",
                out.stdout
            );
            assert!(
                lines.contains(&"LANG=C"),
                "expected LANG=C in child env, got: {}",
                out.stdout
            );
            assert!(
                lines.iter().all(|line| !line.starts_with("LANGUAGE=")),
                "expected LANGUAGE to be removed in child env, got: {}",
                out.stdout
            );
            return;
        }

        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "probe::tests::run_command_bounded_pins_c_locale_and_removes_language",
            ])
            .env("LD_TEST_LOCALE_CHILD", "1")
            .env("LC_ALL", "fr_FR.UTF-8")
            .env("LANG", "fr_FR.UTF-8")
            .env("LANGUAGE", "fr:de")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "locale child test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }

    #[test]
    fn run_with_optional_version_skips_after_timeout_and_respects_remaining_budget() {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = TempDirGuard(
            std::env::temp_dir().join(format!("ld-probe-ver-{}-{seq}", std::process::id())),
        );
        fs::create_dir_all(&dir.0).unwrap();
        let script_tmp = dir.0.join("probe.sh.tmp");
        let script = dir.0.join("probe.sh");
        let count_file = dir.0.join("count");
        let body = format!(
            "#!/bin/sh\necho x >> '{}'\nif [ \"$1\" = \"--version\" ]; then\n  exec sleep \"$2\"\nelse\n  exec sleep \"$1\"\nfi\n",
            count_file.display()
        );
        let mut file = fs::File::create(&script_tmp).unwrap();
        file.write_all(body.as_bytes()).unwrap();
        file.sync_all().unwrap();
        let mut perms = file.metadata().unwrap().permissions();
        perms.set_mode(0o755);
        file.set_permissions(perms).unwrap();
        drop(file);
        fs::rename(&script_tmp, &script).unwrap();

        // Primary times out -> version capture must not run at all.
        let started = Instant::now();
        let timed_out = run_with_optional_version_retrying_busy(
            script.to_str().unwrap(),
            &["2".to_owned()],
            Duration::from_millis(80),
            1024,
            Some(&["--version", "1"]),
        );
        assert_eq!(timed_out.status, ProbeStatus::TimedOut);
        assert_eq!(timed_out.tool_version, None);
        assert!(started.elapsed() < Duration::from_secs(1));
        assert_eq!(fs::read_to_string(&count_file).unwrap().lines().count(), 1);

        // Primary succeeds after ~100ms of a 220ms budget -> version sleep of 1s must be cut off
        // by remaining budget rather than getting a fresh 2s timeout.
        fs::write(&count_file, "").unwrap();
        let started = Instant::now();
        let capped = run_with_optional_version_retrying_busy(
            script.to_str().unwrap(),
            &["0.1".to_owned()],
            Duration::from_millis(220),
            1024,
            Some(&["--version", "1"]),
        );
        let elapsed = started.elapsed();
        assert_eq!(capped.status, ProbeStatus::Ok);
        assert_eq!(capped.tool_version, None);
        assert!(
            elapsed < Duration::from_millis(700),
            "version capture exceeded remaining budget: {elapsed:?}"
        );
    }

    #[test]
    fn join_reader_and_finalize_surface_io_errors_and_panics() {
        let (io_tx, io_rx) = std::sync::mpsc::sync_channel(1);
        let io_thread = std::thread::spawn(move || {
            let _ = io_tx.send(Err::<(String, bool), io::Error>(io::Error::other(
                "read failed /home/alice token=abc",
            )));
        });
        let io_err = join_reader("stdout", Some((io_thread, io_rx)), None).unwrap_err();
        assert!(io_err.contains("Failed to read probe stdout"));
        assert!(!io_err.contains("/home/alice"));
        assert!(!io_err.contains("token=abc"));
        assert!(io_err.contains("[HOME_PATH]"));
        assert!(io_err.contains("[REDACTED]"));

        let (panic_tx, panic_rx) = std::sync::mpsc::sync_channel(1);
        let panic_thread = std::thread::spawn(move || {
            let _tx = panic_tx;
            panic!("reader boom");
        });
        let panic_err = join_reader("stderr", Some((panic_thread, panic_rx)), None).unwrap_err();
        assert_eq!(panic_err, "Probe stderr reader panicked.");

        let true_bin = first_existing(&["/bin/true", "/usr/bin/true"]);
        let ok_exit = Command::new(true_bin).status().unwrap();
        let failed = finalize_probe_output(
            WaitOutcome::Exited(ok_exit),
            String::new(),
            String::new(),
            false,
            5,
            Some(panic_err.clone()),
        );
        assert_eq!(failed.status, ProbeStatus::Failed);
        assert_eq!(failed.reason.as_deref(), Some(panic_err.as_str()));

        let false_bin = first_existing(&["/bin/false", "/usr/bin/false"]);
        let nonzero_exit = Command::new(false_bin).status().unwrap();
        let nonzero = finalize_probe_output(
            WaitOutcome::Exited(nonzero_exit),
            String::new(),
            String::new(),
            false,
            5,
            Some(panic_err.clone()),
        );
        assert_eq!(nonzero.status, ProbeStatus::NonZeroExit);
        assert!(nonzero.reason.as_deref().unwrap_or("").contains(&panic_err));
    }

    #[test]
    fn run_command_bounded_clears_dangerous_env_vars() {
        if std::env::var_os("LD_TEST_ENV_SCRUB_CHILD").is_some() {
            let env_bin = first_existing(&["/usr/bin/env", "/bin/env"]);
            let out = run_command_bounded(
                env_bin,
                &[],
                Duration::from_secs(2),
                DEFAULT_MAX_PROBE_OUTPUT_BYTES,
            );
            assert_eq!(out.status, ProbeStatus::Ok);
            for forbidden in [
                "APT_CONFIG=",
                "DPKG_ADMINDIR=",
                "LD_PRELOAD=",
                "HOME=",
                "XDG_RUNTIME_DIR=",
                "DBUS_SESSION_BUS_ADDRESS=",
                "CUSTOM_SECRET_VAR=",
            ] {
                assert!(
                    out.stdout.lines().all(|line| !line.starts_with(forbidden)),
                    "forbidden env var {forbidden} leaked into probe env:\n{}",
                    out.stdout
                );
            }
            assert!(out.stdout.lines().any(|line| line.starts_with("PATH=")));
            assert!(out.stdout.lines().any(|line| line == "LC_ALL=C"));
            assert!(out.stdout.lines().any(|line| line == "LANG=C"));
            return;
        }

        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "probe::tests::run_command_bounded_clears_dangerous_env_vars",
            ])
            .env("LD_TEST_ENV_SCRUB_CHILD", "1")
            .env("APT_CONFIG", "/tmp/evil-apt.conf")
            .env("DPKG_ADMINDIR", "/tmp/evil-dpkg")
            .env("LD_PRELOAD", "/tmp/evil.so")
            .env("HOME", "/tmp/evil-home")
            .env("XDG_RUNTIME_DIR", "/tmp/evil-runtime")
            .env("DBUS_SESSION_BUS_ADDRESS", "unix:path=/tmp/evil-bus")
            .env("CUSTOM_SECRET_VAR", "super-secret")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "env scrub child test failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
