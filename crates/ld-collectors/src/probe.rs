//! Allowlisted, bounded, read-only subprocess probe runner for diagnostic collectors.

use crate::make_evidence_with_source;
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{Evidence, EvidenceSource, ScanId, UnixMillis};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::io::{self, ErrorKind, Read};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// Default per-stream capture ceiling for read-only diagnostic probes (64 KiB).
pub const DEFAULT_MAX_PROBE_OUTPUT_BYTES: usize = 64 * 1024;

const VERSION_CAPTURE_TIMEOUT: Duration = Duration::from_secs(2);
const VERSION_CAPTURE_MAX_BYTES: usize = 1024;
const DISCARD_CHUNK_BYTES: usize = 8 * 1024;
const WAIT_POLL_INTERVAL: Duration = Duration::from_millis(10);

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
            let mut output = run_command_bounded(
                request.program,
                &request.args,
                request.timeout,
                request.max_output_bytes,
            );
            if let Some(version_args) = request.capture_version_args
                && !matches!(
                    output.status,
                    ProbeStatus::ToolMissing | ProbeStatus::PermissionDenied
                )
            {
                let owned_args: Vec<String> =
                    version_args.iter().map(|s| (*s).to_owned()).collect();
                let ver_timeout = request.timeout.min(VERSION_CAPTURE_TIMEOUT);
                let ver_out = run_command_bounded(
                    request.program,
                    &owned_args,
                    ver_timeout,
                    VERSION_CAPTURE_MAX_BYTES,
                );
                if ver_out.status == ProbeStatus::Ok {
                    output.tool_version = first_non_empty_line(&ver_out.stdout)
                        .or_else(|| first_non_empty_line(&ver_out.stderr));
                }
            }
            output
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
/// any argument contains NUL or control characters, or package-tool read-only guards fail.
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
        if matches!(request.program, "/usr/bin/apt-get" | "/usr/bin/dpkg")
            && version_args != ["--version"]
        {
            return Err(
                "Only [\"--version\"] is allowed for package-tool version capture.".to_owned(),
            );
        }
    }

    match request.program {
        "/usr/bin/apt-get" => validate_apt_get_args(&request.args)?,
        "/usr/bin/dpkg" => validate_dpkg_args(&request.args)?,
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

fn validate_apt_get_args(args: &[String]) -> Result<(), String> {
    let has_simulate = args.iter().any(|arg| arg == "-s" || arg == "--simulate");
    if !has_simulate {
        return Err("apt-get probes must include -s or --simulate.".to_owned());
    }
    for arg in args {
        let is_option_override = arg == "--option"
            || arg.starts_with("--option=")
            || (arg.starts_with("-o") && !arg.starts_with("--"));
        let disables_simulate = arg == "--no-simulate"
            || (arg.starts_with("--simulate=") && arg != "--simulate=true")
            || (arg.starts_with("--no-act=") && arg != "--no-act=true");
        let is_unsafe_subcommand = matches!(
            arg.as_str(),
            "update" | "source" | "download" | "changelog" | "clean" | "autoclean"
        );
        if is_option_override || disables_simulate || is_unsafe_subcommand {
            return Err("apt-get argument is not permitted for read-only simulation.".to_owned());
        }
    }
    Ok(())
}

fn validate_dpkg_args(args: &[String]) -> Result<(), String> {
    let has_read_only = args.iter().any(|arg| {
        matches!(
            arg.as_str(),
            "--audit" | "-l" | "--list" | "-s" | "--status"
        )
    });
    if !has_read_only {
        return Err(
            "dpkg probes must include one of --audit, -l, --list, -s, or --status.".to_owned(),
        );
    }
    for arg in args {
        let is_mutating_exact = matches!(
            arg.as_str(),
            "-i" | "--install" | "--configure" | "-r" | "--remove" | "-P" | "--purge" | "--unpack"
        );
        let is_mutating_prefixed = [
            "--install=",
            "--configure=",
            "--remove=",
            "--purge=",
            "--unpack=",
        ]
        .iter()
        .any(|prefix| arg.starts_with(prefix));
        let is_mutating_short_cluster = arg.starts_with('-')
            && !arg.starts_with("--")
            && arg.chars().skip(1).any(|c| matches!(c, 'i' | 'r' | 'P'));
        if is_mutating_exact || is_mutating_prefixed || is_mutating_short_cluster {
            return Err("Mutating dpkg arguments are not permitted.".to_owned());
        }
    }
    Ok(())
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

fn join_reader(
    handle: Option<std::thread::JoinHandle<io::Result<(String, bool)>>>,
) -> (String, bool) {
    handle
        .and_then(|thread| thread.join().ok())
        .and_then(Result::ok)
        .unwrap_or_default()
}

fn reap_child(child: &mut Child) {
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

    let mut child = match Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(child) => child,
        Err(err) => return spawn_error_output(&err, started),
    };

    let stdout_handle = child
        .stdout
        .take()
        .map(|stream| std::thread::spawn(move || read_stream_bounded(stream, max_output_bytes)));
    let stderr_handle = child
        .stderr
        .take()
        .map(|stream| std::thread::spawn(move || read_stream_bounded(stream, max_output_bytes)));

    let wait_result = wait_with_timeout(&mut child, started, timeout);
    let (stdout, stdout_truncated) = join_reader(stdout_handle);
    let (stderr, stderr_truncated) = join_reader(stderr_handle);
    let truncated = stdout_truncated || stderr_truncated;
    let duration_ms = elapsed_millis(started);

    match wait_result {
        WaitOutcome::Exited(status) if status.success() => ProbeOutput {
            status: ProbeStatus::Ok,
            exit_code: status.code(),
            stdout,
            stderr,
            truncated,
            duration_ms,
            tool_version: None,
            reason: None,
        },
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
                reason: Some(format!("Probe exited with status {code_label}.")),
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
            reason: Some("Probe exceeded its timeout budget and was terminated.".to_owned()),
        },
        WaitOutcome::Failed(err) => ProbeOutput {
            status: ProbeStatus::Failed,
            exit_code: None,
            stdout,
            stderr,
            truncated,
            duration_ms,
            tool_version: None,
            reason: Some(format!(
                "Failed while waiting for probe: {}",
                redact_text(&err.to_string()).0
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
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);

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
}
