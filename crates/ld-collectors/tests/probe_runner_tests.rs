//! Contract and safety tests for the read-only `ProbeRunner` allowlist and helpers.

use ld_collectors::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeOutput, ProbeRequest, ProbeRunner,
    ProbeStatus, READ_ONLY_ALLOWED_BINARIES, SystemProbeRunner, emit_probe_evidence,
    read_stream_bounded, resolve_allowlisted_binary, validate_probe_request,
};
use ld_domain::{EvidenceSource, RedactionLevel, ScanId, UnixMillis};
use std::fs;
use std::io::Cursor;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-probe-test-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn touch(&self, rel: &str) {
        let full = self.0.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, "").unwrap();
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn make_request(program: &'static str, args: &[&str]) -> ProbeRequest {
    ProbeRequest {
        program,
        args: args.iter().map(|s| (*s).to_owned()).collect(),
        timeout: Duration::from_secs(2),
        max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
        capture_version_args: None,
    }
}

#[test]
fn rejects_non_allowlisted_binaries() {
    let forbidden = [
        "/bin/sh",
        "/usr/bin/dnf",
        "/usr/bin/pacman",
        "/usr/bin/sudo",
        "ls",
    ];
    for program in forbidden {
        assert!(
            !READ_ONLY_ALLOWED_BINARIES.contains(&program),
            "{program} must not be allowlisted"
        );
        let err = validate_probe_request(&make_request(program, &[])).unwrap_err();
        assert!(err.contains("allowlist"), "unexpected error: {err}");
    }
}

#[tokio::test]
async fn system_probe_runner_rejects_disallowed_binary_without_spawning() {
    let runner = SystemProbeRunner;
    let out = runner
        .run(make_request("/bin/sh", &["-c", "echo hi"]))
        .await;
    assert_eq!(out.status, ProbeStatus::Unsupported);
    assert_eq!(
        out.reason.as_deref(),
        Some("Binary is not in the read-only probe allowlist.")
    );
    assert!(out.stdout.is_empty());
}

#[test]
fn rejects_nul_and_control_characters_in_args() {
    let nul_req = make_request("/usr/bin/lsblk", &["-J\0evil"]);
    assert!(validate_probe_request(&nul_req).is_err());

    let newline_req = make_request("/usr/bin/lsblk", &["-J\n--raw"]);
    assert!(validate_probe_request(&newline_req).is_err());

    let carriage_return_req = make_request("/usr/bin/lsblk", &["-J\r"]);
    assert!(validate_probe_request(&carriage_return_req).is_err());

    let ver_req = ProbeRequest {
        capture_version_args: Some(&["--version\n"]),
        ..make_request("/usr/bin/lsblk", &["-J"])
    };
    assert!(validate_probe_request(&ver_req).is_err());
}

#[test]
fn enforces_apt_get_simulate_and_override_guards() {
    assert!(
        validate_probe_request(&make_request("/usr/bin/apt-get", &["install", "vim"])).is_err()
    );
    assert!(
        validate_probe_request(&make_request(
            "/usr/bin/apt-get",
            &["-s", "-o", "APT::Get::Simulate=false", "install", "vim"]
        ))
        .is_err()
    );
    assert!(
        validate_probe_request(&make_request(
            "/usr/bin/apt-get",
            &["-s", "-qoAPT::Get::Simulate=false", "install", "vim"]
        ))
        .is_err()
    );
    assert!(
        validate_probe_request(&make_request(
            "/usr/bin/apt-get",
            &["-s", "-c", "/tmp/override.conf", "check"]
        ))
        .is_err()
    );
    assert!(
        validate_probe_request(&make_request(
            "/usr/bin/apt-get",
            &["-s", "--config-file=/tmp/override.conf", "check"]
        ))
        .is_err()
    );
    assert!(
        validate_probe_request(&make_request(
            "/usr/bin/apt-get",
            &["-s", "-qc/tmp/override.conf", "check"]
        ))
        .is_err()
    );
    assert!(
        validate_probe_request(&make_request("/usr/bin/apt-get", &["install", "--", "-s"]))
            .is_err()
    );
    for neg_flag in [
        "--no-simulate",
        "--simulate=false",
        "--dry-run=false",
        "--no-dry-run",
        "--just-print=false",
        "--no-just-print",
        "--recon=false",
        "--no-recon",
        "--no-act=false",
        "--no-no-act",
    ] {
        assert!(
            validate_probe_request(&make_request(
                "/usr/bin/apt-get",
                &["-s", neg_flag, "check"]
            ))
            .is_err(),
            "{neg_flag} must be rejected"
        );
    }
    assert!(validate_probe_request(&make_request("/usr/bin/apt-get", &["-s", "update"])).is_err());
    assert!(
        validate_probe_request(&make_request("/usr/bin/apt-get", &["-s", "--", "update"])).is_err()
    );
    assert!(validate_probe_request(&make_request("/usr/bin/apt-get", &["-s", "check"])).is_ok());
    assert!(
        validate_probe_request(&make_request("/usr/bin/apt-get", &["--simulate", "check"])).is_ok()
    );
    assert!(
        validate_probe_request(&ProbeRequest {
            capture_version_args: Some(&["install", "vim"]),
            ..make_request("/usr/bin/apt-get", &["-s", "check"])
        })
        .is_err()
    );
    assert!(
        validate_probe_request(&ProbeRequest {
            capture_version_args: Some(&["--version"]),
            ..make_request("/usr/bin/apt-get", &["-s", "check"])
        })
        .is_ok()
    );
}

#[test]
fn enforces_dpkg_read_only_allowlist_and_terminator_guards() {
    assert!(
        validate_probe_request(&make_request("/usr/bin/dpkg", &["--configure", "-a"])).is_err()
    );
    assert!(validate_probe_request(&make_request("/usr/bin/dpkg", &["--audit", "-i"])).is_err());
    assert!(validate_probe_request(&make_request("/usr/bin/dpkg", &["-l", "--remove"])).is_err());
    assert!(validate_probe_request(&make_request("/usr/bin/dpkg", &["-is", "bash"])).is_err());
    for bad_dpkg in [
        &["--clear-selections", "--", "--audit"][..],
        &["--clear-avail", "--", "--audit"][..],
        &["--forget-old-unavail", "--", "--audit"][..],
        &["--set-selections", "--audit"][..],
        &["--merge-avail", "--audit"][..],
        &["--update-avail", "--audit"][..],
        &["--triggers-only", "--audit"][..],
        &["--", "--audit"][..],
    ] {
        assert!(
            validate_probe_request(&make_request("/usr/bin/dpkg", bad_dpkg)).is_err(),
            "{bad_dpkg:?} must be rejected"
        );
    }
    assert!(validate_probe_request(&make_request("/usr/bin/dpkg", &["--audit"])).is_ok());
    assert!(validate_probe_request(&make_request("/usr/bin/dpkg", &["-l"])).is_ok());
    assert!(validate_probe_request(&make_request("/usr/bin/dpkg", &["--list"])).is_ok());
    assert!(validate_probe_request(&make_request("/usr/bin/dpkg", &["-s", "bash"])).is_ok());
    assert!(validate_probe_request(&make_request("/usr/bin/dpkg", &["--status", "bash"])).is_ok());
}

#[tokio::test]
async fn noop_probe_runner_returns_tool_missing_without_spawning() {
    let runner = NoopProbeRunner;
    let out = runner.run(make_request("/usr/bin/lsblk", &["-J"])).await;
    assert_eq!(out.status, ProbeStatus::ToolMissing);
    assert_eq!(
        out.reason.as_deref(),
        Some("Probe execution is disabled for fixture roots.")
    );
    assert!(out.stdout.is_empty());
    assert!(out.stderr.is_empty());
    assert_eq!(out.duration_ms, 0);
}

#[test]
fn resolve_allowlisted_binary_selects_first_present_under_root() {
    let root = TempRoot::new("resolve");
    let candidates = ["/usr/sbin/smartctl", "/usr/bin/smartctl"];
    assert_eq!(resolve_allowlisted_binary(&root.0, &candidates), None);

    root.touch("usr/bin/smartctl");
    assert_eq!(
        resolve_allowlisted_binary(&root.0, &candidates),
        Some("/usr/bin/smartctl")
    );

    root.touch("usr/sbin/smartctl");
    assert_eq!(
        resolve_allowlisted_binary(&root.0, &candidates),
        Some("/usr/sbin/smartctl")
    );

    // Non-allowlisted candidates must never be returned even if present beneath root.
    root.touch("bin/sh");
    assert_eq!(resolve_allowlisted_binary(&root.0, &["/bin/sh"]), None);
}

#[test]
fn emit_probe_evidence_uses_command_source_and_redacts_fields() {
    let scan_id = ScanId::new();
    let observed_at = UnixMillis(1_766_877_600_000);
    let output = ProbeOutput {
        status: ProbeStatus::NonZeroExit,
        exit_code: Some(2),
        stdout: String::new(),
        stderr: String::new(),
        truncated: true,
        duration_ms: 42,
        tool_version: Some("tool 1.2 /home/alice".to_owned()),
        reason: Some("failed token=secret123 from 192.0.2.10".to_owned()),
    };

    let mut out = Vec::new();
    emit_probe_evidence(
        &mut out,
        scan_id,
        "system.storage",
        "lsblk",
        &output,
        observed_at,
    );

    assert!(out.iter().all(|e| e.source == EvidenceSource::Command
        && e.redaction == RedactionLevel::Public
        && e.collector_id == "system.storage"
        && e.scan_id == scan_id));

    let find = |k: &str| &out.iter().find(|e| e.key == k).unwrap().value;
    assert_eq!(find("probe.lsblk.status"), "non_zero_exit");
    assert_eq!(find("probe.lsblk.exit_code"), 2);
    assert_eq!(find("probe.lsblk.duration_ms"), 42);
    assert_eq!(find("probe.lsblk.truncated"), true);

    let version = find("probe.lsblk.tool_version").as_str().unwrap();
    assert!(!version.contains("/home/alice"));
    assert!(version.contains("[HOME_PATH]"));

    let reason = find("probe.lsblk.reason").as_str().unwrap();
    assert!(!reason.contains("secret123"));
    assert!(!reason.contains("192.0.2.10"));
    assert!(reason.contains("[REDACTED]"));
    assert!(reason.contains("[IP]"));
}

#[test]
fn read_stream_bounded_truncates_and_redacts() {
    let input = "path=/home/alice token=supersecret ip=192.0.2.55 trailing-data-exceeding-limit";
    let (redacted, truncated) = read_stream_bounded(Cursor::new(input.as_bytes()), 48).unwrap();
    assert!(truncated);
    assert!(!redacted.contains("/home/alice"));
    assert!(!redacted.contains("supersecret"));
    assert!(!redacted.contains("192.0.2.55"));
    assert!(!redacted.contains("trailing-data"));
    assert!(redacted.contains("[HOME_PATH]"));
    assert!(redacted.contains("[REDACTED]"));
    assert!(redacted.contains("[IP]"));

    let short = "clean output";
    let (out, short_truncated) = read_stream_bounded(Cursor::new(short.as_bytes()), 64).unwrap();
    assert!(!short_truncated);
    assert_eq!(out, short);
}

#[test]
fn read_only_allowed_binaries_contains_exact_expected_set() {
    assert_eq!(
        READ_ONLY_ALLOWED_BINARIES,
        &[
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
        ]
    );
}
