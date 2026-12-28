//! Read-only allowlist and argument guard tests for Phase 4 boot, driver, and linker probes.

use ld_collectors::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, ProbeRequest, ProbeRunner, ProbeStatus,
    READ_ONLY_ALLOWED_BINARIES, SystemProbeRunner, validate_probe_request,
};
use std::time::Duration;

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
fn phase4_binaries_are_in_read_only_allowlist() {
    for binary in [
        "/usr/sbin/dkms",
        "/usr/bin/dkms",
        "/usr/bin/bootctl",
        "/usr/bin/efibootmgr",
        "/usr/bin/mokutil",
        "/usr/sbin/ldconfig",
        "/usr/bin/ldconfig",
    ] {
        assert!(
            READ_ONLY_ALLOWED_BINARIES.contains(&binary),
            "{binary} must be present in READ_ONLY_ALLOWED_BINARIES"
        );
    }
}

#[test]
fn allows_expected_read_only_phase4_probe_invocations() {
    let valid_cases: &[(&'static str, &[&str])] = &[
        ("/usr/sbin/dkms", &["status"]),
        ("/usr/bin/dkms", &["status"]),
        ("/usr/bin/bootctl", &["status", "--no-pager"]),
        ("/usr/bin/bootctl", &["list", "--no-pager"]),
        ("/usr/bin/efibootmgr", &[]),
        ("/usr/bin/efibootmgr", &["-v"]),
        ("/usr/bin/mokutil", &["--sb-state"]),
        ("/usr/sbin/ldconfig", &["-p"]),
        ("/usr/bin/ldconfig", &["-p"]),
    ];

    for (program, args) in valid_cases {
        let req = make_request(program, args);
        assert!(
            validate_probe_request(&req).is_ok(),
            "expected {program} {args:?} to be allowed"
        );

        let with_version = ProbeRequest {
            capture_version_args: Some(&["--version"]),
            ..req
        };
        assert!(
            validate_probe_request(&with_version).is_ok(),
            "expected {program} {args:?} with --version capture to be allowed"
        );
    }
}

#[test]
fn rejects_mutating_and_disallowed_phase4_probe_arguments() {
    let invalid_cases: &[(&'static str, &[&str])] = &[
        ("/usr/sbin/dkms", &["install", "nvidia/1.0"]),
        ("/usr/sbin/dkms", &["remove", "x"]),
        ("/usr/sbin/dkms", &[]),
        ("/usr/sbin/dkms", &["status", "--all"]),
        ("/usr/bin/dkms", &["install", "nvidia/1.0"]),
        ("/usr/bin/dkms", &["remove", "x"]),
        ("/usr/bin/dkms", &[]),
        ("/usr/bin/dkms", &["status", "--all"]),
        ("/usr/bin/bootctl", &["install"]),
        ("/usr/bin/bootctl", &["update"]),
        ("/usr/bin/bootctl", &["set-default", "x"]),
        ("/usr/bin/bootctl", &["status"]),
        ("/usr/bin/bootctl", &["list"]),
        ("/usr/bin/efibootmgr", &["-c"]),
        ("/usr/bin/efibootmgr", &["-B", "-b", "0001"]),
        ("/usr/bin/efibootmgr", &["-o", "0001"]),
        ("/usr/bin/efibootmgr", &["-n", "0001"]),
        ("/usr/bin/efibootmgr", &["-v", "-c"]),
        ("/usr/bin/mokutil", &["--import", "key.der"]),
        ("/usr/bin/mokutil", &["--disable-validation"]),
        ("/usr/bin/mokutil", &[]),
        ("/usr/sbin/ldconfig", &[]),
        ("/usr/sbin/ldconfig", &["-f", "/tmp/x"]),
        ("/usr/sbin/ldconfig", &["/tmp"]),
        ("/usr/bin/ldconfig", &[]),
        ("/usr/bin/ldconfig", &["-f", "/tmp/x"]),
        ("/usr/bin/ldconfig", &["/tmp"]),
    ];

    for (program, args) in invalid_cases {
        let req = make_request(program, args);
        assert!(
            validate_probe_request(&req).is_err(),
            "expected {program} {args:?} to be rejected"
        );
    }
}

#[test]
fn rejects_mutating_capture_version_args_for_phase4_binaries() {
    let cases: &[(&'static str, &[&str], &'static [&'static str])] = &[
        ("/usr/sbin/dkms", &["status"], &["install", "nvidia/1.0"]),
        ("/usr/bin/dkms", &["status"], &["install", "nvidia/1.0"]),
        ("/usr/bin/bootctl", &["status", "--no-pager"], &["install"]),
        ("/usr/bin/efibootmgr", &[], &["-c"]),
        (
            "/usr/bin/mokutil",
            &["--sb-state"],
            &["--import", "key.der"],
        ),
        ("/usr/sbin/ldconfig", &["-p"], &["-f", "/tmp/x"]),
        ("/usr/bin/ldconfig", &["-p"], &["/tmp"]),
    ];

    for (program, args, bad_version_args) in cases {
        let req = ProbeRequest {
            capture_version_args: Some(bad_version_args),
            ..make_request(program, args)
        };
        assert!(
            validate_probe_request(&req).is_err(),
            "expected {program} with capture_version_args={bad_version_args:?} to be rejected"
        );
    }
}

#[tokio::test]
async fn system_probe_runner_returns_unsupported_for_mutating_phase4_flags() {
    let runner = SystemProbeRunner;
    let out = runner
        .run(make_request("/usr/bin/dkms", &["install", "nvidia/1.0"]))
        .await;
    assert_eq!(out.status, ProbeStatus::Unsupported);
    assert!(out.stdout.is_empty());
}
