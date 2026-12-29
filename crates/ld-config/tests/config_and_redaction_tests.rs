//! Tests for safe offline-first TOML configuration and redaction primitives.

use ld_config::{AppConfig, redact_text};
use ld_domain::ErrorCode;

#[test]
fn default_config_is_offline_first_and_privacy_safe() {
    let cfg = AppConfig::default();
    assert!(!cfg.remote_knowledge_enabled);
    assert!(!cfg.remote_ai_enabled);
    assert!(!cfg.telemetry_enabled);
    assert!(cfg.strict_redaction);
    assert_eq!(cfg.raw_evidence_retention_days, 30);
    assert!(cfg.audit_retention_days >= 180);
}

#[test]
fn parses_valid_toml_and_rejects_unsafe_audit_retention() {
    let parsed =
        AppConfig::from_toml("scan_timeout_ms = 15000\naudit_retention_days = 365\n").unwrap();
    assert_eq!(parsed.scan_timeout_ms, 15_000);
    assert_eq!(parsed.audit_retention_days, 365);
    assert!(!parsed.telemetry_enabled);

    let err = AppConfig::from_toml("audit_retention_days = 7\n").unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    let bad_timeout = AppConfig::from_toml("scan_timeout_ms = 0\n").unwrap_err();
    assert_eq!(bad_timeout.code, ErrorCode::InvalidArgument);
}

#[test]
fn redacts_home_paths_ips_macs_and_secrets() {
    let sample = "user file /home/alice/secret.conf ip=192.168.1.42 mac=aa:bb:cc:dd:ee:ff \
                  Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig api_key=sk_test_123456";
    let (redacted, counts) = redact_text(sample);

    assert!(!redacted.contains("alice"));
    assert!(!redacted.contains("192.168.1.42"));
    assert!(!redacted.contains("aa:bb:cc:dd:ee:ff"));
    assert!(!redacted.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(!redacted.contains("sk_test_123456"));
    assert!(counts.home_paths >= 1);
    assert!(counts.ip_addresses >= 1);
    assert!(counts.mac_addresses >= 1);
    assert!(counts.secrets >= 2);
}

#[test]
fn redacts_extended_secrets_root_paths_hyphen_macs_and_compressed_ipv6() {
    let sample = r#"key=/root/.ssh/id_rsa ipv6=fe80::1 loopback=::1 full=2001:db8:85a3::8a2e:370:7334 mapped=::ffff:192.0.2.1 mac=AA-BB-CC-DD-EE-FF authorization_token=tok_xyz_999 {"client_secret": "shh_val"} password="my secret phrase" Authorization: Basic dXNlcjpwYXNz"#;
    let (redacted, counts) = redact_text(sample);

    for leaked in [
        "/root/.ssh",
        "fe80::1",
        "2001:db8",
        "8a2e:370:7334",
        "192.0.2.1",
        "AA-BB-CC-DD-EE-FF",
        "tok_xyz_999",
        "shh_val",
        "my secret phrase",
        "dXNlcjpwYXNz",
    ] {
        assert!(
            !redacted.contains(leaked),
            "leaked '{leaked}' in: {redacted}"
        );
    }
    assert!(counts.home_paths >= 1);
    assert!(counts.ip_addresses >= 4);
    assert!(counts.mac_addresses >= 1);
    assert!(counts.secrets >= 4);
}

#[test]
fn redacts_valid_ipv4_addresses_even_after_version_label() {
    let aplay = "aplay: version 1.2.15.2 by Jaroslav Kysela <perex@perex.cz>";
    let (redacted, counts) = redact_text(aplay);
    assert_eq!(
        redacted,
        "aplay: version [IP] by Jaroslav Kysela <perex@perex.cz>"
    );
    assert_eq!(counts.ip_addresses, 1);

    let non_ipv4_version = "tool version 1.2.300.4 ready";
    let (redacted, counts) = redact_text(non_ipv4_version);
    assert_eq!(redacted, non_ipv4_version);
    assert_eq!(counts.ip_addresses, 0);

    let mixed = "Tool Version 10.2.3.4 connected to 192.168.1.42 and version 1.2.15.2 ip=10.0.0.1";
    let (redacted, counts) = redact_text(mixed);
    assert_eq!(
        redacted,
        "Tool Version [IP] connected to [IP] and version [IP] ip=[IP]"
    );
    assert_eq!(counts.ip_addresses, 4);

    let ip_with_same_octets = "ip=1.2.15.2 dns 1.1.1.1 myversion 1.2.15.2";
    let (redacted, counts) = redact_text(ip_with_same_octets);
    assert_eq!(redacted, "ip=[IP] dns [IP] myversion [IP]");
    assert_eq!(counts.ip_addresses, 3);

    let multiline = "header: version\n192.168.1.42 failed login\r\nversion \r\n10.0.0.5 timeout";
    let (redacted, counts) = redact_text(multiline);
    assert_eq!(
        redacted,
        "header: version\n[IP] failed login\r\nversion \r\n[IP] timeout"
    );
    assert_eq!(counts.ip_addresses, 2);

    let tab_version = "aplay: version\t1.2.300.4";
    let (redacted, counts) = redact_text(tab_version);
    assert_eq!(redacted, tab_version);
    assert_eq!(counts.ip_addresses, 0);
}

#[test]
fn redacts_trailing_punct_ipv6_extended_auth_schemes_and_version_ipv4() {
    let sample = concat!(
        "peer fe80::1. ",
        "host=2001:db8::1: ",
        "Authorization: Token tok_secret_12345 ",
        "Authorization: Digest username=\"alice\", realm=\"app\", response=\"deadbeef1234\"\n",
        "connected version 192.168.1.42",
    );
    let (redacted, counts) = redact_text(sample);

    for leaked in [
        "fe80::1",
        "2001:db8::1",
        "tok_secret_12345",
        "deadbeef1234",
        "192.168.1.42",
    ] {
        assert!(
            !redacted.contains(leaked),
            "leaked '{leaked}' in: {redacted}"
        );
    }
    assert!(redacted.contains("[IP]."));
    assert!(counts.ip_addresses >= 3);
    assert!(counts.secrets >= 2);
}
