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
