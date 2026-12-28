//! Fixture-based tests for `SystemFilesCollector` and `build_config_diff_preview`.

use async_trait::async_trait;
use ld_collectors::probe::{NoopProbeRunner, ProbeOutput, ProbeRequest, ProbeRunner, ProbeStatus};
use ld_collectors::system_files::{
    ALLOWLISTED_CONFIG_PATHS, ConfigDiffRequest, MAX_DIFF_LINES, SystemFilesCollector,
    build_config_diff_preview,
};
use ld_collectors::{Collector, CollectorContext};
use ld_domain::{DiagnosticCategory, ErrorCode, Evidence, ScanId, ScanRequest, ScanScope};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-system-files-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) -> PathBuf {
        let full = self.0.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, content).unwrap();
        full
    }

    fn symlink(&self, target: &str, rel: &str) -> PathBuf {
        let full = self.0.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, &full).unwrap();
        full
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct MockLdconfigRunner {
    output: ProbeOutput,
    requests: Arc<Mutex<Vec<ProbeRequest>>>,
}

#[async_trait]
impl ProbeRunner for MockLdconfigRunner {
    async fn run(&self, request: ProbeRequest) -> ProbeOutput {
        self.requests.lock().unwrap().push(request);
        self.output.clone()
    }
}

fn scan_request() -> ScanRequest {
    ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::System],
            device_ids: vec![],
        },
        requested_collectors: vec![],
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
        allow_network_probes: false,
    }
}

fn collector_context() -> CollectorContext {
    CollectorContext {
        scan_id: ScanId::new(),
        timeout_ms: 5_000,
        local_sensitive_collection: false,
        allow_network_probes: false,
    }
}

fn find_evidence<'a>(records: &'a [Evidence], key: &str) -> Option<&'a Evidence> {
    records.iter().find(|ev| ev.key == key)
}

fn write_clean_fixture(root: &TempRoot, machine_id_canary: &str) {
    root.write(
        "etc/fstab",
        "# /etc/fstab\nUUID=11111111-2222-3333-4444-555555555555 / ext4 defaults 0 1\nUUID=AAAA-BBBB /boot/efi vfat umask=0077 0 2\n/swapfile1 none swap sw 0 0\n/swapfile2 none swap sw 0 0\n",
    );
    root.write(
        "etc/hosts",
        "127.0.0.1 localhost\n::1 localhost ip6-localhost ip6-loopback\n",
    );
    root.write("etc/resolv.conf", "nameserver 127.0.0.53\nsearch local\n");
    root.write(
        "etc/nsswitch.conf",
        "passwd: files systemd\ngroup: files systemd\nhosts: files dns\n",
    );
    root.write("etc/ld.so.conf", "include /etc/ld.so.conf.d/*.conf\n");
    root.write("etc/ld.so.conf.d/00.conf", "/usr/local/lib\n");
    root.write("etc/machine-id", &format!("{machine_id_canary}\n"));
}

#[tokio::test]
async fn clean_fixture_reports_zero_issues_and_never_emits_machine_id_canary() {
    let root = TempRoot::new("clean");
    let canary = "deadbeef0123456789abcdef01234567";
    write_clean_fixture(&root, canary);
    // Present binary under fixture root, but NoopProbeRunner prevents spawning.
    root.write("usr/sbin/ldconfig", "");

    let collector =
        SystemFilesCollector::with_probe_runner(&root.0, 64 * 1024, Arc::new(NoopProbeRunner));
    assert_eq!(collector.id(), "system.files");
    assert_eq!(collector.category(), DiagnosticCategory::System);

    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .expect("clean fixture collection must succeed");

    assert_eq!(
        find_evidence(&records, "system.files.issue_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "system.files.broken_symlink_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "system.files.permission_anomaly_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(
            &records,
            "system.files.recursive_permission_changes_allowed"
        )
        .unwrap()
        .value,
        json!(false)
    );
    assert_eq!(
        find_evidence(&records, "probe.ldconfig.status")
            .unwrap()
            .value,
        json!("tool_missing")
    );
    assert!(find_evidence(&records, "system.files.ldconfig_library_count").is_none());

    let checks = find_evidence(&records, "system.files.checks")
        .unwrap()
        .value
        .as_array()
        .expect("checks must be an array");
    for expected in [
        "/etc/fstab",
        "/etc/hosts",
        "/etc/resolv.conf",
        "/etc/nsswitch.conf",
        "/etc/ld.so.conf",
        "/etc/ld.so.conf.d/00.conf",
        "/etc/machine-id",
    ] {
        assert!(
            checks.iter().any(|entry| entry["path"] == expected),
            "missing check entry for {expected}"
        );
    }

    let serialized = serde_json::to_string(&records).expect("evidence must serialize");
    assert!(
        !serialized.contains(canary),
        "machine-id canary leaked into emitted evidence"
    );
}

#[tokio::test]
async fn valid_resolv_conf_symlink_is_not_flagged_world_writable() {
    let root = TempRoot::new("valid-symlink");
    write_clean_fixture(&root, "0123456789abcdef0123456789abcdef");
    fs::remove_file(root.0.join("etc/resolv.conf")).unwrap();
    let target = root.write(
        "run/systemd/resolve/stub-resolv.conf",
        "nameserver 127.0.0.53\n",
    );
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    root.symlink("../run/systemd/resolve/stub-resolv.conf", "etc/resolv.conf");

    let collector =
        SystemFilesCollector::with_probe_runner(&root.0, 64 * 1024, Arc::new(NoopProbeRunner));
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "system.files.broken_symlink_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "system.files.permission_anomaly_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "system.files.issue_count")
            .unwrap()
            .value,
        json!(0)
    );
}

#[tokio::test]
async fn detects_malformed_configs_world_writable_fstab_and_broken_resolv_symlink() {
    let root = TempRoot::new("malformed");
    let fstab = root.write(
        "etc/fstab",
        "UUID= / ext4 defaults 0 1\n/dev/sda1 / ext4 defaults 0 9\nbadline only three\n",
    );
    fs::set_permissions(&fstab, fs::Permissions::from_mode(0o666)).unwrap();

    root.write("etc/hosts", "999.999.999.999 badhost\n10.0.0.2 app.local\n");
    root.symlink("nonexistent/stub-resolv.conf", "etc/resolv.conf");
    root.write("etc/nsswitch.conf", "passwd files\n");
    root.write("etc/ld.so.conf", "include\n");
    root.write("etc/machine-id", "abcdefabcdefabcdefabcdefabcdefab\n");

    let collector =
        SystemFilesCollector::with_probe_runner(&root.0, 64 * 1024, Arc::new(NoopProbeRunner));
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "system.files.broken_symlink_count")
            .unwrap()
            .value,
        json!(1)
    );
    assert_eq!(
        find_evidence(&records, "system.files.permission_anomaly_count")
            .unwrap()
            .value,
        json!(1)
    );
    let issue_count = find_evidence(&records, "system.files.issue_count")
        .unwrap()
        .value
        .as_u64()
        .unwrap();
    // fstab: empty UUID + duplicate / + invalid pass 9 + bad column count + world-writable = 5
    // hosts: invalid IP + missing localhost = 2
    // resolv.conf: broken symlink = 1
    // nsswitch.conf: missing ':' = 1
    // ld.so.conf: empty include = 1
    assert!(
        issue_count >= 10,
        "expected at least 10 detected issues, got {issue_count}"
    );

    let checks = find_evidence(&records, "system.files.checks")
        .unwrap()
        .value
        .as_array()
        .unwrap();
    let fstab_check = checks.iter().find(|c| c["path"] == "/etc/fstab").unwrap();
    assert_eq!(fstab_check["status"], "insecure_permissions");
    assert!(fstab_check["issue_count"].as_u64().unwrap() >= 5);

    let resolv_check = checks
        .iter()
        .find(|c| c["path"] == "/etc/resolv.conf")
        .unwrap();
    assert_eq!(resolv_check["status"], "broken_symlink");

    let hosts_check = checks.iter().find(|c| c["path"] == "/etc/hosts").unwrap();
    assert!(hosts_check["issue_count"].as_u64().unwrap() >= 2);
}

#[tokio::test]
async fn detects_invalid_nameserver_in_resolv_conf() {
    let root = TempRoot::new("bad-resolv");
    write_clean_fixture(&root, "0123456789abcdef0123456789abcdef");
    root.write("etc/resolv.conf", "nameserver not-an-ip\n");

    let collector =
        SystemFilesCollector::with_probe_runner(&root.0, 64 * 1024, Arc::new(NoopProbeRunner));
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    let checks = find_evidence(&records, "system.files.checks")
        .unwrap()
        .value
        .as_array()
        .unwrap();
    let resolv_check = checks
        .iter()
        .find(|c| c["path"] == "/etc/resolv.conf")
        .unwrap();
    // Invalid nameserver line + zero valid nameservers.
    assert!(resolv_check["issue_count"].as_u64().unwrap() >= 2);
}

#[tokio::test]
async fn emits_ldconfig_library_count_when_probe_succeeds() {
    let root = TempRoot::new("ldconfig-ok");
    write_clean_fixture(&root, "0123456789abcdef0123456789abcdef");
    root.write("usr/sbin/ldconfig", "");

    let requests = Arc::new(Mutex::new(Vec::new()));
    let runner = Arc::new(MockLdconfigRunner {
        output: ProbeOutput {
            status: ProbeStatus::Ok,
            exit_code: Some(0),
            stdout: "3 libs found in cache `/etc/ld.so.cache'\n\tlibz.so.1 (libc6,x86-64) => /lib/x86_64-linux-gnu/libz.so.1\n\tlibm.so.6 (libc6,x86-64) => /lib/x86_64-linux-gnu/libm.so.6\n\tlibc.so.6 (libc6,x86-64) => /lib/x86_64-linux-gnu/libc.so.6\n".to_owned(),
            stderr: String::new(),
            truncated: false,
            duration_ms: 4,
            tool_version: Some("ldconfig (Ubuntu GLIBC) 2.39".to_owned()),
            reason: None,
        },
        requests: Arc::clone(&requests),
    });

    let collector = SystemFilesCollector::with_probe_runner(&root.0, 64 * 1024, runner);
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "system.files.ldconfig_library_count")
            .unwrap()
            .value,
        json!(3)
    );
    assert_eq!(
        find_evidence(&records, "probe.ldconfig.status")
            .unwrap()
            .value,
        json!("ok")
    );
    let captured = requests.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].program, "/usr/sbin/ldconfig");
    assert_eq!(captured[0].args, vec!["-p"]);
}

fn base_diff_request() -> ConfigDiffRequest {
    ConfigDiffRequest {
        target_path: "/etc/fstab".to_owned(),
        current_content: "UUID=1111 / ext4 defaults 0 1\n".to_owned(),
        proposed_content: "UUID=1111 / ext4 defaults,noatime 0 1\n".to_owned(),
        host_distro_id: "ubuntu".to_owned(),
        host_version_id: "24.04".to_owned(),
        source_distro_id: "Ubuntu ".to_owned(),
        source_version_id: "24.04".to_owned(),
    }
}

#[test]
fn allowlisted_config_paths_match_contract() {
    assert_eq!(
        ALLOWLISTED_CONFIG_PATHS,
        &[
            "/etc/fstab",
            "/etc/hosts",
            "/etc/resolv.conf",
            "/etc/nsswitch.conf",
            "/etc/ld.so.conf",
        ]
    );
}

#[test]
fn diff_preview_valid_change_sets_hashes_backup_flag_and_unified_diff() {
    let preview = build_config_diff_preview(&base_diff_request()).expect("valid diff must succeed");
    assert_eq!(preview.target_path, "/etc/fstab");
    assert!(preview.has_changes);
    assert!(preview.backup_required);
    assert!(!preview.truncated);
    assert_ne!(preview.current_sha256, preview.proposed_sha256);
    assert_eq!(preview.current_sha256.len(), 64);
    assert_eq!(preview.proposed_sha256.len(), 64);
    assert!(
        preview
            .current_sha256
            .bytes()
            .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
    );
    assert!(preview.unified_diff.contains("--- a/etc/fstab"));
    assert!(preview.unified_diff.contains("+++ b/etc/fstab"));
    assert!(
        preview
            .unified_diff
            .contains("-UUID=1111 / ext4 defaults 0 1")
    );
    assert!(
        preview
            .unified_diff
            .contains("+UUID=1111 / ext4 defaults,noatime 0 1")
    );
}

#[test]
fn diff_preview_identical_content_has_no_changes_but_still_requires_backup() {
    let mut req = base_diff_request();
    req.proposed_content = req.current_content.clone();
    let preview = build_config_diff_preview(&req).unwrap();
    assert!(!preview.has_changes);
    assert!(preview.backup_required);
    assert!(!preview.truncated);
    assert_eq!(preview.current_sha256, preview.proposed_sha256);
    assert!(preview.unified_diff.is_empty());
}

#[test]
fn diff_preview_rejects_cross_distro_and_cross_version_replacements() {
    let mut cross_distro = base_diff_request();
    cross_distro.source_distro_id = "fedora".to_owned();
    let err = build_config_diff_preview(&cross_distro).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsafeOperation);

    let mut cross_version = base_diff_request();
    cross_version.source_version_id = "22.04".to_owned();
    let err = build_config_diff_preview(&cross_version).unwrap_err();
    assert_eq!(err.code, ErrorCode::UnsafeOperation);
}

#[test]
fn diff_preview_rejects_non_allowlisted_relative_traversal_and_trailing_slash_paths() {
    for bad_path in [
        "/etc/shadow",
        "etc/fstab",
        "/etc/../etc/fstab",
        "/etc/./fstab",
        "/etc/fstab/",
        "",
    ] {
        let mut req = base_diff_request();
        req.target_path = bad_path.to_owned();
        let err = build_config_diff_preview(&req).unwrap_err();
        assert!(
            matches!(
                err.code,
                ErrorCode::UnsafeOperation | ErrorCode::InvalidArgument
            ),
            "unexpected error code {:?} for path {bad_path:?}",
            err.code
        );
    }
}

#[test]
fn diff_preview_truncates_oversized_diff_at_max_diff_lines() {
    let current = (0..260)
        .map(|i| format!("old_line_{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let proposed = (0..260)
        .map(|i| format!("new_line_{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut req = base_diff_request();
    req.current_content = current;
    req.proposed_content = proposed;

    let preview = build_config_diff_preview(&req).unwrap();
    assert!(preview.has_changes);
    assert!(preview.truncated);
    assert!(
        preview.unified_diff.lines().count() <= MAX_DIFF_LINES,
        "expected <= {MAX_DIFF_LINES} lines, got {}",
        preview.unified_diff.lines().count()
    );
}

#[test]
fn diff_preview_redacts_secrets_tokens_and_private_keys() {
    let mut req = base_diff_request();
    req.current_content = "password=super_old_secret\ntoken=old_tok_value\n-----BEGIN PRIVATE KEY-----\nMIIEoldkeydata\n-----END PRIVATE KEY-----\n".to_owned();
    req.proposed_content = "password=super_new_secret\nAuthorization: Bearer eyJhbGciOiJIUzI1NiJ9.payload.sig\n-----BEGIN PRIVATE KEY-----\nMIIEnewkeydata\n-----END PRIVATE KEY-----\n".to_owned();

    let preview = build_config_diff_preview(&req).unwrap();
    assert!(preview.has_changes);
    for secret in [
        "super_old_secret",
        "super_new_secret",
        "old_tok_value",
        "eyJhbGciOiJIUzI1NiJ9.payload.sig",
        "MIIEoldkeydata",
        "MIIEnewkeydata",
    ] {
        assert!(
            !preview.unified_diff.contains(secret),
            "secret leaked in diff preview: {secret}"
        );
    }
    assert!(preview.unified_diff.contains("[REDACTED]"));
}
