//! Fixture-based tests for `SystemFilesCollector` and `build_config_diff_preview`.

use async_trait::async_trait;
use ld_collectors::probe::{NoopProbeRunner, ProbeOutput, ProbeRequest, ProbeRunner, ProbeStatus};
use ld_collectors::system_files::{
    ALLOWLISTED_CONFIG_PATHS, ConfigDiffRequest, MAX_DIFF_LINES, SystemFilesCollector,
    build_config_diff_preview,
};
use ld_collectors::{
    Collector, CollectorContext, validate_fstab, validate_hosts, validate_ld_so_conf,
    validate_nsswitch, validate_resolved_conf,
};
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
        let conf_d = self.0.join("etc/ld.so.conf.d");
        if let Ok(meta) = fs::symlink_metadata(&conf_d)
            && meta.is_dir()
        {
            let _ = fs::set_permissions(&conf_d, fs::Permissions::from_mode(0o755));
        }
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn is_running_as_root() -> bool {
    let Ok(status) = fs::read_to_string("/proc/self/status") else {
        return false;
    };
    status
        .lines()
        .find_map(|line| line.strip_prefix("Uid:"))
        .and_then(|rest| rest.split_whitespace().nth(1))
        .is_some_and(|euid| euid == "0")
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

#[tokio::test]
async fn omits_ldconfig_library_count_when_probe_output_is_truncated() {
    let root = TempRoot::new("ldconfig-truncated");
    write_clean_fixture(&root, "0123456789abcdef0123456789abcdef");
    root.write("usr/sbin/ldconfig", "");

    let requests = Arc::new(Mutex::new(Vec::new()));
    let runner = Arc::new(MockLdconfigRunner {
        output: ProbeOutput {
            status: ProbeStatus::Ok,
            exit_code: Some(0),
            stdout: "\tlibz.so.1 (libc6,x86-64) => /lib/x86_64-linux-gnu/libz.so.1\n".to_owned(),
            stderr: String::new(),
            truncated: true,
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
        find_evidence(&records, "probe.ldconfig.status")
            .unwrap()
            .value,
        json!("ok")
    );
    assert_eq!(
        find_evidence(&records, "probe.ldconfig.truncated")
            .unwrap()
            .value,
        json!(true)
    );
    assert!(
        find_evidence(&records, "system.files.ldconfig_library_count").is_none(),
        "must not emit undercounted ldconfig library total on truncated output"
    );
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
            "/etc/systemd/resolved.conf",
        ]
    );
}

#[test]
fn public_validators_are_reexported_and_validate_resolved_conf_enforces_contract() {
    assert!(validate_fstab("UUID=1111 / ext4 defaults 0 1\n").is_empty());
    assert!(validate_hosts("127.0.0.1 localhost\n").is_empty());
    assert!(validate_nsswitch("hosts: files dns\n").is_empty());
    assert!(validate_ld_so_conf("/usr/local/lib\n").is_empty());

    let valid = "[Resolve]\nDNS=1.1.1.1\n# comment\n; semicolon comment\nFallbackDNS=\n";
    assert!(validate_resolved_conf(valid).is_empty());

    let nul_issues = validate_resolved_conf("[Resolve]\nDNS=1.1.1.1\0\n");
    assert!(!nul_issues.is_empty());

    let ctrl_issues = validate_resolved_conf("[Resolve]\nDNS=SecretValueCtrl\x07\n");
    assert!(!ctrl_issues.is_empty());
    assert!(
        ctrl_issues
            .iter()
            .all(|msg| !msg.contains("SecretValueCtrl"))
    );

    let garbage_issues = validate_resolved_conf("[Resolve]\ngarbage_SecretLine_no_equals\n");
    assert_eq!(garbage_issues.len(), 1);
    assert!(garbage_issues[0].contains("Line 2"));
    assert!(!garbage_issues[0].contains("garbage_SecretLine_no_equals"));

    let bad_key_issues = validate_resolved_conf("[Resolve]\nbad key=SecretValueKey\n");
    assert_eq!(bad_key_issues.len(), 1);
    assert!(bad_key_issues[0].contains("Line 2"));
    assert!(!bad_key_issues[0].contains("SecretValueKey"));

    let empty_section_issues = validate_resolved_conf("[]\n");
    assert_eq!(empty_section_issues.len(), 1);
    assert!(empty_section_issues[0].contains("Line 1"));

    let unclosed_section_issues = validate_resolved_conf("[Resolve\n");
    assert_eq!(unclosed_section_issues.len(), 1);
    assert!(unclosed_section_issues[0].contains("Line 1"));
}

#[test]
fn diff_preview_accepts_systemd_resolved_conf() {
    let mut req = base_diff_request();
    req.target_path = "/etc/systemd/resolved.conf".to_owned();
    req.current_content = "[Resolve]\nDNS=8.8.8.8\n".to_owned();
    req.proposed_content = "[Resolve]\nDNS=1.1.1.1\n".to_owned();

    let preview =
        build_config_diff_preview(&req).expect("resolved.conf should be allowlisted for diff");
    assert_eq!(preview.target_path, "/etc/systemd/resolved.conf");
    assert!(preview.has_changes);
    assert!(
        preview
            .unified_diff
            .contains("--- a/etc/systemd/resolved.conf")
    );
    assert!(
        preview
            .unified_diff
            .contains("+++ b/etc/systemd/resolved.conf")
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

#[tokio::test]
async fn reports_unreadable_and_permission_denied_ld_so_conf_d() {
    // Missing directory stays silent (NotFound).
    let missing_root = TempRoot::new("ld-conf-d-missing");
    write_clean_fixture(&missing_root, "0123456789abcdef0123456789abcdef");
    fs::remove_dir_all(missing_root.0.join("etc/ld.so.conf.d")).unwrap();
    let records = SystemFilesCollector::with_probe_runner(
        &missing_root.0,
        64 * 1024,
        Arc::new(NoopProbeRunner),
    )
    .collect(&scan_request(), &collector_context())
    .await
    .unwrap();
    assert_eq!(
        find_evidence(&records, "system.files.issue_count")
            .unwrap()
            .value,
        json!(0)
    );
    let checks = find_evidence(&records, "system.files.checks")
        .unwrap()
        .value
        .as_array()
        .unwrap();
    assert!(!checks.iter().any(|c| c["path"] == "/etc/ld.so.conf.d"));

    // Non-directory path triggers DirEntries::Failed -> "unreadable".
    let failed_root = TempRoot::new("ld-conf-d-failed");
    write_clean_fixture(&failed_root, "0123456789abcdef0123456789abcdef");
    fs::remove_dir_all(failed_root.0.join("etc/ld.so.conf.d")).unwrap();
    failed_root.write("etc/ld.so.conf.d", "not a directory\n");
    let records = SystemFilesCollector::with_probe_runner(
        &failed_root.0,
        64 * 1024,
        Arc::new(NoopProbeRunner),
    )
    .collect(&scan_request(), &collector_context())
    .await
    .unwrap();
    assert_eq!(
        find_evidence(&records, "system.files.issue_count")
            .unwrap()
            .value,
        json!(1)
    );
    let checks = find_evidence(&records, "system.files.checks")
        .unwrap()
        .value
        .as_array()
        .unwrap();
    let dir_check = checks
        .iter()
        .find(|c| c["path"] == "/etc/ld.so.conf.d")
        .expect("missing unreadable /etc/ld.so.conf.d check");
    assert_eq!(dir_check["status"], "unreadable");
    assert_eq!(dir_check["issue_count"], 1);

    // Unreadable directory (mode 0o000) triggers DirEntries::PermissionDenied.
    if !is_running_as_root() {
        let denied_root = TempRoot::new("ld-conf-d-denied");
        write_clean_fixture(&denied_root, "0123456789abcdef0123456789abcdef");
        let conf_d = denied_root.0.join("etc/ld.so.conf.d");
        fs::set_permissions(&conf_d, fs::Permissions::from_mode(0o000)).unwrap();
        let records = SystemFilesCollector::with_probe_runner(
            &denied_root.0,
            64 * 1024,
            Arc::new(NoopProbeRunner),
        )
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();
        fs::set_permissions(&conf_d, fs::Permissions::from_mode(0o755)).unwrap();

        assert_eq!(
            find_evidence(&records, "system.files.issue_count")
                .unwrap()
                .value,
            json!(1)
        );
        let checks = find_evidence(&records, "system.files.checks")
            .unwrap()
            .value
            .as_array()
            .unwrap();
        let dir_check = checks
            .iter()
            .find(|c| c["path"] == "/etc/ld.so.conf.d")
            .expect("missing permission_denied /etc/ld.so.conf.d check");
        assert_eq!(dir_check["status"], "permission_denied");
        assert_eq!(dir_check["issue_count"], 1);
    }
}

#[tokio::test]
async fn rejects_malformed_resolv_conf_ipv6_zones_and_accepts_valid_zone() {
    let bad_root = TempRoot::new("bad-resolv-zone");
    write_clean_fixture(&bad_root, "0123456789abcdef0123456789abcdef");
    bad_root.write(
        "etc/resolv.conf",
        "nameserver fe80::1%\nnameserver 127.0.0.1%eth0\nnameserver fe80::1%a%b\n",
    );
    let bad_records =
        SystemFilesCollector::with_probe_runner(&bad_root.0, 64 * 1024, Arc::new(NoopProbeRunner))
            .collect(&scan_request(), &collector_context())
            .await
            .unwrap();
    let bad_checks = find_evidence(&bad_records, "system.files.checks")
        .unwrap()
        .value
        .as_array()
        .unwrap();
    let bad_resolv = bad_checks
        .iter()
        .find(|c| c["path"] == "/etc/resolv.conf")
        .unwrap();
    assert_eq!(bad_resolv["status"], "issues");
    // 3 invalid nameserver entries + 0 valid nameservers.
    assert_eq!(bad_resolv["issue_count"], 4);

    let ok_root = TempRoot::new("ok-resolv-zone");
    write_clean_fixture(&ok_root, "0123456789abcdef0123456789abcdef");
    ok_root.write("etc/resolv.conf", "nameserver fe80::1%eth0\n");
    let ok_records =
        SystemFilesCollector::with_probe_runner(&ok_root.0, 64 * 1024, Arc::new(NoopProbeRunner))
            .collect(&scan_request(), &collector_context())
            .await
            .unwrap();
    let ok_checks = find_evidence(&ok_records, "system.files.checks")
        .unwrap()
        .value
        .as_array()
        .unwrap();
    let ok_resolv = ok_checks
        .iter()
        .find(|c| c["path"] == "/etc/resolv.conf")
        .unwrap();
    assert_eq!(ok_resolv["status"], "ok");
    assert_eq!(ok_resolv["issue_count"], 0);
}

#[test]
fn diff_preview_handles_asymmetric_empty_side_large_diffs_without_unbounded_lcs() {
    let many_new = (0..250)
        .map(|i| format!("new_line_{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    let mut add_req = base_diff_request();
    add_req.current_content = String::new();
    add_req.proposed_content = many_new.clone();
    let add_preview = build_config_diff_preview(&add_req).unwrap();
    assert!(add_preview.has_changes);
    assert!(add_preview.truncated);
    assert_eq!(add_preview.unified_diff.lines().count(), MAX_DIFF_LINES);
    assert!(add_preview.unified_diff.contains("+new_line_0"));
    assert!(
        add_preview
            .unified_diff
            .lines()
            .skip(3)
            .all(|line| line.starts_with('+'))
    );

    let mut del_req = base_diff_request();
    del_req.current_content = many_new;
    del_req.proposed_content = String::new();
    let del_preview = build_config_diff_preview(&del_req).unwrap();
    assert!(del_preview.has_changes);
    assert!(del_preview.truncated);
    assert_eq!(del_preview.unified_diff.lines().count(), MAX_DIFF_LINES);
    assert!(del_preview.unified_diff.contains("-new_line_0"));
    assert!(
        del_preview
            .unified_diff
            .lines()
            .skip(3)
            .all(|line| line.starts_with('-'))
    );
}

#[test]
fn validate_ld_so_conf_rejects_parent_traversal_in_path_and_include() {
    assert!(validate_ld_so_conf("include /etc/ld.so.conf.d/foo..bar.conf\n").is_empty());
    assert!(validate_ld_so_conf("include /etc/ld.so.conf.d/*.conf\n").is_empty());

    let path_issues = validate_ld_so_conf("/usr/../lib\n");
    assert_eq!(path_issues.len(), 1);
    assert!(path_issues[0].contains(".."));

    let include_issues = validate_ld_so_conf("include /etc/ld.so.conf.d/../*.conf\n");
    assert_eq!(include_issues.len(), 1);
    assert!(include_issues[0].contains(".."));

    let spaced_include_issues = validate_ld_so_conf("include /etc/ld.so.conf.d/*.conf ..\n");
    assert_eq!(spaced_include_issues.len(), 1);
    assert!(spaced_include_issues[0].contains(".."));
}

#[test]
fn validate_ld_so_conf_rejects_untrusted_and_world_writable_paths() {
    for valid in [
        "/lib\n",
        "/lib64\n",
        "/usr/lib\n",
        "/usr/lib64\n",
        "/usr/local/lib\n",
        "/usr/local/lib64\n",
        "/usr/lib/x86_64-linux-gnu\n",
        "include /etc/ld.so.conf.d/*.conf\n",
        "include /usr/lib/ld.so.conf.d/*.conf\n",
    ] {
        assert!(
            validate_ld_so_conf(valid).is_empty(),
            "expected valid ld.so.conf line to pass: {valid:?}"
        );
    }

    for untrusted in [
        "/tmp/evil\n",
        "/var/tmp/lib\n",
        "/dev/shm/lib\n",
        "/home/user/lib\n",
        "/usr/libevil\n",
        "include /tmp/*.conf\n",
        "include /etc/ld.so.conf.d-evil/*.conf\n",
        "include /etc/ld.so.conf.d/*.conf /tmp/*.conf\n",
    ] {
        let issues = validate_ld_so_conf(untrusted);
        assert!(
            !issues.is_empty(),
            "expected untrusted ld.so.conf line to be rejected: {untrusted:?}"
        );
    }
}
