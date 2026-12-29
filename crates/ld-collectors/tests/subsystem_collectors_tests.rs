//! Fixture and contract tests for network, APT/dpkg packages, services/logs, and GPU/display collectors.

use async_trait::async_trait;
use ld_collectors::gpu_display::{GpuCollector, detect_session_type};
use ld_collectors::network::{
    DisabledNetworkProbe, LayerProbeResult, NetworkCollector, NetworkFaultDomain, NetworkProbe,
    classify_fault_domain, detect_proxy_env, parse_default_ipv4_gateway,
};
use ld_collectors::packages::{
    AptDpkgAdapter, DEBIAN_FAMILY_IDS, MAX_DPKG_STATUS_BYTES, PackageChangeRequest,
    PackageManagerAdapter, PackagesCollector, STALE_APT_METADATA_SECONDS,
    UnsupportedPackageAdapter, build_unsupported_adapters, validate_package_name,
};
use ld_collectors::probe::{
    ProbeOutput, ProbeRequest, ProbeRunner, ProbeStatus, validate_probe_request,
};
use ld_collectors::services_logs::{MAX_JOURNAL_LINES, ServicesCollector};
use ld_collectors::{Collector, CollectorContext};
use ld_domain::{
    DiagnosticCategory, ErrorCode, InitSystem, OsInfo, PackageManagerKind, RedactionLevel, ScanId,
    ScanRequest, ScanScope,
};
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-collectors-subsystems-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }

    fn write(&self, rel: &str, content: &str) {
        let full = self.0.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }

    fn write_bytes(&self, rel: &str, content: &[u8]) {
        let full = self.0.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(full, content).unwrap();
    }

    fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.0.join(rel)).unwrap();
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn req(category: DiagnosticCategory, allow_network_probes: bool) -> ScanRequest {
    ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![category],
            device_ids: vec![],
        },
        requested_collectors: vec![],
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
        allow_network_probes,
    }
}

fn ctx(allow_network_probes: bool) -> CollectorContext {
    CollectorContext {
        scan_id: ScanId::new(),
        timeout_ms: 5_000,
        local_sensitive_collection: false,
        allow_network_probes,
    }
}

fn os_info(id: &str, package_managers: Vec<PackageManagerKind>) -> OsInfo {
    OsInfo {
        id: id.to_owned(),
        name: id.to_owned(),
        version_id: Some("24.04".to_owned()),
        pretty_name: Some(id.to_owned()),
        kernel_release: "6.8.0-test".to_owned(),
        architecture: "x86_64".to_owned(),
        init_system: InitSystem::Systemd,
        package_managers,
    }
}

fn ok_output(stdout: &str) -> ProbeOutput {
    ProbeOutput {
        status: ProbeStatus::Ok,
        exit_code: Some(0),
        stdout: stdout.to_owned(),
        stderr: String::new(),
        truncated: false,
        duration_ms: 5,
        tool_version: Some("1.0.0".to_owned()),
        reason: None,
    }
}

struct RecordingProbeRunner {
    calls: Mutex<Vec<ProbeRequest>>,
    handler: Box<dyn Fn(&ProbeRequest) -> ProbeOutput + Send + Sync>,
}

impl RecordingProbeRunner {
    fn new<F>(handler: F) -> Self
    where
        F: Fn(&ProbeRequest) -> ProbeOutput + Send + Sync + 'static,
    {
        Self {
            calls: Mutex::new(Vec::new()),
            handler: Box::new(handler),
        }
    }

    fn calls(&self) -> Vec<ProbeRequest> {
        self.calls.lock().unwrap().clone()
    }
}

#[async_trait]
impl ProbeRunner for RecordingProbeRunner {
    async fn run(&self, request: ProbeRequest) -> ProbeOutput {
        if let Err(reason) = validate_probe_request(&request) {
            panic!(
                "invalid probe request for {} {:?}: {reason}",
                request.program, request.args
            );
        }
        self.calls.lock().unwrap().push(request.clone());
        (self.handler)(&request)
    }
}

struct MockNetworkProbe {
    gateway_calls: AtomicUsize,
    dns_calls: AtomicUsize,
    external_calls: AtomicUsize,
    gateway_ok: bool,
    dns_ok: bool,
    external_ok: bool,
}

impl MockNetworkProbe {
    fn new(gateway_ok: bool, dns_ok: bool, external_ok: bool) -> Self {
        Self {
            gateway_calls: AtomicUsize::new(0),
            dns_calls: AtomicUsize::new(0),
            external_calls: AtomicUsize::new(0),
            gateway_ok,
            dns_ok,
            external_ok,
        }
    }

    fn total_calls(&self) -> usize {
        self.gateway_calls.load(Ordering::Relaxed)
            + self.dns_calls.load(Ordering::Relaxed)
            + self.external_calls.load(Ordering::Relaxed)
    }
}

#[async_trait]
impl NetworkProbe for MockNetworkProbe {
    async fn probe_gateway(&self, gateway: &str, _timeout: Duration) -> LayerProbeResult {
        self.gateway_calls.fetch_add(1, Ordering::Relaxed);
        LayerProbeResult {
            layer: "gateway".to_owned(),
            reachable: self.gateway_ok,
            latency_ms: self.gateway_ok.then_some(2),
            packet_loss_pct: Some(if self.gateway_ok { 0.0 } else { 100.0 }),
            measurement_context: format!("mock_gateway:{gateway}"),
            error_reason: (!self.gateway_ok).then(|| "unreachable".to_owned()),
        }
    }

    async fn probe_dns(&self, hostname: &str, _timeout: Duration) -> LayerProbeResult {
        self.dns_calls.fetch_add(1, Ordering::Relaxed);
        LayerProbeResult {
            layer: "dns".to_owned(),
            reachable: self.dns_ok,
            latency_ms: self.dns_ok.then_some(14),
            packet_loss_pct: Some(if self.dns_ok { 0.0 } else { 100.0 }),
            measurement_context: format!("mock_dns:{hostname}"),
            error_reason: (!self.dns_ok).then(|| "timeout".to_owned()),
        }
    }

    async fn probe_external(&self, target: &str, _timeout: Duration) -> LayerProbeResult {
        self.external_calls.fetch_add(1, Ordering::Relaxed);
        LayerProbeResult {
            layer: "external".to_owned(),
            reachable: self.external_ok,
            latency_ms: self.external_ok.then_some(38),
            packet_loss_pct: Some(if self.external_ok { 0.0 } else { 100.0 }),
            measurement_context: format!("mock_external:{target}"),
            error_reason: (!self.external_ok).then(|| "unreachable".to_owned()),
        }
    }
}

fn find_evidence<'a>(evidence: &'a [ld_domain::Evidence], key: &str) -> &'a ld_domain::Evidence {
    evidence
        .iter()
        .find(|ev| ev.key == key)
        .unwrap_or_else(|| panic!("missing evidence key `{key}`"))
}

fn make_network_fixture(root: &TempRoot) {
    root.write(
        "proc/net/dev",
        "Inter-| Receive\n face |bytes\n  lo: 10 0\neth0: 200 0\nwlan0: 300 0\n",
    );
    root.write(
        "proc/net/route",
        "Iface\tDestination\tGateway\tFlags\tRefCnt\tUse\tMetric\tMask\tMTU\tWindow\tIRTT\n\
         eth0\t00000000\t0101A8C0\t0003\t0\t0\t100\t00000000\t0\t0\t0\n\
         eth0\t0001A8C0\t00000000\t0001\t0\t0\t100\t00FFFFFF\t0\t0\t0\n",
    );
    root.write(
        "proc/net/ipv6_route",
        "00000000000000000000000000000000 00 00000000000000000000000000000000 00 fe800000000000000000000000000001 00000400 00000001 00000000 00000003 eth0\n",
    );
    root.write(
        "etc/resolv.conf",
        "nameserver 192.0.2.53\nnameserver 2001:db8::53\n",
    );
    root.write("sys/class/net/eth0/operstate", "up\n");
    root.write("sys/class/net/eth0/speed", "1000\n");
    root.write("sys/class/net/eth0/carrier", "1\n");
    root.write("sys/class/net/eth0/type", "1\n");
    // Synthetic MAC must never appear in Public evidence.
    root.write("sys/class/net/eth0/address", "aa:bb:cc:dd:ee:ff\n");
}

#[tokio::test]
async fn network_offline_default_skips_active_probes_and_redacts_local_state() {
    let root = TempRoot::new("net-offline");
    make_network_fixture(&root);
    let mock_probe = Arc::new(MockNetworkProbe::new(true, true, true));
    let runner = Arc::new(RecordingProbeRunner::new(|_| ok_output("")));

    let collector = NetworkCollector::with_probes(&root.0, 64 * 1024, runner, mock_probe.clone());
    let evidence = collector
        .collect(&req(DiagnosticCategory::Network, false), &ctx(false))
        .await
        .unwrap();

    assert_eq!(mock_probe.total_calls(), 0);
    assert_eq!(find_evidence(&evidence, "network.interface_count").value, 2);
    assert_eq!(
        find_evidence(&evidence, "network.interfaces").value,
        json!(["eth0", "wlan0"])
    );
    assert_eq!(
        find_evidence(&evidence, "network.active_probes_enabled").value,
        false
    );
    assert_eq!(
        find_evidence(&evidence, "network.layer.gateway.status").value,
        "skipped_offline_default"
    );
    assert_eq!(
        find_evidence(&evidence, "network.layer.dns.status").value,
        "skipped_offline_default"
    );
    assert_eq!(
        find_evidence(&evidence, "network.dns.status").value,
        "skipped_offline_default"
    );
    assert_eq!(
        find_evidence(&evidence, "network.layer.external.status").value,
        "skipped_offline_default"
    );

    let ns = find_evidence(&evidence, "network.dns_nameservers");
    assert_eq!(ns.redaction, RedactionLevel::LocalOnly);
    let ns_text = ns.value.to_string();
    assert!(!ns_text.contains("192.0.2.53"));
    assert!(!ns_text.contains("2001:db8::53"));

    for ev in &evidence {
        if ev.redaction == RedactionLevel::Public {
            assert!(!ev.value.to_string().contains("aa:bb:cc:dd:ee:ff"));
        }
    }
}

#[tokio::test]
async fn network_opt_in_probes_layers_and_classifies_fault_domains() {
    assert_eq!(
        parse_default_ipv4_gateway(
            "Iface\tDestination\tGateway\tFlags\n\
             shortline\n\
             eth0\t00000000\t0101A8C0\t0003\n"
        )
        .as_deref(),
        Some("192.168.1.1")
    );

    let layer = |name: &str, ok: bool| LayerProbeResult {
        layer: name.to_owned(),
        reachable: ok,
        latency_ms: ok.then_some(5),
        packet_loss_pct: Some(if ok { 0.0 } else { 100.0 }),
        measurement_context: "unit_test".to_owned(),
        error_reason: None,
    };

    assert_eq!(
        classify_fault_domain(
            Some(&layer("gateway", false)),
            Some(&layer("dns", false)),
            Some(&layer("external", false))
        ),
        NetworkFaultDomain::Router
    );
    assert_eq!(
        classify_fault_domain(
            Some(&layer("gateway", true)),
            Some(&layer("dns", false)),
            Some(&layer("external", true))
        ),
        NetworkFaultDomain::DnsProvider
    );
    assert_eq!(
        classify_fault_domain(
            Some(&layer("gateway", true)),
            Some(&layer("dns", true)),
            Some(&layer("external", false))
        ),
        NetworkFaultDomain::IspOrRemote
    );
    assert_eq!(
        classify_fault_domain(
            Some(&layer("gateway", true)),
            Some(&layer("dns", true)),
            Some(&layer("external", true))
        ),
        NetworkFaultDomain::None
    );
    assert_eq!(
        classify_fault_domain(None, None, None),
        NetworkFaultDomain::Unknown
    );

    let root = TempRoot::new("net-active");
    make_network_fixture(&root);
    let mock_probe = Arc::new(MockNetworkProbe::new(true, false, true));
    let runner = Arc::new(RecordingProbeRunner::new(|_| ok_output("")));

    let collector = NetworkCollector::with_probes(&root.0, 64 * 1024, runner, mock_probe.clone());
    let evidence = collector
        .collect(&req(DiagnosticCategory::Network, true), &ctx(true))
        .await
        .unwrap();

    assert_eq!(mock_probe.gateway_calls.load(Ordering::Relaxed), 1);
    assert_eq!(mock_probe.dns_calls.load(Ordering::Relaxed), 1);
    assert_eq!(mock_probe.external_calls.load(Ordering::Relaxed), 1);
    assert_eq!(
        find_evidence(&evidence, "network.active_probes_enabled").value,
        true
    );
    assert_eq!(
        find_evidence(&evidence, "network.fault_domain").value,
        "dns_provider"
    );
    assert_eq!(
        find_evidence(&evidence, "network.layer.gateway.latency_ms").value,
        2
    );
    assert_eq!(
        find_evidence(&evidence, "network.layer.dns.packet_loss_pct").value,
        json!(100.0)
    );
    assert_eq!(
        find_evidence(&evidence, "network.dns.status").value,
        find_evidence(&evidence, "network.layer.dns.status").value
    );
    assert!(
        find_evidence(&evidence, "network.layer.external.measurement_context")
            .value
            .as_str()
            .unwrap()
            .starts_with("mock_external:")
    );
}

#[tokio::test]
async fn network_zero_remaining_budget_skips_dns_and_external_probes() {
    struct SlowGatewayProbe {
        dns_calls: AtomicUsize,
        external_calls: AtomicUsize,
    }

    #[async_trait]
    impl NetworkProbe for SlowGatewayProbe {
        async fn probe_gateway(&self, gateway: &str, _timeout: Duration) -> LayerProbeResult {
            tokio::time::sleep(Duration::from_millis(90)).await;
            LayerProbeResult {
                layer: "gateway".to_owned(),
                reachable: true,
                latency_ms: Some(90),
                packet_loss_pct: Some(0.0),
                measurement_context: format!("slow_gateway:{gateway}"),
                error_reason: None,
            }
        }

        async fn probe_dns(&self, _hostname: &str, _timeout: Duration) -> LayerProbeResult {
            self.dns_calls.fetch_add(1, Ordering::Relaxed);
            LayerProbeResult {
                layer: "dns".to_owned(),
                reachable: true,
                latency_ms: Some(1),
                packet_loss_pct: Some(0.0),
                measurement_context: "should_not_run".to_owned(),
                error_reason: None,
            }
        }

        async fn probe_external(&self, _target: &str, _timeout: Duration) -> LayerProbeResult {
            self.external_calls.fetch_add(1, Ordering::Relaxed);
            LayerProbeResult {
                layer: "external".to_owned(),
                reachable: true,
                latency_ms: Some(1),
                packet_loss_pct: Some(0.0),
                measurement_context: "should_not_run".to_owned(),
                error_reason: None,
            }
        }
    }

    let root = TempRoot::new("net-zero-budget");
    make_network_fixture(&root);
    let probe = Arc::new(SlowGatewayProbe {
        dns_calls: AtomicUsize::new(0),
        external_calls: AtomicUsize::new(0),
    });
    let runner = Arc::new(RecordingProbeRunner::new(|_| ok_output("")));
    let mut short_ctx = ctx(true);
    short_ctx.timeout_ms = 60;

    let evidence = NetworkCollector::with_probes(&root.0, 64 * 1024, runner, probe.clone())
        .collect(&req(DiagnosticCategory::Network, true), &short_ctx)
        .await
        .unwrap();

    assert_eq!(probe.dns_calls.load(Ordering::Relaxed), 0);
    assert_eq!(probe.external_calls.load(Ordering::Relaxed), 0);
    assert_eq!(
        find_evidence(&evidence, "network.layer.dns.status").value,
        "not_detected"
    );
    assert_eq!(
        find_evidence(&evidence, "network.dns.status").value,
        "not_detected"
    );
    assert_eq!(
        find_evidence(&evidence, "network.layer.external.status").value,
        "not_detected"
    );
    assert_eq!(
        find_evidence(&evidence, "network.fault_domain").value,
        "unknown"
    );
}

#[tokio::test]
async fn network_disabled_probe_reports_skipped_disabled_and_unknown_without_network() {
    let root = TempRoot::new("net-disabled");
    make_network_fixture(&root);
    let runner = Arc::new(RecordingProbeRunner::new(|_| ok_output("")));

    let collector =
        NetworkCollector::with_probes(&root.0, 64 * 1024, runner, Arc::new(DisabledNetworkProbe));
    let evidence = collector
        .collect(&req(DiagnosticCategory::Network, true), &ctx(true))
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&evidence, "network.layer.gateway.status").value,
        "skipped_disabled"
    );
    assert_eq!(
        find_evidence(&evidence, "network.layer.dns.status").value,
        "skipped_disabled"
    );
    assert_eq!(
        find_evidence(&evidence, "network.dns.status").value,
        "skipped_disabled"
    );
    assert_eq!(
        find_evidence(&evidence, "network.layer.external.status").value,
        "skipped_disabled"
    );
    assert_eq!(
        find_evidence(&evidence, "network.fault_domain").value,
        "unknown"
    );
}

#[tokio::test]
async fn network_proxy_env_emits_boolean_only_never_credentials() {
    assert!(detect_proxy_env([(
        "HTTPS_PROXY",
        "http://alice:hunter2@proxy.example.invalid:3128"
    )]));
    assert!(!detect_proxy_env([
        ("PATH", "/usr/bin"),
        ("HTTP_PROXY", "")
    ]));

    let root = TempRoot::new("net-proxy");
    make_network_fixture(&root);
    let runner = Arc::new(RecordingProbeRunner::new(|_| ok_output("")));
    let collector =
        NetworkCollector::with_probes(&root.0, 64 * 1024, runner, Arc::new(DisabledNetworkProbe))
            .with_proxy_configured(detect_proxy_env([(
                "ALL_PROXY",
                "socks5://user:supersecret@proxy.example.invalid:1080",
            )]));

    let evidence = collector
        .collect(&req(DiagnosticCategory::Network, false), &ctx(false))
        .await
        .unwrap();

    let proxy = find_evidence(&evidence, "network.proxy_configured");
    assert_eq!(proxy.value, true);
    for ev in &evidence {
        let serialized = ev.value.to_string();
        assert!(!serialized.contains("supersecret"));
        assert!(!serialized.contains("proxy.example.invalid"));
    }
}

#[test]
fn validate_package_name_accepts_debian_names_and_rejects_injection() {
    for valid in ["curl", "libssl3t64", "g++-13", "libc6:amd64"] {
        assert!(
            validate_package_name(valid).is_ok(),
            "should accept {valid}"
        );
    }
    let too_long = "a".repeat(129);
    for invalid in ["", "-y", "foo;rm", "foo bar", "Curl", too_long.as_str()] {
        assert_eq!(
            validate_package_name(invalid).unwrap_err().code,
            ErrorCode::InvalidArgument,
            "should reject {invalid:?}"
        );
    }
    assert!(DEBIAN_FAMILY_IDS.contains(&"ubuntu"));
    const { assert!(STALE_APT_METADATA_SECONDS == 7 * 86_400) };
    const { assert!(MAX_DPKG_STATUS_BYTES == 8 * 1024 * 1024) };
}

#[tokio::test]
async fn apt_adapter_refuses_non_debian_distros_before_reading_or_probing() {
    let root = TempRoot::new("apt-refuse");
    root.write(
        "var/lib/dpkg/status",
        "Package: bash\nStatus: install ok installed\n",
    );
    root.write("usr/bin/apt-get", "");
    root.write("usr/bin/dpkg", "");
    let runner = Arc::new(RecordingProbeRunner::new(|_| ok_output("")));
    let adapter = AptDpkgAdapter::with_root(&root.0, runner.clone());

    for distro in ["fedora", "arch", "opensuse-tumbleweed", "alpine", "unknown"] {
        let info = os_info(distro, vec![PackageManagerKind::Apt]);
        assert_eq!(
            adapter.inspect_health(&info).await.unwrap_err().code,
            ErrorCode::PlatformUnsupported
        );
        assert_eq!(
            adapter
                .preview_transaction(&info, &PackageChangeRequest::CheckUpgrade)
                .await
                .unwrap_err()
                .code,
            ErrorCode::PlatformUnsupported
        );
    }
    assert!(runner.calls().is_empty());
}

#[tokio::test]
async fn apt_adapter_detects_health_issues_redacts_repo_creds_and_simulates_only() {
    let root = TempRoot::new("apt-ubuntu");
    root.write("usr/bin/apt-get", "");
    root.write("usr/bin/dpkg", "");
    root.write("usr/bin/dpkg-query", "");
    root.write("usr/bin/apt-cache", "");
    root.write("var/lib/dpkg/updates/0001", "pending transaction");
    root.write(
        "var/lib/dpkg/status",
        "Package: broken-pkg\nStatus: install ok half-installed\n\n\
         Package: held-pkg\nStatus: hold ok installed\n\n\
         Package: base-files\nStatus: install ok installed\nEssential: yes\n",
    );
    root.write(
        "etc/apt/sources.list",
        "deb [trusted=yes] http://bob:secretpass@mirror.example.invalid/ubuntu noble main\n",
    );
    root.write(
        "var/lib/apt/lists/mirror.example.invalid_Packages",
        "Package: a\n",
    );
    let list_path = root
        .0
        .join("var/lib/apt/lists/mirror.example.invalid_Packages");
    let old_time = SystemTime::now() - Duration::from_secs(STALE_APT_METADATA_SECONDS + 3600);
    let file = fs::File::options().write(true).open(&list_path).unwrap();
    file.set_modified(old_time).unwrap();

    let runner = Arc::new(RecordingProbeRunner::new(|req| match req.program {
        "/usr/bin/dpkg-query" => {
            ok_output("held-pkg\thold\tinstalled\nbroken-pkg\tinstall\thalf-installed\n")
        }
        "/usr/bin/apt-cache" => ok_output("Package files:\n"),
        "/usr/bin/apt-get" if req.args.iter().any(|a| a == "check") => ok_output(
            "The following packages have unmet dependencies:\n foo : Depends: bar\nGPG error: NO_PUBKEY ABCDEF\n",
        ),
        "/usr/bin/apt-get" if req.args.iter().any(|a| a == "remove") => ok_output(
            "WARNING: The following essential packages will be removed.\nRemv base-files [13ubuntu10]\n",
        ),
        _ => ok_output(""),
    }));

    let adapter = AptDpkgAdapter::with_root(&root.0, runner.clone());
    let ubuntu = os_info("ubuntu", vec![PackageManagerKind::Apt]);

    let health = adapter.inspect_health(&ubuntu).await.unwrap();
    assert!(health.interrupted_transactions);
    assert!(health.broken_packages.contains(&"broken-pkg".to_owned()));
    assert!(health.held_packages.contains(&"held-pkg".to_owned()));
    assert!(!health.unmet_dependencies.is_empty());
    assert!(!health.signature_errors.is_empty());
    assert_eq!(health.stale_metadata_detected, Some(true));
    assert!(!health.repository_warnings.is_empty());
    let repo_joined = health.repository_warnings.join(" ");
    assert!(!repo_joined.contains("secretpass"));
    assert!(!repo_joined.contains("bob:secretpass"));

    let preview = adapter
        .preview_transaction(
            &ubuntu,
            &PackageChangeRequest::Remove {
                packages: vec!["base-files".to_owned()],
            },
        )
        .await
        .unwrap();
    assert!(preview.supported);
    assert!(preview.essential_removal_warning);
    assert!(preview.would_remove.contains(&"base-files".to_owned()));

    for call in runner.calls() {
        if call.program == "/usr/bin/apt-get" {
            assert!(
                call.args.iter().any(|a| a == "-s" || a == "--simulate"),
                "apt-get called without -s/--simulate: {:?}",
                call.args
            );
        }
    }

    // Oversized dpkg/status records an explicit limitation instead of silent drop or OOM.
    let small_adapter = AptDpkgAdapter::with_limits(&root.0, 16, runner);
    let limited_health = small_adapter.inspect_health(&ubuntu).await.unwrap();
    assert!(
        limited_health
            .limitations
            .iter()
            .any(|msg| msg.to_ascii_lowercase().contains("limit")
                || msg.to_ascii_lowercase().contains("oversized"))
    );
}

#[tokio::test]
async fn apt_install_simulation_distinguishes_fresh_install_with_arch_from_upgrade() {
    let root = TempRoot::new("apt-install-arch");
    root.write("usr/bin/apt-get", "");
    root.write("var/lib/dpkg/status", "");
    let runner = Arc::new(RecordingProbeRunner::new(|req| {
        if req.program == "/usr/bin/apt-get" && req.args.iter().any(|a| a == "install") {
            ok_output(
                "Inst jq (1.7.1-3build1 Ubuntu:24.04/noble [amd64])\n\
                 Inst curl [8.5.0-2ubuntu10] (8.5.0-2ubuntu10.1 Ubuntu:24.04/noble [amd64])\n",
            )
        } else {
            ok_output("")
        }
    }));

    let adapter = AptDpkgAdapter::with_root(&root.0, runner);
    let ubuntu = os_info("ubuntu", vec![PackageManagerKind::Apt]);
    let preview = adapter
        .preview_transaction(
            &ubuntu,
            &PackageChangeRequest::Install {
                packages: vec!["jq".to_owned(), "curl".to_owned()],
            },
        )
        .await
        .unwrap();

    assert!(preview.supported);
    assert_eq!(preview.would_install, vec!["jq".to_owned()]);
    assert_eq!(preview.would_upgrade, vec!["curl".to_owned()]);
    assert!(preview.would_remove.is_empty());
}

#[tokio::test]
async fn apt_simulation_omits_no_download_while_check_keeps_it() {
    let root = TempRoot::new("apt-sim-args");
    root.write("usr/bin/apt-get", "");
    root.write("var/lib/dpkg/status", "");
    let runner = Arc::new(RecordingProbeRunner::new(|_| ok_output("")));
    let adapter = AptDpkgAdapter::with_root(&root.0, runner.clone());
    let ubuntu = os_info("ubuntu", vec![PackageManagerKind::Apt]);

    let requests = [
        PackageChangeRequest::CheckUpgrade,
        PackageChangeRequest::RepairBroken,
        PackageChangeRequest::Install {
            packages: vec!["jq".to_owned()],
        },
        PackageChangeRequest::Remove {
            packages: vec!["jq".to_owned()],
        },
    ];
    for request in &requests {
        let preview = adapter.preview_transaction(&ubuntu, request).await.unwrap();
        assert!(preview.supported);
    }

    let sim_calls: Vec<_> = runner
        .calls()
        .into_iter()
        .filter(|call| call.program == "/usr/bin/apt-get")
        .collect();
    assert_eq!(sim_calls.len(), requests.len());
    for call in &sim_calls {
        assert!(
            call.args.iter().any(|a| a == "-s" || a == "--simulate"),
            "apt-get simulation called without -s/--simulate: {:?}",
            call.args
        );
        assert!(
            !call.args.iter().any(|a| a == "--no-download"),
            "apt-get simulation unexpectedly passed --no-download: {:?}",
            call.args
        );
    }

    let _health = adapter.inspect_health(&ubuntu).await.unwrap();
    let check_calls: Vec<_> = runner
        .calls()
        .into_iter()
        .filter(|call| call.program == "/usr/bin/apt-get" && call.args.iter().any(|a| a == "check"))
        .collect();
    assert_eq!(check_calls.len(), 1);
    let check_args = &check_calls[0].args;
    assert!(
        check_args.iter().any(|a| a == "-s"),
        "apt-get check missing -s: {check_args:?}"
    );
    assert!(
        check_args.iter().any(|a| a == "--no-download"),
        "apt-get check missing --no-download: {check_args:?}"
    );
}

#[tokio::test]
async fn packages_collector_propagates_timeout_budget_to_apt_probes() {
    let root = TempRoot::new("pkg-budget");
    root.write(
        "etc/os-release",
        "ID=ubuntu\nNAME=Ubuntu\nVERSION_ID=24.04\n",
    );
    root.write("proc/sys/kernel/osrelease", "6.8.0-generic\n");
    root.write(
        "var/lib/dpkg/status",
        "Package: curl\nStatus: install ok installed\n",
    );
    root.write("usr/bin/dpkg", "");
    root.write("usr/bin/apt-get", "");

    let runner = Arc::new(RecordingProbeRunner::new(|_| ok_output("")));
    let mut short_ctx = ctx(false);
    short_ctx.timeout_ms = 250;

    let _evidence =
        PackagesCollector::with_probe_runner(&root.0, MAX_DPKG_STATUS_BYTES, runner.clone())
            .collect(&req(DiagnosticCategory::Packages, false), &short_ctx)
            .await
            .unwrap();

    let calls = runner.calls();
    assert!(!calls.is_empty());
    for call in calls {
        assert!(
            call.timeout <= Duration::from_millis(250),
            "probe {:?} received timeout {:?} exceeding collector budget 250ms",
            call.program,
            call.timeout
        );
    }
}

#[tokio::test]
async fn unsupported_adapters_cover_all_non_apt_managers_and_packages_collector_emits_evidence() {
    let unsupported = build_unsupported_adapters();
    let expected = [
        PackageManagerKind::Dnf,
        PackageManagerKind::Zypper,
        PackageManagerKind::Pacman,
        PackageManagerKind::Apk,
        PackageManagerKind::Nix,
        PackageManagerKind::Portage,
        PackageManagerKind::Flatpak,
        PackageManagerKind::Snap,
        PackageManagerKind::AppImage,
    ];
    assert_eq!(unsupported.len(), expected.len());
    let fedora = os_info("fedora", vec![PackageManagerKind::Dnf]);
    for kind in expected {
        let adapter = unsupported.iter().find(|a| a.kind() == kind).unwrap();
        assert!(!adapter.metadata().implemented);
        assert_eq!(
            adapter.inspect_health(&fedora).await.unwrap_err().code,
            ErrorCode::CapabilityUnavailable
        );
        assert_eq!(
            adapter
                .preview_transaction(&fedora, &PackageChangeRequest::CheckUpgrade)
                .await
                .unwrap_err()
                .code,
            ErrorCode::CapabilityUnavailable
        );
    }
    let standalone = UnsupportedPackageAdapter::new(PackageManagerKind::Dnf);
    assert!(!standalone.metadata().implemented);

    let root = TempRoot::new("pkg-collector");
    root.write(
        "etc/os-release",
        "ID=ubuntu\nNAME=Ubuntu\nVERSION_ID=24.04\n",
    );
    root.write("proc/sys/kernel/osrelease", "6.8.0-generic\n");
    root.mkdir("run/systemd/system");
    root.write(
        "var/lib/dpkg/status",
        "Package: curl\nStatus: install ok installed\n",
    );

    let collector = PackagesCollector::with_root(&root.0, MAX_DPKG_STATUS_BYTES);
    assert_eq!(collector.id(), "system.packages");
    assert_eq!(collector.category(), DiagnosticCategory::Packages);
    let evidence = collector
        .collect(&req(DiagnosticCategory::Packages, false), &ctx(false))
        .await
        .unwrap();
    assert_eq!(
        find_evidence(&evidence, "package.adapter_supported").value,
        true
    );
    assert_eq!(
        find_evidence(&evidence, "package.adapters.unsupported")
            .value
            .as_array()
            .unwrap()
            .len(),
        9
    );
}

#[tokio::test]
async fn services_collector_separates_disabled_from_failed_and_bounds_redacted_journal() {
    let root = TempRoot::new("services");
    root.mkdir("run/systemd/system");
    root.write("usr/bin/systemctl", "");
    root.write("usr/bin/journalctl", "");

    let many_lines = (0..80)
        .map(|i| format!("2026-12-28T10:00:{i:02}Z host app: /home/alice token=secret{i} warn {i}"))
        .collect::<Vec<_>>()
        .join("\n");

    let runner = Arc::new(RecordingProbeRunner::new(move |req| match req.program {
        "/usr/bin/systemctl" if req.args.iter().any(|a| a == "--state=failed") => {
            ok_output("broken.service loaded failed failed Broken Service\n")
        }
        "/usr/bin/systemctl" if req.args.iter().any(|a| a == "--state=disabled") => {
            ok_output("cups.service disabled disabled\n")
        }
        "/usr/bin/journalctl" => ok_output(&many_lines),
        _ => ok_output(""),
    }));

    let collector = ServicesCollector::with_probe_runner(&root.0, runner);
    let evidence = collector
        .collect(&req(DiagnosticCategory::Services, false), &ctx(false))
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&evidence, "service.init_system").value,
        "systemd"
    );
    assert_eq!(
        find_evidence(&evidence, "service.failed_units").value,
        json!(["broken.service"])
    );
    let disabled = find_evidence(&evidence, "service.disabled_units");
    assert_eq!(disabled.value, json!(["cups.service"]));
    assert!(
        !find_evidence(&evidence, "service.failed_units")
            .value
            .as_array()
            .unwrap()
            .contains(&json!("cups.service"))
    );

    let journal = find_evidence(&evidence, "service.journal_warnings");
    assert_eq!(journal.redaction, RedactionLevel::LocalOnly);
    let lines = journal.value.as_array().unwrap();
    assert_eq!(lines.len(), MAX_JOURNAL_LINES);
    let joined = journal.value.to_string();
    assert!(!joined.contains("/home/alice"));
    assert!(!joined.contains("secret0"));

    // PermissionDenied on journalctl is non-fatal evidence.
    let denied_runner = Arc::new(RecordingProbeRunner::new(|req| match req.program {
        "/usr/bin/journalctl" => ProbeOutput {
            status: ProbeStatus::PermissionDenied,
            exit_code: None,
            stdout: String::new(),
            stderr: "permission denied".to_owned(),
            truncated: false,
            duration_ms: 1,
            tool_version: None,
            reason: Some("permission denied".to_owned()),
        },
        _ => ok_output(""),
    }));
    let denied_ev = ServicesCollector::with_probe_runner(&root.0, denied_runner)
        .collect(&req(DiagnosticCategory::Services, false), &ctx(false))
        .await
        .unwrap();
    assert_eq!(
        find_evidence(&denied_ev, "service.journal_status").value,
        "permission_denied"
    );
}

#[tokio::test]
async fn gpu_collector_reports_hybrid_connectors_edid_count_and_probes_without_switching() {
    assert_eq!(detect_session_type(Some("wayland"), None, None), "wayland");
    assert_eq!(detect_session_type(Some("x11"), None, Some(":0")), "x11");
    assert_eq!(detect_session_type(None, None, None), "unknown");

    let root = TempRoot::new("gpu");
    root.write(
        "sys/class/drm/card0/device/uevent",
        "DRIVER=i915\nPCI_CLASS=30000\n",
    );
    root.write("sys/class/drm/card0/device/vendor", "0x8086\n");
    root.write("sys/class/drm/card0/device/device", "0x9a49\n");
    root.write("sys/class/drm/card0/device/class", "0x030000\n");
    root.write(
        "sys/class/drm/card1/device/uevent",
        "DRIVER=nvidia\nPCI_CLASS=30200\n",
    );
    root.write("sys/class/drm/card1/device/vendor", "0x10de\n");
    root.write("sys/class/drm/card1/device/device", "0x25a0\n");
    root.write("sys/class/drm/card1/device/class", "0x030200\n");
    root.write("sys/class/drm/card0-eDP-1/status", "connected\n");
    root.write("sys/class/drm/card0-eDP-1/modes", "1920x1080\n1280x720\n");
    root.write_bytes("sys/class/drm/card0-eDP-1/edid", &[0x5a; 128]);
    root.write("sys/class/drm/card0-HDMI-A-1/status", "disconnected\n");
    root.write_bytes("sys/class/drm/card0-HDMI-A-1/edid", &[0x11; 64]);
    root.write("usr/bin/vulkaninfo", "");
    root.write("usr/bin/glxinfo", "");
    root.write("usr/bin/xrandr", "");

    let runner = Arc::new(RecordingProbeRunner::new(|req| match req.program {
        "/usr/bin/vulkaninfo" => ok_output("Vulkan Instance Version: 1.3.275\n"),
        "/usr/bin/glxinfo" => ok_output("direct rendering: Yes\n"),
        "/usr/bin/xrandr" => ok_output("eDP-1 connected 1920x1080+0+0\n"),
        _ => ok_output(""),
    }));

    let collector = GpuCollector::with_probe_runner(&root.0, 64 * 1024, runner).with_display_env(
        Some("x11"),
        None,
        Some(":0"),
    );
    let evidence = collector
        .collect(&req(DiagnosticCategory::GpuDisplay, false), &ctx(false))
        .await
        .unwrap();

    assert_eq!(find_evidence(&evidence, "gpu.device_count").value, 2);
    assert_eq!(find_evidence(&evidence, "gpu.unbound_card_count").value, 0);
    assert_eq!(
        find_evidence(&evidence, "gpu.drivers_bound").value,
        json!(["i915", "nvidia"])
    );
    assert_eq!(find_evidence(&evidence, "gpu.hybrid_detected").value, true);
    assert_eq!(
        find_evidence(&evidence, "display.session_type").value,
        "x11"
    );
    assert_eq!(
        find_evidence(&evidence, "display.edid_present_count").value,
        1
    );
    assert_eq!(find_evidence(&evidence, "gpu.vulkan_available").value, true);
    assert_eq!(find_evidence(&evidence, "gpu.opengl_available").value, true);
    assert_eq!(
        find_evidence(&evidence, "display.xrandr_available").value,
        true
    );
    assert_eq!(
        find_evidence(&evidence, "gpu.driver_switch_performed").value,
        false
    );

    // Ensure raw EDID bytes were never dumped into evidence.
    for ev in &evidence {
        assert!(!ev.value.to_string().contains("90,90,90"));
    }

    // Absent sys/class/drm still returns CapabilityUnavailable.
    let empty_root = TempRoot::new("gpu-absent");
    let err = GpuCollector::with_root(&empty_root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::GpuDisplay, false), &ctx(false))
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::CapabilityUnavailable);
}

fn is_running_as_root() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status.lines().find_map(|line| {
                line.strip_prefix("Uid:")
                    .and_then(|rest| rest.split_whitespace().nth(1))
                    .map(|euid| euid == "0")
            })
        })
        .unwrap_or(false)
}

#[tokio::test]
async fn gpu_collector_preserves_sibling_card_and_connectors_on_card_permission_denied() {
    use std::os::unix::fs::PermissionsExt;

    if is_running_as_root() {
        return;
    }

    let root = TempRoot::new("gpu-card-denied");
    root.write(
        "sys/class/drm/card0/device/uevent",
        "DRIVER=i915\nPCI_CLASS=30000\n",
    );
    root.write("sys/class/drm/card0/device/vendor", "0x8086\n");
    root.write("sys/class/drm/card0/device/device", "0x9a49\n");
    root.write("sys/class/drm/card0/device/class", "0x030000\n");
    root.write(
        "sys/class/drm/card1/device/uevent",
        "DRIVER=nvidia\nPCI_CLASS=30200\n",
    );
    root.write("sys/class/drm/card1/device/vendor", "0x10de\n");
    root.write("sys/class/drm/card1/device/device", "0x25a0\n");
    root.write("sys/class/drm/card1/device/class", "0x030200\n");
    root.write("sys/class/drm/card0-eDP-1/status", "connected\n");
    root.write("sys/class/drm/card0-eDP-1/modes", "1920x1080\n");
    root.write_bytes("sys/class/drm/card0-eDP-1/edid", &[0x5a; 128]);

    let denied_uevent = root.0.join("sys/class/drm/card1/device/uevent");
    fs::set_permissions(&denied_uevent, fs::Permissions::from_mode(0o000)).unwrap();

    let evidence = GpuCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::GpuDisplay, false), &ctx(false))
        .await
        .unwrap();

    let _ = fs::set_permissions(&denied_uevent, fs::Permissions::from_mode(0o644));

    assert_eq!(find_evidence(&evidence, "gpu.device_count").value, 2);
    assert_eq!(find_evidence(&evidence, "gpu.unbound_card_count").value, 0);
    assert_eq!(
        find_evidence(&evidence, "gpu.drivers_bound").value,
        json!(["i915"])
    );
    let devices = find_evidence(&evidence, "gpu.devices")
        .value
        .as_array()
        .unwrap();
    let card0 = devices.iter().find(|d| d["card"] == "card0").unwrap();
    let card1 = devices.iter().find(|d| d["card"] == "card1").unwrap();
    assert_eq!(card0["driver"], "i915");
    assert_eq!(card0["driver_status"], "available");
    assert!(card1["driver"].is_null());
    assert_eq!(card1["driver_status"], "permission_denied");
    let connectors = find_evidence(&evidence, "display.connectors")
        .value
        .as_array()
        .unwrap();
    assert_eq!(connectors.len(), 1);
    assert_eq!(connectors[0]["name"], "card0-eDP-1");
    assert_eq!(
        find_evidence(&evidence, "display.edid_present_count").value,
        1
    );
}

#[tokio::test]
async fn gpu_collector_resolves_parent_pci_attributes_for_nested_drm_device() {
    use std::os::unix::fs::symlink;

    let root = TempRoot::new("gpu-nested-pci");
    root.write(
        "sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/vendor",
        "0x10de\n",
    );
    root.write(
        "sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/device",
        "0x25a0\n",
    );
    root.write(
        "sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/class",
        "0x030000\n",
    );
    root.write(
        "sys/devices/pci0000:00/0000:00:01.0/0000:01:00.0/simple-framebuffer.0/uevent",
        "DRIVER=simple-framebuffer\n",
    );
    root.mkdir("sys/class/drm/card0");
    symlink(
        "../../../devices/pci0000:00/0000:00:01.0/0000:01:00.0/simple-framebuffer.0",
        root.0.join("sys/class/drm/card0/device"),
    )
    .unwrap();

    // Virtual DRM device with no ancestor PCI files still collects cleanly with null IDs.
    root.write("sys/devices/virtual/vgem/uevent", "DRIVER=vgem\n");
    root.mkdir("sys/class/drm/card1");
    symlink(
        "../../../devices/virtual/vgem",
        root.0.join("sys/class/drm/card1/device"),
    )
    .unwrap();

    // USB DisplayLink DRM adapter nested under a non-display PCI controller (xHCI 0x0c0330)
    // must NOT inherit the USB controller's vendor/device/class.
    root.write("sys/devices/pci0000:00/0000:00:14.0/vendor", "0x8086\n");
    root.write("sys/devices/pci0000:00/0000:00:14.0/device", "0x51ed\n");
    root.write("sys/devices/pci0000:00/0000:00:14.0/class", "0x0c0330\n");
    root.write(
        "sys/devices/pci0000:00/0000:00:14.0/usb3/3-1/uevent",
        "DRIVER=udl\n",
    );
    root.mkdir("sys/class/drm/card2");
    symlink(
        "../../../devices/pci0000:00/0000:00:14.0/usb3/3-1",
        root.0.join("sys/class/drm/card2/device"),
    )
    .unwrap();

    let evidence = GpuCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::GpuDisplay, false), &ctx(false))
        .await
        .unwrap();

    let devices = find_evidence(&evidence, "gpu.devices")
        .value
        .as_array()
        .unwrap();
    let card0 = devices.iter().find(|d| d["card"] == "card0").unwrap();
    assert_eq!(card0["driver"], "simple-framebuffer");
    assert_eq!(card0["vendor_id"], "0x10de");
    assert_eq!(card0["device_id"], "0x25a0");
    assert_eq!(card0["pci_class"], "0x030000");

    let card1 = devices.iter().find(|d| d["card"] == "card1").unwrap();
    assert_eq!(card1["driver"], "vgem");
    assert!(card1["vendor_id"].is_null());
    assert!(card1["device_id"].is_null());
    assert!(card1["pci_class"].is_null());

    let card2 = devices.iter().find(|d| d["card"] == "card2").unwrap();
    assert_eq!(card2["driver"], "udl");
    assert!(card2["vendor_id"].is_null());
    assert!(card2["device_id"].is_null());
    assert!(card2["pci_class"].is_null());
    assert_eq!(find_evidence(&evidence, "gpu.hybrid_detected").value, false);
}

#[tokio::test]
async fn gpu_collector_parent_pci_lookup_never_escapes_fixture_root() {
    use std::os::unix::fs::symlink;

    let outside = TempRoot::new("gpu-outside");
    outside.write("pci/vendor", "0x8086\n");
    outside.write("pci/device", "0x9a49\n");
    outside.write("pci/class", "0x030000\n");
    outside.write("pci/nested/uevent", "DRIVER=simple-framebuffer\n");

    let root = TempRoot::new("gpu-contained");
    root.mkdir("sys/class/drm/card0");
    symlink(
        outside.0.join("pci/nested"),
        root.0.join("sys/class/drm/card0/device"),
    )
    .unwrap();

    let evidence = GpuCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::GpuDisplay, false), &ctx(false))
        .await
        .unwrap();

    let devices = find_evidence(&evidence, "gpu.devices")
        .value
        .as_array()
        .unwrap();
    assert!(devices[0]["vendor_id"].is_null());
    assert!(devices[0]["device_id"].is_null());
    assert!(devices[0]["pci_class"].is_null());
}
