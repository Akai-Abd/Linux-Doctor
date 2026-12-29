//! Bounded, read-only network diagnostics with offline-default behavior and opt-in layer probes.

use crate::probe::{
    DEFAULT_MAX_PROBE_OUTPUT_BYTES, NoopProbeRunner, ProbeOutput, ProbeRequest, ProbeRunner,
    ProbeStatus, SystemProbeRunner, emit_probe_evidence, resolve_allowlisted_binary,
};
use crate::{
    Collector, CollectorContext, DirEntries, make_evidence_with_redaction,
    make_evidence_with_source, now_unix_millis, read_dir_sorted, read_optional_trimmed,
    run_probe_bounded,
};
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{
    AppError, DiagnosticCategory, Evidence, EvidenceSource, RedactionLevel, ScanId, ScanRequest,
    UnixMillis,
};
use ld_platform::{DEFAULT_MAX_FILE_BYTES, read_bounded_file};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::fmt;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(3);
const MAX_NET_INTERFACES: usize = 128;
const MAX_NAMESERVERS: usize = 16;
const PROXY_ENV_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
];

/// Independent result of a single opt-in network reachability layer probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct LayerProbeResult {
    /// Layer identifier (`"gateway"`, `"dns"`, or `"external"`).
    pub layer: String,
    /// Whether the target layer responded successfully.
    pub reachable: bool,
    /// Optional measured round-trip latency in milliseconds.
    pub latency_ms: Option<u64>,
    /// Optional measured packet loss percentage (`0.0..=100.0`).
    pub packet_loss_pct: Option<f32>,
    /// Short description of the probe measurement context (e.g., `"skipped_disabled"`).
    pub measurement_context: String,
    /// Optional safe redacted failure reason when unreachable.
    pub error_reason: Option<String>,
}

/// Fault domain derived strictly from independent gateway, DNS, and external layer probes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NetworkFaultDomain {
    /// All three independent layers were reachable.
    None,
    /// Fault appears isolated to local host interface or configuration.
    LocalHost,
    /// Default gateway could not be reached.
    Router,
    /// Gateway and external reachability succeeded, while DNS resolution failed.
    DnsProvider,
    /// Gateway was reachable, while external reachability failed.
    IspOrRemote,
    /// Evidence was incomplete, skipped, or disabled.
    Unknown,
}

impl NetworkFaultDomain {
    /// Returns the canonical snake-case wire string for this fault domain.
    pub const fn as_str(&self) -> &'static str {
        match self {
            Self::None => "none",
            Self::LocalHost => "local_host",
            Self::Router => "router",
            Self::DnsProvider => "dns_provider",
            Self::IspOrRemote => "isp_or_remote",
            Self::Unknown => "unknown",
        }
    }
}

/// Opt-in boundary for layer-separated network reachability probes.
///
/// Production defaults to [`DisabledNetworkProbe`], which performs no outbound network traffic
/// and holds no hardcoded external targets.
#[async_trait]
pub trait NetworkProbe: Send + Sync {
    /// Probes reachability of the local default gateway.
    async fn probe_gateway(&self, gateway: &str, timeout: Duration) -> LayerProbeResult;
    /// Probes DNS resolution for `hostname`.
    async fn probe_dns(&self, hostname: &str, timeout: Duration) -> LayerProbeResult;
    /// Probes reachability of `target` beyond the local router.
    async fn probe_external(&self, target: &str, timeout: Duration) -> LayerProbeResult;
}

/// Default no-network [`NetworkProbe`] performing zero outbound traffic and containing no external targets.
#[derive(Debug, Clone, Copy, Default)]
pub struct DisabledNetworkProbe;

impl DisabledNetworkProbe {
    fn skipped(layer: &str) -> LayerProbeResult {
        LayerProbeResult {
            layer: layer.to_owned(),
            reachable: false,
            latency_ms: None,
            packet_loss_pct: None,
            measurement_context: "skipped_disabled".to_owned(),
            error_reason: Some(
                "Active network probes are disabled; no target configured.".to_owned(),
            ),
        }
    }
}

#[async_trait]
impl NetworkProbe for DisabledNetworkProbe {
    async fn probe_gateway(&self, _gateway: &str, _timeout: Duration) -> LayerProbeResult {
        Self::skipped("gateway")
    }

    async fn probe_dns(&self, _hostname: &str, _timeout: Duration) -> LayerProbeResult {
        Self::skipped("dns")
    }

    async fn probe_external(&self, _target: &str, _timeout: Duration) -> LayerProbeResult {
        Self::skipped("external")
    }
}

/// Classifies the likely network fault domain from three independent layer results.
pub fn classify_fault_domain(
    gateway: Option<&LayerProbeResult>,
    dns: Option<&LayerProbeResult>,
    external: Option<&LayerProbeResult>,
) -> NetworkFaultDomain {
    let gw = gateway.filter(|res| !is_skipped_layer(res));
    let dns = dns.filter(|res| !is_skipped_layer(res));
    let ext = external.filter(|res| !is_skipped_layer(res));

    if let Some(gw_res) = gw
        && !gw_res.reachable
    {
        return NetworkFaultDomain::Router;
    }

    match (gw, dns, ext) {
        (Some(g), Some(d), Some(e)) if g.reachable && d.reachable && e.reachable => {
            NetworkFaultDomain::None
        }
        (Some(g), Some(d), Some(e)) if g.reachable && !d.reachable && e.reachable => {
            NetworkFaultDomain::DnsProvider
        }
        (Some(g), Some(_), Some(e)) if g.reachable && !e.reachable => {
            NetworkFaultDomain::IspOrRemote
        }
        _ => NetworkFaultDomain::Unknown,
    }
}

fn is_skipped_layer(result: &LayerProbeResult) -> bool {
    result.measurement_context.starts_with("skipped_")
}

/// Returns `true` if any standard proxy environment variable is present and non-empty.
///
/// Discards values immediately so proxy URLs and credentials are never retained or emitted.
pub fn detect_proxy_env<I, K, V>(vars: I) -> bool
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    vars.into_iter().any(|(key, value)| {
        PROXY_ENV_KEYS.contains(&key.as_ref()) && !value.as_ref().trim().is_empty()
    })
}

/// Parses the IPv4 default gateway from `/proc/net/route` little-endian hex encoding.
pub fn parse_default_ipv4_gateway(route_content: &str) -> Option<String> {
    for line in route_content.lines().skip(1) {
        let mut fields = line.split_whitespace();
        let (Some(_iface), Some(destination), Some(gateway), Some(flags_hex)) =
            (fields.next(), fields.next(), fields.next(), fields.next())
        else {
            continue;
        };
        if destination != "00000000" || gateway == "00000000" {
            continue;
        }
        let Ok(flags) = u32::from_str_radix(flags_hex, 16) else {
            continue;
        };
        // Require RTF_UP (0x1) and RTF_GATEWAY (0x2).
        if (flags & 0x3) != 0x3 {
            continue;
        }
        if let Ok(raw) = u32::from_str_radix(gateway, 16) {
            return Some(Ipv4Addr::from(raw.to_le_bytes()).to_string());
        }
    }
    None
}

/// Collects local network baseline evidence and opt-in layer-separated probes.
#[derive(Clone)]
pub struct NetworkCollector {
    root: PathBuf,
    max_file_bytes: usize,
    runner: Arc<dyn ProbeRunner>,
    network_probe: Arc<dyn NetworkProbe>,
    proxy_configured: bool,
    dns_target: Option<String>,
    external_target: Option<String>,
}

impl fmt::Debug for NetworkCollector {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NetworkCollector")
            .field("root", &self.root)
            .field("max_file_bytes", &self.max_file_bytes)
            .field("proxy_configured", &self.proxy_configured)
            .finish_non_exhaustive()
    }
}

impl NetworkCollector {
    /// Creates a collector targeting `/` with [`SystemProbeRunner`] and [`DisabledNetworkProbe`].
    pub fn new() -> Self {
        let proxy_configured = detect_proxy_env(std::env::vars());
        Self::with_probes(
            "/",
            DEFAULT_MAX_FILE_BYTES,
            Arc::new(SystemProbeRunner),
            Arc::new(DisabledNetworkProbe),
        )
        .with_proxy_configured(proxy_configured)
    }

    /// Creates a fixture-isolated collector targeting `root` with [`NoopProbeRunner`] and [`DisabledNetworkProbe`].
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self::with_probes(
            root,
            max_file_bytes,
            Arc::new(NoopProbeRunner),
            Arc::new(DisabledNetworkProbe),
        )
    }

    /// Creates a collector with explicit command and network probe implementations.
    pub fn with_probes(
        root: impl Into<PathBuf>,
        max_file_bytes: usize,
        runner: Arc<dyn ProbeRunner>,
        network_probe: Arc<dyn NetworkProbe>,
    ) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
            runner,
            network_probe,
            proxy_configured: false,
            dns_target: None,
            external_target: None,
        }
    }

    /// Sets the boolean proxy-presence indicator without storing proxy URLs or credentials.
    #[must_use]
    pub fn with_proxy_configured(mut self, configured: bool) -> Self {
        self.proxy_configured = configured;
        self
    }

    /// Configures optional DNS and external target labels for an injected [`NetworkProbe`].
    #[must_use]
    pub fn with_probe_targets(
        mut self,
        dns_target: Option<String>,
        external_target: Option<String>,
    ) -> Self {
        self.dns_target = dns_target;
        self.external_target = external_target;
        self
    }
}

impl Default for NetworkCollector {
    fn default() -> Self {
        Self::new()
    }
}

struct LocalNetSnapshot {
    interfaces: Vec<String>,
    interface_details: Vec<Value>,
    default_gateway: Option<String>,
    ipv4_route_count: usize,
    ipv6_route_count: Option<usize>,
    dns_nameserver_count: Option<usize>,
    dns_nameservers_redacted: Vec<String>,
    nftables_module_loaded: bool,
}

#[async_trait]
impl Collector for NetworkCollector {
    fn id(&self) -> &'static str {
        "system.network"
    }

    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::Network
    }

    async fn collect(
        &self,
        _req: &ScanRequest,
        ctx: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let started = Instant::now();
        let scan_id = ctx.scan_id;
        let observed_at = now_unix_millis();
        let root = self.root.clone();
        let max_bytes = self.max_file_bytes;
        let proxy_configured = self.proxy_configured;

        let snapshot = collect_local_net_bounded(root, max_bytes, ctx.timeout_ms).await?;
        let mut records = snapshot.to_evidence(scan_id, observed_at, proxy_configured);

        self.collect_local_commands(scan_id, observed_at, started, ctx.timeout_ms, &mut records)
            .await;

        self.collect_layer_probes(
            ctx.allow_network_probes,
            snapshot.default_gateway.as_deref(),
            scan_id,
            observed_at,
            started,
            ctx.timeout_ms,
            &mut records,
        )
        .await;

        Ok(records)
    }
}

impl LocalNetSnapshot {
    fn to_evidence(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        proxy_configured: bool,
    ) -> Vec<Evidence> {
        let push_proc = |out: &mut Vec<Evidence>, key: &str, value: Value| {
            out.push(make_evidence_with_source(
                scan_id,
                "system.network",
                key,
                value,
                None,
                observed_at,
                EvidenceSource::Procfs,
            ));
        };
        let push_sys = |out: &mut Vec<Evidence>, key: &str, value: Value| {
            out.push(make_evidence_with_source(
                scan_id,
                "system.network",
                key,
                value,
                None,
                observed_at,
                EvidenceSource::Sysfs,
            ));
        };

        let mut out = Vec::with_capacity(11);
        push_proc(
            &mut out,
            "network.interface_count",
            json!(self.interfaces.len()),
        );
        push_proc(&mut out, "network.interfaces", json!(self.interfaces));
        push_sys(
            &mut out,
            "network.interface_details",
            json!(self.interface_details),
        );
        push_proc(
            &mut out,
            "network.ipv4_route_count",
            json!(self.ipv4_route_count),
        );
        push_proc(
            &mut out,
            "network.default_gateway_present",
            json!(self.default_gateway.is_some()),
        );
        push_proc(
            &mut out,
            "network.proxy_configured",
            json!(proxy_configured),
        );
        push_sys(
            &mut out,
            "network.nftables_module_loaded",
            json!(self.nftables_module_loaded),
        );

        if let Some(gateway) = &self.default_gateway {
            let (redacted, _) = redact_text(gateway);
            out.push(make_evidence_with_redaction(
                scan_id,
                "system.network",
                "network.default_gateway",
                json!(redacted),
                None,
                observed_at,
                EvidenceSource::Procfs,
                RedactionLevel::LocalOnly,
            ));
        }
        if let Some(ipv6_count) = self.ipv6_route_count {
            push_proc(&mut out, "network.ipv6_route_count", json!(ipv6_count));
        }
        if let Some(ns_count) = self.dns_nameserver_count {
            push_proc(&mut out, "network.dns_nameserver_count", json!(ns_count));
            out.push(make_evidence_with_redaction(
                scan_id,
                "system.network",
                "network.dns_nameservers",
                json!(self.dns_nameservers_redacted),
                None,
                observed_at,
                EvidenceSource::Procfs,
                RedactionLevel::LocalOnly,
            ));
        }
        out
    }
}

async fn collect_local_net_bounded(
    root: PathBuf,
    max_bytes: usize,
    timeout_ms: u64,
) -> Result<LocalNetSnapshot, AppError> {
    if timeout_ms == 0 {
        return Err(crate::collector_error(
            ld_domain::ErrorCode::InvalidArgument,
            "Collector timeout must be greater than zero milliseconds.",
            false,
        ));
    }
    let join = tokio::time::timeout(
        Duration::from_millis(timeout_ms),
        tokio::task::spawn_blocking(move || read_local_net(&root, max_bytes)),
    )
    .await;
    match join {
        Ok(Ok(res)) => res,
        Ok(Err(_)) => Err(crate::collector_error(
            ld_domain::ErrorCode::CollectorFailed,
            "Collector worker task terminated unexpectedly.",
            false,
        )),
        Err(_) => Err(crate::collector_error(
            ld_domain::ErrorCode::OperationTimeout,
            "Collector execution exceeded its timeout budget.",
            true,
        )),
    }
}

fn read_local_net(root: &Path, max_bytes: usize) -> Result<LocalNetSnapshot, AppError> {
    let raw_dev = read_bounded_file(&root.join("proc/net/dev"), max_bytes)?;
    let mut interfaces: Vec<String> = raw_dev
        .lines()
        .filter_map(|line| {
            let (name, _) = line.split_once(':')?;
            let trimmed = name.trim();
            (!trimmed.is_empty() && trimmed != "lo").then(|| trimmed.to_owned())
        })
        .collect();
    interfaces.sort();
    interfaces.truncate(MAX_NET_INTERFACES);

    let interface_details = read_interface_details(root, max_bytes);

    let (default_gateway, ipv4_route_count) =
        match read_optional_trimmed(&root.join("proc/net/route"), max_bytes) {
            Ok(Some(route_raw)) => (
                parse_default_ipv4_gateway(&route_raw),
                route_raw
                    .lines()
                    .skip(1)
                    .filter(|l| !l.trim().is_empty())
                    .count(),
            ),
            _ => (None, 0),
        };

    let ipv6_route_count = read_optional_trimmed(&root.join("proc/net/ipv6_route"), max_bytes)
        .ok()
        .flatten()
        .map(|raw| raw.lines().filter(|l| !l.trim().is_empty()).count());

    let (dns_nameserver_count, dns_nameservers_redacted) =
        match read_optional_trimmed(&root.join("etc/resolv.conf"), max_bytes) {
            Ok(Some(resolv_raw)) => {
                let servers: Vec<String> = resolv_raw
                    .lines()
                    .filter_map(|line| {
                        let trimmed = line.trim();
                        if trimmed.starts_with('#') {
                            return None;
                        }
                        let rest = trimmed.strip_prefix("nameserver")?.trim();
                        (!rest.is_empty()).then(|| redact_text(rest).0)
                    })
                    .take(MAX_NAMESERVERS)
                    .collect();
                (Some(servers.len()), servers)
            }
            _ => (None, Vec::new()),
        };

    let nftables_module_loaded = root.join("sys/module/nftables").is_dir();

    Ok(LocalNetSnapshot {
        interfaces,
        interface_details,
        default_gateway,
        ipv4_route_count,
        ipv6_route_count,
        dns_nameserver_count,
        dns_nameservers_redacted,
        nftables_module_loaded,
    })
}

fn read_interface_details(root: &Path, max_bytes: usize) -> Vec<Value> {
    let DirEntries::Ready(entries) =
        read_dir_sorted(&root.join("sys/class/net"), MAX_NET_INTERFACES)
    else {
        return Vec::new();
    };
    let mut details = Vec::new();
    for (name, path) in entries {
        if name == "lo" {
            continue;
        }
        // Intentionally skip sys/class/net/<iface>/address so MACs never enter Public evidence.
        let operstate = read_optional_trimmed(&path.join("operstate"), max_bytes)
            .ok()
            .flatten();
        let speed_mbps = read_optional_trimmed(&path.join("speed"), max_bytes)
            .ok()
            .flatten()
            .and_then(|s| s.parse::<i64>().ok());
        let carrier = read_optional_trimmed(&path.join("carrier"), max_bytes)
            .ok()
            .flatten()
            .and_then(|s| match s.as_str() {
                "1" => Some(true),
                "0" => Some(false),
                _ => None,
            });
        let arp_type = read_optional_trimmed(&path.join("type"), max_bytes)
            .ok()
            .flatten()
            .and_then(|s| s.parse::<u32>().ok());
        details.push(json!({
            "name": name,
            "operstate": operstate,
            "speed_mbps": speed_mbps,
            "carrier": carrier,
            "arp_type": arp_type,
        }));
    }
    details
}

impl NetworkCollector {
    async fn collect_local_commands(
        &self,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) {
        let ufw_status =
            match resolve_allowlisted_binary(&self.root, &["/usr/sbin/ufw", "/usr/bin/ufw"]) {
                Some(ufw) => {
                    let out = self
                        .run_local_cmd(ufw, &["status"], started, timeout_ms)
                        .await;
                    emit_probe_evidence(
                        records,
                        scan_id,
                        self.id(),
                        "network.ufw",
                        &out,
                        observed_at,
                    );
                    classify_ufw_status(&out)
                }
                None => "tool_missing",
            };
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "network.firewall_status",
            json!(ufw_status),
            None,
            observed_at,
            EvidenceSource::Command,
        ));

        self.collect_redacted_cmd(
            &["/usr/sbin/ip", "/usr/bin/ip"],
            &["-j", "addr"],
            "network.ip_addr",
            "network.ip_addr_redacted",
            scan_id,
            observed_at,
            started,
            timeout_ms,
            records,
        )
        .await;
        self.collect_redacted_cmd(
            &["/usr/bin/nmcli"],
            &["-t", "-f", "DEVICE,TYPE,STATE", "device", "status"],
            "network.nmcli",
            "network.nmcli_status",
            scan_id,
            observed_at,
            started,
            timeout_ms,
            records,
        )
        .await;
    }

    async fn run_local_cmd(
        &self,
        program: &'static str,
        args: &[&str],
        started: Instant,
        timeout_ms: u64,
    ) -> ProbeOutput {
        run_probe_bounded(
            self.runner.as_ref(),
            ProbeRequest {
                program,
                args: args.iter().map(|s| (*s).to_owned()).collect(),
                timeout: DEFAULT_PROBE_TIMEOUT,
                max_output_bytes: DEFAULT_MAX_PROBE_OUTPUT_BYTES,
                capture_version_args: None,
            },
            started,
            timeout_ms,
        )
        .await
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_redacted_cmd(
        &self,
        candidates: &[&'static str],
        args: &[&str],
        probe_id: &str,
        evidence_key: &str,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) {
        let Some(program) = resolve_allowlisted_binary(&self.root, candidates) else {
            return;
        };
        let out = self.run_local_cmd(program, args, started, timeout_ms).await;
        emit_probe_evidence(records, scan_id, self.id(), probe_id, &out, observed_at);
        if out.status == ProbeStatus::Ok {
            let (redacted, _) = redact_text(&out.stdout);
            records.push(make_evidence_with_redaction(
                scan_id,
                self.id(),
                evidence_key,
                json!(redacted),
                None,
                observed_at,
                EvidenceSource::Command,
                RedactionLevel::LocalOnly,
            ));
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn collect_layer_probes(
        &self,
        allow_network_probes: bool,
        default_gateway: Option<&str>,
        scan_id: ScanId,
        observed_at: UnixMillis,
        started: Instant,
        timeout_ms: u64,
        records: &mut Vec<Evidence>,
    ) {
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "network.active_probes_enabled",
            json!(allow_network_probes),
            None,
            observed_at,
            EvidenceSource::Command,
        ));

        if !allow_network_probes {
            for layer in ["gateway", "dns", "external"] {
                records.push(make_evidence_with_source(
                    scan_id,
                    self.id(),
                    &format!("network.layer.{layer}.status"),
                    json!("skipped_offline_default"),
                    None,
                    observed_at,
                    EvidenceSource::Command,
                ));
            }
            records.push(make_evidence_with_source(
                scan_id,
                self.id(),
                "network.dns.status",
                json!("skipped_offline_default"),
                None,
                observed_at,
                EvidenceSource::Command,
            ));
            records.push(make_evidence_with_source(
                scan_id,
                self.id(),
                "network.fault_domain",
                json!(NetworkFaultDomain::Unknown.as_str()),
                None,
                observed_at,
                EvidenceSource::Command,
            ));
            return;
        }

        let gw_res = self
            .run_layer_if_budget(default_gateway, started, timeout_ms, "gateway")
            .await;
        let dns_res = self
            .run_layer_if_budget(
                Some(self.dns_target.as_deref().unwrap_or("")),
                started,
                timeout_ms,
                "dns",
            )
            .await;
        let ext_res = self
            .run_layer_if_budget(
                Some(self.external_target.as_deref().unwrap_or("")),
                started,
                timeout_ms,
                "external",
            )
            .await;

        emit_layer_evidence(
            records,
            scan_id,
            self.id(),
            "gateway",
            gw_res.as_ref(),
            observed_at,
        );
        let dns_status = emit_layer_evidence(
            records,
            scan_id,
            self.id(),
            "dns",
            dns_res.as_ref(),
            observed_at,
        )
        .to_owned();
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "network.dns.status",
            json!(dns_status),
            None,
            observed_at,
            EvidenceSource::Command,
        ));
        emit_layer_evidence(
            records,
            scan_id,
            self.id(),
            "external",
            ext_res.as_ref(),
            observed_at,
        );

        let domain = classify_fault_domain(gw_res.as_ref(), dns_res.as_ref(), ext_res.as_ref());
        records.push(make_evidence_with_source(
            scan_id,
            self.id(),
            "network.fault_domain",
            json!(domain.as_str()),
            None,
            observed_at,
            EvidenceSource::Command,
        ));
    }

    async fn run_layer_if_budget(
        &self,
        target: Option<&str>,
        started: Instant,
        timeout_ms: u64,
        layer: &str,
    ) -> Option<LayerProbeResult> {
        let target = target?;
        let budget = Duration::from_millis(timeout_ms)
            .saturating_sub(started.elapsed())
            .min(DEFAULT_PROBE_TIMEOUT);
        if budget.is_zero() {
            return None;
        }
        let result = match layer {
            "gateway" => self.network_probe.probe_gateway(target, budget).await,
            "dns" => self.network_probe.probe_dns(target, budget).await,
            _ => self.network_probe.probe_external(target, budget).await,
        };
        Some(result)
    }
}

fn emit_layer_evidence<'a>(
    records: &mut Vec<Evidence>,
    scan_id: ScanId,
    collector_id: &str,
    layer: &str,
    result: Option<&'a LayerProbeResult>,
    observed_at: UnixMillis,
) -> &'a str {
    let prefix = format!("network.layer.{layer}");
    let Some(res) = result else {
        records.push(make_evidence_with_source(
            scan_id,
            collector_id,
            &format!("{prefix}.status"),
            json!("not_detected"),
            None,
            observed_at,
            EvidenceSource::Command,
        ));
        return "not_detected";
    };

    let status = if is_skipped_layer(res) {
        res.measurement_context.as_str()
    } else if res.reachable {
        "reachable"
    } else {
        "unreachable"
    };

    records.push(make_evidence_with_source(
        scan_id,
        collector_id,
        &format!("{prefix}.status"),
        json!(status),
        None,
        observed_at,
        EvidenceSource::Command,
    ));
    if let Some(latency) = res.latency_ms {
        records.push(make_evidence_with_source(
            scan_id,
            collector_id,
            &format!("{prefix}.latency_ms"),
            json!(latency),
            Some("ms"),
            observed_at,
            EvidenceSource::Command,
        ));
    }
    if let Some(loss) = res.packet_loss_pct {
        records.push(make_evidence_with_source(
            scan_id,
            collector_id,
            &format!("{prefix}.packet_loss_pct"),
            json!(loss),
            Some("pct"),
            observed_at,
            EvidenceSource::Command,
        ));
    }
    records.push(make_evidence_with_source(
        scan_id,
        collector_id,
        &format!("{prefix}.measurement_context"),
        json!(redact_text(&res.measurement_context).0),
        None,
        observed_at,
        EvidenceSource::Command,
    ));
    if let Some(reason) = &res.error_reason {
        records.push(make_evidence_with_source(
            scan_id,
            collector_id,
            &format!("{prefix}.error_reason"),
            json!(redact_text(reason).0),
            None,
            observed_at,
            EvidenceSource::Command,
        ));
    }
    status
}

fn classify_ufw_status(output: &ProbeOutput) -> &'static str {
    match output.status {
        ProbeStatus::Ok => {
            let lower = output.stdout.to_ascii_lowercase();
            if lower.contains("status: active") {
                "active"
            } else if lower.contains("status: inactive") {
                "inactive"
            } else {
                "available"
            }
        }
        ProbeStatus::PermissionDenied => "permission_denied",
        ProbeStatus::NonZeroExit => {
            let lower = output.stderr.to_ascii_lowercase();
            if lower.contains("root") || lower.contains("permission") || lower.contains("denied") {
                "permission_denied"
            } else {
                "unavailable"
            }
        }
        other => other.as_str(),
    }
}
