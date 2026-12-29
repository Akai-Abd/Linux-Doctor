//! Fixture-based tests for Hardware, CPU/Memory, Audio, and Storage collectors.

use async_trait::async_trait;
use ld_collectors::audio::AudioCollector;
use ld_collectors::cpu_memory::CpuMemoryCollector;
use ld_collectors::hardware::HardwareCollector;
use ld_collectors::probe::{
    ProbeOutput, ProbeRequest, ProbeRunner, ProbeStatus, validate_probe_request,
};
use ld_collectors::storage::{
    FilesystemRepairPrecondition, StorageCollector, check_filesystem_repair_preconditions,
};
use ld_collectors::{Collector, CollectorContext};
use ld_domain::{
    DiagnosticCategory, Evidence, EvidenceSource, RedactionLevel, ScanId, ScanRequest, ScanScope,
};
use serde_json::json;
use std::collections::HashMap;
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
            "ld-core-collectors-{label}-{}-{seq}",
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

    fn mkdir(&self, rel: &str) {
        fs::create_dir_all(self.0.join(rel)).unwrap();
    }

    fn symlink(&self, target: &str, rel: &str) {
        let full = self.0.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        std::os::unix::fs::symlink(target, full).unwrap();
    }
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        restore_dir_perms(&self.0);
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn restore_dir_perms(dir: &std::path::Path) {
    if let Ok(meta) = fs::symlink_metadata(dir)
        && meta.is_dir()
    {
        let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o755));
        if let Ok(entries) = fs::read_dir(dir) {
            for entry in entries.flatten() {
                let path = entry.path();
                if let Ok(child_meta) = fs::symlink_metadata(&path) {
                    if child_meta.is_dir() {
                        restore_dir_perms(&path);
                    } else if child_meta.is_file() {
                        let _ = fs::set_permissions(&path, fs::Permissions::from_mode(0o644));
                    }
                }
            }
        }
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

fn req(category: DiagnosticCategory) -> ScanRequest {
    ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![category],
            device_ids: vec![],
        },
        requested_collectors: vec![],
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
        allow_network_probes: false,
    }
}

fn ctx() -> CollectorContext {
    CollectorContext {
        scan_id: ScanId::new(),
        timeout_ms: 5_000,
        local_sensitive_collection: false,
        allow_network_probes: false,
    }
}

fn find_ev<'a>(evidence: &'a [Evidence], key: &str) -> &'a Evidence {
    evidence
        .iter()
        .find(|item| item.key == key)
        .unwrap_or_else(|| {
            panic!(
                "missing evidence key {key:?}; got keys: {:?}",
                evidence.iter().map(|e| &e.key).collect::<Vec<_>>()
            )
        })
}

struct MockProbeRunner {
    responses: HashMap<String, ProbeOutput>,
    recorded: Mutex<Vec<(String, Vec<String>)>>,
}

impl MockProbeRunner {
    fn new(responses: Vec<(String, ProbeOutput)>) -> Self {
        Self {
            responses: responses.into_iter().collect(),
            recorded: Mutex::new(Vec::new()),
        }
    }

    fn calls(&self) -> Vec<(String, Vec<String>)> {
        self.recorded.lock().unwrap().clone()
    }
}

fn probe_ok(stdout: &str) -> ProbeOutput {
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

fn probe_status(
    status: ProbeStatus,
    exit_code: Option<i32>,
    stderr: &str,
    reason: &str,
) -> ProbeOutput {
    ProbeOutput {
        status,
        exit_code,
        stdout: String::new(),
        stderr: stderr.to_owned(),
        truncated: false,
        duration_ms: 2,
        tool_version: None,
        reason: Some(reason.to_owned()),
    }
}

#[async_trait]
impl ProbeRunner for MockProbeRunner {
    async fn run(&self, request: ProbeRequest) -> ProbeOutput {
        if let Err(reason) = validate_probe_request(&request) {
            panic!(
                "invalid probe request for {} {:?}: {reason}",
                request.program, request.args
            );
        }
        self.recorded
            .lock()
            .unwrap()
            .push((request.program.to_owned(), request.args.clone()));
        let key = format!("{} {}", request.program, request.args.join(" "));
        if let Some(out) = self.responses.get(&key) {
            return out.clone();
        }
        if let Some(out) = self.responses.get(request.program) {
            return out.clone();
        }
        probe_status(
            ProbeStatus::ToolMissing,
            None,
            "",
            "Unmocked probe in fixture.",
        )
    }
}

fn seed_hardware_fixture(root: &TempRoot) {
    root.write("sys/class/dmi/id/sys_vendor", "Synthetic Corp\n");
    root.write("sys/class/dmi/id/product_name", "ThinkBox 14\n");
    root.write("sys/class/dmi/id/board_vendor", "BoardWorks\n");
    root.write("sys/class/dmi/id/board_name", "BW-42\n");
    root.write("sys/class/dmi/id/bios_version", "1.2.3\n");
    root.write(
        "sys/class/dmi/id/product_serial",
        "SECRET-PROD-SERIAL-999\n",
    );
    root.write(
        "sys/class/dmi/id/product_uuid",
        "11111111-2222-3333-4444-555555555555\n",
    );
    root.write("sys/class/dmi/id/board_serial", "SECRET-BOARD-SERIAL-888\n");
    root.write(
        "sys/class/dmi/id/chassis_asset_tag",
        "SECRET-ASSET-TAG-777\n",
    );

    root.write("sys/bus/pci/devices/0000:00:02.0/vendor", "0x8086\n");
    root.write("sys/bus/pci/devices/0000:00:02.0/device", "0x9a49\n");
    root.write("sys/bus/pci/devices/0000:00:02.0/class", "0x030000\n");
    root.symlink(
        "../../../bus/pci/drivers/i915",
        "sys/bus/pci/devices/0000:00:02.0/driver",
    );
    root.write("sys/bus/pci/devices/0000:01:00.0/vendor", "0x10de\n");
    root.write("sys/bus/pci/devices/0000:01:00.0/device", "0x25a2\n");
    root.write("sys/bus/pci/devices/0000:01:00.0/class", "0x030200\n");

    root.write("sys/bus/usb/devices/1-2/idVendor", "046d\n");
    root.write("sys/bus/usb/devices/1-2/idProduct", "c52b\n");
    root.write("sys/bus/usb/devices/1-2/product", "USB Receiver\n");
    root.write("sys/bus/usb/devices/1-2:1.0/bInterfaceClass", "03\n");

    root.write("sys/class/power_supply/BAT0/type", "Battery\n");
    root.write("sys/class/power_supply/BAT0/status", "Discharging\n");
    root.write("sys/class/power_supply/BAT0/capacity", "74\n");
    root.write("sys/class/power_supply/BAT0/cycle_count", "123\n");

    root.write("sys/class/hwmon/hwmon0/name", "coretemp\n");
    root.write("sys/class/hwmon/hwmon0/temp1_label", "Package id 0\n");
    root.write("sys/class/hwmon/hwmon0/temp1_input", "47000\n");
    root.write("sys/class/hwmon/hwmon0/fan1_input", "2100\n");

    root.mkdir("sys/class/sound/card0");
    root.mkdir("sys/class/net/eth0");
    root.mkdir("sys/class/drm/card0");
    root.mkdir("sys/class/block/sda");
}

#[tokio::test]
async fn hardware_collector_reads_safe_dmi_and_never_emits_serials_or_uuids() {
    let root = TempRoot::new("hw-dmi");
    seed_hardware_fixture(&root);

    let collector = HardwareCollector::with_root(&root.0, 64 * 1024);
    assert_eq!(collector.id(), "system.hardware");
    assert_eq!(collector.category(), DiagnosticCategory::System);

    let evidence = collector
        .collect(&req(DiagnosticCategory::System), &ctx())
        .await
        .unwrap();

    assert_eq!(find_ev(&evidence, "hardware.dmi.status").value, "available");
    assert_eq!(
        find_ev(&evidence, "hardware.dmi.sys_vendor").value,
        "Synthetic Corp"
    );
    assert_eq!(
        find_ev(&evidence, "hardware.dmi.product_name").value,
        "ThinkBox 14"
    );
    assert_eq!(
        find_ev(&evidence, "hardware.dmi.board_vendor").value,
        "BoardWorks"
    );
    assert_eq!(find_ev(&evidence, "hardware.dmi.board_name").value, "BW-42");
    assert_eq!(
        find_ev(&evidence, "hardware.dmi.bios_version").value,
        "1.2.3"
    );

    let serialized = serde_json::to_string(&evidence).unwrap();
    for forbidden in [
        "product_serial",
        "product_uuid",
        "board_serial",
        "chassis_asset_tag",
        "SECRET-PROD-SERIAL-999",
        "11111111-2222-3333-4444-555555555555",
        "SECRET-BOARD-SERIAL-888",
        "SECRET-ASSET-TAG-777",
    ] {
        assert!(
            !serialized.contains(forbidden),
            "leaked forbidden token {forbidden}"
        );
    }

    assert_eq!(find_ev(&evidence, "hardware.pci.status").value, "available");
    let unbound = find_ev(&evidence, "hardware.pci.unbound_devices")
        .value
        .as_array()
        .unwrap();
    assert_eq!(unbound.len(), 1);
    assert_eq!(unbound[0]["slot"], "0000:01:00.0");
    assert_eq!(unbound[0]["status"], "driver_failure_candidate");

    assert_hardware_peripherals(&evidence);
}

fn assert_hardware_peripherals(evidence: &[Evidence]) {
    let usb = find_ev(evidence, "hardware.usb.devices")
        .value
        .as_array()
        .unwrap();
    assert_eq!(usb.len(), 1);
    assert_eq!(usb[0]["product"], "USB Receiver");

    let power = find_ev(evidence, "hardware.power_supply.devices")
        .value
        .as_array()
        .unwrap();
    assert_eq!(power.len(), 1);
    assert_eq!(power[0]["capacity"], 74);
    assert_eq!(power[0]["cycle_count"], 123);

    let hwmon = find_ev(evidence, "hardware.hwmon.sensors")
        .value
        .as_array()
        .unwrap();
    assert_eq!(hwmon.len(), 1);
    assert_eq!(hwmon[0]["temperatures"][0]["millicelsius"], 47000);
    assert_eq!(hwmon[0]["fans"][0]["rpm"], 2100);

    let classes = &find_ev(evidence, "hardware.device_classes").value;
    assert_eq!(classes["audio"], "available");
    assert_eq!(classes["net"], "available");
    assert_eq!(classes["display"], "available");
    assert_eq!(classes["storage"], "available");
    assert_eq!(classes["bluetooth"], "not_detected");
    assert_eq!(classes["input"], "not_detected");
    assert_eq!(classes["video"], "not_detected");
}

#[tokio::test]
async fn hardware_collector_reports_not_detected_and_permission_denied_non_fatally() {
    let empty_root = TempRoot::new("hw-empty");
    let evidence = HardwareCollector::with_root(&empty_root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::System), &ctx())
        .await
        .unwrap();
    assert_eq!(
        find_ev(&evidence, "hardware.dmi.status").value,
        "not_detected"
    );
    assert_eq!(
        find_ev(&evidence, "hardware.pci.status").value,
        "not_detected"
    );
    assert_eq!(
        find_ev(&evidence, "hardware.usb.status").value,
        "not_detected"
    );
    assert_eq!(
        find_ev(&evidence, "hardware.power_supply.status").value,
        "not_detected"
    );
    assert_eq!(
        find_ev(&evidence, "hardware.hwmon.status").value,
        "not_detected"
    );

    if is_running_as_root() {
        return;
    }

    let denied_root = TempRoot::new("hw-denied");
    denied_root.mkdir("sys/class/dmi/id");
    fs::set_permissions(
        denied_root.0.join("sys/class/dmi/id"),
        fs::Permissions::from_mode(0o000),
    )
    .unwrap();
    let evidence = HardwareCollector::with_root(&denied_root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::System), &ctx())
        .await
        .unwrap();
    assert_eq!(
        find_ev(&evidence, "hardware.dmi.status").value,
        "permission_denied"
    );
}

fn seed_cpu_memory_fixture(root: &TempRoot) {
    root.write(
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Fixture CPU\n\nprocessor\t: 1\nmodel name\t: Fixture CPU\n",
    );
    root.write(
        "proc/meminfo",
        "MemTotal: 16384 kB\nMemAvailable: 8192 kB\nSwapTotal: 2048 kB\nSwapFree: 1024 kB\n",
    );
    root.write("proc/loadavg", "1.25 0.75 0.50 2/300 4321\n");
    root.write(
        "sys/devices/system/cpu/cpu0/cpufreq/scaling_governor",
        "powersave\n",
    );
    root.write(
        "sys/devices/system/cpu/cpu0/cpufreq/scaling_cur_freq",
        "2400000\n",
    );
    root.write(
        "proc/pressure/cpu",
        "some avg10=1.50 avg60=0.80 avg300=0.40 total=1000\n",
    );
    root.write(
        "proc/pressure/memory",
        "some avg10=0.25 avg60=0.10 avg300=0.05 total=200\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=0\n",
    );
    root.mkdir("sys/block/zram0");
    root.mkdir("sys/block/sda");
    root.write(
        "sys/devices/system/cpu/cpu0/thermal_throttle/core_throttle_count",
        "3\n",
    );
    root.write(
        "sys/devices/system/cpu/cpu1/thermal_throttle/core_throttle_count",
        "2\n",
    );
}

#[tokio::test]
async fn cpu_memory_collector_emits_extended_metrics_and_honesty_invariants() {
    let root = TempRoot::new("cpumem");
    seed_cpu_memory_fixture(&root);

    let ev_no_probe = CpuMemoryCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::CpuMemory), &ctx())
        .await
        .unwrap();
    assert!(ev_no_probe.iter().all(|item| {
        item.source == EvidenceSource::Procfs && item.redaction == RedactionLevel::Public
    }));
    assert_eq!(find_ev(&ev_no_probe, "cpu.model").value, "Fixture CPU");
    assert_eq!(find_ev(&ev_no_probe, "cpu.logical_cores").value, 2);
    assert_eq!(
        find_ev(&ev_no_probe, "memory.total_bytes").value,
        16_384_u64 * 1024
    );
    assert_eq!(
        find_ev(&ev_no_probe, "memory.available_bytes").value,
        8_192_u64 * 1024
    );
    assert_eq!(
        find_ev(&ev_no_probe, "memory.swap_total_bytes").value,
        2_048_u64 * 1024
    );
    assert_eq!(
        find_ev(&ev_no_probe, "memory.swap_free_bytes").value,
        1_024_u64 * 1024
    );
    assert_eq!(find_ev(&ev_no_probe, "cpu.load_avg_1m").value, 1.25);
    assert_eq!(find_ev(&ev_no_probe, "cpu.load_avg_5m").value, 0.75);
    assert_eq!(find_ev(&ev_no_probe, "cpu.load_avg_15m").value, 0.5);
    assert_eq!(
        find_ev(&ev_no_probe, "cpu.scaling_governor").value,
        "powersave"
    );
    assert_eq!(find_ev(&ev_no_probe, "cpu.freq_khz").value, 2_400_000_u64);
    assert_eq!(find_ev(&ev_no_probe, "cpu.pressure_some_avg10").value, 1.5);
    assert_eq!(
        find_ev(&ev_no_probe, "memory.pressure_some_avg10").value,
        0.25
    );
    assert_eq!(
        find_ev(&ev_no_probe, "memory.zram_devices").value,
        json!(["zram0"])
    );
    assert_eq!(
        find_ev(&ev_no_probe, "cpu.thermal_throttle_events").value,
        5_u64
    );
    assert_eq!(
        find_ev(&ev_no_probe, "memory.oom_killer_events").value,
        "tool_missing"
    );
    assert_eq!(
        find_ev(&ev_no_probe, "memory.physical_ram_health_proven").value,
        false
    );
    assert_eq!(
        find_ev(&ev_no_probe, "memory.stress_test_opt_in_only").value,
        true
    );
}

#[tokio::test]
async fn cpu_memory_collector_reports_oom_probe_counts_and_permission_denied() {
    let root = TempRoot::new("cpumem-oom");
    seed_cpu_memory_fixture(&root);
    root.write("usr/bin/journalctl", "");

    let ok_runner = Arc::new(MockProbeRunner::new(vec![(
        "/usr/bin/journalctl".to_owned(),
        probe_ok(
            "Dec 28 08:00:00 host kernel: Out of memory: Killed process 42 (foo)\n\
             Dec 28 08:01:00 host kernel: normal boot line\n\
             Dec 28 08:02:00 host kernel: Killed process 99 (bar)\n",
        ),
    )]));
    let ev_oom = CpuMemoryCollector::with_probe_runner(&root.0, 64 * 1024, ok_runner)
        .collect(&req(DiagnosticCategory::CpuMemory), &ctx())
        .await
        .unwrap();
    assert_eq!(find_ev(&ev_oom, "memory.oom_killer_events").value, 2_u64);
    assert_eq!(
        find_ev(&ev_oom, "memory.physical_ram_health_proven").value,
        false
    );
    assert_eq!(
        find_ev(&ev_oom, "memory.stress_test_opt_in_only").value,
        true
    );

    let denied_runner = Arc::new(MockProbeRunner::new(vec![(
        "/usr/bin/journalctl".to_owned(),
        probe_status(
            ProbeStatus::PermissionDenied,
            None,
            "Permission denied",
            "User lacks journal access.",
        ),
    )]));
    let ev_denied = CpuMemoryCollector::with_probe_runner(&root.0, 64 * 1024, denied_runner)
        .collect(&req(DiagnosticCategory::CpuMemory), &ctx())
        .await
        .unwrap();
    assert_eq!(
        find_ev(&ev_denied, "memory.oom_killer_events").value,
        "permission_denied"
    );
}

fn seed_audio_fixture(root: &TempRoot) {
    root.write(
        "proc/asound/cards",
        " 0 [PCH]: HDA-Intel - HDA Intel PCH at /home/alice\n\
         1 [Headset]: Bluetooth - BT Headset\n",
    );
    root.write("usr/bin/pactl", "");
    root.write("usr/bin/pw-cli", "");
    root.write("usr/bin/systemctl", "");
}

#[tokio::test]
async fn audio_collector_combines_alsa_and_optional_probes_non_fatally() {
    let root = TempRoot::new("audio");
    seed_audio_fixture(&root);

    let runner = Arc::new(MockProbeRunner::new(vec![
        (
            "/usr/bin/pactl info".to_owned(),
            probe_ok(
                "Server Name: PulseAudio (on PipeWire 1.0.5)\n\
                 Default Sink: alsa_output.pci-0000_00_1f.3.analog-stereo\n\
                 Default Source: alsa_input.pci-0000_00_1f.3.analog-stereo\n",
            ),
        ),
        (
            "/usr/bin/pactl get-sink-mute alsa_output.pci-0000_00_1f.3.analog-stereo".to_owned(),
            probe_ok("Mute: yes\n"),
        ),
        (
            "/usr/bin/pactl get-source-mute alsa_input.pci-0000_00_1f.3.analog-stereo".to_owned(),
            probe_ok("Mute: no\n"),
        ),
        (
            "/usr/bin/pactl list cards short".to_owned(),
            probe_ok("42\tbluez_card.AA_BB_CC_DD_EE_FF\tmodule-bluez5-device.c\n"),
        ),
        (
            "/usr/bin/pw-cli info 0".to_owned(),
            probe_ok("id: 0\n\ttype: PipeWire:Interface:Core/4\n"),
        ),
        (
            "/usr/bin/systemctl --user is-active pipewire pipewire-pulse wireplumber".to_owned(),
            probe_ok("active\nactive\nactive\n"),
        ),
    ]));

    let evidence = AudioCollector::with_probe_runner(&root.0, 64 * 1024, runner)
        .collect(&req(DiagnosticCategory::Audio), &ctx())
        .await
        .unwrap();

    assert_eq!(find_ev(&evidence, "audio.alsa_cards_count").value, 2);
    let cards_json = serde_json::to_string(&find_ev(&evidence, "audio.alsa_cards").value).unwrap();
    assert!(!cards_json.contains("/home/alice"));
    assert!(cards_json.contains("[HOME_PATH]"));
    assert_eq!(find_ev(&evidence, "audio.pipewire_available").value, true);
    assert_eq!(find_ev(&evidence, "audio.pulseaudio_available").value, true);
    assert_eq!(
        find_ev(&evidence, "audio.default_sink").value,
        "alsa_output.pci-0000_00_1f.3.analog-stereo"
    );
    assert_eq!(find_ev(&evidence, "audio.default_sink_muted").value, true);
    assert_eq!(
        find_ev(&evidence, "audio.default_source").value,
        "alsa_input.pci-0000_00_1f.3.analog-stereo"
    );
    assert_eq!(
        find_ev(&evidence, "audio.default_source_muted").value,
        false
    );
    assert_eq!(find_ev(&evidence, "audio.bluetooth_card_count").value, 1);
    assert_eq!(
        find_ev(&evidence, "audio.user_service_states").value,
        json!({
            "pipewire": "active",
            "pipewire-pulse": "active",
            "wireplumber": "active"
        })
    );
    assert_eq!(
        find_ev(&evidence, "service.user.pipewire.active").value,
        true
    );
    assert_eq!(
        find_ev(&evidence, "audio.audible_output_verified").value,
        false
    );
}

#[tokio::test]
async fn audio_collector_handles_partial_probe_failures_non_fatally() {
    let root = TempRoot::new("audio-partial");
    seed_audio_fixture(&root);

    let partial_runner = Arc::new(MockProbeRunner::new(vec![
        (
            "/usr/bin/pactl info".to_owned(),
            probe_status(
                ProbeStatus::PermissionDenied,
                None,
                "Connection refused",
                "Cannot connect to audio server.",
            ),
        ),
        (
            "/usr/bin/pw-cli info 0".to_owned(),
            probe_status(ProbeStatus::ToolMissing, None, "", "pw-cli missing."),
        ),
        (
            "/usr/bin/systemctl --user is-active pipewire pipewire-pulse wireplumber".to_owned(),
            probe_status(
                ProbeStatus::PermissionDenied,
                None,
                "Failed to connect to bus",
                "User session bus inaccessible.",
            ),
        ),
    ]));
    let ev_partial = AudioCollector::with_probe_runner(&root.0, 64 * 1024, partial_runner)
        .collect(&req(DiagnosticCategory::Audio), &ctx())
        .await
        .unwrap();
    assert_eq!(find_ev(&ev_partial, "audio.alsa_cards_count").value, 2);
    assert_eq!(
        find_ev(&ev_partial, "audio.pulseaudio_available").value,
        "permission_denied"
    );
    assert_eq!(
        find_ev(&ev_partial, "audio.pipewire_available").value,
        "tool_missing"
    );
    assert_eq!(
        find_ev(&ev_partial, "audio.user_service_states").value,
        "permission_denied"
    );
    assert!(
        !ev_partial
            .iter()
            .any(|ev| ev.key == "service.user.pipewire.active"),
        "must not emit service.user.pipewire.active on permission_denied"
    );
    assert_eq!(
        find_ev(&ev_partial, "audio.audible_output_verified").value,
        false
    );
}

#[tokio::test]
async fn audio_collector_emits_pipewire_inactive_when_unit_explicitly_inactive() {
    let root = TempRoot::new("audio-inactive");
    seed_audio_fixture(&root);

    let runner = Arc::new(MockProbeRunner::new(vec![(
        "/usr/bin/systemctl --user is-active pipewire pipewire-pulse wireplumber".to_owned(),
        ProbeOutput {
            status: ProbeStatus::NonZeroExit,
            exit_code: Some(3),
            stdout: "inactive\nactive\nactive\n".to_owned(),
            stderr: String::new(),
            truncated: false,
            duration_ms: 2,
            tool_version: None,
            reason: None,
        },
    )]));

    let evidence = AudioCollector::with_probe_runner(&root.0, 64 * 1024, runner)
        .collect(&req(DiagnosticCategory::Audio), &ctx())
        .await
        .unwrap();

    assert_eq!(
        find_ev(&evidence, "service.user.pipewire.active").value,
        false
    );
}

#[tokio::test]
async fn audio_collector_omits_pipewire_active_when_unit_is_not_found() {
    let root = TempRoot::new("audio-not-found");
    seed_audio_fixture(&root);

    let runner = Arc::new(MockProbeRunner::new(vec![(
        "/usr/bin/systemctl --user is-active pipewire pipewire-pulse wireplumber".to_owned(),
        ProbeOutput {
            status: ProbeStatus::NonZeroExit,
            exit_code: Some(4),
            stdout: "not-found\ninactive\nnot-found\n".to_owned(),
            stderr: String::new(),
            truncated: false,
            duration_ms: 2,
            tool_version: None,
            reason: None,
        },
    )]));

    let evidence = AudioCollector::with_probe_runner(&root.0, 64 * 1024, runner)
        .collect(&req(DiagnosticCategory::Audio), &ctx())
        .await
        .unwrap();

    assert!(
        !evidence
            .iter()
            .any(|ev| ev.key == "service.user.pipewire.active"),
        "must not emit service.user.pipewire.active=false when pipewire unit is not-found"
    );
}

fn seed_storage_fixture(root: &TempRoot) -> &'static str {
    let mounts = "\
/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n\
/dev/sda1 /mnt/data ext4 ro,relatime 0 0\n\
proc /proc proc rw,nosuid 0 0\n";
    root.write("proc/mounts", mounts);

    root.write("sys/block/sda/size", "2097152\n");
    root.write("sys/block/sda/removable", "0\n");
    root.write("sys/block/sda/ro", "0\n");
    root.write("sys/block/sda/queue/rotational", "1\n");
    root.write("sys/block/sda/device/model", "Synthetic HDD\n");
    root.write("sys/block/sda/sda1/partition", "1\n");
    root.write("sys/block/nvme0n1/size", "4194304\n");
    root.write("sys/block/nvme0n1/nvme0n1p2/partition", "2\n");
    root.write("sys/block/dm-0/dm/name", "vg0-root\n");
    root.write("sys/block/dm-0/dm/uuid", "LVM-aaaa1111bbbb2222\n");
    root.write("sys/block/dm-1/dm/name", "cryptroot\n");
    root.write("sys/block/dm-1/dm/uuid", "CRYPT-LUKS2-1111222233334444\n");
    root.mkdir("sys/block/loop0");
    root.mkdir("sys/block/ram0");

    root.write(
        "proc/mdstat",
        "Personalities : [raid1]\nmd0 : active raid1 sda1[0] sdb1[1]\n      1048576 blocks [2/1] [U_]\n",
    );
    root.mkdir("sys/fs/btrfs/aaaa-bbbb-cccc");
    root.mkdir("sys/fs/btrfs/features");
    mounts
}

#[tokio::test]
async fn storage_collector_parses_devices_layouts_and_refuses_mounted_repair() {
    let root = TempRoot::new("storage");
    let mounts = seed_storage_fixture(&root);

    let ev_no_tools = StorageCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::Storage), &ctx())
        .await
        .unwrap();
    assert_eq!(find_ev(&ev_no_tools, "storage.mount_count").value, 3);
    assert_eq!(
        find_ev(&ev_no_tools, "storage.readonly_mounts").value,
        json!(["/mnt/data"])
    );
    assert_eq!(
        find_ev(&ev_no_tools, "storage.inodes_status").value,
        "unavailable"
    );
    assert_eq!(
        find_ev(&ev_no_tools, "storage.smart_status").value,
        "tool_missing"
    );

    let devices = find_ev(&ev_no_tools, "storage.block_devices")
        .value
        .as_array()
        .unwrap();
    let names: Vec<&str> = devices
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    assert!(names.contains(&"sda"));
    assert!(names.contains(&"nvme0n1"));
    assert!(names.contains(&"dm-0"));
    assert!(!names.contains(&"loop0"));
    assert!(!names.contains(&"ram0"));

    assert_eq!(
        find_ev(&ev_no_tools, "storage.partitions").value,
        json!(["nvme0n1p2", "sda1"])
    );

    let layouts = &find_ev(&ev_no_tools, "storage.complex_layouts").value;
    assert_eq!(layouts["lvm_detected"], true);
    assert_eq!(layouts["lvm_devices"], json!(["vg0-root"]));
    assert_eq!(layouts["raid_detected"], true);
    assert_eq!(layouts["btrfs_detected"], true);
    assert_eq!(layouts["btrfs_fs_count"], 1);
    assert_eq!(layouts["luks_detected"], true);
    assert!(
        !serde_json::to_string(layouts)
            .unwrap()
            .contains("aaaa-bbbb-cccc")
    );
    assert!(
        !serde_json::to_string(layouts)
            .unwrap()
            .contains("aaaa1111bbbb2222")
    );
    assert!(
        !serde_json::to_string(layouts)
            .unwrap()
            .contains("1111222233334444")
    );

    let io_ind = &find_ev(&ev_no_tools, "storage.io_error_indicators").value;
    assert_eq!(io_ind["readonly_mount_count"], 1);
    assert_eq!(io_ind["raid_degraded_arrays"], json!(["md0"]));

    match check_filesystem_repair_preconditions("/mnt/data", mounts) {
        FilesystemRepairPrecondition::RefusedMounted {
            mountpoint,
            fstype,
            guidance,
        } => {
            assert_eq!(mountpoint, "/mnt/data");
            assert_eq!(fstype, "ext4");
            let lower = guidance.to_ascii_lowercase();
            assert!(lower.contains("backup") || lower.contains("image"));
            for banned in ["format", "repartition", "discard", "delete"] {
                assert!(
                    !lower.contains(banned),
                    "guidance must not suggest {banned}"
                );
            }
        }
        other => panic!("expected RefusedMounted, got {other:?}"),
    }
    assert!(matches!(
        check_filesystem_repair_preconditions("/mnt/unmounted", mounts),
        FilesystemRepairPrecondition::NotMounted { .. }
    ));
    assert!(matches!(
        check_filesystem_repair_preconditions("", mounts),
        FilesystemRepairPrecondition::Unknown { .. }
    ));
}

#[test]
fn filesystem_repair_preconditions_fail_closed_and_normalize_paths() {
    let mounts = "\
/dev/sda1 /mnt/data ext4 ro,relatime 0 0\n\
/dev/sdb1 /mnt/my\\040data ext4 rw,relatime 0 0\n";

    // Malformed non-empty mount table must return Unknown, never NotMounted.
    assert!(matches!(
        check_filesystem_repair_preconditions("/mnt/data", "corrupted\ntwo fields\n"),
        FilesystemRepairPrecondition::Unknown { .. }
    ));

    // Relative '.' and '..' segments must fail closed to Unknown.
    for rel_path in ["/mnt/./data", "/mnt/foo/../data", "/./mnt/data", "/.."] {
        assert!(
            matches!(
                check_filesystem_repair_preconditions(rel_path, mounts),
                FilesystemRepairPrecondition::Unknown { .. }
            ),
            "expected Unknown for {rel_path}"
        );
    }

    // Repeated and trailing slashes normalize cleanly.
    for alias in ["/mnt//data", "/mnt/data/", "/mnt///data//"] {
        match check_filesystem_repair_preconditions(alias, mounts) {
            FilesystemRepairPrecondition::RefusedMounted { mountpoint, .. } => {
                assert_eq!(mountpoint, "/mnt/data");
            }
            other => panic!("expected RefusedMounted for {alias}, got {other:?}"),
        }
    }

    // Escaped spaces (\040) match unescaped target paths.
    for spaced in ["/mnt/my data", "/mnt//my data/"] {
        match check_filesystem_repair_preconditions(spaced, mounts) {
            FilesystemRepairPrecondition::RefusedMounted { mountpoint, .. } => {
                assert_eq!(mountpoint, "/mnt/my data");
            }
            other => panic!("expected RefusedMounted for {spaced}, got {other:?}"),
        }
    }
}

#[tokio::test]
async fn storage_collector_does_not_classify_non_lvm_dm_as_lvm() {
    let root = TempRoot::new("storage-dm");
    root.write("proc/mounts", "/dev/sda1 / ext4 rw 0 0\n");
    root.write("sys/block/dm-0/dm/name", "cryptroot\n");
    root.write("sys/block/dm-0/dm/uuid", "CRYPT-LUKS2-9999888877776666\n");
    root.write("sys/block/dm-1/dm/name", "mpatha\n");
    root.write("sys/block/dm-1/dm/uuid", "mpath-5555444433332222\n");
    root.write("sys/block/dm-2/dm/name", "unknown-dm\n");

    let evidence = StorageCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::Storage), &ctx())
        .await
        .unwrap();
    let layouts = &find_ev(&evidence, "storage.complex_layouts").value;
    assert_eq!(layouts["lvm_detected"], false);
    assert_eq!(layouts["lvm_devices"], json!([]));
    assert_eq!(layouts["luks_detected"], true);
    let serialized = serde_json::to_string(layouts).unwrap();
    assert!(!serialized.contains("9999888877776666"));
    assert!(!serialized.contains("5555444433332222"));
}

#[tokio::test]
async fn storage_collector_redacts_uuids_in_lvm_dm_names() {
    let root = TempRoot::new("storage-lvm-uuid");
    root.write("proc/mounts", "/dev/sda1 / ext4 rw 0 0\n");
    root.write(
        "sys/block/dm-0/dm/name",
        "vg0-luks-12345678-1234-1234-1234-123456789abc\n",
    );
    root.write("sys/block/dm-0/dm/uuid", "LVM-aaaa1111bbbb2222\n");

    let evidence = StorageCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::Storage), &ctx())
        .await
        .unwrap();
    let layouts = &find_ev(&evidence, "storage.complex_layouts").value;
    assert_eq!(layouts["lvm_devices"], json!(["vg0-luks-[UUID]"]));
    let serialized = serde_json::to_string(layouts).unwrap();
    assert!(!serialized.contains("12345678-1234-1234-1234-123456789abc"));
}

#[tokio::test]
async fn audio_collector_prefers_max_bluetooth_count_without_double_counting() {
    let root = TempRoot::new("audio-bt-max");
    seed_audio_fixture(&root);

    let runner = Arc::new(MockProbeRunner::new(vec![
        (
            "/usr/bin/pactl info".to_owned(),
            probe_ok("Server Name: PulseAudio (on PipeWire 1.0.5)\n"),
        ),
        (
            "/usr/bin/pactl list cards short".to_owned(),
            probe_ok(
                "42\tbluez_card.11_22_33_44_55_66\tmodule-bluez5-device.c\n\
                 43\tbluez_card.AA_BB_CC_DD_EE_FF\tmodule-bluez5-device.c\n",
            ),
        ),
    ]));

    let evidence = AudioCollector::with_probe_runner(&root.0, 64 * 1024, runner)
        .collect(&req(DiagnosticCategory::Audio), &ctx())
        .await
        .unwrap();
    // 1 ALSA BT entry + 2 pactl bluez entries -> max(1, 2) = 2 (never 3).
    assert_eq!(find_ev(&evidence, "audio.bluetooth_card_count").value, 2);
}

#[tokio::test]
async fn storage_collector_handles_smart_ok_permission_denied_and_failure() {
    let root = TempRoot::new("storage-smart");
    let _ = seed_storage_fixture(&root);
    root.write("usr/sbin/smartctl", "");
    root.write("usr/sbin/nvme", "");

    let runner = Arc::new(MockProbeRunner::new(vec![
        (
            "/usr/sbin/smartctl -H -j /dev/sda".to_owned(),
            probe_ok(r#"{"smart_status":{"passed":true}}"#),
        ),
        (
            "/usr/sbin/nvme smart-log /dev/nvme0n1 -o json".to_owned(),
            probe_ok(r#"{"critical_warning":0}"#),
        ),
    ]));
    let ev_smart = StorageCollector::with_probe_runner(&root.0, 64 * 1024, runner.clone())
        .collect(&req(DiagnosticCategory::Storage), &ctx())
        .await
        .unwrap();
    assert_eq!(
        find_ev(&ev_smart, "storage.smart_status").value,
        "available"
    );
    let calls = runner.calls();
    assert!(
        calls
            .iter()
            .any(|(bin, args)| bin == "/usr/sbin/smartctl" && args == &["-H", "-j", "/dev/sda"])
    );
    assert!(calls.iter().any(|(bin, args)| bin == "/usr/sbin/nvme"
        && args == &["smart-log", "/dev/nvme0n1", "-o", "json"]));

    let denied_runner = Arc::new(MockProbeRunner::new(vec![
        (
            "/usr/sbin/smartctl".to_owned(),
            probe_status(
                ProbeStatus::PermissionDenied,
                None,
                "Permission denied",
                "Requires disk read access.",
            ),
        ),
        (
            "/usr/sbin/nvme".to_owned(),
            probe_status(
                ProbeStatus::PermissionDenied,
                None,
                "Permission denied",
                "Requires disk read access.",
            ),
        ),
    ]));
    let ev_denied = StorageCollector::with_probe_runner(&root.0, 64 * 1024, denied_runner)
        .collect(&req(DiagnosticCategory::Storage), &ctx())
        .await
        .unwrap();
    assert_eq!(
        find_ev(&ev_denied, "storage.smart_status").value,
        "permission_denied"
    );

    let fail_runner = Arc::new(MockProbeRunner::new(vec![
        (
            "/usr/sbin/smartctl".to_owned(),
            ProbeOutput {
                status: ProbeStatus::NonZeroExit,
                exit_code: Some(8),
                stdout: r#"{"smart_status":{"passed":false}}"#.to_owned(),
                stderr: String::new(),
                truncated: false,
                duration_ms: 4,
                tool_version: None,
                reason: Some("SMART overall-health failed.".to_owned()),
            },
        ),
        (
            "/usr/sbin/nvme".to_owned(),
            probe_ok(r#"{"critical_warning":0}"#),
        ),
    ]));
    let ev_fail = StorageCollector::with_probe_runner(&root.0, 64 * 1024, fail_runner)
        .collect(&req(DiagnosticCategory::Storage), &ctx())
        .await
        .unwrap();
    assert_eq!(
        find_ev(&ev_fail, "storage.smart_status").value,
        "hardware_failure"
    );
}

#[tokio::test]
async fn storage_collector_ranks_smart_blind_spots_over_available() {
    let root = TempRoot::new("storage-smart-precedence");
    let _ = seed_storage_fixture(&root);
    root.write("usr/sbin/smartctl", "");
    root.write("usr/sbin/nvme", "");

    // Mixed available + permission_denied must surface the blind spot instead of "available".
    let mixed_denied_runner = Arc::new(MockProbeRunner::new(vec![
        (
            "/usr/sbin/smartctl".to_owned(),
            probe_ok(r#"{"smart_status":{"passed":true}}"#),
        ),
        (
            "/usr/sbin/nvme".to_owned(),
            probe_status(
                ProbeStatus::PermissionDenied,
                None,
                "Permission denied",
                "Requires NVMe read access.",
            ),
        ),
    ]));
    let ev_mixed_denied =
        StorageCollector::with_probe_runner(&root.0, 64 * 1024, mixed_denied_runner)
            .collect(&req(DiagnosticCategory::Storage), &ctx())
            .await
            .unwrap();
    assert_eq!(
        find_ev(&ev_mixed_denied, "storage.smart_status").value,
        "permission_denied"
    );

    // hardware_failure still takes precedence over permission_denied and available.
    let fail_over_denied_runner = Arc::new(MockProbeRunner::new(vec![
        (
            "/usr/sbin/smartctl".to_owned(),
            ProbeOutput {
                status: ProbeStatus::NonZeroExit,
                exit_code: Some(8),
                stdout: r#"{"smart_status":{"passed":false}}"#.to_owned(),
                stderr: String::new(),
                truncated: false,
                duration_ms: 4,
                tool_version: None,
                reason: Some("SMART overall-health failed.".to_owned()),
            },
        ),
        (
            "/usr/sbin/nvme".to_owned(),
            probe_status(
                ProbeStatus::PermissionDenied,
                None,
                "Permission denied",
                "Requires NVMe read access.",
            ),
        ),
    ]));
    let ev_fail_over_denied =
        StorageCollector::with_probe_runner(&root.0, 64 * 1024, fail_over_denied_runner)
            .collect(&req(DiagnosticCategory::Storage), &ctx())
            .await
            .unwrap();
    assert_eq!(
        find_ev(&ev_fail_over_denied, "storage.smart_status").value,
        "hardware_failure"
    );
}

#[tokio::test]
async fn storage_collector_skips_floppy_and_optical_devices_for_smart_probing() {
    let root = TempRoot::new("storage-skip-fd-sr");
    let _ = seed_storage_fixture(&root);
    root.write("sys/block/vda/size", "10485760\n");
    root.write("sys/block/vdb/size", "20971520\n");
    root.write("sys/block/fd0/size", "8\n");
    root.write("sys/block/fd0/removable", "1\n");
    root.write("sys/block/sr0/size", "2097152\n");
    root.write("sys/block/sr0/removable", "1\n");
    root.write("sys/block/sr0/ro", "1\n");
    root.write("sys/block/sr1/size", "2097152\n");
    root.write("sys/block/zram0/size", "524288\n");
    root.write("usr/bin/lsblk", "");
    root.write("usr/sbin/smartctl", "");
    root.write("usr/sbin/nvme", "");

    let lsblk_json = json!({
        "blockdevices": [
            { "name": "loop0", "type": "loop", "size": 1024 },
            { "name": "fd0", "type": "disk", "size": 4096 },
            { "name": "fd1", "type": "disk", "size": 4096 },
            { "name": "sr0", "type": "rom", "size": 1_073_741_312 },
            { "name": "vda", "type": "disk", "size": 5_368_709_120_u64 },
            { "name": "vdc", "type": "disk", "size": 5_368_709_120_u64 },
            { "name": "zram0", "type": "disk", "size": 268_435_456 }
        ]
    })
    .to_string();

    let runner = Arc::new(MockProbeRunner::new(vec![
        ("/usr/bin/lsblk -J -b".to_owned(), probe_ok(&lsblk_json)),
        (
            "/usr/sbin/smartctl".to_owned(),
            probe_ok(r#"{"smart_status":{"passed":true}}"#),
        ),
        (
            "/usr/sbin/nvme".to_owned(),
            probe_ok(r#"{"critical_warning":0}"#),
        ),
    ]));

    let evidence = StorageCollector::with_probe_runner(&root.0, 64 * 1024, runner.clone())
        .collect(&req(DiagnosticCategory::Storage), &ctx())
        .await
        .unwrap();

    assert_eq!(
        find_ev(&evidence, "storage.smart_status").value,
        "available"
    );

    let devices = find_ev(&evidence, "storage.block_devices")
        .value
        .as_array()
        .unwrap();
    let device_names: Vec<&str> = devices
        .iter()
        .map(|d| d["name"].as_str().unwrap())
        .collect();
    for expected in ["sda", "nvme0n1", "vda", "vdb", "fd0", "sr0", "sr1", "zram0"] {
        assert!(
            device_names.contains(&expected),
            "expected {expected} in storage.block_devices, got {device_names:?}"
        );
    }
    assert!(!device_names.contains(&"loop0"));
    assert!(!device_names.contains(&"ram0"));

    let calls = runner.calls();
    for skipped in ["fd0", "fd1", "sr0", "sr1", "loop0", "ram0", "zram0"] {
        let dev_path = format!("/dev/{skipped}");
        assert!(
            !calls.iter().any(|(_, args)| args.contains(&dev_path)),
            "unexpected SMART probe for non-SMART device {skipped}: {calls:?}"
        );
    }
    for probed in ["sda", "vda", "vdb", "vdc"] {
        assert!(
            calls.iter().any(|(bin, args)| bin == "/usr/sbin/smartctl"
                && args == &["-H", "-j", &format!("/dev/{probed}")]),
            "expected smartctl call for {probed}, got {calls:?}"
        );
    }
    assert!(calls.iter().any(|(bin, args)| bin == "/usr/sbin/nvme"
        && args == &["smart-log", "/dev/nvme0n1", "-o", "json"]));
}

#[tokio::test]
async fn storage_collector_classifies_smartctl_json_stdout_errors_and_wrapped_json() {
    let root = TempRoot::new("storage-smart-json-stdout");
    let _ = seed_storage_fixture(&root);
    root.write("usr/sbin/smartctl", "");
    root.write("usr/sbin/nvme", "");

    let run_case = |smartctl_out: ProbeOutput| {
        let root_path = root.0.clone();
        async move {
            let runner = Arc::new(MockProbeRunner::new(vec![
                ("/usr/sbin/smartctl".to_owned(), smartctl_out),
                (
                    "/usr/sbin/nvme".to_owned(),
                    probe_ok(r#"{"critical_warning":0}"#),
                ),
            ]));
            let evidence = StorageCollector::with_probe_runner(&root_path, 64 * 1024, runner)
                .collect(&req(DiagnosticCategory::Storage), &ctx())
                .await
                .unwrap();
            find_ev(&evidence, "storage.smart_status").value.clone()
        }
    };

    // Case A: NonZeroExit with empty stderr and Permission denied inside JSON smartctl.messages.
    let status_a = run_case(ProbeOutput {
        status: ProbeStatus::NonZeroExit,
        exit_code: Some(2),
        stdout: r#"{"smartctl":{"messages":[{"string":"Smartctl open device: /dev/sda failed: Permission denied","severity":"error"}],"exit_status":2}}"#.to_owned(),
        stderr: String::new(),
        truncated: false,
        duration_ms: 3,
        tool_version: None,
        reason: Some("Probe exited with status 2.".to_owned()),
    })
    .await;
    assert_eq!(status_a, "permission_denied");

    // Case B: Ok with leading warning text before JSON payload.
    let status_b = run_case(probe_ok(
        "warning: unknown USB bridge\n{\"smart_status\":{\"passed\":true}}\n",
    ))
    .await;
    assert_eq!(status_b, "available");

    // Case C: NonZeroExit with leading warning text before failing SMART JSON payload.
    let status_c = run_case(ProbeOutput {
        status: ProbeStatus::NonZeroExit,
        exit_code: Some(8),
        stdout: "warning: checksum mismatch\n{\"smart_status\":{\"passed\":false}}\n".to_owned(),
        stderr: String::new(),
        truncated: false,
        duration_ms: 3,
        tool_version: None,
        reason: Some("Probe exited with status 8.".to_owned()),
    })
    .await;
    assert_eq!(status_c, "hardware_failure");

    // Case D: NonZeroExit with non-permission JSON error message stays "failed".
    let status_d = run_case(ProbeOutput {
        status: ProbeStatus::NonZeroExit,
        exit_code: Some(1),
        stdout: r#"{"smartctl":{"messages":[{"string":"/dev/sda: Unable to detect device type","severity":"error"}],"exit_status":1}}"#.to_owned(),
        stderr: String::new(),
        truncated: false,
        duration_ms: 2,
        tool_version: None,
        reason: Some("Probe exited with status 1.".to_owned()),
    })
    .await;
    assert_eq!(status_d, "failed");
}
