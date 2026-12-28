//! Fixture tests for OS, storage, services, audio, GPU, and network read-only collectors.

use ld_collectors::{
    AudioCollector, Collector, CollectorContext, GpuCollector, NetworkCollector, OsCollector,
    ServicesCollector, StorageCollector,
};
use ld_domain::{DiagnosticCategory, ErrorCode, ScanId, ScanRequest, ScanScope};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-collectors-extra-{label}-{}-{seq}",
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
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn req(cat: DiagnosticCategory) -> ScanRequest {
    ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![cat],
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

#[tokio::test]
async fn os_collector_emits_normalized_os_evidence() {
    let root = TempRoot::new("os");
    root.write(
        "etc/os-release",
        "ID=ubuntu\nNAME=Ubuntu\nVERSION_ID=24.04\n",
    );
    root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root.mkdir("run/systemd/system");

    let collector = OsCollector::with_root(&root.0, "x86_64");
    let evidence = collector
        .collect(&req(DiagnosticCategory::System), &ctx())
        .await
        .unwrap();
    let get = |k: &str| &evidence.iter().find(|e| e.key == k).unwrap().value;
    assert_eq!(get("os.id"), "ubuntu");
    assert_eq!(get("os.version_id"), "24.04");
    assert_eq!(get("os.kernel_release"), "6.8.0-45-generic");
    assert_eq!(get("os.init_system"), "systemd");
}

#[tokio::test]
async fn storage_services_audio_gpu_network_collectors_parse_fixtures() {
    let root = TempRoot::new("all");
    root.write(
        "proc/mounts",
        "/dev/nvme0n1p2 / ext4 rw,relatime 0 0\n\
         /dev/sda1 /mnt/backup ext4 ro,relatime 0 0\n\
         proc /proc proc rw,nosuid 0 0\n",
    );
    root.mkdir("run/systemd/system");
    root.write("proc/asound/cards", " 0 [PCH]: HDA-Intel - HDA Intel PCH\n");
    root.write("sys/class/drm/card0/device/uevent", "DRIVER=amdgpu\n");
    root.mkdir("sys/class/drm/card0-DP-1");
    root.write(
        "proc/net/dev",
        "Inter-| Receive\n face |bytes\n  lo: 10 0\nwlan0: 200 0\neth0: 300 0\n",
    );

    let stor = StorageCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::Storage), &ctx())
        .await
        .unwrap();
    assert_eq!(
        stor.iter()
            .find(|e| e.key == "storage.readonly_mounts")
            .unwrap()
            .value,
        serde_json::json!(["/mnt/backup"])
    );

    let svc = ServicesCollector::with_root(&root.0)
        .collect(&req(DiagnosticCategory::Services), &ctx())
        .await
        .unwrap();
    assert_eq!(
        svc.iter()
            .find(|e| e.key == "service.init_system")
            .unwrap()
            .value,
        "systemd"
    );

    let audio = AudioCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::Audio), &ctx())
        .await
        .unwrap();
    assert_eq!(
        audio
            .iter()
            .find(|e| e.key == "audio.alsa_cards_count")
            .unwrap()
            .value,
        1
    );

    let gpu = GpuCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::GpuDisplay), &ctx())
        .await
        .unwrap();
    assert_eq!(
        gpu.iter()
            .find(|e| e.key == "gpu.device_count")
            .unwrap()
            .value,
        1
    );
    assert_eq!(
        gpu.iter()
            .find(|e| e.key == "gpu.drivers_bound")
            .unwrap()
            .value,
        serde_json::json!(["amdgpu"])
    );

    let net = NetworkCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::Network), &ctx())
        .await
        .unwrap();
    assert_eq!(
        net.iter()
            .find(|e| e.key == "network.interface_count")
            .unwrap()
            .value,
        2
    );
}

#[tokio::test]
async fn absent_audio_or_gpu_reports_error_instead_of_fake_data() {
    let root = TempRoot::new("empty");
    let err = AudioCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::Audio), &ctx())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);

    let gpu_err = GpuCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::GpuDisplay), &ctx())
        .await
        .unwrap_err();
    assert_eq!(gpu_err.code, ErrorCode::CapabilityUnavailable);
}

#[tokio::test]
async fn audio_ignores_digit_prefixed_description_and_gpu_tracks_unreadable_or_unbound_cards() {
    let root = TempRoot::new("audio_gpu");
    root.write(
        "proc/asound/cards",
        " 0 [PCH]: HDA-Intel - HDA Intel PCH\n\
          48000 Hz sample rate line\n\
         --- no more cards ---\n",
    );
    let audio = AudioCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::Audio), &ctx())
        .await
        .unwrap();
    assert_eq!(
        audio
            .iter()
            .find(|e| e.key == "audio.alsa_cards_count")
            .unwrap()
            .value,
        1
    );

    // Multi-GPU: card0 has driver, card1 has unreadable/missing uevent -> must report unbound count
    root.write("sys/class/drm/card0/device/uevent", "DRIVER=i915\n");
    root.mkdir("sys/class/drm/card1/device");
    let gpu = GpuCollector::with_root(&root.0, 64 * 1024)
        .collect(&req(DiagnosticCategory::GpuDisplay), &ctx())
        .await
        .unwrap();
    assert_eq!(
        gpu.iter()
            .find(|e| e.key == "gpu.unbound_card_count")
            .unwrap()
            .value,
        1
    );

    // Zero timeout rejected consistently on new collectors
    let mut zero_ctx = ctx();
    zero_ctx.timeout_ms = 0;
    assert_eq!(
        AudioCollector::with_root(&root.0, 64 * 1024)
            .collect(&req(DiagnosticCategory::Audio), &zero_ctx)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        StorageCollector::with_root(&root.0, 64 * 1024)
            .collect(&req(DiagnosticCategory::Storage), &zero_ctx)
            .await
            .unwrap_err()
            .code,
        ErrorCode::InvalidArgument
    );
}
