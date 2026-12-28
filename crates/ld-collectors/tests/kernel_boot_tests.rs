//! Fixture-based tests for `KernelBootCollector`.

use async_trait::async_trait;
use ld_collectors::kernel_boot::{
    DkmsEntry, InstalledKernel, KernelBootCollector, decode_kernel_taint, parse_dkms_status,
    parse_secure_boot_efivar,
};
use ld_collectors::probe::{NoopProbeRunner, ProbeOutput, ProbeRequest, ProbeRunner, ProbeStatus};
use ld_collectors::{Collector, CollectorContext};
use ld_domain::{
    DiagnosticCategory, ErrorCode, Evidence, EvidenceSource, ScanId, ScanRequest, ScanScope,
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
            "ld-kernel-boot-{label}-{}-{seq}",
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

    fn write_bytes(&self, rel: &str, content: &[u8]) -> PathBuf {
        let full = self.0.join(rel);
        fs::create_dir_all(full.parent().unwrap()).unwrap();
        fs::write(&full, content).unwrap();
        full
    }

    fn mkdir(&self, rel: &str) -> PathBuf {
        let full = self.0.join(rel);
        fs::create_dir_all(&full).unwrap();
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
        for rel in [
            "boot",
            "sys/firmware/efi/efivars",
            "boot/grub/grub.cfg",
            "proc/sys/kernel/osrelease",
        ] {
            let p = self.0.join(rel);
            if let Ok(meta) = fs::symlink_metadata(&p) {
                let mode = if meta.is_dir() { 0o755 } else { 0o644 };
                let _ = fs::set_permissions(&p, fs::Permissions::from_mode(mode));
            }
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

struct MockProbeRunner {
    responses: HashMap<(String, Vec<String>), ProbeOutput>,
    requests: Arc<Mutex<Vec<ProbeRequest>>>,
}

impl MockProbeRunner {
    fn new(
        responses: Vec<(&str, Vec<&str>, ProbeOutput)>,
    ) -> (Self, Arc<Mutex<Vec<ProbeRequest>>>) {
        let requests = Arc::new(Mutex::new(Vec::new()));
        let map = responses
            .into_iter()
            .map(|(prog, args, out)| {
                (
                    (
                        prog.to_owned(),
                        args.into_iter().map(str::to_owned).collect(),
                    ),
                    out,
                )
            })
            .collect();
        (
            Self {
                responses: map,
                requests: Arc::clone(&requests),
            },
            requests,
        )
    }
}

#[async_trait]
impl ProbeRunner for MockProbeRunner {
    async fn run(&self, request: ProbeRequest) -> ProbeOutput {
        let key = (request.program.to_owned(), request.args.clone());
        self.requests.lock().unwrap().push(request);
        self.responses.get(&key).cloned().unwrap_or(ProbeOutput {
            status: ProbeStatus::ToolMissing,
            exit_code: None,
            stdout: String::new(),
            stderr: String::new(),
            truncated: false,
            duration_ms: 0,
            tool_version: None,
            reason: Some("unmocked probe".to_owned()),
        })
    }
}

fn ok_probe(stdout: &str) -> ProbeOutput {
    ProbeOutput {
        status: ProbeStatus::Ok,
        exit_code: Some(0),
        stdout: stdout.to_owned(),
        stderr: String::new(),
        truncated: false,
        duration_ms: 5,
        tool_version: None,
        reason: None,
    }
}

fn scan_request() -> ScanRequest {
    ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::BootKernel],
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

fn write_full_fixture(root: &TempRoot) {
    root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root.write("boot/vmlinuz-6.8.0-45-generic", "kernel");
    root.write("boot/initrd.img-6.8.0-45-generic", "initrd");
    root.write("boot/vmlinuz-6.8.0-40-generic", "kernel");
    root.write("boot/vmlinuz-6.8.0-39-generic.old", "old");
    root.symlink("vmlinuz-6.8.0-45-generic", "boot/vmlinuz-6.8.0-38-symlink");
    root.write(
        "proc/modules",
        "nvidia 50000 1 - Live 0x0000000000000000\next4 100000 2 - Live 0x0000000000000000\n",
    );
    root.write("proc/sys/kernel/tainted", "4096\n");
    root.write("boot/loader/loader.conf", "default linux.conf\n");
    root.write("boot/loader/entries/linux.conf", "title Linux\n");
    root.write_bytes(
        "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        &[6, 0, 0, 0, 1],
    );
}

#[tokio::test]
async fn full_fixture_reports_kernels_modules_taint_uefi_secure_boot_and_systemd_boot() {
    let root = TempRoot::new("full");
    write_full_fixture(&root);

    let collector =
        KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(NoopProbeRunner));
    assert_eq!(collector.id(), "system.boot_kernel");
    assert_eq!(collector.category(), DiagnosticCategory::BootKernel);

    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .expect("full fixture collection must succeed");

    let kernels: Vec<InstalledKernel> = serde_json::from_value(
        find_evidence(&records, "boot.kernels.installed")
            .unwrap()
            .value
            .clone(),
    )
    .unwrap();
    assert_eq!(
        kernels,
        vec![
            InstalledKernel {
                version: "6.8.0-40-generic".to_owned(),
                has_initramfs: false,
                is_running: false,
            },
            InstalledKernel {
                version: "6.8.0-45-generic".to_owned(),
                has_initramfs: true,
                is_running: true,
            },
        ]
    );
    for (key, expected) in [
        ("boot.kernel.running", json!("6.8.0-45-generic")),
        ("boot.kernel.status", json!("available")),
        ("boot.kernels.status", json!("available")),
        ("boot.kernels.missing_initramfs_count", json!(1)),
        ("boot.modules.status", json!("available")),
        ("boot.modules.loaded_count", json!(2)),
        ("boot.modules.preview", json!(["ext4", "nvidia"])),
        ("boot.kernel.taint_value", json!(4096)),
        ("boot.firmware_mode", json!("uefi")),
        ("boot.secure_boot.status", json!("enabled")),
        ("boot.bootloader.kind", json!("systemd-boot")),
        ("boot.bootloader.entry_count", json!(1)),
        ("boot.bootloader.status", json!("available")),
        ("boot.bootloader_write_performed", json!(false)),
    ] {
        assert_eq!(
            find_evidence(&records, key).unwrap().value,
            expected,
            "{key}"
        );
    }
    assert!(
        find_evidence(&records, "boot.kernel.taint_flags")
            .unwrap()
            .value
            .as_array()
            .unwrap()
            .contains(&json!("out_of_tree_module"))
    );
}

#[test]
fn secure_boot_efivar_parser_handles_valid_truncated_and_malformed_bytes() {
    assert_eq!(parse_secure_boot_efivar(&[]), "unavailable");
    assert_eq!(parse_secure_boot_efivar(&[6, 0, 0]), "unavailable");
    assert_eq!(parse_secure_boot_efivar(&[6, 0, 0, 0, 2]), "unavailable");
    assert_eq!(parse_secure_boot_efivar(&[6, 0, 0, 0, 1, 0]), "unavailable");
    assert_eq!(parse_secure_boot_efivar(&[6, 0, 0, 0, 0]), "disabled");
    assert_eq!(parse_secure_boot_efivar(&[6, 0, 0, 0, 1]), "enabled");
}

#[test]
fn decode_kernel_taint_follows_linux_abi_bits() {
    assert_eq!(decode_kernel_taint(0), vec!["untainted"]);
    assert_eq!(decode_kernel_taint(1 << 12), vec!["out_of_tree_module"]);
    assert_eq!(decode_kernel_taint(1 << 13), vec!["unsigned_module"]);
    let combined = decode_kernel_taint((1 << 0) | (1 << 12) | (1 << 13) | (1 << 30));
    assert!(combined.contains(&"proprietary_module"));
    assert!(combined.contains(&"out_of_tree_module"));
    assert!(combined.contains(&"unsigned_module"));
    assert!(combined.contains(&"unknown_taint_bit"));
}

#[test]
fn parse_dkms_status_supports_standard_legacy_and_notes() {
    let sample = "\
nvidia/550.100, 6.8.0-40-generic, x86_64: installed
nvidia/550.100, 6.8.0-45-generic, x86_64: installed (original_module exists)
virtualbox, 7.0.14, 6.8.0-40-generic, x86_64: built
wireguard/1.0.20220627: added
malformed line without colon
";
    let entries = parse_dkms_status(sample);
    assert_eq!(
        entries,
        vec![
            DkmsEntry {
                module: "nvidia".to_owned(),
                version: "550.100".to_owned(),
                kernel: "6.8.0-40-generic".to_owned(),
                arch: "x86_64".to_owned(),
                status: "installed".to_owned(),
            },
            DkmsEntry {
                module: "nvidia".to_owned(),
                version: "550.100".to_owned(),
                kernel: "6.8.0-45-generic".to_owned(),
                arch: "x86_64".to_owned(),
                status: "installed".to_owned(),
            },
            DkmsEntry {
                module: "virtualbox".to_owned(),
                version: "7.0.14".to_owned(),
                kernel: "6.8.0-40-generic".to_owned(),
                arch: "x86_64".to_owned(),
                status: "built".to_owned(),
            },
            DkmsEntry {
                module: "wireguard".to_owned(),
                version: "1.0.20220627".to_owned(),
                kernel: String::new(),
                arch: String::new(),
                status: "added".to_owned(),
            },
        ]
    );
}

#[tokio::test]
async fn dkms_mismatch_detected_when_running_kernel_lacks_installed_build() {
    let root = TempRoot::new("dkms-mismatch");
    root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root.write("usr/bin/dkms", "");
    let (runner, requests) = MockProbeRunner::new(vec![(
        "/usr/bin/dkms",
        vec!["status"],
        ok_probe("nvidia/550.100, 6.8.0-40-generic, x86_64: installed\n"),
    )]);

    let collector = KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(runner));
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .expect("collection must succeed");

    assert_eq!(
        find_evidence(&records, "boot.dkms.status").unwrap().value,
        json!("available")
    );
    assert_eq!(
        find_evidence(&records, "boot.driver_mismatch_count")
            .unwrap()
            .value,
        json!(1)
    );
    let mismatches = find_evidence(&records, "boot.driver_mismatches")
        .unwrap()
        .value
        .as_array()
        .unwrap();
    assert_eq!(mismatches.len(), 1);
    assert!(mismatches[0].as_str().unwrap().contains("nvidia/550.100"));

    let captured = requests.lock().unwrap();
    assert_eq!(captured.len(), 1);
    assert_eq!(captured[0].program, "/usr/bin/dkms");
    assert_eq!(captured[0].args, vec!["status"]);
}

#[tokio::test]
async fn dkms_reports_zero_mismatches_when_running_kernel_is_installed() {
    let root = TempRoot::new("dkms-ok");
    root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root.write("usr/bin/dkms", "");
    let (runner, _) = MockProbeRunner::new(vec![(
        "/usr/bin/dkms",
        vec!["status"],
        ok_probe(
            "nvidia/550.100, 6.8.0-40-generic, x86_64: installed\n\
             nvidia/550.100, 6.8.0-45-generic, x86_64: installed\n",
        ),
    )]);

    let collector = KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(runner));
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.driver_mismatch_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "boot.driver_mismatches")
            .unwrap()
            .value,
        json!([])
    );
}

#[tokio::test]
async fn empty_fixture_reports_unavailable_statuses_honestly() {
    let root = TempRoot::new("empty");
    let collector = KernelBootCollector::with_root(&root.0);
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .expect("empty root must not fail");

    assert!(find_evidence(&records, "boot.kernel.running").is_none());
    assert_eq!(
        find_evidence(&records, "boot.kernel.status").unwrap().value,
        json!("unavailable")
    );
    assert_eq!(
        find_evidence(&records, "boot.kernels.status")
            .unwrap()
            .value,
        json!("unavailable")
    );
    assert_eq!(
        find_evidence(&records, "boot.kernels.installed")
            .unwrap()
            .value,
        json!([])
    );
    assert_eq!(
        find_evidence(&records, "boot.kernels.missing_initramfs_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "boot.modules.status")
            .unwrap()
            .value,
        json!("unavailable")
    );
    assert_eq!(
        find_evidence(&records, "boot.modules.loaded_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "boot.modules.preview")
            .unwrap()
            .value,
        json!([])
    );
    assert!(find_evidence(&records, "boot.kernel.taint_value").is_none());
    assert_eq!(
        find_evidence(&records, "boot.kernel.taint_flags")
            .unwrap()
            .value,
        json!([])
    );
    assert_eq!(
        find_evidence(&records, "boot.dkms.status").unwrap().value,
        json!("unavailable")
    );
    assert_eq!(
        find_evidence(&records, "boot.dkms.entries").unwrap().value,
        json!([])
    );
    assert_eq!(
        find_evidence(&records, "boot.driver_mismatch_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "boot.firmware_mode").unwrap().value,
        json!("unavailable")
    );
    assert_eq!(
        find_evidence(&records, "boot.secure_boot.status")
            .unwrap()
            .value,
        json!("unavailable")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("unknown")
    );
    assert!(find_evidence(&records, "boot.bootloader.entry_count").is_none());
    assert_eq!(
        find_evidence(&records, "boot.bootloader.status")
            .unwrap()
            .value,
        json!("unavailable")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader_write_performed")
            .unwrap()
            .value,
        json!(false)
    );
}

#[tokio::test]
async fn grub_cfg_fallback_detects_grub_and_counts_entries() {
    let root = TempRoot::new("grub");
    root.write(
        "boot/grub/grub.cfg",
        "menuentry 'Ubuntu' {\n}\nmenuentry 'Advanced options' {\n}\n",
    );
    root.mkdir("sys/firmware");

    let collector = KernelBootCollector::with_root(&root.0);
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.firmware_mode").unwrap().value,
        json!("legacy_bios")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("grub")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader.entry_count")
            .unwrap()
            .value,
        json!(2)
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader.status")
            .unwrap()
            .value,
        json!("available")
    );
}

#[tokio::test]
async fn mokutil_fallback_reports_enabled_and_disabled_when_efivar_absent() {
    for (stdout, expected) in [
        ("SecureBoot enabled\n", "enabled"),
        ("SecureBoot disabled\n", "disabled"),
    ] {
        let root = TempRoot::new(&format!("mokutil-{expected}"));
        root.mkdir("sys/firmware/efi");
        root.write("usr/bin/mokutil", "");
        let (runner, requests) = MockProbeRunner::new(vec![(
            "/usr/bin/mokutil",
            vec!["--sb-state"],
            ok_probe(stdout),
        )]);

        let collector =
            KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(runner));
        let records = collector
            .collect(&scan_request(), &collector_context())
            .await
            .unwrap();

        assert_eq!(
            find_evidence(&records, "boot.secure_boot.status")
                .unwrap()
                .value,
            json!(expected)
        );
        let captured = requests.lock().unwrap();
        assert_eq!(captured.len(), 1);
        assert_eq!(captured[0].program, "/usr/bin/mokutil");
        assert_eq!(captured[0].args, vec!["--sb-state"]);
    }
}

#[tokio::test]
async fn malformed_binary_efivar_returns_unavailable_without_utf8_failure() {
    let root = TempRoot::new("bad-efivar");
    root.write_bytes(
        "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        &[0xff, 0xfe, 0xfd],
    );

    let collector = KernelBootCollector::with_root(&root.0);
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.secure_boot.status")
            .unwrap()
            .value,
        json!("unavailable")
    );
}

#[tokio::test]
async fn initramfs_variants_and_dangling_symlink_are_paired_accurately() {
    let root = TempRoot::new("initramfs-variants");
    root.write("boot/vmlinuz-linux", "k1");
    root.write("boot/initramfs-linux.img", "i1");
    root.write("boot/vmlinuz-linux-lts", "k2");
    root.write("boot/initramfs-linux-lts-fallback.img", "i2");
    root.write("boot/vmlinuz-6.8.0-bad", "k3");
    root.symlink("/nonexistent/initrd", "boot/initrd.img-6.8.0-bad");

    let collector = KernelBootCollector::with_root(&root.0);
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    let kernels: Vec<InstalledKernel> = serde_json::from_value(
        find_evidence(&records, "boot.kernels.installed")
            .unwrap()
            .value
            .clone(),
    )
    .unwrap();
    assert_eq!(
        kernels,
        vec![
            InstalledKernel {
                version: "6.8.0-bad".to_owned(),
                has_initramfs: false,
                is_running: false,
            },
            InstalledKernel {
                version: "linux".to_owned(),
                has_initramfs: true,
                is_running: false,
            },
            InstalledKernel {
                version: "linux-lts".to_owned(),
                has_initramfs: true,
                is_running: false,
            },
        ]
    );
    assert_eq!(
        find_evidence(&records, "boot.kernels.missing_initramfs_count")
            .unwrap()
            .value,
        json!(1)
    );
}

#[tokio::test]
async fn efibootmgr_fallback_counts_entries_without_leaking_device_paths() {
    let root = TempRoot::new("efibootmgr");
    root.mkdir("sys/firmware/efi");
    root.write("usr/bin/efibootmgr", "");
    let secret_path = "PciRoot(0x0)/Pci(0x1d,0x0)/HD(1,GPT,12345678-1234-1234-1234-1234567890ab)";
    let stdout = format!(
        "BootCurrent: 0001\nBootOrder: 0001,0002\n\
         Boot0001* Ubuntu\t{secret_path}\n\
         Boot0002  UEFI OS\t{secret_path}\n"
    );
    let (runner, _) =
        MockProbeRunner::new(vec![("/usr/bin/efibootmgr", vec!["-v"], ok_probe(&stdout))]);

    let collector = KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(runner));
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("efibootmgr_only")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader.entry_count")
            .unwrap()
            .value,
        json!(2)
    );
    let serialized = serde_json::to_string(&records).unwrap();
    assert!(!serialized.contains("12345678-1234-1234-1234-1234567890ab"));
}

#[tokio::test]
async fn bootctl_probes_populate_systemd_boot_entry_count() {
    let root = TempRoot::new("bootctl");
    root.mkdir("sys/firmware/efi");
    root.write("usr/bin/bootctl", "");
    let list_out = "\
         type: Boot Loader Specification Type #1 (.conf)\n\
           id: ubuntu-6.8.0-45.conf\n\
        title: Ubuntu 24.04\n\
         type: Boot Loader Specification Type #1 (.conf)\n\
           id: ubuntu-6.8.0-40.conf\n\
        title: Ubuntu 24.04 (old)\n";
    let (runner, requests) = MockProbeRunner::new(vec![
        (
            "/usr/bin/bootctl",
            vec!["status", "--no-pager"],
            ok_probe("Current Boot Loader:\n      Product: systemd-boot 255\n"),
        ),
        (
            "/usr/bin/bootctl",
            vec!["list", "--no-pager"],
            ok_probe(list_out),
        ),
    ]);

    let collector = KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(runner));
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("systemd-boot")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader.entry_count")
            .unwrap()
            .value,
        json!(2)
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader_write_performed")
            .unwrap()
            .value,
        json!(false)
    );
    assert_eq!(requests.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn var_lib_dkms_fallback_reports_tool_missing_and_detects_mismatch() {
    let root = TempRoot::new("var-lib-dkms");
    root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root.mkdir("var/lib/dkms/nvidia/550.100/6.8.0-40-generic/x86_64");

    let collector = KernelBootCollector::with_root(&root.0);
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.dkms.status").unwrap().value,
        json!("tool_missing")
    );
    assert_eq!(
        find_evidence(&records, "boot.driver_mismatch_count")
            .unwrap()
            .value,
        json!(1)
    );
    let entries: Vec<DkmsEntry> = serde_json::from_value(
        find_evidence(&records, "boot.dkms.entries")
            .unwrap()
            .value
            .clone(),
    )
    .unwrap();
    assert_eq!(
        entries,
        vec![DkmsEntry {
            module: "nvidia".to_owned(),
            version: "550.100".to_owned(),
            kernel: "6.8.0-40-generic".to_owned(),
            arch: "x86_64".to_owned(),
            status: "unknown".to_owned(),
        }]
    );
}

#[tokio::test]
async fn permission_denied_paths_are_reported_honestly() {
    if is_running_as_root() {
        return;
    }
    let root = TempRoot::new("perm-denied");
    let osrelease = root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    let grub_cfg = root.write("boot/grub/grub.cfg", "menuentry 'Ubuntu' {}\n");
    let efivars = root.mkdir("sys/firmware/efi/efivars");

    fs::set_permissions(&osrelease, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&grub_cfg, fs::Permissions::from_mode(0o000)).unwrap();
    fs::set_permissions(&efivars, fs::Permissions::from_mode(0o000)).unwrap();

    let collector = KernelBootCollector::with_root(&root.0);
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.kernel.status").unwrap().value,
        json!("permission_denied")
    );
    assert!(find_evidence(&records, "boot.kernel.running").is_none());
    assert_eq!(
        find_evidence(&records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("grub")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader.status")
            .unwrap()
            .value,
        json!("permission_denied")
    );
    assert_eq!(
        find_evidence(&records, "boot.secure_boot.status")
            .unwrap()
            .value,
        json!("permission_denied")
    );
}

#[tokio::test]
async fn zero_timeout_returns_invalid_argument() {
    let root = TempRoot::new("zero-timeout");
    let collector = KernelBootCollector::with_root(&root.0);
    let mut ctx = collector_context();
    ctx.timeout_ms = 0;

    let err = collector
        .collect(&scan_request(), &ctx)
        .await
        .expect_err("zero timeout must fail");
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

fn truncated_ok_probe(stdout: &str) -> ProbeOutput {
    ProbeOutput {
        status: ProbeStatus::Ok,
        exit_code: Some(0),
        stdout: stdout.to_owned(),
        stderr: String::new(),
        truncated: true,
        duration_ms: 5,
        tool_version: None,
        reason: None,
    }
}

#[tokio::test]
async fn truncated_probe_stdout_is_not_parsed_as_complete() {
    let root = TempRoot::new("truncated-probes");
    root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root.write("boot/loader/loader.conf", "default linux.conf\n");
    root.write("usr/bin/dkms", "");
    root.write("usr/bin/bootctl", "");
    let (runner, _) = MockProbeRunner::new(vec![
        (
            "/usr/bin/dkms",
            vec!["status"],
            truncated_ok_probe("nvidia/550.100, 6.8.0-40-generic, x86_64: installed\n"),
        ),
        (
            "/usr/bin/bootctl",
            vec!["status", "--no-pager"],
            truncated_ok_probe("Current Boot Loader:\n      Product: systemd-boot 255\n"),
        ),
        (
            "/usr/bin/bootctl",
            vec!["list", "--no-pager"],
            truncated_ok_probe("  id: a.conf\ntitle: A\n"),
        ),
    ]);
    let collector = KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(runner));
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.dkms.status").unwrap().value,
        json!("unavailable")
    );
    assert_eq!(
        find_evidence(&records, "boot.dkms.entries").unwrap().value,
        json!([])
    );
    assert_eq!(
        find_evidence(&records, "boot.driver_mismatch_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "probe.dkms.truncated")
            .unwrap()
            .value,
        json!(true)
    );
    assert!(find_evidence(&records, "boot.bootloader.entry_count").is_none());

    let efi_root = TempRoot::new("truncated-efibootmgr");
    efi_root.write("usr/bin/bootctl", "");
    efi_root.write("usr/bin/efibootmgr", "");
    let (efi_runner, _) = MockProbeRunner::new(vec![
        (
            "/usr/bin/bootctl",
            vec!["status", "--no-pager"],
            truncated_ok_probe("Current Boot Loader:\n      Product: systemd-boot 255\n"),
        ),
        (
            "/usr/bin/efibootmgr",
            vec!["-v"],
            truncated_ok_probe("Boot0001* Ubuntu\n"),
        ),
    ]);
    let efi_collector =
        KernelBootCollector::with_probe_runner(&efi_root.0, 256 * 1024, Arc::new(efi_runner));
    let efi_records = efi_collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&efi_records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("unknown")
    );
    assert_eq!(
        find_evidence(&efi_records, "boot.bootloader.status")
            .unwrap()
            .value,
        json!("unavailable")
    );
    assert!(find_evidence(&efi_records, "boot.bootloader.entry_count").is_none());
}

#[tokio::test]
async fn var_lib_dkms_fallback_does_not_false_positive_for_running_kernel() {
    let root = TempRoot::new("var-lib-dkms-running");
    root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root.mkdir("var/lib/dkms/nvidia/550.100/6.8.0-45-generic/x86_64");

    let collector = KernelBootCollector::with_root(&root.0);
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.dkms.status").unwrap().value,
        json!("tool_missing")
    );
    assert_eq!(
        find_evidence(&records, "boot.driver_mismatch_count")
            .unwrap()
            .value,
        json!(0)
    );
    assert_eq!(
        find_evidence(&records, "boot.driver_mismatches")
            .unwrap()
            .value,
        json!([])
    );

    let probe_root = TempRoot::new("dkms-probe-unknown");
    probe_root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    probe_root.write("usr/bin/dkms", "");
    let (runner, _) = MockProbeRunner::new(vec![(
        "/usr/bin/dkms",
        vec!["status"],
        ok_probe("nvidia/550.100, 6.8.0-45-generic, x86_64: \n"),
    )]);
    let probe_collector =
        KernelBootCollector::with_probe_runner(&probe_root.0, 256 * 1024, Arc::new(runner));
    let probe_records = probe_collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&probe_records, "boot.driver_mismatch_count")
            .unwrap()
            .value,
        json!(1)
    );
}

#[tokio::test]
async fn bootloader_probes_isolate_grub_and_verify_systemd_boot_and_source() {
    let grub_root = TempRoot::new("grub-isolated");
    grub_root.write(
        "boot/grub/grub.cfg",
        &"menuentry 'Oversized' {}\n".repeat(4),
    );
    grub_root.write("usr/bin/bootctl", "");
    grub_root.write("usr/bin/efibootmgr", "");
    let (grub_runner, _) = MockProbeRunner::new(vec![
        (
            "/usr/bin/bootctl",
            vec!["status", "--no-pager"],
            ok_probe("Current Boot Loader:\n      Product: GRUB 2.12\n"),
        ),
        ("/usr/bin/bootctl", vec!["list", "--no-pager"], ok_probe("")),
        (
            "/usr/bin/efibootmgr",
            vec!["-v"],
            ok_probe("Boot0001* Ubuntu\nBoot0002* UEFI OS\n"),
        ),
    ]);
    // max_bytes=16 forces grub.cfg read to fail with oversized error so entry_count is None.
    let grub_collector =
        KernelBootCollector::with_probe_runner(&grub_root.0, 16, Arc::new(grub_runner));
    let grub_records = grub_collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&grub_records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("grub")
    );
    assert!(find_evidence(&grub_records, "boot.bootloader.entry_count").is_none());

    let unknown_root = TempRoot::new("bootctl-non-systemd");
    unknown_root.write("usr/bin/bootctl", "");
    let (unknown_runner, _) = MockProbeRunner::new(vec![
        (
            "/usr/bin/bootctl",
            vec!["status", "--no-pager"],
            ok_probe("Current Boot Loader:\n      Product: GRUB 2.12\n"),
        ),
        (
            "/usr/bin/bootctl",
            vec!["list", "--no-pager"],
            ok_probe("  id: a.conf\ntitle: A\n"),
        ),
    ]);
    let unknown_collector = KernelBootCollector::with_probe_runner(
        &unknown_root.0,
        256 * 1024,
        Arc::new(unknown_runner),
    );
    let unknown_records = unknown_collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&unknown_records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("unknown")
    );
    assert!(find_evidence(&unknown_records, "boot.bootloader.entry_count").is_none());

    let sd_root = TempRoot::new("systemd-boot-source");
    sd_root.write("boot/loader/loader.conf", "default linux.conf\n");
    sd_root.write("boot/loader/entries/a.conf", "title A\n");
    sd_root.write("usr/bin/bootctl", "");
    let (sd_runner, _) = MockProbeRunner::new(vec![
        (
            "/usr/bin/bootctl",
            vec!["status", "--no-pager"],
            ok_probe("Current Boot Loader:\n      Product: systemd-boot 255\n"),
        ),
        (
            "/usr/bin/bootctl",
            vec!["list", "--no-pager"],
            ok_probe("  id: a.conf\ntitle: A\n  id: b.conf\ntitle: B\n"),
        ),
    ]);
    let sd_collector =
        KernelBootCollector::with_probe_runner(&sd_root.0, 256 * 1024, Arc::new(sd_runner));
    let sd_records = sd_collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    let kind_ev = find_evidence(&sd_records, "boot.bootloader.kind").unwrap();
    assert_eq!(kind_ev.value, json!("systemd-boot"));
    assert_eq!(kind_ev.source, EvidenceSource::Sysfs);
    let count_ev = find_evidence(&sd_records, "boot.bootloader.entry_count").unwrap();
    assert_eq!(count_ev.value, json!(2));
    assert_eq!(count_ev.source, EvidenceSource::Command);
}

#[tokio::test]
async fn secure_boot_efivar_prefers_standard_uefi_guid_over_nonstandard_prefix() {
    let root = TempRoot::new("sb-standard-guid");
    root.write_bytes(
        "sys/firmware/efi/efivars/SecureBoot-00000000-0000-0000-0000-000000000000",
        &[6, 0, 0, 0, 0],
    );
    root.write_bytes(
        "sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c",
        &[6, 0, 0, 0, 1],
    );

    let collector = KernelBootCollector::with_root(&root.0);
    let records = collector
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.secure_boot.status")
            .unwrap()
            .value,
        json!("enabled")
    );

    // Fallback to non-standard SecureBoot-* prefix when standard GUID is absent.
    let fallback_root = TempRoot::new("sb-prefix-fallback");
    fallback_root.write_bytes(
        "sys/firmware/efi/efivars/SecureBoot-00000000-0000-0000-0000-000000000000",
        &[6, 0, 0, 0, 0],
    );
    let fallback_records = KernelBootCollector::with_root(&fallback_root.0)
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();
    assert_eq!(
        find_evidence(&fallback_records, "boot.secure_boot.status")
            .unwrap()
            .value,
        json!("disabled")
    );
}

#[tokio::test]
async fn var_lib_dkms_fallback_skips_symlinked_module_kernel_and_arch_dirs() {
    let root = TempRoot::new("var-lib-dkms-symlinks");
    root.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root.mkdir("outside/mod-dir/1.0/6.8.0-40-generic/x86_64");
    root.mkdir("outside/kern-dir/x86_64");
    root.mkdir("outside/arch-dir");

    root.symlink("../../../outside/mod-dir", "var/lib/dkms/symmod");
    root.mkdir("var/lib/dkms/realmod/1.0");
    root.symlink(
        "../../../../outside/kern-dir",
        "var/lib/dkms/realmod/1.0/6.8.0-40-generic",
    );
    root.mkdir("var/lib/dkms/realmod2/1.0/6.8.0-40-generic");
    root.symlink(
        "../../../../../outside/arch-dir",
        "var/lib/dkms/realmod2/1.0/6.8.0-40-generic/x86_64",
    );

    let records = KernelBootCollector::with_root(&root.0)
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();

    assert_eq!(
        find_evidence(&records, "boot.dkms.entries").unwrap().value,
        json!([])
    );
    assert_eq!(
        find_evidence(&records, "boot.driver_mismatch_count")
            .unwrap()
            .value,
        json!(0)
    );
}

#[tokio::test]
async fn boot_kernels_status_reflects_boot_dir_readability() {
    let missing_root = TempRoot::new("boot-status-missing");
    let missing_records = KernelBootCollector::with_root(&missing_root.0)
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();
    assert_eq!(
        find_evidence(&missing_records, "boot.kernels.status")
            .unwrap()
            .value,
        json!("unavailable")
    );

    let failed_root = TempRoot::new("boot-status-failed");
    failed_root.write("boot", "not-a-directory");
    let failed_records = KernelBootCollector::with_root(&failed_root.0)
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();
    assert_eq!(
        find_evidence(&failed_records, "boot.kernels.status")
            .unwrap()
            .value,
        json!("unavailable")
    );

    let ready_root = TempRoot::new("boot-status-ready");
    ready_root.mkdir("boot");
    let ready_records = KernelBootCollector::with_root(&ready_root.0)
        .collect(&scan_request(), &collector_context())
        .await
        .unwrap();
    assert_eq!(
        find_evidence(&ready_records, "boot.kernels.status")
            .unwrap()
            .value,
        json!("available")
    );

    if !is_running_as_root() {
        let denied_root = TempRoot::new("boot-status-denied");
        let boot_dir = denied_root.mkdir("boot");
        fs::set_permissions(&boot_dir, fs::Permissions::from_mode(0o000)).unwrap();
        let denied_records = KernelBootCollector::with_root(&denied_root.0)
            .collect(&scan_request(), &collector_context())
            .await
            .unwrap();
        fs::set_permissions(&boot_dir, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            find_evidence(&denied_records, "boot.kernels.status")
                .unwrap()
                .value,
            json!("permission_denied")
        );
    }
}

#[tokio::test]
async fn dkms_resolves_and_prefers_usr_sbin_dkms() {
    let root_only_sbin = TempRoot::new("dkms-sbin-only");
    root_only_sbin.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root_only_sbin.write("usr/sbin/dkms", "");
    let (runner_sbin, requests_sbin) = MockProbeRunner::new(vec![(
        "/usr/sbin/dkms",
        vec!["status"],
        ok_probe("nvidia/550.100, 6.8.0-45-generic, x86_64: installed\n"),
    )]);

    let records_sbin = KernelBootCollector::with_probe_runner(
        &root_only_sbin.0,
        256 * 1024,
        Arc::new(runner_sbin),
    )
    .collect(&scan_request(), &collector_context())
    .await
    .expect("collection with /usr/sbin/dkms must succeed");

    assert_eq!(
        find_evidence(&records_sbin, "probe.dkms.status")
            .unwrap()
            .value,
        json!("ok")
    );
    assert_eq!(
        find_evidence(&records_sbin, "boot.dkms.status")
            .unwrap()
            .value,
        json!("available")
    );
    assert_eq!(
        find_evidence(&records_sbin, "boot.driver_mismatch_count")
            .unwrap()
            .value,
        json!(0)
    );
    let entries: Vec<DkmsEntry> = serde_json::from_value(
        find_evidence(&records_sbin, "boot.dkms.entries")
            .unwrap()
            .value
            .clone(),
    )
    .unwrap();
    assert_eq!(
        entries,
        vec![DkmsEntry {
            module: "nvidia".to_owned(),
            version: "550.100".to_owned(),
            kernel: "6.8.0-45-generic".to_owned(),
            arch: "x86_64".to_owned(),
            status: "installed".to_owned(),
        }]
    );
    {
        let captured_sbin = requests_sbin.lock().unwrap();
        assert_eq!(captured_sbin.len(), 1);
        assert_eq!(captured_sbin[0].program, "/usr/sbin/dkms");
        assert_eq!(captured_sbin[0].args, vec!["status"]);
        assert_eq!(
            captured_sbin[0].capture_version_args,
            Some(&["--version"][..])
        );
    }

    let root_both = TempRoot::new("dkms-both");
    root_both.write("proc/sys/kernel/osrelease", "6.8.0-45-generic\n");
    root_both.write("usr/sbin/dkms", "");
    root_both.write("usr/bin/dkms", "");
    let (runner_both, requests_both) = MockProbeRunner::new(vec![(
        "/usr/sbin/dkms",
        vec!["status"],
        ok_probe("nvidia/550.100, 6.8.0-45-generic, x86_64: installed\n"),
    )]);

    let records_both =
        KernelBootCollector::with_probe_runner(&root_both.0, 256 * 1024, Arc::new(runner_both))
            .collect(&scan_request(), &collector_context())
            .await
            .expect("collection with both dkms paths must succeed");

    assert_eq!(
        find_evidence(&records_both, "probe.dkms.status")
            .unwrap()
            .value,
        json!("ok")
    );
    let captured_both = requests_both.lock().unwrap();
    assert_eq!(captured_both.len(), 1);
    assert_eq!(captured_both[0].program, "/usr/sbin/dkms");
}

fn non_zero_probe(exit_code: i32, stdout: &str, stderr: &str, truncated: bool) -> ProbeOutput {
    ProbeOutput {
        status: ProbeStatus::NonZeroExit,
        exit_code: Some(exit_code),
        stdout: stdout.to_owned(),
        stderr: stderr.to_owned(),
        truncated,
        duration_ms: 5,
        tool_version: None,
        reason: Some(format!("exited with status {exit_code}")),
    }
}

#[tokio::test]
async fn bootctl_permission_denied_exit_reports_systemd_boot_without_efibootmgr_overwrite() {
    let root = TempRoot::new("bootctl-perm-denied");
    root.mkdir("sys/firmware/efi");
    root.write("usr/bin/bootctl", "");
    root.write("usr/bin/efibootmgr", "");
    let (runner, requests) = MockProbeRunner::new(vec![
        (
            "/usr/bin/bootctl",
            vec!["status", "--no-pager"],
            non_zero_probe(
                1,
                "Current Boot Loader:\n      Product: systemd-boot 255.4-1ubuntu8.19\n",
                "Failed to read \"/boot/efi/EFI/systemd\": Permission denied\n\
                 Failed to open '/boot/efi//loader/loader.conf': Permission denied\n",
                false,
            ),
        ),
        (
            "/usr/bin/bootctl",
            vec!["list", "--no-pager"],
            non_zero_probe(
                1,
                "",
                "Failed to open '/boot/efi//loader/loader.conf': Permission denied\n",
                false,
            ),
        ),
        (
            "/usr/bin/efibootmgr",
            vec!["-v"],
            ok_probe("BootCurrent: 0001\nBootOrder: 0001\nBoot0001* Linux Boot Manager\n"),
        ),
    ]);

    let records = KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(runner))
        .collect(&scan_request(), &collector_context())
        .await
        .expect("collection must succeed");

    let kind_ev = find_evidence(&records, "boot.bootloader.kind").unwrap();
    assert_eq!(kind_ev.value, json!("systemd-boot"));
    assert_eq!(kind_ev.source, EvidenceSource::Command);

    let status_ev = find_evidence(&records, "boot.bootloader.status").unwrap();
    assert_eq!(status_ev.value, json!("permission_denied"));
    assert_eq!(status_ev.source, EvidenceSource::Command);

    assert!(find_evidence(&records, "boot.bootloader.entry_count").is_none());
    assert_eq!(
        find_evidence(&records, "probe.efibootmgr.status")
            .unwrap()
            .value,
        json!("ok")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader_write_performed")
            .unwrap()
            .value,
        json!(false)
    );
    assert_eq!(requests.lock().unwrap().len(), 3);
}

#[tokio::test]
async fn bootctl_nonzero_non_permission_error_does_not_classify_systemd_boot() {
    let root = TempRoot::new("bootctl-nonzero-other");
    root.mkdir("sys/firmware/efi");
    root.write("usr/bin/bootctl", "");
    let (runner, _) = MockProbeRunner::new(vec![
        (
            "/usr/bin/bootctl",
            vec!["status", "--no-pager"],
            non_zero_probe(
                1,
                "Current Boot Loader:\n      Product: systemd-boot 255\n",
                "Failed to query boot loader\n",
                false,
            ),
        ),
        (
            "/usr/bin/bootctl",
            vec!["list", "--no-pager"],
            non_zero_probe(1, "", "Failed to query boot loader\n", false),
        ),
    ]);

    let records = KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(runner))
        .collect(&scan_request(), &collector_context())
        .await
        .expect("collection must succeed");

    assert_eq!(
        find_evidence(&records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("unknown")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader.status")
            .unwrap()
            .value,
        json!("unavailable")
    );
    assert!(find_evidence(&records, "boot.bootloader.entry_count").is_none());
}

#[tokio::test]
async fn bootctl_truncated_permission_denied_exit_does_not_classify_systemd_boot() {
    let root = TempRoot::new("bootctl-perm-denied-truncated");
    root.mkdir("sys/firmware/efi");
    root.write("usr/bin/bootctl", "");
    let (runner, _) = MockProbeRunner::new(vec![
        (
            "/usr/bin/bootctl",
            vec!["status", "--no-pager"],
            non_zero_probe(
                1,
                "Current Boot Loader:\n      Product: systemd-boot 255\n",
                "Failed to open '/boot/efi//loader/loader.conf': Permission denied\n",
                true,
            ),
        ),
        (
            "/usr/bin/bootctl",
            vec!["list", "--no-pager"],
            non_zero_probe(1, "", "Failed to query boot loader\n", false),
        ),
    ]);

    let records = KernelBootCollector::with_probe_runner(&root.0, 256 * 1024, Arc::new(runner))
        .collect(&scan_request(), &collector_context())
        .await
        .expect("collection must succeed");

    assert_eq!(
        find_evidence(&records, "boot.bootloader.kind")
            .unwrap()
            .value,
        json!("unknown")
    );
    assert_eq!(
        find_evidence(&records, "boot.bootloader.status")
            .unwrap()
            .value,
        json!("permission_denied")
    );
    assert!(find_evidence(&records, "boot.bootloader.entry_count").is_none());
}
