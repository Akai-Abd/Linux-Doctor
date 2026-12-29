//! Fixture-based tests for bounded CPU and memory evidence collection.

use ld_collectors::{
    Collector, CollectorContext, CpuMemoryCollector, parse_cpuinfo, parse_meminfo,
};
use ld_domain::{
    DiagnosticCategory, ErrorCode, EvidenceSource, RedactionLevel, ScanId, ScanRequest, ScanScope,
};
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempRoot(PathBuf);

impl TempRoot {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-collectors-test-{label}-{}-{seq}",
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
}

impl Drop for TempRoot {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn sample_request() -> ScanRequest {
    ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::CpuMemory],
            device_ids: vec![],
        },
        requested_collectors: vec![],
        timeout_ms: 5_000,
        include_sensitive_local_evidence: false,
        allow_network_probes: false,
    }
}

fn sample_context() -> CollectorContext {
    CollectorContext {
        scan_id: ScanId::new(),
        timeout_ms: 5_000,
        local_sensitive_collection: false,
        allow_network_probes: false,
    }
}

#[test]
fn parses_x86_cpuinfo_and_arm_cpuinfo() {
    let x86 = "\
processor\t: 0
model name\t: Example x86 CPU @ 3.2GHz

processor\t: 1
model name\t: Example x86 CPU @ 3.2GHz
";
    let parsed_x86 = parse_cpuinfo(x86).unwrap();
    assert_eq!(
        parsed_x86.model.as_deref(),
        Some("Example x86 CPU @ 3.2GHz")
    );
    assert_eq!(parsed_x86.logical_cores, 2);

    let arm = "\
processor\t: 0
Model\t\t: Example ARM Board

processor\t: 1
";
    let parsed_arm = parse_cpuinfo(arm).unwrap();
    assert_eq!(parsed_arm.model.as_deref(), Some("Example ARM Board"));
    assert_eq!(parsed_arm.logical_cores, 2);
}

#[test]
fn rejects_empty_cpuinfo_and_missing_memtotal() {
    assert_eq!(
        parse_cpuinfo("Hardware\t: unknown\n").unwrap_err().code,
        ErrorCode::CollectorFailed
    );
    assert_eq!(
        parse_meminfo("MemFree: 1024 kB\n").unwrap_err().code,
        ErrorCode::CollectorFailed
    );
}

#[test]
fn parses_meminfo_without_fabricating_missing_optional_fields() {
    let content = "\
MemTotal:       16384 kB
MemAvailable:    8192 kB
";
    let mem = parse_meminfo(content).unwrap();
    assert_eq!(mem.total_bytes, 16_384 * 1024);
    assert_eq!(mem.available_bytes, Some(8_192 * 1024));
    assert_eq!(mem.swap_total_bytes, None);
    assert_eq!(mem.swap_free_bytes, None);
}

#[tokio::test]
async fn collects_normalized_procfs_evidence() {
    let root = TempRoot::new("ok");
    root.write(
        "proc/cpuinfo",
        "processor\t: 0\nmodel name\t: Synthetic CPU\n\nprocessor\t: 1\nmodel name\t: Synthetic CPU\n",
    );
    root.write(
        "proc/meminfo",
        "MemTotal: 32768 kB\nMemAvailable: 16384 kB\nSwapTotal: 4096 kB\nSwapFree: 2048 kB\n",
    );

    let collector = CpuMemoryCollector::with_root(&root.0, 64 * 1024);
    let ctx = sample_context();
    let evidence = collector.collect(&sample_request(), &ctx).await.unwrap();

    assert_eq!(collector.id(), "system.cpu_memory");
    assert_eq!(collector.category(), DiagnosticCategory::CpuMemory);
    assert!(
        evidence
            .iter()
            .all(|item| item.source == EvidenceSource::Procfs
                && item.redaction == RedactionLevel::Public
                && item.scan_id == ctx.scan_id)
    );

    let find = |key: &str| evidence.iter().find(|e| e.key == key).unwrap();
    assert_eq!(find("cpu.model").value, "Synthetic CPU");
    assert_eq!(find("cpu.logical_cores").value, 2);
    assert_eq!(find("memory.total_bytes").value, 32_768_u64 * 1024);
    assert_eq!(find("memory.total_bytes").unit.as_deref(), Some("bytes"));
    assert_eq!(find("memory.available_bytes").value, 16_384_u64 * 1024);
    assert_eq!(find("memory.swap_total_bytes").value, 4_096_u64 * 1024);
    assert_eq!(find("memory.swap_free_bytes").value, 2_048_u64 * 1024);
}

#[tokio::test]
async fn rejects_zero_timeout_and_oversized_procfs_file() {
    let root = TempRoot::new("bounds");
    root.write("proc/cpuinfo", &"x".repeat(256));
    root.write("proc/meminfo", "MemTotal: 1024 kB\n");

    let collector = CpuMemoryCollector::with_root(&root.0, 64);
    let err = collector
        .collect(&sample_request(), &sample_context())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    let mut zero_ctx = sample_context();
    zero_ctx.timeout_ms = 0;
    let err = collector
        .collect(&sample_request(), &zero_ctx)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn returns_not_found_when_procfs_files_missing() {
    let root = TempRoot::new("missing");
    let collector = CpuMemoryCollector::with_root(&root.0, 64 * 1024);
    let err = collector
        .collect(&sample_request(), &sample_context())
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
}

#[tokio::test]
async fn rejects_symlink_escaping_fixture_root() {
    let root = TempRoot::new("symlink-escape");
    let outside = TempRoot::new("outside");
    let secret = outside.0.join("secret-cpuinfo");
    fs::write(&secret, "processor\t: 0\nmodel name\t: Leaked CPU\n").unwrap();
    fs::create_dir_all(root.0.join("proc")).unwrap();
    std::os::unix::fs::symlink(&secret, root.0.join("proc/cpuinfo")).unwrap();
    root.write("proc/meminfo", "MemTotal: 1024 kB\nMemAvailable: 512 kB\n");

    let collector = CpuMemoryCollector::with_root(&root.0, 64 * 1024);
    let err = collector
        .collect(&sample_request(), &sample_context())
        .await
        .expect_err("symlink escaping fixture root must be rejected");
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}
