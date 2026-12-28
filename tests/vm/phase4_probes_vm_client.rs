//! Read-only Phase 4 collector probe client for disposable QEMU/KVM VM verification.
//!
//! Invoked inside a disposable guest VM with an explicit scenario label. Never mutates host
//! state, never invokes a shell, and never prints raw file contents, check summaries, raw
//! stdout/stderr, or `/etc/machine-id` contents to stdout.

use ld_collectors::kernel_boot::KernelBootCollector;
use ld_collectors::probe::ProbeStatus;
use ld_collectors::system_files::SystemFilesCollector;
use ld_collectors::{Collector, CollectorContext};
use ld_domain::{DiagnosticCategory, ErrorCode, Evidence, OsInfo, ScanId, ScanRequest, ScanScope};
use ld_platform::{
    DEFAULT_MAX_FILE_BYTES, detect_init_system, detect_package_managers, parse_os_release,
    read_bounded_file,
};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::process::ExitCode;

const TIMEOUT_MS: u64 = 20_000;
const KERNEL_RELEASE_MAX_BYTES: usize = 256;
const REQUIRED_SYSTEM_FILE_PATHS: &[&str] = &[
    "/etc/fstab",
    "/etc/hosts",
    "/etc/resolv.conf",
    "/etc/nsswitch.conf",
    "/etc/ld.so.conf",
];

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let label = match args.as_slice() {
        [value] if !value.trim().is_empty() => value.as_str(),
        _ => {
            eprintln!("FAIL: usage: phase4_probes_vm_client <label>");
            return ExitCode::FAILURE;
        }
    };

    match run(label).await {
        Ok(report) => match serde_json::to_string(&report) {
            Ok(line) => {
                println!("{line}");
                ExitCode::SUCCESS
            }
            Err(err) => {
                eprintln!("FAIL: failed to serialize report JSON: {err}");
                ExitCode::FAILURE
            }
        },
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn run(label: &str) -> Result<Value, String> {
    let os_info = discover_os_info()?;
    let request = make_scan_request();
    let context = make_context();

    let system_files_records = SystemFilesCollector::new()
        .collect(&request, &context)
        .await
        .map_err(|err| {
            format!(
                "SystemFilesCollector failed: {:?}: {}",
                err.code, err.message
            )
        })?;
    let boot_kernel_records = KernelBootCollector::new()
        .collect(&request, &context)
        .await
        .map_err(|err| {
            format!(
                "KernelBootCollector failed: {:?}: {}",
                err.code, err.message
            )
        })?;

    assert_no_unsupported_probe_evidence(&system_files_records, "system_files")?;
    assert_no_unsupported_probe_evidence(&boot_kernel_records, "boot_kernel")?;

    let system_files_summary = validate_and_summarize_system_files(&system_files_records)?;
    let boot_kernel_summary = validate_and_summarize_boot_kernel(&boot_kernel_records)?;

    Ok(json!({
        "label": label,
        "distro_id": os_info.id,
        "pretty_name": os_info.pretty_name,
        "init_system": os_info.init_system,
        "running_kernel": os_info.kernel_release,
        "system_files": system_files_summary,
        "boot_kernel": boot_kernel_summary,
    }))
}

fn discover_os_info() -> Result<OsInfo, String> {
    let root = Path::new("/");
    let primary = root.join("etc/os-release");
    let content = match read_bounded_file(&primary, DEFAULT_MAX_FILE_BYTES) {
        Ok(data) => data,
        Err(err) if err.code == ErrorCode::NotFound => {
            read_bounded_file(&root.join("usr/lib/os-release"), DEFAULT_MAX_FILE_BYTES).map_err(
                |fallback_err| {
                    format!(
                        "failed to read os-release fallback: {:?}: {}",
                        fallback_err.code, fallback_err.message
                    )
                },
            )?
        }
        Err(err) => {
            return Err(format!(
                "failed to read /etc/os-release: {:?}: {}",
                err.code, err.message
            ));
        }
    };
    let release = parse_os_release(&content).map_err(|err| {
        format!(
            "failed to parse os-release: {:?}: {}",
            err.code, err.message
        )
    })?;
    let raw_kernel = read_bounded_file(
        &root.join("proc/sys/kernel/osrelease"),
        KERNEL_RELEASE_MAX_BYTES,
    )
    .map_err(|err| {
        format!(
            "failed to read /proc/sys/kernel/osrelease: {:?}: {}",
            err.code, err.message
        )
    })?;
    let kernel_release = raw_kernel.trim().to_owned();
    if kernel_release.is_empty() {
        return Err("kernel release string from /proc/sys/kernel/osrelease was empty".to_owned());
    }

    Ok(OsInfo {
        id: release.id,
        name: release.name,
        version_id: release.version_id,
        pretty_name: release.pretty_name,
        kernel_release,
        architecture: std::env::consts::ARCH.to_owned(),
        init_system: detect_init_system(root),
        package_managers: detect_package_managers(root),
    })
}

fn make_scan_request() -> ScanRequest {
    ScanRequest {
        profile_id: None,
        scope: ScanScope {
            categories: vec![DiagnosticCategory::System, DiagnosticCategory::BootKernel],
            device_ids: Vec::new(),
        },
        requested_collectors: Vec::new(),
        timeout_ms: TIMEOUT_MS,
        include_sensitive_local_evidence: true,
        allow_network_probes: false,
    }
}

fn make_context() -> CollectorContext {
    CollectorContext {
        scan_id: ScanId::new(),
        timeout_ms: TIMEOUT_MS,
        local_sensitive_collection: true,
        allow_network_probes: false,
    }
}

fn find_evidence<'a>(records: &'a [Evidence], key: &str) -> Option<&'a Evidence> {
    records.iter().find(|ev| ev.key == key)
}

fn require_evidence<'a>(
    records: &'a [Evidence],
    key: &str,
    scope: &str,
) -> Result<&'a Evidence, String> {
    find_evidence(records, key)
        .ok_or_else(|| format!("{scope}: missing required evidence key '{key}'"))
}

fn require_str<'a>(records: &'a [Evidence], key: &str, scope: &str) -> Result<&'a str, String> {
    let ev = require_evidence(records, key, scope)?;
    ev.value
        .as_str()
        .ok_or_else(|| format!("{scope}: expected '{key}' to be a string, got {}", ev.value))
}

fn require_u64(records: &[Evidence], key: &str, scope: &str) -> Result<u64, String> {
    let ev = require_evidence(records, key, scope)?;
    ev.value.as_u64().ok_or_else(|| {
        format!(
            "{scope}: expected '{key}' to be an unsigned integer, got {}",
            ev.value
        )
    })
}

fn require_false(records: &[Evidence], key: &str, scope: &str) -> Result<(), String> {
    let ev = require_evidence(records, key, scope)?;
    if ev.value.as_bool() != Some(false) {
        return Err(format!(
            "{scope}: expected '{key}' to be false, got {}",
            ev.value
        ));
    }
    Ok(())
}

fn require_array<'a>(
    records: &'a [Evidence],
    key: &str,
    scope: &str,
) -> Result<&'a [Value], String> {
    let ev = require_evidence(records, key, scope)?;
    ev.value.as_array().map(Vec::as_slice).ok_or_else(|| {
        format!(
            "{scope}: expected '{key}' to be a JSON array, got {}",
            ev.value
        )
    })
}

fn assert_no_unsupported_probe_evidence(records: &[Evidence], scope: &str) -> Result<(), String> {
    for ev in records {
        if ev.key.starts_with("probe.")
            && ev.key.ends_with(".status")
            && ev.value.as_str() == Some(ProbeStatus::Unsupported.as_str())
        {
            return Err(format!(
                "{scope}: probe evidence '{}' reported unsupported status",
                ev.key
            ));
        }
    }
    Ok(())
}

fn collect_probe_evidence_map(records: &[Evidence]) -> BTreeMap<String, Value> {
    let mut probe_ids = BTreeSet::new();
    for ev in records {
        if let Some(rest) = ev.key.strip_prefix("probe.")
            && let Some(probe_id) = rest.strip_suffix(".status")
            && !probe_id.is_empty()
        {
            probe_ids.insert(probe_id.to_owned());
        }
    }

    let mut map = BTreeMap::new();
    for probe_id in probe_ids {
        let status = find_evidence(records, &format!("probe.{probe_id}.status"))
            .map_or(Value::Null, |ev| ev.value.clone());
        let exit_code = find_evidence(records, &format!("probe.{probe_id}.exit_code"))
            .map_or(Value::Null, |ev| ev.value.clone());
        let truncated = find_evidence(records, &format!("probe.{probe_id}.truncated"))
            .map_or(Value::Null, |ev| ev.value.clone());
        let has_tool_version = find_evidence(records, &format!("probe.{probe_id}.tool_version"))
            .and_then(|ev| ev.value.as_str())
            .is_some_and(|version| !version.is_empty());
        map.insert(
            probe_id,
            json!({
                "status": status,
                "exit_code": exit_code,
                "truncated": truncated,
                "has_tool_version": has_tool_version,
            }),
        );
    }
    map
}

fn value_or_null(records: &[Evidence], key: &str) -> Value {
    find_evidence(records, key).map_or(Value::Null, |ev| ev.value.clone())
}

fn validate_and_summarize_system_files(records: &[Evidence]) -> Result<Value, String> {
    const SCOPE: &str = "system_files";

    let raw_checks = require_array(records, "system.files.checks", SCOPE)?;
    let mut checks = Vec::with_capacity(raw_checks.len());
    let mut seen_paths = BTreeSet::new();

    for item in raw_checks {
        let path = item
            .get("path")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{SCOPE}: check entry missing string 'path'"))?;
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("{SCOPE}: check '{path}' missing string 'status'"))?;
        let issue_count = item
            .get("issue_count")
            .and_then(Value::as_u64)
            .ok_or_else(|| format!("{SCOPE}: check '{path}' missing integer 'issue_count'"))?;
        let backup_required = item
            .get("backup_required")
            .and_then(Value::as_bool)
            .ok_or_else(|| format!("{SCOPE}: check '{path}' missing boolean 'backup_required'"))?;
        seen_paths.insert(path.to_owned());
        checks.push(json!({
            "path": path,
            "status": status,
            "issue_count": issue_count,
            "backup_required": backup_required,
        }));
    }

    for required in REQUIRED_SYSTEM_FILE_PATHS {
        if !seen_paths.contains(*required) {
            return Err(format!(
                "{SCOPE}: 'system.files.checks' missing required path '{required}'"
            ));
        }
    }

    let issue_count = require_u64(records, "system.files.issue_count", SCOPE)?;
    let broken_symlink_count = require_u64(records, "system.files.broken_symlink_count", SCOPE)?;
    let permission_anomaly_count =
        require_u64(records, "system.files.permission_anomaly_count", SCOPE)?;
    require_false(
        records,
        "system.files.recursive_permission_changes_allowed",
        SCOPE,
    )?;

    let ldconfig_status = require_str(records, "probe.ldconfig.status", SCOPE)?;
    if ldconfig_status == ProbeStatus::Unsupported.as_str() {
        return Err(format!(
            "{SCOPE}: 'probe.ldconfig.status' reported unsupported"
        ));
    }
    let ldconfig_truncated = find_evidence(records, "probe.ldconfig.truncated")
        .and_then(|ev| ev.value.as_bool())
        .unwrap_or(false);
    let ldconfig_library_count =
        if ldconfig_status == ProbeStatus::Ok.as_str() && !ldconfig_truncated {
            let count = require_u64(records, "system.files.ldconfig_library_count", SCOPE)?;
            json!(count)
        } else {
            value_or_null(records, "system.files.ldconfig_library_count")
        };

    Ok(json!({
        "checks": checks,
        "issue_count": issue_count,
        "broken_symlink_count": broken_symlink_count,
        "permission_anomaly_count": permission_anomaly_count,
        "recursive_permission_changes_allowed": false,
        "ldconfig_library_count": ldconfig_library_count,
        "probes": collect_probe_evidence_map(records),
    }))
}

fn validate_and_summarize_boot_kernel(records: &[Evidence]) -> Result<Value, String> {
    const SCOPE: &str = "boot_kernel";

    require_false(records, "boot.bootloader_write_performed", SCOPE)?;
    let kernel_running = require_str(records, "boot.kernel.running", SCOPE)?;
    let kernel_status = require_str(records, "boot.kernel.status", SCOPE)?;
    let installed_kernels_status = require_str(records, "boot.kernels.status", SCOPE)?;
    let installed_kernels = require_array(records, "boot.kernels.installed", SCOPE)?;
    let missing_initramfs_count =
        require_u64(records, "boot.kernels.missing_initramfs_count", SCOPE)?;
    let modules_status = require_str(records, "boot.modules.status", SCOPE)?;
    let modules_loaded_count = require_u64(records, "boot.modules.loaded_count", SCOPE)?;
    let _modules_preview = require_array(records, "boot.modules.preview", SCOPE)?;
    let taint_flags = require_array(records, "boot.kernel.taint_flags", SCOPE)?;
    let firmware_mode = require_str(records, "boot.firmware_mode", SCOPE)?;
    let dkms_status = require_str(records, "boot.dkms.status", SCOPE)?;
    let dkms_entries = require_array(records, "boot.dkms.entries", SCOPE)?;
    let driver_mismatch_count = require_u64(records, "boot.driver_mismatch_count", SCOPE)?;
    let _driver_mismatches = require_array(records, "boot.driver_mismatches", SCOPE)?;
    let secure_boot_status = require_str(records, "boot.secure_boot.status", SCOPE)?;
    let bootloader_kind = require_str(records, "boot.bootloader.kind", SCOPE)?;
    let bootloader_status = require_str(records, "boot.bootloader.status", SCOPE)?;

    let dkms_probe_status = require_str(records, "probe.dkms.status", SCOPE)?;
    if dkms_probe_status == ProbeStatus::Unsupported.as_str() {
        return Err(format!("{SCOPE}: 'probe.dkms.status' reported unsupported"));
    }

    Ok(json!({
        "kernel_running": kernel_running,
        "kernel_status": kernel_status,
        "kernels_status": installed_kernels_status,
        "installed_kernels_count": installed_kernels.len(),
        "installed_kernels_missing_initramfs_count": missing_initramfs_count,
        "modules_status": modules_status,
        "modules_loaded_count": modules_loaded_count,
        "taint_value": value_or_null(records, "boot.kernel.taint_value"),
        "taint_flags": taint_flags,
        "firmware_mode": firmware_mode,
        "dkms_status": dkms_status,
        "dkms_entries_count": dkms_entries.len(),
        "driver_mismatch_count": driver_mismatch_count,
        "secure_boot_status": secure_boot_status,
        "bootloader_kind": bootloader_kind,
        "bootloader_status": bootloader_status,
        "bootloader_entry_count": value_or_null(records, "boot.bootloader.entry_count"),
        "bootloader_write_performed": false,
        "probes": collect_probe_evidence_map(records),
    }))
}
