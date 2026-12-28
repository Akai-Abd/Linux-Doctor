//! Read-only Phase 2 collector probe client for disposable QEMU/KVM VM verification.
//!
//! Invoked inside a disposable guest VM with an explicit scenario label. Never mutates host
//! state, never modifies process locale variables, never invokes a shell, and never prints raw
//! journal lines, raw repository warning lines, or sensitive paths to stdout.

use ld_collectors::packages::{
    AptDpkgAdapter, PackageChangeRequest, PackageManagerAdapter, PackageTransactionPreview,
    PackagesCollector,
};
use ld_collectors::probe::ProbeStatus;
use ld_collectors::services_logs::ServicesCollector;
use ld_collectors::storage::StorageCollector;
use ld_collectors::{Collector, CollectorContext};
use ld_domain::{
    DiagnosticCategory, ErrorCode, Evidence, OsInfo, RedactionLevel, ScanId, ScanRequest, ScanScope,
};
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
const REQUIRED_PACKAGE_PROBES: &[&str] = &[
    "dpkg.audit",
    "dpkg_query.status",
    "apt_cache.policy",
    "apt_get.check",
];

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let label = match args.as_slice() {
        [value] if !value.trim().is_empty() => value.as_str(),
        _ => {
            eprintln!("FAIL: usage: phase2_probes_vm_client <label>");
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

    let packages_records = PackagesCollector::new()
        .collect(&request, &context)
        .await
        .map_err(|err| format!("PackagesCollector failed: {:?}: {}", err.code, err.message))?;
    let preview = AptDpkgAdapter::new()
        .preview_transaction(&os_info, &PackageChangeRequest::CheckUpgrade)
        .await
        .map_err(|err| {
            format!(
                "AptDpkgAdapter::preview_transaction failed: {:?}: {}",
                err.code, err.message
            )
        })?;
    let services_records = ServicesCollector::new()
        .collect(&request, &context)
        .await
        .map_err(|err| format!("ServicesCollector failed: {:?}: {}", err.code, err.message))?;
    let storage_records = StorageCollector::new()
        .collect(&request, &context)
        .await
        .map_err(|err| format!("StorageCollector failed: {:?}: {}", err.code, err.message))?;

    assert_no_unsupported_probe_evidence(&packages_records, "packages")?;
    assert_no_unsupported_probe_evidence(&services_records, "services")?;
    assert_no_unsupported_probe_evidence(&storage_records, "storage")?;

    let packages_summary = validate_and_summarize_packages(&packages_records, &preview)?;
    let services_summary = validate_and_summarize_services(&services_records)?;
    let storage_summary = validate_and_summarize_storage(&storage_records)?;

    Ok(json!({
        "label": label,
        "env_locale": read_env_locale(),
        "distro_id": os_info.id,
        "pretty_name": os_info.pretty_name,
        "init_system": os_info.init_system,
        "packages": packages_summary,
        "services": services_summary,
        "storage": storage_summary,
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
            categories: vec![
                DiagnosticCategory::Packages,
                DiagnosticCategory::Services,
                DiagnosticCategory::Storage,
            ],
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

fn read_env_locale() -> Value {
    json!({
        "LC_ALL": std::env::var("LC_ALL").ok(),
        "LANG": std::env::var("LANG").ok(),
        "LANGUAGE": std::env::var("LANGUAGE").ok(),
    })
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

fn require_local_only_if_present(
    records: &[Evidence],
    key: &str,
    scope: &str,
) -> Result<Option<RedactionLevel>, String> {
    let Some(ev) = find_evidence(records, key) else {
        return Ok(None);
    };
    if ev.redaction != RedactionLevel::LocalOnly {
        return Err(format!(
            "{scope}: expected '{key}' redaction to be local_only, got {:?}",
            ev.redaction
        ));
    }
    Ok(Some(ev.redaction))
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

fn array_len_if_present(ev: Option<&Evidence>, key: &str) -> Result<Option<usize>, String> {
    let Some(record) = ev else {
        return Ok(None);
    };
    let len = record
        .value
        .as_array()
        .ok_or_else(|| format!("expected '{key}' evidence value to be a JSON array"))?
        .len();
    Ok(Some(len))
}

fn collect_package_probe_statuses(ev: &Evidence) -> Result<BTreeMap<String, Value>, String> {
    let items = ev
        .value
        .as_array()
        .ok_or_else(|| "packages: 'package.probe_statuses' must be a JSON array".to_owned())?;
    let mut statuses = BTreeMap::new();
    for item in items {
        let probe_id = item
            .get("probe_id")
            .and_then(Value::as_str)
            .ok_or_else(|| "packages: probe summary missing string 'probe_id'".to_owned())?;
        let status = item
            .get("status")
            .and_then(Value::as_str)
            .ok_or_else(|| format!("packages: probe '{probe_id}' missing string 'status'"))?;
        if status == ProbeStatus::Unsupported.as_str() {
            return Err(format!(
                "packages: probe '{probe_id}' reported unsupported status"
            ));
        }
        let exit_code = item.get("exit_code").cloned().unwrap_or(Value::Null);
        let has_tool_version = item
            .get("tool_version")
            .and_then(Value::as_str)
            .is_some_and(|version| !version.is_empty());
        statuses.insert(
            probe_id.to_owned(),
            json!({
                "status": status,
                "exit_code": exit_code,
                "has_tool_version": has_tool_version,
            }),
        );
    }

    for required in REQUIRED_PACKAGE_PROBES {
        if !statuses.contains_key(*required) {
            return Err(format!(
                "packages: 'package.probe_statuses' missing required probe '{required}'"
            ));
        }
    }
    Ok(statuses)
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

fn validate_and_summarize_packages(
    records: &[Evidence],
    preview: &PackageTransactionPreview,
) -> Result<Value, String> {
    let manager = require_evidence(records, "package.manager", "packages")?;
    if manager.value.as_str() != Some("apt") {
        return Err(format!(
            "packages: expected package.manager == \"apt\", got {}",
            manager.value
        ));
    }
    let supported = require_evidence(records, "package.adapter_supported", "packages")?;
    if supported.value.as_bool() != Some(true) {
        return Err(format!(
            "packages: expected package.adapter_supported == true, got {}",
            supported.value
        ));
    }

    let probe_statuses_ev = require_evidence(records, "package.probe_statuses", "packages")?;
    let probe_statuses = collect_package_probe_statuses(probe_statuses_ev)?;
    let repo_redaction =
        require_local_only_if_present(records, "package.repository_warnings", "packages")?;
    let repo_warnings_count = array_len_if_present(
        find_evidence(records, "package.repository_warnings"),
        "package.repository_warnings",
    )?;

    Ok(json!({
        "probe_statuses": probe_statuses,
        "interrupted_transactions": value_or_null(records, "package.interrupted_transactions"),
        "broken_packages": value_or_null(records, "package.broken_packages"),
        "held_packages": value_or_null(records, "package.held_packages"),
        "unmet_dependencies": value_or_null(records, "package.unmet_dependencies"),
        "stale_metadata_detected": value_or_null(records, "package.stale_metadata_detected"),
        "signature_errors": value_or_null(records, "package.signature_errors"),
        "repository_warnings_count": repo_warnings_count,
        "repository_warnings_redaction": repo_redaction,
        "downgrade_warnings": value_or_null(records, "package.downgrade_warnings"),
        "limitations": value_or_null(records, "package.limitations"),
        "preview_supported": preview.supported,
        "preview_would_upgrade_count": preview.would_upgrade.len(),
        "preview_would_remove_count": preview.would_remove.len(),
        "preview_limitations": preview.limitations,
    }))
}

fn validate_and_summarize_services(records: &[Evidence]) -> Result<Value, String> {
    let init_system = require_evidence(records, "service.init_system", "services")?;
    let failed_status = require_evidence(records, "service.failed_units_status", "services")?;
    let disabled_status = require_evidence(records, "service.disabled_units_status", "services")?;
    let journal_status = require_evidence(records, "service.journal_status", "services")?;
    let journal_redaction =
        require_local_only_if_present(records, "service.journal_warnings", "services")?;
    let disabled_units_count = array_len_if_present(
        find_evidence(records, "service.disabled_units"),
        "service.disabled_units",
    )?;
    let journal_warnings_count = array_len_if_present(
        find_evidence(records, "service.journal_warnings"),
        "service.journal_warnings",
    )?;

    Ok(json!({
        "init_system": init_system.value,
        "failed_units_status": failed_status.value,
        "failed_units": value_or_null(records, "service.failed_units"),
        "disabled_units_status": disabled_status.value,
        "disabled_units_count": disabled_units_count,
        "journal_status": journal_status.value,
        "journal_warnings_count": journal_warnings_count,
        "journal_warnings_redaction": journal_redaction,
        "probes": collect_probe_evidence_map(records),
    }))
}

fn validate_and_summarize_storage(records: &[Evidence]) -> Result<Value, String> {
    let mount_count = require_evidence(records, "storage.mount_count", "storage")?;
    let _block_devices = require_evidence(records, "storage.block_devices", "storage")?;
    let smart_status = require_evidence(records, "storage.smart_status", "storage")?;
    let io_error_indicators = require_evidence(records, "storage.io_error_indicators", "storage")?;
    let smart_devices = find_evidence(records, "storage.smart_devices")
        .map_or_else(|| json!([]), |ev| ev.value.clone());

    Ok(json!({
        "mount_count": mount_count.value,
        "readonly_mounts": value_or_null(records, "storage.readonly_mounts"),
        "smart_status": smart_status.value,
        "smart_devices": smart_devices,
        "io_error_indicators": io_error_indicators.value,
        "probes": collect_probe_evidence_map(records),
    }))
}
