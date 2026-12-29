//! Read-only hardware inventory collector reading safe `sysfs` attributes without serials or UUIDs.

use crate::system_collectors::run_bounded;
use crate::{
    Collector, CollectorContext, DirEntries, make_evidence_with_source, now_unix_millis,
    read_dir_sorted, read_optional_trimmed,
};
use async_trait::async_trait;
use ld_config::redact_text;
use ld_domain::{AppError, DiagnosticCategory, ErrorCode, Evidence, EvidenceSource, ScanRequest};
use ld_platform::DEFAULT_MAX_FILE_BYTES;
use serde_json::{Map, Value, json};
use std::fs;
use std::io::ErrorKind;
use std::path::{Path, PathBuf};

const MAX_SYSFS_ENTRIES: usize = 256;

/// Explicitly allowlisted DMI files; serial numbers, UUIDs, and asset tags are never read.
const DMI_ALLOWED_FILES: &[&str] = &[
    "sys_vendor",
    "product_name",
    "board_vendor",
    "board_name",
    "bios_version",
];

const DEVICE_CLASSES: &[(&str, &str)] = &[
    ("audio", "sys/class/sound"),
    ("net", "sys/class/net"),
    ("bluetooth", "sys/class/bluetooth"),
    ("input", "sys/class/input"),
    ("video", "sys/class/video4linux"),
    ("display", "sys/class/drm"),
    ("storage", "sys/class/block"),
];

/// Read-only collector gathering DMI, PCI, USB, power supply, hwmon, and device class inventory.
#[derive(Debug, Clone)]
pub struct HardwareCollector {
    root: PathBuf,
    max_file_bytes: usize,
}

impl HardwareCollector {
    /// Creates a collector reading from the live host root (`/`).
    pub fn new() -> Self {
        Self::with_root("/", DEFAULT_MAX_FILE_BYTES)
    }

    /// Creates a collector reading from a custom fixture root directory.
    pub fn with_root(root: impl Into<PathBuf>, max_file_bytes: usize) -> Self {
        Self {
            root: root.into(),
            max_file_bytes,
        }
    }
}

impl Default for HardwareCollector {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl Collector for HardwareCollector {
    fn id(&self) -> &'static str {
        "system.hardware"
    }

    fn category(&self) -> DiagnosticCategory {
        DiagnosticCategory::System
    }

    async fn collect(
        &self,
        _request: &ScanRequest,
        context: &CollectorContext,
    ) -> Result<Vec<Evidence>, AppError> {
        let root = self.root.clone();
        let max_bytes = self.max_file_bytes;
        let scan_id = context.scan_id;
        run_bounded(context.timeout_ms, move || {
            let ts = now_unix_millis();
            let mut out = Vec::with_capacity(16);
            collect_dmi(&root, max_bytes, scan_id, ts, &mut out);
            collect_pci(&root, max_bytes, scan_id, ts, &mut out);
            collect_usb(&root, max_bytes, scan_id, ts, &mut out);
            collect_power_supplies(&root, max_bytes, scan_id, ts, &mut out);
            collect_hwmon(&root, max_bytes, scan_id, ts, &mut out);
            collect_device_classes(&root, scan_id, ts, &mut out);
            Ok(out)
        })
        .await
    }
}

fn push_sysfs(
    out: &mut Vec<Evidence>,
    scan_id: ld_domain::ScanId,
    key: &str,
    value: Value,
    ts: ld_domain::UnixMillis,
) {
    out.push(make_evidence_with_source(
        scan_id,
        "system.hardware",
        key,
        value,
        None,
        ts,
        EvidenceSource::Sysfs,
    ));
}

fn collect_dmi(
    root: &Path,
    max_bytes: usize,
    scan_id: ld_domain::ScanId,
    ts: ld_domain::UnixMillis,
    out: &mut Vec<Evidence>,
) {
    let dmi_dir = root.join("sys/class/dmi/id");
    match fs::read_dir(&dmi_dir) {
        Err(err) if err.kind() == ErrorKind::NotFound => {
            push_sysfs(
                out,
                scan_id,
                "hardware.dmi.status",
                json!("not_detected"),
                ts,
            );
            return;
        }
        Err(err) if err.kind() == ErrorKind::PermissionDenied => {
            push_sysfs(
                out,
                scan_id,
                "hardware.dmi.status",
                json!("permission_denied"),
                ts,
            );
            return;
        }
        Err(_) => {
            push_sysfs(out, scan_id, "hardware.dmi.status", json!("failed"), ts);
            return;
        }
        Ok(_) => {}
    }

    let mut found_any = false;
    let mut denied_any = false;
    for field in DMI_ALLOWED_FILES {
        match read_optional_trimmed(root, &dmi_dir.join(field), max_bytes) {
            Ok(Some(value)) => {
                found_any = true;
                let (redacted, _) = redact_text(&value);
                push_sysfs(
                    out,
                    scan_id,
                    &format!("hardware.dmi.{field}"),
                    json!(redacted),
                    ts,
                );
            }
            Err(err) if err.code == ErrorCode::PermissionDenied => denied_any = true,
            Ok(None) | Err(_) => {}
        }
    }

    let status = if found_any {
        "available"
    } else if denied_any {
        "permission_denied"
    } else {
        "not_detected"
    };
    push_sysfs(out, scan_id, "hardware.dmi.status", json!(status), ts);
}

fn read_driver_basename(device_dir: &Path) -> Result<Option<String>, ErrorKind> {
    let driver_path = device_dir.join("driver");
    match fs::read_link(&driver_path) {
        Ok(target) => Ok(target
            .file_name()
            .map(|name| redact_text(&name.to_string_lossy()).0)),
        Err(err) if err.kind() == ErrorKind::NotFound => Ok(None),
        Err(err) if err.kind() == ErrorKind::PermissionDenied => Err(ErrorKind::PermissionDenied),
        Err(err) => Err(err.kind()),
    }
}

fn collect_pci(
    root: &Path,
    max_bytes: usize,
    scan_id: ld_domain::ScanId,
    ts: ld_domain::UnixMillis,
    out: &mut Vec<Evidence>,
) {
    let entries = match read_dir_sorted(&root.join("sys/bus/pci/devices"), MAX_SYSFS_ENTRIES) {
        DirEntries::Ready(list) => list,
        DirEntries::NotFound => {
            push_sysfs(
                out,
                scan_id,
                "hardware.pci.status",
                json!("not_detected"),
                ts,
            );
            return;
        }
        DirEntries::PermissionDenied => {
            push_sysfs(
                out,
                scan_id,
                "hardware.pci.status",
                json!("permission_denied"),
                ts,
            );
            return;
        }
        DirEntries::Failed => {
            push_sysfs(out, scan_id, "hardware.pci.status", json!("failed"), ts);
            return;
        }
    };

    let mut devices = Vec::new();
    let mut unbound = Vec::new();
    for (slot, path) in entries {
        let vendor = read_redacted_opt(root, &path.join("vendor"), max_bytes);
        let device = read_redacted_opt(root, &path.join("device"), max_bytes);
        let class = read_redacted_opt(root, &path.join("class"), max_bytes);
        let driver = read_driver_basename(&path);
        let driver_json = match &driver {
            Ok(Some(name)) => json!(name),
            Ok(None) => Value::Null,
            Err(ErrorKind::PermissionDenied) => json!("permission_denied"),
            Err(_) => json!("failed"),
        };
        devices.push(json!({
            "slot": redact_text(&slot).0,
            "vendor": vendor,
            "device": device,
            "class": class,
            "driver": driver_json,
        }));
        if matches!(driver, Ok(None)) {
            unbound.push(json!({
                "slot": redact_text(&slot).0,
                "vendor": vendor,
                "device": device,
                "class": class,
                "status": "driver_failure_candidate",
            }));
        }
    }

    push_sysfs(out, scan_id, "hardware.pci.status", json!("available"), ts);
    push_sysfs(out, scan_id, "hardware.pci.devices", json!(devices), ts);
    push_sysfs(
        out,
        scan_id,
        "hardware.pci.unbound_devices",
        json!(unbound),
        ts,
    );
}

fn collect_usb(
    root: &Path,
    max_bytes: usize,
    scan_id: ld_domain::ScanId,
    ts: ld_domain::UnixMillis,
    out: &mut Vec<Evidence>,
) {
    let entries = match read_dir_sorted(&root.join("sys/bus/usb/devices"), MAX_SYSFS_ENTRIES) {
        DirEntries::Ready(list) => list,
        DirEntries::NotFound => {
            push_sysfs(
                out,
                scan_id,
                "hardware.usb.status",
                json!("not_detected"),
                ts,
            );
            return;
        }
        DirEntries::PermissionDenied => {
            push_sysfs(
                out,
                scan_id,
                "hardware.usb.status",
                json!("permission_denied"),
                ts,
            );
            return;
        }
        DirEntries::Failed => {
            push_sysfs(out, scan_id, "hardware.usb.status", json!("failed"), ts);
            return;
        }
    };

    let mut devices = Vec::new();
    for (bus_id, path) in entries {
        if bus_id.contains(':') {
            continue;
        }
        let vendor_id = read_redacted_opt(root, &path.join("idVendor"), max_bytes);
        let product_id = read_redacted_opt(root, &path.join("idProduct"), max_bytes);
        let product = read_redacted_opt(root, &path.join("product"), max_bytes);
        if vendor_id.is_none() && product_id.is_none() && product.is_none() {
            continue;
        }
        devices.push(json!({
            "bus_id": redact_text(&bus_id).0,
            "vendor_id": vendor_id,
            "product_id": product_id,
            "product": product,
        }));
    }

    push_sysfs(out, scan_id, "hardware.usb.status", json!("available"), ts);
    push_sysfs(out, scan_id, "hardware.usb.devices", json!(devices), ts);
}

fn collect_power_supplies(
    root: &Path,
    max_bytes: usize,
    scan_id: ld_domain::ScanId,
    ts: ld_domain::UnixMillis,
    out: &mut Vec<Evidence>,
) {
    let entries = match read_dir_sorted(&root.join("sys/class/power_supply"), MAX_SYSFS_ENTRIES) {
        DirEntries::Ready(list) => list,
        DirEntries::NotFound => {
            push_sysfs(
                out,
                scan_id,
                "hardware.power_supply.status",
                json!("not_detected"),
                ts,
            );
            return;
        }
        DirEntries::PermissionDenied => {
            push_sysfs(
                out,
                scan_id,
                "hardware.power_supply.status",
                json!("permission_denied"),
                ts,
            );
            return;
        }
        DirEntries::Failed => {
            push_sysfs(
                out,
                scan_id,
                "hardware.power_supply.status",
                json!("failed"),
                ts,
            );
            return;
        }
    };

    let mut devices = Vec::new();
    for (name, path) in entries {
        let supply_type = read_redacted_opt(root, &path.join("type"), max_bytes);
        let status = read_redacted_opt(root, &path.join("status"), max_bytes);
        let capacity = read_optional_trimmed(root, &path.join("capacity"), max_bytes)
            .ok()
            .flatten()
            .and_then(|val| val.parse::<u64>().ok());
        let cycle_count = read_optional_trimmed(root, &path.join("cycle_count"), max_bytes)
            .ok()
            .flatten()
            .and_then(|val| val.parse::<u64>().ok());
        devices.push(json!({
            "name": redact_text(&name).0,
            "type": supply_type,
            "status": status,
            "capacity": capacity,
            "cycle_count": cycle_count,
        }));
    }

    push_sysfs(
        out,
        scan_id,
        "hardware.power_supply.status",
        json!("available"),
        ts,
    );
    push_sysfs(
        out,
        scan_id,
        "hardware.power_supply.devices",
        json!(devices),
        ts,
    );
}

fn collect_hwmon(
    root: &Path,
    max_bytes: usize,
    scan_id: ld_domain::ScanId,
    ts: ld_domain::UnixMillis,
    out: &mut Vec<Evidence>,
) {
    let entries = match read_dir_sorted(&root.join("sys/class/hwmon"), MAX_SYSFS_ENTRIES) {
        DirEntries::Ready(list) => list,
        DirEntries::NotFound => {
            push_sysfs(
                out,
                scan_id,
                "hardware.hwmon.status",
                json!("not_detected"),
                ts,
            );
            return;
        }
        DirEntries::PermissionDenied => {
            push_sysfs(
                out,
                scan_id,
                "hardware.hwmon.status",
                json!("permission_denied"),
                ts,
            );
            return;
        }
        DirEntries::Failed => {
            push_sysfs(out, scan_id, "hardware.hwmon.status", json!("failed"), ts);
            return;
        }
    };

    let mut sensors = Vec::new();
    for (device, path) in entries {
        let name = read_redacted_opt(root, &path.join("name"), max_bytes);
        let (temperatures, fans) = read_hwmon_inputs(root, &path, max_bytes);
        sensors.push(json!({
            "device": redact_text(&device).0,
            "name": name,
            "temperatures": temperatures,
            "fans": fans,
        }));
    }

    push_sysfs(
        out,
        scan_id,
        "hardware.hwmon.status",
        json!("available"),
        ts,
    );
    push_sysfs(out, scan_id, "hardware.hwmon.sensors", json!(sensors), ts);
}

fn read_hwmon_inputs(root: &Path, dir: &Path, max_bytes: usize) -> (Vec<Value>, Vec<Value>) {
    let DirEntries::Ready(files) = read_dir_sorted(dir, MAX_SYSFS_ENTRIES) else {
        return (Vec::new(), Vec::new());
    };
    let mut temperatures = Vec::new();
    let mut fans = Vec::new();
    for (file_name, file_path) in files {
        if let Some(prefix) = file_name
            .strip_suffix("_input")
            .filter(|p| p.starts_with("temp") && p[4..].bytes().all(|b| b.is_ascii_digit()))
            && let Ok(Some(raw)) = read_optional_trimmed(root, &file_path, max_bytes)
            && let Ok(millicelsius) = raw.parse::<i64>()
        {
            let label = read_redacted_opt(root, &dir.join(format!("{prefix}_label")), max_bytes);
            temperatures.push(json!({
                "sensor": prefix,
                "label": label,
                "millicelsius": millicelsius,
            }));
        } else if let Some(prefix) = file_name
            .strip_suffix("_input")
            .filter(|p| p.starts_with("fan") && p[3..].bytes().all(|b| b.is_ascii_digit()))
            && let Ok(Some(raw)) = read_optional_trimmed(root, &file_path, max_bytes)
            && let Ok(rpm) = raw.parse::<u64>()
        {
            let label = read_redacted_opt(root, &dir.join(format!("{prefix}_label")), max_bytes);
            fans.push(json!({
                "sensor": prefix,
                "label": label,
                "rpm": rpm,
            }));
        }
    }
    (temperatures, fans)
}

fn collect_device_classes(
    root: &Path,
    scan_id: ld_domain::ScanId,
    ts: ld_domain::UnixMillis,
    out: &mut Vec<Evidence>,
) {
    let mut summary = Map::new();
    for (class_name, rel_path) in DEVICE_CLASSES {
        let status = match fs::read_dir(root.join(rel_path)) {
            Ok(mut iter) => {
                if iter.next().is_some() {
                    "available"
                } else {
                    "not_detected"
                }
            }
            Err(err) if err.kind() == ErrorKind::NotFound => "not_detected",
            Err(err) if err.kind() == ErrorKind::PermissionDenied => "permission_denied",
            Err(_) => "failed",
        };
        summary.insert((*class_name).to_owned(), json!(status));
    }
    push_sysfs(
        out,
        scan_id,
        "hardware.device_classes",
        Value::Object(summary),
        ts,
    );
}

fn read_redacted_opt(root: &Path, path: &Path, max_bytes: usize) -> Option<String> {
    read_optional_trimmed(root, path, max_bytes)
        .ok()
        .flatten()
        .map(|raw| redact_text(&raw).0)
}
