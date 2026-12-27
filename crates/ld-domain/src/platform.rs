//! Normalized operating system, init system, package manager, and hardware device types.

use crate::ids::DeviceId;
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Normalized host operating-system identity and platform metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OsInfo {
    /// Distribution identifier from `/etc/os-release` (e.g., `"ubuntu"`, `"fedora"`).
    pub id: String,
    /// Distribution name.
    pub name: String,
    /// Distribution version identifier, when present.
    pub version_id: Option<String>,
    /// Human-readable OS name, when present.
    pub pretty_name: Option<String>,
    /// Running kernel release string.
    pub kernel_release: String,
    /// CPU architecture (e.g., `"x86_64"`, `"aarch64"`).
    pub architecture: String,
    /// Detected init system.
    pub init_system: InitSystem,
    /// Detected package managers (read-only discovery).
    pub package_managers: Vec<PackageManagerKind>,
}

/// Host init system / service manager family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InitSystem {
    /// systemd init and service manager.
    Systemd,
    /// `OpenRC` init system.
    OpenRc,
    /// `SysVinit`.
    SysV,
    /// Unrecognized or undetected init system.
    Unknown,
}

/// Supported and planned Linux package manager kinds (ADR-009).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PackageManagerKind {
    /// Debian/Ubuntu APT & dpkg.
    Apt,
    /// Fedora/RHEL DNF & RPM.
    Dnf,
    /// openSUSE Zypper.
    Zypper,
    /// Arch Linux Pacman.
    Pacman,
    /// Alpine Linux APK.
    Apk,
    /// Nix package manager.
    Nix,
    /// Gentoo Portage.
    Portage,
    /// Flatpak sandboxed applications.
    Flatpak,
    /// Snap packages.
    Snap,
    /// `AppImage` bundles.
    AppImage,
    /// Unrecognized package manager.
    Unknown,
}

/// Inventory record describing a discovered hardware device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Device {
    /// Opaque device identifier.
    pub id: DeviceId,
    /// High-level hardware class.
    pub class: DeviceClass,
    /// Reported vendor name, when available.
    pub vendor: Option<String>,
    /// Reported model name, when available.
    pub model: Option<String>,
    /// Bound kernel driver name, when available.
    pub driver: Option<String>,
    /// PCI vendor:device ID, when applicable.
    pub pci_id: Option<String>,
    /// USB vendor:product ID, when applicable.
    pub usb_id: Option<String>,
    /// Kernel sysfs path, when available.
    pub kernel_path: Option<String>,
    /// Bounded structured device attributes.
    pub attributes: Value,
}

/// Hardware device classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceClass {
    /// Central processing unit.
    Cpu,
    /// System memory.
    Memory,
    /// Generic PCI device.
    Pci,
    /// Graphics processor.
    Gpu,
    /// Audio controller or endpoint.
    Audio,
    /// Network adapter.
    Network,
    /// Block storage device.
    Storage,
    /// Connected display/monitor.
    Display,
    /// Battery or power supply.
    Battery,
    /// USB device.
    Usb,
    /// Bluetooth adapter or device.
    Bluetooth,
    /// Unclassified hardware device.
    Other,
}
