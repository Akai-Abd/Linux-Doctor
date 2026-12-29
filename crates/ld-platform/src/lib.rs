//! Read-only Linux platform, kernel, architecture, init system, and package manager discovery.
//!
//! All discovery performs bounded direct filesystem reads without shelling out
//! or modifying system state.

use async_trait::async_trait;
use ld_domain::{
    AppError, Device, DeviceClass, DeviceId, ErrorCode, InitSystem, OsInfo, PackageManagerKind,
};
use serde_json::json;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// Default upper bound (256 KiB) for single `procfs`, `sysfs`, or `os-release` reads.
pub const DEFAULT_MAX_FILE_BYTES: usize = 256 * 1024;

/// Parsed identity fields extracted from `/etc/os-release` or `/usr/lib/os-release`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsReleaseFields {
    /// Distribution identifier (normalized to lowercase, e.g., `"ubuntu"`, `"fedora"`).
    pub id: String,
    /// Distribution display name.
    pub name: String,
    /// Optional distribution release version.
    pub version_id: Option<String>,
    /// Optional human-readable OS name.
    pub pretty_name: Option<String>,
}

/// Summary of read-only platform capabilities discovered on the current host.
#[allow(clippy::struct_excessive_bools)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlatformCapabilities {
    /// Whether the systemd journal directory appears present on the host.
    pub can_read_journal: bool,
    /// Whether systemd appears active as the host init system.
    pub can_manage_services: bool,
    /// Whether at least one supported package manager binary was found.
    pub can_manage_packages: bool,
    /// Whether standard network control interfaces appear present.
    pub can_manage_network: bool,
    /// Read-only list of detected package managers.
    pub supported_package_managers: Vec<PackageManagerKind>,
}

/// Read-only abstraction over host platform discovery (TDD §3.1).
#[async_trait]
pub trait PlatformProvider: Send + Sync {
    /// Discovers normalized operating-system metadata without shelling out.
    async fn os_info(&self) -> Result<OsInfo, AppError>;
    /// Enumerates discovered hardware devices using bounded read-only reads.
    async fn enumerate_devices(&self) -> Result<Vec<Device>, AppError>;
    /// Reports discovered platform capability flags.
    async fn capabilities(&self) -> Result<PlatformCapabilities, AppError>;
}

/// Bounded read-only UTF-8 file reader preventing unbounded memory growth.
///
/// # Errors
///
/// Returns `AppError` with `NotFound`, `PermissionDenied`, or `InvalidArgument`
/// (when the file exceeds `max_bytes` or contains invalid UTF-8).
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> Result<String, AppError> {
    read_bounded_file_with_flags(path, max_bytes, libc::O_NONBLOCK | libc::O_CLOEXEC)
}

/// Bounded read-only UTF-8 file reader enforcing canonical-root containment for non-`/` roots
/// while still permitting internal symlinks within that root (e.g., `etc/resolv.conf` or `sysfs`).
///
/// # Errors
///
/// Returns `AppError` with `NotFound`, `PermissionDenied`, or `InvalidArgument`
/// (on root escape, non-regular files, size overflow, or invalid UTF-8).
pub fn read_bounded_file_contained(
    root: &Path,
    path: &Path,
    max_bytes: usize,
) -> Result<String, AppError> {
    if root == Path::new("/") {
        return read_bounded_file(path, max_bytes);
    }
    let canonical_root = root.canonicalize().map_err(|err| map_io_error(&err))?;
    let canonical_path = path.canonicalize().map_err(|err| map_io_error(&err))?;
    if !canonical_path.starts_with(&canonical_root) {
        return Err(platform_error(
            ErrorCode::InvalidArgument,
            "Fixture path escapes the configured root directory.",
            false,
            "Remove symlinks or path traversal outside the fixture root.",
        ));
    }
    read_bounded_file(&canonical_path, max_bytes)
}

/// Bounded read-only UTF-8 file reader enforcing `O_NOFOLLOW` and canonical-root containment
/// when reading from a non-root fixture directory.
///
/// # Errors
///
/// Returns `AppError` with `NotFound`, `PermissionDenied`, or `InvalidArgument`
/// (on symlinks, root escape, non-regular files, size overflow, or invalid UTF-8).
pub fn read_bounded_file_under_root(
    root: &Path,
    path: &Path,
    max_bytes: usize,
) -> Result<String, AppError> {
    if root == Path::new("/") {
        return read_bounded_file(path, max_bytes);
    }
    let canonical_root = root.canonicalize().map_err(|err| map_io_error(&err))?;
    let file = open_regular_nonblock(path, libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)?;
    let canonical_path = path.canonicalize().map_err(|err| map_io_error(&err))?;
    if !canonical_path.starts_with(&canonical_root) {
        return Err(platform_error(
            ErrorCode::InvalidArgument,
            "Fixture path escapes the configured root directory.",
            false,
            "Remove symlinks or path traversal outside the fixture root.",
        ));
    }
    read_open_file_bounded(file, max_bytes)
}

fn read_bounded_file_with_flags(
    path: &Path,
    max_bytes: usize,
    flags: i32,
) -> Result<String, AppError> {
    let file = open_regular_nonblock(path, flags)?;
    read_open_file_bounded(file, max_bytes)
}

fn open_regular_nonblock(path: &Path, flags: i32) -> Result<File, AppError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(flags)
        .open(path)
        .map_err(|err| map_io_error(&err))?;
    let metadata = file.metadata().map_err(|err| map_io_error(&err))?;
    if !metadata.is_file() {
        return Err(platform_error(
            ErrorCode::InvalidArgument,
            "System metadata path is not a regular file.",
            false,
            "Verify the path points to a regular file.",
        ));
    }
    Ok(file)
}

fn read_open_file_bounded(file: File, max_bytes: usize) -> Result<String, AppError> {
    let limit = u64::try_from(max_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buffer = Vec::new();
    file.take(limit)
        .read_to_end(&mut buffer)
        .map_err(|err| map_io_error(&err))?;

    if buffer.len() > max_bytes {
        return Err(platform_error(
            ErrorCode::InvalidArgument,
            "System metadata file exceeded the allowed read limit.",
            false,
            "Check system file integrity and report this issue if it persists.",
        ));
    }

    String::from_utf8(buffer).map_err(|_| {
        platform_error(
            ErrorCode::InvalidArgument,
            "System metadata file contains invalid UTF-8 data.",
            false,
            "Verify the file encoding before retrying discovery.",
        )
    })
}

/// Parses freedesktop `os-release` key-value content without executing shell code.
///
/// # Errors
///
/// Returns `AppError` with `PlatformUnsupported` when required `ID` or `NAME`
/// fields are missing, or `InvalidArgument` on malformed quoting.
pub fn parse_os_release(content: &str) -> Result<OsReleaseFields, AppError> {
    let mut id = None;
    let mut name = None;
    let mut version_id = None;
    let mut pretty_name = None;

    for raw_line in content.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((raw_key, raw_value)) = line.split_once('=') else {
            continue;
        };
        let key = raw_key.trim();
        let value = unquote_os_release_value(raw_value.trim())?;
        if value.is_empty() {
            continue;
        }
        match key {
            "ID" => id = Some(value.to_ascii_lowercase()),
            "NAME" => name = Some(value),
            "VERSION_ID" => version_id = Some(value),
            "PRETTY_NAME" => pretty_name = Some(value),
            _ => {}
        }
    }

    match (id, name) {
        (Some(id), Some(name)) => Ok(OsReleaseFields {
            id,
            name,
            version_id,
            pretty_name,
        }),
        _ => Err(platform_error(
            ErrorCode::PlatformUnsupported,
            "Required distribution identity fields (ID, NAME) are missing from os-release.",
            false,
            "Restricted compatibility mode will be used; incompatible repairs are disabled.",
        )),
    }
}

/// Detects the host init system from read-only filesystem markers beneath `root`.
pub fn detect_init_system(root: &Path) -> InitSystem {
    if root.join("run/systemd/system").is_dir() {
        return InitSystem::Systemd;
    }

    let Ok(comm) = read_bounded_file_under_root(root, &root.join("proc/1/comm"), 128) else {
        return InitSystem::Unknown;
    };

    match comm.trim() {
        "systemd" => InitSystem::Systemd,
        "openrc" | "openrc-init" => InitSystem::OpenRc,
        "init" => InitSystem::SysV,
        _ => InitSystem::Unknown,
    }
}

/// Detects installed package managers read-only by checking binary paths beneath `root`.
pub fn detect_package_managers(root: &Path) -> Vec<PackageManagerKind> {
    const MARKERS: &[(&[&str], PackageManagerKind)] = &[
        (
            &["usr/bin/apt-get", "usr/bin/apt", "bin/apt-get"],
            PackageManagerKind::Apt,
        ),
        (&["usr/bin/dnf", "bin/dnf"], PackageManagerKind::Dnf),
        (
            &["usr/bin/zypper", "bin/zypper"],
            PackageManagerKind::Zypper,
        ),
        (
            &["usr/bin/pacman", "bin/pacman"],
            PackageManagerKind::Pacman,
        ),
        (&["usr/bin/apk", "sbin/apk"], PackageManagerKind::Apk),
        (
            &["usr/bin/nix", "nix/var/nix/profiles/default/bin/nix"],
            PackageManagerKind::Nix,
        ),
        (&["usr/bin/emerge"], PackageManagerKind::Portage),
        (
            &["usr/bin/flatpak", "bin/flatpak"],
            PackageManagerKind::Flatpak,
        ),
        (&["usr/bin/snap", "bin/snap"], PackageManagerKind::Snap),
    ];

    MARKERS
        .iter()
        .filter_map(|(paths, kind)| {
            paths
                .iter()
                .any(|rel| root.join(rel).is_file())
                .then_some(*kind)
        })
        .collect()
}

/// Linux implementation of [`PlatformProvider`] backed by direct bounded reads.
#[derive(Debug, Clone)]
pub struct LinuxPlatformProvider {
    root: PathBuf,
    architecture: String,
    max_file_bytes: usize,
}

impl LinuxPlatformProvider {
    /// Creates a provider targeting the live host root (`/`).
    pub fn new() -> Self {
        Self::with_root("/", std::env::consts::ARCH)
    }

    /// Creates a provider targeting a custom root directory for fixture tests.
    pub fn with_root(root: impl Into<PathBuf>, architecture: impl Into<String>) -> Self {
        Self {
            root: root.into(),
            architecture: architecture.into(),
            max_file_bytes: DEFAULT_MAX_FILE_BYTES,
        }
    }

    /// Returns the filesystem root used by this provider.
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn read_os_release(&self) -> Result<OsReleaseFields, AppError> {
        let primary = self.root.join("etc/os-release");
        let content = match read_bounded_file_under_root(&self.root, &primary, self.max_file_bytes)
        {
            Ok(data) => data,
            Err(err) if err.code == ErrorCode::NotFound => read_bounded_file_under_root(
                &self.root,
                &self.root.join("usr/lib/os-release"),
                self.max_file_bytes,
            )?,
            Err(err) => return Err(err),
        };
        parse_os_release(&content)
    }

    fn read_kernel_release(&self) -> Result<String, AppError> {
        let raw = read_bounded_file_under_root(
            &self.root,
            &self.root.join("proc/sys/kernel/osrelease"),
            256,
        )?;
        let release = raw.trim().to_owned();
        if release.is_empty() {
            return Err(platform_error(
                ErrorCode::CapabilityUnavailable,
                "Kernel release string was empty.",
                false,
                "Verify /proc is mounted and readable.",
            ));
        }
        Ok(release)
    }
}

impl Default for LinuxPlatformProvider {
    fn default() -> Self {
        Self::new()
    }
}

#[async_trait]
impl PlatformProvider for LinuxPlatformProvider {
    async fn os_info(&self) -> Result<OsInfo, AppError> {
        let release = self.read_os_release()?;
        let kernel_release = self.read_kernel_release()?;
        let init_system = detect_init_system(&self.root);
        let package_managers = detect_package_managers(&self.root);

        Ok(OsInfo {
            id: release.id,
            name: release.name,
            version_id: release.version_id,
            pretty_name: release.pretty_name,
            kernel_release,
            architecture: self.architecture.clone(),
            init_system,
            package_managers,
        })
    }

    async fn enumerate_devices(&self) -> Result<Vec<Device>, AppError> {
        let mut devices = Vec::new();
        if read_bounded_file_under_root(
            &self.root,
            &self.root.join("proc/cpuinfo"),
            self.max_file_bytes,
        )
        .is_ok()
        {
            devices.push(Device {
                id: DeviceId::new(),
                class: DeviceClass::Cpu,
                vendor: None,
                model: None,
                driver: None,
                pci_id: None,
                usb_id: None,
                kernel_path: Some("/proc/cpuinfo".to_owned()),
                attributes: json!({ "source": "procfs" }),
            });
        }
        if read_bounded_file_under_root(
            &self.root,
            &self.root.join("proc/meminfo"),
            self.max_file_bytes,
        )
        .is_ok()
        {
            devices.push(Device {
                id: DeviceId::new(),
                class: DeviceClass::Memory,
                vendor: None,
                model: None,
                driver: None,
                pci_id: None,
                usb_id: None,
                kernel_path: Some("/proc/meminfo".to_owned()),
                attributes: json!({ "source": "procfs" }),
            });
        }
        Ok(devices)
    }

    async fn capabilities(&self) -> Result<PlatformCapabilities, AppError> {
        let init_system = detect_init_system(&self.root);
        let supported_package_managers = detect_package_managers(&self.root);
        let can_read_journal = self.root.join("var/log/journal").is_dir()
            || self.root.join("run/log/journal").is_dir();
        let can_manage_network = self.root.join("usr/bin/nmcli").is_file()
            || self.root.join("usr/bin/networkctl").is_file()
            || self.root.join("usr/sbin/ip").is_file()
            || self.root.join("usr/bin/ip").is_file();

        Ok(PlatformCapabilities {
            can_read_journal,
            can_manage_services: init_system == InitSystem::Systemd,
            can_manage_packages: !supported_package_managers.is_empty(),
            can_manage_network,
            supported_package_managers,
        })
    }
}

fn unquote_os_release_value(raw: &str) -> Result<String, AppError> {
    if raw.len() >= 2 && raw.starts_with('"') && raw.ends_with('"') {
        let inner = &raw[1..raw.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                let escaped = chars.next().ok_or_else(|| {
                    platform_error(
                        ErrorCode::InvalidArgument,
                        "Malformed escape sequence in os-release value.",
                        false,
                        "Check /etc/os-release syntax.",
                    )
                })?;
                out.push(escaped);
            } else {
                out.push(ch);
            }
        }
        return Ok(out);
    }

    if raw.len() >= 2 && raw.starts_with('\'') && raw.ends_with('\'') {
        return Ok(raw[1..raw.len() - 1].to_owned());
    }

    if raw.starts_with('"') || raw.starts_with('\'') {
        return Err(platform_error(
            ErrorCode::InvalidArgument,
            "Unterminated quote in os-release value.",
            false,
            "Check /etc/os-release syntax.",
        ));
    }

    Ok(raw.to_owned())
}

fn map_io_error(err: &io::Error) -> AppError {
    if err.raw_os_error() == Some(libc::ELOOP) {
        return platform_error(
            ErrorCode::InvalidArgument,
            "Refusing to follow symlink while reading system metadata.",
            false,
            "Remove symlinks pointing outside the configured fixture root.",
        );
    }
    match err.kind() {
        io::ErrorKind::NotFound => platform_error(
            ErrorCode::NotFound,
            "Required system metadata file was not found.",
            false,
            "Verify the host exposes standard Linux /etc and /proc interfaces.",
        ),
        io::ErrorKind::PermissionDenied => platform_error(
            ErrorCode::PermissionDenied,
            "Permission was denied while reading system metadata.",
            false,
            "Some details may be unavailable without additional read permissions.",
        ),
        _ => platform_error(
            ErrorCode::CapabilityUnavailable,
            "Unable to read system metadata file.",
            true,
            "Retry discovery or inspect system mount health.",
        ),
    }
}

fn platform_error(code: ErrorCode, message: &str, retryable: bool, user_action: &str) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable,
        user_action: Some(user_action.to_owned()),
        correlation_id: "platform-discovery".to_owned(),
        details: None,
    }
}
