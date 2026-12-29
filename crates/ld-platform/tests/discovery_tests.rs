//! Fixture-based tests for `ld-platform` discovery (no shell-outs, no real-host assumptions).

use ld_domain::{ErrorCode, InitSystem, PackageManagerKind};
use ld_platform::{
    LinuxPlatformProvider, PlatformProvider, detect_init_system, detect_package_managers,
    parse_os_release, read_bounded_file, read_bounded_file_under_root,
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
            "ld-platform-test-{label}-{}-{seq}",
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

#[test]
fn parses_standard_and_escaped_os_release() {
    let ubuntu = r#"
# comment line
NAME="Ubuntu"
VERSION_ID="24.04"
ID=UBUNTU
PRETTY_NAME="Ubuntu \"Noble\" 24.04 LTS"
"#;
    let parsed = parse_os_release(ubuntu).unwrap();
    assert_eq!(parsed.id, "ubuntu");
    assert_eq!(parsed.name, "Ubuntu");
    assert_eq!(parsed.version_id.as_deref(), Some("24.04"));
    assert_eq!(
        parsed.pretty_name.as_deref(),
        Some("Ubuntu \"Noble\" 24.04 LTS")
    );
}

#[test]
fn rejects_os_release_missing_required_fields() {
    let err = parse_os_release("PRETTY_NAME=\"Mystery Linux\"\n").unwrap_err();
    assert_eq!(err.code, ErrorCode::PlatformUnsupported);
}

#[test]
fn rejects_oversized_files_without_unbounded_read() {
    let root = TempRoot::new("oversized");
    root.write("proc/big", &"A".repeat(128));
    let err = read_bounded_file(&root.0.join("proc/big"), 64).unwrap_err();
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[test]
fn maps_missing_file_to_not_found() {
    let root = TempRoot::new("missing");
    let err = read_bounded_file(&root.0.join("etc/os-release"), 1024).unwrap_err();
    assert_eq!(err.code, ErrorCode::NotFound);
}

#[test]
fn detects_init_and_package_managers_read_only() {
    let root = TempRoot::new("markers");
    root.mkdir("run/systemd/system");
    root.write("usr/bin/dnf", "");
    root.write("usr/bin/flatpak", "");

    assert_eq!(detect_init_system(&root.0), InitSystem::Systemd);
    let pms = detect_package_managers(&root.0);
    assert!(pms.contains(&PackageManagerKind::Dnf));
    assert!(pms.contains(&PackageManagerKind::Flatpak));
    assert!(!pms.contains(&PackageManagerKind::Apt));

    let openrc = TempRoot::new("openrc");
    openrc.write("proc/1/comm", "openrc-init\n");
    assert_eq!(detect_init_system(&openrc.0), InitSystem::OpenRc);
}

#[tokio::test]
async fn discovers_complete_os_info_from_fixture_root() {
    let root = TempRoot::new("osinfo");
    root.write(
        "etc/os-release",
        "ID=fedora\nNAME=Fedora Linux\nVERSION_ID=42\nPRETTY_NAME=\"Fedora Linux 42\"\n",
    );
    root.write("proc/sys/kernel/osrelease", "6.14.2-300.fc42.x86_64\n");
    root.mkdir("run/systemd/system");
    root.mkdir("var/log/journal");
    root.write("usr/bin/dnf", "");

    let provider = LinuxPlatformProvider::with_root(&root.0, "x86_64");
    let info = provider.os_info().await.unwrap();
    assert_eq!(info.id, "fedora");
    assert_eq!(info.version_id.as_deref(), Some("42"));
    assert_eq!(info.kernel_release, "6.14.2-300.fc42.x86_64");
    assert_eq!(info.architecture, "x86_64");
    assert_eq!(info.init_system, InitSystem::Systemd);
    assert_eq!(info.package_managers, vec![PackageManagerKind::Dnf]);

    let caps = provider.capabilities().await.unwrap();
    assert!(caps.can_read_journal);
    assert!(caps.can_manage_services);
    assert!(caps.can_manage_packages);
}

#[tokio::test]
async fn falls_back_to_usr_lib_os_release() {
    let root = TempRoot::new("fallback");
    root.write("usr/lib/os-release", "ID=arch\nNAME=\"Arch Linux\"\n");
    root.write("proc/sys/kernel/osrelease", "6.14.0-arch1-1\n");

    let provider = LinuxPlatformProvider::with_root(&root.0, "x86_64");
    let info = provider.os_info().await.unwrap();
    assert_eq!(info.id, "arch");
    assert_eq!(info.version_id, None);
    assert_eq!(info.init_system, InitSystem::Unknown);
}

#[test]
fn read_bounded_file_rejects_fifo_without_blocking() {
    let root = TempRoot::new("fifo");
    let fifo = root.0.join("pipe");
    let status = match std::process::Command::new("mkfifo").arg(&fifo).status() {
        Ok(s) => s,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
        Err(err) => panic!("mkfifo failed to spawn: {err}"),
    };
    assert!(status.success(), "mkfifo failed");

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = read_bounded_file(&fifo, 1024);
        let _ = tx.send(res);
    });
    let err = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("read_bounded_file blocked on FIFO instead of returning immediately")
        .expect_err("read_bounded_file must reject FIFO");
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn fixture_root_rejects_symlink_escaping_root() {
    let root = TempRoot::new("symlink-escape");
    let outside = TempRoot::new("outside-secret");
    outside.write("secret-os-release", "ID=leaked\nNAME=Leaked\n");
    root.mkdir("etc");
    std::os::unix::fs::symlink(
        outside.0.join("secret-os-release"),
        root.0.join("etc/os-release"),
    )
    .expect("create symlink");
    root.write("proc/sys/kernel/osrelease", "6.14.0\n");

    let provider = LinuxPlatformProvider::with_root(&root.0, "x86_64");
    let err = provider
        .os_info()
        .await
        .expect_err("symlink escaping fixture root must be rejected");
    assert_eq!(err.code, ErrorCode::PermissionDenied);
}

#[test]
fn read_bounded_file_allows_in_root_symlink_and_rejects_escape() {
    let root = TempRoot::new("containment");
    let outside = TempRoot::new("outside");
    outside.write("secret.txt", "TOP_SECRET\n");

    root.write("usr/lib/os-release", "ID=ubuntu\nNAME=\"Ubuntu\"\n");
    root.mkdir("etc");
    std::os::unix::fs::symlink("../usr/lib/os-release", root.0.join("etc/os-release"))
        .expect("create in-root symlink");
    std::os::unix::fs::symlink(outside.0.join("secret.txt"), root.0.join("etc/escape"))
        .expect("create escape symlink");

    // Direct read_bounded_file still supports legitimate /etc/os-release symlink.
    let direct = read_bounded_file(&root.0.join("etc/os-release"), 4096).unwrap();
    assert!(direct.contains("ID=ubuntu"));

    // Contained read allows in-root symlink.
    let contained =
        read_bounded_file_under_root(&root.0, std::path::Path::new("etc/os-release"), 4096)
            .unwrap();
    assert_eq!(contained, direct);

    // Contained read rejects symlink escaping canonical root.
    let err = read_bounded_file_under_root(&root.0, std::path::Path::new("etc/escape"), 4096)
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    // Contained read rejects traversal and absolute paths.
    let err =
        read_bounded_file_under_root(&root.0, std::path::Path::new("../outside/secret.txt"), 4096)
            .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    let err =
        read_bounded_file_under_root(&root.0, &outside.0.join("secret.txt"), 4096).unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
}
