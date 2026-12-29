//! Phase 4 tests for `ld-backup` size-bounded backups, safe overwrite, and free-space helpers.

use ld_backup::{
    BackupStore, MAX_BACKUP_BYTES, MAX_INITRAMFS_BACKUP_BYTES, available_bytes_on_dir,
    sha256_file_nofollow, sha256_hex, write_safe_file_preserving_stat,
};
use ld_domain::{ErrorCode, RepairTransactionId, UnixMillis};
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let path =
            std::env::temp_dir().join(format!("ld-backup-phase4-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_store(base: &Path) -> BackupStore {
    let store_dir = base.join("store");
    BackupStore::open_or_create(&store_dir).expect("open backup store")
}

fn write_mode_file(path: &Path, bytes: &[u8], mode: u32) {
    fs::write(path, bytes).expect("write file");
    fs::set_permissions(path, Permissions::from_mode(mode)).expect("set file mode");
}

fn has_temp_files(dir: &Path) -> bool {
    fs::read_dir(dir).expect("read dir").any(|entry| {
        entry
            .expect("dir entry")
            .file_name()
            .to_string_lossy()
            .starts_with(".tmp-")
    })
}

#[test]
fn constants_match_phase4_bounds() {
    assert_eq!(MAX_BACKUP_BYTES, 16 * 1024 * 1024);
    assert_eq!(MAX_INITRAMFS_BACKUP_BYTES, 256 * 1024 * 1024);
}

#[test]
fn write_safe_file_preserving_stat_preserves_mode_and_updates_atomically() {
    let temp = TempDir::new("write-ok");
    let target_dir = temp.path().join("etc");
    fs::create_dir_all(&target_dir).expect("create target dir");
    let target_file = target_dir.join("fstab");
    write_mode_file(&target_file, b"UUID=old / ext4 defaults 0 1\n", 0o640);
    let before_meta = fs::metadata(&target_file).expect("stat before");

    let updated = b"UUID=new / ext4 defaults,noatime 0 1\n";
    write_safe_file_preserving_stat(&target_dir, "fstab", updated, 4096)
        .expect("safe overwrite should succeed");

    let after_meta = fs::metadata(&target_file).expect("stat after");
    assert_eq!(fs::read(&target_file).expect("read updated"), updated);
    assert_eq!(after_meta.uid(), before_meta.uid());
    assert_eq!(after_meta.gid(), before_meta.gid());
    assert_eq!(after_meta.mode() & 0o7777, 0o640);
    assert!(!has_temp_files(&target_dir));
}

#[test]
fn write_safe_file_preserving_stat_rejects_missing_target_and_oversized_and_unsafe_paths() {
    let temp = TempDir::new("write-reject");
    let target_dir = temp.path().join("etc");
    fs::create_dir_all(&target_dir).expect("create target dir");

    // Missing target must fail closed.
    let err = write_safe_file_preserving_stat(&target_dir, "missing.conf", b"abc", 4096)
        .expect_err("missing target must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);
    assert!(!target_dir.join("missing.conf").exists());
    assert!(!has_temp_files(&target_dir));

    // Oversized content must be rejected without modifying the existing file.
    let existing = target_dir.join("resolved.conf");
    write_mode_file(&existing, b"original", 0o644);
    let err = write_safe_file_preserving_stat(&target_dir, "resolved.conf", b"too-long", 4)
        .expect_err("oversized payload must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);
    assert_eq!(fs::read(&existing).expect("read original"), b"original");

    // Relative root and path traversal must be rejected.
    let err = write_safe_file_preserving_stat(Path::new("relative/etc"), "resolved.conf", b"x", 64)
        .expect_err("relative target_root must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    let err = write_safe_file_preserving_stat(&target_dir, "../etc/resolved.conf", b"x", 64)
        .expect_err("traversal rel path must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // Non-regular target (directory) must be rejected.
    fs::create_dir_all(target_dir.join("subdir")).expect("create subdir");
    let err = write_safe_file_preserving_stat(&target_dir, "subdir", b"x", 64)
        .expect_err("directory target must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // Symlink leaf must be rejected without touching the sentinel target.
    let sentinel = temp.path().join("sentinel.conf");
    write_mode_file(&sentinel, b"KEEP_ME", 0o644);
    let link_leaf = target_dir.join("link.conf");
    symlink(&sentinel, &link_leaf).expect("create symlink leaf");
    let err = write_safe_file_preserving_stat(&target_dir, "link.conf", b"OVERWRITE", 64)
        .expect_err("symlink leaf must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);
    assert_eq!(fs::read(&sentinel).expect("read sentinel"), b"KEEP_ME");

    // Symlink parent must be rejected without touching the real directory's file.
    let real_sub = temp.path().join("real_sub");
    fs::create_dir_all(&real_sub).expect("create real_sub");
    let real_file = real_sub.join("conf");
    write_mode_file(&real_file, b"REAL_KEEP", 0o644);
    symlink(&real_sub, target_dir.join("link_dir")).expect("create symlink parent");
    let err = write_safe_file_preserving_stat(&target_dir, "link_dir/conf", b"OVERWRITE", 64)
        .expect_err("symlink parent must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);
    assert_eq!(fs::read(&real_file).expect("read real_file"), b"REAL_KEEP");
}

#[test]
fn size_bounded_backup_methods_enforce_custom_limits() {
    let temp = TempDir::new("limits");
    let store = open_store(temp.path());
    let src_dir = temp.path().join("src");
    let restore_dir = temp.path().join("restore");
    fs::create_dir_all(&src_dir).expect("create src dir");
    fs::create_dir_all(&restore_dir).expect("create restore dir");

    let payload = vec![b'A'; 1024];
    let src_file = src_dir.join("initrd.img");
    write_mode_file(&src_file, &payload, 0o600);

    // Reading with a smaller limit must fail.
    let err = BackupStore::read_safe_file_with_limit(&src_dir, "initrd.img", 512)
        .expect_err("read_safe_file_with_limit must reject oversized file");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // Reading within limit succeeds.
    let read_back = BackupStore::read_safe_file_with_limit(&src_dir, "initrd.img", 1024)
        .expect("read_safe_file_with_limit should succeed at exact limit");
    assert_eq!(read_back, payload);

    // Creating backup with a smaller limit must fail.
    let tx_id = RepairTransactionId::new();
    let err = store
        .create_backup_with_limit(
            &src_dir,
            "initrd.img",
            "initramfs:6.8.0-1",
            tx_id,
            UnixMillis(1_000),
            512,
        )
        .expect_err("create_backup_with_limit must reject oversized input");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // Creating backup within limit succeeds.
    let artifact = store
        .create_backup_with_limit(
            &src_dir,
            "initrd.img",
            "initramfs:6.8.0-1",
            tx_id,
            UnixMillis(1_000),
            2048,
        )
        .expect("create_backup_with_limit should succeed");

    // Verifying or restoring with a smaller limit must fail.
    let err = store
        .verify_backup_with_limit(&artifact, 512)
        .expect_err("verify_backup_with_limit must reject smaller limit");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    let err = store
        .restore_backup_with_limit(&artifact, &restore_dir, "initrd.img", 512)
        .expect_err("restore_backup_with_limit must reject smaller limit");
    assert_eq!(err.code, ErrorCode::BackupFailed);
    assert!(!restore_dir.join("initrd.img").exists());

    // Verifying and restoring within limit succeed.
    let verified = store
        .verify_backup_with_limit(&artifact, 1024)
        .expect("verify_backup_with_limit should succeed");
    assert_eq!(verified, payload);

    store
        .restore_backup_with_limit(&artifact, &restore_dir, "initrd.img", 1024)
        .expect("restore_backup_with_limit should succeed");
    assert_eq!(
        fs::read(restore_dir.join("initrd.img")).expect("read restored"),
        payload
    );
}

#[test]
fn available_bytes_on_dir_checks_real_dir_and_rejects_relative_and_symlink_dirs() {
    let temp = TempDir::new("space");
    let real_dir = temp.path().join("boot");
    fs::create_dir_all(&real_dir).expect("create real_dir");

    let avail = available_bytes_on_dir(&real_dir).expect("available bytes on real dir");
    assert!(avail > 0);

    let err = available_bytes_on_dir(Path::new("relative/boot"))
        .expect_err("relative directory must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    let link_dir = temp.path().join("boot_link");
    symlink(&real_dir, &link_dir).expect("create symlink dir");
    let err = available_bytes_on_dir(&link_dir).expect_err("symlink directory must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);
}

#[test]
fn create_backup_allows_plus_in_resource_id_and_rejects_traversal() {
    let temp = TempDir::new("resid");
    let store = open_store(temp.path());
    let src_dir = temp.path().join("boot");
    fs::create_dir_all(&src_dir).expect("create src_dir");
    write_mode_file(&src_dir.join("initrd.img"), b"initrd-bytes", 0o600);

    let tx_id = RepairTransactionId::new();
    let artifact = store
        .create_backup(
            &src_dir,
            "initrd.img",
            "initramfs:6.8.0-155+custom",
            tx_id,
            UnixMillis(5_000),
        )
        .expect("plus sign in resource_id should be accepted");
    assert_eq!(artifact.resource_id, "initramfs:6.8.0-155+custom");

    let err = store
        .create_backup(
            &src_dir,
            "initrd.img",
            "initramfs:..bad",
            tx_id,
            UnixMillis(5_000),
        )
        .expect_err("double-dot in resource_id must still be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    let err = store
        .create_backup(
            &src_dir,
            "initrd.img",
            "initramfs/bad",
            tx_id,
            UnixMillis(5_000),
        )
        .expect_err("slash in resource_id must still be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);
}

#[test]
fn sha256_file_nofollow_and_verify_backup_streaming_cover_happy_tamper_symlink_and_cap() {
    let temp = TempDir::new("streaming");
    let store = open_store(temp.path());
    let src_dir = temp.path().join("boot");
    let restore_dir = temp.path().join("restore");
    fs::create_dir_all(&src_dir).expect("create src_dir");
    fs::create_dir_all(&restore_dir).expect("create restore_dir");

    // Multi-chunk payload (> 64 KiB) to exercise streaming loop across chunk boundaries.
    let payload: Vec<u8> = (0..(150 * 1024))
        .map(|i| u8::try_from(i % 251).expect("fits u8"))
        .collect();
    let expected_hash = sha256_hex(&payload);
    write_mode_file(&src_dir.join("initrd.img"), &payload, 0o600);

    // Happy path for sha256_file_nofollow
    let got_hash = sha256_file_nofollow(&src_dir, "initrd.img", payload.len())
        .expect("streaming sha256 should succeed at exact limit");
    assert_eq!(got_hash, expected_hash);

    // Size cap enforced
    let err = sha256_file_nofollow(&src_dir, "initrd.img", payload.len() - 1)
        .expect_err("oversized file must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // Symlink rejected
    symlink(src_dir.join("initrd.img"), src_dir.join("initrd-link")).expect("create symlink");
    let err = sha256_file_nofollow(&src_dir, "initrd-link", payload.len())
        .expect_err("symlink must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // Streaming backup creation, verification, and restore happy path
    let tx_id = RepairTransactionId::new();
    let artifact = store
        .create_backup_with_limit(
            &src_dir,
            "initrd.img",
            "initramfs:6.8.0-stream",
            tx_id,
            UnixMillis(6_000),
            payload.len(),
        )
        .expect("streaming create_backup_with_limit should succeed");
    assert_eq!(artifact.checksum_sha256, expected_hash);
    store
        .verify_backup_streaming(&artifact, payload.len())
        .expect("verify_backup_streaming happy path");
    store
        .restore_backup_with_limit(&artifact, &restore_dir, "initrd.img", payload.len())
        .expect("streaming restore should succeed");
    assert_eq!(
        fs::read(restore_dir.join("initrd.img")).expect("read restored"),
        payload
    );

    // Size cap enforced by verify_backup_streaming
    let err = store
        .verify_backup_streaming(&artifact, payload.len() - 1)
        .expect_err("verify_backup_streaming must enforce size cap");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // Tampered .bak bytes fail verify_backup_streaming and restore_backup_with_limit
    let bak_path = store.root_path().join(&artifact.storage_rel_path);
    let mut tampered = payload.clone();
    tampered[70 * 1024] ^= 0xFF;
    write_mode_file(&bak_path, &tampered, 0o600);
    let err = store
        .verify_backup_streaming(&artifact, payload.len())
        .expect_err("tampered bytes must fail streaming verification");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // Symlinked .bak rejected by verify_backup_streaming
    let outside = temp.path().join("outside.bak");
    write_mode_file(&outside, &payload, 0o600);
    fs::remove_file(&bak_path).expect("remove tampered bak");
    symlink(&outside, &bak_path).expect("symlink bak");
    let err = store
        .verify_backup_streaming(&artifact, payload.len())
        .expect_err("symlinked bak must fail streaming verification");
    assert_eq!(err.code, ErrorCode::BackupFailed);
}

#[test]
fn fifo_source_and_restore_target_fail_fast_without_blocking() {
    let temp = TempDir::new("fifo");
    let store = open_store(temp.path());
    let src_dir = temp.path().join("boot");
    fs::create_dir_all(&src_dir).expect("create src_dir");
    let fifo_path = src_dir.join("pipe.conf");
    let status = std::process::Command::new("mkfifo")
        .arg(&fifo_path)
        .status()
        .expect("run mkfifo");
    assert!(status.success(), "mkfifo failed");

    let (tx, rx) = std::sync::mpsc::channel();
    let src_clone = src_dir.clone();
    std::thread::spawn(move || {
        let res = sha256_file_nofollow(&src_clone, "pipe.conf", 1024);
        let _ = tx.send(res);
    });
    let err = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("sha256_file_nofollow must not block on FIFO")
        .expect_err("FIFO must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // Also test restore target FIFO check.
    let regular = src_dir.join("real.conf");
    write_mode_file(&regular, b"hello", 0o600);
    let tx_id = RepairTransactionId::new();
    let artifact = store
        .create_backup(&src_dir, "real.conf", "resolved_conf", tx_id, UnixMillis(1))
        .expect("create backup");
    let (tx2, rx2) = std::sync::mpsc::channel();
    let store_dir = temp.path().join("store");
    std::thread::spawn(move || {
        let store_inner = BackupStore::open_or_create(&store_dir).expect("reopen backup store");
        let res = store_inner.restore_backup(&artifact, &src_dir, "pipe.conf");
        let _ = tx2.send(res);
    });
    let err2 = rx2
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("restore_backup must not block on FIFO target")
        .expect_err("FIFO restore target must be rejected");
    assert_eq!(err2.code, ErrorCode::BackupFailed);
}

#[test]
fn read_safe_file_and_restore_reject_fifo_without_blocking() {
    let temp = TempDir::new("fifo");
    let store = open_store(temp.path());
    let src_dir = temp.path().join("src");
    let restore_dir = temp.path().join("restore");
    fs::create_dir_all(&src_dir).expect("create src_dir");
    fs::create_dir_all(&restore_dir).expect("create restore_dir");

    let real_file = src_dir.join("real.conf");
    write_mode_file(&real_file, b"hello", 0o600);
    let artifact = store
        .create_backup(
            &src_dir,
            "real.conf",
            "etc:real.conf",
            RepairTransactionId::new(),
            UnixMillis(7_000),
        )
        .expect("create backup");

    let src_fifo = src_dir.join("pipe.conf");
    let dst_fifo = restore_dir.join("pipe.conf");
    for fifo in [&src_fifo, &dst_fifo] {
        let status = match std::process::Command::new("mkfifo").arg(fifo).status() {
            Ok(s) => s,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return,
            Err(err) => panic!("mkfifo failed to spawn: {err}"),
        };
        assert!(status.success(), "mkfifo failed for {}", fifo.display());
    }

    let (tx, rx) = std::sync::mpsc::channel();
    let src_dir_clone = src_dir.clone();
    std::thread::spawn(move || {
        let res = BackupStore::read_safe_file(&src_dir_clone, "pipe.conf");
        let _ = tx.send(res);
    });
    let read_err = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("read_safe_file blocked on FIFO instead of returning immediately")
        .expect_err("read_safe_file must reject FIFO");
    assert_eq!(read_err.code, ErrorCode::BackupFailed);
    assert!(
        read_err.message.contains("not a regular file"),
        "unexpected message: {}",
        read_err.message
    );

    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let res = store.restore_backup(&artifact, &restore_dir, "pipe.conf");
        let _ = tx.send(res);
    });
    let restore_err = rx
        .recv_timeout(std::time::Duration::from_secs(2))
        .expect("restore_backup blocked on FIFO instead of returning immediately")
        .expect_err("restore_backup must reject FIFO");
    assert_eq!(restore_err.code, ErrorCode::BackupFailed);
    assert!(
        restore_err.message.contains("not a regular file"),
        "unexpected message: {}",
        restore_err.message
    );
}
