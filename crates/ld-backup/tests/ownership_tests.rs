//! Ownership-preserving backup and restore tests for `ld-backup`.

use ld_backup::{BackupArtifact, BackupStore, sha256_hex};
use ld_domain::{BackupId, ErrorCode, RepairTransactionId, UnixMillis};
use std::fs::{self, Permissions};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use uuid::Uuid;

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("ld-backup-own-{label}-{}", Uuid::new_v4()));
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

fn write_raw_backup(store_root: &Path, id: BackupId, payload: &[u8], meta_json: &str) {
    write_mode_file(&store_root.join(format!("{id}.bak")), payload, 0o600);
    write_mode_file(
        &store_root.join(format!("{id}.meta.json")),
        meta_json.as_bytes(),
        0o600,
    );
}

#[test]
fn create_backup_records_original_uid_gid_and_mode() {
    let temp = TempDir::new("record");
    let store = open_store(temp.path());
    let src_dir = temp.path().join("src");
    fs::create_dir_all(&src_dir).expect("create src dir");
    let src_file = src_dir.join("resolved.conf");
    write_mode_file(&src_file, b"[Resolve]\nDNS=1.1.1.1\n", 0o640);
    let src_meta = fs::metadata(&src_file).expect("stat source file");

    let tx_id = RepairTransactionId::new();
    let artifact = store
        .create_backup(
            &src_dir,
            "resolved.conf",
            "resolved_conf",
            tx_id,
            UnixMillis(1_700_000_000_000),
        )
        .expect("create backup");

    assert_eq!(artifact.original_uid, Some(src_meta.uid()));
    assert_eq!(artifact.original_gid, Some(src_meta.gid()));
    assert_eq!(artifact.original_mode, Some(0o640));

    let reloaded = store.find_backup(artifact.id).expect("reload backup");
    assert_eq!(reloaded, artifact);

    let bak_mode = fs::metadata(store.root_path().join(&artifact.storage_rel_path))
        .expect("stat bak")
        .mode()
        & 0o7777;
    let meta_mode = fs::metadata(store.root_path().join(format!("{}.meta.json", artifact.id)))
        .expect("stat meta")
        .mode()
        & 0o7777;
    assert_eq!(bak_mode, 0o600);
    assert_eq!(meta_mode, 0o600);
}

#[test]
fn backward_compat_meta_json_without_ownership_fields_still_verifies_and_restores() {
    let temp = TempDir::new("legacy");
    let store = open_store(temp.path());
    let target_dir = temp.path().join("target");
    fs::create_dir_all(&target_dir).expect("create target dir");

    let id = BackupId::new();
    let tx_id = RepairTransactionId::new();
    let payload = b"legacy-config=true\n";
    let checksum = sha256_hex(payload);
    let legacy_json = format!(
        r#"{{"id":"{id}","transaction_id":"{tx_id}","resource_id":"resolved_conf","storage_rel_path":"{id}.bak","checksum_sha256":"{checksum}","size_bytes":{},"created_at":1000,"verified_at":1000}}"#,
        payload.len()
    );
    write_raw_backup(store.root_path(), id, payload, &legacy_json);

    let artifact: BackupArtifact = store.find_backup(id).expect("load legacy metadata");
    assert_eq!(artifact.original_uid, None);
    assert_eq!(artifact.original_gid, None);
    assert_eq!(artifact.original_mode, None);

    let verified = store
        .verify_backup(&artifact)
        .expect("verify legacy backup");
    assert_eq!(verified, payload);

    store
        .restore_backup(&artifact, &target_dir, "restored.conf")
        .expect("restore legacy backup to absent target");
    let restored_path = target_dir.join("restored.conf");
    assert_eq!(fs::read(&restored_path).expect("read restored"), payload);
    assert_eq!(
        fs::metadata(&restored_path).expect("stat restored").mode() & 0o7777,
        0o644
    );

    write_mode_file(&restored_path, b"modified", 0o640);
    store
        .restore_backup(&artifact, &target_dir, "restored.conf")
        .expect("restore legacy backup over existing target");
    assert_eq!(fs::read(&restored_path).expect("read restored"), payload);
    assert_eq!(
        fs::metadata(&restored_path).expect("stat restored").mode() & 0o7777,
        0o640
    );
}

#[test]
fn restore_backup_preserves_mode_and_rejects_symlink_target() {
    let temp = TempDir::new("mode-symlink");
    let store = open_store(temp.path());
    let src_dir = temp.path().join("src");
    let target_dir = temp.path().join("target");
    fs::create_dir_all(&src_dir).expect("create src dir");
    fs::create_dir_all(&target_dir).expect("create target dir");

    let original_bytes = b"key=original\n";
    let src_file = src_dir.join("app.conf");
    write_mode_file(&src_file, original_bytes, 0o640);
    let src_meta = fs::metadata(&src_file).expect("stat src");

    let artifact = store
        .create_backup(
            &src_dir,
            "app.conf",
            "app_conf",
            RepairTransactionId::new(),
            UnixMillis(2_000),
        )
        .expect("create backup");

    store
        .restore_backup(&artifact, &target_dir, "app.conf")
        .expect("restore to absent target");
    let restored = target_dir.join("app.conf");
    let restored_meta = fs::metadata(&restored).expect("stat restored");
    assert_eq!(fs::read(&restored).expect("read restored"), original_bytes);
    assert_eq!(restored_meta.uid(), src_meta.uid());
    assert_eq!(restored_meta.gid(), src_meta.gid());
    assert_eq!(restored_meta.mode() & 0o7777, 0o640);

    write_mode_file(&restored, b"key=changed\n", 0o600);
    store
        .restore_backup(&artifact, &target_dir, "app.conf")
        .expect("restore over existing target preserves target mode");
    let overwritten_meta = fs::metadata(&restored).expect("stat overwritten");
    assert_eq!(
        fs::read(&restored).expect("read overwritten"),
        original_bytes
    );
    assert_eq!(overwritten_meta.mode() & 0o7777, 0o600);

    let sentinel = temp.path().join("sentinel.conf");
    write_mode_file(&sentinel, b"DO_NOT_TOUCH", 0o644);
    fs::remove_file(&restored).expect("remove restored");
    std::os::unix::fs::symlink(&sentinel, &restored).expect("create symlink target");

    let err = store
        .restore_backup(&artifact, &target_dir, "app.conf")
        .expect_err("symlink target must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);
    assert_eq!(fs::read(&sentinel).expect("read sentinel"), b"DO_NOT_TOUCH");
    assert!(!has_temp_files(&target_dir));
}

#[test]
fn restore_backup_returns_error_and_leaves_no_temp_file_when_chown_denied() {
    let temp = TempDir::new("chown-denied");
    let store = open_store(temp.path());
    let target_dir = temp.path().join("target");
    fs::create_dir_all(&target_dir).expect("create target dir");

    let probe = temp.path().join("probe");
    fs::write(&probe, b"probe").expect("write probe");
    let current_uid = fs::metadata(&probe).expect("stat probe").uid();
    if current_uid == 0 {
        return;
    }
    let foreign_id = if current_uid == 65_534 {
        65_533
    } else {
        65_534
    };

    let id = BackupId::new();
    let tx_id = RepairTransactionId::new();
    let payload = b"foreign-owned=true\n";
    let checksum = sha256_hex(payload);
    let meta_json = format!(
        r#"{{"id":"{id}","transaction_id":"{tx_id}","resource_id":"resolved_conf","storage_rel_path":"{id}.bak","checksum_sha256":"{checksum}","size_bytes":{},"created_at":3000,"verified_at":3000,"original_uid":{foreign_id},"original_gid":{foreign_id},"original_mode":420}}"#,
        payload.len()
    );
    write_raw_backup(store.root_path(), id, payload, &meta_json);

    let artifact = store.find_backup(id).expect("load foreign-owner artifact");
    let err = store
        .restore_backup(&artifact, &target_dir, "foreign.conf")
        .expect_err("fchown to foreign uid/gid must fail when non-root");
    assert_eq!(err.code, ErrorCode::BackupFailed);
    assert!(!target_dir.join("foreign.conf").exists());
    assert!(!has_temp_files(&target_dir));
}
