//! Integration tests for Phase 4 privileged mutating recovery operations.

use async_trait::async_trait;
use ld_backup::{BackupStore, MAX_INITRAMFS_BACKUP_BYTES, sha256_hex};
use ld_domain::{AppError, ErrorCode, RepairRisk, RepairStepId, RepairTransactionId, UnixMillis};
use ld_operation_registry::{
    AllowlistedConfigId, CommandOutput, DirectHostExecutor, EditableConfigId, HostExecutor,
    IdempotencyClass, OperationContext, OperationRegistry, POLKIT_BOOT_REPAIR,
    POLKIT_STORAGE_RECOVERY,
};
use serde_json::json;
use std::fs::{self, File};
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use uuid::Uuid;

struct TestHarness {
    root: PathBuf,
    cfg_root: PathBuf,
    store: Arc<BackupStore>,
    ctx: OperationContext,
}

impl TestHarness {
    fn new(label: &str) -> Self {
        let root = std::env::temp_dir().join(format!("ld-phase4-{label}-{}", Uuid::new_v4()));
        let backup_root = root.join("backups");
        let cfg_root = root.join("rootfs");
        fs::create_dir_all(&cfg_root).expect("mkdir cfg_root");
        let store = Arc::new(BackupStore::open_or_create(&backup_root).expect("backup store"));
        let ctx = OperationContext {
            transaction_id: RepairTransactionId::new(),
            step_id: RepairStepId::new(),
            correlation_id: format!("phase4-{label}"),
            backup_store: Some(store.clone()),
            config_root: Some(cfg_root.clone()),
            now: UnixMillis(1_800_000_000_000),
        };
        Self {
            root,
            cfg_root,
            store,
            ctx,
        }
    }

    fn write_file(&self, rel: &str, bytes: &[u8], mode: u32) -> PathBuf {
        let path = self.cfg_root.join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).expect("mkdir parent");
        }
        fs::write(&path, bytes).expect("write fixture file");
        fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod fixture");
        path
    }

    fn write_os_release(&self, rel: &str, content: &str) {
        self.write_file(rel, content.as_bytes(), 0o644);
    }

    fn write_ubuntu_os_release(&self) {
        self.write_os_release("etc/os-release", "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
    }

    fn backup_count(&self) -> usize {
        fs::read_dir(self.store.root_path())
            .expect("read backup dir")
            .filter_map(Result::ok)
            .filter(|e| e.file_name().to_string_lossy().ends_with(".meta.json"))
            .count()
    }
}

impl Drop for TestHarness {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

type RecordedCall = (&'static str, Vec<String>);
type RecordedLimit = (&'static str, u64);
type MockHandler = Box<dyn Fn(&str, &[String]) -> Result<CommandOutput, AppError> + Send + Sync>;

const MAX_LISTING_LIMIT: u64 = 16 * 1024 * 1024;

struct MockExecutor {
    calls: Arc<Mutex<Vec<RecordedCall>>>,
    limits: Arc<Mutex<Vec<RecordedLimit>>>,
    handler: MockHandler,
}

impl MockExecutor {
    fn new(
        handler: impl Fn(&str, &[String]) -> Result<CommandOutput, AppError> + Send + Sync + 'static,
    ) -> Self {
        Self {
            calls: Arc::new(Mutex::new(Vec::new())),
            limits: Arc::new(Mutex::new(Vec::new())),
            handler: Box::new(handler),
        }
    }

    fn calls(&self) -> Vec<RecordedCall> {
        self.calls.lock().expect("calls lock").clone()
    }

    fn limits(&self) -> Vec<RecordedLimit> {
        self.limits.lock().expect("limits lock").clone()
    }
}

#[async_trait]
impl HostExecutor for MockExecutor {
    async fn run(
        &self,
        program: &'static str,
        args: &[String],
        _timeout: Duration,
    ) -> Result<CommandOutput, AppError> {
        self.calls
            .lock()
            .expect("calls lock")
            .push((program, args.to_vec()));
        (self.handler)(program, args)
    }

    async fn run_with_output_limit(
        &self,
        program: &'static str,
        args: &[String],
        timeout: Duration,
        max_output_bytes: u64,
    ) -> Result<CommandOutput, AppError> {
        self.limits
            .lock()
            .expect("limits lock")
            .push((program, max_output_bytes));
        self.run(program, args, timeout).await
    }
}

fn ok_output() -> CommandOutput {
    CommandOutput {
        exit_code: 0,
        stdout: String::new(),
        stderr: String::new(),
    }
}

fn valid_lsinitramfs_output(ver: &str) -> String {
    format!(".\nusr/lib/modules/{ver}/kernel/fs/ext4/ext4.ko.zst\nusr/sbin/fsck\netc/mtab\n")
}

fn valid_lsinitrd_output(ver: &str) -> String {
    format!(
        "Image: /boot/initramfs-{ver}.img: 45M\n\
         ========================================================================\n\
         Version: dracut-103-1.fc41\n\
         drwxr-xr-x   2 root     root            0 Oct 20 12:00 .\n\
         lrwxrwxrwx   1 root     root           17 Oct 20 12:00 etc/mtab -> /proc/self/mounts\n\
         -rwxr-xr-x   1 root     root        56789 Oct 20 12:00 usr/sbin/fsck\n\
         -rw-r--r--   1 root     root       123456 Oct 20 12:00 usr/lib/modules/{ver}/kernel/fs/ext4/ext4.ko.xz\n\
         -rw-r--r--   1 root     root        65432 Oct 20 12:00 usr/lib/modules/{ver}/kernel/drivers/nvme/nvme.ko.zst\n"
    )
}

fn read_mode(path: &Path) -> u32 {
    fs::metadata(path).expect("metadata").permissions().mode() & 0o7777
}

#[test]
fn registry_contains_all_eleven_default_and_seven_offline_ops_with_expected_metadata() {
    let reg = OperationRegistry::with_default_operations(Arc::new(DirectHostExecutor));
    assert_eq!(reg.ids().len(), 11);

    let offline =
        OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    assert_eq!(offline.ids().len(), 7);

    let cfg = offline
        .get("file.apply_config_edit")
        .expect("config edit")
        .metadata();
    assert_eq!(cfg.polkit_action_id, POLKIT_STORAGE_RECOVERY);
    assert_eq!(cfg.risk, RepairRisk::Medium);
    assert!(cfg.requires_backup);
    assert!(cfg.rollback_supported);
    assert!(cfg.supports_verification);
    assert_eq!(cfg.idempotency, IdempotencyClass::Deduplicated);
    assert_eq!(cfg.timeout_seconds, 30);

    let fstab = offline
        .get("file.apply_fstab_edit")
        .expect("fstab edit")
        .metadata();
    assert_eq!(fstab.polkit_action_id, POLKIT_BOOT_REPAIR);
    assert_eq!(fstab.risk, RepairRisk::High);
    assert!(fstab.requires_backup);
    assert!(fstab.rollback_supported);
    assert!(fstab.supports_verification);
    assert_eq!(fstab.idempotency, IdempotencyClass::Deduplicated);
    assert_eq!(fstab.timeout_seconds, 30);

    let initramfs = offline
        .get("boot.initramfs.rebuild")
        .expect("initramfs rebuild")
        .metadata();
    assert_eq!(initramfs.polkit_action_id, POLKIT_BOOT_REPAIR);
    assert_eq!(initramfs.risk, RepairRisk::High);
    assert!(initramfs.requires_backup);
    assert!(initramfs.rollback_supported);
    assert!(initramfs.supports_verification);
    assert_eq!(initramfs.idempotency, IdempotencyClass::NonIdempotent);
    assert_eq!(initramfs.timeout_seconds, 120);

    assert_eq!(AllowlistedConfigId::LdSoConf.as_str(), "ld_so_conf");
    assert_eq!(
        AllowlistedConfigId::LdSoConf.relative_path(),
        "etc/ld.so.conf"
    );
    assert_eq!(
        AllowlistedConfigId::LdSoConf.absolute_path(),
        "/etc/ld.so.conf"
    );
    assert_eq!(
        EditableConfigId::ResolvedConf.absolute_path(),
        "/etc/systemd/resolved.conf"
    );
}

#[test]
fn validate_operation_call_exempts_proposed_content_only_for_edit_ops() {
    let reg = OperationRegistry::with_default_operations(Arc::new(DirectHostExecutor));
    let digest = sha256_hex(b"old");

    // Valid newlines, '#', and ';' inside proposed_content pass for both edit ops.
    reg.validate_operation_call(
        "file.apply_config_edit",
        &json!({
            "config_id": "resolved_conf",
            "proposed_content": "[Resolve]\n# comment\n; semicolon comment\nDNS=1.1.1.1\n",
            "expected_current_sha256": digest,
            "source_distro_id": "ubuntu",
            "source_version_id": "24.04",
        }),
    )
    .expect("resolved_conf content with newlines/#/; passes");

    reg.validate_operation_call(
        "file.apply_fstab_edit",
        &json!({
            "proposed_content": "# root mount\nUUID=1234 / ext4 defaults 0 1\n",
            "expected_current_sha256": digest,
            "source_distro_id": "ubuntu",
            "source_version_id": "24.04",
        }),
    )
    .expect("fstab content with newlines/# passes");

    // Control characters (NUL and BEL) in proposed_content are rejected.
    for bad in ["[Resolve]\n\0DNS=1.1.1.1\n", "[Resolve]\n\x07DNS=1.1.1.1\n"] {
        let err = reg
            .validate_operation_call(
                "file.apply_config_edit",
                &json!({
                    "config_id": "resolved_conf",
                    "proposed_content": bad,
                    "expected_current_sha256": digest,
                    "source_distro_id": "ubuntu",
                    "source_version_id": "24.04",
                }),
            )
            .expect_err("control char must fail");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    // Semicolon in non-content field must still be rejected.
    let err = reg
        .validate_operation_call(
            "file.apply_config_edit",
            &json!({
                "config_id": "resolved_conf",
                "proposed_content": "[Resolve]\n",
                "expected_current_sha256": digest,
                "source_distro_id": "ubuntu;rm",
                "source_version_id": "24.04",
            }),
        )
        .expect_err("semicolon in source_distro_id must fail");
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    // Oversized proposed_content (> 256 KiB) must be rejected.
    let oversized = format!("# {}\n", "a".repeat(256 * 1024));
    let err = reg
        .validate_operation_call(
            "file.apply_config_edit",
            &json!({
                "config_id": "resolved_conf",
                "proposed_content": oversized,
                "expected_current_sha256": digest,
                "source_distro_id": "ubuntu",
                "source_version_id": "24.04",
            }),
        )
        .expect_err("oversized content must fail");
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    // Other ops do NOT get proposed_content exemption.
    let err = reg
        .validate_operation_call(
            "file.backup_config",
            &json!({
                "config_id": "hosts",
                "proposed_content": "line1\n;line2",
            }),
        )
        .expect_err("backup_config must not exempt proposed_content");
    assert_eq!(err.code, ErrorCode::InvalidArgument);

    // Non-string proposed_content must still fail validation.
    let err = reg
        .validate_operation_call(
            "file.apply_config_edit",
            &json!({
                "config_id": "hosts",
                "proposed_content": ["127.0.0.1 localhost;bad"],
                "expected_current_sha256": digest,
                "source_distro_id": "ubuntu",
                "source_version_id": "24.04",
            }),
        )
        .expect_err("non-string proposed_content must fail");
    assert_eq!(err.code, ErrorCode::InvalidArgument);
}

#[tokio::test]
async fn apply_config_edit_happy_path_for_all_editable_configs() {
    let cases = [
        (
            "hosts",
            "etc/hosts",
            "127.0.0.1 localhost\n",
            "127.0.0.1 localhost\n::1 localhost\n",
            0o644,
        ),
        (
            "nsswitch_conf",
            "etc/nsswitch.conf",
            "hosts: files dns\n",
            "hosts: files resolve dns\n",
            0o640,
        ),
        (
            "resolved_conf",
            "etc/systemd/resolved.conf",
            "[Resolve]\n# default\n",
            "[Resolve]\n; tuned\nDNS=9.9.9.9\n",
            0o644,
        ),
    ];

    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("file.apply_config_edit").expect("config edit op");

    for (config_id, rel, orig, proposed, mode) in cases {
        let h = TestHarness::new(config_id);
        h.write_ubuntu_os_release();
        let target = h.write_file(rel, orig.as_bytes(), mode);
        let args = json!({
            "config_id": config_id,
            "proposed_content": proposed,
            "expected_current_sha256": sha256_hex(orig.as_bytes()),
            "source_distro_id": "ubuntu",
            "source_version_id": "24.04",
        });

        let pf = op.preflight(&args, &h.ctx).await.expect("preflight");
        assert!(pf.allowed, "{config_id} preflight must allow: {pf:?}");
        assert!(pf.requires_backup);

        let res = op.execute(&args, &h.ctx).await.expect("execute");
        assert_eq!(res.changed_resources, vec![format!("config:{config_id}")]);
        assert_eq!(h.backup_count(), 1);
        assert_eq!(fs::read_to_string(&target).expect("read after"), proposed);
        assert_eq!(read_mode(&target), mode);
        assert!(op.verify(&args, &h.ctx).await.expect("verify"));

        let handle = res.rollback_handle.expect("rollback handle");
        assert_eq!(handle["config_id"], json!(config_id));
        assert_eq!(
            handle["expected_post_sha256"],
            json!(sha256_hex(proposed.as_bytes()))
        );
        op.rollback(&handle, &h.ctx).await.expect("rollback");
        assert_eq!(fs::read_to_string(&target).expect("read restored"), orig);
        assert_eq!(read_mode(&target), mode);
    }
}

#[tokio::test]
async fn apply_config_edit_structurally_excludes_fstab_resolv_and_wireplumber() {
    let h = TestHarness::new("exclude");
    h.write_ubuntu_os_release();
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("file.apply_config_edit").expect("config edit op");
    let digest = sha256_hex(b"orig");

    for forbidden in ["fstab", "resolv_conf", "wireplumber_conf"] {
        let args = json!({
            "config_id": forbidden,
            "proposed_content": "x\n",
            "expected_current_sha256": digest,
            "source_distro_id": "ubuntu",
            "source_version_id": "24.04",
        });
        assert_eq!(
            op.validate_arguments(&args).expect_err("must reject").code,
            ErrorCode::InvalidArgument
        );
        let rb = json!({
            "pre_edit_backup_id": Uuid::new_v4(),
            "config_id": forbidden,
            "expected_post_sha256": digest,
        });
        assert_eq!(
            op.rollback(&rb, &h.ctx)
                .await
                .expect_err("must reject")
                .code,
            ErrorCode::InvalidArgument
        );
    }
}

#[tokio::test]
async fn file_apply_config_edit_rejects_ld_so_conf() {
    let h = TestHarness::new("reject-ld-so-conf");
    h.write_ubuntu_os_release();
    let orig = "include /etc/ld.so.conf.d/*.conf\n";
    h.write_file("etc/ld.so.conf", orig.as_bytes(), 0o644);
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("file.apply_config_edit").expect("config edit op");
    let digest = sha256_hex(orig.as_bytes());
    let args = json!({
        "config_id": "ld_so_conf",
        "proposed_content": "include /etc/ld.so.conf.d/*.conf\n/tmp/evil\n",
        "expected_current_sha256": digest,
        "source_distro_id": "ubuntu",
        "source_version_id": "24.04",
    });

    assert_eq!(
        op.validate_arguments(&args)
            .expect_err("validate_arguments must reject ld_so_conf")
            .code,
        ErrorCode::InvalidArgument
    );
    assert_eq!(
        op.preflight(&args, &h.ctx)
            .await
            .expect_err("preflight must reject ld_so_conf")
            .code,
        ErrorCode::InvalidArgument
    );
    let rb = json!({
        "pre_edit_backup_id": Uuid::new_v4(),
        "config_id": "ld_so_conf",
        "expected_post_sha256": digest,
    });
    assert_eq!(
        op.rollback(&rb, &h.ctx)
            .await
            .expect_err("rollback must reject ld_so_conf")
            .code,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test]
async fn apply_config_edit_noop_creates_no_backup() {
    let h = TestHarness::new("noop");
    h.write_ubuntu_os_release();
    let content = "127.0.0.1 localhost\n";
    let target = h.write_file("etc/hosts", content.as_bytes(), 0o644);
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("file.apply_config_edit").expect("config edit op");
    let args = json!({
        "config_id": "hosts",
        "proposed_content": content,
        "expected_current_sha256": sha256_hex(content.as_bytes()),
        "source_distro_id": "ubuntu",
        "source_version_id": "24.04",
    });

    let res = op.execute(&args, &h.ctx).await.expect("noop execute");
    assert!(res.changed_resources.is_empty());
    assert!(res.rollback_handle.is_none());
    assert_eq!(h.backup_count(), 0);
    assert_eq!(fs::read_to_string(&target).expect("read"), content);
}

#[tokio::test]
async fn apply_config_edit_rejects_cas_distro_and_syntax() {
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("file.apply_config_edit").expect("config edit op");
    let orig = "127.0.0.1 localhost\n";
    let proposed = "127.0.0.1 localhost\n::1 localhost\n";

    // Stale CAS digest
    let h = TestHarness::new("cas");
    h.write_ubuntu_os_release();
    h.write_file("etc/hosts", orig.as_bytes(), 0o644);
    let stale_args = json!({
        "config_id": "hosts",
        "proposed_content": proposed,
        "expected_current_sha256": sha256_hex(b"different"),
        "source_distro_id": "ubuntu",
        "source_version_id": "24.04",
    });
    assert!(
        !op.preflight(&stale_args, &h.ctx)
            .await
            .expect("preflight")
            .allowed
    );
    assert_eq!(
        op.execute(&stale_args, &h.ctx)
            .await
            .expect_err("cas mismatch")
            .code,
        ErrorCode::Conflict
    );

    // Cross-distro mismatch
    let cross_distro = json!({
        "config_id": "hosts",
        "proposed_content": proposed,
        "expected_current_sha256": sha256_hex(orig.as_bytes()),
        "source_distro_id": "fedora",
        "source_version_id": "41",
    });
    assert!(
        !op.preflight(&cross_distro, &h.ctx)
            .await
            .expect("preflight")
            .allowed
    );
    assert_eq!(
        op.execute(&cross_distro, &h.ctx)
            .await
            .expect_err("cross distro")
            .code,
        ErrorCode::UnsafeOperation
    );

    // Cross-version mismatch
    let cross_ver = json!({
        "config_id": "hosts",
        "proposed_content": proposed,
        "expected_current_sha256": sha256_hex(orig.as_bytes()),
        "source_distro_id": "ubuntu",
        "source_version_id": "22.04",
    });
    assert_eq!(
        op.execute(&cross_ver, &h.ctx)
            .await
            .expect_err("cross version")
            .code,
        ErrorCode::UnsafeOperation
    );

    // Syntax error (invalid IP and missing localhost)
    let bad_syntax = json!({
        "config_id": "hosts",
        "proposed_content": "not-an-ip broken\n",
        "expected_current_sha256": sha256_hex(orig.as_bytes()),
        "source_distro_id": "ubuntu",
        "source_version_id": "24.04",
    });
    assert!(
        !op.preflight(&bad_syntax, &h.ctx)
            .await
            .expect("preflight")
            .allowed
    );
    assert_eq!(
        op.execute(&bad_syntax, &h.ctx)
            .await
            .expect_err("syntax error")
            .code,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test]
async fn apply_config_edit_rejects_symlink_target() {
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("file.apply_config_edit").expect("config edit op");
    let orig = "127.0.0.1 localhost\n";
    let proposed = "127.0.0.1 localhost\n::1 localhost\n";

    // Symlink target
    let hs = TestHarness::new("symlink");
    hs.write_ubuntu_os_release();
    let outside = hs.root.join("outside-hosts");
    fs::write(&outside, orig).expect("write outside");
    fs::create_dir_all(hs.cfg_root.join("etc")).expect("mkdir etc");
    symlink(&outside, hs.cfg_root.join("etc/hosts")).expect("symlink hosts");
    let valid_args = json!({
        "config_id": "hosts",
        "proposed_content": proposed,
        "expected_current_sha256": sha256_hex(orig.as_bytes()),
        "source_distro_id": "ubuntu",
        "source_version_id": "24.04",
    });
    assert!(
        !op.preflight(&valid_args, &hs.ctx)
            .await
            .expect("preflight")
            .allowed
    );
    assert_eq!(
        op.execute(&valid_args, &hs.ctx)
            .await
            .expect_err("symlink escape")
            .code,
        ErrorCode::BackupFailed
    );
}

#[tokio::test]
async fn apply_config_edit_os_release_missing_fails_and_usr_lib_fallback_succeeds() {
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("file.apply_config_edit").expect("config edit op");
    let orig = "127.0.0.1 localhost\n";
    let proposed = "127.0.0.1 localhost\n::1 localhost\n";
    let valid_args = json!({
        "config_id": "hosts",
        "proposed_content": proposed,
        "expected_current_sha256": sha256_hex(orig.as_bytes()),
        "source_distro_id": "ubuntu",
        "source_version_id": "24.04",
    });

    // Missing os-release fails closed
    let hm = TestHarness::new("no-os-release");
    hm.write_file("etc/hosts", orig.as_bytes(), 0o644);
    assert!(
        !op.preflight(&valid_args, &hm.ctx)
            .await
            .expect("preflight")
            .allowed
    );
    assert_eq!(
        op.execute(&valid_args, &hm.ctx)
            .await
            .expect_err("missing os-release")
            .code,
        ErrorCode::PreconditionFailed
    );

    // Fallback to usr/lib/os-release works with single quotes
    let hf = TestHarness::new("os-release-fallback");
    hf.write_os_release("usr/lib/os-release", "ID='Ubuntu'\nVERSION_ID='24.04'\n");
    hf.write_file("etc/hosts", orig.as_bytes(), 0o644);
    let res = op
        .execute(&valid_args, &hf.ctx)
        .await
        .expect("fallback os-release succeeds");
    assert_eq!(res.changed_resources, vec!["config:hosts"]);
}

#[tokio::test]
async fn apply_fstab_edit_roundtrip_and_guards() {
    let h = TestHarness::new("fstab");
    h.write_ubuntu_os_release();
    let orig = "UUID=root-1 / ext4 errors=remount-ro 0 1\n";
    let proposed = "UUID=root-1 / ext4 defaults,noatime 0 1\nUUID=home-2 /home ext4 defaults 0 2\n";
    let target = h.write_file("etc/fstab", orig.as_bytes(), 0o644);

    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("file.apply_fstab_edit").expect("fstab edit op");

    // Missing active '/' mount (even if commented) is rejected.
    let no_root = json!({
        "proposed_content": "# UUID=root-1 / ext4 defaults 0 1\nUUID=home-2 /home ext4 defaults 0 2\n",
        "expected_current_sha256": sha256_hex(orig.as_bytes()),
        "source_distro_id": "ubuntu",
        "source_version_id": "24.04",
    });
    assert!(
        !op.preflight(&no_root, &h.ctx)
            .await
            .expect("preflight")
            .allowed
    );
    assert_eq!(
        op.execute(&no_root, &h.ctx)
            .await
            .expect_err("missing root")
            .code,
        ErrorCode::InvalidArgument
    );

    // Valid edit + verify + rollback
    let args = json!({
        "proposed_content": proposed,
        "expected_current_sha256": sha256_hex(orig.as_bytes()),
        "source_distro_id": "ubuntu",
        "source_version_id": "24.04",
    });
    let res = op.execute(&args, &h.ctx).await.expect("execute fstab");
    assert_eq!(res.changed_resources, vec!["config:fstab"]);
    assert_eq!(fs::read_to_string(&target).expect("read fstab"), proposed);
    assert!(op.verify(&args, &h.ctx).await.expect("verify fstab"));

    let handle = res.rollback_handle.expect("fstab rollback handle");
    assert_eq!(handle["config_id"], json!("fstab"));

    // Rollback rejects mismatched config_id
    let wrong_cfg = json!({
        "pre_edit_backup_id": handle["pre_edit_backup_id"],
        "config_id": "hosts",
        "expected_post_sha256": handle["expected_post_sha256"],
    });
    assert_eq!(
        op.rollback(&wrong_cfg, &h.ctx)
            .await
            .expect_err("wrong config_id")
            .code,
        ErrorCode::InvalidArgument
    );

    // Rollback rejects backup belonging to another resource_id
    h.write_file("etc/hosts", b"127.0.0.1 localhost\n", 0o644);
    let hosts_backup = h
        .store
        .create_backup(
            &h.cfg_root,
            "etc/hosts",
            "hosts",
            h.ctx.transaction_id,
            h.ctx.now,
        )
        .expect("hosts backup");
    let wrong_resource = json!({
        "pre_edit_backup_id": hosts_backup.id,
        "config_id": "fstab",
        "expected_post_sha256": handle["expected_post_sha256"],
    });
    assert_eq!(
        op.rollback(&wrong_resource, &h.ctx)
            .await
            .expect_err("wrong resource_id")
            .code,
        ErrorCode::BackupFailed
    );

    op.rollback(&handle, &h.ctx).await.expect("rollback fstab");
    assert_eq!(fs::read_to_string(&target).expect("read restored"), orig);
}

#[tokio::test]
async fn initramfs_rebuild_ubuntu_update_with_plus_version_verify_and_rollback() {
    let ver = "6.8.0-155+custom";
    let h = TestHarness::new("initramfs-ubuntu-u");
    h.write_ubuntu_os_release();
    h.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel-image", 0o644);
    let initrd_rel = format!("boot/initrd.img-{ver}");
    let initrd_path = h.write_file(&initrd_rel, b"old-initrd-bytes", 0o600);

    let initrd_for_mock = initrd_path.clone();
    let mock = Arc::new(MockExecutor::new(move |program, _args| {
        if program == "/usr/bin/lsinitramfs" {
            return Ok(CommandOutput {
                exit_code: 0,
                stdout: valid_lsinitramfs_output(ver),
                stderr: String::new(),
            });
        }
        fs::write(&initrd_for_mock, b"rebuilt-initrd-bytes").expect("mock write initrd");
        Ok(ok_output())
    }));
    let reg = OperationRegistry::with_privileged_offline_operations(mock.clone());
    let op = reg.get("boot.initramfs.rebuild").expect("initramfs op");
    let args = json!({ "kernel_version": ver });

    let pf = op.preflight(&args, &h.ctx).await.expect("preflight");
    assert!(pf.allowed, "preflight should allow: {pf:?}");

    let res = op.execute(&args, &h.ctx).await.expect("execute");
    assert_eq!(res.changed_resources, vec![format!("initramfs:{ver}")]);
    assert!(res.summary.contains("(4 entries, 1 modules)"));
    assert_eq!(
        mock.calls(),
        vec![
            (
                "/usr/sbin/update-initramfs",
                vec!["-u".to_owned(), "-k".to_owned(), ver.to_owned()]
            ),
            ("/usr/bin/lsinitramfs", vec![format!("/{initrd_rel}")]),
        ]
    );
    assert_eq!(
        mock.limits(),
        vec![("/usr/bin/lsinitramfs", MAX_LISTING_LIMIT)]
    );
    assert_eq!(
        fs::read(&initrd_path).expect("read rebuilt"),
        b"rebuilt-initrd-bytes"
    );
    assert!(op.verify(&args, &h.ctx).await.expect("verify"));

    let handle = res.rollback_handle.expect("rollback handle present");
    assert_eq!(handle["initramfs_rel_path"], json!(initrd_rel));
    op.rollback(&handle, &h.ctx).await.expect("rollback");
    assert_eq!(
        fs::read(&initrd_path).expect("read restored"),
        b"old-initrd-bytes"
    );
    assert_eq!(read_mode(&initrd_path), 0o600);
}

#[tokio::test]
async fn initramfs_rebuild_ubuntu_create_missing_has_no_rollback_handle() {
    let ver = "6.8.0-156-generic";
    let h = TestHarness::new("initramfs-ubuntu-c");
    h.write_ubuntu_os_release();
    h.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let initrd_rel = format!("boot/initrd.img-{ver}");
    let initrd_path = h.cfg_root.join(&initrd_rel);

    let initrd_for_mock = initrd_path.clone();
    let mock = Arc::new(MockExecutor::new(move |program, _args| {
        if program == "/usr/bin/lsinitramfs" {
            return Ok(CommandOutput {
                exit_code: 0,
                stdout: valid_lsinitramfs_output(ver),
                stderr: String::new(),
            });
        }
        fs::write(&initrd_for_mock, b"new-initrd").expect("mock create initrd");
        Ok(ok_output())
    }));
    let reg = OperationRegistry::with_privileged_offline_operations(mock.clone());
    let op = reg.get("boot.initramfs.rebuild").expect("initramfs op");
    let args = json!({ "kernel_version": ver });

    let res = op.execute(&args, &h.ctx).await.expect("execute -c");
    assert!(res.rollback_handle.is_none());
    assert_eq!(h.backup_count(), 0);
    assert_eq!(
        mock.calls(),
        vec![
            (
                "/usr/sbin/update-initramfs",
                vec!["-c".to_owned(), "-k".to_owned(), ver.to_owned()]
            ),
            ("/usr/bin/lsinitramfs", vec![format!("/{initrd_rel}")]),
        ]
    );
    assert!(op.verify(&args, &h.ctx).await.expect("verify"));
}

#[tokio::test]
async fn initramfs_rebuild_fedora_uses_dracut_and_arch_is_unavailable() {
    let ver = "6.11.4-301.fc41.x86_64";
    let h = TestHarness::new("initramfs-fedora");
    h.write_os_release("etc/os-release", "ID=fedora\nVERSION_ID=41\n");
    h.write_file("usr/bin/dracut", b"", 0o755);
    h.write_file("usr/bin/lsinitrd", b"", 0o755);
    h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let img_rel = format!("boot/initramfs-{ver}.img");
    let img_path = h.write_file(&img_rel, b"old-img", 0o644);

    let img_for_mock = img_path.clone();
    let mock = Arc::new(MockExecutor::new(move |program, _args| {
        if program == "/usr/bin/lsinitrd" {
            return Ok(CommandOutput {
                exit_code: 0,
                stdout: valid_lsinitrd_output(ver),
                stderr: String::new(),
            });
        }
        fs::write(&img_for_mock, b"new-dracut-img").expect("mock write dracut");
        Ok(ok_output())
    }));
    let reg = OperationRegistry::with_privileged_offline_operations(mock.clone());
    let op = reg.get("boot.initramfs.rebuild").expect("initramfs op");
    let args = json!({ "kernel_version": ver });

    let res = op.execute(&args, &h.ctx).await.expect("fedora execute");
    assert!(res.rollback_handle.is_some());
    assert!(res.summary.contains("(5 entries, 2 modules)"));
    assert_eq!(
        mock.calls(),
        vec![
            (
                "/usr/bin/dracut",
                vec![
                    "--force".to_owned(),
                    format!("/boot/initramfs-{ver}.img"),
                    ver.to_owned()
                ]
            ),
            ("/usr/bin/lsinitrd", vec![format!("/{img_rel}")]),
        ]
    );
    assert_eq!(
        mock.limits(),
        vec![("/usr/bin/lsinitrd", MAX_LISTING_LIMIT)]
    );
    assert!(op.verify(&args, &h.ctx).await.expect("verify dracut"));

    // Arch Linux (even without VERSION_ID, matching real Arch /etc/os-release)
    let ha = TestHarness::new("initramfs-arch");
    ha.write_os_release("etc/os-release", "ID=arch\n");
    ha.write_file("boot/vmlinuz-6.11.4-arch1-1", b"kernel", 0o644);
    let err = op
        .execute(&json!({ "kernel_version": "6.11.4-arch1-1" }), &ha.ctx)
        .await
        .expect_err("arch must be unavailable");
    assert_eq!(err.code, ErrorCode::CapabilityUnavailable);
}

#[tokio::test]
async fn initramfs_rebuild_validation_failures_restore_and_symlink_guards() {
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("boot.initramfs.rebuild").expect("initramfs op");

    // Bad kernel versions (119 bytes rejected because "initramfs:<ver>" exceeds ld-backup's 128-byte cap)
    let max_ok = "a".repeat(118);
    op.validate_arguments(&json!({ "kernel_version": max_ok }))
        .expect("118-byte kernel_version must be accepted");

    let too_long = "a".repeat(119);
    for bad in ["-foo", "../x", "6.8/foo", "", "6.8 foo", too_long.as_str()] {
        assert_eq!(
            op.validate_arguments(&json!({ "kernel_version": bad }))
                .expect_err("bad kernel version must fail")
                .code,
            ErrorCode::InvalidArgument,
            "expected InvalidArgument for {bad:?}"
        );
    }
    let h_len = TestHarness::new("initramfs-ver-len");
    assert_eq!(
        op.preflight(&json!({ "kernel_version": too_long }), &h_len.ctx)
            .await
            .expect_err("119-byte kernel_version preflight must fail")
            .code,
        ErrorCode::InvalidArgument
    );

    // Executor failure returns OperationFailed referencing backup ID
    let ver = "6.8.0-100-generic";
    let h = TestHarness::new("initramfs-fail");
    h.write_ubuntu_os_release();
    h.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    h.write_file(&format!("boot/initrd.img-{ver}"), b"good-initrd", 0o644);

    let fail_mock = Arc::new(MockExecutor::new(|_p, _a| {
        Ok(CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "secret=SHOULD_NOT_LEAK".to_owned(),
        })
    }));
    let fail_op = OperationRegistry::with_privileged_offline_operations(fail_mock)
        .get("boot.initramfs.rebuild")
        .expect("op");
    let err = fail_op
        .execute(&json!({ "kernel_version": ver }), &h.ctx)
        .await
        .expect_err("nonzero exit fails");
    assert_eq!(err.code, ErrorCode::OperationFailed);
    assert!(!err.message.contains("SHOULD_NOT_LEAK"));
    let details = err.details.expect("failure details include backup id");
    assert!(details["pre_rebuild_backup_id"].is_string());
    assert!(
        err.message
            .contains(details["pre_rebuild_backup_id"].as_str().expect("str"))
    );
    assert_eq!(h.backup_count(), 1);

    // Executor producing empty output immediately restores prior backup
    let img_path = h.cfg_root.join(format!("boot/initrd.img-{ver}"));
    let img_for_empty = img_path.clone();
    let empty_mock = Arc::new(MockExecutor::new(move |_p, _a| {
        fs::write(&img_for_empty, b"").expect("truncate initrd");
        Ok(ok_output())
    }));
    let empty_op = OperationRegistry::with_privileged_offline_operations(empty_mock)
        .get("boot.initramfs.rebuild")
        .expect("op");
    let err = empty_op
        .execute(&json!({ "kernel_version": ver }), &h.ctx)
        .await
        .expect_err("empty output fails");
    assert_eq!(err.code, ErrorCode::OperationFailed);
    assert_eq!(
        fs::read(&img_path).expect("restored after empty output"),
        b"good-initrd"
    );
}

#[tokio::test]
async fn initramfs_rebuild_auto_restores_when_executor_clobbers_before_failing() {
    let ver = "6.8.0-101-generic";

    // Nonzero exit after truncating/deleting prior initramfs restores it automatically.
    let h1 = TestHarness::new("initramfs-nonzero-clobber");
    h1.write_ubuntu_os_release();
    h1.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h1.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h1.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let img1 = h1.write_file(&format!("boot/initrd.img-{ver}"), b"orig-nonzero", 0o644);
    let img1_mock = img1.clone();
    let nonzero_mock = Arc::new(MockExecutor::new(move |_p, _a| {
        fs::remove_file(&img1_mock).expect("delete initrd before failing");
        Ok(CommandOutput {
            exit_code: 2,
            stdout: String::new(),
            stderr: "boom".to_owned(),
        })
    }));
    let nonzero_op = OperationRegistry::with_privileged_offline_operations(nonzero_mock)
        .get("boot.initramfs.rebuild")
        .expect("op");
    let err = nonzero_op
        .execute(&json!({ "kernel_version": ver }), &h1.ctx)
        .await
        .expect_err("nonzero exit fails");
    assert_eq!(err.code, ErrorCode::OperationFailed);
    let details = err.details.expect("details present");
    assert_eq!(details["restored_prior"], json!(true));
    assert!(details["pre_rebuild_backup_id"].is_string());
    assert_eq!(fs::read(&img1).expect("restored image"), b"orig-nonzero");

    // Executor Err(OperationTimeout) after truncating prior initramfs restores it automatically.
    let h2 = TestHarness::new("initramfs-timeout-clobber");
    h2.write_ubuntu_os_release();
    h2.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h2.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h2.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let img2 = h2.write_file(&format!("boot/initrd.img-{ver}"), b"orig-timeout", 0o644);
    let img2_mock = img2.clone();
    let timeout_mock = Arc::new(MockExecutor::new(move |_p, _a| {
        fs::write(&img2_mock, b"").expect("truncate initrd before timeout");
        Err(AppError {
            code: ErrorCode::OperationTimeout,
            message: "timed out".to_owned(),
            retryable: false,
            user_action: None,
            correlation_id: "test".to_owned(),
            details: None,
        })
    }));
    let timeout_op = OperationRegistry::with_privileged_offline_operations(timeout_mock)
        .get("boot.initramfs.rebuild")
        .expect("op");
    let err = timeout_op
        .execute(&json!({ "kernel_version": ver }), &h2.ctx)
        .await
        .expect_err("timeout fails");
    assert_eq!(err.code, ErrorCode::OperationTimeout);
    let details = err.details.expect("details present");
    assert_eq!(details["restored_prior"], json!(true));
    assert!(details["pre_rebuild_backup_id"].is_string());
    assert_eq!(fs::read(&img2).expect("restored image"), b"orig-timeout");
}

#[tokio::test]
async fn initramfs_rebuild_rejects_oversized_symlinks_and_tampered_rollback() {
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let op = reg.get("boot.initramfs.rebuild").expect("initramfs op");
    let ver = "6.8.0-100-generic";
    let h = TestHarness::new("initramfs-bad-rollback");

    // Oversized prior initramfs (257 MiB sparse file) is rejected without reading
    let ho = TestHarness::new("initramfs-oversize");
    ho.write_ubuntu_os_release();
    ho.write_file("usr/sbin/update-initramfs", b"", 0o755);
    ho.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let big_path = ho.cfg_root.join(format!("boot/initrd.img-{ver}"));
    let big = File::create(&big_path).expect("create sparse file");
    let oversized = u64::try_from(MAX_INITRAMFS_BACKUP_BYTES).expect("fits u64") + 1024 * 1024;
    big.set_len(oversized).expect("set sparse len");
    assert!(
        !op.preflight(&json!({ "kernel_version": ver }), &ho.ctx)
            .await
            .expect("preflight")
            .allowed
    );
    assert_eq!(
        op.execute(&json!({ "kernel_version": ver }), &ho.ctx)
            .await
            .expect_err("oversized rejected")
            .code,
        ErrorCode::BackupFailed
    );

    // Symlink boot/ directory is rejected
    let hsb = TestHarness::new("initramfs-symlink-boot");
    hsb.write_ubuntu_os_release();
    hsb.write_file("usr/sbin/update-initramfs", b"", 0o755);
    let real_boot = hsb.root.join("real-boot");
    fs::create_dir_all(&real_boot).expect("mkdir real-boot");
    fs::write(real_boot.join(format!("vmlinuz-{ver}")), b"kernel").expect("write vmlinuz");
    symlink(&real_boot, hsb.cfg_root.join("boot")).expect("symlink boot");
    assert!(
        !op.preflight(&json!({ "kernel_version": ver }), &hsb.ctx)
            .await
            .expect("preflight")
            .allowed
    );
    assert_eq!(
        op.execute(&json!({ "kernel_version": ver }), &hsb.ctx)
            .await
            .expect_err("symlink boot rejected")
            .code,
        ErrorCode::BackupFailed
    );

    // Symlink initrd.img file is rejected
    let hsi = TestHarness::new("initramfs-symlink-img");
    hsi.write_ubuntu_os_release();
    hsi.write_file("usr/sbin/update-initramfs", b"", 0o755);
    hsi.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let outside_img = hsi.root.join("outside.img");
    fs::write(&outside_img, b"outside").expect("write outside");
    symlink(
        &outside_img,
        hsi.cfg_root.join(format!("boot/initrd.img-{ver}")),
    )
    .expect("symlink initrd");
    assert_eq!(
        op.execute(&json!({ "kernel_version": ver }), &hsi.ctx)
            .await
            .expect_err("symlink initrd rejected")
            .code,
        ErrorCode::BackupFailed
    );

    // Rollback rejects tampered initramfs_rel_path
    h.write_ubuntu_os_release();
    let bad_handle = json!({
        "pre_rebuild_backup_id": Uuid::new_v4(),
        "kernel_version": ver,
        "initramfs_rel_path": "etc/passwd",
    });
    assert_eq!(
        op.rollback(&bad_handle, &h.ctx)
            .await
            .expect_err("tampered rel path rejected")
            .code,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test]
async fn initramfs_rollback_rejects_cross_distro_filename_and_cross_tx_replay() {
    let ver = "6.8.0-170-generic";
    let h = TestHarness::new("initramfs-cross-distro-tx");
    h.write_ubuntu_os_release();
    h.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let initrd_path = h.write_file(&format!("boot/initrd.img-{ver}"), b"orig-initrd", 0o600);

    let initrd_for_mock = initrd_path.clone();
    let mock = Arc::new(MockExecutor::new(move |program, _args| {
        if program == "/usr/bin/lsinitramfs" {
            return Ok(CommandOutput {
                exit_code: 0,
                stdout: valid_lsinitramfs_output(ver),
                stderr: String::new(),
            });
        }
        fs::write(&initrd_for_mock, b"rebuilt-initrd").expect("mock write");
        Ok(ok_output())
    }));
    let reg = OperationRegistry::with_privileged_offline_operations(mock);
    let op = reg.get("boot.initramfs.rebuild").expect("initramfs op");

    let res = op
        .execute(&json!({ "kernel_version": ver }), &h.ctx)
        .await
        .expect("execute");
    let handle = res.rollback_handle.expect("rollback handle");

    // Cross-distro Fedora filename rejected on Ubuntu host (even without dracut installed).
    let wrong_distro = json!({
        "pre_rebuild_backup_id": handle["pre_rebuild_backup_id"],
        "kernel_version": ver,
        "initramfs_rel_path": format!("boot/initramfs-{ver}.img"),
    });
    assert_eq!(
        op.rollback(&wrong_distro, &h.ctx)
            .await
            .expect_err("cross-distro filename must be rejected")
            .code,
        ErrorCode::InvalidArgument
    );

    // Cross-transaction replay rejected.
    let mut other_ctx = h.ctx.clone();
    other_ctx.transaction_id = RepairTransactionId::new();
    assert_eq!(
        op.rollback(&handle, &other_ctx)
            .await
            .expect_err("cross-transaction rollback must be rejected")
            .code,
        ErrorCode::BackupFailed
    );
    assert_eq!(
        fs::read(&initrd_path).expect("still rebuilt"),
        b"rebuilt-initrd"
    );

    // Valid rollback works even if update-initramfs binary is later removed.
    fs::remove_file(h.cfg_root.join("usr/sbin/update-initramfs")).expect("remove binary");
    op.rollback(&handle, &h.ctx)
        .await
        .expect("owner rollback without rebuilder binary succeeds");
    assert_eq!(fs::read(&initrd_path).expect("restored"), b"orig-initrd");
}

#[tokio::test]
async fn initramfs_rebuild_auto_restores_partial_corrupt_non_empty_output_on_failure() {
    let ver = "6.8.0-171-generic";
    let h = TestHarness::new("initramfs-partial-corrupt");
    h.write_ubuntu_os_release();
    h.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let img = h.write_file(
        &format!("boot/initrd.img-{ver}"),
        b"good-full-initrd",
        0o600,
    );

    let img_mock = img.clone();
    let mock = Arc::new(MockExecutor::new(move |_p, _a| {
        fs::write(&img_mock, b"partial-corrupt").expect("write corrupt non-empty image");
        Ok(CommandOutput {
            exit_code: 1,
            stdout: String::new(),
            stderr: "mkinitramfs failed".to_owned(),
        })
    }));
    let op = OperationRegistry::with_privileged_offline_operations(mock)
        .get("boot.initramfs.rebuild")
        .expect("op");

    let err = op
        .execute(&json!({ "kernel_version": ver }), &h.ctx)
        .await
        .expect_err("nonzero exit after partial write must fail");
    assert_eq!(err.code, ErrorCode::OperationFailed);
    let details = err.details.expect("details present");
    assert_eq!(details["restored_prior"], json!(true));
    assert_eq!(fs::read(&img).expect("restored image"), b"good-full-initrd");
}

#[tokio::test]
async fn initramfs_rebuild_fails_closed_and_auto_restores_on_invalid_lsinitramfs_output() {
    let ver = "6.8.0-172-generic";
    let cases = [
        (
            "zero-modules",
            CommandOutput {
                exit_code: 0,
                stdout:
                    ".\nusr/lib/modules/6.7.0-other/kernel/ext4.ko.zst\nusr/sbin/fsck\netc/mtab\n"
                        .to_owned(),
                stderr: String::new(),
            },
            Some(("module_count", json!(0))),
        ),
        (
            "missing-fsck",
            CommandOutput {
                exit_code: 0,
                stdout: format!(".\nusr/lib/modules/{ver}/kernel/fs/ext4/ext4.ko.zst\netc/mtab\n"),
                stderr: String::new(),
            },
            Some(("has_fsck", json!(false))),
        ),
        (
            "missing-mtab",
            CommandOutput {
                exit_code: 0,
                stdout: format!(
                    ".\nusr/lib/modules/{ver}/kernel/fs/ext4/ext4.ko.zst\nusr/sbin/fsck\n"
                ),
                stderr: String::new(),
            },
            Some(("has_mtab", json!(false))),
        ),
        (
            "nonzero-exit",
            CommandOutput {
                exit_code: 1,
                stdout: valid_lsinitramfs_output(ver),
                stderr: "secret=DO_NOT_LEAK".to_owned(),
            },
            None,
        ),
    ];

    for (label, inspect_out, expected_detail) in cases {
        let h = TestHarness::new(label);
        h.write_ubuntu_os_release();
        h.write_file("usr/sbin/update-initramfs", b"", 0o755);
        h.write_file("usr/bin/lsinitramfs", b"", 0o755);
        h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
        let img = h.write_file(&format!("boot/initrd.img-{ver}"), b"good-initrd", 0o600);

        let img_mock = img.clone();
        let mock = Arc::new(MockExecutor::new(move |program, _args| {
            if program == "/usr/bin/lsinitramfs" {
                return Ok(inspect_out.clone());
            }
            fs::write(&img_mock, b"bad-rebuilt").expect("write bad rebuilt initrd");
            Ok(ok_output())
        }));
        let op = OperationRegistry::with_privileged_offline_operations(mock)
            .get("boot.initramfs.rebuild")
            .expect("op");

        let err = op
            .execute(&json!({ "kernel_version": ver }), &h.ctx)
            .await
            .expect_err("invalid lsinitramfs output must fail closed");
        assert_eq!(err.code, ErrorCode::OperationFailed, "case {label}");
        assert!(!err.message.contains("DO_NOT_LEAK"), "case {label}");
        let details = err.details.expect("details present");
        assert!(details["pre_rebuild_backup_id"].is_string(), "case {label}");
        assert_eq!(details["restored_prior"], json!(true), "case {label}");
        if let Some((key, val)) = expected_detail {
            assert_eq!(details[key], val, "case {label}");
        }
        assert_eq!(
            fs::read(&img).expect("restored image"),
            b"good-initrd",
            "case {label}"
        );
    }
}

#[tokio::test]
async fn initramfs_rebuild_fails_closed_on_truncated_lsinitramfs_listing() {
    let ver = "6.8.0-173-generic";
    let h = TestHarness::new("initramfs-truncated-listing");
    h.write_ubuntu_os_release();
    h.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let img = h.write_file(&format!("boot/initrd.img-{ver}"), b"good-initrd", 0o600);

    let img_mock = img.clone();
    let mock = Arc::new(MockExecutor::new(move |program, _args| {
        if program == "/usr/bin/lsinitramfs" {
            return Err(AppError {
                code: ErrorCode::OperationFailed,
                message: "Command output exceeded maximum inspection limit.".to_owned(),
                retryable: false,
                user_action: None,
                correlation_id: "test".to_owned(),
                details: None,
            });
        }
        fs::write(&img_mock, b"rebuilt-oversized-listing").expect("write rebuilt");
        Ok(ok_output())
    }));
    let op = OperationRegistry::with_privileged_offline_operations(mock)
        .get("boot.initramfs.rebuild")
        .expect("op");

    let err = op
        .execute(&json!({ "kernel_version": ver }), &h.ctx)
        .await
        .expect_err("raw stdout overflow must fail closed");
    assert_eq!(err.code, ErrorCode::OperationFailed);
    let details = err.details.expect("details present");
    assert_eq!(details["restored_prior"], json!(true));
    assert_eq!(fs::read(&img).expect("restored image"), b"good-initrd");

    // Valid listing whose lossy UTF-8 expansion exceeds 16 MiB must NOT false-positive.
    let h2 = TestHarness::new("initramfs-utf8-expanded-listing");
    h2.write_ubuntu_os_release();
    h2.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h2.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h2.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let expanded_img = h2.write_file(&format!("boot/initrd.img-{ver}"), b"old-initrd", 0o600);
    let expanded_img_path = expanded_img.clone();
    let expanded_mock = Arc::new(MockExecutor::new(move |program, _args| {
        if program == "/usr/bin/lsinitramfs" {
            let mut stdout = valid_lsinitramfs_output(ver);
            let pad_bytes = usize::try_from(MAX_LISTING_LIMIT).expect("fits usize") + 1024;
            let fffd_count = pad_bytes.div_ceil('\u{fffd}'.len_utf8());
            stdout.push_str(&"\u{fffd}".repeat(fffd_count));
            stdout.push('\n');
            return Ok(CommandOutput {
                exit_code: 0,
                stdout,
                stderr: String::new(),
            });
        }
        fs::write(&expanded_img_path, b"rebuilt-utf8-expanded").expect("write rebuilt");
        Ok(ok_output())
    }));
    let expanded_op = OperationRegistry::with_privileged_offline_operations(expanded_mock)
        .get("boot.initramfs.rebuild")
        .expect("op");
    expanded_op
        .execute(&json!({ "kernel_version": ver }), &h2.ctx)
        .await
        .expect("expanded UTF-8 output under raw limit must succeed");
    assert_eq!(
        fs::read(&expanded_img).expect("rebuilt image"),
        b"rebuilt-utf8-expanded"
    );
}

#[tokio::test]
async fn initramfs_verify_checks_archive_content_and_propagates_missing_inspector() {
    let ver = "6.8.0-174-generic";
    let h = TestHarness::new("initramfs-verify");
    h.write_ubuntu_os_release();
    h.write_file("usr/sbin/update-initramfs", b"", 0o755);
    h.write_file("usr/bin/lsinitramfs", b"", 0o755);
    h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let img = h.write_file(&format!("boot/initrd.img-{ver}"), b"non-empty", 0o644);
    let args = json!({ "kernel_version": ver });

    // Non-empty archive missing modules -> verify() returns Ok(false).
    let stripped_mock = Arc::new(MockExecutor::new(|_program, _args| {
        Ok(CommandOutput {
            exit_code: 0,
            stdout: ".\nusr/sbin/fsck\netc/mtab\n".to_owned(),
            stderr: String::new(),
        })
    }));
    let stripped_op = OperationRegistry::with_privileged_offline_operations(stripped_mock)
        .get("boot.initramfs.rebuild")
        .expect("op");
    assert!(!stripped_op.verify(&args, &h.ctx).await.expect("verify"));

    // Valid archive -> verify() returns Ok(true).
    let valid_mock = Arc::new(MockExecutor::new(move |_program, _args| {
        Ok(CommandOutput {
            exit_code: 0,
            stdout: valid_lsinitramfs_output(ver),
            stderr: String::new(),
        })
    }));
    let valid_op = OperationRegistry::with_privileged_offline_operations(valid_mock)
        .get("boot.initramfs.rebuild")
        .expect("op");
    assert!(valid_op.verify(&args, &h.ctx).await.expect("verify"));

    // Missing inspector binary -> verify() propagates CapabilityUnavailable and execute()
    // fails fast before taking a backup or mutating /boot.
    fs::remove_file(h.cfg_root.join("usr/bin/lsinitramfs")).expect("remove lsinitramfs");
    let err = valid_op
        .verify(&args, &h.ctx)
        .await
        .expect_err("missing inspector must propagate");
    assert_eq!(err.code, ErrorCode::CapabilityUnavailable);

    let img_mock = img.clone();
    let rebuild_mock = Arc::new(MockExecutor::new(move |_program, _args| {
        fs::write(&img_mock, b"new-unverified").expect("write rebuilt");
        Ok(ok_output())
    }));
    let rebuild_op = OperationRegistry::with_privileged_offline_operations(rebuild_mock.clone())
        .get("boot.initramfs.rebuild")
        .expect("op");
    let err = rebuild_op
        .execute(&args, &h.ctx)
        .await
        .expect_err("missing inspector on execute must fail before rebuild");
    assert_eq!(err.code, ErrorCode::CapabilityUnavailable);
    assert_eq!(h.backup_count(), 0);
    assert!(rebuild_mock.calls().is_empty());
    assert_eq!(fs::read(&img).expect("prior image untouched"), b"non-empty");

    // Missing inspector on -c create also fails fast without creating an unverified image.
    let new_ver = "6.8.0-175-generic";
    h.write_file(&format!("boot/vmlinuz-{new_ver}"), b"kernel", 0o644);
    let new_img = h.cfg_root.join(format!("boot/initrd.img-{new_ver}"));
    let new_img_mock = new_img.clone();
    let create_mock = Arc::new(MockExecutor::new(move |_program, _args| {
        fs::write(&new_img_mock, b"new-unverified").expect("write created");
        Ok(ok_output())
    }));
    let create_op = OperationRegistry::with_privileged_offline_operations(create_mock.clone())
        .get("boot.initramfs.rebuild")
        .expect("op");
    let err = create_op
        .execute(&json!({ "kernel_version": new_ver }), &h.ctx)
        .await
        .expect_err("missing inspector on -c create must fail before rebuild");
    assert_eq!(err.code, ErrorCode::CapabilityUnavailable);
    assert!(create_mock.calls().is_empty());
    assert!(!new_img.exists());
}

#[tokio::test]
async fn initramfs_rebuild_dracut_allows_missing_mtab_and_parses_symlinks_and_compressed_modules() {
    let ver = "6.11.4-302.fc41.x86_64";
    let h = TestHarness::new("initramfs-dracut-no-mtab");
    h.write_os_release("etc/os-release", "ID=fedora\nVERSION_ID=41\n");
    h.write_file("usr/bin/dracut", b"", 0o755);
    h.write_file("usr/bin/lsinitrd", b"", 0o755);
    h.write_file(&format!("boot/vmlinuz-{ver}"), b"kernel", 0o644);
    let img_rel = format!("boot/initramfs-{ver}.img");
    let img_path = h.write_file(&img_rel, b"old-img", 0o644);

    let img_mock = img_path.clone();
    let mock = Arc::new(MockExecutor::new(move |program, _args| {
        if program == "/usr/bin/lsinitrd" {
            return Ok(CommandOutput {
                exit_code: 0,
                stdout: format!(
                    "Image: /boot/initramfs-{ver}.img: 45M\n\
                     ========================================================================\n\
                     drwxr-xr-x   2 root     root            0 Oct 20 12:00 .\n\
                     -rwxr-xr-x   1 root     root        56789 Oct 20 12:00 usr/sbin/fsck\n\
                     -rw-r--r--   1 root     root       123456 Oct 20 12:00 usr/lib/modules/{ver}/kernel/fs/ext4/ext4.ko.xz\n\
                     -rw-r--r--   1 root     root        65432 Oct 20 12:00 usr/lib/modules/{ver}/kernel/drivers/nvme/nvme.ko.zst\n"
                ),
                stderr: String::new(),
            });
        }
        fs::write(&img_mock, b"rebuilt-dracut").expect("write dracut image");
        Ok(ok_output())
    }));
    let op = OperationRegistry::with_privileged_offline_operations(mock)
        .get("boot.initramfs.rebuild")
        .expect("op");
    let args = json!({ "kernel_version": ver });

    let res = op.execute(&args, &h.ctx).await.expect("dracut execute");
    assert!(res.summary.contains("(4 entries, 2 modules)"));
    assert!(op.verify(&args, &h.ctx).await.expect("verify"));
}

#[tokio::test]
async fn config_and_fstab_rollback_reject_cross_transaction_replay() {
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));

    // file.apply_config_edit
    let hc = TestHarness::new("cfg-cross-tx");
    hc.write_ubuntu_os_release();
    let hosts_orig = "127.0.0.1 localhost\n";
    let hosts_new = "127.0.0.1 localhost\n::1 localhost\n";
    let hosts_path = hc.write_file("etc/hosts", hosts_orig.as_bytes(), 0o644);
    let cfg_op = reg.get("file.apply_config_edit").expect("cfg op");
    let cfg_res = cfg_op
        .execute(
            &json!({
                "config_id": "hosts",
                "proposed_content": hosts_new,
                "expected_current_sha256": sha256_hex(hosts_orig.as_bytes()),
                "source_distro_id": "ubuntu",
                "source_version_id": "24.04",
            }),
            &hc.ctx,
        )
        .await
        .expect("execute cfg edit");
    let cfg_handle = cfg_res.rollback_handle.expect("cfg handle");
    let mut other_cfg_ctx = hc.ctx.clone();
    other_cfg_ctx.transaction_id = RepairTransactionId::new();
    assert_eq!(
        cfg_op
            .rollback(&cfg_handle, &other_cfg_ctx)
            .await
            .expect_err("cross-tx config rollback must be rejected")
            .code,
        ErrorCode::BackupFailed
    );
    assert_eq!(fs::read_to_string(&hosts_path).expect("read"), hosts_new);

    // file.apply_fstab_edit
    let hf = TestHarness::new("fstab-cross-tx");
    hf.write_ubuntu_os_release();
    let fstab_orig = "UUID=root-1 / ext4 defaults 0 1\n";
    let fstab_new = "UUID=root-1 / ext4 defaults,noatime 0 1\n";
    let fstab_path = hf.write_file("etc/fstab", fstab_orig.as_bytes(), 0o644);
    let fstab_op = reg.get("file.apply_fstab_edit").expect("fstab op");
    let fstab_res = fstab_op
        .execute(
            &json!({
                "proposed_content": fstab_new,
                "expected_current_sha256": sha256_hex(fstab_orig.as_bytes()),
                "source_distro_id": "ubuntu",
                "source_version_id": "24.04",
            }),
            &hf.ctx,
        )
        .await
        .expect("execute fstab edit");
    let fstab_handle = fstab_res.rollback_handle.expect("fstab handle");
    let mut other_fstab_ctx = hf.ctx.clone();
    other_fstab_ctx.transaction_id = RepairTransactionId::new();
    assert_eq!(
        fstab_op
            .rollback(&fstab_handle, &other_fstab_ctx)
            .await
            .expect_err("cross-tx fstab rollback must be rejected")
            .code,
        ErrorCode::BackupFailed
    );
    assert_eq!(fs::read_to_string(&fstab_path).expect("read"), fstab_new);
}

#[tokio::test]
async fn file_restore_config_backup_rollback_rejects_cross_transaction_backup() {
    let reg = OperationRegistry::with_privileged_offline_operations(Arc::new(DirectHostExecutor));
    let h = TestHarness::new("restore-config-cross-tx");
    let resolved_path = h.write_file(
        "etc/systemd/resolved.conf",
        b"[Resolve]\nDNS=1.1.1.1\n",
        0o644,
    );
    let backup_a = h
        .store
        .create_backup(
            &h.cfg_root,
            AllowlistedConfigId::ResolvedConf.relative_path(),
            AllowlistedConfigId::ResolvedConf.as_str(),
            h.ctx.transaction_id,
            h.ctx.now,
        )
        .expect("create backup_a");

    let current_bytes = b"[Resolve]\nDNS=9.9.9.9\n";
    fs::write(&resolved_path, current_bytes).expect("overwrite resolved.conf");

    let restore_op = reg
        .get("file.restore_config_backup")
        .expect("file.restore_config_backup op");
    let mut ctx_tx_b = h.ctx.clone();
    ctx_tx_b.transaction_id = RepairTransactionId::new();

    let err = restore_op
        .rollback(
            &json!({
                "pre_restore_backup_id": backup_a.id,
                "config_id": "resolved_conf",
            }),
            &ctx_tx_b,
        )
        .await
        .expect_err("cross-tx restore rollback must be rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);
    assert!(
        err.message.contains("transaction"),
        "unexpected error message: {}",
        err.message
    );
    assert_eq!(
        fs::read(&resolved_path).expect("read resolved.conf"),
        current_bytes
    );
}
