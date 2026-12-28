//! Live `OperationRegistry`, multiset capability token, sender-scoped `verify_operation`,
//! and `PolkitAuthorizer` private `dbus-daemon` tests for `ld-agent`.

use async_trait::async_trait;
use ld_agent::polkit::{PolkitAuthorizer, PolkitFlags};
use ld_agent::{AgentCore, AuthorizationDecision, Authorizer};
use ld_agent_client::{AgentClient, DbusAgentClient};
use ld_agent_protocol::{
    AuthorizePlanRequest, BUS_NAME, CheckOperationRequest, ExecuteOperationRequest, OBJECT_PATH,
    RollbackOperationRequest, VerifyOperationRequest,
};
use ld_backup::BackupStore;
use ld_domain::{AppError, ErrorCode, RepairRisk};
use ld_operation_registry::{CommandOutput, HostExecutor, OperationRegistry};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use uuid::Uuid;

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-agent-reg-test-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("create temp dir");
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct PrivateBus {
    dir: PathBuf,
    address: String,
    child: Child,
}

impl PrivateBus {
    fn start(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-agent-polkit-bus-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&dir)
            .expect("create private dbus temp dir");

        let socket_path = dir.join("bus.sock");
        let conf_path = dir.join("dbus.conf");
        let conf = format!(
            r#"<!DOCTYPE busconfig PUBLIC "-//freedesktop//DTD D-Bus Bus Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/dbus/1.0/busconfig.dtd">
<busconfig>
  <type>session</type>
  <listen>unix:path={}</listen>
  <auth>EXTERNAL</auth>
  <policy context="default">
    <allow own="*"/>
    <allow send_destination="*"/>
    <allow receive_sender="*"/>
    <allow send_type="method_call"/>
    <allow send_type="method_return"/>
    <allow send_type="error"/>
    <allow send_type="signal"/>
    <allow receive_type="signal"/>
  </policy>
</busconfig>
"#,
            socket_path.display()
        );
        fs::write(&conf_path, conf).expect("write private dbus config");

        let mut child = match Command::new("dbus-daemon")
            .arg("--nofork")
            .arg("--print-address")
            .arg(format!("--config-file={}", conf_path.display()))
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
        {
            Ok(child) => child,
            Err(err) => {
                let _ = fs::remove_dir_all(&dir);
                panic!("spawn private dbus-daemon: {err}");
            }
        };

        let mut address = String::new();
        let read_res = child.stdout.take().map_or_else(
            || Err(std::io::Error::other("missing stdout pipe")),
            |stdout| BufReader::new(stdout).read_line(&mut address),
        );
        let address = match read_res {
            Ok(n) if n > 0 => address.trim().to_owned(),
            other => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = fs::remove_dir_all(&dir);
                panic!("failed to read private dbus-daemon address: {other:?}");
            }
        };

        Self {
            dir,
            address,
            child,
        }
    }

    fn address(&self) -> &str {
        &self.address
    }

    fn journal_path(&self, name: &str) -> PathBuf {
        self.dir.join("state").join(name)
    }
}

impl Drop for PrivateBus {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = fs::remove_dir_all(&self.dir);
    }
}

struct CountingAllowAuthorizer {
    calls: Arc<AtomicUsize>,
}

#[async_trait]
impl Authorizer for CountingAllowAuthorizer {
    async fn authorize(&self, _bus_sender: &str, _action_id: &str) -> AuthorizationDecision {
        self.calls.fetch_add(1, Ordering::SeqCst);
        AuthorizationDecision::Authorized
    }
}

struct OkHostExecutor;

#[async_trait]
impl HostExecutor for OkHostExecutor {
    async fn run(
        &self,
        _program: &'static str,
        _args: &[String],
        _timeout: Duration,
    ) -> Result<CommandOutput, AppError> {
        Ok(CommandOutput {
            exit_code: 0,
            stdout: "active\n".to_owned(),
            stderr: String::new(),
        })
    }
}

fn setup_live_core(tmp: &TempDir) -> (AgentCore, PathBuf, Arc<AtomicUsize>) {
    let backup_root = tmp.0.join("backups");
    let cfg_root = tmp.0.join("rootfs");
    fs::create_dir_all(cfg_root.join("etc/systemd")).expect("mkdir etc/systemd");
    fs::write(
        cfg_root.join("etc/systemd/resolved.conf"),
        b"[Resolve]\nDNS=1.1.1.1\n",
    )
    .expect("write resolved.conf");
    fs::write(cfg_root.join("etc/hosts"), b"127.0.0.1 localhost\n").expect("write hosts");

    let store = Arc::new(BackupStore::open_or_create(&backup_root).expect("backup store"));
    let registry = Arc::new(OperationRegistry::with_privileged_offline_operations(
        Arc::new(OkHostExecutor),
    ));
    let calls = Arc::new(AtomicUsize::new(0));
    let auth = Arc::new(CountingAllowAuthorizer {
        calls: Arc::clone(&calls),
    });
    let core = AgentCore::with_registry(
        tmp.0.join("state/agent-journal.jsonl"),
        auth,
        registry,
        Some(store),
        Some(cfg_root.clone()),
    )
    .expect("build live AgentCore");
    (core, cfg_root, calls)
}

#[tokio::test]
async fn executes_two_distinct_file_backup_steps_on_one_token_and_rejects_third_replay() {
    let tmp = TempDir::new("multiset");
    let (core, _cfg_root, auth_calls) = setup_live_core(&tmp);
    let digest = format!("sha256:{}", "a".repeat(64));

    let auth = core
        .authorize_plan(
            ":1.10",
            &AuthorizePlanRequest {
                plan_digest: digest.clone(),
                operation_ids: vec![
                    "file.backup_config".to_owned(),
                    "file.backup_config".to_owned(),
                ],
            },
        )
        .await
        .expect("authorize two backup ops");
    assert_eq!(auth_calls.load(Ordering::SeqCst), 1);

    let tx_id = Uuid::new_v4().to_string();
    let res_1 = core
        .execute_operation(
            ":1.10",
            &ExecuteOperationRequest {
                authorization_token: auth.authorization_token.clone(),
                plan_digest: digest.clone(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "resolved_conf" }),
                transaction_id: tx_id.clone(),
                step_id: Uuid::new_v4().to_string(),
            },
        )
        .await
        .expect("first backup step must succeed");
    assert!(res_1.rollback_handle.is_some());

    let res_2 = core
        .execute_operation(
            ":1.10",
            &ExecuteOperationRequest {
                authorization_token: auth.authorization_token.clone(),
                plan_digest: digest.clone(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "hosts" }),
                transaction_id: tx_id.clone(),
                step_id: Uuid::new_v4().to_string(),
            },
        )
        .await
        .expect("second backup step must succeed");
    assert!(res_2.rollback_handle.is_some());

    let replay_err = core
        .execute_operation(
            ":1.10",
            &ExecuteOperationRequest {
                authorization_token: auth.authorization_token,
                plan_digest: digest,
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "hosts" }),
                transaction_id: tx_id,
                step_id: Uuid::new_v4().to_string(),
            },
        )
        .await
        .expect_err("third replay must be rejected");
    assert!(
        matches!(
            replay_err.code,
            ErrorCode::AuthorizationExpired | ErrorCode::PermissionDenied
        ),
        "unexpected replay error code: {:?}",
        replay_err.code
    );
}

#[tokio::test]
async fn rejects_non_uuid_transaction_or_step_id_on_live_registry_handler() {
    let tmp = TempDir::new("non-uuid");
    let (core, _cfg_root, _calls) = setup_live_core(&tmp);
    let digest = format!("sha256:{}", "b".repeat(64));

    let auth = core
        .authorize_plan(
            ":1.10",
            &AuthorizePlanRequest {
                plan_digest: digest.clone(),
                operation_ids: vec!["file.backup_config".to_owned()],
            },
        )
        .await
        .expect("authorize");

    let bad_tx = core
        .execute_operation(
            ":1.10",
            &ExecuteOperationRequest {
                authorization_token: auth.authorization_token.clone(),
                plan_digest: digest.clone(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "hosts" }),
                transaction_id: "not-a-uuid".to_owned(),
                step_id: Uuid::new_v4().to_string(),
            },
        )
        .await
        .expect_err("non-UUID transaction_id must fail");
    assert_eq!(bad_tx.code, ErrorCode::InvalidArgument);

    let bad_step = core
        .execute_operation(
            ":1.10",
            &ExecuteOperationRequest {
                authorization_token: auth.authorization_token.clone(),
                plan_digest: digest.clone(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "hosts" }),
                transaction_id: Uuid::new_v4().to_string(),
                step_id: "step-1".to_owned(),
            },
        )
        .await
        .expect_err("non-UUID step_id must fail");
    assert_eq!(bad_step.code, ErrorCode::InvalidArgument);

    let bad_verify = core
        .verify_operation(
            ":1.10",
            &VerifyOperationRequest {
                transaction_id: "tx-non-uuid".to_owned(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "hosts" }),
            },
        )
        .await
        .expect_err("non-UUID verify transaction_id must fail");
    assert_eq!(bad_verify.code, ErrorCode::InvalidArgument);

    let bad_rb = core
        .rollback_operation(
            ":1.10",
            &RollbackOperationRequest {
                authorization_token: auth.authorization_token,
                plan_digest: digest,
                transaction_id: "tx-non-uuid".to_owned(),
                operation_id: "file.backup_config".to_owned(),
                handle: json!({}),
            },
        )
        .await
        .expect_err("non-UUID rollback transaction_id must fail");
    assert_eq!(bad_rb.code, ErrorCode::InvalidArgument);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn verify_operation_enforces_owner_sender_and_honesty_for_unsupported_ops() {
    let tmp = TempDir::new("verify-owner");
    let (core, _cfg_root, _calls) = setup_live_core(&tmp);
    let digest = format!("sha256:{}", "c".repeat(64));

    let bus = PrivateBus::start("verify-wire");
    let _server = zbus::connection::Builder::address(bus.address())
        .name(BUS_NAME)
        .serve_at(OBJECT_PATH, core.into_dbus_interface())
        .build()
        .await
        .expect("start server");

    let conn_owner = zbus::connection::Builder::address(bus.address())
        .build()
        .await
        .expect("connect owner");
    let conn_other = zbus::connection::Builder::address(bus.address())
        .build()
        .await
        .expect("connect other");
    let client_owner = DbusAgentClient::with_timeout(conn_owner, Duration::from_secs(5));
    let client_other = DbusAgentClient::with_timeout(conn_other, Duration::from_secs(5));

    let auth = client_owner
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: digest.clone(),
            operation_ids: vec![
                "file.backup_config".to_owned(),
                "network.dns.flush_cache".to_owned(),
            ],
        })
        .await
        .expect("authorize");

    let tx_id = Uuid::new_v4().to_string();
    client_owner
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token.clone(),
            plan_digest: digest.clone(),
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "resolved_conf" }),
            transaction_id: tx_id.clone(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .expect("backup executes");

    client_owner
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest: digest,
            operation_id: "network.dns.flush_cache".to_owned(),
            arguments: json!({ "backend_id": "systemd-resolved" }),
            transaction_id: tx_id.clone(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .expect("dns flush executes");

    // Owner verifies backup successfully over D-Bus with forwarded arguments.
    let verified = client_owner
        .verify_operation(
            tx_id.clone(),
            "file.backup_config".to_owned(),
            json!({ "config_id": "resolved_conf" }),
        )
        .await
        .expect("owner verify must succeed");
    assert!(verified);

    // Cross-user probe is denied.
    let cross_err = client_other
        .verify_operation(
            tx_id.clone(),
            "file.backup_config".to_owned(),
            json!({ "config_id": "resolved_conf" }),
        )
        .await
        .expect_err("cross-sender verify must fail");
    assert_eq!(cross_err.code, ErrorCode::PermissionDenied);

    // Unknown transaction returns NotFound.
    let missing_err = client_owner
        .verify_operation(
            Uuid::new_v4().to_string(),
            "file.backup_config".to_owned(),
            json!({ "config_id": "resolved_conf" }),
        )
        .await
        .expect_err("unknown transaction verify must fail");
    assert_eq!(missing_err.code, ErrorCode::NotFound);

    // Operation with supports_verification == false returns CapabilityUnavailable.
    let unsup_err = client_owner
        .verify_operation(
            tx_id,
            "network.dns.flush_cache".to_owned(),
            json!({ "backend_id": "systemd-resolved" }),
        )
        .await
        .expect_err("unsupported verify must fail honestly");
    assert_eq!(unsup_err.code, ErrorCode::CapabilityUnavailable);
}

#[tokio::test]
async fn executes_backup_modify_restore_roundtrip_and_journals_states() {
    let tmp = TempDir::new("roundtrip");
    let (core, cfg_root, _calls) = setup_live_core(&tmp);
    let target = cfg_root.join("etc/systemd/resolved.conf");
    let original = b"[Resolve]\nDNS=1.1.1.1\n";
    let modified = b"[Resolve]\nDNS=9.9.9.9\n";
    assert_eq!(fs::read(&target).expect("read original"), original);

    let digest = format!("sha256:{}", "d".repeat(64));
    let auth = core
        .authorize_plan(
            ":1.10",
            &AuthorizePlanRequest {
                plan_digest: digest.clone(),
                operation_ids: vec![
                    "file.backup_config".to_owned(),
                    "file.restore_config_backup".to_owned(),
                ],
            },
        )
        .await
        .expect("authorize roundtrip");

    let tx_id = Uuid::new_v4().to_string();
    let backup_res = core
        .execute_operation(
            ":1.10",
            &ExecuteOperationRequest {
                authorization_token: auth.authorization_token.clone(),
                plan_digest: digest.clone(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "resolved_conf" }),
                transaction_id: tx_id.clone(),
                step_id: Uuid::new_v4().to_string(),
            },
        )
        .await
        .expect("backup");
    let backup_id = backup_res
        .rollback_handle
        .as_ref()
        .and_then(|v| v.get("backup_id"))
        .cloned()
        .expect("backup_id");

    fs::write(&target, modified).expect("modify target");

    let restore_res = core
        .execute_operation(
            ":1.10",
            &ExecuteOperationRequest {
                authorization_token: auth.authorization_token.clone(),
                plan_digest: digest.clone(),
                operation_id: "file.restore_config_backup".to_owned(),
                arguments: json!({ "backup_id": backup_id }),
                transaction_id: tx_id.clone(),
                step_id: Uuid::new_v4().to_string(),
            },
        )
        .await
        .expect("restore");
    assert_eq!(fs::read(&target).expect("read restored"), original);

    let verified = core
        .verify_operation(
            ":1.10",
            &VerifyOperationRequest {
                transaction_id: tx_id.clone(),
                operation_id: "file.restore_config_backup".to_owned(),
                arguments: json!({ "backup_id": backup_id }),
            },
        )
        .await
        .expect("verify restore");
    assert!(verified);

    let rb_handle = restore_res.rollback_handle.expect("pre-restore handle");
    core.rollback_operation(
        ":1.10",
        &RollbackOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest: digest,
            transaction_id: tx_id.clone(),
            operation_id: "file.restore_config_backup".to_owned(),
            handle: rb_handle,
        },
    )
    .await
    .expect("rollback restore");
    assert_eq!(fs::read(&target).expect("read rolled back"), modified);

    let entries: Vec<_> = core
        .journal_entries()
        .into_iter()
        .filter(|e| e.transaction_id == tx_id)
        .collect();
    assert!(entries.iter().all(|e| e.owner_sender == ":1.10"));
    assert!(entries.iter().any(|e| e.state == "executing"));
    assert!(entries.iter().any(|e| e.state == "succeeded"));
    assert!(entries.iter().any(|e| e.state == "rolled_back"));
}

#[derive(Default)]
struct MockPolkitState {
    subject_kind: std::sync::Mutex<String>,
    subject_name: std::sync::Mutex<String>,
    flags: AtomicU64,
}

struct MockPolkitAuthority {
    state: Arc<MockPolkitState>,
}

#[zbus::interface(name = "org.freedesktop.PolicyKit1.Authority")]
impl MockPolkitAuthority {
    async fn check_authorization(
        &self,
        subject: (String, HashMap<String, zbus::OwnedVariant>),
        action_id: String,
        details: HashMap<String, String>,
        flags: u32,
        cancellation_id: String,
    ) -> zbus::fdo::Result<(bool, bool, HashMap<String, String>)> {
        let _ = (details, cancellation_id);
        *self.state.subject_kind.lock().unwrap() = subject.0;
        let name = subject
            .1
            .get("name")
            .and_then(|v| <&str>::try_from(v).ok())
            .unwrap_or_default()
            .to_owned();
        *self.state.subject_name.lock().unwrap() = name;
        self.state.flags.store(u64::from(flags), Ordering::SeqCst);

        match action_id.as_str() {
            "org.linuxdoctor.test.allow" => Ok((true, false, HashMap::new())),
            "org.linuxdoctor.test.challenge" => Ok((false, true, HashMap::new())),
            "org.linuxdoctor.test.both_true" => Ok((true, true, HashMap::new())),
            "org.linuxdoctor.test.false" => Ok((false, false, HashMap::new())),
            "org.linuxdoctor.test.error" => {
                Err(zbus::fdo::Error::Failed("mock failure".to_owned()))
            }
            "org.linuxdoctor.test.slow" => {
                tokio::time::sleep(Duration::from_millis(500)).await;
                Ok((true, false, HashMap::new()))
            }
            other => Err(zbus::fdo::Error::Failed(format!(
                "unexpected action: {other}"
            ))),
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn polkit_authorizer_fails_closed_on_challenge_error_and_false() {
    let bus = PrivateBus::start("polkit-mock");
    let state = Arc::new(MockPolkitState::default());
    let _server = zbus::connection::Builder::address(bus.address())
        .name("org.freedesktop.PolicyKit1")
        .serve_at(
            "/org/freedesktop/PolicyKit1/Authority",
            MockPolkitAuthority {
                state: Arc::clone(&state),
            },
        )
        .build()
        .await
        .expect("start mock polkit");

    let conn = zbus::connection::Builder::address(bus.address())
        .build()
        .await
        .expect("connect client");

    let non_interactive = PolkitAuthorizer::new(conn.clone(), PolkitFlags::NonInteractive)
        .with_timeout(Duration::from_millis(120));
    assert_eq!(
        non_interactive
            .authorize(":1.42", "org.linuxdoctor.test.allow")
            .await,
        AuthorizationDecision::Authorized
    );
    assert_eq!(*state.subject_kind.lock().unwrap(), "system-bus-name");
    assert_eq!(*state.subject_name.lock().unwrap(), ":1.42");
    assert_eq!(state.flags.load(Ordering::SeqCst), 0);

    for denied_action in [
        "org.linuxdoctor.test.challenge",
        "org.linuxdoctor.test.both_true",
        "org.linuxdoctor.test.false",
        "org.linuxdoctor.test.error",
        "org.linuxdoctor.test.slow",
    ] {
        assert_eq!(
            non_interactive.authorize(":1.42", denied_action).await,
            AuthorizationDecision::Denied,
            "action {denied_action} must fail closed"
        );
    }

    let interactive = PolkitAuthorizer::new(conn, PolkitFlags::AllowUserInteraction)
        .with_timeout(Duration::from_millis(120));
    assert_eq!(
        interactive
            .authorize(":1.42", "org.linuxdoctor.test.allow")
            .await,
        AuthorizationDecision::Authorized
    );
    assert_eq!(state.flags.load(Ordering::SeqCst), 1);

    // Empty sender or action ID fails closed without granting auth.
    assert_eq!(
        interactive
            .authorize("", "org.linuxdoctor.test.allow")
            .await,
        AuthorizationDecision::Denied
    );
    assert_eq!(
        interactive.authorize(":1.42", "").await,
        AuthorizationDecision::Denied
    );
    let _ = bus.journal_path("unused");
}

#[tokio::test]
async fn informational_op_still_requires_capability_token() {
    let tmp = TempDir::new("info-token");
    let (core, _cfg_root, _calls) = setup_live_core(&tmp);

    let check = core.check_operation(&CheckOperationRequest {
        operation_id: "file.backup_config".to_owned(),
        arguments: json!({ "config_id": "hosts" }),
    });
    assert!(check.allowed);
    assert_eq!(check.risk, RepairRisk::Informational);

    let err = core
        .execute_operation(
            ":1.10",
            &ExecuteOperationRequest {
                authorization_token: "missing-token".to_owned(),
                plan_digest: format!("sha256:{}", "e".repeat(64)),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "hosts" }),
                transaction_id: Uuid::new_v4().to_string(),
                step_id: Uuid::new_v4().to_string(),
            },
        )
        .await
        .expect_err("informational op on root agent must require token");
    assert_eq!(err.code, ErrorCode::AuthorizationExpired);
}

async fn authorize_one(core: &AgentCore, sender: &str, digest: &str, op_id: &str) -> String {
    core.authorize_plan(
        sender,
        &AuthorizePlanRequest {
            plan_digest: digest.to_owned(),
            operation_ids: vec![op_id.to_owned()],
        },
    )
    .await
    .expect("authorize single op")
    .authorization_token
}

#[tokio::test]
async fn blocks_cross_user_transaction_journal_poisoning_and_unexecuted_op_verify() {
    let tmp = TempDir::new("tx-poison");
    let (core, _cfg_root, _calls) = setup_live_core(&tmp);
    let digest = format!("sha256:{}", "f".repeat(64));

    let alice_token = authorize_one(&core, ":1.10", &digest, "file.backup_config").await;
    let tx_id = Uuid::new_v4().to_string();
    core.execute_operation(
        ":1.10",
        &ExecuteOperationRequest {
            authorization_token: alice_token,
            plan_digest: digest.clone(),
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "resolved_conf" }),
            transaction_id: tx_id.clone(),
            step_id: Uuid::new_v4().to_string(),
        },
    )
    .await
    .expect("alice backup executes");

    // Alice cannot verify an op she never executed in this transaction.
    let unexec_err = core
        .verify_operation(
            ":1.10",
            &VerifyOperationRequest {
                transaction_id: tx_id.clone(),
                operation_id: "file.restore_config_backup".to_owned(),
                arguments: json!({ "backup_id": Uuid::new_v4() }),
            },
        )
        .await
        .expect_err("verify for unexecuted op in transaction must fail");
    assert_eq!(unexec_err.code, ErrorCode::NotFound);

    // Bob cannot poison Alice's transaction via execute_operation or rollback_operation.
    let bob_exec_token = authorize_one(&core, ":1.20", &digest, "file.backup_config").await;
    let poison_exec = core
        .execute_operation(
            ":1.20",
            &ExecuteOperationRequest {
                authorization_token: bob_exec_token,
                plan_digest: digest.clone(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "hosts" }),
                transaction_id: tx_id.clone(),
                step_id: Uuid::new_v4().to_string(),
            },
        )
        .await
        .expect_err("bob must not poison alice tx via execute");
    assert_eq!(poison_exec.code, ErrorCode::PermissionDenied);

    let bob_rb_token = authorize_one(&core, ":1.20", &digest, "file.restore_config_backup").await;
    let poison_rb = core
        .rollback_operation(
            ":1.20",
            &RollbackOperationRequest {
                authorization_token: bob_rb_token,
                plan_digest: digest,
                transaction_id: tx_id.clone(),
                operation_id: "file.restore_config_backup".to_owned(),
                handle: json!({}),
            },
        )
        .await
        .expect_err("bob must not poison alice tx via rollback");
    assert_eq!(poison_rb.code, ErrorCode::PermissionDenied);

    // No journal entry for tx_id belongs to Bob, and Bob is still denied verify_operation.
    let entries: Vec<_> = core
        .journal_entries()
        .into_iter()
        .filter(|e| e.transaction_id == tx_id)
        .collect();
    assert!(entries.iter().all(|e| e.owner_sender == ":1.10"));
    let verify_err = core
        .verify_operation(
            ":1.20",
            &VerifyOperationRequest {
                transaction_id: tx_id,
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "resolved_conf" }),
            },
        )
        .await
        .expect_err("bob must still be denied verify");
    assert_eq!(verify_err.code, ErrorCode::PermissionDenied);
}

#[tokio::test]
async fn non_rollbackable_ops_omit_rollback_tokens_and_evict_completed_tokens() {
    let tmp = TempDir::new("rb-token-filter");
    let (core, _cfg_root, _calls) = setup_live_core(&tmp);
    let digest = format!("sha256:{}", "1".repeat(64));

    // Non-rollbackable op token must reject rollback_operation without journaling rollback entries.
    let auth = core
        .authorize_plan(
            ":1.10",
            &AuthorizePlanRequest {
                plan_digest: digest.clone(),
                operation_ids: vec!["file.backup_config".to_owned()],
            },
        )
        .await
        .expect("authorize backup");
    let tx_id = Uuid::new_v4().to_string();
    let rb_err = core
        .rollback_operation(
            ":1.10",
            &RollbackOperationRequest {
                authorization_token: auth.authorization_token,
                plan_digest: digest.clone(),
                transaction_id: tx_id.clone(),
                operation_id: "file.backup_config".to_owned(),
                handle: json!({}),
            },
        )
        .await
        .expect_err("non-rollbackable op must not have rollback token");
    assert_eq!(rb_err.code, ErrorCode::PermissionDenied);
    assert!(
        core.journal_entries()
            .into_iter()
            .all(|e| e.transaction_id != tx_id)
    );

    // Executing 65 non-rollbackable plans exceeds MAX_ACTIVE_TOKENS (64), proving immediate eviction.
    for _ in 0..65 {
        let token = core
            .authorize_plan(
                ":1.10",
                &AuthorizePlanRequest {
                    plan_digest: digest.clone(),
                    operation_ids: vec!["file.backup_config".to_owned()],
                },
            )
            .await
            .expect("authorize must not hit MAX_ACTIVE_TOKENS after prior completions");
        core.execute_operation(
            ":1.10",
            &ExecuteOperationRequest {
                authorization_token: token.authorization_token,
                plan_digest: digest.clone(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "hosts" }),
                transaction_id: Uuid::new_v4().to_string(),
                step_id: Uuid::new_v4().to_string(),
            },
        )
        .await
        .expect("backup executes");
    }
}

#[tokio::test]
async fn verify_operation_denies_mixed_owner_journal_entries() {
    let tmp = TempDir::new("mixed-owner");
    let journal_path = tmp.0.join("state/agent-journal.jsonl");
    fs::create_dir_all(journal_path.parent().unwrap()).expect("mkdir state");
    let tx_id = Uuid::new_v4().to_string();
    let entries = [
        serde_json::json!({
            "transaction_id": tx_id,
            "step_id": Uuid::new_v4().to_string(),
            "operation_id": "file.backup_config",
            "state": "succeeded",
            "updated_at_ms": 1_000,
            "owner_sender": ":1.10"
        }),
        serde_json::json!({
            "transaction_id": tx_id,
            "step_id": Uuid::new_v4().to_string(),
            "operation_id": "file.backup_config",
            "state": "succeeded",
            "updated_at_ms": 1_001,
            "owner_sender": ":1.20"
        }),
    ];
    fs::write(&journal_path, format!("{}\n{}\n", entries[0], entries[1]))
        .expect("write mixed journal");

    let (core, _cfg_root, _calls) = setup_live_core(&tmp);
    for sender in [":1.10", ":1.20"] {
        let err = core
            .verify_operation(
                sender,
                &VerifyOperationRequest {
                    transaction_id: tx_id.clone(),
                    operation_id: "file.backup_config".to_owned(),
                    arguments: json!({ "config_id": "resolved_conf" }),
                },
            )
            .await
            .expect_err("mixed-owner transaction must be denied");
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }
}

#[tokio::test]
async fn rejects_non_canonical_uuid_transaction_and_step_ids() {
    let tmp = TempDir::new("non-canonical-uuid");
    let (core, _cfg_root, _calls) = setup_live_core(&tmp);
    let digest = format!("sha256:{}", "a".repeat(64));

    let alice_token = authorize_one(&core, ":1.10", &digest, "file.backup_config").await;
    let tx_uuid = Uuid::new_v4();
    let tx_id = tx_uuid.to_string();
    core.execute_operation(
        ":1.10",
        &ExecuteOperationRequest {
            authorization_token: alice_token,
            plan_digest: digest.clone(),
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "resolved_conf" }),
            transaction_id: tx_id.clone(),
            step_id: Uuid::new_v4().to_string(),
        },
    )
    .await
    .expect("alice backup executes with canonical tx_id");

    let bob_exec_token = authorize_one(&core, ":1.20", &digest, "file.backup_config").await;
    let bob_rb_token = authorize_one(&core, ":1.20", &digest, "file.restore_config_backup").await;

    let non_canonical_forms = [
        ("uppercase", tx_id.to_ascii_uppercase()),
        ("simple", tx_uuid.simple().to_string()),
        ("braced", tx_uuid.braced().to_string()),
        ("urn", tx_uuid.urn().to_string()),
    ];
    for (label, variant) in &non_canonical_forms {
        let exec_err = core
            .execute_operation(
                ":1.20",
                &ExecuteOperationRequest {
                    authorization_token: bob_exec_token.clone(),
                    plan_digest: digest.clone(),
                    operation_id: "file.backup_config".to_owned(),
                    arguments: json!({ "config_id": "hosts" }),
                    transaction_id: variant.clone(),
                    step_id: Uuid::new_v4().to_string(),
                },
            )
            .await
            .expect_err(&format!("{label} tx_id must fail execute_operation"));
        assert_eq!(exec_err.code, ErrorCode::InvalidArgument);

        let verify_err = core
            .verify_operation(
                ":1.20",
                &VerifyOperationRequest {
                    transaction_id: variant.clone(),
                    operation_id: "file.backup_config".to_owned(),
                    arguments: json!({ "config_id": "resolved_conf" }),
                },
            )
            .await
            .expect_err(&format!("{label} tx_id must fail verify_operation"));
        assert_eq!(verify_err.code, ErrorCode::InvalidArgument);

        let rb_err = core
            .rollback_operation(
                ":1.20",
                &RollbackOperationRequest {
                    authorization_token: bob_rb_token.clone(),
                    plan_digest: digest.clone(),
                    transaction_id: variant.clone(),
                    operation_id: "file.restore_config_backup".to_owned(),
                    handle: json!({}),
                },
            )
            .await
            .expect_err(&format!("{label} tx_id must fail rollback_operation"));
        assert_eq!(rb_err.code, ErrorCode::InvalidArgument);
    }

    let step_err = core
        .execute_operation(
            ":1.20",
            &ExecuteOperationRequest {
                authorization_token: bob_exec_token,
                plan_digest: digest,
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "hosts" }),
                transaction_id: Uuid::new_v4().to_string(),
                step_id: Uuid::new_v4().to_string().to_ascii_uppercase(),
            },
        )
        .await
        .expect_err("non-canonical step_id must fail execute_operation");
    assert_eq!(step_err.code, ErrorCode::InvalidArgument);

    let entries = core.journal_entries();
    assert!(
        entries
            .iter()
            .filter(|e| e.transaction_id == tx_id)
            .all(|e| e.owner_sender == ":1.10")
    );
    for (_, variant) in &non_canonical_forms {
        assert!(!entries.iter().any(|e| e.transaction_id == *variant));
    }
}
