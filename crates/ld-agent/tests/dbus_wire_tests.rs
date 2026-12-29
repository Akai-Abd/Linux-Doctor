//! Live private `dbus-daemon` wire, isolation, timeout, and signal tests for `ld-agent` and `ld-agent-client`.

use async_trait::async_trait;
use ld_agent::{
    AgentCore, AgentDbusInterface, AuthorizationDecision, Authorizer, DenyAllAuthorizer,
    OperationSpec,
};
use ld_agent_client::{AgentClient, DbusAgentClient};
use ld_agent_protocol::{
    AuthorizePlanRequest, BUS_NAME, CheckOperationRequest, ExecuteOperationRequest, INTERFACE_NAME,
    OBJECT_PATH, PROTOCOL_VERSION, RollbackOperationRequest,
};
use ld_domain::{ErrorCode, RepairRisk};
use serde_json::json;
use std::fs;
use std::future::poll_fn;
use std::io::{BufRead, BufReader};
use std::os::unix::fs::DirBuilderExt;
use std::path::PathBuf;
use std::pin::Pin;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::sync::{Notify, Semaphore};
use zbus::export::futures_core::Stream;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// Isolated private `dbus-daemon` bound to a temporary Unix socket.
/// Always terminates and waits on the child process and removes its temp dir on drop.
struct PrivateBus {
    dir: PathBuf,
    address: String,
    child: Child,
}

impl PrivateBus {
    fn start(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-agent-wire-{label}-{}-{seq}",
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

async fn next_message(stream: &mut zbus::MessageStream) -> zbus::Result<zbus::Message> {
    poll_fn(|cx| Pin::new(&mut *stream).poll_next(cx))
        .await
        .expect("message stream unexpectedly ended")
}

fn test_op_spec() -> OperationSpec {
    OperationSpec {
        id: "systemd.user_service.restart".to_owned(),
        polkit_action_id: "org.linuxdoctor.agent.service-control".to_owned(),
        risk: RepairRisk::Low,
        requires_backup: false,
    }
}

async fn assert_all_ten_methods_and_isolation(
    client_a: &DbusAgentClient,
    client_b: &DbusAgentClient,
    unique_a: &str,
) {
    let plan_digest = format!("sha256:{}", "a".repeat(64));

    // 1. GetAgentInfo
    let info = client_a.get_agent_info().await.expect("get_agent_info");
    assert_eq!(info.protocol_version, PROTOCOL_VERSION);
    assert_eq!(info.capabilities, vec!["systemd.user_service.restart"]);

    // 2. GetSystemSnapshot
    let snapshot = client_a
        .get_system_snapshot(vec!["systemd".to_owned()])
        .await
        .expect("get_system_snapshot");
    assert_eq!(snapshot["operations_registered"], json!(1));
    assert_eq!(snapshot["mode"], json!("allowlisted_ops"));

    // 3. CheckOperation
    let allowed = client_a
        .check_operation(CheckOperationRequest {
            operation_id: "systemd.user_service.restart".to_owned(),
            arguments: json!({}),
        })
        .await
        .expect("check allowed op");
    assert!(allowed.allowed);
    assert_eq!(allowed.risk, RepairRisk::Low);
    assert!(!allowed.requires_backup);

    let rejected = client_a
        .check_operation(CheckOperationRequest {
            operation_id: "shell.run".to_owned(),
            arguments: json!({ "cmd": "id" }),
        })
        .await
        .expect("check rejected op");
    assert!(!rejected.allowed);

    // 4. AuthorizePlan (denied by DenyAllAuthorizer; creates audit event keyed to client A)
    let auth_err = client_a
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: plan_digest.clone(),
            operation_ids: vec!["systemd.user_service.restart".to_owned()],
        })
        .await
        .expect_err("authorize_plan should be denied");
    assert_eq!(auth_err.code, ErrorCode::PermissionDenied);
    assert!(!auth_err.retryable);

    assert_lifecycle_and_isolation(client_a, client_b, unique_a, &plan_digest).await;
}

async fn assert_lifecycle_and_isolation(
    client_a: &DbusAgentClient,
    client_b: &DbusAgentClient,
    unique_a: &str,
    plan_digest: &str,
) {
    // 5. ExecuteOperation
    let exec_err = client_a
        .execute_operation(ExecuteOperationRequest {
            authorization_token: "missing-token".to_owned(),
            plan_digest: plan_digest.to_owned(),
            operation_id: "systemd.user_service.restart".to_owned(),
            arguments: json!({}),
            transaction_id: "tx-wire-1".to_owned(),
            step_id: "step-1".to_owned(),
        })
        .await
        .expect_err("execute_operation without token must fail");
    assert_eq!(exec_err.code, ErrorCode::AuthorizationExpired);
    assert!(!exec_err.retryable);

    // 6. VerifyOperation
    let verify_err = client_a
        .verify_operation(
            "tx-wire-1".to_owned(),
            "systemd.user_service.restart".to_owned(),
            json!({}),
        )
        .await
        .expect_err("verify_operation should return not found");
    assert_eq!(verify_err.code, ErrorCode::NotFound);
    assert!(!verify_err.retryable);

    // 7. RollbackOperation
    let rollback_err = client_a
        .rollback_operation(RollbackOperationRequest {
            authorization_token: "missing-token".to_owned(),
            plan_digest: plan_digest.to_owned(),
            transaction_id: "tx-wire-1".to_owned(),
            operation_id: "systemd.user_service.restart".to_owned(),
            handle: json!({}),
        })
        .await
        .expect_err("rollback_operation without token must fail");
    assert_eq!(rollback_err.code, ErrorCode::AuthorizationExpired);
    assert!(!rollback_err.retryable);

    // 8. GetOperationStatus
    let status = client_a
        .get_operation_status("tx-wire-1".to_owned())
        .await
        .expect("get_operation_status");
    assert_eq!(status["transaction_id"], json!("tx-wire-1"));
    assert_eq!(status["entries"], json!([]));

    // 9. CancelTransaction
    let cancelled = client_a
        .cancel_transaction("tx-wire-1".to_owned())
        .await
        .expect("cancel_transaction");
    assert!(!cancelled);

    // 10. GetAuditEvents — cross-sender isolation over the real bus daemon
    let page_a = client_a
        .get_audit_events(0, 10)
        .await
        .expect("client A audit page");
    assert!(!page_a.items.is_empty());
    assert!(page_a.items.iter().all(|ev| ev.actor == unique_a));
    assert!(
        page_a
            .items
            .iter()
            .any(|ev| ev.event_type == "authorization.denied"
                && ev.operation_id.as_deref() == Some("systemd.user_service.restart"))
    );

    let page_b = client_b
        .get_audit_events(0, 10)
        .await
        .expect("client B audit page");
    assert!(page_b.items.is_empty());
    assert!(page_b.next_cursor.is_none());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_ten_methods_and_cross_sender_isolation_over_private_bus() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let bus = PrivateBus::start("methods");
        let core = AgentCore::with_operations(
            bus.journal_path("agent-journal.jsonl"),
            Arc::new(DenyAllAuthorizer),
            vec![test_op_spec()],
        )
        .expect("build agent core");

        let _server_conn = zbus::connection::Builder::address(bus.address())
            .name(BUS_NAME)
            .serve_at(OBJECT_PATH, core.into_dbus_interface())
            .build()
            .await
            .expect("start server connection");

        let conn_a = zbus::connection::Builder::address(bus.address())
            .build()
            .await
            .expect("connect client A");
        let conn_b = zbus::connection::Builder::address(bus.address())
            .build()
            .await
            .expect("connect client B");

        let unique_a = conn_a
            .unique_name()
            .expect("client A unique name")
            .as_str()
            .to_owned();
        let unique_b = conn_b
            .unique_name()
            .expect("client B unique name")
            .as_str()
            .to_owned();
        assert!(unique_a.starts_with(':'));
        assert!(unique_b.starts_with(':'));
        assert_ne!(unique_a, unique_b);

        let client_a = DbusAgentClient::with_timeout(conn_a, Duration::from_secs(5));
        let client_b = DbusAgentClient::with_timeout(conn_b, Duration::from_secs(5));
        assert_all_ten_methods_and_isolation(&client_a, &client_b, &unique_a).await;
    })
    .await
    .expect("test timed out");
}

struct SlowAgent;

#[zbus::interface(name = "org.linuxdoctor.Agent1")]
impl SlowAgent {
    #[allow(clippy::unused_async)]
    async fn get_agent_info(&self, raw_request: String) -> String {
        let _ = raw_request;
        tokio::time::sleep(Duration::from_millis(400)).await;
        "{}".to_owned()
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_timeout_returns_operation_timeout_on_slow_handler() {
    tokio::time::timeout(Duration::from_secs(5), async {
        let bus = PrivateBus::start("timeout");
        let _server_conn = zbus::connection::Builder::address(bus.address())
            .name(BUS_NAME)
            .serve_at(OBJECT_PATH, SlowAgent)
            .build()
            .await
            .expect("start slow server");

        let client_conn = zbus::connection::Builder::address(bus.address())
            .build()
            .await
            .expect("connect timeout client");
        let client = DbusAgentClient::with_timeout(client_conn, Duration::from_millis(80));

        let err = client
            .get_agent_info()
            .await
            .expect_err("slow call must time out");
        assert_eq!(err.code, ErrorCode::OperationTimeout);
        assert!(!err.retryable);
    })
    .await
    .expect("test timed out");
}

async fn assert_all_three_signals_received(
    stream: &mut zbus::MessageStream,
    expected_sender: &str,
) {
    let mut received_progress = false;
    let mut received_completed = false;
    let mut received_state = false;

    tokio::time::timeout(Duration::from_secs(5), async {
        while !(received_progress && received_completed && received_state) {
            let msg = next_message(stream).await.expect("receive signal");
            assert_eq!(
                msg.header().sender().map(zbus::names::UniqueName::as_str),
                Some(expected_sender)
            );
            let member = msg
                .header()
                .member()
                .expect("signal member")
                .as_str()
                .to_owned();
            match member.as_str() {
                "OperationProgress" => {
                    let body: (String, String, String, u32) =
                        msg.body().deserialize().expect("decode progress body");
                    assert_eq!(
                        body,
                        (
                            "tx-sig-1".to_owned(),
                            "step-2".to_owned(),
                            "verifying".to_owned(),
                            75_u32,
                        )
                    );
                    received_progress = true;
                }
                "OperationCompleted" => {
                    let body: (String, String) =
                        msg.body().deserialize().expect("decode completed body");
                    assert_eq!(body, ("tx-sig-1".to_owned(), r#"{"ok":true}"#.to_owned()));
                    received_completed = true;
                }
                "AgentStateChanged" => {
                    let body: String = msg.body().deserialize().expect("decode state body");
                    assert_eq!(body, "ready");
                    received_state = true;
                }
                other => panic!("unexpected signal member: {other}"),
            }
        }
    })
    .await
    .expect("timed out waiting for signals");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_three_signals_delivered_over_private_bus() {
    tokio::time::timeout(Duration::from_secs(10), async {
        let bus = PrivateBus::start("signals");
        let core = AgentCore::new(
            bus.journal_path("signal-journal.jsonl"),
            Arc::new(DenyAllAuthorizer),
        )
        .expect("build agent core");

        let server_conn = zbus::connection::Builder::address(bus.address())
            .name(BUS_NAME)
            .serve_at(OBJECT_PATH, core.into_dbus_interface())
            .build()
            .await
            .expect("start signal server");

        let client_conn = zbus::connection::Builder::address(bus.address())
            .build()
            .await
            .expect("connect signal client");

        // Confirm the generated D-Bus interface advertises all 3 canonical signals.
        let introspect_reply = client_conn
            .call_method(
                Some(BUS_NAME),
                OBJECT_PATH,
                Some("org.freedesktop.DBus.Introspectable"),
                "Introspect",
                &(),
            )
            .await
            .expect("introspect agent interface");
        let xml: String = introspect_reply
            .body()
            .deserialize()
            .expect("deserialize introspection xml");
        for signal_name in [
            "OperationProgress",
            "OperationCompleted",
            "AgentStateChanged",
        ] {
            assert!(
                xml.contains(&format!(r#"<signal name="{signal_name}">"#)),
                "missing signal {signal_name} in introspection XML:\n{xml}"
            );
        }

        // Subscribe BEFORE emitting signals.
        let rule = zbus::MatchRule::builder()
            .msg_type(zbus::message::Type::Signal)
            .interface(INTERFACE_NAME)
            .path(OBJECT_PATH)
            .build()
            .expect("build signal match rule");
        let mut stream = zbus::MessageStream::for_match_rule(rule, &client_conn, None)
            .await
            .expect("subscribe to signals");

        let iface_ref = server_conn
            .object_server()
            .interface::<_, AgentDbusInterface>(OBJECT_PATH)
            .await
            .expect("resolve served interface");
        let emitter = iface_ref.signal_emitter();

        emitter
            .emit(
                INTERFACE_NAME,
                "OperationProgress",
                &("tx-sig-1", "step-2", "verifying", 75_u32),
            )
            .await
            .expect("emit OperationProgress");
        emitter
            .emit(
                INTERFACE_NAME,
                "OperationCompleted",
                &("tx-sig-1", r#"{"ok":true}"#),
            )
            .await
            .expect("emit OperationCompleted");
        emitter
            .emit(INTERFACE_NAME, "AgentStateChanged", &("ready",))
            .await
            .expect("emit AgentStateChanged");

        let server_unique = server_conn
            .unique_name()
            .expect("server unique name")
            .as_str()
            .to_owned();
        assert_all_three_signals_received(&mut stream, &server_unique).await;
    })
    .await
    .expect("test timed out");
}

struct BlockingAuthorizer {
    entered: Arc<Notify>,
    release: Arc<Semaphore>,
    in_flight: Arc<AtomicU64>,
}

#[async_trait]
impl Authorizer for BlockingAuthorizer {
    async fn authorize(&self, _bus_sender: &str, _action_id: &str) -> AuthorizationDecision {
        self.in_flight.fetch_add(1, Ordering::SeqCst);
        self.entered.notify_waiters();
        let _permit = self.release.acquire().await.expect("release semaphore");
        self.in_flight.fetch_sub(1, Ordering::SeqCst);
        AuthorizationDecision::Authorized
    }
}

async fn connect_client(address: &str) -> DbusAgentClient {
    let conn = zbus::connection::Builder::address(address)
        .build()
        .await
        .expect("connect client");
    DbusAgentClient::with_timeout(conn, Duration::from_secs(5))
}

async fn assert_general_lane_unblocked(client: &DbusAgentClient, plan_digest: &str) {
    assert_eq!(
        client
            .get_agent_info()
            .await
            .expect("get_agent_info")
            .protocol_version,
        PROTOCOL_VERSION
    );
    let rollback_err = client
        .rollback_operation(RollbackOperationRequest {
            authorization_token: "missing-token".to_owned(),
            plan_digest: plan_digest.to_owned(),
            transaction_id: "tx-wire-auth-limit".to_owned(),
            operation_id: "systemd.user_service.restart".to_owned(),
            handle: json!({}),
        })
        .await
        .expect_err("missing token should fail cleanly, not RateLimited");
    assert_eq!(rollback_err.code, ErrorCode::AuthorizationExpired);
}

async fn spawn_blocked_auth(
    client: &Arc<DbusAgentClient>,
    plan_digest: &str,
    entered: &Notify,
) -> tokio::task::JoinHandle<Result<ld_agent_protocol::AuthorizePlanResponse, ld_domain::AppError>>
{
    let entered_next = entered.notified();
    tokio::pin!(entered_next);
    entered_next.as_mut().enable();
    let client = Arc::clone(client);
    let req = AuthorizePlanRequest {
        plan_digest: plan_digest.to_owned(),
        operation_ids: vec!["systemd.user_service.restart".to_owned()],
    };
    let handle = tokio::spawn(async move { client.authorize_plan(req).await });
    entered_next.await;
    handle
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authorize_plan_cannot_starve_get_agent_info_or_spam_same_sender() {
    tokio::time::timeout(Duration::from_secs(15), async {
        let bus = PrivateBus::start("auth_limits");
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Semaphore::new(0));
        let in_flight = Arc::new(AtomicU64::new(0));
        let authorizer = Arc::new(BlockingAuthorizer {
            entered: Arc::clone(&entered),
            release: Arc::clone(&release),
            in_flight: Arc::clone(&in_flight),
        });

        let core = AgentCore::with_operations(
            bus.journal_path("auth-limits-journal.jsonl"),
            authorizer,
            vec![test_op_spec()],
        )
        .expect("build agent core");

        let _server_conn = zbus::connection::Builder::address(bus.address())
            .name(BUS_NAME)
            .serve_at(OBJECT_PATH, core.into_dbus_interface())
            .build()
            .await
            .expect("start server connection");

        let mut clients = Vec::with_capacity(5);
        for _ in 0..5 {
            clients.push(Arc::new(connect_client(bus.address()).await));
        }
        let plan_digest = format!("sha256:{}", "c".repeat(64));
        let auth_req = || AuthorizePlanRequest {
            plan_digest: plan_digest.clone(),
            operation_ids: vec!["systemd.user_service.restart".to_owned()],
        };

        // 1. Client A holds 1 AuthorizePlan; duplicate from A is rate-limited immediately.
        let mut tasks = vec![spawn_blocked_auth(&clients[0], &plan_digest, &entered).await];
        assert_eq!(in_flight.load(Ordering::SeqCst), 1);
        let dup_err = clients[0]
            .authorize_plan(auth_req())
            .await
            .expect_err("second concurrent AuthorizePlan from same sender must fail");
        assert_eq!(dup_err.code, ErrorCode::RateLimited);

        // 2. GetAgentInfo from client A and client B succeed immediately.
        for client in &clients[..2] {
            assert_eq!(
                client
                    .get_agent_info()
                    .await
                    .expect("get_agent_info")
                    .protocol_version,
                PROTOCOL_VERSION
            );
        }

        // 3. Fill remaining 3 auth slots; 5th sender is rate-limited, general lane unblocked.
        for client in &clients[1..4] {
            tasks.push(spawn_blocked_auth(client, &plan_digest, &entered).await);
        }
        assert_eq!(in_flight.load(Ordering::SeqCst), 4);
        let fifth_err = clients[4]
            .authorize_plan(auth_req())
            .await
            .expect_err("5th concurrent AuthorizePlan must hit auth pool cap");
        assert_eq!(fifth_err.code, ErrorCode::RateLimited);
        assert_general_lane_unblocked(&clients[4], &plan_digest).await;

        // 4. Release all blocked calls and confirm client A can authorize again after drop.
        release.add_permits(4);
        for task in tasks {
            task.await
                .expect("join client task")
                .expect("authorize_plan");
        }
        assert_eq!(in_flight.load(Ordering::SeqCst), 0);

        let retry_task = spawn_blocked_auth(&clients[0], &plan_digest, &entered).await;
        release.add_permits(1);
        retry_task
            .await
            .expect("join client A retry")
            .expect("client A retry authorize_plan");
    })
    .await
    .expect("test timed out");
}
