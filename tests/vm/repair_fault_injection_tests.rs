//! Integration and fault-injection tests for Task 7 (TDD §8.2–§8.7, §12.2).

use async_trait::async_trait;
use ld_agent_client::AgentClient;
use ld_agent_protocol::{
    AgentInfoResponse, AuditPage, AuthorizePlanRequest, AuthorizePlanResponse,
    CheckOperationRequest, CheckOperationResponse, ExecuteOperationRequest,
    ExecuteOperationResponse, PROTOCOL_VERSION, RollbackOperationRequest, is_valid_plan_digest,
};
use ld_backup::BackupStore;
use ld_domain::{
    AppError, ErrorCode, InitSystem, RepairRisk, RepairStepState, RepairTransactionId,
    RepairTransactionState, ReviewStatus, UnixMillis,
};
use ld_operation_registry::{
    CommandOutput, HostExecutor, OperationRegistry, PROHIBITED_OPERATIONS,
};
use ld_playbooks::{
    BackupRequirement, DenyAllSignatureVerifier, DeprecationInfo, PlatformTarget, Playbook,
    PlaybookPlatforms, PlaybookSignature, PlaybookStep, SignatureVerifier, StepPrecondition,
    StepRollback, StepVerification, TrustStore, TrustedKey,
    test_support::{TEST_ALGORITHM, TestOnlyMockSignatureVerifier},
    validate_playbook,
};
use ld_repair::{
    FaultAction, FaultInjector, FaultPoint, REQUIRED_HIGH_RISK_PHRASE, RepairApprovalInput,
    RepairEngine, RiskPolicy,
};
use ld_storage::{RepairRepository, SqliteStorage};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::PathBuf;
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicUsize, Ordering},
};
use std::time::Duration;
use uuid::Uuid;

const NOW_MS: i64 = 1_800_000_000_000;
const EXPIRES_MS: i64 = 1_900_000_000_000;
const CANARY_TOKEN: &str = "CANARY_TOK_9f8e7d6c5b4a3210";
const CANARY_PASSWORD: &str = "SuperSecretPw_7711";
const CANARY_HOME: &str = "/home/alice_canary/.config/secret";
const CANARY_STDERR: &str = "password=SuperSecretPw_7711 at /home/alice_canary/.config/secret";

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let path = std::env::temp_dir().join(format!("ld-task7-{label}-{}", Uuid::new_v4()));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

struct RecordingExecutor {
    calls: Mutex<Vec<(&'static str, Vec<String>)>>,
}

impl RecordingExecutor {
    fn new() -> Self {
        Self {
            calls: Mutex::new(Vec::new()),
        }
    }
}

#[async_trait]
impl HostExecutor for RecordingExecutor {
    async fn run(
        &self,
        program: &'static str,
        args: &[String],
        _timeout: Duration,
    ) -> Result<CommandOutput, AppError> {
        self.calls
            .lock()
            .expect("lock calls")
            .push((program, args.to_vec()));
        Ok(CommandOutput {
            exit_code: 0,
            stdout: "active\n".to_owned(),
            stderr: String::new(),
        })
    }
}

struct MockAgentClient {
    authorize_calls: AtomicUsize,
    execute_calls: AtomicUsize,
    verify_calls: AtomicUsize,
    rollback_calls: AtomicUsize,
    check_calls: AtomicUsize,
    verify_result: bool,
    token_expires_ms: i64,
    emit_canaries: bool,
    active_token: String,
    authorized_digest: Mutex<Option<String>>,
}

impl MockAgentClient {
    fn new() -> Self {
        Self {
            authorize_calls: AtomicUsize::new(0),
            execute_calls: AtomicUsize::new(0),
            verify_calls: AtomicUsize::new(0),
            rollback_calls: AtomicUsize::new(0),
            check_calls: AtomicUsize::new(0),
            verify_result: true,
            token_expires_ms: NOW_MS + 60_000,
            emit_canaries: false,
            active_token: CANARY_TOKEN.to_owned(),
            authorized_digest: Mutex::new(None),
        }
    }

    fn with_canaries(mut self) -> Self {
        self.emit_canaries = true;
        self
    }

    fn with_verify_result(mut self, ok: bool) -> Self {
        self.verify_result = ok;
        self
    }

    fn with_expired_token(mut self) -> Self {
        self.token_expires_ms = NOW_MS - 1;
        self
    }
}

#[async_trait]
impl AgentClient for MockAgentClient {
    async fn get_agent_info(&self) -> Result<AgentInfoResponse, AppError> {
        Ok(AgentInfoResponse {
            protocol_version: PROTOCOL_VERSION,
            agent_version: "0.1.0-test".to_owned(),
            capabilities: Vec::new(),
        })
    }

    async fn get_system_snapshot(&self, _categories: Vec<String>) -> Result<Value, AppError> {
        Ok(json!({}))
    }

    async fn check_operation(
        &self,
        _req: CheckOperationRequest,
    ) -> Result<CheckOperationResponse, AppError> {
        self.check_calls.fetch_add(1, Ordering::SeqCst);
        Ok(CheckOperationResponse {
            allowed: true,
            risk: RepairRisk::Low,
            reasons: Vec::new(),
            requires_backup: false,
        })
    }

    async fn authorize_plan(
        &self,
        req: AuthorizePlanRequest,
    ) -> Result<AuthorizePlanResponse, AppError> {
        self.authorize_calls.fetch_add(1, Ordering::SeqCst);
        *self.authorized_digest.lock().expect("lock digest") = Some(req.plan_digest);
        Ok(AuthorizePlanResponse {
            authorization_token: self.active_token.clone(),
            expires_at_ms: self.token_expires_ms,
        })
    }

    async fn execute_operation(
        &self,
        req: ExecuteOperationRequest,
    ) -> Result<ExecuteOperationResponse, AppError> {
        self.execute_calls.fetch_add(1, Ordering::SeqCst);
        if req.operation_id != "systemd.user_service.inspect"
            && req.operation_id != "file.backup_config"
        {
            assert_eq!(req.authorization_token, self.active_token);
        }
        let summary = if self.emit_canaries {
            format!(
                "Executed with token={} stderr={}",
                self.active_token, CANARY_STDERR
            )
        } else {
            format!("Executed {}", req.operation_id)
        };
        let rollback_handle = if self.emit_canaries {
            Some(json!({
                "service_name": "pipewire",
                "previous_state": "active",
                "authorization_token": self.active_token,
                "password": CANARY_PASSWORD,
                "home_path": CANARY_HOME,
                "raw_stderr": CANARY_STDERR
            }))
        } else {
            Some(json!({
                "service_name": "pipewire",
                "previous_state": "active"
            }))
        };
        Ok(ExecuteOperationResponse {
            summary,
            changed_resources: vec!["user-service:pipewire".to_owned()],
            rollback_handle,
        })
    }

    async fn verify_operation(
        &self,
        _transaction_id: String,
        _operation_id: String,
        _arguments: Value,
    ) -> Result<bool, AppError> {
        self.verify_calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.verify_result)
    }

    async fn rollback_operation(&self, _req: RollbackOperationRequest) -> Result<(), AppError> {
        self.rollback_calls.fetch_add(1, Ordering::SeqCst);
        Ok(())
    }

    async fn get_operation_status(&self, _transaction_id: String) -> Result<Value, AppError> {
        Ok(json!({}))
    }

    async fn cancel_transaction(&self, _transaction_id: String) -> Result<bool, AppError> {
        Ok(false)
    }

    async fn get_audit_events(&self, _cursor: u64, _limit: u32) -> Result<AuditPage, AppError> {
        Ok(AuditPage {
            items: Vec::new(),
            next_cursor: None,
        })
    }
}

struct SingleFaultInjector {
    point: FaultPoint,
    action: FaultAction,
    fired: AtomicBool,
}

impl SingleFaultInjector {
    fn new(point: FaultPoint, action: FaultAction) -> Self {
        Self {
            point,
            action,
            fired: AtomicBool::new(false),
        }
    }
}

impl FaultInjector for SingleFaultInjector {
    fn check(&self, point: FaultPoint, _step_index: usize) -> FaultAction {
        if point == self.point && !self.fired.swap(true, Ordering::SeqCst) {
            self.action
        } else {
            FaultAction::Continue
        }
    }
}

fn default_platform() -> PlatformTarget {
    PlatformTarget {
        distro_id: "fedora".to_owned(),
        architecture: "x86_64".to_owned(),
        init_system: InitSystem::Systemd,
        kernel_version: Some("6.12.0".to_owned()),
    }
}

fn test_trust_store() -> TrustStore {
    TrustStore::new(vec![TrustedKey {
        key_id: "test-key-1".to_owned(),
        algorithm: TEST_ALGORITHM.to_owned(),
        public_key_hex: "00112233445566778899aabbccddeeff".to_owned(),
        revoked: false,
        expires_at: UnixMillis(EXPIRES_MS),
    }])
    .expect("valid test trust store")
}

fn sign_playbook(mut pb: Playbook, store: &TrustStore) -> Playbook {
    pb.signature = Some(TestOnlyMockSignatureVerifier::sign_for_test(
        &pb,
        "test-key-1",
        store,
        UnixMillis(NOW_MS),
    ));
    pb
}

fn restart_playbook(risk: RepairRisk, with_backup: bool) -> Playbook {
    Playbook {
        id: "audio.restart_pipewire_test".to_owned(),
        version: "1.0.0".to_owned(),
        title: "Restart PipeWire".to_owned(),
        description: "Test playbook restarting PipeWire with verify and rollback.".to_owned(),
        platforms: PlaybookPlatforms {
            distro_ids: vec!["fedora".to_owned()],
            architectures: vec!["x86_64".to_owned()],
            init_systems: vec![InitSystem::Systemd],
            min_kernel: None,
            max_kernel: None,
        },
        risk,
        requires_reboot: false,
        review_status: ReviewStatus::Verified,
        deprecation: None,
        evidence_requirements: Vec::new(),
        operations: vec![PlaybookStep {
            id: "restart_service".to_owned(),
            operation_id: "systemd.user_service.restart".to_owned(),
            arguments: json!({ "service_name": "pipewire" }),
            timeout_seconds: 30,
            preconditions: vec![StepPrecondition::Capability {
                capability: "systemd_user_session".to_owned(),
            }],
            backup: if with_backup {
                BackupRequirement::Required {
                    config_id: "resolved_conf".to_owned(),
                }
            } else {
                BackupRequirement::None
            },
            verify: Some(StepVerification {
                operation_id: "systemd.user_service.inspect".to_owned(),
                arguments: json!({ "service_name": "pipewire" }),
                expected_ok: true,
            }),
            rollback: Some(StepRollback {
                operation_id: "systemd.user_service.restart".to_owned(),
                arguments: json!({ "service_name": "pipewire" }),
            }),
        }],
        signature: None,
    }
}

fn setup_env(
    label: &str,
    agent: Arc<MockAgentClient>,
    injector: Arc<dyn FaultInjector>,
) -> (
    TempDir,
    Arc<SqliteStorage>,
    Arc<BackupStore>,
    RepairEngine,
    TrustStore,
    PathBuf,
) {
    let dir = TempDir::new(label);
    let backup_root = dir.path.join("backups");
    let config_root = dir.path.join("rootfs");
    fs::create_dir_all(config_root.join("etc/systemd")).expect("create etc/systemd");
    fs::write(config_root.join("etc/systemd/resolved.conf"), "[Resolve]\n").expect("write config");

    let storage = Arc::new(SqliteStorage::open_in_memory().expect("open memory db"));
    let backup_store = Arc::new(BackupStore::open_or_create(&backup_root).expect("open backup"));
    let executor = Arc::new(RecordingExecutor::new());
    let registry = Arc::new(OperationRegistry::with_default_operations(executor));
    let trust_store = test_trust_store();
    let verifier: Arc<dyn SignatureVerifier> = Arc::new(TestOnlyMockSignatureVerifier);
    let engine = RepairEngine::new(
        registry,
        backup_store.clone(),
        storage.clone(),
        agent,
        verifier,
        trust_store.clone(),
        injector,
        RiskPolicy::default(),
    )
    .with_config_root(config_root.clone());
    (dir, storage, backup_store, engine, trust_store, config_root)
}

fn approval_for(pb: &Playbook, risk: RepairRisk) -> RepairApprovalInput {
    RepairApprovalInput {
        approved_step_ids: pb.operations.iter().map(|s| s.id.clone()).collect(),
        typed_confirmation: (risk == RepairRisk::High)
            .then(|| REQUIRED_HIGH_RISK_PHRASE.to_owned()),
        impact_disclosed: matches!(risk, RepairRisk::Medium | RepairRisk::High),
        recovery_guidance: (risk == RepairRisk::High)
            .then(|| "Boot fallback kernel and restore backup from recovery console.".to_owned()),
        is_fix_all: false,
        actor: "local-user".to_owned(),
    }
}

#[tokio::test]
async fn fault_1_before_preflight_blocks_mutation() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(SingleFaultInjector::new(
        FaultPoint::BeforePreflight,
        FaultAction::InjectError(ErrorCode::PreconditionFailed),
    ));
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env("f1", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, false), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("settled failed outcome");

    assert_eq!(outcome.state, RepairTransactionState::Failed);
    assert_eq!(agent.check_calls.load(Ordering::SeqCst), 0);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 0);
    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[0].state, RepairStepState::Failed);
    assert!(storage.verify_audit_chain().expect("verify audit chain"));
}

#[tokio::test]
async fn fault_2_after_preflight_before_authorization_blocks_mutation() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(SingleFaultInjector::new(
        FaultPoint::AfterPreflightBeforeAuthorization,
        FaultAction::InjectError(ErrorCode::AuthorizationRequired),
    ));
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env("f2", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, false), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("settled failed outcome");

    assert_eq!(outcome.state, RepairTransactionState::Failed);
    assert!(agent.check_calls.load(Ordering::SeqCst) >= 1);
    assert_eq!(agent.authorize_calls.load(Ordering::SeqCst), 0);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 0);
    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[0].state, RepairStepState::Failed);
}

#[tokio::test]
async fn fault_3_after_authorization_before_backup_blocks_mutation() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(SingleFaultInjector::new(
        FaultPoint::AfterAuthorizationBeforeBackup,
        FaultAction::InjectError(ErrorCode::BackupFailed),
    ));
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env("f3", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, true), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("settled failed outcome");

    assert_eq!(outcome.state, RepairTransactionState::Failed);
    assert_eq!(agent.authorize_calls.load(Ordering::SeqCst), 1);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 0);
    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[0].state, RepairStepState::Failed);
}

#[tokio::test]
async fn fault_4_during_backup_blocks_mutation() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(SingleFaultInjector::new(
        FaultPoint::DuringBackup,
        FaultAction::InjectError(ErrorCode::BackupFailed),
    ));
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env("f4", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, true), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("settled failed outcome");

    assert_eq!(outcome.state, RepairTransactionState::Failed);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 0);
    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[0].state, RepairStepState::Failed);
}

#[tokio::test]
async fn fault_5_immediately_before_mutation_blocks_mutation() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(SingleFaultInjector::new(
        FaultPoint::ImmediatelyBeforeMutation,
        FaultAction::InjectError(ErrorCode::OperationFailed),
    ));
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env("f5", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, true), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("settled failed outcome");

    assert_eq!(outcome.state, RepairTransactionState::Failed);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 0);
    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[0].state, RepairStepState::Failed);
}

#[tokio::test]
async fn fault_6_immediately_after_mutation_rolls_back_without_replay() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(SingleFaultInjector::new(
        FaultPoint::ImmediatelyAfterMutation,
        FaultAction::InjectError(ErrorCode::OperationFailed),
    ));
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env("f6", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, false), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("rolled back outcome");

    assert_eq!(outcome.state, RepairTransactionState::RolledBack);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 1);
    assert_eq!(agent.rollback_calls.load(Ordering::SeqCst), 1);
    let rollbacks = storage
        .list_rollbacks(outcome.transaction_id)
        .await
        .expect("list rollbacks");
    assert_eq!(rollbacks.len(), 1);
}

#[tokio::test]
async fn fault_7_during_verification_rolls_back_and_does_not_claim_verified() {
    let agent = Arc::new(MockAgentClient::new().with_verify_result(true));
    let injector = Arc::new(SingleFaultInjector::new(
        FaultPoint::DuringVerification,
        FaultAction::InjectError(ErrorCode::VerificationFailed),
    ));
    let (_dir, _storage, _bs, engine, store, _cfg) = setup_env("f7", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, false), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("rolled back outcome");

    assert_eq!(outcome.state, RepairTransactionState::RolledBack);
    assert_eq!(outcome.result_label, "Repair failed / rolled back");
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 1);
    assert_eq!(agent.rollback_calls.load(Ordering::SeqCst), 1);
}

#[tokio::test]
async fn fault_8_during_rollback_enters_rollback_failed_with_guidance() {
    let agent = Arc::new(MockAgentClient::new().with_verify_result(false));
    let injector = Arc::new(SingleFaultInjector::new(
        FaultPoint::DuringRollback,
        FaultAction::InjectError(ErrorCode::RollbackFailed),
    ));
    let (_dir, _storage, _bs, engine, store, _cfg) = setup_env("f8", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, false), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("rollback failed outcome");

    assert_eq!(outcome.state, RepairTransactionState::RollbackFailed);
    assert_ne!(outcome.result_label, "Repaired and verified");
    assert!(outcome.recovery_guidance.is_some());
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 1);
    assert_eq!(agent.rollback_calls.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn fault_9_during_agent_restart_enters_needs_recovery_and_never_replays() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(SingleFaultInjector::new(
        FaultPoint::DuringAgentRestart,
        FaultAction::SimulateCrash,
    ));
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env("f9", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, false), &store);
    let err = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect_err("simulated restart must fail without finalizing");
    assert_eq!(err.code, ErrorCode::AgentUnavailable);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 1);

    let in_flight = storage
        .list_transactions_in_state(RepairTransactionState::Executing)
        .await
        .expect("list executing");
    assert_eq!(in_flight.len(), 1);
    let crashed_tx_id = in_flight[0].id;

    let recovered = engine
        .recover_in_flight_transactions(UnixMillis(NOW_MS + 5_000))
        .await
        .expect("recover in-flight");
    assert_eq!(recovered, vec![crashed_tx_id]);
    assert_eq!(
        agent.execute_calls.load(Ordering::SeqCst),
        1,
        "agent restart recovery must NEVER replay a mutation"
    );

    let after = storage
        .get_transaction(crashed_tx_id)
        .await
        .expect("get recovered tx")
        .expect("tx exists");
    assert_eq!(after.state, RepairTransactionState::NeedsRecovery);
    let steps = storage.list_steps(crashed_tx_id).await.expect("list steps");
    assert_eq!(steps[0].state, RepairStepState::Executing);
}

#[tokio::test]
async fn risk_policy_enforces_informational_high_critical_and_fix_all() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(ld_repair::NoopFaultInjector);
    let (_dir, _storage, _bs, engine, store, _cfg) = setup_env("risk", agent.clone(), injector);

    // Informational op dispatched over the agent still requests a capability token
    let mut info_pb = restart_playbook(RepairRisk::Informational, false);
    info_pb.operations[0].operation_id = "systemd.user_service.inspect".to_owned();
    info_pb.operations[0].verify = None;
    info_pb.operations[0].rollback = None;
    let info_pb = sign_playbook(info_pb, &store);
    let info_out = engine
        .execute_playbook(
            &info_pb,
            &default_platform(),
            &approval_for(&info_pb, RepairRisk::Informational),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("informational succeeds");
    assert_eq!(info_out.state, RepairTransactionState::Succeeded);
    assert_eq!(agent.authorize_calls.load(Ordering::SeqCst), 1);

    // High without typed confirmation -> rejected
    let high_pb = sign_playbook(restart_playbook(RepairRisk::High, true), &store);
    let mut bad_high = approval_for(&high_pb, RepairRisk::High);
    bad_high.typed_confirmation = None;
    let err = engine
        .execute_playbook(&high_pb, &default_platform(), &bad_high, UnixMillis(NOW_MS))
        .await
        .expect_err("high without typed confirmation rejected");
    assert_eq!(err.code, ErrorCode::AuthorizationRequired);

    // High without backup -> rejected
    let high_no_backup = sign_playbook(restart_playbook(RepairRisk::High, false), &store);
    let err = engine
        .execute_playbook(
            &high_no_backup,
            &default_platform(),
            &approval_for(&high_no_backup, RepairRisk::High),
            UnixMillis(NOW_MS),
        )
        .await
        .expect_err("high without backup rejected");
    assert_eq!(err.code, ErrorCode::BackupFailed);

    // High with typed confirmation + backup + recovery guidance -> succeeds
    let high_out = engine
        .execute_playbook(
            &high_pb,
            &default_platform(),
            &approval_for(&high_pb, RepairRisk::High),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("high with full safeguards succeeds");
    assert_eq!(high_out.state, RepairTransactionState::Succeeded);
    assert_eq!(high_out.result_label, "Repaired and verified");

    // Critical disabled by default & rejected from fix-all
    let critical_pb = sign_playbook(restart_playbook(RepairRisk::Critical, true), &store);
    let err = engine
        .execute_playbook(
            &critical_pb,
            &default_platform(),
            &approval_for(&critical_pb, RepairRisk::High),
            UnixMillis(NOW_MS),
        )
        .await
        .expect_err("critical disabled by default");
    assert_eq!(err.code, ErrorCode::UnsafeOperation);

    let mut fix_all = approval_for(&high_pb, RepairRisk::High);
    fix_all.is_fix_all = true;
    let err = engine
        .execute_playbook(&high_pb, &default_platform(), &fix_all, UnixMillis(NOW_MS))
        .await
        .expect_err("high rejected in fix-all");
    assert_eq!(err.code, ErrorCode::UnsafeOperation);
}

#[tokio::test]
async fn expired_authorization_token_fails_before_mutation() {
    let agent = Arc::new(MockAgentClient::new().with_expired_token());
    let injector = Arc::new(ld_repair::NoopFaultInjector);
    let (_dir, _storage, _bs, engine, store, _cfg) =
        setup_env("expired-tok", agent.clone(), injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, false), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("expired token fails cleanly");
    assert_eq!(outcome.state, RepairTransactionState::Failed);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 0);
}

#[test]
#[allow(clippy::too_many_lines)]
fn playbook_signature_and_trust_store_reject_all_invalid_cases() {
    let store = test_trust_store();
    let allowed = [
        "systemd.user_service.inspect",
        "systemd.user_service.restart",
    ];
    let platform = default_platform();
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, false), &store);

    // Valid with test verifier
    let validated = validate_playbook(
        &pb,
        &platform,
        &allowed,
        &TestOnlyMockSignatureVerifier,
        &store,
        UnixMillis(NOW_MS),
    )
    .expect("valid signed playbook");
    assert!(is_valid_plan_digest(&validated.plan_digest));

    // Production DenyAllSignatureVerifier fails closed
    let err = validate_playbook(
        &pb,
        &platform,
        &allowed,
        &DenyAllSignatureVerifier,
        &store,
        UnixMillis(NOW_MS),
    )
    .expect_err("deny-all must fail closed");
    assert_eq!(err.code, ErrorCode::PlaybookInvalid);

    // Missing signature
    let mut missing_sig = pb.clone();
    missing_sig.signature = None;
    assert_eq!(
        validate_playbook(
            &missing_sig,
            &platform,
            &allowed,
            &TestOnlyMockSignatureVerifier,
            &store,
            UnixMillis(NOW_MS),
        )
        .expect_err("missing sig")
        .code,
        ErrorCode::PlaybookInvalid
    );

    // Tampered payload
    let mut tampered = pb.clone();
    tampered.title = "Tampered title".to_owned();
    assert_eq!(
        validate_playbook(
            &tampered,
            &platform,
            &allowed,
            &TestOnlyMockSignatureVerifier,
            &store,
            UnixMillis(NOW_MS),
        )
        .expect_err("tampered payload")
        .code,
        ErrorCode::PlaybookInvalid
    );

    // Unknown key ID
    let mut unknown_key = pb.clone();
    unknown_key.signature = Some(PlaybookSignature {
        key_id: "unknown-key".to_owned(),
        algorithm: TEST_ALGORITHM.to_owned(),
        signature_hex: "00".repeat(32),
        signed_at: UnixMillis(NOW_MS),
    });
    assert_eq!(
        validate_playbook(
            &unknown_key,
            &platform,
            &allowed,
            &TestOnlyMockSignatureVerifier,
            &store,
            UnixMillis(NOW_MS),
        )
        .expect_err("unknown key")
        .code,
        ErrorCode::PlaybookInvalid
    );

    // Revoked key
    let revoked_store = TrustStore::new(vec![TrustedKey {
        key_id: "test-key-1".to_owned(),
        algorithm: TEST_ALGORITHM.to_owned(),
        public_key_hex: "00112233445566778899aabbccddeeff".to_owned(),
        revoked: true,
        expires_at: UnixMillis(EXPIRES_MS),
    }])
    .expect("valid revoked store");
    assert_eq!(
        validate_playbook(
            &pb,
            &platform,
            &allowed,
            &TestOnlyMockSignatureVerifier,
            &revoked_store,
            UnixMillis(NOW_MS),
        )
        .expect_err("revoked key")
        .code,
        ErrorCode::PlaybookInvalid
    );

    // Expired key
    assert_eq!(
        validate_playbook(
            &pb,
            &platform,
            &allowed,
            &TestOnlyMockSignatureVerifier,
            &store,
            UnixMillis(EXPIRES_MS + 1),
        )
        .expect_err("expired key")
        .code,
        ErrorCode::PlaybookInvalid
    );

    // Algorithm mismatch
    let wrong_alg_store = TrustStore::new(vec![TrustedKey {
        key_id: "test-key-1".to_owned(),
        algorithm: "ed25519".to_owned(),
        public_key_hex: "00112233445566778899aabbccddeeff".to_owned(),
        revoked: false,
        expires_at: UnixMillis(EXPIRES_MS),
    }])
    .expect("valid wrong_alg store");
    assert_eq!(
        validate_playbook(
            &pb,
            &platform,
            &allowed,
            &TestOnlyMockSignatureVerifier,
            &wrong_alg_store,
            UnixMillis(NOW_MS),
        )
        .expect_err("algorithm mismatch")
        .code,
        ErrorCode::PlaybookInvalid
    );

    // Deprecated playbook
    let mut deprecated = restart_playbook(RepairRisk::Low, false);
    deprecated.review_status = ReviewStatus::Deprecated;
    deprecated.deprecation = Some(DeprecationInfo {
        reason: "Superseded".to_owned(),
        superseded_by: Some("audio.v2".to_owned()),
        deprecated_at: UnixMillis(NOW_MS),
    });
    let deprecated = sign_playbook(deprecated, &store);
    assert_eq!(
        validate_playbook(
            &deprecated,
            &platform,
            &allowed,
            &TestOnlyMockSignatureVerifier,
            &store,
            UnixMillis(NOW_MS),
        )
        .expect_err("deprecated")
        .code,
        ErrorCode::PlaybookDeprecated
    );
}

#[test]
fn catalog_playbooks_parse_and_reference_only_registered_operations() {
    let executor = Arc::new(RecordingExecutor::new());
    let registry = OperationRegistry::with_default_operations(executor);
    let ids = registry.ids();
    assert_eq!(ids.len(), 11);

    let catalog_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../playbooks/catalog");
    let mut count = 0;
    for entry in fs::read_dir(&catalog_dir).expect("read catalog dir") {
        let entry = entry.expect("dir entry");
        if entry.path().extension().and_then(|s| s.to_str()) != Some("yaml") {
            continue;
        }
        let raw = fs::read_to_string(entry.path()).expect("read playbook yaml");
        let pb = Playbook::from_yaml(&raw).expect("parse catalog playbook");
        for step in &pb.operations {
            assert!(ids.contains(&step.operation_id.as_str()));
            registry
                .validate_operation_call(&step.operation_id, &step.arguments)
                .expect("valid step args");
            if let Some(verify) = &step.verify {
                assert!(ids.contains(&verify.operation_id.as_str()));
                registry
                    .validate_operation_call(&verify.operation_id, &verify.arguments)
                    .expect("valid verify args");
            }
            if let Some(rollback) = &step.rollback {
                assert!(ids.contains(&rollback.operation_id.as_str()));
                registry
                    .validate_operation_call(&rollback.operation_id, &rollback.arguments)
                    .expect("valid rollback args");
            }
        }
        count += 1;
    }
    assert!(count >= 2, "expected at least 2 starter catalog playbooks");
}

#[test]
fn registry_rejects_prohibited_operations_and_bad_arguments() {
    let executor = Arc::new(RecordingExecutor::new());
    let registry = OperationRegistry::with_default_operations(executor);

    for op in PROHIBITED_OPERATIONS {
        assert_eq!(
            registry.get(op).err().expect("prohibited op rejected").code,
            ErrorCode::UnsafeOperation
        );
    }

    assert!(
        registry
            .validate_operation_call(
                "systemd.user_service.restart",
                &json!({ "service_name": "pipewire; rm -rf /" })
            )
            .is_err()
    );
    assert!(
        registry
            .validate_operation_call(
                "systemd.user_service.restart",
                &json!({ "service_name": "pipewire", "extra": true })
            )
            .is_err()
    );
    assert!(
        registry
            .validate_operation_call(
                "file.backup_config",
                &json!({ "config_id": "../../etc/shadow" })
            )
            .is_err()
    );
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn backup_store_enforces_dirfd_safety_permissions_checksum_and_retention_guard() {
    let dir = TempDir::new("backup");
    let backup_root = dir.path.join("backups");
    let source_root = dir.path.join("src");
    fs::create_dir_all(source_root.join("etc/systemd")).expect("create source etc");
    let real_cfg = source_root.join("etc/systemd/resolved.conf");
    fs::write(&real_cfg, "[Resolve]\nDNS=192.0.2.1\n").expect("write cfg");

    let outside_secret = dir.path.join("outside.txt");
    fs::write(&outside_secret, "do-not-read").expect("write outside");
    symlink(&outside_secret, source_root.join("etc/systemd/link.conf")).expect("symlink leaf");
    symlink(&dir.path, source_root.join("etc/escape_dir")).expect("symlink parent dir");

    let store = BackupStore::open_or_create(&backup_root).expect("create backup store");
    let root_mode = fs::metadata(&backup_root)
        .expect("root meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(root_mode, 0o700);

    // Reject traversal, absolute, NUL, symlink leaf, symlink parent
    let tx_id = RepairTransactionId::new();
    for bad in [
        "../outside.txt",
        "etc/../outside.txt",
        "/etc/passwd",
        "etc/./systemd/resolved.conf",
        "etc/systemd/\0bad",
        "etc/systemd/link.conf",
        "etc/escape_dir/outside.txt",
    ] {
        assert!(
            store
                .create_backup(
                    &source_root,
                    bad,
                    "resolved_conf",
                    tx_id,
                    UnixMillis(NOW_MS)
                )
                .is_err(),
            "expected rejection for path {bad:?}"
        );
    }

    let artifact = store
        .create_backup(
            &source_root,
            "etc/systemd/resolved.conf",
            "resolved_conf",
            tx_id,
            UnixMillis(NOW_MS),
        )
        .expect("valid backup");
    let bak_mode = fs::metadata(backup_root.join(&artifact.storage_rel_path))
        .expect("bak meta")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(bak_mode, 0o600);

    // Nonterminal transaction blocks backup deletion
    let storage = SqliteStorage::open_in_memory().expect("open db");
    storage
        .upsert_transaction(&ld_storage::RepairTransactionRecord {
            id: tx_id,
            plan_id: ld_domain::RepairPlanId::new(),
            finding_id: None,
            playbook_id: "test".to_owned(),
            playbook_version: "1.0.0".to_owned(),
            state: RepairTransactionState::NeedsRecovery,
            risk_level: RepairRisk::High,
            plan_json: json!({}),
            approval_actor: Some("user".to_owned()),
            created_at: UnixMillis(NOW_MS),
            updated_at: UnixMillis(NOW_MS),
            audit_correlation_id: "corr-1".to_owned(),
            failure_code: None,
        })
        .await
        .expect("save tx");
    storage
        .save_backup(&ld_storage::BackupRecord {
            id: artifact.id,
            transaction_id: Some(tx_id),
            backup_type: "config".to_owned(),
            resource_reference_redacted: "config:resolved_conf".to_owned(),
            storage_path: artifact.storage_rel_path.clone(),
            scope_json: json!({ "config_id": "resolved_conf" }),
            checksum_sha256: artifact.checksum_sha256.clone(),
            size_bytes: artifact.size_bytes,
            integrity_status: "verified".to_owned(),
            restore_status: "available".to_owned(),
            created_at: UnixMillis(NOW_MS),
            verified_at: Some(UnixMillis(NOW_MS)),
            expires_at: None,
        })
        .await
        .expect("save backup record");

    assert!(
        !storage
            .delete_backup_if_deletable(artifact.id)
            .await
            .expect("guard nonterminal"),
        "backup linked to NeedsRecovery transaction must not be deleted"
    );

    // Tampered checksum fails verification before restore
    fs::write(backup_root.join(&artifact.storage_rel_path), b"tampered").expect("tamper backup");
    assert_eq!(
        store
            .verify_backup(&artifact)
            .expect_err("checksum mismatch")
            .code,
        ErrorCode::BackupFailed
    );

    // Symlink restore target must be refused
    let valid_artifact = store
        .create_backup(
            &source_root,
            "etc/systemd/resolved.conf",
            "resolved_conf",
            tx_id,
            UnixMillis(NOW_MS),
        )
        .expect("fresh valid backup");
    assert_eq!(
        store
            .restore_backup(&valid_artifact, &source_root, "etc/systemd/link.conf")
            .expect_err("symlink restore target refused")
            .code,
        ErrorCode::BackupFailed
    );
}

#[tokio::test]
async fn multi_step_playbook_retry_and_safe_cancel_preserve_state_machine() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(ld_repair::NoopFaultInjector);
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env("multistep", agent.clone(), injector);

    let raw = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../playbooks/catalog/audio.restart_pipewire_user_service.yaml"),
    )
    .expect("read catalog playbook");
    let pb = sign_playbook(Playbook::from_yaml(&raw).expect("parse yaml"), &store);

    let first = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("2-step playbook succeeds");
    assert_eq!(first.state, RepairTransactionState::Succeeded);
    assert_eq!(first.result_label, "Repaired and verified");
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 2);

    // Retry creates a brand-new transaction while keeping prior terminal tx immutable.
    let retry = engine
        .retry_transaction(
            first.transaction_id,
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS + 1_000),
        )
        .await
        .expect("retry succeeds");
    assert_ne!(retry.transaction_id, first.transaction_id);
    assert_eq!(
        storage
            .get_transaction(first.transaction_id)
            .await
            .expect("get first")
            .expect("exists")
            .state,
        RepairTransactionState::Succeeded
    );

    // Cancel flag stops execution at safe step boundary before mutating.
    let cancel_flag = AtomicBool::new(true);
    let cancelled = engine
        .execute_playbook_with_cancel(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS + 2_000),
            &cancel_flag,
        )
        .await
        .expect("cancel settles");
    assert_eq!(cancelled.state, RepairTransactionState::Cancelled);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 4);
}

#[tokio::test]
async fn canary_redaction_prevents_secrets_in_sqlite_and_outcomes() {
    let agent = Arc::new(MockAgentClient::new().with_canaries());
    let injector = Arc::new(ld_repair::NoopFaultInjector);
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env("canary", agent, injector);
    let pb = sign_playbook(restart_playbook(RepairRisk::Low, false), &store);
    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("exec succeeds");

    assert!(
        !storage
            .table_has_column("repair_approvals", "authorization_token")
            .expect("schema check")
    );
    assert!(storage.verify_audit_chain().expect("audit chain valid"));

    let outcome_json = serde_json::to_string(&outcome).expect("serialize outcome");
    let tx_dump = format!(
        "{:?}",
        storage
            .get_transaction(outcome.transaction_id)
            .await
            .expect("tx")
            .expect("exists")
    );
    let steps_dump = format!(
        "{:?}",
        storage
            .list_steps(outcome.transaction_id)
            .await
            .expect("steps")
    );
    let approvals_dump = format!(
        "{:?}",
        storage
            .list_approvals(outcome.transaction_id)
            .await
            .expect("approvals")
    );
    let audit_dump = format!(
        "{:?}",
        storage.list_audit_events(None).await.expect("audit")
    );

    let mut all_dumps = HashMap::new();
    all_dumps.insert("outcome", outcome_json);
    all_dumps.insert("repair_transactions", tx_dump);
    all_dumps.insert("repair_steps", steps_dump);
    all_dumps.insert("repair_approvals", approvals_dump);
    all_dumps.insert("audit_events", audit_dump);

    for (label, text) in all_dumps {
        for canary in [CANARY_TOKEN, CANARY_PASSWORD, CANARY_HOME, CANARY_STDERR] {
            assert!(
                !text.contains(canary),
                "canary {canary:?} leaked into {label}: {text}"
            );
        }
    }
}

struct StepFaultInjector {
    point: FaultPoint,
    target_step: usize,
    action: FaultAction,
}

impl FaultInjector for StepFaultInjector {
    fn check(&self, point: FaultPoint, step_index: usize) -> FaultAction {
        if point == self.point && step_index == self.target_step {
            self.action
        } else {
            FaultAction::Continue
        }
    }
}

#[tokio::test]
async fn step_two_backup_fault_rolls_back_step_one_mutation() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(StepFaultInjector {
        point: FaultPoint::DuringBackup,
        target_step: 1,
        action: FaultAction::InjectError(ErrorCode::BackupFailed),
    });
    let (_dir, storage, _bs, engine, store, _cfg) =
        setup_env("multistep-rb", agent.clone(), injector);
    let mut pb = restart_playbook(RepairRisk::Low, false);
    pb.operations.push(PlaybookStep {
        id: "restart_second".to_owned(),
        operation_id: "systemd.user_service.restart".to_owned(),
        arguments: json!({ "service_name": "pipewire-pulse" }),
        timeout_seconds: 30,
        preconditions: vec![StepPrecondition::PreviousStepSucceeded {
            previous_step_succeeded: "restart_service".to_owned(),
        }],
        backup: BackupRequirement::Required {
            config_id: "resolved_conf".to_owned(),
        },
        verify: Some(StepVerification {
            operation_id: "systemd.user_service.inspect".to_owned(),
            arguments: json!({ "service_name": "pipewire-pulse" }),
            expected_ok: true,
        }),
        rollback: Some(StepRollback {
            operation_id: "systemd.user_service.restart".to_owned(),
            arguments: json!({ "service_name": "pipewire-pulse" }),
        }),
    });
    let pb = sign_playbook(pb, &store);

    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("step 2 backup fault settles as rolled back");
    assert_eq!(outcome.state, RepairTransactionState::RolledBack);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 1);
    assert_eq!(agent.rollback_calls.load(Ordering::SeqCst), 1);
    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[1].state, RepairStepState::Failed);
    let rollbacks = storage
        .list_rollbacks(outcome.transaction_id)
        .await
        .expect("list rollbacks");
    assert_eq!(rollbacks.len(), 1);
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn critical_risk_enforces_medium_and_high_safeguards_when_enabled() {
    let agent = Arc::new(MockAgentClient::new());
    let dir = TempDir::new("critical-safeguards");
    let backup_root = dir.path.join("backups");
    let config_root = dir.path.join("rootfs");
    fs::create_dir_all(config_root.join("etc/systemd")).expect("create etc/systemd");
    fs::write(config_root.join("etc/systemd/resolved.conf"), "[Resolve]\n").expect("write config");
    let storage = Arc::new(SqliteStorage::open_in_memory().expect("open memory db"));
    let backup_store = Arc::new(BackupStore::open_or_create(&backup_root).expect("open backup"));
    let registry = Arc::new(OperationRegistry::with_default_operations(Arc::new(
        RecordingExecutor::new(),
    )));
    let store = test_trust_store();
    let engine = RepairEngine::new(
        registry,
        backup_store,
        storage,
        agent,
        Arc::new(TestOnlyMockSignatureVerifier),
        store.clone(),
        Arc::new(ld_repair::NoopFaultInjector),
        RiskPolicy {
            allow_critical_specialist_workflow: true,
        },
    )
    .with_config_root(config_root);

    let critical_pb = sign_playbook(restart_playbook(RepairRisk::Critical, true), &store);
    let full_approval = RepairApprovalInput {
        approved_step_ids: critical_pb
            .operations
            .iter()
            .map(|s| s.id.clone())
            .collect(),
        typed_confirmation: Some(REQUIRED_HIGH_RISK_PHRASE.to_owned()),
        impact_disclosed: true,
        recovery_guidance: Some("Restore from verified backup.".to_owned()),
        is_fix_all: false,
        actor: "specialist".to_owned(),
    };

    let mut no_impact = full_approval.clone();
    no_impact.impact_disclosed = false;
    assert_eq!(
        engine
            .execute_playbook(
                &critical_pb,
                &default_platform(),
                &no_impact,
                UnixMillis(NOW_MS)
            )
            .await
            .expect_err("critical requires impact disclosure")
            .code,
        ErrorCode::AuthorizationRequired
    );

    let critical_no_backup = sign_playbook(restart_playbook(RepairRisk::Critical, false), &store);
    assert_eq!(
        engine
            .execute_playbook(
                &critical_no_backup,
                &default_platform(),
                &full_approval,
                UnixMillis(NOW_MS)
            )
            .await
            .expect_err("critical requires backup")
            .code,
        ErrorCode::BackupFailed
    );

    let mut no_confirm = full_approval.clone();
    no_confirm.typed_confirmation = None;
    assert_eq!(
        engine
            .execute_playbook(
                &critical_pb,
                &default_platform(),
                &no_confirm,
                UnixMillis(NOW_MS)
            )
            .await
            .expect_err("critical requires typed confirmation")
            .code,
        ErrorCode::AuthorizationRequired
    );

    let mut no_guidance = full_approval.clone();
    no_guidance.recovery_guidance = None;
    assert_eq!(
        engine
            .execute_playbook(
                &critical_pb,
                &default_platform(),
                &no_guidance,
                UnixMillis(NOW_MS)
            )
            .await
            .expect_err("critical requires recovery guidance")
            .code,
        ErrorCode::PreconditionFailed
    );

    let outcome = engine
        .execute_playbook(
            &critical_pb,
            &default_platform(),
            &full_approval,
            UnixMillis(NOW_MS),
        )
        .await
        .expect("critical with full safeguards succeeds");
    assert_eq!(outcome.state, RepairTransactionState::Succeeded);
}

#[tokio::test]
async fn unverified_operation_reports_attempted_not_verified() {
    let agent = Arc::new(MockAgentClient::new());
    let (_dir, storage, _bs, engine, store, _cfg) = setup_env(
        "unverified",
        agent.clone(),
        Arc::new(ld_repair::NoopFaultInjector),
    );
    let raw = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../playbooks/catalog/network.flush_dns_cache.yaml"),
    )
    .expect("read dns playbook");
    let pb = sign_playbook(Playbook::from_yaml(&raw).expect("parse yaml"), &store);

    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("unverified op settles honestly");
    assert_eq!(outcome.state, RepairTransactionState::PartiallySucceeded);
    assert_eq!(outcome.result_label, "Repair attempted, not verified");
    assert_eq!(agent.verify_calls.load(Ordering::SeqCst), 0);
    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[0].verification_passed, None);
    assert_eq!(steps[0].verification_details_json["status"], "unverified");
}

struct CancelAfterFirstVerifyAgent {
    inner: MockAgentClient,
    cancel_flag: Arc<AtomicBool>,
}

#[async_trait]
impl AgentClient for CancelAfterFirstVerifyAgent {
    async fn get_agent_info(&self) -> Result<AgentInfoResponse, AppError> {
        self.inner.get_agent_info().await
    }
    async fn get_system_snapshot(&self, categories: Vec<String>) -> Result<Value, AppError> {
        self.inner.get_system_snapshot(categories).await
    }
    async fn check_operation(
        &self,
        req: CheckOperationRequest,
    ) -> Result<CheckOperationResponse, AppError> {
        self.inner.check_operation(req).await
    }
    async fn authorize_plan(
        &self,
        req: AuthorizePlanRequest,
    ) -> Result<AuthorizePlanResponse, AppError> {
        self.inner.authorize_plan(req).await
    }
    async fn execute_operation(
        &self,
        req: ExecuteOperationRequest,
    ) -> Result<ExecuteOperationResponse, AppError> {
        self.inner.execute_operation(req).await
    }
    async fn verify_operation(
        &self,
        tx_id: String,
        op_id: String,
        args: Value,
    ) -> Result<bool, AppError> {
        let ok = self.inner.verify_operation(tx_id, op_id, args).await?;
        self.cancel_flag.store(true, Ordering::SeqCst);
        Ok(ok)
    }
    async fn rollback_operation(&self, req: RollbackOperationRequest) -> Result<(), AppError> {
        self.inner.rollback_operation(req).await
    }
    async fn get_operation_status(&self, tx_id: String) -> Result<Value, AppError> {
        self.inner.get_operation_status(tx_id).await
    }
    async fn cancel_transaction(&self, tx_id: String) -> Result<bool, AppError> {
        self.inner.cancel_transaction(tx_id).await
    }
    async fn get_audit_events(&self, cursor: u64, limit: u32) -> Result<AuditPage, AppError> {
        self.inner.get_audit_events(cursor, limit).await
    }
}

#[tokio::test]
async fn multi_step_cancel_after_step_zero_transitions_verifying_to_cancelled() {
    let cancel_flag = Arc::new(AtomicBool::new(false));
    let agent = Arc::new(CancelAfterFirstVerifyAgent {
        inner: MockAgentClient::new(),
        cancel_flag: cancel_flag.clone(),
    });
    let dir = TempDir::new("cancel-mid");
    let backup_store =
        Arc::new(BackupStore::open_or_create(&dir.path.join("backups")).expect("open backup"));
    let storage = Arc::new(SqliteStorage::open_in_memory().expect("open memory db"));
    let registry = Arc::new(OperationRegistry::with_default_operations(Arc::new(
        RecordingExecutor::new(),
    )));
    let store = test_trust_store();
    let engine = RepairEngine::new(
        registry,
        backup_store,
        storage.clone(),
        agent.clone(),
        Arc::new(TestOnlyMockSignatureVerifier),
        store.clone(),
        Arc::new(ld_repair::NoopFaultInjector),
        RiskPolicy::default(),
    );

    let raw = fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../playbooks/catalog/audio.restart_pipewire_user_service.yaml"),
    )
    .expect("read audio playbook");
    let pb = sign_playbook(Playbook::from_yaml(&raw).expect("parse yaml"), &store);

    let outcome = engine
        .execute_playbook_with_cancel(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
            &cancel_flag,
        )
        .await
        .expect("cancel between steps succeeds");
    assert_eq!(outcome.state, RepairTransactionState::Cancelled);
    assert_eq!(agent.inner.execute_calls.load(Ordering::SeqCst), 1);
    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[0].state, RepairStepState::Succeeded);
    assert_eq!(steps[1].state, RepairStepState::Skipped);
}

#[test]
fn build_plan_preview_uses_effective_and_step_risk() {
    let agent = Arc::new(MockAgentClient::new());
    let (_dir, _storage, _bs, engine, store, _cfg) = setup_env(
        "preview-risk",
        agent,
        Arc::new(ld_repair::NoopFaultInjector),
    );
    let mut pb = restart_playbook(RepairRisk::Low, false);
    pb.operations[0].operation_id = "systemd.user_service.inspect".to_owned();
    pb.operations[0].verify = None;
    pb.operations[0].rollback = None;
    pb.operations.push(PlaybookStep {
        id: "restart_system_service".to_owned(),
        operation_id: "systemd.system_service.restart".to_owned(),
        arguments: json!({ "service_name": "NetworkManager" }),
        timeout_seconds: 30,
        preconditions: Vec::new(),
        backup: BackupRequirement::None,
        verify: None,
        rollback: None,
    });
    let pb = sign_playbook(pb, &store);

    let (plan, digest) = engine
        .build_plan_preview(&pb, &default_platform(), UnixMillis(NOW_MS))
        .expect("preview succeeds");
    assert!(is_valid_plan_digest(&digest));
    assert_eq!(plan.risk, RepairRisk::Medium);
    assert_eq!(plan.steps[0].risk, RepairRisk::Low);
    assert_eq!(plan.steps[1].risk, RepairRisk::Medium);
}

#[tokio::test]
async fn finalize_failed_recommends_refresh_when_prior_nonreversible_step_mutated() {
    let agent = Arc::new(MockAgentClient::new());
    let injector = Arc::new(StepFaultInjector {
        point: FaultPoint::DuringBackup,
        target_step: 1,
        action: FaultAction::InjectError(ErrorCode::BackupFailed),
    });
    let (_dir, storage, _bs, engine, store, _cfg) =
        setup_env("refresh-rec", agent.clone(), injector);
    let mut pb = restart_playbook(RepairRisk::Low, false);
    pb.operations[0].rollback = None;
    pb.operations.push(PlaybookStep {
        id: "restart_second".to_owned(),
        operation_id: "systemd.user_service.restart".to_owned(),
        arguments: json!({ "service_name": "pipewire-pulse" }),
        timeout_seconds: 30,
        preconditions: Vec::new(),
        backup: BackupRequirement::Required {
            config_id: "resolved_conf".to_owned(),
        },
        verify: None,
        rollback: None,
    });
    let pb = sign_playbook(pb, &store);

    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Low),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("non-reversible partial mutation fails cleanly");
    assert_eq!(outcome.state, RepairTransactionState::Failed);
    assert_eq!(outcome.result_label, "Repair attempted, not verified");
    assert!(outcome.refresh_diagnostics_recommended);
    assert_eq!(agent.execute_calls.load(Ordering::SeqCst), 1);
    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[0].state, RepairStepState::Succeeded);
    assert_eq!(steps[1].state, RepairStepState::Failed);
}

struct RecordingRemoteAgent {
    authorized_requests: Mutex<Vec<Vec<String>>>,
    executed_requests: Mutex<Vec<(String, Value, String)>>,
    active_token: String,
    include_size_bytes: bool,
    last_backup_id: Mutex<Option<ld_domain::BackupId>>,
}

impl RecordingRemoteAgent {
    fn new(include_size_bytes: bool) -> Self {
        Self {
            authorized_requests: Mutex::new(Vec::new()),
            executed_requests: Mutex::new(Vec::new()),
            active_token: CANARY_TOKEN.to_owned(),
            include_size_bytes,
            last_backup_id: Mutex::new(None),
        }
    }
}

#[async_trait]
impl AgentClient for RecordingRemoteAgent {
    async fn get_agent_info(&self) -> Result<AgentInfoResponse, AppError> {
        Ok(AgentInfoResponse {
            protocol_version: PROTOCOL_VERSION,
            agent_version: "0.1.0-test".to_owned(),
            capabilities: Vec::new(),
        })
    }

    async fn get_system_snapshot(&self, _categories: Vec<String>) -> Result<Value, AppError> {
        Ok(json!({}))
    }

    async fn check_operation(
        &self,
        _req: CheckOperationRequest,
    ) -> Result<CheckOperationResponse, AppError> {
        Ok(CheckOperationResponse {
            allowed: true,
            risk: RepairRisk::Low,
            reasons: Vec::new(),
            requires_backup: false,
        })
    }

    async fn authorize_plan(
        &self,
        req: AuthorizePlanRequest,
    ) -> Result<AuthorizePlanResponse, AppError> {
        self.authorized_requests
            .lock()
            .expect("lock authorized_requests")
            .push(req.operation_ids);
        Ok(AuthorizePlanResponse {
            authorization_token: self.active_token.clone(),
            expires_at_ms: NOW_MS + 60_000,
        })
    }

    async fn execute_operation(
        &self,
        req: ExecuteOperationRequest,
    ) -> Result<ExecuteOperationResponse, AppError> {
        assert_eq!(req.authorization_token, self.active_token);
        self.executed_requests
            .lock()
            .expect("lock executed_requests")
            .push((
                req.operation_id.clone(),
                req.arguments.clone(),
                req.authorization_token.clone(),
            ));
        let rollback_handle = if req.operation_id == "file.backup_config" {
            let backup_id = ld_domain::BackupId::new();
            *self.last_backup_id.lock().expect("lock last_backup_id") = Some(backup_id);
            let checksum = "a".repeat(64);
            if self.include_size_bytes {
                Some(json!({
                    "backup_id": backup_id,
                    "checksum_sha256": checksum,
                    "size_bytes": 42u64
                }))
            } else {
                Some(json!({
                    "backup_id": backup_id,
                    "checksum_sha256": checksum
                }))
            }
        } else {
            Some(json!({
                "service_name": "NetworkManager",
                "previous_state": "active"
            }))
        };
        Ok(ExecuteOperationResponse {
            summary: format!("Executed {}", req.operation_id),
            changed_resources: vec![req.operation_id],
            rollback_handle,
        })
    }

    async fn verify_operation(
        &self,
        _transaction_id: String,
        _operation_id: String,
        _arguments: Value,
    ) -> Result<bool, AppError> {
        Ok(true)
    }

    async fn rollback_operation(&self, _req: RollbackOperationRequest) -> Result<(), AppError> {
        Ok(())
    }

    async fn get_operation_status(&self, _transaction_id: String) -> Result<Value, AppError> {
        Ok(json!({}))
    }

    async fn cancel_transaction(&self, _transaction_id: String) -> Result<bool, AppError> {
        Ok(false)
    }

    async fn get_audit_events(&self, _cursor: u64, _limit: u32) -> Result<AuditPage, AppError> {
        Ok(AuditPage {
            items: Vec::new(),
            next_cursor: None,
        })
    }
}

fn setup_remote_env(
    agent: Arc<RecordingRemoteAgent>,
) -> (Arc<SqliteStorage>, RepairEngine, TrustStore) {
    let storage = Arc::new(SqliteStorage::open_in_memory().expect("open memory db"));
    let registry = Arc::new(OperationRegistry::with_default_operations(Arc::new(
        RecordingExecutor::new(),
    )));
    let trust_store = test_trust_store();
    let engine = RepairEngine::new_remote(
        registry,
        storage.clone(),
        agent,
        Arc::new(TestOnlyMockSignatureVerifier),
        trust_store.clone(),
        Arc::new(ld_repair::NoopFaultInjector),
        RiskPolicy::default(),
    );
    (storage, engine, trust_store)
}

#[tokio::test]
async fn informational_backup_step_still_requests_authorize_plan_token() {
    let agent = Arc::new(RecordingRemoteAgent::new(true));
    let (storage, engine, store) = setup_remote_env(agent.clone());

    let mut pb = restart_playbook(RepairRisk::Informational, false);
    pb.operations = vec![PlaybookStep {
        id: "backup_resolved".to_owned(),
        operation_id: "file.backup_config".to_owned(),
        arguments: json!({ "config_id": "resolved_conf" }),
        timeout_seconds: 30,
        preconditions: Vec::new(),
        backup: BackupRequirement::None,
        verify: None,
        rollback: None,
    }];
    let pb = sign_playbook(pb, &store);

    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Informational),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("informational backup step succeeds");
    assert_eq!(outcome.state, RepairTransactionState::Succeeded);

    let auth_reqs = agent
        .authorized_requests
        .lock()
        .expect("lock auth requests")
        .clone();
    assert_eq!(
        auth_reqs.as_slice(),
        &[vec!["file.backup_config".to_owned()]]
    );

    let exec_reqs = agent
        .executed_requests
        .lock()
        .expect("lock exec requests")
        .clone();
    assert_eq!(exec_reqs.len(), 1);
    assert_eq!(exec_reqs[0].0, "file.backup_config");
    assert_eq!(exec_reqs[0].2, CANARY_TOKEN);

    let approvals = storage
        .list_approvals(outcome.transaction_id)
        .await
        .expect("list approvals");
    assert_eq!(approvals.len(), 1);
    assert_eq!(approvals[0].authorization_method, "polkit");
}

#[tokio::test]
async fn multi_step_plan_with_two_backup_steps_passes_repeated_op_ids_in_authorize_plan() {
    let agent = Arc::new(RecordingRemoteAgent::new(true));
    let (storage, engine, store) = setup_remote_env(agent.clone());

    let mut pb = restart_playbook(RepairRisk::Low, false);
    pb.operations = vec![
        PlaybookStep {
            id: "restart_one".to_owned(),
            operation_id: "systemd.system_service.restart".to_owned(),
            arguments: json!({ "service_name": "NetworkManager" }),
            timeout_seconds: 30,
            preconditions: Vec::new(),
            backup: BackupRequirement::Required {
                config_id: "resolved_conf".to_owned(),
            },
            verify: None,
            rollback: None,
        },
        PlaybookStep {
            id: "restart_two".to_owned(),
            operation_id: "systemd.system_service.restart".to_owned(),
            arguments: json!({ "service_name": "systemd-resolved" }),
            timeout_seconds: 30,
            preconditions: Vec::new(),
            backup: BackupRequirement::Required {
                config_id: "hosts".to_owned(),
            },
            verify: None,
            rollback: None,
        },
    ];
    let pb = sign_playbook(pb, &store);

    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Medium),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("two-step remote backup plan succeeds");
    assert_eq!(outcome.state, RepairTransactionState::Succeeded);

    let auth_reqs = agent
        .authorized_requests
        .lock()
        .expect("lock auth requests")
        .clone();
    assert_eq!(
        auth_reqs.as_slice(),
        &[vec![
            "file.backup_config".to_owned(),
            "systemd.system_service.restart".to_owned(),
            "file.backup_config".to_owned(),
            "systemd.system_service.restart".to_owned(),
        ]]
    );

    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps.len(), 2);
    assert!(steps[0].backup_id.is_some());
    assert!(steps[1].backup_id.is_some());
    assert_ne!(steps[0].backup_id, steps[1].backup_id);
}

#[tokio::test]
async fn remote_backup_delegation_invokes_file_backup_config_over_agent_client_and_records_backup()
{
    let agent = Arc::new(RecordingRemoteAgent::new(true));
    let (storage, engine, store) = setup_remote_env(agent.clone());

    let mut pb = restart_playbook(RepairRisk::Low, false);
    pb.operations = vec![PlaybookStep {
        id: "restart_nm".to_owned(),
        operation_id: "systemd.system_service.restart".to_owned(),
        arguments: json!({ "service_name": "NetworkManager" }),
        timeout_seconds: 30,
        preconditions: Vec::new(),
        backup: BackupRequirement::Required {
            config_id: "resolved_conf".to_owned(),
        },
        verify: None,
        rollback: None,
    }];
    let pb = sign_playbook(pb, &store);

    let outcome = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Medium),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("remote backup delegation succeeds");
    assert_eq!(outcome.state, RepairTransactionState::Succeeded);

    let exec_reqs = agent
        .executed_requests
        .lock()
        .expect("lock exec requests")
        .clone();
    assert_eq!(exec_reqs.len(), 2);
    assert_eq!(exec_reqs[0].0, "file.backup_config");
    assert_eq!(exec_reqs[0].1, json!({ "config_id": "resolved_conf" }));
    assert_eq!(exec_reqs[0].2, CANARY_TOKEN);
    assert_eq!(exec_reqs[1].0, "systemd.system_service.restart");
    assert_eq!(exec_reqs[1].2, CANARY_TOKEN);

    let expected_backup_id = agent
        .last_backup_id
        .lock()
        .expect("lock last_backup_id")
        .expect("backup id recorded");
    let rec = storage
        .get_backup(expected_backup_id)
        .await
        .expect("query backup record")
        .expect("backup record exists");
    assert_eq!(rec.id, expected_backup_id);
    assert_eq!(rec.transaction_id, Some(outcome.transaction_id));
    assert_eq!(rec.checksum_sha256, "a".repeat(64));
    assert_eq!(rec.size_bytes, 42);
    assert_eq!(
        rec.storage_path,
        format!("agent-backup:{expected_backup_id}")
    );
    assert_eq!(rec.integrity_status, "verified");
    assert_eq!(rec.restore_status, "available");

    let steps = storage
        .list_steps(outcome.transaction_id)
        .await
        .expect("list steps");
    assert_eq!(steps[0].backup_id, Some(expected_backup_id));

    // Missing size_bytes from remote file.backup_config must fail closed with BACKUP_FAILED
    let bad_agent = Arc::new(RecordingRemoteAgent::new(false));
    let (bad_storage, bad_engine, bad_store) = setup_remote_env(bad_agent.clone());
    let bad_pb = sign_playbook(pb, &bad_store);
    let bad_outcome = bad_engine
        .execute_playbook(
            &bad_pb,
            &default_platform(),
            &approval_for(&bad_pb, RepairRisk::Medium),
            UnixMillis(NOW_MS),
        )
        .await
        .expect("missing size_bytes settles as failed");
    assert_eq!(bad_outcome.state, RepairTransactionState::Failed);
    assert_eq!(bad_outcome.failure_code.as_deref(), Some("BACKUP_FAILED"));
    let bad_steps = bad_storage
        .list_steps(bad_outcome.transaction_id)
        .await
        .expect("list bad steps");
    assert_eq!(bad_steps[0].backup_id, None);
    let bad_execs = bad_agent
        .executed_requests
        .lock()
        .expect("lock bad exec requests");
    assert_eq!(bad_execs.len(), 1);
    assert_eq!(bad_execs[0].0, "file.backup_config");
}

#[tokio::test]
async fn rejects_asymmetric_agent_rollback_before_authorization_or_execution() {
    let agent = Arc::new(RecordingRemoteAgent::new(true));
    let (_storage, engine, store) = setup_remote_env(agent.clone());

    let mut pb = restart_playbook(RepairRisk::Low, false);
    pb.operations = vec![PlaybookStep {
        id: "backup_with_asymmetric_rollback".to_owned(),
        operation_id: "file.backup_config".to_owned(),
        arguments: json!({ "config_id": "resolved_conf" }),
        timeout_seconds: 30,
        preconditions: Vec::new(),
        backup: BackupRequirement::None,
        verify: None,
        rollback: Some(StepRollback {
            operation_id: "file.restore_config_backup".to_owned(),
            arguments: json!({ "backup_id": Uuid::new_v4() }),
        }),
    }];
    let pb = sign_playbook(pb, &store);

    let err = engine
        .execute_playbook(
            &pb,
            &default_platform(),
            &approval_for(&pb, RepairRisk::Medium),
            UnixMillis(NOW_MS),
        )
        .await
        .expect_err("asymmetric agent rollback must fail closed");
    assert_eq!(err.code, ErrorCode::PlaybookInvalid);
    assert!(
        err.message.contains("rollback capability authorization"),
        "unexpected error message: {}",
        err.message
    );
    assert!(
        agent
            .authorized_requests
            .lock()
            .expect("lock auth requests")
            .is_empty()
    );
    assert!(
        agent
            .executed_requests
            .lock()
            .expect("lock exec requests")
            .is_empty()
    );
}
