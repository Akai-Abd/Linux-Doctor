//! Minimal privileged agent core, Polkit boundary, capability tokens, durable journal, and D-Bus server (`ADR-002`, `ADR-003`, `ADR-011`).

pub mod polkit;

use async_trait::async_trait;
use ld_agent_protocol::{
    AgentAuditEvent, AgentInfoResponse, AuditPage, AuditQueryRequest, AuthorizePlanRequest,
    AuthorizePlanResponse, CheckOperationRequest, CheckOperationResponse, ExecuteOperationRequest,
    ExecuteOperationResponse, MAX_PAYLOAD_BYTES, MAX_PLAN_OPERATIONS, MAX_SNAPSHOT_CATEGORIES,
    PROTOCOL_VERSION, ResponseEnvelope, RollbackOperationRequest, SnapshotRequest,
    TransactionIdRequest, VerifyOperationRequest, decode_request, is_valid_operation_id,
    is_valid_plan_digest,
};
use ld_backup::BackupStore;
use ld_config::redact_text;
use ld_domain::{AppError, ErrorCode, RepairRisk, RepairStepId, RepairTransactionId, UnixMillis};
use ld_operation_registry::{OperationContext, OperationRegistry};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{HashMap, HashSet, VecDeque};
use std::fs::{self, File, OpenOptions};
use std::io::{BufRead, BufReader, Read, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::sync::Semaphore;
use uuid::Uuid;

/// Minimum/fallback capability token lifetime (`60 seconds`, in-memory only).
const TOKEN_TTL: Duration = Duration::from_secs(60);
/// Headroom added to planned operation timeouts to cover rollback/post-execution steps.
const TOKEN_ROLLBACK_BUFFER: Duration = Duration::from_secs(60);
/// Maximum capability token lifetime (`600 seconds`, in-memory only).
const MAX_TOKEN_TTL: Duration = Duration::from_secs(600);
/// Maximum concurrent active capability tokens (`DoS` cap).
const MAX_ACTIVE_TOKENS: usize = 64;
/// Maximum retained audit events in the ring buffer (`DoS` cap).
const MAX_AUDIT_EVENTS: usize = 1_000;
/// Maximum audit page size returned per D-Bus call.
const MAX_AUDIT_PAGE_LIMIT: usize = 200;
/// Maximum concurrent in-flight non-auth D-Bus calls handled by the agent.
const MAX_CONCURRENT_REQUESTS: usize = 16;
/// Maximum concurrent in-flight `AuthorizePlan` calls handled by the agent.
const MAX_CONCURRENT_AUTHORIZATIONS: usize = 4;
/// Maximum concurrent in-flight non-auth D-Bus calls per caller sender.
const MAX_IN_FLIGHT_PER_SENDER: usize = 2;
/// Maximum concurrent in-flight `AuthorizePlan` calls per caller sender.
const MAX_IN_FLIGHT_AUTH_PER_SENDER: usize = 1;
/// Server-side timeout for unauthenticated `CheckOperation` preflight calls.
const PREFLIGHT_TIMEOUT: Duration = Duration::from_secs(5);
/// Maximum journal file size read on startup (`16 MiB`).
const MAX_JOURNAL_BYTES: u64 = 16 * 1024 * 1024;
/// Maximum single journal line length (`16 KiB`).
const MAX_JOURNAL_LINE_BYTES: u64 = 16 * 1024;
/// Maximum journal entries loaded into memory.
const MAX_JOURNAL_ENTRIES: usize = 10_000;
/// Entry count threshold at which completed journal entries are compacted.
const JOURNAL_COMPACT_THRESHOLD_ENTRIES: usize = 2_000;
/// Number of most recent entries from completed transactions retained during compaction.
const JOURNAL_RETAIN_TERMINAL_ENTRIES: usize = 500;

/// Static metadata describing a compiled, allowlisted privileged operation (`ADR-003`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OperationSpec {
    /// Stable lowercase ASCII operation ID (e.g., `"systemd.user_service.restart"`).
    pub id: String,
    /// Explicit Polkit action ID (never inferred via prefix heuristic).
    pub polkit_action_id: String,
    /// Canonical risk classification.
    pub risk: RepairRisk,
    /// Whether a verified backup is required prior to execution.
    pub requires_backup: bool,
}

/// Short-lived Polkit authorization decision returned by an [`Authorizer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorizationDecision {
    /// Caller is authorized for the requested action.
    Authorized,
    /// Caller was denied authorization.
    Denied,
}

/// Abstraction over Polkit caller authorization using bus-daemon sender identity.
#[async_trait]
pub trait Authorizer: Send + Sync {
    /// Evaluates whether bus-verified `bus_sender` is permitted to perform `action_id`.
    async fn authorize(&self, bus_sender: &str, action_id: &str) -> AuthorizationDecision;
}

/// Fail-closed default authorizer rejecting every privileged mutation when Polkit is absent.
#[derive(Debug, Default)]
pub struct DenyAllAuthorizer;

#[async_trait]
impl Authorizer for DenyAllAuthorizer {
    async fn authorize(&self, _bus_sender: &str, _action_id: &str) -> AuthorizationDecision {
        AuthorizationDecision::Denied
    }
}

/// Durable journal record tracking in-flight operation state without secrets or capability tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JournalEntry {
    /// Transaction identifier.
    pub transaction_id: String,
    /// Step identifier.
    pub step_id: String,
    /// Allowlisted operation identifier.
    pub operation_id: String,
    /// Persisted state (`"executing"`, `"needs_recovery"`, `"succeeded"`, `"failed"`, `"cancelled"`).
    pub state: String,
    /// Event timestamp (UTC Unix milliseconds).
    pub updated_at_ms: i64,
    /// Bus-daemon-verified owner sender identity (for cross-user authorization).
    #[serde(default)]
    pub owner_sender: String,
}

#[derive(Debug, Clone)]
struct CapabilityToken {
    bus_sender: String,
    plan_digest: String,
    remaining_exec_counts: HashMap<String, usize>,
    allowed_rollback_counts: HashMap<String, usize>,
    expires_at: Instant,
}

#[derive(Debug, Clone, Copy)]
enum TokenUse {
    Execute,
    Rollback,
}

struct AgentState {
    journal_path: PathBuf,
    journal: Vec<JournalEntry>,
    tokens: HashMap<String, CapabilityToken>,
    audit: VecDeque<AgentAuditEvent>,
}

/// Core privileged-agent service enforcing compiled allowlist, Polkit auth, monotonic multiset
/// tokens, `O_NOFOLLOW` journal recovery, bounded buffers, and caller-scoped queries.
#[derive(Clone)]
pub struct AgentCore {
    authorizer: Arc<dyn Authorizer>,
    registry: Arc<HashMap<String, OperationSpec>>,
    op_registry: Option<Arc<OperationRegistry>>,
    backup_store: Option<Arc<BackupStore>>,
    config_root: Option<PathBuf>,
    state: Arc<Mutex<AgentState>>,
}

impl AgentCore {
    /// Creates an [`AgentCore`] with **zero** registered operations (production foundation).
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` if the journal directory/file fails `O_NOFOLLOW`/ownership checks.
    pub fn new(journal_path: PathBuf, authorizer: Arc<dyn Authorizer>) -> Result<Self, AppError> {
        Self::with_operations(journal_path, authorizer, Vec::new())
    }

    /// Creates an [`AgentCore`] backed by a live compiled [`OperationRegistry`].
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` if journal setup/recovery fails, or `InvalidArgument` on invalid metadata.
    pub fn with_registry(
        journal_path: PathBuf,
        authorizer: Arc<dyn Authorizer>,
        registry: Arc<OperationRegistry>,
        backup_store: Option<Arc<BackupStore>>,
        config_root: Option<PathBuf>,
    ) -> Result<Self, AppError> {
        let specs = registry
            .list_metadata()
            .into_iter()
            .map(|meta| OperationSpec {
                id: meta.id.to_owned(),
                polkit_action_id: meta.polkit_action_id.to_owned(),
                risk: meta.risk,
                requires_backup: meta.requires_backup,
            })
            .collect();
        let mut core = Self::with_operations(journal_path, authorizer, specs)?;
        core.op_registry = Some(registry);
        core.backup_store = backup_store;
        core.config_root = config_root;
        Ok(core)
    }

    /// Creates an [`AgentCore`] with an explicit compiled allowlist of [`OperationSpec`] entries.
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` if journal setup/recovery fails, or `InvalidArgument` on invalid spec IDs.
    pub fn with_operations(
        journal_path: PathBuf,
        authorizer: Arc<dyn Authorizer>,
        specs: Vec<OperationSpec>,
    ) -> Result<Self, AppError> {
        let mut registry = HashMap::with_capacity(specs.len());
        for spec in specs {
            if !is_valid_operation_id(&spec.id) || spec.polkit_action_id.trim().is_empty() {
                return Err(agent_error(
                    ErrorCode::InvalidArgument,
                    "Registered operation spec has invalid ID or empty Polkit action ID.",
                ));
            }
            registry.insert(spec.id.clone(), spec);
        }

        ensure_private_journal(&journal_path)?;
        let (mut journal, torn_tail_quarantined) = load_journal(&journal_path)?;
        let now = now_unix_millis();

        let mut latest_by_step: Vec<((String, String), JournalEntry)> = Vec::new();
        let mut latest_idx: HashMap<(String, String), usize> = HashMap::new();
        for entry in &journal {
            let key = (entry.transaction_id.clone(), entry.step_id.clone());
            if let Some(&idx) = latest_idx.get(&key) {
                latest_by_step[idx].1 = entry.clone();
            } else {
                latest_idx.insert(key.clone(), latest_by_step.len());
                latest_by_step.push((key, entry.clone()));
            }
        }

        let mut recovered = Vec::new();
        for (_, entry) in latest_by_step {
            if entry.state == "executing" {
                let rec = JournalEntry {
                    state: "needs_recovery".to_owned(),
                    updated_at_ms: now,
                    ..entry
                };
                append_journal_entry(&journal_path, &rec)?;
                recovered.push(rec);
            }
        }
        journal.extend(recovered);

        if journal.len() >= JOURNAL_COMPACT_THRESHOLD_ENTRIES {
            let compacted = compact_journal_entries(&journal, JOURNAL_RETAIN_TERMINAL_ENTRIES);
            if compacted.len() < journal.len() {
                rewrite_journal_atomic(&journal_path, &compacted)?;
                journal = compacted;
            }
        }

        let mut audit = VecDeque::with_capacity(MAX_AUDIT_EVENTS.min(128));
        if torn_tail_quarantined {
            push_audit(
                &mut audit,
                make_audit_event(
                    "ld-agent",
                    "journal.torn_tail_quarantined",
                    None,
                    "quarantined",
                ),
            );
        }

        Ok(Self {
            authorizer,
            registry: Arc::new(registry),
            op_registry: None,
            backup_store: None,
            config_root: None,
            state: Arc::new(Mutex::new(AgentState {
                journal_path,
                journal,
                tokens: HashMap::new(),
                audit,
            })),
        })
    }

    /// Returns static agent metadata and currently registered allowlisted operation IDs.
    pub fn get_agent_info(&self) -> AgentInfoResponse {
        let mut capabilities: Vec<String> = self.registry.keys().cloned().collect();
        capabilities.sort();
        AgentInfoResponse {
            protocol_version: PROTOCOL_VERSION,
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            capabilities,
        }
    }

    /// Returns bounded read-only system snapshot placeholder (no shell execution).
    ///
    /// # Errors
    /// Returns [`ErrorCode::InvalidArgument`] if `categories` exceeds the limit or contains invalid identifiers.
    pub fn get_system_snapshot(&self, categories: &[String]) -> Result<Value, AppError> {
        if categories.len() > MAX_SNAPSHOT_CATEGORIES
            || categories.iter().any(|c| !is_valid_operation_id(c))
        {
            return Err(agent_error(
                ErrorCode::InvalidArgument,
                "Snapshot categories exceed limits or contain invalid characters.",
            ));
        }
        Ok(json!({
            "requested_categories": categories,
            "operations_registered": self.registry.len(),
            "mode": if self.registry.is_empty() { "foundation_read_only" } else { "allowlisted_ops" }
        }))
    }

    /// Validates an operation ID strictly against the compiled allowlist (non-mutating).
    pub fn check_operation(&self, req: &CheckOperationRequest) -> CheckOperationResponse {
        if !is_valid_operation_id(&req.operation_id) {
            return CheckOperationResponse {
                allowed: false,
                risk: RepairRisk::Critical,
                reasons: vec!["Invalid operation identifier format.".to_owned()],
                requires_backup: true,
            };
        }
        if let Some(spec) = self.registry.get(&req.operation_id) {
            return CheckOperationResponse {
                allowed: true,
                risk: spec.risk,
                reasons: Vec::new(),
                requires_backup: spec.requires_backup,
            };
        }
        CheckOperationResponse {
            allowed: false,
            risk: RepairRisk::Critical,
            reasons: vec![format!(
                "Operation '{}' is not registered in the privileged agent allowlist.",
                req.operation_id
            )],
            requires_backup: true,
        }
    }

    /// Validates an operation against the compiled allowlist, strict argument schema,
    /// and non-mutating operation preflight (when backed by a live [`OperationRegistry`]).
    ///
    /// Note: Local unauthenticated `CheckOperation` preflight is an intentional trade-off:
    /// it performs no mutations, redacts failure reasons, and is capped by a 5-second timeout
    /// on the D-Bus handler (`PREFLIGHT_TIMEOUT`).
    pub async fn check_operation_with_preflight(
        &self,
        req: &CheckOperationRequest,
    ) -> CheckOperationResponse {
        let base = self.check_operation(req);
        if !base.allowed {
            return base;
        }
        let Some(op_registry) = &self.op_registry else {
            return base;
        };
        if let Err(err) = op_registry.validate_operation_call(&req.operation_id, &req.arguments) {
            return CheckOperationResponse {
                allowed: false,
                risk: base.risk,
                reasons: vec![redact_text(&err.message).0],
                requires_backup: base.requires_backup,
            };
        }
        let op = match op_registry.get(&req.operation_id) {
            Ok(op) => op,
            Err(err) => {
                return CheckOperationResponse {
                    allowed: false,
                    risk: base.risk,
                    reasons: vec![redact_text(&err.message).0],
                    requires_backup: base.requires_backup,
                };
            }
        };
        let ctx = self.build_operation_context(RepairTransactionId::new(), RepairStepId::new());
        match op.preflight(&req.arguments, &ctx).await {
            Ok(preflight) => CheckOperationResponse {
                allowed: preflight.allowed,
                risk: base.risk,
                reasons: preflight
                    .reasons
                    .into_iter()
                    .map(|r| redact_text(&r).0)
                    .collect(),
                requires_backup: base.requires_backup || preflight.requires_backup,
            },
            Err(err) => CheckOperationResponse {
                allowed: false,
                risk: base.risk,
                reasons: vec![redact_text(&err.message).0],
                requires_backup: base.requires_backup,
            },
        }
    }

    /// Authorizes a plan digest + exact allowlisted operation set via explicit Polkit action IDs.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument`, `UnsafeOperation`, `NotFound`, `PermissionDenied`, or `RateLimited`.
    pub async fn authorize_plan(
        &self,
        bus_sender: &str,
        req: &AuthorizePlanRequest,
    ) -> Result<AuthorizePlanResponse, AppError> {
        validate_sender(bus_sender)?;
        if !is_valid_plan_digest(&req.plan_digest) {
            return Err(agent_error(
                ErrorCode::InvalidArgument,
                "plan_digest must be canonical 'sha256:<64 lowercase hex>'.",
            ));
        }
        if req.operation_ids.is_empty() || req.operation_ids.len() > MAX_PLAN_OPERATIONS {
            return Err(agent_error(
                ErrorCode::InvalidArgument,
                "operation_ids must contain 1..=64 entries.",
            ));
        }

        // Strict allowlist lookup BEFORE calling Polkit or recording unbounded strings.
        let mut unique_ops = HashSet::with_capacity(req.operation_ids.len());
        let mut op_counts: HashMap<String, usize> = HashMap::with_capacity(req.operation_ids.len());
        let mut specs = Vec::with_capacity(req.operation_ids.len());
        for op_id in &req.operation_ids {
            if !is_valid_operation_id(op_id) {
                self.record_audit(bus_sender, "authorization.invalid_op", None, "rejected");
                return Err(agent_error(
                    ErrorCode::UnsafeOperation,
                    "Operation ID failed strict ASCII allowlist format check.",
                ));
            }
            let Some(spec) = self.registry.get(op_id) else {
                self.record_audit(
                    bus_sender,
                    "authorization.unregistered",
                    Some(op_id),
                    "rejected",
                );
                return Err(agent_error(
                    ErrorCode::NotFound,
                    "Requested operation is not registered in the privileged agent allowlist.",
                ));
            };
            *op_counts.entry(op_id.clone()).or_insert(0) += 1;
            if unique_ops.insert(op_id.clone()) {
                specs.push(spec);
            }
        }

        for spec in &specs {
            if self
                .authorizer
                .authorize(bus_sender, &spec.polkit_action_id)
                .await
                != AuthorizationDecision::Authorized
            {
                self.record_audit(bus_sender, "authorization.denied", Some(&spec.id), "denied");
                return Err(agent_error(
                    ErrorCode::PermissionDenied,
                    "Authorization was denied for this operation.",
                ));
            }
        }

        let token = Uuid::new_v4().to_string();
        let token_ttl = self.compute_plan_token_ttl(&op_counts);
        let now_instant = Instant::now();
        let expires_at = now_instant + token_ttl;
        let expires_at_ms = now_unix_millis()
            .saturating_add(i64::try_from(token_ttl.as_millis()).unwrap_or(60_000));

        let mut guard = self.lock_state()?;
        guard.tokens.retain(|_, v| v.expires_at > now_instant);
        if guard.tokens.len() >= MAX_ACTIVE_TOKENS {
            return Err(agent_error(
                ErrorCode::RateLimited,
                "Too many active authorization capabilities; retry shortly.",
            ));
        }

        let allowed_rollback_counts = self.build_rollback_counts(&op_counts);

        guard.tokens.insert(
            token.clone(),
            CapabilityToken {
                bus_sender: bus_sender.to_owned(),
                plan_digest: req.plan_digest.clone(),
                remaining_exec_counts: op_counts,
                allowed_rollback_counts,
                expires_at,
            },
        );
        for spec in &specs {
            push_audit(
                &mut guard.audit,
                make_audit_event(
                    bus_sender,
                    "authorization.granted",
                    Some(&spec.id),
                    "allowed",
                ),
            );
        }

        Ok(AuthorizePlanResponse {
            authorization_token: token,
            expires_at_ms,
        })
    }

    /// Revalidates sender, capability token, plan digest, and allowlist before executing an operation.
    ///
    /// # Errors
    ///
    /// Fails closed with `InvalidArgument`, `UnsafeOperation`, `AuthorizationExpired`, `PermissionDenied`, or `NotFound`.
    pub async fn execute_operation(
        &self,
        bus_sender: &str,
        req: &ExecuteOperationRequest,
    ) -> Result<ExecuteOperationResponse, AppError> {
        validate_sender(bus_sender)?;
        if !is_valid_operation_id(&req.operation_id) {
            return Err(agent_error(
                ErrorCode::UnsafeOperation,
                "Invalid operation identifier format.",
            ));
        }

        let Some(op_registry) = &self.op_registry else {
            self.consume_and_verify_token(
                bus_sender,
                &req.authorization_token,
                &req.plan_digest,
                &req.operation_id,
                TokenUse::Execute,
            )?;
            self.record_audit(
                bus_sender,
                "operation.unregistered",
                Some(&req.operation_id),
                "rejected",
            );
            return Err(agent_error(
                ErrorCode::NotFound,
                "No execution handlers are registered in this agent milestone.",
            ));
        };

        let tx_id = parse_transaction_id(&req.transaction_id)?;
        let step_id = parse_step_id(&req.step_id)?;
        self.consume_and_verify_token(
            bus_sender,
            &req.authorization_token,
            &req.plan_digest,
            &req.operation_id,
            TokenUse::Execute,
        )?;

        let op = op_registry.get(&req.operation_id)?;
        let _ = op_registry.validate_operation_call(&req.operation_id, &req.arguments)?;
        self.append_journal(
            bus_sender,
            &req.transaction_id,
            &req.step_id,
            &req.operation_id,
            "executing",
        )?;

        let ctx = self.build_operation_context(tx_id, step_id);
        match op.execute(&req.arguments, &ctx).await {
            Ok(result) => {
                self.append_journal(
                    bus_sender,
                    &req.transaction_id,
                    &req.step_id,
                    &req.operation_id,
                    "succeeded",
                )?;
                self.record_audit(
                    bus_sender,
                    "operation.succeeded",
                    Some(&req.operation_id),
                    "allowed",
                );
                Ok(ExecuteOperationResponse {
                    summary: result.summary,
                    changed_resources: result.changed_resources,
                    rollback_handle: result.rollback_handle,
                })
            }
            Err(err) => {
                let _ = self.append_journal(
                    bus_sender,
                    &req.transaction_id,
                    &req.step_id,
                    &req.operation_id,
                    "failed",
                );
                self.record_audit(
                    bus_sender,
                    "operation.failed",
                    Some(&req.operation_id),
                    "failed",
                );
                Err(err)
            }
        }
    }

    /// Sender-scoped read-only postcondition verification check against the live operation registry.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument`, `UnsafeOperation`, `NotFound`, `PermissionDenied`, or `CapabilityUnavailable`.
    pub async fn verify_operation(
        &self,
        bus_sender: &str,
        req: &VerifyOperationRequest,
    ) -> Result<bool, AppError> {
        validate_sender(bus_sender)?;
        if !is_valid_operation_id(&req.operation_id) {
            return Err(agent_error(
                ErrorCode::UnsafeOperation,
                "Invalid operation identifier format.",
            ));
        }

        let Some(op_registry) = &self.op_registry else {
            return Err(agent_error(
                ErrorCode::NotFound,
                "Operation is not registered for verification.",
            ));
        };

        let tx_id = parse_transaction_id(&req.transaction_id)?;
        let allow_unexecuted_readonly = op_registry.get(&req.operation_id).is_ok_and(|op| {
            let meta = op.metadata();
            meta.risk == RepairRisk::Informational && meta.supports_verification
        });
        self.verify_transaction_owner(
            bus_sender,
            &req.transaction_id,
            &req.operation_id,
            allow_unexecuted_readonly,
        )?;

        let op = op_registry.get(&req.operation_id)?;
        if !op.metadata().supports_verification {
            return Err(agent_error(
                ErrorCode::CapabilityUnavailable,
                "Operation does not support independent postcondition verification.",
            ));
        }
        let _ = op_registry.validate_operation_call(&req.operation_id, &req.arguments)?;
        let ctx = self.build_operation_context(tx_id, RepairStepId::new());
        op.verify(&req.arguments, &ctx).await
    }

    /// Rolls back an authorized operation using a redacted handle.
    ///
    /// # Errors
    ///
    /// Fails closed with `InvalidArgument`, `UnsafeOperation`, `AuthorizationExpired`, `PermissionDenied`, or `NotFound`.
    pub async fn rollback_operation(
        &self,
        bus_sender: &str,
        req: &RollbackOperationRequest,
    ) -> Result<(), AppError> {
        validate_sender(bus_sender)?;
        if !is_valid_operation_id(&req.operation_id) {
            return Err(agent_error(
                ErrorCode::UnsafeOperation,
                "Invalid operation identifier format.",
            ));
        }

        let Some(op_registry) = &self.op_registry else {
            self.consume_and_verify_token(
                bus_sender,
                &req.authorization_token,
                &req.plan_digest,
                &req.operation_id,
                TokenUse::Rollback,
            )?;
            self.record_audit(
                bus_sender,
                "rollback.unregistered",
                Some(&req.operation_id),
                "rejected",
            );
            return Err(agent_error(
                ErrorCode::NotFound,
                "No rollback handlers are registered in this agent milestone.",
            ));
        };

        let tx_id = parse_transaction_id(&req.transaction_id)?;
        self.consume_and_verify_token(
            bus_sender,
            &req.authorization_token,
            &req.plan_digest,
            &req.operation_id,
            TokenUse::Rollback,
        )?;

        let op = op_registry.get(&req.operation_id)?;
        self.append_journal(
            bus_sender,
            &req.transaction_id,
            "rollback",
            &req.operation_id,
            "executing",
        )?;

        let ctx = self.build_operation_context(tx_id, RepairStepId::new());
        match op.rollback(&req.handle, &ctx).await {
            Ok(()) => {
                self.append_journal(
                    bus_sender,
                    &req.transaction_id,
                    "rollback",
                    &req.operation_id,
                    "rolled_back",
                )?;
                self.record_audit(
                    bus_sender,
                    "rollback.succeeded",
                    Some(&req.operation_id),
                    "allowed",
                );
                Ok(())
            }
            Err(err) => {
                let _ = self.append_journal(
                    bus_sender,
                    &req.transaction_id,
                    "rollback",
                    &req.operation_id,
                    "failed",
                );
                self.record_audit(
                    bus_sender,
                    "rollback.failed",
                    Some(&req.operation_id),
                    "failed",
                );
                Err(err)
            }
        }
    }

    /// Reads the recovered or live journal state for a transaction owned by `bus_sender`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument` on empty sender.
    pub fn get_operation_status(&self, bus_sender: &str, tx_id: &str) -> Result<Value, AppError> {
        validate_sender(bus_sender)?;
        let guard = self.lock_state()?;
        let entries: Vec<&JournalEntry> = guard
            .journal
            .iter()
            .filter(|e| e.transaction_id == tx_id && e.owner_sender == bus_sender)
            .collect();
        Ok(json!({ "transaction_id": tx_id, "entries": entries }))
    }

    /// Records an idempotent safe-boundary cancellation request for a transaction owned by `bus_sender`.
    pub fn cancel_transaction(&self, bus_sender: &str, tx_id: &str) -> bool {
        if validate_sender(bus_sender).is_err() {
            return false;
        }
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        let owned: Vec<&JournalEntry> = guard
            .journal
            .iter()
            .filter(|e| e.transaction_id == tx_id && e.owner_sender == bus_sender)
            .collect();
        if owned.is_empty() {
            return false;
        }
        let mut latest_by_step: Vec<JournalEntry> = Vec::new();
        let mut step_idx: HashMap<&str, usize> = HashMap::new();
        for entry in &owned {
            if let Some(&idx) = step_idx.get(entry.step_id.as_str()) {
                latest_by_step[idx] = (*entry).clone();
            } else {
                step_idx.insert(entry.step_id.as_str(), latest_by_step.len());
                latest_by_step.push((*entry).clone());
            }
        }
        let active_steps: Vec<JournalEntry> = latest_by_step
            .into_iter()
            .filter(|e| {
                !matches!(
                    e.state.as_str(),
                    "cancelled" | "succeeded" | "failed" | "rolled_back"
                )
            })
            .collect();
        if active_steps.is_empty() {
            return false;
        }
        let now = now_unix_millis();
        let mut appended = Vec::with_capacity(active_steps.len());
        let mut write_failed = false;
        for active in active_steps {
            let rec = JournalEntry {
                transaction_id: tx_id.to_owned(),
                step_id: active.step_id,
                operation_id: "transaction.cancel".to_owned(),
                state: "cancelled".to_owned(),
                updated_at_ms: now,
                owner_sender: bus_sender.to_owned(),
            };
            if append_journal_entry(&guard.journal_path, &rec).is_err() {
                write_failed = true;
                break;
            }
            appended.push(rec);
        }
        if appended.is_empty() {
            return false;
        }
        guard.journal.extend(appended);
        push_audit(
            &mut guard.audit,
            make_audit_event(
                bus_sender,
                "transaction.cancelled",
                None,
                if write_failed {
                    "partial_failure"
                } else {
                    "allowed"
                },
            ),
        );
        true
    }

    /// Returns a cursor-paginated slice of append-only audit events belonging to `bus_sender`.
    pub fn get_audit_events(&self, bus_sender: &str, cursor: u64, limit: u32) -> AuditPage {
        if validate_sender(bus_sender).is_err() {
            return AuditPage {
                items: Vec::new(),
                next_cursor: None,
            };
        }
        let Ok(guard) = self.state.lock() else {
            return AuditPage {
                items: Vec::new(),
                next_cursor: None,
            };
        };
        let owned: Vec<AgentAuditEvent> = guard
            .audit
            .iter()
            .filter(|ev| ev.actor == bus_sender)
            .cloned()
            .collect();
        let start = usize::try_from(cursor).unwrap_or(usize::MAX);
        let page_size = usize::try_from(limit)
            .unwrap_or(50)
            .clamp(1, MAX_AUDIT_PAGE_LIMIT);
        if start >= owned.len() {
            return AuditPage {
                items: Vec::new(),
                next_cursor: None,
            };
        }
        let end = start.saturating_add(page_size).min(owned.len());
        let next_cursor = (end < owned.len()).then_some(u64::try_from(end).unwrap_or(0));
        AuditPage {
            items: owned[start..end].to_vec(),
            next_cursor,
        }
    }

    /// Lists all durable journal entries (including entries recovered as `"needs_recovery"`).
    pub fn journal_entries(&self) -> Vec<JournalEntry> {
        let Ok(guard) = self.state.lock() else {
            return Vec::new();
        };
        guard.journal.clone()
    }

    /// Builds a D-Bus interface adapter bound to this [`AgentCore`].
    pub fn into_dbus_interface(self) -> AgentDbusInterface {
        AgentDbusInterface {
            core: self,
            limiter: Arc::new(RequestLimiter::new()),
        }
    }

    fn consume_and_verify_token(
        &self,
        bus_sender: &str,
        token: &str,
        plan_digest: &str,
        operation_id: &str,
        use_kind: TokenUse,
    ) -> Result<(), AppError> {
        let now = Instant::now();
        let mut guard = self.lock_state()?;
        let Some(entry) = guard.tokens.get_mut(token) else {
            push_audit(
                &mut guard.audit,
                make_audit_event(bus_sender, "authorization.invalid_token", None, "denied"),
            );
            return Err(agent_error(
                ErrorCode::AuthorizationExpired,
                "Authorization capability is missing, expired, or already used.",
            ));
        };
        if now > entry.expires_at {
            guard.tokens.remove(token);
            push_audit(
                &mut guard.audit,
                make_audit_event(bus_sender, "authorization.expired", None, "denied"),
            );
            return Err(agent_error(
                ErrorCode::AuthorizationExpired,
                "Authorization capability has expired.",
            ));
        }
        if entry.bus_sender != bus_sender || entry.plan_digest != plan_digest {
            guard.tokens.remove(token);
            push_audit(
                &mut guard.audit,
                make_audit_event(
                    bus_sender,
                    "authorization.mismatch",
                    Some(operation_id),
                    "denied",
                ),
            );
            return Err(agent_error(
                ErrorCode::PermissionDenied,
                "Authorization capability does not match caller, plan digest, or operation.",
            ));
        }

        let (primary, other) = match use_kind {
            TokenUse::Execute => (
                &mut entry.remaining_exec_counts,
                &entry.allowed_rollback_counts,
            ),
            TokenUse::Rollback => (
                &mut entry.allowed_rollback_counts,
                &entry.remaining_exec_counts,
            ),
        };
        let Some(count) = primary.get_mut(operation_id) else {
            let was_authorized =
                matches!(use_kind, TokenUse::Execute) && other.contains_key(operation_id);
            guard.tokens.remove(token);
            let (event, code, msg) = if was_authorized {
                (
                    "authorization.exhausted",
                    ErrorCode::AuthorizationExpired,
                    "Authorization capability has no remaining uses for this operation.",
                )
            } else {
                (
                    "authorization.mismatch",
                    ErrorCode::PermissionDenied,
                    "Authorization capability does not match caller, plan digest, or operation.",
                )
            };
            push_audit(
                &mut guard.audit,
                make_audit_event(bus_sender, event, Some(operation_id), "denied"),
            );
            return Err(agent_error(code, msg));
        };

        *count -= 1;
        if *count == 0 {
            primary.remove(operation_id);
        }
        if entry.remaining_exec_counts.is_empty() && entry.allowed_rollback_counts.is_empty() {
            guard.tokens.remove(token);
        }
        Ok(())
    }

    fn compute_plan_token_ttl(&self, op_counts: &HashMap<String, usize>) -> Duration {
        let Some(op_registry) = &self.op_registry else {
            return TOKEN_TTL;
        };
        let total_op_secs = op_counts.iter().fold(0_u64, |acc, (op_id, &count)| {
            let op_secs = op_registry
                .get(op_id)
                .map_or(0, |op| u64::from(op.metadata().timeout_seconds));
            let count_u64 = u64::try_from(count).unwrap_or(u64::MAX);
            acc.saturating_add(op_secs.saturating_mul(count_u64))
        });
        Duration::from_secs(total_op_secs)
            .saturating_add(TOKEN_ROLLBACK_BUFFER)
            .clamp(TOKEN_TTL, MAX_TOKEN_TTL)
    }

    fn build_rollback_counts(&self, op_counts: &HashMap<String, usize>) -> HashMap<String, usize> {
        let Some(op_registry) = &self.op_registry else {
            return op_counts.clone();
        };
        op_counts
            .iter()
            .filter(|(op_id, _)| {
                op_registry
                    .get(op_id)
                    .is_ok_and(|op| op.metadata().rollback_supported)
            })
            .map(|(op_id, &count)| (op_id.clone(), count))
            .collect()
    }

    fn verify_transaction_owner(
        &self,
        bus_sender: &str,
        tx_id: &str,
        op_id: &str,
        allow_unexecuted_readonly: bool,
    ) -> Result<(), AppError> {
        let mut guard = self.lock_state()?;
        let mut found_any = false;
        let mut all_match_sender = true;
        let mut found_op = false;
        for entry in &guard.journal {
            if entry.transaction_id == tx_id {
                found_any = true;
                if entry.owner_sender != bus_sender {
                    all_match_sender = false;
                }
                if entry.operation_id == op_id {
                    found_op = true;
                }
            }
        }
        if !found_any {
            return Err(agent_error(
                ErrorCode::NotFound,
                "No journaled transaction found for verification.",
            ));
        }
        if !all_match_sender {
            push_audit(
                &mut guard.audit,
                make_audit_event(bus_sender, "verify.forbidden", Some(op_id), "denied"),
            );
            return Err(agent_error(
                ErrorCode::PermissionDenied,
                "Caller does not own this transaction.",
            ));
        }
        if !found_op && !allow_unexecuted_readonly {
            return Err(agent_error(
                ErrorCode::NotFound,
                "Operation was not executed in this transaction.",
            ));
        }
        Ok(())
    }

    fn append_journal(
        &self,
        bus_sender: &str,
        transaction_id: &str,
        step_id: &str,
        operation_id: &str,
        state: &str,
    ) -> Result<(), AppError> {
        let entry = JournalEntry {
            transaction_id: transaction_id.to_owned(),
            step_id: step_id.to_owned(),
            operation_id: operation_id.to_owned(),
            state: state.to_owned(),
            updated_at_ms: now_unix_millis(),
            owner_sender: bus_sender.to_owned(),
        };
        let mut guard = self.lock_state()?;
        if guard.journal.iter().any(|existing| {
            existing.transaction_id == transaction_id && existing.owner_sender != bus_sender
        }) {
            push_audit(
                &mut guard.audit,
                make_audit_event(
                    bus_sender,
                    "transaction.ownership_conflict",
                    Some(operation_id),
                    "denied",
                ),
            );
            return Err(agent_error(
                ErrorCode::PermissionDenied,
                "Transaction identifier belongs to a different caller.",
            ));
        }
        append_journal_entry(&guard.journal_path, &entry)?;
        guard.journal.push(entry);
        if guard.journal.len() >= JOURNAL_COMPACT_THRESHOLD_ENTRIES {
            let compacted =
                compact_journal_entries(&guard.journal, JOURNAL_RETAIN_TERMINAL_ENTRIES);
            if compacted.len() < guard.journal.len() {
                match rewrite_journal_atomic(&guard.journal_path, &compacted) {
                    Ok(()) => guard.journal = compacted,
                    Err(_) => push_audit(
                        &mut guard.audit,
                        make_audit_event(
                            "ld-agent",
                            "journal.compaction_failed",
                            Some(operation_id),
                            "failed",
                        ),
                    ),
                }
            }
        }
        Ok(())
    }

    fn build_operation_context(
        &self,
        transaction_id: RepairTransactionId,
        step_id: RepairStepId,
    ) -> OperationContext {
        OperationContext {
            transaction_id,
            step_id,
            correlation_id: transaction_id.to_string(),
            backup_store: self.backup_store.clone(),
            config_root: self.config_root.clone(),
            now: UnixMillis(now_unix_millis()),
        }
    }

    fn record_audit(&self, actor: &str, event_type: &str, op_id: Option<&str>, outcome: &str) {
        if let Ok(mut guard) = self.state.lock() {
            push_audit(
                &mut guard.audit,
                make_audit_event(actor, event_type, op_id, outcome),
            );
        }
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, AgentState>, AppError> {
        self.state
            .lock()
            .map_err(|_| agent_error(ErrorCode::InternalError, "Agent state lock poisoned."))
    }
}

struct ConcurrencyLane {
    semaphore: Arc<Semaphore>,
    per_sender: Arc<Mutex<HashMap<String, usize>>>,
    max_per_sender: usize,
}

impl ConcurrencyLane {
    fn new(max_total: usize, max_per_sender: usize) -> Self {
        Self {
            semaphore: Arc::new(Semaphore::new(max_total)),
            per_sender: Arc::new(Mutex::new(HashMap::new())),
            max_per_sender,
        }
    }

    fn try_acquire(&self, sender: &str) -> Option<PermitGuard> {
        let permit = Arc::clone(&self.semaphore).try_acquire_owned().ok()?;
        let tracked_sender = if sender.is_empty() {
            None
        } else {
            let Ok(mut counts) = self.per_sender.lock() else {
                return None;
            };
            let current = counts.get(sender).copied().unwrap_or(0);
            if current >= self.max_per_sender {
                return None;
            }
            counts.insert(sender.to_owned(), current + 1);
            Some(sender.to_owned())
        };
        Some(PermitGuard {
            _permit: permit,
            per_sender: Arc::clone(&self.per_sender),
            sender: tracked_sender,
        })
    }
}

struct PermitGuard {
    _permit: tokio::sync::OwnedSemaphorePermit,
    per_sender: Arc<Mutex<HashMap<String, usize>>>,
    sender: Option<String>,
}

impl Drop for PermitGuard {
    fn drop(&mut self) {
        if let Some(sender) = self.sender.take() {
            let mut counts = self
                .per_sender
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(count) = counts.get_mut(&sender) {
                *count = count.saturating_sub(1);
                if *count == 0 {
                    counts.remove(&sender);
                }
            }
        }
    }
}

/// Separate global and per-sender concurrency limits so `AuthorizePlan` cannot starve general RPCs.
struct RequestLimiter {
    general: ConcurrencyLane,
    auth: ConcurrencyLane,
}

impl RequestLimiter {
    fn new() -> Self {
        Self {
            general: ConcurrencyLane::new(MAX_CONCURRENT_REQUESTS, MAX_IN_FLIGHT_PER_SENDER),
            auth: ConcurrencyLane::new(
                MAX_CONCURRENT_AUTHORIZATIONS,
                MAX_IN_FLIGHT_AUTH_PER_SENDER,
            ),
        }
    }

    fn try_acquire(&self, sender: &str) -> Option<PermitGuard> {
        self.general.try_acquire(sender)
    }

    fn try_acquire_auth(&self, sender: &str) -> Option<PermitGuard> {
        self.auth.try_acquire(sender)
    }
}

#[allow(missing_docs, clippy::unused_async)]
mod dbus_iface {
    use super::{
        AgentCore, Arc, AuditQueryRequest, AuthorizePlanRequest, CheckOperationRequest,
        CheckOperationResponse, ErrorCode, ExecuteOperationRequest, MAX_PAYLOAD_BYTES,
        PREFLIGHT_TIMEOUT, RepairRisk, RequestLimiter, RollbackOperationRequest, SnapshotRequest,
        TransactionIdRequest, VerifyOperationRequest, agent_error, decode_request, encode_err,
        encode_ok, header_sender, json,
    };

    /// `zbus` D-Bus object exposing the 10 canonical `ADR-011` methods and 3 signals.
    pub struct AgentDbusInterface {
        pub(super) core: AgentCore,
        pub(super) limiter: Arc<RequestLimiter>,
    }

    #[zbus::interface(name = "org.linuxdoctor.Agent1")]
    impl AgentDbusInterface {
        async fn get_agent_info(&self, raw_request: String) -> String {
            let Some(_permit) = self.limiter.try_acquire("") else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<serde_json::Value>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => encode_ok(req.request_id, self.core.get_agent_info()),
                Err(err) => encode_err(err),
            }
        }

        async fn get_system_snapshot(&self, raw_request: String) -> String {
            let Some(_permit) = self.limiter.try_acquire("") else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<SnapshotRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => match self.core.get_system_snapshot(&req.payload.categories) {
                    Ok(val) => encode_ok(req.request_id, val),
                    Err(err) => encode_err(err),
                },
                Err(err) => encode_err(err),
            }
        }

        async fn check_operation(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            let Some(_permit) = self.limiter.try_acquire(&sender) else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<CheckOperationRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => {
                    let response = match tokio::time::timeout(
                        PREFLIGHT_TIMEOUT,
                        self.core.check_operation_with_preflight(&req.payload),
                    )
                    .await
                    {
                        Ok(res) => res,
                        Err(_) => CheckOperationResponse {
                            allowed: false,
                            risk: RepairRisk::Critical,
                            reasons: vec!["Operation preflight timed out.".to_owned()],
                            requires_backup: true,
                        },
                    };
                    encode_ok(req.request_id, response)
                }
                Err(err) => encode_err(err),
            }
        }

        async fn authorize_plan(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            let Some(_permit) = self.limiter.try_acquire_auth(&sender) else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<AuthorizePlanRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => match self.core.authorize_plan(&sender, &req.payload).await {
                    Ok(data) => encode_ok(req.request_id, data),
                    Err(err) => encode_err(err),
                },
                Err(err) => encode_err(err),
            }
        }

        async fn execute_operation(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            let Some(_permit) = self.limiter.try_acquire(&sender) else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<ExecuteOperationRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => match self.core.execute_operation(&sender, &req.payload).await {
                    Ok(data) => encode_ok(req.request_id, data),
                    Err(err) => encode_err(err),
                },
                Err(err) => encode_err(err),
            }
        }

        async fn verify_operation(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            let Some(_permit) = self.limiter.try_acquire(&sender) else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<VerifyOperationRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => match self.core.verify_operation(&sender, &req.payload).await {
                    Ok(passed) => encode_ok(req.request_id, passed),
                    Err(err) => encode_err(err),
                },
                Err(err) => encode_err(err),
            }
        }

        async fn rollback_operation(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            let Some(_permit) = self.limiter.try_acquire(&sender) else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<RollbackOperationRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => match self.core.rollback_operation(&sender, &req.payload).await {
                    Ok(()) => encode_ok(req.request_id, json!({ "rolled_back": true })),
                    Err(err) => encode_err(err),
                },
                Err(err) => encode_err(err),
            }
        }

        async fn get_operation_status(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            let Some(_permit) = self.limiter.try_acquire(&sender) else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<TransactionIdRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => match self
                    .core
                    .get_operation_status(&sender, &req.payload.transaction_id)
                {
                    Ok(status) => encode_ok(req.request_id, status),
                    Err(err) => encode_err(err),
                },
                Err(err) => encode_err(err),
            }
        }

        async fn cancel_transaction(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            let Some(_permit) = self.limiter.try_acquire(&sender) else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<TransactionIdRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => encode_ok(
                    req.request_id,
                    self.core
                        .cancel_transaction(&sender, &req.payload.transaction_id),
                ),
                Err(err) => encode_err(err),
            }
        }

        async fn get_audit_events(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            let Some(_permit) = self.limiter.try_acquire(&sender) else {
                return encode_err(agent_error(ErrorCode::RateLimited, "Agent is busy."));
            };
            match decode_request::<AuditQueryRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => encode_ok(
                    req.request_id,
                    self.core
                        .get_audit_events(&sender, req.payload.cursor, req.payload.limit),
                ),
                Err(err) => encode_err(err),
            }
        }

        #[zbus(signal)]
        async fn operation_progress(
            emitter: &zbus::object_server::SignalEmitter<'_>,
            transaction_id: &str,
            step_id: &str,
            phase: &str,
            percent: u32,
        ) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn operation_completed(
            emitter: &zbus::object_server::SignalEmitter<'_>,
            transaction_id: &str,
            result_json: &str,
        ) -> zbus::Result<()>;

        #[zbus(signal)]
        async fn agent_state_changed(
            emitter: &zbus::object_server::SignalEmitter<'_>,
            state: &str,
        ) -> zbus::Result<()>;
    }
}

pub use dbus_iface::AgentDbusInterface;

/// Re-exported audit event type for convenience.
pub type AuditEventRecord = AgentAuditEvent;

fn parse_transaction_id(raw: &str) -> Result<RepairTransactionId, AppError> {
    let uuid = Uuid::parse_str(raw)
        .map_err(|_| agent_error(ErrorCode::InvalidArgument, "transaction_id must be a UUID."))?;
    if uuid.to_string() != raw {
        return Err(agent_error(
            ErrorCode::InvalidArgument,
            "transaction_id must be a canonical lowercase hyphenated UUID.",
        ));
    }
    Ok(RepairTransactionId(uuid))
}

fn parse_step_id(raw: &str) -> Result<RepairStepId, AppError> {
    let uuid = Uuid::parse_str(raw)
        .map_err(|_| agent_error(ErrorCode::InvalidArgument, "step_id must be a UUID."))?;
    if uuid.to_string() != raw {
        return Err(agent_error(
            ErrorCode::InvalidArgument,
            "step_id must be a canonical lowercase hyphenated UUID.",
        ));
    }
    Ok(RepairStepId(uuid))
}

fn validate_sender(bus_sender: &str) -> Result<(), AppError> {
    if bus_sender.trim().is_empty() {
        return Err(agent_error(
            ErrorCode::InvalidArgument,
            "Verified D-Bus sender identity is required.",
        ));
    }
    Ok(())
}

fn push_audit(buffer: &mut VecDeque<AgentAuditEvent>, event: AgentAuditEvent) {
    if buffer.len() >= MAX_AUDIT_EVENTS {
        buffer.pop_front();
    }
    buffer.push_back(event);
}

fn header_sender(header: &zbus::message::Header<'_>) -> String {
    header
        .sender()
        .map_or_else(String::new, |s| s.as_str().to_owned())
}

fn encode_ok<T: Serialize>(request_id: String, data: T) -> String {
    let env = ResponseEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id,
        ok: true,
        data: Some(data),
        error: None,
    };
    serde_json::to_string(&env).unwrap_or_else(|_| {
        r#"{"protocol_version":1,"request_id":"unknown","ok":false,"data":null,"error":{"code":"INTERNAL_ERROR","message":"Encoding failed.","retryable":false,"user_action":null,"correlation_id":"unknown","details":null}}"#
            .to_owned()
    })
}

fn encode_err(err: AppError) -> String {
    let env: ResponseEnvelope<Value> = ResponseEnvelope {
        protocol_version: PROTOCOL_VERSION,
        request_id: err.correlation_id.clone(),
        ok: false,
        data: None,
        error: Some(err),
    };
    serde_json::to_string(&env).unwrap_or_else(|_| {
        r#"{"protocol_version":1,"request_id":"unknown","ok":false,"data":null,"error":{"code":"INTERNAL_ERROR","message":"Encoding failed.","retryable":false,"user_action":null,"correlation_id":"unknown","details":null}}"#
            .to_owned()
    })
}

fn ensure_private_journal(path: &Path) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Journal path must include a parent directory.",
            )
        })?;

    if !parent.exists() {
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(parent)
            .map_err(|_| {
                agent_error(
                    ErrorCode::DatabaseUnavailable,
                    "Failed to create agent journal directory.",
                )
            })?;
    }

    // Open parent directory with O_NOFOLLOW | O_DIRECTORY | O_CLOEXEC and inspect the FD.
    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
        .open(parent)
        .map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Journal directory failed O_NOFOLLOW safety check.",
            )
        })?;
    let dir_meta = dir_file.metadata().map_err(|_| {
        agent_error(
            ErrorCode::DatabaseUnavailable,
            "Failed to inspect journal directory metadata.",
        )
    })?;
    if !dir_meta.is_dir() {
        return Err(agent_error(
            ErrorCode::DatabaseUnavailable,
            "Journal parent is not a directory.",
        ));
    }
    dir_file
        .set_permissions(fs::Permissions::from_mode(0o700))
        .map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to enforce 0700 permissions on journal directory.",
            )
        })?;

    let created = open_or_create_journal_file(path)?;
    if created {
        dir_file.sync_all().map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to fsync agent journal directory.",
            )
        })?;
    }
    Ok(())
}

fn open_or_create_journal_file(path: &Path) -> Result<bool, AppError> {
    let (file, created) = match OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
    {
        Ok(file) => (file, true),
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => {
            let file = OpenOptions::new()
                .read(true)
                .write(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .map_err(|_| {
                    agent_error(
                        ErrorCode::DatabaseUnavailable,
                        "Journal file failed O_NOFOLLOW safety check (symlink rejected).",
                    )
                })?;
            (file, false)
        }
        Err(_) => {
            return Err(agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to open or create agent journal file safely.",
            ));
        }
    };
    verify_regular_file_fd(&file)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))
        .map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to enforce 0600 on journal file.",
            )
        })?;
    Ok(created)
}

fn verify_regular_file_fd(file: &File) -> Result<(), AppError> {
    let meta = file.metadata().map_err(|_| {
        agent_error(
            ErrorCode::DatabaseUnavailable,
            "Failed to inspect journal file metadata.",
        )
    })?;
    if !meta.is_file() {
        return Err(agent_error(
            ErrorCode::DatabaseUnavailable,
            "Agent journal is not a regular file.",
        ));
    }
    if meta.len() > MAX_JOURNAL_BYTES {
        return Err(agent_error(
            ErrorCode::DatabaseUnavailable,
            "Agent journal exceeded maximum safe size.",
        ));
    }
    Ok(())
}

fn compact_journal_entries(entries: &[JournalEntry], retain_terminal: usize) -> Vec<JournalEntry> {
    let mut latest_state_by_step: HashMap<(&str, &str), &str> = HashMap::new();
    for entry in entries {
        latest_state_by_step.insert(
            (entry.transaction_id.as_str(), entry.step_id.as_str()),
            entry.state.as_str(),
        );
    }

    let active_txs: HashSet<&str> = latest_state_by_step
        .into_iter()
        .filter_map(|((tx_id, _), state)| {
            matches!(state, "executing" | "needs_recovery").then_some(tx_id)
        })
        .collect();

    let total_terminal = entries
        .iter()
        .filter(|entry| !active_txs.contains(entry.transaction_id.as_str()))
        .count();
    let mut terminal_to_skip = total_terminal.saturating_sub(retain_terminal);

    entries
        .iter()
        .filter(|entry| {
            if active_txs.contains(entry.transaction_id.as_str()) {
                true
            } else if terminal_to_skip > 0 {
                terminal_to_skip -= 1;
                false
            } else {
                true
            }
        })
        .cloned()
        .collect()
}

fn write_journal_entries(file: &mut File, entries: &[JournalEntry]) -> Result<(), AppError> {
    let mut total_bytes: u64 = 0;
    for entry in entries {
        let encoded = serde_json::to_string(entry).map_err(|_| {
            agent_error(ErrorCode::InternalError, "Failed to encode journal entry.")
        })?;
        let line_bytes = u64::try_from(encoded.len().saturating_add(1)).unwrap_or(u64::MAX);
        if line_bytes > MAX_JOURNAL_LINE_BYTES {
            return Err(agent_error(
                ErrorCode::DatabaseUnavailable,
                "Agent journal line exceeded maximum safe length.",
            ));
        }
        total_bytes = total_bytes.saturating_add(line_bytes);
        if total_bytes > MAX_JOURNAL_BYTES {
            return Err(agent_error(
                ErrorCode::DatabaseUnavailable,
                "Agent journal exceeded maximum safe size.",
            ));
        }
        writeln!(file, "{encoded}").map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to write temporary agent journal.",
            )
        })?;
    }
    Ok(())
}

fn rewrite_journal_atomic(path: &Path, entries: &[JournalEntry]) -> Result<(), AppError> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .ok_or_else(|| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Journal path must include a parent directory.",
            )
        })?;
    let mut tmp_name = path
        .file_name()
        .ok_or_else(|| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Journal path must include a file name.",
            )
        })?
        .to_os_string();
    tmp_name.push(format!(".tmp-{}", Uuid::new_v4()));
    let tmp_path = parent.join(tmp_name);

    let result = (|| -> Result<(), AppError> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&tmp_path)
            .map_err(|_| {
                agent_error(
                    ErrorCode::DatabaseUnavailable,
                    "Failed to create temporary agent journal file.",
                )
            })?;
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| {
                agent_error(
                    ErrorCode::DatabaseUnavailable,
                    "Failed to enforce 0600 on temporary journal file.",
                )
            })?;

        write_journal_entries(&mut file, entries)?;
        file.sync_data().map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to sync temporary agent journal.",
            )
        })?;
        drop(file);

        let dir_file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY | libc::O_CLOEXEC)
            .open(parent)
            .map_err(|_| {
                agent_error(
                    ErrorCode::DatabaseUnavailable,
                    "Journal directory failed O_NOFOLLOW safety check.",
                )
            })?;
        fs::rename(&tmp_path, path).map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to atomically replace agent journal.",
            )
        })?;
        dir_file.sync_all().map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to fsync agent journal directory.",
            )
        })?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

fn load_journal(path: &Path) -> Result<(Vec<JournalEntry>, bool), AppError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to open agent journal for recovery.",
            )
        })?;
    verify_regular_file_fd(&file)?;

    let mut reader = BufReader::new(file);
    let mut entries = Vec::new();
    let mut line_buf = String::new();
    let mut pending_malformed = false;
    loop {
        line_buf.clear();
        let read = (&mut reader)
            .take(MAX_JOURNAL_LINE_BYTES + 1)
            .read_line(&mut line_buf)
            .map_err(|_| {
                agent_error(
                    ErrorCode::DatabaseUnavailable,
                    "Failed to read agent journal line.",
                )
            })?;
        if read == 0 {
            break;
        }
        if u64::try_from(read).unwrap_or(u64::MAX) > MAX_JOURNAL_LINE_BYTES {
            return Err(agent_error(
                ErrorCode::DatabaseUnavailable,
                "Agent journal line exceeded maximum safe length.",
            ));
        }
        let trimmed = line_buf.trim();
        if trimmed.is_empty() {
            continue;
        }
        if pending_malformed {
            return Err(agent_error(
                ErrorCode::DatabaseUnavailable,
                "Agent journal contains malformed entry; refusing to replay mutations.",
            ));
        }
        if entries.len() >= MAX_JOURNAL_ENTRIES {
            return Err(agent_error(
                ErrorCode::DatabaseUnavailable,
                "Agent journal exceeded maximum entry limit.",
            ));
        }
        if let Ok(parsed) = serde_json::from_str::<JournalEntry>(trimmed) {
            entries.push(parsed);
        } else {
            pending_malformed = true;
        }
    }
    if pending_malformed {
        rewrite_journal_atomic(path, &entries)?;
        return Ok((entries, true));
    }
    Ok((entries, false))
}

fn append_journal_entry(path: &Path, entry: &JournalEntry) -> Result<(), AppError> {
    let mut file = OpenOptions::new()
        .append(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| agent_error(ErrorCode::DatabaseUnavailable, "Failed to open journal."))?;
    verify_regular_file_fd(&file)?;
    let encoded = serde_json::to_string(entry)
        .map_err(|_| agent_error(ErrorCode::InternalError, "Failed to encode journal entry."))?;
    writeln!(file, "{encoded}")
        .and_then(|()| file.sync_data())
        .map_err(|_| agent_error(ErrorCode::DatabaseUnavailable, "Failed to persist journal."))?;
    Ok(())
}

fn make_audit_event(
    actor: &str,
    event_type: &str,
    op_id: Option<&str>,
    outcome: &str,
) -> AgentAuditEvent {
    AgentAuditEvent {
        id: Uuid::new_v4().to_string(),
        actor: actor.to_owned(),
        event_type: event_type.to_owned(),
        operation_id: op_id.map(str::to_owned),
        outcome: outcome.to_owned(),
        created_at_ms: now_unix_millis(),
    }
}

fn now_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_millis()).ok())
        .unwrap_or(0)
}

fn agent_error(code: ErrorCode, message: &str) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable: false,
        user_action: None,
        correlation_id: "ld-agent".to_owned(),
        details: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn request_limiter_enforces_lane_and_per_sender_caps_and_cleans_up_on_drop() {
        let limiter = RequestLimiter::new();

        // General per-sender cap is 2; another sender still acquires cleanly.
        let g1 = limiter.try_acquire(":1.1").expect("first general permit");
        let g2 = limiter.try_acquire(":1.1").expect("second general permit");
        assert!(limiter.try_acquire(":1.1").is_none());
        let g_other = limiter.try_acquire(":1.2").expect("other sender permit");

        // Auth lane is isolated and capped at 1 per sender.
        let a1 = limiter.try_acquire_auth(":1.1").expect("first auth permit");
        assert!(limiter.try_acquire_auth(":1.1").is_none());

        // Dropping releases the slot and removes zero-count map entries.
        drop(g1);
        drop(g2);
        drop(g_other);
        assert!(limiter.general.per_sender.lock().unwrap().is_empty());

        drop(a1);
        assert!(limiter.auth.per_sender.lock().unwrap().is_empty());

        // Empty sender uses only the semaphore and does not insert into per_sender.
        let empty_guards: Vec<_> = (0..MAX_CONCURRENT_REQUESTS)
            .map(|_| limiter.try_acquire("").expect("empty sender permit"))
            .collect();
        assert!(limiter.try_acquire("").is_none());
        assert!(limiter.general.per_sender.lock().unwrap().is_empty());
        drop(empty_guards);

        // Filling the auth pool does not starve the general pool.
        let auth_guards: Vec<_> = (0..MAX_CONCURRENT_AUTHORIZATIONS)
            .map(|i| {
                limiter
                    .try_acquire_auth(&format!(":1.a{i}"))
                    .expect("auth pool permit")
            })
            .collect();
        assert!(limiter.try_acquire_auth(":1.extra").is_none());
        assert!(limiter.try_acquire(":1.extra").is_some());
        drop(auth_guards);
        assert!(limiter.auth.per_sender.lock().unwrap().is_empty());

        // Panic unwind drops PermitGuard cleanly and removes sender entry.
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = limiter.try_acquire_auth(":1.panic").expect("panic permit");
            panic!("simulated cancellation/panic");
        }));
        assert!(result.is_err());
        assert!(limiter.auth.per_sender.lock().unwrap().is_empty());
        assert!(limiter.try_acquire_auth(":1.panic").is_some());
    }

    #[test]
    fn compact_journal_entries_keeps_active_history_and_recent_terminal_in_order() {
        let mk = |tx: &str, step: &str, state: &str, ts: i64| JournalEntry {
            transaction_id: tx.to_owned(),
            step_id: step.to_owned(),
            operation_id: "op.demo".to_owned(),
            state: state.to_owned(),
            updated_at_ms: ts,
            owner_sender: ":1.5".to_owned(),
        };

        let entries = vec![
            mk("tx-finished", "step-1", "executing", 1),
            mk("tx-active", "step-1", "succeeded", 2),
            mk("tx-old-done", "step-1", "succeeded", 3),
            mk("tx-active", "step-2", "needs_recovery", 4),
            mk("tx-finished", "step-1", "succeeded", 5),
            mk("tx-latest-done", "step-1", "failed", 6),
        ];

        // Retain only the single most recent terminal entry; both entries for tx-active survive.
        let compacted = compact_journal_entries(&entries, 1);
        let summary: Vec<(&str, &str, &str)> = compacted
            .iter()
            .map(|e| {
                (
                    e.transaction_id.as_str(),
                    e.step_id.as_str(),
                    e.state.as_str(),
                )
            })
            .collect();
        assert_eq!(
            summary,
            vec![
                ("tx-active", "step-1", "succeeded"),
                ("tx-active", "step-2", "needs_recovery"),
                ("tx-latest-done", "step-1", "failed"),
            ]
        );

        // Zero terminal retention still keeps all entries for active transactions.
        let active_only = compact_journal_entries(&entries, 0);
        assert_eq!(active_only.len(), 2);
        assert!(active_only.iter().all(|e| e.transaction_id == "tx-active"));
    }

    #[test]
    fn append_journal_compacts_at_threshold() {
        let dir = std::env::temp_dir().join(format!(
            "ld-agent-unit-compact-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let journal = dir.join("agent-journal.jsonl");

        let mut initial = String::new();
        for idx in 0..(JOURNAL_COMPACT_THRESHOLD_ENTRIES - 1) {
            let entry = JournalEntry {
                transaction_id: format!("tx-{idx}"),
                step_id: "step-1".to_owned(),
                operation_id: "op.demo".to_owned(),
                state: "succeeded".to_owned(),
                updated_at_ms: i64::try_from(idx).unwrap_or(0),
                owner_sender: ":1.1".to_owned(),
            };
            initial.push_str(&serde_json::to_string(&entry).unwrap());
            initial.push('\n');
        }
        fs::write(&journal, initial).unwrap();

        let core = AgentCore::new(journal.clone(), Arc::new(DenyAllAuthorizer)).unwrap();
        assert_eq!(
            core.journal_entries().len(),
            JOURNAL_COMPACT_THRESHOLD_ENTRIES - 1
        );

        core.append_journal(":1.1", "tx-trigger", "step-1", "op.demo", "succeeded")
            .unwrap();
        assert_eq!(
            core.journal_entries().len(),
            JOURNAL_RETAIN_TERMINAL_ENTRIES
        );
        let on_disk_lines = fs::read_to_string(&journal).unwrap().lines().count();
        assert_eq!(on_disk_lines, JOURNAL_RETAIN_TERMINAL_ENTRIES);
        assert_eq!(
            core.journal_entries().last().unwrap().transaction_id,
            "tx-trigger"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn append_journal_succeeds_and_audits_when_compaction_fails() {
        let dir = std::env::temp_dir().join(format!(
            "ld-agent-unit-compact-fail-{}-{}",
            std::process::id(),
            Uuid::new_v4()
        ));
        fs::create_dir_all(&dir).unwrap();
        let journal = dir.join("agent-journal.jsonl");

        let mut initial = String::new();
        for idx in 0..(JOURNAL_COMPACT_THRESHOLD_ENTRIES - 1) {
            let entry = JournalEntry {
                transaction_id: format!("tx-{idx}"),
                step_id: "step-1".to_owned(),
                operation_id: "op.demo".to_owned(),
                state: "succeeded".to_owned(),
                updated_at_ms: i64::try_from(idx).unwrap_or(0),
                owner_sender: ":1.1".to_owned(),
            };
            initial.push_str(&serde_json::to_string(&entry).unwrap());
            initial.push('\n');
        }
        fs::write(&journal, initial).unwrap();

        let core = AgentCore::new(journal.clone(), Arc::new(DenyAllAuthorizer)).unwrap();

        // Make parent dir 0o500 so appending to the existing 0o600 journal succeeds
        // while atomic compaction fails creating its sibling `.tmp-*` file.
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
        let append_result =
            core.append_journal(":1.1", "tx-trigger", "step-1", "op.demo", "succeeded");
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).unwrap();

        append_result.unwrap();
        assert_eq!(
            core.journal_entries().len(),
            JOURNAL_COMPACT_THRESHOLD_ENTRIES
        );
        assert_eq!(
            core.journal_entries().last().unwrap().transaction_id,
            "tx-trigger"
        );
        let on_disk_lines = fs::read_to_string(&journal).unwrap().lines().count();
        assert_eq!(on_disk_lines, JOURNAL_COMPACT_THRESHOLD_ENTRIES);

        {
            let guard = core.lock_state().unwrap();
            assert!(guard.audit.iter().any(|ev| {
                ev.actor == "ld-agent"
                    && ev.event_type == "journal.compaction_failed"
                    && ev.operation_id.as_deref() == Some("op.demo")
                    && ev.outcome == "failed"
            }));
        }

        let _ = fs::remove_dir_all(&dir);
    }
}
