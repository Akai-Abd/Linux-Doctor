//! Minimal privileged agent core, Polkit boundary, capability tokens, durable journal, and D-Bus server (`ADR-002`, `ADR-003`, `ADR-011`).

use async_trait::async_trait;
use ld_agent_protocol::{
    AgentAuditEvent, AgentInfoResponse, AuditPage, AuthorizePlanRequest, AuthorizePlanResponse,
    CheckOperationRequest, CheckOperationResponse, ExecuteOperationRequest,
    ExecuteOperationResponse, MAX_PAYLOAD_BYTES, PROTOCOL_VERSION, ResponseEnvelope,
    RollbackOperationRequest, decode_request,
};
use ld_domain::{AppError, ErrorCode, RepairRisk};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::{BufRead, BufReader, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Capability token lifetime (`60 seconds`, in-memory only).
const TOKEN_TTL_MS: i64 = 60_000;
/// Maximum audit page size returned per D-Bus call.
const MAX_AUDIT_PAGE_LIMIT: usize = 200;
/// Forbidden generic command/file execution IDs (ADR-003).
const FORBIDDEN_OPERATION_IDS: &[&str] = &[
    "shell.run",
    "command.execute",
    "execute_shell",
    "run_command",
    "write_arbitrary_file",
    "delete_path",
];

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
}

#[derive(Debug, Clone)]
struct CapabilityToken {
    bus_sender: String,
    plan_digest: String,
    operation_ids: Vec<String>,
    expires_at_ms: i64,
}

struct AgentState {
    journal_path: PathBuf,
    journal: Vec<JournalEntry>,
    tokens: HashMap<String, CapabilityToken>,
    audit: Vec<AgentAuditEvent>,
}

/// Core privileged-agent service enforcing validation, Polkit auth, single-use tokens, journal recovery, and audit logging.
///
/// Zero mutating operations are registered in this foundation milestone, so
/// `execute_operation` and `rollback_operation` always fail closed after token checks.
#[derive(Clone)]
pub struct AgentCore {
    authorizer: Arc<dyn Authorizer>,
    state: Arc<Mutex<AgentState>>,
}

impl AgentCore {
    /// Creates an [`AgentCore`] backed by an append-only durable journal (`0700` dir / `0600` file).
    ///
    /// On startup, any entry left in `"executing"` is recovered as `"needs_recovery"` (never replayed).
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` if the journal directory/file cannot be initialized safely.
    pub fn new(journal_path: PathBuf, authorizer: Arc<dyn Authorizer>) -> Result<Self, AppError> {
        ensure_private_journal(&journal_path)?;
        let mut journal = load_journal(&journal_path)?;
        let mut recovered = Vec::new();
        let now = now_unix_millis();

        // Latest state per (transaction_id, step_id) determines whether a step was interrupted.
        let mut latest_by_step: HashMap<(String, String), JournalEntry> = HashMap::new();
        for entry in &journal {
            latest_by_step.insert(
                (entry.transaction_id.clone(), entry.step_id.clone()),
                entry.clone(),
            );
        }
        for entry in latest_by_step.into_values() {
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

        Ok(Self {
            authorizer,
            state: Arc::new(Mutex::new(AgentState {
                journal_path,
                journal,
                tokens: HashMap::new(),
                audit: Vec::new(),
            })),
        })
    }

    /// Returns static agent metadata and currently registered allowlisted operation IDs.
    pub fn get_agent_info(&self) -> AgentInfoResponse {
        AgentInfoResponse {
            protocol_version: PROTOCOL_VERSION,
            agent_version: env!("CARGO_PKG_VERSION").to_owned(),
            capabilities: Vec::new(),
        }
    }

    /// Returns bounded read-only system snapshot placeholder (no shell execution).
    pub fn get_system_snapshot(&self, categories: &[String]) -> Value {
        json!({
            "requested_categories": categories,
            "operations_registered": 0,
            "mode": "foundation_read_only"
        })
    }

    /// Validates an operation ID against the compiled allowlist (non-mutating).
    pub fn check_operation(&self, req: &CheckOperationRequest) -> CheckOperationResponse {
        if is_forbidden_operation(&req.operation_id) {
            return CheckOperationResponse {
                allowed: false,
                risk: RepairRisk::Critical,
                reasons: vec![
                    "Generic command or arbitrary file operations are prohibited.".to_owned(),
                ],
                requires_backup: true,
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

    /// Authorizes a plan digest + exact operation set via Polkit, issuing a short-lived in-memory token.
    ///
    /// # Errors
    ///
    /// Returns `UnsafeOperation`, `InvalidArgument`, or `PermissionDenied`.
    pub async fn authorize_plan(
        &self,
        bus_sender: &str,
        req: &AuthorizePlanRequest,
    ) -> Result<AuthorizePlanResponse, AppError> {
        if bus_sender.trim().is_empty()
            || req.plan_digest.trim().is_empty()
            || req.operation_ids.is_empty()
        {
            return Err(agent_error(
                ErrorCode::InvalidArgument,
                "Sender identity, plan_digest, and operation_ids must be non-empty.",
            ));
        }

        for op_id in &req.operation_ids {
            if is_forbidden_operation(op_id) {
                self.record_audit(
                    bus_sender,
                    "authorization.rejected",
                    Some(op_id),
                    "rejected",
                );
                return Err(agent_error(
                    ErrorCode::UnsafeOperation,
                    "Forbidden arbitrary command/file operation requested.",
                ));
            }
        }

        for op_id in &req.operation_ids {
            let action_id = polkit_action_for(op_id);
            if self.authorizer.authorize(bus_sender, action_id).await
                != AuthorizationDecision::Authorized
            {
                self.record_audit(bus_sender, "authorization.denied", Some(op_id), "denied");
                return Err(agent_error(
                    ErrorCode::PermissionDenied,
                    "Authorization was denied for this operation.",
                ));
            }
        }

        let token = Uuid::new_v4().to_string();
        let expires_at_ms = now_unix_millis().saturating_add(TOKEN_TTL_MS);
        let mut guard = self.lock_state()?;
        guard.tokens.insert(
            token.clone(),
            CapabilityToken {
                bus_sender: bus_sender.to_owned(),
                plan_digest: req.plan_digest.clone(),
                operation_ids: req.operation_ids.clone(),
                expires_at_ms,
            },
        );
        guard.audit.push(make_audit_event(
            bus_sender,
            "authorization.granted",
            None,
            "allowed",
        ));

        Ok(AuthorizePlanResponse {
            authorization_token: token,
            expires_at_ms,
        })
    }

    /// Revalidates capability token, plan digest, and allowlist before executing an operation.
    ///
    /// # Errors
    ///
    /// Fails closed with `AuthorizationExpired`, `PermissionDenied`, `UnsafeOperation`, or `NotFound`.
    #[allow(clippy::unused_async)]
    pub async fn execute_operation(
        &self,
        bus_sender: &str,
        req: &ExecuteOperationRequest,
    ) -> Result<ExecuteOperationResponse, AppError> {
        self.consume_and_verify_token(
            bus_sender,
            &req.authorization_token,
            &req.plan_digest,
            &req.operation_id,
        )?;

        if is_forbidden_operation(&req.operation_id) {
            self.record_audit(
                bus_sender,
                "operation.rejected",
                Some(&req.operation_id),
                "rejected",
            );
            return Err(agent_error(
                ErrorCode::UnsafeOperation,
                "Forbidden arbitrary command/file operation requested.",
            ));
        }

        self.record_audit(
            bus_sender,
            "operation.unregistered",
            Some(&req.operation_id),
            "rejected",
        );
        Err(agent_error(
            ErrorCode::NotFound,
            "No mutating operations are registered in this agent milestone.",
        ))
    }

    /// Read-only postcondition verification check.
    ///
    /// # Errors
    ///
    /// Returns `NotFound` for unregistered operation IDs.
    pub fn verify_operation(&self, _tx_id: &str, op_id: &str) -> Result<bool, AppError> {
        if is_forbidden_operation(op_id) {
            return Err(agent_error(
                ErrorCode::UnsafeOperation,
                "Forbidden operation identifier.",
            ));
        }
        Err(agent_error(
            ErrorCode::NotFound,
            "Operation is not registered for verification.",
        ))
    }

    /// Rolls back an authorized operation using a redacted handle.
    ///
    /// # Errors
    ///
    /// Fails closed with `AuthorizationExpired`, `PermissionDenied`, or `NotFound`.
    #[allow(clippy::unused_async)]
    pub async fn rollback_operation(
        &self,
        bus_sender: &str,
        req: &RollbackOperationRequest,
    ) -> Result<(), AppError> {
        self.consume_and_verify_token(
            bus_sender,
            &req.authorization_token,
            &req.plan_digest,
            &req.operation_id,
        )?;
        self.record_audit(
            bus_sender,
            "rollback.unregistered",
            Some(&req.operation_id),
            "rejected",
        );
        Err(agent_error(
            ErrorCode::NotFound,
            "No rollback handlers are registered in this agent milestone.",
        ))
    }

    /// Reads the recovered or live journal state for a transaction.
    pub fn get_operation_status(&self, tx_id: &str) -> Value {
        let Ok(guard) = self.state.lock() else {
            return json!({ "error": "state_unavailable" });
        };
        let entries: Vec<&JournalEntry> = guard
            .journal
            .iter()
            .filter(|e| e.transaction_id == tx_id)
            .collect();
        json!({ "transaction_id": tx_id, "entries": entries })
    }

    /// Records a safe-boundary cancellation request for a transaction.
    pub fn cancel_transaction(&self, bus_sender: &str, tx_id: &str) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return false;
        };
        let has_tx = guard.journal.iter().any(|e| e.transaction_id == tx_id);
        if has_tx {
            let rec = JournalEntry {
                transaction_id: tx_id.to_owned(),
                step_id: "*".to_owned(),
                operation_id: "transaction.cancel".to_owned(),
                state: "cancelled".to_owned(),
                updated_at_ms: now_unix_millis(),
            };
            if append_journal_entry(&guard.journal_path, &rec).is_ok() {
                guard.journal.push(rec);
                guard.audit.push(make_audit_event(
                    bus_sender,
                    "transaction.cancelled",
                    None,
                    "allowed",
                ));
                return true;
            }
        }
        false
    }

    /// Returns a cursor-paginated slice of append-only audit events.
    pub fn get_audit_events(&self, cursor: u64, limit: u32) -> AuditPage {
        let Ok(guard) = self.state.lock() else {
            return AuditPage {
                items: Vec::new(),
                next_cursor: None,
            };
        };
        let start = usize::try_from(cursor).unwrap_or(usize::MAX);
        let page_size = usize::try_from(limit)
            .unwrap_or(50)
            .clamp(1, MAX_AUDIT_PAGE_LIMIT);
        if start >= guard.audit.len() {
            return AuditPage {
                items: Vec::new(),
                next_cursor: None,
            };
        }
        let end = start.saturating_add(page_size).min(guard.audit.len());
        let next_cursor = (end < guard.audit.len()).then_some(u64::try_from(end).unwrap_or(0));
        AuditPage {
            items: guard.audit[start..end].to_vec(),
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
        AgentDbusInterface { core: self }
    }

    fn consume_and_verify_token(
        &self,
        bus_sender: &str,
        token: &str,
        plan_digest: &str,
        operation_id: &str,
    ) -> Result<(), AppError> {
        let now = now_unix_millis();
        let mut guard = self.lock_state()?;
        // Single-use removal prevents replay and brute-force oracle probing.
        let Some(entry) = guard.tokens.remove(token) else {
            return Err(agent_error(
                ErrorCode::AuthorizationExpired,
                "Authorization capability is missing, expired, or already used.",
            ));
        };
        if now > entry.expires_at_ms {
            return Err(agent_error(
                ErrorCode::AuthorizationExpired,
                "Authorization capability has expired.",
            ));
        }
        if entry.bus_sender != bus_sender
            || entry.plan_digest != plan_digest
            || !entry.operation_ids.iter().any(|op| op == operation_id)
        {
            guard.audit.push(make_audit_event(
                bus_sender,
                "authorization.mismatch",
                Some(operation_id),
                "denied",
            ));
            return Err(agent_error(
                ErrorCode::PermissionDenied,
                "Authorization capability does not match caller, plan digest, or operation.",
            ));
        }
        Ok(())
    }

    fn record_audit(&self, actor: &str, event_type: &str, op_id: Option<&str>, outcome: &str) {
        if let Ok(mut guard) = self.state.lock() {
            guard
                .audit
                .push(make_audit_event(actor, event_type, op_id, outcome));
        }
    }

    fn lock_state(&self) -> Result<std::sync::MutexGuard<'_, AgentState>, AppError> {
        self.state
            .lock()
            .map_err(|_| agent_error(ErrorCode::InternalError, "Agent state lock poisoned."))
    }
}

#[allow(missing_docs, clippy::unused_async)]
mod dbus_iface {
    use super::{
        AgentCore, AuthorizePlanRequest, CheckOperationRequest, ExecuteOperationRequest,
        MAX_PAYLOAD_BYTES, RollbackOperationRequest, Value, decode_request, encode_err, encode_ok,
        header_sender, json,
    };

    /// `zbus` D-Bus object exposing the 10 canonical `ADR-011` methods and 3 signals.
    pub struct AgentDbusInterface {
        pub(super) core: AgentCore,
    }
    #[zbus::interface(name = "org.linuxdoctor.Agent1")]
    impl AgentDbusInterface {
        async fn get_agent_info(&self, raw_request: String) -> String {
            match decode_request::<Value>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => encode_ok(req.request_id, self.core.get_agent_info()),
                Err(err) => encode_err(err),
            }
        }

        async fn get_system_snapshot(&self, raw_request: String) -> String {
            match decode_request::<Value>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => {
                    let cats: Vec<String> = req
                        .payload
                        .get("categories")
                        .and_then(Value::as_array)
                        .map(|arr| {
                            arr.iter()
                                .filter_map(Value::as_str)
                                .map(str::to_owned)
                                .collect()
                        })
                        .unwrap_or_default();
                    encode_ok(req.request_id, self.core.get_system_snapshot(&cats))
                }
                Err(err) => encode_err(err),
            }
        }

        async fn check_operation(&self, raw_request: String) -> String {
            match decode_request::<CheckOperationRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => encode_ok(req.request_id, self.core.check_operation(&req.payload)),
                Err(err) => encode_err(err),
            }
        }

        async fn authorize_plan(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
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
            match decode_request::<ExecuteOperationRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => match self.core.execute_operation(&sender, &req.payload).await {
                    Ok(data) => encode_ok(req.request_id, data),
                    Err(err) => encode_err(err),
                },
                Err(err) => encode_err(err),
            }
        }

        async fn verify_operation(&self, raw_request: String) -> String {
            match decode_request::<Value>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => {
                    let tx_id = req
                        .payload
                        .get("transaction_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    let op_id = req
                        .payload
                        .get("operation_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    match self.core.verify_operation(tx_id, op_id) {
                        Ok(passed) => encode_ok(req.request_id, passed),
                        Err(err) => encode_err(err),
                    }
                }
                Err(err) => encode_err(err),
            }
        }

        async fn rollback_operation(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            match decode_request::<RollbackOperationRequest>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => match self.core.rollback_operation(&sender, &req.payload).await {
                    Ok(()) => encode_ok(req.request_id, json!({ "rolled_back": true })),
                    Err(err) => encode_err(err),
                },
                Err(err) => encode_err(err),
            }
        }

        async fn get_operation_status(&self, raw_request: String) -> String {
            match decode_request::<Value>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => {
                    let tx_id = req
                        .payload
                        .get("transaction_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    encode_ok(req.request_id, self.core.get_operation_status(tx_id))
                }
                Err(err) => encode_err(err),
            }
        }

        async fn cancel_transaction(
            &self,
            #[zbus(header)] header: zbus::message::Header<'_>,
            raw_request: String,
        ) -> String {
            let sender = header_sender(&header);
            match decode_request::<Value>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => {
                    let tx_id = req
                        .payload
                        .get("transaction_id")
                        .and_then(Value::as_str)
                        .unwrap_or_default();
                    encode_ok(req.request_id, self.core.cancel_transaction(&sender, tx_id))
                }
                Err(err) => encode_err(err),
            }
        }

        async fn get_audit_events(&self, raw_request: String) -> String {
            match decode_request::<Value>(&raw_request, MAX_PAYLOAD_BYTES) {
                Ok(req) => {
                    let cursor = req
                        .payload
                        .get("cursor")
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let limit = req
                        .payload
                        .get("limit")
                        .and_then(Value::as_u64)
                        .and_then(|v| u32::try_from(v).ok())
                        .unwrap_or(50);
                    encode_ok(req.request_id, self.core.get_audit_events(cursor, limit))
                }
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
        r#"{"protocol_version":1,"request_id":"unknown","ok":false,"data":null,"error":null}"#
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
        r#"{"protocol_version":1,"request_id":"unknown","ok":false,"data":null,"error":null}"#
            .to_owned()
    })
}

fn is_forbidden_operation(op_id: &str) -> bool {
    FORBIDDEN_OPERATION_IDS
        .iter()
        .any(|f| f.eq_ignore_ascii_case(op_id.trim()))
}

fn polkit_action_for(op_id: &str) -> &'static str {
    if op_id.starts_with("package.") {
        "org.linuxdoctor.agent.package-repair"
    } else if op_id.starts_with("boot.") || op_id.starts_with("kernel.") {
        "org.linuxdoctor.agent.boot-repair"
    } else if op_id.starts_with("filesystem.") || op_id.starts_with("storage.") {
        "org.linuxdoctor.agent.storage-recovery"
    } else {
        "org.linuxdoctor.agent.service-control"
    }
}

fn ensure_private_journal(path: &Path) -> Result<(), AppError> {
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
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
        fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to enforce 0700 permissions on agent journal directory.",
            )
        })?;
    }

    if path.exists() {
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to enforce 0600 permissions on agent journal file.",
            )
        })?;
    } else {
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .map_err(|_| {
                agent_error(
                    ErrorCode::DatabaseUnavailable,
                    "Failed to create agent journal file with 0600 permissions.",
                )
            })?;
    }
    Ok(())
}

fn load_journal(path: &Path) -> Result<Vec<JournalEntry>, AppError> {
    let file = OpenOptions::new().read(true).open(path).map_err(|_| {
        agent_error(
            ErrorCode::DatabaseUnavailable,
            "Failed to open agent journal for recovery.",
        )
    })?;
    let mut entries = Vec::new();
    for line_res in BufReader::new(file).lines() {
        let line = line_res.map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to read agent journal line.",
            )
        })?;
        if line.trim().is_empty() {
            continue;
        }
        let parsed: JournalEntry = serde_json::from_str(&line).map_err(|_| {
            agent_error(
                ErrorCode::DatabaseUnavailable,
                "Agent journal contains malformed entry; refusing to replay mutations.",
            )
        })?;
        entries.push(parsed);
    }
    Ok(entries)
}

fn append_journal_entry(path: &Path, entry: &JournalEntry) -> Result<(), AppError> {
    let mut file = OpenOptions::new()
        .append(true)
        .open(path)
        .map_err(|_| agent_error(ErrorCode::DatabaseUnavailable, "Failed to open journal."))?;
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
