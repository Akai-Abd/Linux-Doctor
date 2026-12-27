//! Versioned D-Bus protocol DTOs and strict validation for `org.linuxdoctor.Agent1` (`ADR-011`).

use ld_domain::{AppError, ErrorCode, RepairRisk};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Canonical D-Bus well-known bus name (`ADR-002`, `ADR-011`).
pub const BUS_NAME: &str = "org.linuxdoctor.Agent1";
/// Canonical D-Bus object path (`ADR-002`, `ADR-011`).
pub const OBJECT_PATH: &str = "/org/linuxdoctor/Agent1";
/// Canonical D-Bus interface name (`ADR-002`, `ADR-011`).
pub const INTERFACE_NAME: &str = "org.linuxdoctor.Agent1";
/// Current agent IPC protocol version.
pub const PROTOCOL_VERSION: u32 = 1;
/// Maximum allowed serialized JSON payload size (`1 MiB`, TDD §4.1).
pub const MAX_PAYLOAD_BYTES: usize = 1024 * 1024;
/// Maximum allowed `request_id` length.
pub const MAX_REQUEST_ID_LEN: usize = 128;

/// Protocol request envelope enforcing version and correlation metadata.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope<T> {
    /// Wire protocol version (`1`).
    pub protocol_version: u32,
    /// Opaque request correlation identifier.
    pub request_id: String,
    /// Typed request payload.
    pub payload: T,
}

/// Protocol response envelope matching TDD §4.2.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResponseEnvelope<T> {
    /// Wire protocol version (`1`).
    pub protocol_version: u32,
    /// Echoed request correlation identifier.
    pub request_id: String,
    /// Whether the request succeeded.
    pub ok: bool,
    /// Structured response payload on success.
    pub data: Option<T>,
    /// Safe structured error on failure.
    pub error: Option<AppError>,
}

/// Metadata returned by `GetAgentInfo`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentInfoResponse {
    /// Supported IPC protocol version.
    pub protocol_version: u32,
    /// Semantic version of the privileged agent binary.
    pub agent_version: String,
    /// Allowlisted operation IDs compiled into this agent (empty in Task 6 foundation).
    pub capabilities: Vec<String>,
}

/// Request payload for `CheckOperation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CheckOperationRequest {
    /// Allowlisted operation identifier.
    pub operation_id: String,
    /// Operation-specific arguments (independently validated inside the agent).
    pub arguments: Value,
}

/// Response payload for `CheckOperation`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckOperationResponse {
    /// Whether preconditions currently allow this operation.
    pub allowed: bool,
    /// Canonical risk classification.
    pub risk: RepairRisk,
    /// Human-readable precondition or rejection reasons.
    pub reasons: Vec<String>,
    /// Whether a verified backup is required before mutation.
    pub requires_backup: bool,
}

/// Request payload for `AuthorizePlan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizePlanRequest {
    /// SHA-256 digest of the immutable normalized repair plan.
    pub plan_digest: String,
    /// Exact allowlisted operation IDs included in the plan.
    pub operation_ids: Vec<String>,
}

/// Response payload for `AuthorizePlan` (token MUST stay in memory only).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizePlanResponse {
    /// Short-lived opaque single-use capability bound to `plan_digest`.
    pub authorization_token: String,
    /// Token expiry timestamp (UTC Unix milliseconds).
    pub expires_at_ms: i64,
}

impl std::fmt::Debug for AuthorizePlanResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthorizePlanResponse")
            .field("authorization_token", &"[REDACTED]")
            .field("expires_at_ms", &self.expires_at_ms)
            .finish()
    }
}

/// Request payload for `ExecuteOperation`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecuteOperationRequest {
    /// Short-lived capability returned by `AuthorizePlan`.
    pub authorization_token: String,
    /// Immutable plan digest matching the authorized capability.
    pub plan_digest: String,
    /// Allowlisted operation identifier.
    pub operation_id: String,
    /// Typed JSON arguments revalidated inside the agent.
    pub arguments: Value,
    /// Transaction identifier.
    pub transaction_id: String,
    /// Step identifier.
    pub step_id: String,
}

impl std::fmt::Debug for ExecuteOperationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ExecuteOperationRequest")
            .field("authorization_token", &"[REDACTED]")
            .field("plan_digest", &self.plan_digest)
            .field("operation_id", &self.operation_id)
            .field("transaction_id", &self.transaction_id)
            .field("step_id", &self.step_id)
            .finish_non_exhaustive()
    }
}

/// Response payload for `ExecuteOperation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExecuteOperationResponse {
    /// Safe summary of the outcome.
    pub summary: String,
    /// Identifiers of resources modified.
    pub changed_resources: Vec<String>,
    /// Minimal redacted handle for rollback, when supported.
    pub rollback_handle: Option<Value>,
}

/// Request payload for `RollbackOperation`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub struct RollbackOperationRequest {
    /// Short-lived capability returned by `AuthorizePlan`.
    pub authorization_token: String,
    /// Immutable plan digest matching the authorized capability.
    pub plan_digest: String,
    /// Transaction identifier.
    pub transaction_id: String,
    /// Operation identifier being rolled back.
    pub operation_id: String,
    /// Minimal redacted rollback handle.
    pub handle: Value,
}

impl std::fmt::Debug for RollbackOperationRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RollbackOperationRequest")
            .field("authorization_token", &"[REDACTED]")
            .field("plan_digest", &self.plan_digest)
            .field("transaction_id", &self.transaction_id)
            .field("operation_id", &self.operation_id)
            .finish_non_exhaustive()
    }
}

/// Audit event entry returned by `GetAuditEvents` (zero tokens/secrets).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentAuditEvent {
    /// Unique event ID.
    pub id: String,
    /// Bus-daemon-verified caller identity (never caller-supplied).
    pub actor: String,
    /// Event type (e.g., `"authorization.denied"`, `"operation.rejected"`).
    pub event_type: String,
    /// Optional operation ID.
    pub operation_id: Option<String>,
    /// Outcome (`"allowed"`, `"denied"`, `"rejected"`, `"failed"`).
    pub outcome: String,
    /// Event timestamp (UTC Unix milliseconds).
    pub created_at_ms: i64,
}

/// Paginated audit response returned by `GetAuditEvents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    /// Returned audit events.
    pub items: Vec<AgentAuditEvent>,
    /// Next pagination cursor, if more records exist.
    pub next_cursor: Option<u64>,
}

/// Maximum allowed `operation_id` length.
pub const MAX_OPERATION_ID_LEN: usize = 128;
/// Maximum allowed operations in a single plan authorization request.
pub const MAX_PLAN_OPERATIONS: usize = 64;
/// Maximum allowed categories in a snapshot request.
pub const MAX_SNAPSHOT_CATEGORIES: usize = 32;

/// Typed request payload for `GetSystemSnapshot`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRequest {
    /// Diagnostic categories requested.
    pub categories: Vec<String>,
}

/// Typed request payload for `VerifyOperation`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifyOperationRequest {
    /// Transaction identifier.
    pub transaction_id: String,
    /// Allowlisted operation identifier.
    pub operation_id: String,
    /// Verification arguments.
    #[serde(default)]
    pub arguments: Value,
}

/// Typed request payload for `GetOperationStatus` and `CancelTransaction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TransactionIdRequest {
    /// Transaction identifier.
    pub transaction_id: String,
}

/// Typed request payload for `GetAuditEvents`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AuditQueryRequest {
    /// Pagination cursor.
    pub cursor: u64,
    /// Requested page size.
    pub limit: u32,
}

/// Validates a `request_id` against strict ASCII allowlist `[A-Za-z0-9._:-]` (`1..=128`).
pub fn is_valid_request_id(request_id: &str) -> bool {
    !request_id.is_empty()
        && request_id.len() <= MAX_REQUEST_ID_LEN
        && request_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-'))
}

/// Validates an `operation_id` against strict lowercase ASCII allowlist `[a-z0-9._-]` (`1..=128`).
pub fn is_valid_operation_id(op_id: &str) -> bool {
    !op_id.is_empty()
        && op_id.len() <= MAX_OPERATION_ID_LEN
        && op_id.bytes().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// Validates a canonical SHA-256 plan digest (`sha256:<64 lowercase hex chars>`).
pub fn is_valid_plan_digest(digest: &str) -> bool {
    digest.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

/// Validates wire JSON size (bounded before parsing), `request_id` (first!), and protocol version.
///
/// # Errors
///
/// Returns `InvalidArgument` on oversized input, malformed JSON, bad `request_id`, or wrong version.
pub fn decode_request<T: for<'de> Deserialize<'de>>(
    raw_json: &str,
    max_bytes: usize,
) -> Result<RequestEnvelope<T>, AppError> {
    if raw_json.len() > max_bytes {
        return Err(protocol_error(
            ErrorCode::InvalidArgument,
            &format!("Request payload exceeded maximum size of {max_bytes} bytes."),
            "unknown",
        ));
    }

    let envelope: RequestEnvelope<T> = serde_json::from_str(raw_json).map_err(|_| {
        protocol_error(
            ErrorCode::InvalidArgument,
            "Request payload is malformed or contains unsupported enum values.",
            "unknown",
        )
    })?;

    if !is_valid_request_id(&envelope.request_id) {
        return Err(protocol_error(
            ErrorCode::InvalidArgument,
            &format!(
                "request_id must match [A-Za-z0-9._:-] and be 1..={MAX_REQUEST_ID_LEN} bytes."
            ),
            "unknown",
        ));
    }

    if envelope.protocol_version != PROTOCOL_VERSION {
        return Err(protocol_error(
            ErrorCode::InvalidArgument,
            &format!(
                "Unsupported protocol version {}; expected {PROTOCOL_VERSION}.",
                envelope.protocol_version
            ),
            &envelope.request_id,
        ));
    }

    Ok(envelope)
}

fn protocol_error(code: ErrorCode, message: &str, correlation_id: &str) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable: false,
        user_action: Some("Update client request format and retry.".to_owned()),
        correlation_id: correlation_id.to_owned(),
        details: None,
    }
}
