//! Unprivileged D-Bus client abstraction for `org.linuxdoctor.Agent1` (`ADR-002`, `ADR-011`).

use async_trait::async_trait;
use ld_agent_protocol::{
    AgentInfoResponse, AuditPage, AuditQueryRequest, AuthorizePlanRequest, AuthorizePlanResponse,
    BUS_NAME, CheckOperationRequest, CheckOperationResponse, ExecuteOperationRequest,
    ExecuteOperationResponse, INTERFACE_NAME, MAX_PAYLOAD_BYTES, OBJECT_PATH, PROTOCOL_VERSION,
    RequestEnvelope, ResponseEnvelope, RollbackOperationRequest, SnapshotRequest,
    TransactionIdRequest, VerifyOperationRequest,
};
use ld_domain::{AppError, ErrorCode};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;
use std::time::Duration;
use uuid::Uuid;

/// Default per-call D-Bus timeout (`10 seconds`).
pub const DEFAULT_CALL_TIMEOUT_MS: u64 = 10_000;

/// Typed client trait consumed by unprivileged repair orchestration (never the GUI directly).
#[async_trait]
pub trait AgentClient: Send + Sync {
    /// Queries protocol version, agent version, and allowlisted capabilities.
    async fn get_agent_info(&self) -> Result<AgentInfoResponse, AppError>;
    /// Requests a bounded read-only system snapshot.
    async fn get_system_snapshot(&self, categories: Vec<String>) -> Result<Value, AppError>;
    /// Checks operation preconditions without mutating host state.
    async fn check_operation(
        &self,
        req: CheckOperationRequest,
    ) -> Result<CheckOperationResponse, AppError>;
    /// Requests Polkit authorization for a plan digest and exact operation set.
    async fn authorize_plan(
        &self,
        req: AuthorizePlanRequest,
    ) -> Result<AuthorizePlanResponse, AppError>;
    /// Executes one authorized, allowlisted operation.
    async fn execute_operation(
        &self,
        req: ExecuteOperationRequest,
    ) -> Result<ExecuteOperationResponse, AppError>;
    /// Verifies postconditions for a transaction step (read-only).
    async fn verify_operation(
        &self,
        transaction_id: String,
        operation_id: String,
        arguments: Value,
    ) -> Result<bool, AppError>;
    /// Rolls back an authorized operation using a redacted handle.
    async fn rollback_operation(&self, req: RollbackOperationRequest) -> Result<(), AppError>;
    /// Reads current status for a transaction.
    async fn get_operation_status(&self, transaction_id: String) -> Result<Value, AppError>;
    /// Requests safe-boundary cancellation for a transaction.
    async fn cancel_transaction(&self, transaction_id: String) -> Result<bool, AppError>;
    /// Reads a cursor-paginated page of agent audit events.
    async fn get_audit_events(&self, cursor: u64, limit: u32) -> Result<AuditPage, AppError>;
}

/// D-Bus client speaking `org.linuxdoctor.Agent1` over a [`zbus::Connection`].
#[derive(Debug, Clone)]
pub struct DbusAgentClient {
    connection: zbus::Connection,
    timeout: Duration,
}

impl DbusAgentClient {
    /// Wraps an existing D-Bus connection with [`DEFAULT_CALL_TIMEOUT_MS`].
    pub fn new(connection: zbus::Connection) -> Self {
        Self::with_timeout(connection, Duration::from_millis(DEFAULT_CALL_TIMEOUT_MS))
    }

    /// Wraps an existing D-Bus connection with an explicit per-call timeout.
    pub fn with_timeout(connection: zbus::Connection, timeout: Duration) -> Self {
        Self {
            connection,
            timeout,
        }
    }

    /// Connects to the host system D-Bus.
    ///
    /// # Errors
    ///
    /// Returns `AgentUnavailable` if the system bus cannot be reached.
    pub async fn connect_system() -> Result<Self, AppError> {
        let connection = zbus::Connection::system().await.map_err(|_| AppError {
            code: ErrorCode::AgentUnavailable,
            message: "Unable to connect to the system D-Bus daemon.".to_owned(),
            retryable: true,
            user_action: Some(
                "Ensure dbus and linux-doctor-agent services are running.".to_owned(),
            ),
            correlation_id: "ld-agent-client".to_owned(),
            details: None,
        })?;
        Ok(Self::new(connection))
    }

    async fn call_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: &str,
        payload: Req,
    ) -> Result<Resp, AppError> {
        let request_id = Uuid::new_v4().to_string();
        let envelope = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.clone(),
            payload,
        };
        let encoded = serde_json::to_string(&envelope).map_err(|_| {
            client_error(
                ErrorCode::InvalidArgument,
                "Failed to encode agent request.",
                false,
                &request_id,
            )
        })?;
        if encoded.len() > MAX_PAYLOAD_BYTES {
            return Err(client_error(
                ErrorCode::InvalidArgument,
                "Encoded agent request exceeded 1 MiB limit.",
                false,
                &request_id,
            ));
        }

        let arg = (encoded,);
        let call = self.connection.call_method(
            Some(BUS_NAME),
            OBJECT_PATH,
            Some(INTERFACE_NAME),
            method,
            &arg,
        );

        let message = tokio::time::timeout(self.timeout, call)
            .await
            .map_err(|_| {
                client_error(
                    ErrorCode::OperationTimeout,
                    "Privileged agent D-Bus call timed out; do not blindly retry mutations.",
                    false,
                    &request_id,
                )
            })?
            .map_err(|err| map_zbus_error(&err, &request_id))?;

        let reply: String = message.body().deserialize().map_err(|_| {
            client_error(
                ErrorCode::InternalError,
                "Malformed D-Bus reply from privileged agent.",
                false,
                &request_id,
            )
        })?;
        decode_response(&reply, &request_id)
    }
}

fn decode_response<Resp: DeserializeOwned>(
    reply: &str,
    request_id: &str,
) -> Result<Resp, AppError> {
    if reply.len() > MAX_PAYLOAD_BYTES {
        return Err(client_error(
            ErrorCode::InternalError,
            "Privileged agent reply exceeded 1 MiB limit.",
            false,
            request_id,
        ));
    }

    let parsed: ResponseEnvelope<Resp> = serde_json::from_str(reply).map_err(|_| {
        client_error(
            ErrorCode::InternalError,
            "Malformed JSON envelope from privileged agent.",
            false,
            request_id,
        )
    })?;

    if parsed.protocol_version != PROTOCOL_VERSION {
        return Err(client_error(
            ErrorCode::InternalError,
            "Mismatched protocol version in privileged agent reply.",
            false,
            request_id,
        ));
    }
    if parsed.ok && parsed.request_id != request_id {
        return Err(client_error(
            ErrorCode::InternalError,
            "Mismatched request_id in privileged agent reply.",
            false,
            request_id,
        ));
    }
    if !parsed.ok {
        return Err(parsed.error.unwrap_or_else(|| {
            client_error(
                ErrorCode::InternalError,
                "Privileged agent returned an unspecified failure.",
                false,
                request_id,
            )
        }));
    }
    parsed.data.ok_or_else(|| {
        client_error(
            ErrorCode::InternalError,
            "Privileged agent returned empty success payload.",
            false,
            request_id,
        )
    })
}

#[async_trait]
impl AgentClient for DbusAgentClient {
    async fn get_agent_info(&self) -> Result<AgentInfoResponse, AppError> {
        self.call_json("GetAgentInfo", serde_json::json!({})).await
    }

    async fn get_system_snapshot(&self, categories: Vec<String>) -> Result<Value, AppError> {
        self.call_json("GetSystemSnapshot", SnapshotRequest { categories })
            .await
    }

    async fn check_operation(
        &self,
        req: CheckOperationRequest,
    ) -> Result<CheckOperationResponse, AppError> {
        self.call_json("CheckOperation", req).await
    }

    async fn authorize_plan(
        &self,
        req: AuthorizePlanRequest,
    ) -> Result<AuthorizePlanResponse, AppError> {
        self.call_json("AuthorizePlan", req).await
    }

    async fn execute_operation(
        &self,
        req: ExecuteOperationRequest,
    ) -> Result<ExecuteOperationResponse, AppError> {
        self.call_json("ExecuteOperation", req).await
    }

    async fn verify_operation(
        &self,
        transaction_id: String,
        operation_id: String,
        arguments: Value,
    ) -> Result<bool, AppError> {
        self.call_json(
            "VerifyOperation",
            VerifyOperationRequest {
                transaction_id,
                operation_id,
                arguments,
            },
        )
        .await
    }

    async fn rollback_operation(&self, req: RollbackOperationRequest) -> Result<(), AppError> {
        let _: Value = self.call_json("RollbackOperation", req).await?;
        Ok(())
    }

    async fn get_operation_status(&self, transaction_id: String) -> Result<Value, AppError> {
        self.call_json(
            "GetOperationStatus",
            TransactionIdRequest { transaction_id },
        )
        .await
    }

    async fn cancel_transaction(&self, transaction_id: String) -> Result<bool, AppError> {
        self.call_json("CancelTransaction", TransactionIdRequest { transaction_id })
            .await
    }

    async fn get_audit_events(&self, cursor: u64, limit: u32) -> Result<AuditPage, AppError> {
        self.call_json("GetAuditEvents", AuditQueryRequest { cursor, limit })
            .await
    }
}

fn map_zbus_error(err: &zbus::Error, request_id: &str) -> AppError {
    if let zbus::Error::MethodError(name, _, _) = err {
        let name_str = name.as_str();
        if name_str.ends_with("AccessDenied") {
            return client_error(
                ErrorCode::PermissionDenied,
                "D-Bus access to privileged agent was denied.",
                false,
                request_id,
            );
        }
        if name_str.ends_with("InvalidArgs") {
            return client_error(
                ErrorCode::InvalidArgument,
                "D-Bus rejected invalid method arguments.",
                false,
                request_id,
            );
        }
        if name_str.ends_with("UnknownMethod") {
            return client_error(
                ErrorCode::NotFound,
                "Requested agent method does not exist.",
                false,
                request_id,
            );
        }
    }
    client_error(
        ErrorCode::AgentUnavailable,
        "Privileged agent D-Bus call failed.",
        false,
        request_id,
    )
}

fn client_error(code: ErrorCode, message: &str, retryable: bool, correlation_id: &str) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable,
        user_action: Some("Verify linux-doctor-agent is installed and active.".to_owned()),
        correlation_id: correlation_id.to_owned(),
        details: None,
    }
}
