//! Unprivileged D-Bus client abstraction for `org.linuxdoctor.Agent1` (`ADR-002`, `ADR-011`).

use async_trait::async_trait;
use ld_agent_protocol::{
    AgentInfoResponse, AuditPage, AuthorizePlanRequest, AuthorizePlanResponse, BUS_NAME,
    CheckOperationRequest, CheckOperationResponse, ExecuteOperationRequest,
    ExecuteOperationResponse, INTERFACE_NAME, OBJECT_PATH, PROTOCOL_VERSION, RequestEnvelope,
    ResponseEnvelope, RollbackOperationRequest,
};
use ld_domain::{AppError, ErrorCode};
use serde::{Serialize, de::DeserializeOwned};
use serde_json::Value;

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
}

impl DbusAgentClient {
    /// Wraps an existing D-Bus connection (system bus in production; private bus in tests).
    pub fn new(connection: zbus::Connection) -> Self {
        Self { connection }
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
        Ok(Self { connection })
    }

    async fn call_json<Req: Serialize, Resp: DeserializeOwned>(
        &self,
        method: &str,
        request_id: &str,
        payload: Req,
    ) -> Result<Resp, AppError> {
        let envelope = RequestEnvelope {
            protocol_version: PROTOCOL_VERSION,
            request_id: request_id.to_owned(),
            payload,
        };
        let encoded = serde_json::to_string(&envelope).map_err(|_| {
            client_error(
                ErrorCode::InvalidArgument,
                "Failed to encode agent request.",
            )
        })?;
        let reply: String = self
            .connection
            .call_method(
                Some(BUS_NAME),
                OBJECT_PATH,
                Some(INTERFACE_NAME),
                method,
                &(encoded,),
            )
            .await
            .map_err(|_| {
                client_error(
                    ErrorCode::AgentUnavailable,
                    "Privileged agent D-Bus call failed.",
                )
            })?
            .body()
            .deserialize()
            .map_err(|_| {
                client_error(
                    ErrorCode::InternalError,
                    "Malformed D-Bus reply from privileged agent.",
                )
            })?;

        let parsed: ResponseEnvelope<Resp> = serde_json::from_str(&reply).map_err(|_| {
            client_error(
                ErrorCode::InternalError,
                "Malformed JSON envelope from privileged agent.",
            )
        })?;

        if !parsed.ok {
            return Err(parsed.error.unwrap_or_else(|| {
                client_error(
                    ErrorCode::InternalError,
                    "Privileged agent returned an unspecified failure.",
                )
            }));
        }
        parsed.data.ok_or_else(|| {
            client_error(
                ErrorCode::InternalError,
                "Privileged agent returned empty success payload.",
            )
        })
    }
}

#[async_trait]
impl AgentClient for DbusAgentClient {
    async fn get_agent_info(&self) -> Result<AgentInfoResponse, AppError> {
        self.call_json("GetAgentInfo", "get-agent-info", serde_json::json!({}))
            .await
    }

    async fn get_system_snapshot(&self, categories: Vec<String>) -> Result<Value, AppError> {
        self.call_json(
            "GetSystemSnapshot",
            "get-snapshot",
            serde_json::json!({ "categories": categories }),
        )
        .await
    }

    async fn check_operation(
        &self,
        req: CheckOperationRequest,
    ) -> Result<CheckOperationResponse, AppError> {
        self.call_json("CheckOperation", "check-op", req).await
    }

    async fn authorize_plan(
        &self,
        req: AuthorizePlanRequest,
    ) -> Result<AuthorizePlanResponse, AppError> {
        self.call_json("AuthorizePlan", "authorize-plan", req).await
    }

    async fn execute_operation(
        &self,
        req: ExecuteOperationRequest,
    ) -> Result<ExecuteOperationResponse, AppError> {
        self.call_json("ExecuteOperation", "execute-op", req).await
    }

    async fn verify_operation(
        &self,
        transaction_id: String,
        operation_id: String,
        arguments: Value,
    ) -> Result<bool, AppError> {
        self.call_json(
            "VerifyOperation",
            "verify-op",
            serde_json::json!({
                "transaction_id": transaction_id,
                "operation_id": operation_id,
                "arguments": arguments
            }),
        )
        .await
    }

    async fn rollback_operation(&self, req: RollbackOperationRequest) -> Result<(), AppError> {
        let _: Value = self
            .call_json("RollbackOperation", "rollback-op", req)
            .await?;
        Ok(())
    }

    async fn get_operation_status(&self, transaction_id: String) -> Result<Value, AppError> {
        self.call_json(
            "GetOperationStatus",
            "get-op-status",
            serde_json::json!({ "transaction_id": transaction_id }),
        )
        .await
    }

    async fn cancel_transaction(&self, transaction_id: String) -> Result<bool, AppError> {
        self.call_json(
            "CancelTransaction",
            "cancel-tx",
            serde_json::json!({ "transaction_id": transaction_id }),
        )
        .await
    }

    async fn get_audit_events(&self, cursor: u64, limit: u32) -> Result<AuditPage, AppError> {
        self.call_json(
            "GetAuditEvents",
            "get-audit",
            serde_json::json!({ "cursor": cursor, "limit": limit }),
        )
        .await
    }
}

fn client_error(code: ErrorCode, message: &str) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable: code == ErrorCode::AgentUnavailable,
        user_action: Some("Verify linux-doctor-agent is installed and active.".to_owned()),
        correlation_id: "ld-agent-client".to_owned(),
        details: None,
    }
}
