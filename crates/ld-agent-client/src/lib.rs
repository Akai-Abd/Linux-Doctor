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
    read_timeout: Duration,
    authorize_timeout: Duration,
    exec_timeout: Duration,
}

impl DbusAgentClient {
    /// Default timeout for interactive Polkit authorization (`120 seconds`).
    pub const DEFAULT_AUTHORIZE_TIMEOUT_MS: u64 = 120_000;

    /// Computes bounded execution/verification/rollback D-Bus call timeout for an operation.
    pub fn execution_timeout_for(op_timeout_seconds: u32) -> Duration {
        let secs = u64::from(op_timeout_seconds)
            .saturating_add(10)
            .clamp(30, 150);
        Duration::from_secs(secs)
    }

    /// Wraps an existing D-Bus connection with per-method default timeouts
    /// (`10s` read/quick, `120s` authorize, `40s` execute/verify/rollback).
    pub fn new(connection: zbus::Connection) -> Self {
        Self::with_timeouts(
            connection,
            Duration::from_millis(DEFAULT_CALL_TIMEOUT_MS),
            Duration::from_millis(Self::DEFAULT_AUTHORIZE_TIMEOUT_MS),
            Self::execution_timeout_for(30),
        )
    }

    /// Wraps an existing D-Bus connection with an explicit uniform per-call timeout.
    pub fn with_timeout(connection: zbus::Connection, timeout: Duration) -> Self {
        Self::with_timeouts(connection, timeout, timeout, timeout)
    }

    /// Wraps an existing D-Bus connection with explicit per-method timeouts.
    pub fn with_timeouts(
        connection: zbus::Connection,
        read_timeout: Duration,
        authorize_timeout: Duration,
        exec_timeout: Duration,
    ) -> Self {
        Self {
            connection,
            read_timeout,
            authorize_timeout,
            exec_timeout,
        }
    }

    /// Connects to the host system D-Bus.
    ///
    /// # Errors
    ///
    /// Returns `AgentUnavailable` if the system bus cannot be reached.
    pub async fn connect_system() -> Result<Self, AppError> {
        let connection = connect_system_bus().await?;
        Ok(Self::new(connection))
    }

    /// Connects to the host system D-Bus with an explicit execution/verify/rollback timeout.
    ///
    /// # Errors
    ///
    /// Returns `AgentUnavailable` if the system bus cannot be reached.
    pub async fn connect_system_with_exec_timeout(
        exec_timeout: Duration,
    ) -> Result<Self, AppError> {
        let connection = connect_system_bus().await?;
        Ok(Self::with_timeouts(
            connection,
            Duration::from_millis(DEFAULT_CALL_TIMEOUT_MS),
            Duration::from_millis(Self::DEFAULT_AUTHORIZE_TIMEOUT_MS),
            exec_timeout,
        ))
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
        let timeout = select_method_timeout(
            method,
            self.read_timeout,
            self.authorize_timeout,
            self.exec_timeout,
        );
        let call = self.connection.call_method(
            Some(BUS_NAME),
            OBJECT_PATH,
            Some(INTERFACE_NAME),
            method,
            &arg,
        );

        let message = tokio::time::timeout(timeout, call)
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

async fn connect_system_bus() -> Result<zbus::Connection, AppError> {
    zbus::Connection::system().await.map_err(|_| AppError {
        code: ErrorCode::AgentUnavailable,
        message: "Unable to connect to the system D-Bus daemon.".to_owned(),
        retryable: true,
        user_action: Some("Ensure dbus and linux-doctor-agent services are running.".to_owned()),
        correlation_id: "ld-agent-client".to_owned(),
        details: None,
    })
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

fn select_method_timeout(
    method: &str,
    read_timeout: Duration,
    authorize_timeout: Duration,
    exec_timeout: Duration,
) -> Duration {
    match method {
        "AuthorizePlan" => authorize_timeout,
        "ExecuteOperation" | "VerifyOperation" | "RollbackOperation" => exec_timeout,
        _ => read_timeout,
    }
}

fn map_zbus_error(err: &zbus::Error, request_id: &str) -> AppError {
    let fdo_err = match err {
        zbus::Error::FDO(inner) => Some(inner.as_ref()),
        _ => None,
    };
    if matches!(fdo_err, Some(zbus::fdo::Error::AccessDenied(_)))
        || matches!(err, zbus::Error::MethodError(name, _, _) if name.as_str().ends_with("AccessDenied"))
    {
        return client_error(
            ErrorCode::PermissionDenied,
            "D-Bus access to privileged agent was denied.",
            false,
            request_id,
        );
    }
    if matches!(fdo_err, Some(zbus::fdo::Error::InvalidArgs(_)))
        || matches!(err, zbus::Error::MethodError(name, _, _) if name.as_str().ends_with("InvalidArgs"))
    {
        return client_error(
            ErrorCode::InvalidArgument,
            "D-Bus rejected invalid method arguments.",
            false,
            request_id,
        );
    }
    if matches!(fdo_err, Some(zbus::fdo::Error::UnknownMethod(_)))
        || matches!(err, zbus::Error::MethodError(name, _, _) if name.as_str().ends_with("UnknownMethod"))
    {
        return client_error(
            ErrorCode::NotFound,
            "Requested agent method does not exist.",
            false,
            request_id,
        );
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use zbus::names::OwnedErrorName;

    fn sample_method_call() -> zbus::Message {
        zbus::Message::method_call(OBJECT_PATH, "GetAgentInfo")
            .build(&())
            .expect("valid method call message")
    }

    fn method_error(name: &str) -> zbus::Error {
        let err_name: OwnedErrorName = name.try_into().expect("valid D-Bus error name");
        let reply = sample_method_call();
        zbus::Error::MethodError(err_name, Some("detail".to_owned()), reply)
    }

    #[test]
    fn decode_response_accepts_valid_ok_envelope() {
        let envelope = json!({
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "req-123",
            "ok": true,
            "data": { "value": 42 },
            "error": null
        })
        .to_string();

        let decoded: Value = decode_response(&envelope, "req-123").expect("valid envelope");
        assert_eq!(decoded, json!({ "value": 42 }));
    }

    #[test]
    fn decode_response_passes_through_structured_app_error_even_when_request_id_differs() {
        let expected = AppError {
            code: ErrorCode::PermissionDenied,
            message: "Authorization was denied.".to_owned(),
            retryable: true,
            user_action: Some("Grant Polkit permission.".to_owned()),
            correlation_id: "agent-corr-99".to_owned(),
            details: Some(json!({ "op": "systemd.user_service.restart" })),
        };
        let envelope = json!({
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "different-envelope-id",
            "ok": false,
            "data": null,
            "error": expected
        })
        .to_string();

        let err = decode_response::<Value>(&envelope, "client-req-1").expect_err("must return err");
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert_eq!(err.message, "Authorization was denied.");
        assert!(err.retryable);
        assert_eq!(err.correlation_id, "agent-corr-99");
        assert_eq!(
            err.details,
            Some(json!({ "op": "systemd.user_service.restart" }))
        );
    }

    #[test]
    fn decode_response_rejects_oversized_reply() {
        let oversized = "x".repeat(MAX_PAYLOAD_BYTES + 1);
        let err =
            decode_response::<Value>(&oversized, "req-big").expect_err("oversized reply rejected");
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(!err.retryable);
        assert!(err.message.contains("1 MiB"));
    }

    #[test]
    fn decode_response_rejects_malformed_json() {
        let err = decode_response::<Value>("{not valid json", "req-bad")
            .expect_err("malformed json rejected");
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(!err.retryable);
    }

    #[test]
    fn decode_response_rejects_wrong_protocol_version() {
        let envelope = json!({
            "protocol_version": PROTOCOL_VERSION + 1,
            "request_id": "req-ver",
            "ok": true,
            "data": {},
            "error": null
        })
        .to_string();

        let err =
            decode_response::<Value>(&envelope, "req-ver").expect_err("wrong version rejected");
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(!err.retryable);
    }

    #[test]
    fn decode_response_rejects_mismatched_request_id_on_ok_envelope() {
        let envelope = json!({
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "other-req",
            "ok": true,
            "data": {},
            "error": null
        })
        .to_string();

        let err =
            decode_response::<Value>(&envelope, "expected-req").expect_err("mismatch rejected");
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(!err.retryable);
    }

    #[test]
    fn decode_response_rejects_ok_envelope_without_data() {
        let envelope = json!({
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "req-empty",
            "ok": true,
            "data": null,
            "error": null
        })
        .to_string();

        let err =
            decode_response::<Value>(&envelope, "req-empty").expect_err("missing data rejected");
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(!err.retryable);
    }

    #[test]
    fn decode_response_rejects_error_envelope_without_error() {
        let envelope = json!({
            "protocol_version": PROTOCOL_VERSION,
            "request_id": "req-no-err",
            "ok": false,
            "data": null,
            "error": null
        })
        .to_string();

        let err =
            decode_response::<Value>(&envelope, "req-no-err").expect_err("missing error rejected");
        assert_eq!(err.code, ErrorCode::InternalError);
        assert!(!err.retryable);
    }

    #[test]
    fn map_zbus_error_maps_known_method_errors_and_fallbacks() {
        let denied = map_zbus_error(
            &method_error("org.freedesktop.DBus.Error.AccessDenied"),
            "req-a",
        );
        assert_eq!(denied.code, ErrorCode::PermissionDenied);
        assert!(!denied.retryable);

        let invalid = map_zbus_error(
            &method_error("org.freedesktop.DBus.Error.InvalidArgs"),
            "req-b",
        );
        assert_eq!(invalid.code, ErrorCode::InvalidArgument);
        assert!(!invalid.retryable);

        let missing = map_zbus_error(
            &method_error("org.freedesktop.DBus.Error.UnknownMethod"),
            "req-c",
        );
        assert_eq!(missing.code, ErrorCode::NotFound);
        assert!(!missing.retryable);

        let unrecognized =
            map_zbus_error(&method_error("org.freedesktop.DBus.Error.Failed"), "req-d");
        assert_eq!(unrecognized.code, ErrorCode::AgentUnavailable);
        assert!(!unrecognized.retryable);

        let non_method = map_zbus_error(&zbus::Error::MissingField, "req-e");
        assert_eq!(non_method.code, ErrorCode::AgentUnavailable);
        assert!(!non_method.retryable);
    }

    #[test]
    fn maps_zbus_6_fdo_errors_to_expected_domain_codes() {
        let denied = zbus::Error::FDO(Box::new(zbus::fdo::Error::AccessDenied(
            "denied".to_owned(),
        )));
        let invalid = zbus::Error::FDO(Box::new(zbus::fdo::Error::InvalidArgs(
            "bad args".to_owned(),
        )));
        let unknown =
            zbus::Error::FDO(Box::new(zbus::fdo::Error::UnknownMethod("nope".to_owned())));
        let other = zbus::Error::FDO(Box::new(zbus::fdo::Error::Failed("boom".to_owned())));

        let denied_err = map_zbus_error(&denied, "req-1");
        let invalid_err = map_zbus_error(&invalid, "req-2");
        let unknown_err = map_zbus_error(&unknown, "req-3");
        let other_err = map_zbus_error(&other, "req-4");

        assert_eq!(denied_err.code, ErrorCode::PermissionDenied);
        assert_eq!(invalid_err.code, ErrorCode::InvalidArgument);
        assert_eq!(unknown_err.code, ErrorCode::NotFound);
        assert_eq!(other_err.code, ErrorCode::AgentUnavailable);
        assert!(!denied_err.retryable);
        assert!(!invalid_err.retryable);
        assert!(!unknown_err.retryable);
        assert!(!other_err.retryable);
    }

    #[test]
    fn execution_timeout_and_authorize_defaults_match_contract() {
        assert_eq!(DbusAgentClient::DEFAULT_AUTHORIZE_TIMEOUT_MS, 120_000);
        assert_eq!(
            DbusAgentClient::execution_timeout_for(5),
            Duration::from_secs(30)
        );
        assert_eq!(
            DbusAgentClient::execution_timeout_for(30),
            Duration::from_secs(40)
        );
        assert_eq!(
            DbusAgentClient::execution_timeout_for(120),
            Duration::from_secs(130)
        );
        assert_eq!(
            DbusAgentClient::execution_timeout_for(300),
            Duration::from_secs(150)
        );
    }

    #[tokio::test]
    async fn with_timeouts_and_with_timeout_configure_expected_durations() {
        let Ok(conn) = zbus::Connection::session().await else {
            // Skip D-Bus connection sub-check only if no session bus exists in test env;
            // constructor behavior is still checked via the pure timeout test above.
            return;
        };
        let default_client = DbusAgentClient::new(conn.clone());
        assert_eq!(default_client.read_timeout, Duration::from_secs(10));
        assert_eq!(default_client.authorize_timeout, Duration::from_secs(120));
        assert_eq!(default_client.exec_timeout, Duration::from_secs(40));

        let client = DbusAgentClient::with_timeouts(
            conn.clone(),
            Duration::from_secs(10),
            Duration::from_secs(120),
            Duration::from_secs(45),
        );
        assert_eq!(client.read_timeout, Duration::from_secs(10));
        assert_eq!(client.authorize_timeout, Duration::from_secs(120));
        assert_eq!(client.exec_timeout, Duration::from_secs(45));

        let compat = DbusAgentClient::with_timeout(conn, Duration::from_millis(80));
        assert_eq!(compat.read_timeout, Duration::from_millis(80));
        assert_eq!(compat.authorize_timeout, Duration::from_millis(80));
        assert_eq!(compat.exec_timeout, Duration::from_millis(80));
    }

    #[test]
    fn select_method_timeout_assigns_expected_budget_per_method() {
        let read = Duration::from_secs(10);
        let auth = Duration::from_secs(120);
        let exec = Duration::from_secs(40);

        for quick in [
            "GetAgentInfo",
            "GetSystemSnapshot",
            "CheckOperation",
            "GetOperationStatus",
            "CancelTransaction",
            "GetAuditEvents",
        ] {
            assert_eq!(select_method_timeout(quick, read, auth, exec), read);
        }
        assert_eq!(
            select_method_timeout("AuthorizePlan", read, auth, exec),
            auth
        );
        for op_method in ["ExecuteOperation", "VerifyOperation", "RollbackOperation"] {
            assert_eq!(select_method_timeout(op_method, read, auth, exec), exec);
        }
    }
}
