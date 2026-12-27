//! Shared internal service traits, IPC/REST envelopes, and event contracts (`ADR-011`).

use async_trait::async_trait;
use ld_domain::{
    AppError, RepairPlan, RepairTransaction, ScanId, ScanRequest, ScanSummary, UnixMillis,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Current canonical protocol version (`ADR-011`).
pub const PROTOCOL_VERSION: u32 = 1;

/// Default maximum serialized payload size (`1 MiB`, TDD §4.1).
pub const MAX_MESSAGE_BYTES: usize = 1024 * 1024;

/// Shared request envelope for IPC and control boundaries.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RequestEnvelope<T> {
    /// Wire protocol version.
    pub protocol_version: u32,
    /// Opaque request identifier.
    pub request_id: String,
    /// Typed request payload.
    pub payload: T,
}

/// Shared REST API response envelope (`ADR-011`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiResponseEnvelope<T> {
    /// Response data on success (`None` on error).
    pub data: Option<T>,
    /// Envelope metadata.
    pub meta: ResponseMeta,
    /// Structured safe error on failure (`None` on success).
    pub error: Option<AppError>,
}

/// Metadata attached to every API response envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResponseMeta {
    /// Request correlation identifier.
    pub request_id: String,
    /// API version tag (e.g., `"v1"`).
    pub api_version: String,
    /// Protocol version number.
    pub protocol_version: u32,
}

/// Typed internal event envelope (SAD §9.2).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct EventEnvelope {
    /// Unique event identifier.
    pub event_id: String,
    /// Dotted event name (e.g., `"scan.started"`).
    pub event_type: String,
    /// Event payload schema version.
    pub schema_version: u32,
    /// Occurrence timestamp (UTC Unix milliseconds).
    pub occurred_at: UnixMillis,
    /// Correlation identifier linking related events.
    pub correlation_id: String,
    /// Safe, redacted event payload.
    pub payload: Value,
}

/// Internal diagnostic service facade (SAD §8.1).
#[async_trait]
pub trait DiagnosticService: Send + Sync {
    /// Starts a read-only diagnostic scan.
    async fn start_scan(&self, request: ScanRequest) -> Result<ScanId, AppError>;
    /// Reads summary state for a scan.
    async fn get_scan(&self, scan_id: ScanId) -> Result<Option<ScanSummary>, AppError>;
    /// Requests cancellation of a running scan.
    async fn cancel_scan(&self, scan_id: ScanId) -> Result<(), AppError>;
}

/// Internal repair service facade (SAD §8.1).
#[async_trait]
pub trait RepairService: Send + Sync {
    /// Builds a reviewed repair plan without mutating the host.
    async fn build_plan(&self, finding_id: String) -> Result<RepairPlan, AppError>;
    /// Reads the durable state of a repair transaction.
    async fn get_transaction(
        &self,
        transaction_id: String,
    ) -> Result<Option<RepairTransaction>, AppError>;
}

/// Validates protocol version compatibility and enforces `MAX_MESSAGE_BYTES`.
///
/// # Errors
///
/// Returns `InvalidArgument` if version mismatches or encoded payload exceeds `max_bytes`.
pub fn validate_request_envelope<T: Serialize>(
    envelope: &RequestEnvelope<T>,
    max_bytes: usize,
) -> Result<(), AppError> {
    if envelope.protocol_version != PROTOCOL_VERSION {
        return Err(AppError {
            code: ld_domain::ErrorCode::InvalidArgument,
            message: format!(
                "Unsupported protocol version {}; expected {PROTOCOL_VERSION}.",
                envelope.protocol_version
            ),
            retryable: false,
            user_action: Some("Update client and agent to matching protocol versions.".to_owned()),
            correlation_id: envelope.request_id.clone(),
            details: None,
        });
    }
    if envelope.request_id.trim().is_empty() {
        return Err(AppError {
            code: ld_domain::ErrorCode::InvalidArgument,
            message: "Request identifier must not be empty.".to_owned(),
            retryable: false,
            user_action: None,
            correlation_id: "unknown".to_owned(),
            details: None,
        });
    }
    let encoded = serde_json::to_vec(envelope).map_err(|_| AppError {
        code: ld_domain::ErrorCode::InvalidArgument,
        message: "Request envelope could not be serialized.".to_owned(),
        retryable: false,
        user_action: None,
        correlation_id: envelope.request_id.clone(),
        details: None,
    })?;
    if encoded.len() > max_bytes {
        return Err(AppError {
            code: ld_domain::ErrorCode::InvalidArgument,
            message: format!("Request envelope exceeded maximum size of {max_bytes} bytes."),
            retryable: false,
            user_action: Some("Reduce payload size and retry.".to_owned()),
            correlation_id: envelope.request_id.clone(),
            details: None,
        });
    }
    Ok(())
}
