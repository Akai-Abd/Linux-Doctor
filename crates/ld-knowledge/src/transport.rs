//! HTTPS transport boundary with fail-closed offline default (`ADR-005`, `ADR-011`).

use std::collections::HashMap;

use async_trait::async_trait;
use ld_domain::{AppError, ErrorCode};

use crate::protocol::{API_BASE_PATH, DEFAULT_MAX_BODY_BYTES, invalid_arg, validate_base_url};

/// HTTP verb allowed for canonical `/api/v1` endpoints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpMethod {
    /// HTTP `GET`.
    Get,
    /// HTTP `POST`.
    Post,
}

impl HttpMethod {
    /// Returns the uppercase HTTP method token.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// Validated outbound HTTPS request descriptor passed to a [`KnowledgeTransport`].
#[derive(Debug, Clone)]
pub struct TransportRequest {
    /// HTTP verb.
    pub method: HttpMethod,
    /// Base URL (`https://...`, no userinfo).
    pub base_url: String,
    /// Path beginning with `/api/v1/` and free of traversal segments.
    pub path: String,
    /// Bounded query string key/value pairs.
    pub query: Vec<(String, String)>,
    /// Request headers (includes `X-Protocol-Version` and `X-Request-Id`).
    pub headers: HashMap<String, String>,
    /// Optional serialized JSON request body.
    pub body: Option<Vec<u8>>,
    /// Per-request timeout budget in milliseconds (`> 0`).
    pub timeout_ms: u64,
    /// Maximum allowed response body size in bytes (`<= 1 MiB` recommended).
    pub max_body_bytes: usize,
}

/// Raw HTTP response returned by a [`KnowledgeTransport`].
#[derive(Debug, Clone)]
pub struct TransportResponse {
    /// HTTP status code.
    pub status: u16,
    /// Raw response body bytes.
    pub body: Vec<u8>,
    /// Response headers.
    pub headers: HashMap<String, String>,
}

/// Async HTTPS transport abstraction enabling offline defaults and deterministic testing.
///
/// Production adapters MUST enforce TLS certificate verification and MUST NOT follow
/// cross-origin or downgrade redirects to `http://`.
#[async_trait]
pub trait KnowledgeTransport: Send + Sync {
    /// Executes a validated HTTPS request and returns its bounded response.
    async fn execute(&self, request: TransportRequest) -> Result<TransportResponse, AppError>;
}

/// Fail-closed default transport guaranteeing zero outbound network traffic.
#[derive(Debug, Clone, Copy, Default)]
pub struct OfflineTransport;

#[async_trait]
impl KnowledgeTransport for OfflineTransport {
    async fn execute(&self, _request: TransportRequest) -> Result<TransportResponse, AppError> {
        Err(AppError {
            code: ErrorCode::NetworkUnavailable,
            message: "Remote knowledge access is disabled in offline mode.".to_owned(),
            retryable: false,
            user_action: Some(
                "Enable remote knowledge explicitly in settings when network access is desired."
                    .to_owned(),
            ),
            correlation_id: "ld-knowledge-offline".to_owned(),
            details: None,
        })
    }
}

/// Validates outbound transport request constraints before invoking any network adapter.
///
/// # Errors
///
/// Returns `ErrorCode::InvalidArgument` for non-HTTPS URLs, userinfo, control chars,
/// paths outside `/api/v1/`, traversal sequences, zero timeouts, or oversized request bodies.
pub fn validate_transport_request(request: &TransportRequest) -> Result<(), AppError> {
    validate_base_url(&request.base_url)?;
    if !request.path.starts_with(&format!("{API_BASE_PATH}/")) {
        return Err(invalid_arg("Request path must start with /api/v1/."));
    }
    if request.path.contains("..")
        || request.path.contains('\\')
        || request.path.contains('?')
        || request.path.contains('#')
        || request
            .path
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid_arg(
            "Request path contains disallowed characters or traversal.",
        ));
    }
    if request.timeout_ms == 0 {
        return Err(invalid_arg("Request timeout_ms must be greater than zero."));
    }
    if request.max_body_bytes == 0 || request.max_body_bytes > DEFAULT_MAX_BODY_BYTES {
        return Err(invalid_arg("max_body_bytes must be within 1..=1048576."));
    }
    if let Some(body) = &request.body
        && body.len() > request.max_body_bytes
    {
        return Err(invalid_arg("Request body exceeds configured size cap."));
    }
    for (k, v) in &request.query {
        if k.chars().any(char::is_control) || v.chars().any(char::is_control) {
            return Err(invalid_arg(
                "Query parameters must not contain control characters.",
            ));
        }
    }
    for (k, v) in &request.headers {
        if k.chars().any(|c| c.is_control() || c.is_whitespace()) || v.chars().any(char::is_control)
        {
            return Err(invalid_arg("Headers must not contain control characters."));
        }
    }
    Ok(())
}

/// Validates response body bounds before parsing JSON payloads.
///
/// # Errors
///
/// Returns `ErrorCode::InvalidArgument` if the response exceeds `max_body_bytes`.
pub fn validate_transport_response(
    response: &TransportResponse,
    max_body_bytes: usize,
) -> Result<(), AppError> {
    if response.body.len() > max_body_bytes {
        return Err(invalid_arg(
            "Remote response body exceeds maximum allowed size.",
        ));
    }
    Ok(())
}
