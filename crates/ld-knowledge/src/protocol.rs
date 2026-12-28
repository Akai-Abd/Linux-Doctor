//! Canonical `/api/v1` REST envelopes, DTOs, and validation helpers (`ADR-011`, `TDD §4.5`).

use ld_domain::{AppError, ErrorCode, RepairRisk, ReviewStatus, UnixMillis};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::trust::{ContentSignature, DeprecationNotice};

/// Canonical remote REST API base path prefix (`ADR-011`).
pub const API_BASE_PATH: &str = "/api/v1";
/// Canonical remote REST API version label (`ADR-011`).
pub const API_VERSION: &str = "v1";
/// Canonical protocol version shared across client/server envelopes (`ADR-011`).
pub const PROTOCOL_VERSION: u32 = 1;
/// Default maximum response/request body size (`1 MiB`, `TDD §4.1`).
pub const DEFAULT_MAX_BODY_BYTES: usize = 1_048_576;
/// Maximum allowed path ID segment length.
pub const MAX_API_ID_LEN: usize = 128;
/// Maximum allowed knowledge search query length.
pub const MAX_QUERY_LEN: usize = 256;
/// Maximum allowed knowledge search result limit.
pub const MAX_SEARCH_LIMIT: u32 = 50;
/// Maximum allowed feedback comment length.
pub const MAX_FEEDBACK_COMMENT_LEN: usize = 512;

/// Canonical response envelope (`ADR-011`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiResponse<T> {
    /// Payload on success (`None` when `error` is populated).
    pub data: Option<T>,
    /// Envelope metadata (`request_id`, `api_version`, `protocol_version`).
    pub meta: ApiMeta,
    /// Structured error payload on failure (`None` on success).
    pub error: Option<ApiError>,
}

/// Metadata attached to every canonical `/api/v1` response envelope (`ADR-011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiMeta {
    /// Correlation identifier echoing the request.
    pub request_id: String,
    /// API version string (must equal [`API_VERSION`]).
    pub api_version: String,
    /// Numeric protocol version (must equal [`PROTOCOL_VERSION`]).
    pub protocol_version: u32,
}

/// Canonical remote API error payload (`ADR-011`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApiError {
    /// Stable machine-readable error code.
    pub code: String,
    /// Safe user-facing error summary.
    pub message: String,
    /// Whether retrying later may succeed.
    pub retryable: bool,
    /// Optional safe user guidance.
    pub user_action: Option<String>,
    /// Correlation ID for support diagnostics.
    pub correlation_id: String,
    /// Optional redacted structured details.
    #[serde(default)]
    pub details: Vec<Value>,
}

/// Response payload for `GET /api/v1/health`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HealthStatus {
    /// Service status string (e.g., `"ok"`).
    pub status: String,
    /// API version reported by the service.
    pub api_version: String,
    /// Protocol version reported by the service.
    pub protocol_version: u32,
}

/// Normalized platform descriptor sent on knowledge and playbook queries.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlatformQuery {
    /// Distribution ID (e.g., `"fedora"`, `"ubuntu"`).
    pub distribution_id: String,
    /// Distribution version ID (e.g., `"42"`, `"24.04"`).
    pub version_id: String,
    /// Coarse kernel release string (e.g., `"6.x"` or `"6.11"`).
    pub kernel_release: String,
    /// CPU architecture (e.g., `"x86_64"`, `"aarch64"`).
    pub architecture: String,
}

/// Request parameters for `GET /api/v1/knowledge/search`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KnowledgeSearchRequest {
    /// Search query string (bounded to [`MAX_QUERY_LEN`]).
    pub query: String,
    /// Target host platform metadata.
    pub platform: PlatformQuery,
    /// Optional category filters.
    pub categories: Vec<String>,
    /// Requested maximum results (`1..=50`).
    pub limit: u32,
    /// Preferred BCP 47 language code (e.g., `"en"`).
    pub language: String,
    /// Optional opaque pagination cursor.
    pub cursor: Option<String>,
}

/// Summary item returned by `GET /api/v1/knowledge/search`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeSearchItem {
    /// Opaque article identifier.
    pub id: String,
    /// Human-readable article title.
    pub title: String,
    /// Short summary.
    pub summary: String,
    /// Source attribution.
    pub source: String,
    /// Review status (`ReviewStatus::Verified` required for trusted display).
    pub review_status: ReviewStatus,
    /// Last updated timestamp (UTC Unix ms).
    pub updated_at: UnixMillis,
    /// Compatibility metadata object.
    pub compatibility: Value,
    /// SHA-256 hex digest of article body.
    pub content_hash: String,
}

/// Response payload for `GET /api/v1/knowledge/search`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeSearchResponse {
    /// Matching knowledge items.
    pub items: Vec<KnowledgeSearchItem>,
    /// Optional cursor for subsequent page.
    pub next_cursor: Option<String>,
}

/// Full article returned by `GET /api/v1/knowledge/articles/{id}`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeArticle {
    /// Opaque article identifier.
    pub id: String,
    /// Human-readable title.
    pub title: String,
    /// Short summary.
    pub summary: String,
    /// Untrusted Markdown body (render escaped, never execute).
    pub body_markdown: String,
    /// Source attribution.
    pub source: String,
    /// Optional canonical HTTPS source URL.
    pub source_url: Option<String>,
    /// Content license identifier (e.g., `"CC-BY-SA-4.0"`).
    pub license: Option<String>,
    /// Review status (`ReviewStatus::Verified` required).
    pub review_status: ReviewStatus,
    /// Last updated timestamp (UTC Unix ms).
    pub updated_at: UnixMillis,
    /// Compatibility metadata object.
    pub compatibility: Value,
    /// SHA-256 hex digest of `body_markdown`.
    pub content_hash: String,
    /// Optional cryptographic signature over `content_hash`.
    pub signature: Option<ContentSignature>,
}

/// Response payload for `POST /api/v1/diagnostic-reports`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DiagnosticReportResponse {
    /// Server-assigned opaque report identifier.
    pub report_id: String,
    /// Whether the report was accepted.
    pub accepted: bool,
    /// Server retention duration in days.
    pub retention_days: u32,
}

/// Request payload for `POST /api/v1/diagnostic-reports/{id}/feedback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackRequest {
    /// Whether the guidance or playbook was helpful.
    pub helpful: bool,
    /// Whether the issue was resolved.
    pub resolved: bool,
    /// Optional user comment (automatically redacted and bounded before upload).
    pub comment: Option<String>,
}

/// Response payload for `POST /api/v1/diagnostic-reports/{id}/feedback`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FeedbackResponse {
    /// Whether feedback was accepted.
    pub accepted: bool,
    /// Report ID associated with the feedback.
    pub report_id: String,
}

/// Summary entry returned by `GET /api/v1/playbooks/index`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookIndexEntry {
    /// Playbook identifier.
    pub id: String,
    /// Semantic version string.
    pub version: String,
    /// Human-readable title.
    pub title: String,
    /// Review status (`ReviewStatus::Verified` required).
    pub review_status: ReviewStatus,
    /// Risk classification.
    pub risk: RepairRisk,
    /// Supported distribution IDs.
    pub compatible_platforms: Vec<String>,
}

/// Response payload for `GET /api/v1/playbooks/index`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlaybookIndexResponse {
    /// Compatible playbook index entries.
    pub items: Vec<PlaybookIndexEntry>,
    /// Optional cursor for subsequent page.
    pub next_cursor: Option<String>,
}

/// Optional deprecation descriptor re-exported for convenience.
pub type PlaybookDeprecation = DeprecationNotice;

/// Validates an API base URL enforces `https://`, contains no userinfo, and has no control chars.
///
/// # Errors
///
/// Returns `ErrorCode::InvalidArgument` if the URL violates TLS or syntax hygiene rules.
pub fn validate_base_url(base_url: &str) -> Result<(), AppError> {
    if base_url.is_empty()
        || base_url.len() > 256
        || base_url.ends_with('/')
        || base_url
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(invalid_arg(
            "Remote base URL is empty, too long, ends with '/', or contains invalid characters.",
        ));
    }
    let Some(rest) = base_url.strip_prefix("https://") else {
        return Err(invalid_arg(
            "Remote knowledge base URL must use the https:// scheme.",
        ));
    };
    if rest.is_empty() || rest.contains('?') || rest.contains('#') {
        return Err(invalid_arg(
            "Remote base URL must not include query strings or fragments.",
        ));
    }
    let authority = rest.split('/').next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(invalid_arg(
            "Remote base URL must not include userinfo or an empty host.",
        ));
    }
    Ok(())
}

/// Validates a REST path identifier segment (`{id}`) against traversal, slashes, and control chars.
///
/// # Errors
///
/// Returns `ErrorCode::InvalidArgument` if the identifier is unsafe or out of bounds.
pub fn validate_api_id(id: &str) -> Result<(), AppError> {
    if id.is_empty() || id.len() > MAX_API_ID_LEN {
        return Err(invalid_arg(
            "API identifier must be between 1 and 128 characters.",
        ));
    }
    if id == "." || id.contains("..") {
        return Err(invalid_arg(
            "API identifier must not contain path traversal sequences.",
        ));
    }
    let valid_chars = id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'));
    if !valid_chars {
        return Err(invalid_arg(
            "API identifier contains disallowed characters.",
        ));
    }
    Ok(())
}

pub(crate) fn invalid_arg(message: &str) -> AppError {
    AppError {
        code: ErrorCode::InvalidArgument,
        message: message.to_owned(),
        retryable: false,
        user_action: Some(
            "Check remote knowledge configuration and request parameters.".to_owned(),
        ),
        correlation_id: "ld-knowledge".to_owned(),
        details: None,
    }
}
