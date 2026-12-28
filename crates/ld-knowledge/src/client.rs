//! High-level client implementing all 7 canonical `/api/v1` REST endpoints (`ADR-011`, `TDD §4.5`).

use std::collections::HashMap;

use ld_config::redact_text;
use ld_domain::{AppError, ErrorCode, ReviewStatus, UnixMillis};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::json;
use uuid::Uuid;

use crate::cache::{
    InMemoryKnowledgeCache, KnowledgeCacheEntry, KnowledgeCacheStore, PlaybookCacheEntry,
};
use crate::consent::DiagnosticReportPayload;
use crate::protocol::{
    API_BASE_PATH, API_VERSION, ApiResponse, DEFAULT_MAX_BODY_BYTES, DiagnosticReportResponse,
    FeedbackRequest, FeedbackResponse, HealthStatus, KnowledgeArticle, KnowledgeSearchItem,
    KnowledgeSearchRequest, KnowledgeSearchResponse, MAX_FEEDBACK_COMMENT_LEN, MAX_QUERY_LEN,
    MAX_SEARCH_LIMIT, PROTOCOL_VERSION, PlatformQuery, PlaybookIndexResponse, invalid_arg,
    validate_api_id, validate_base_url,
};
use crate::transport::{
    HttpMethod, KnowledgeTransport, OfflineTransport, TransportRequest, validate_transport_request,
    validate_transport_response,
};
use crate::trust::{
    ContentTrustStore, DenyAllSignatureVerifier, SignatureVerifier, SignedPlaybookEnvelope,
    verify_article_trust, verify_playbook_envelope,
};

const DEFAULT_CACHE_TTL_MS: i64 = 3_600_000;

/// Configuration for [`KnowledgeClient`] (defaults to offline / disabled).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KnowledgeClientConfig {
    /// Remote HTTPS base URL (no trailing slash, no userinfo).
    pub base_url: String,
    /// Mirrors `ld_config::AppConfig::remote_knowledge_enabled` (default `false`).
    pub remote_knowledge_enabled: bool,
    /// Per-request timeout budget in milliseconds.
    pub timeout_ms: u64,
    /// Maximum allowed response/request body size in bytes (`<= 1 MiB`).
    pub max_body_bytes: usize,
    /// Client application version sent in headers.
    pub app_version: String,
}

impl Default for KnowledgeClientConfig {
    fn default() -> Self {
        Self {
            base_url: "https://api.linuxdoctor.invalid".to_owned(),
            remote_knowledge_enabled: false,
            timeout_ms: 10_000,
            max_body_bytes: DEFAULT_MAX_BODY_BYTES,
            app_version: env!("CARGO_PKG_VERSION").to_owned(),
        }
    }
}

/// Optional remote knowledge, playbook verification, and consent-gated upload client.
#[derive(Debug, Clone)]
pub struct KnowledgeClient<T, V, C> {
    config: KnowledgeClientConfig,
    transport: T,
    verifier: V,
    trust_store: ContentTrustStore,
    cache: C,
}

impl KnowledgeClient<OfflineTransport, DenyAllSignatureVerifier, InMemoryKnowledgeCache> {
    /// Constructs a fail-closed offline client guaranteed to perform zero network I/O.
    pub fn offline() -> Self {
        Self {
            config: KnowledgeClientConfig::default(),
            transport: OfflineTransport,
            verifier: DenyAllSignatureVerifier,
            trust_store: ContentTrustStore::new(),
            cache: InMemoryKnowledgeCache::new(),
        }
    }
}

impl<T, V, C> KnowledgeClient<T, V, C>
where
    T: KnowledgeTransport,
    V: SignatureVerifier,
    C: KnowledgeCacheStore,
{
    /// Constructs a validated [`KnowledgeClient`].
    ///
    /// # Errors
    ///
    /// Returns `ErrorCode::InvalidArgument` if `base_url`, `timeout_ms`, or `max_body_bytes` is invalid.
    pub fn new(
        config: KnowledgeClientConfig,
        transport: T,
        verifier: V,
        trust_store: ContentTrustStore,
        cache: C,
    ) -> Result<Self, AppError> {
        validate_base_url(&config.base_url)?;
        if config.timeout_ms == 0 {
            return Err(invalid_arg(
                "Knowledge client timeout_ms must be greater than zero.",
            ));
        }
        if config.max_body_bytes == 0 || config.max_body_bytes > DEFAULT_MAX_BODY_BYTES {
            return Err(invalid_arg("max_body_bytes must be within 1..=1048576."));
        }
        Ok(Self {
            config,
            transport,
            verifier,
            trust_store,
            cache,
        })
    }

    /// `GET /api/v1/health` — checks optional remote service health.
    ///
    /// # Errors
    ///
    /// Returns `NetworkUnavailable` when disabled/offline, or envelope/transport errors on failure.
    pub async fn health(&self) -> Result<HealthStatus, AppError> {
        self.ensure_enabled()?;
        self.send_json(
            HttpMethod::Get,
            &format!("{API_BASE_PATH}/health"),
            vec![],
            None::<&()>,
        )
        .await
    }

    /// `GET /api/v1/knowledge/search` — searches reviewed knowledge, filtering out unverified items.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument` on invalid query bounds or `NetworkUnavailable` when offline.
    pub async fn search_knowledge(
        &self,
        req: &KnowledgeSearchRequest,
        now: UnixMillis,
    ) -> Result<KnowledgeSearchResponse, AppError> {
        validate_search_request(req)?;
        self.ensure_enabled()?;

        let mut query = vec![
            ("q".to_owned(), req.query.clone()),
            ("distro".to_owned(), req.platform.distribution_id.clone()),
            ("version".to_owned(), req.platform.version_id.clone()),
            ("kernel".to_owned(), req.platform.kernel_release.clone()),
            ("arch".to_owned(), req.platform.architecture.clone()),
            ("limit".to_owned(), req.limit.to_string()),
            ("lang".to_owned(), req.language.clone()),
        ];
        if !req.categories.is_empty() {
            query.push(("categories".to_owned(), req.categories.join(",")));
        }
        if let Some(cursor) = &req.cursor {
            query.push(("cursor".to_owned(), cursor.clone()));
        }

        let mut response: KnowledgeSearchResponse = self
            .send_json(
                HttpMethod::Get,
                &format!("{API_BASE_PATH}/knowledge/search"),
                query,
                None::<&()>,
            )
            .await?;

        response
            .items
            .retain(|item| item.review_status == ReviewStatus::Verified);

        for item in &response.items {
            if !is_valid_sha256_hex(&item.content_hash) {
                continue;
            }
            let entry = KnowledgeCacheEntry {
                id: item.id.clone(),
                content_type: "search_item".to_owned(),
                title: item.title.clone(),
                summary: item.summary.clone(),
                content_json: serde_json::to_value(item).unwrap_or(serde_json::Value::Null),
                source_url: None,
                review_status: item.review_status,
                compatibility_json: item.compatibility.clone(),
                content_hash: item.content_hash.clone(),
                fetched_at: now,
                expires_at: Some(UnixMillis(now.0.saturating_add(DEFAULT_CACHE_TTL_MS))),
            };
            self.cache.put_knowledge(entry).await?;
        }
        Ok(response)
    }

    /// Searches remote knowledge and falls back to unexpired cached verified entries on outage.
    ///
    /// Returns `(response, used_cache_fallback)`.
    ///
    /// # Errors
    ///
    /// Returns `AppError` only when remote fails AND no cached entries match.
    pub async fn search_knowledge_with_fallback(
        &self,
        req: &KnowledgeSearchRequest,
        now: UnixMillis,
    ) -> Result<(KnowledgeSearchResponse, bool), AppError> {
        match self.search_knowledge(req, now).await {
            Ok(resp) => Ok((resp, false)),
            Err(remote_err)
                if matches!(
                    remote_err.code,
                    ErrorCode::NetworkUnavailable
                        | ErrorCode::RemoteServiceUnavailable
                        | ErrorCode::RateLimited
                        | ErrorCode::OperationTimeout
                ) =>
            {
                let limit = usize::try_from(req.limit).unwrap_or(10);
                let cached = self.cache.search_knowledge(&req.query, limit, now).await;
                if cached.is_empty() {
                    return Err(remote_err);
                }
                let items = cached
                    .into_iter()
                    .map(|entry| KnowledgeSearchItem {
                        id: entry.id,
                        title: entry.title,
                        summary: entry.summary,
                        source: "local_cache".to_owned(),
                        review_status: entry.review_status,
                        updated_at: entry.fetched_at,
                        compatibility: entry.compatibility_json,
                        content_hash: entry.content_hash,
                    })
                    .collect();
                Ok((
                    KnowledgeSearchResponse {
                        items,
                        next_cursor: None,
                    },
                    true,
                ))
            }
            Err(other) => Err(other),
        }
    }

    /// `GET /api/v1/knowledge/articles/{id}` — fetches and verifies a knowledge article.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument` on unsafe ID, `PlaybookInvalid` on failed hash/review/signature,
    /// or `NetworkUnavailable` when offline.
    pub async fn get_article(
        &self,
        id: &str,
        now: UnixMillis,
    ) -> Result<KnowledgeArticle, AppError> {
        self.ensure_enabled()?;
        validate_api_id(id)?;
        let path = format!("{API_BASE_PATH}/knowledge/articles/{id}");
        let article: KnowledgeArticle = self
            .send_json(HttpMethod::Get, &path, vec![], None::<&()>)
            .await?;
        verify_article_trust(&article, id, &self.trust_store, &self.verifier, now)?;

        let entry = KnowledgeCacheEntry {
            id: article.id.clone(),
            content_type: "article".to_owned(),
            title: article.title.clone(),
            summary: article.summary.clone(),
            content_json: serde_json::to_value(&article).unwrap_or(serde_json::Value::Null),
            source_url: article.source_url.clone(),
            review_status: article.review_status,
            compatibility_json: article.compatibility.clone(),
            content_hash: article.content_hash.clone(),
            fetched_at: now,
            expires_at: Some(UnixMillis(now.0.saturating_add(DEFAULT_CACHE_TTL_MS))),
        };
        self.cache.put_knowledge(entry).await?;
        Ok(article)
    }

    /// `POST /api/v1/diagnostic-reports` — uploads a strictly redacted, consented report.
    ///
    /// # Errors
    ///
    /// Returns `AuthorizationRequired` if consent is missing, `UnsafeOperation` if sensitive data
    /// remains, or `NetworkUnavailable` when offline.
    pub async fn upload_diagnostic_report(
        &self,
        payload: &DiagnosticReportPayload,
    ) -> Result<DiagnosticReportResponse, AppError> {
        payload.verify_safe_for_upload()?;
        self.ensure_enabled()?;
        self.send_json(
            HttpMethod::Post,
            &format!("{API_BASE_PATH}/diagnostic-reports"),
            vec![],
            Some(payload),
        )
        .await
    }

    /// `POST /api/v1/diagnostic-reports/{id}/feedback` — submits bounded, redacted feedback.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument` on unsafe report ID or oversized comment, or `NetworkUnavailable` when offline.
    pub async fn submit_feedback(
        &self,
        report_id: &str,
        feedback: &FeedbackRequest,
    ) -> Result<FeedbackResponse, AppError> {
        validate_api_id(report_id)?;
        self.ensure_enabled()?;
        let sanitized_comment = match &feedback.comment {
            Some(comment) if comment.len() > MAX_FEEDBACK_COMMENT_LEN => {
                return Err(invalid_arg(
                    "Feedback comment exceeds maximum allowed length.",
                ));
            }
            Some(comment) => {
                let (clean, _) = redact_text(comment);
                Some(clean)
            }
            None => None,
        };
        let sanitized = FeedbackRequest {
            helpful: feedback.helpful,
            resolved: feedback.resolved,
            comment: sanitized_comment,
        };
        let path = format!("{API_BASE_PATH}/diagnostic-reports/{report_id}/feedback");
        self.send_json(HttpMethod::Post, &path, vec![], Some(&sanitized))
            .await
    }

    /// `GET /api/v1/playbooks/index` — fetches compatible playbook index, keeping only verified items.
    ///
    /// # Errors
    ///
    /// Returns `NetworkUnavailable` when offline or transport/envelope errors on failure.
    pub async fn fetch_playbook_index(
        &self,
        platform: &PlatformQuery,
    ) -> Result<PlaybookIndexResponse, AppError> {
        self.ensure_enabled()?;
        let query = vec![
            ("distro".to_owned(), platform.distribution_id.clone()),
            ("version".to_owned(), platform.version_id.clone()),
            ("kernel".to_owned(), platform.kernel_release.clone()),
            ("arch".to_owned(), platform.architecture.clone()),
        ];
        let mut resp: PlaybookIndexResponse = self
            .send_json(
                HttpMethod::Get,
                &format!("{API_BASE_PATH}/playbooks/index"),
                query,
                None::<&()>,
            )
            .await?;
        resp.items
            .retain(|entry| entry.review_status == ReviewStatus::Verified);
        Ok(resp)
    }

    /// `GET /api/v1/playbooks/{id}` — fetches, verifies signature/hash/trust/YAML, and caches disabled.
    ///
    /// # Errors
    ///
    /// Returns `PlaybookInvalid`, `PlaybookDeprecated`, `InvalidArgument`, or `NetworkUnavailable`.
    pub async fn fetch_playbook(
        &self,
        id: &str,
        now: UnixMillis,
    ) -> Result<SignedPlaybookEnvelope, AppError> {
        self.ensure_enabled()?;
        validate_api_id(id)?;
        let path = format!("{API_BASE_PATH}/playbooks/{id}");
        let envelope: SignedPlaybookEnvelope = self
            .send_json(HttpMethod::Get, &path, vec![], None::<&()>)
            .await?;
        verify_playbook_envelope(&envelope, id, &self.trust_store, &self.verifier, now)?;

        let cache_entry = PlaybookCacheEntry {
            id: envelope.id.clone(),
            version: envelope.version.clone(),
            content_json: serde_json::to_value(&envelope).unwrap_or(serde_json::Value::Null),
            signature: envelope.signature.signature_b64.clone(),
            signer_id: envelope.signature.key_id.clone(),
            compatible_platforms_json: json!(envelope.compatible_platforms),
            risk: envelope.risk,
            content_hash: envelope.content_hash.clone(),
            fetched_at: now,
            expires_at: envelope.expires_at,
            enabled: false,
        };
        self.cache.put_playbook(cache_entry).await?;
        Ok(envelope)
    }

    fn ensure_enabled(&self) -> Result<(), AppError> {
        if !self.config.remote_knowledge_enabled {
            return Err(AppError {
                code: ErrorCode::NetworkUnavailable,
                message: "Remote knowledge access is disabled by local configuration.".to_owned(),
                retryable: false,
                user_action: Some(
                    "Local diagnostics remain available offline; enable remote_knowledge_enabled to query remote APIs."
                        .to_owned(),
                ),
                correlation_id: "ld-knowledge-disabled".to_owned(),
                details: None,
            });
        }
        Ok(())
    }

    async fn send_json<B, R>(
        &self,
        method: HttpMethod,
        path: &str,
        query: Vec<(String, String)>,
        body: Option<&B>,
    ) -> Result<R, AppError>
    where
        B: Serialize,
        R: DeserializeOwned,
    {
        let request_id = format!("req-{}", Uuid::new_v4());
        let mut headers = HashMap::new();
        headers.insert("Accept".to_owned(), "application/json".to_owned());
        headers.insert("X-Request-Id".to_owned(), request_id.clone());
        headers.insert(
            "X-Protocol-Version".to_owned(),
            PROTOCOL_VERSION.to_string(),
        );
        headers.insert(
            "User-Agent".to_owned(),
            format!("linux-doctor/{}", self.config.app_version),
        );

        let encoded_body = if let Some(payload) = body {
            headers.insert("Content-Type".to_owned(), "application/json".to_owned());
            Some(
                serde_json::to_vec(payload)
                    .map_err(|_| invalid_arg("Failed to serialize request payload."))?,
            )
        } else {
            None
        };

        let request = TransportRequest {
            method,
            base_url: self.config.base_url.clone(),
            path: path.to_owned(),
            query,
            headers,
            body: encoded_body,
            timeout_ms: self.config.timeout_ms,
            max_body_bytes: self.config.max_body_bytes,
        };
        validate_transport_request(&request)?;

        let response = self.transport.execute(request).await?;
        validate_transport_response(&response, self.config.max_body_bytes)?;

        let envelope: ApiResponse<R> =
            serde_json::from_slice(&response.body).map_err(|_| AppError {
                code: ErrorCode::RemoteServiceUnavailable,
                message: "Remote service returned a malformed response envelope.".to_owned(),
                retryable: true,
                user_action: None,
                correlation_id: request_id.clone(),
                details: None,
            })?;

        if envelope.meta.request_id != request_id {
            return Err(AppError {
                code: ErrorCode::RemoteServiceUnavailable,
                message: "Remote service returned a mismatched request_id.".to_owned(),
                retryable: false,
                user_action: None,
                correlation_id: request_id,
                details: None,
            });
        }

        if envelope.meta.api_version != API_VERSION
            || envelope.meta.protocol_version != PROTOCOL_VERSION
        {
            return Err(AppError {
                code: ErrorCode::RemoteServiceUnavailable,
                message: "Remote service reported an incompatible API/protocol version.".to_owned(),
                retryable: false,
                user_action: Some("Update Linux Doctor before retrying remote access.".to_owned()),
                correlation_id: envelope.meta.request_id,
                details: None,
            });
        }

        if let Some(err) = envelope.error {
            return Err(AppError {
                code: map_remote_status(response.status),
                message: err.message,
                retryable: err.retryable,
                user_action: err.user_action,
                correlation_id: err.correlation_id,
                details: None,
            });
        }

        if !(200..300).contains(&response.status) {
            return Err(AppError {
                code: map_remote_status(response.status),
                message: "Remote knowledge request failed.".to_owned(),
                retryable: response.status >= 500 || response.status == 429,
                user_action: None,
                correlation_id: envelope.meta.request_id,
                details: None,
            });
        }

        envelope.data.ok_or_else(|| AppError {
            code: ErrorCode::RemoteServiceUnavailable,
            message: "Remote service returned an empty success envelope.".to_owned(),
            retryable: true,
            user_action: None,
            correlation_id: envelope.meta.request_id,
            details: None,
        })
    }
}

fn is_valid_sha256_hex(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|b| b.is_ascii_hexdigit())
}

fn validate_search_request(req: &KnowledgeSearchRequest) -> Result<(), AppError> {
    if req.query.trim().is_empty() || req.query.len() > MAX_QUERY_LEN {
        return Err(invalid_arg("Search query must be between 1 and 256 bytes."));
    }
    if req.limit == 0 || req.limit > MAX_SEARCH_LIMIT {
        return Err(invalid_arg("Search limit must be within 1..=50."));
    }
    Ok(())
}

fn map_remote_status(status: u16) -> ErrorCode {
    match status {
        400 | 422 => ErrorCode::InvalidArgument,
        401 | 403 => ErrorCode::PermissionDenied,
        404 => ErrorCode::NotFound,
        429 => ErrorCode::RateLimited,
        _ => ErrorCode::RemoteServiceUnavailable,
    }
}
