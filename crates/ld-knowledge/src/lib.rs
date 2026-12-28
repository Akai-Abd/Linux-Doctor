//! Optional HTTPS knowledge client, trust verification, consent-gated report upload,
//! and cache contracts for Linux Doctor (`ADR-005`, `ADR-007`, `ADR-011`, `TDD-016`).
//!
//! This crate has NO privileged-agent dependencies and defaults to completely offline,
//! fail-closed operation (`OfflineTransport`, `DenyAllSignatureVerifier`,
//! `remote_knowledge_enabled = false`).

pub mod cache;
pub mod client;
pub mod consent;
pub mod offline_articles;
pub mod protocol;
pub mod transport;
pub mod trust;

pub use cache::{
    InMemoryKnowledgeCache, KnowledgeCacheEntry, KnowledgeCacheStore, PlaybookCacheEntry,
};
pub use client::{KnowledgeClient, KnowledgeClientConfig};
pub use consent::{
    ConsentReceipt, DiagnosticReportPayload, REPORT_SCHEMA_VERSION, RedactedEvidenceItem,
    RedactedFindingPayload, ReportPlatform, STRICT_REDACTION_PROFILE, normalize_kernel_major_minor,
};
pub use offline_articles::{
    OfflineArticle, OfflineArticleMatch, offline_articles, search_offline_articles,
};
pub use protocol::{
    API_BASE_PATH, API_VERSION, ApiError, ApiMeta, ApiResponse, DEFAULT_MAX_BODY_BYTES,
    DiagnosticReportResponse, FeedbackRequest, FeedbackResponse, HealthStatus, KnowledgeArticle,
    KnowledgeSearchItem, KnowledgeSearchRequest, KnowledgeSearchResponse, PROTOCOL_VERSION,
    PlatformQuery, PlaybookIndexEntry, PlaybookIndexResponse, validate_api_id, validate_base_url,
};
pub use transport::{
    HttpMethod, KnowledgeTransport, OfflineTransport, TransportRequest, TransportResponse,
    validate_transport_request, validate_transport_response,
};
pub use trust::{
    ContentSignature, ContentTrustStore, DenyAllSignatureVerifier, DeprecationNotice,
    Ed25519SignatureVerifier, SignatureVerifier, SignedPlaybookEnvelope, TrustedKey,
    canonical_playbook_digest, sha256_hex, verify_article_trust, verify_playbook_envelope,
};
