//! Cache store abstraction mirroring `migrations/0002_knowledge_cache.sql` (`ADR-005`).

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;
use ld_domain::{AppError, ErrorCode, RepairRisk, ReviewStatus, UnixMillis};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use tokio::sync::RwLock;

use crate::protocol::invalid_arg;

/// Cached knowledge record mirroring `knowledge_cache` in `migrations/0002_knowledge_cache.sql`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct KnowledgeCacheEntry {
    /// Entry identifier.
    pub id: String,
    /// Content type (e.g., `"article"` or `"search_item"`).
    pub content_type: String,
    /// Human-readable title.
    pub title: String,
    /// Short summary.
    pub summary: String,
    /// Serialized JSON content payload.
    pub content_json: Value,
    /// Optional canonical source URL.
    pub source_url: Option<String>,
    /// Review status (`ReviewStatus::Verified` required to store).
    pub review_status: ReviewStatus,
    /// Platform compatibility JSON object.
    pub compatibility_json: Value,
    /// SHA-256 hex content digest.
    pub content_hash: String,
    /// Fetch timestamp (UTC Unix ms).
    pub fetched_at: UnixMillis,
    /// Optional expiry timestamp (UTC Unix ms).
    pub expires_at: Option<UnixMillis>,
}

/// Cached signed playbook record mirroring `playbook_cache` in `migrations/0002_knowledge_cache.sql`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PlaybookCacheEntry {
    /// Playbook identifier.
    pub id: String,
    /// Semantic version string.
    pub version: String,
    /// Serialized signed envelope JSON.
    pub content_json: Value,
    /// Detached signature string.
    pub signature: String,
    /// Signer key ID.
    pub signer_id: String,
    /// Compatible platforms JSON array.
    pub compatible_platforms_json: Value,
    /// Risk level.
    pub risk: RepairRisk,
    /// SHA-256 hex digest of YAML content.
    pub content_hash: String,
    /// Fetch timestamp (UTC Unix ms).
    pub fetched_at: UnixMillis,
    /// Optional expiry timestamp (UTC Unix ms).
    pub expires_at: Option<UnixMillis>,
    /// Whether enabled for local use (always defaults to `false`).
    pub enabled: bool,
}

/// Storage abstraction for reviewed knowledge and verified signed playbook caches.
///
/// Implementations may back this with `SQLite` (`migrations/0002_knowledge_cache.sql`)
/// or in-memory storage for tests/offline sessions.
#[async_trait]
pub trait KnowledgeCacheStore: Send + Sync {
    /// Stores a verified knowledge entry.
    async fn put_knowledge(&self, entry: KnowledgeCacheEntry) -> Result<(), AppError>;
    /// Retrieves an unexpired knowledge entry by ID.
    async fn get_knowledge(&self, id: &str, now: UnixMillis) -> Option<KnowledgeCacheEntry>;
    /// Searches unexpired cached knowledge entries matching a case-insensitive query.
    async fn search_knowledge(
        &self,
        query: &str,
        limit: usize,
        now: UnixMillis,
    ) -> Vec<KnowledgeCacheEntry>;
    /// Stores a verified playbook entry (always defaults to `enabled = false`).
    async fn put_playbook(&self, entry: PlaybookCacheEntry) -> Result<(), AppError>;
    /// Retrieves an unexpired cached playbook entry by `(id, version)`.
    async fn get_playbook(
        &self,
        id: &str,
        version: &str,
        now: UnixMillis,
    ) -> Option<PlaybookCacheEntry>;
}

/// Thread-safe in-memory [`KnowledgeCacheStore`] implementation.
#[derive(Debug, Clone, Default)]
pub struct InMemoryKnowledgeCache {
    knowledge: Arc<RwLock<HashMap<String, KnowledgeCacheEntry>>>,
    playbooks: Arc<RwLock<HashMap<(String, String), PlaybookCacheEntry>>>,
}

impl InMemoryKnowledgeCache {
    /// Creates an empty in-memory cache store.
    pub fn new() -> Self {
        Self::default()
    }
}

#[async_trait]
impl KnowledgeCacheStore for InMemoryKnowledgeCache {
    async fn put_knowledge(&self, entry: KnowledgeCacheEntry) -> Result<(), AppError> {
        if entry.review_status != ReviewStatus::Verified {
            return Err(AppError {
                code: ErrorCode::InvalidArgument,
                message: "Only verified knowledge entries may be cached.".to_owned(),
                retryable: false,
                user_action: None,
                correlation_id: "ld-knowledge-cache".to_owned(),
                details: None,
            });
        }
        self.knowledge.write().await.insert(entry.id.clone(), entry);
        Ok(())
    }

    async fn get_knowledge(&self, id: &str, now: UnixMillis) -> Option<KnowledgeCacheEntry> {
        let guard = self.knowledge.read().await;
        guard
            .get(id)
            .filter(|entry| !is_expired(entry.expires_at, now))
            .cloned()
    }

    async fn search_knowledge(
        &self,
        query: &str,
        limit: usize,
        now: UnixMillis,
    ) -> Vec<KnowledgeCacheEntry> {
        let needle = query.to_ascii_lowercase();
        let terms: Vec<&str> = needle.split_whitespace().filter(|t| t.len() >= 2).collect();
        if terms.is_empty() || limit == 0 {
            return Vec::new();
        }
        let guard = self.knowledge.read().await;
        let mut ranked: Vec<(usize, KnowledgeCacheEntry)> = guard
            .values()
            .filter(|entry| {
                entry.review_status == ReviewStatus::Verified && !is_expired(entry.expires_at, now)
            })
            .filter_map(|entry| {
                let haystack = format!(
                    "{} {}",
                    entry.title.to_ascii_lowercase(),
                    entry.summary.to_ascii_lowercase()
                );
                let hits = terms.iter().filter(|t| haystack.contains(**t)).count();
                (hits > 0).then(|| (hits, entry.clone()))
            })
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        ranked.into_iter().take(limit).map(|(_, e)| e).collect()
    }

    async fn put_playbook(&self, mut entry: PlaybookCacheEntry) -> Result<(), AppError> {
        validate_non_empty(&entry.id, "Playbook entry id must not be empty.")?;
        validate_non_empty(&entry.version, "Playbook entry version must not be empty.")?;
        validate_non_empty(
            &entry.signature,
            "Playbook entry signature must not be empty.",
        )?;
        validate_non_empty(
            &entry.signer_id,
            "Playbook entry signer_id must not be empty.",
        )?;
        validate_non_empty(
            &entry.content_hash,
            "Playbook entry content_hash must not be empty.",
        )?;
        // Playbooks fetched from remote APIs are always cached disabled by default.
        entry.enabled = false;
        self.playbooks
            .write()
            .await
            .insert((entry.id.clone(), entry.version.clone()), entry);
        Ok(())
    }

    async fn get_playbook(
        &self,
        id: &str,
        version: &str,
        now: UnixMillis,
    ) -> Option<PlaybookCacheEntry> {
        let guard = self.playbooks.read().await;
        guard
            .get(&(id.to_owned(), version.to_owned()))
            .filter(|entry| !is_expired(entry.expires_at, now))
            .cloned()
    }
}

fn validate_non_empty(value: &str, message: &str) -> Result<(), AppError> {
    if value.trim().is_empty() {
        return Err(invalid_arg(message));
    }
    Ok(())
}

fn is_expired(expires_at: Option<UnixMillis>, now: UnixMillis) -> bool {
    expires_at.is_some_and(|exp| now.0 >= exp.0)
}
