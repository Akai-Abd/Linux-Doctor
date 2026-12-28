//! `SQLite`-backed [`KnowledgeCacheStore`] over `migrations/0002_knowledge_cache.sql` (`ADR-005`).

use crate::{SqliteStorage, deserialize_enum, map_db_error, serialize_enum, storage_error};
use async_trait::async_trait;
use ld_domain::{AppError, ErrorCode, RepairRisk, ReviewStatus, UnixMillis};
use ld_knowledge::{KnowledgeCacheEntry, KnowledgeCacheStore, PlaybookCacheEntry};
use rusqlite::{OptionalExtension, params, params_from_iter, types::Value as SqlValue};
use std::fmt::Write as _;

type RawKnowledgeRow = (
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    String,
    String,
    String,
    i64,
    Option<i64>,
);

type RawPlaybookRow = (
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    String,
    i64,
    Option<i64>,
    i64,
);

#[async_trait]
impl KnowledgeCacheStore for SqliteStorage {
    async fn put_knowledge(&self, entry: KnowledgeCacheEntry) -> Result<(), AppError> {
        if entry.review_status != ReviewStatus::Verified {
            return Err(storage_error(
                ErrorCode::InvalidArgument,
                "Only verified knowledge entries may be cached.",
                false,
            ));
        }
        validate_non_empty(&entry.id, "Knowledge entry id must not be empty.")?;
        validate_non_empty(
            &entry.content_type,
            "Knowledge entry content_type must not be empty.",
        )?;
        validate_non_empty(&entry.title, "Knowledge entry title must not be empty.")?;
        validate_non_empty(
            &entry.content_hash,
            "Knowledge entry content_hash must not be empty.",
        )?;

        let content_json = serde_json::to_string(&entry.content_json).map_err(|_| {
            storage_error(
                ErrorCode::InvalidArgument,
                "Failed to serialize knowledge content_json.",
                false,
            )
        })?;
        let compatibility_json =
            serde_json::to_string(&entry.compatibility_json).map_err(|_| {
                storage_error(
                    ErrorCode::InvalidArgument,
                    "Failed to serialize knowledge compatibility_json.",
                    false,
                )
            })?;
        let review_status = serialize_enum(&entry.review_status)?;

        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO knowledge_cache (
                id, content_type, title, summary, content_json, source_url,
                review_status, compatibility_json, content_hash, fetched_at, expires_at
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11)
             ON CONFLICT(id) DO UPDATE SET
                content_type = excluded.content_type,
                title = excluded.title,
                summary = excluded.summary,
                content_json = excluded.content_json,
                source_url = excluded.source_url,
                review_status = excluded.review_status,
                compatibility_json = excluded.compatibility_json,
                content_hash = excluded.content_hash,
                fetched_at = excluded.fetched_at,
                expires_at = excluded.expires_at",
            params![
                entry.id,
                entry.content_type,
                entry.title,
                entry.summary,
                content_json,
                entry.source_url,
                review_status,
                compatibility_json,
                entry.content_hash,
                entry.fetched_at.0,
                entry.expires_at.map(|ts| ts.0),
            ],
        )
        .map_err(map_db_error)?;
        Ok(())
    }

    async fn get_knowledge(&self, id: &str, now: UnixMillis) -> Option<KnowledgeCacheEntry> {
        let conn = self.lock_conn().ok()?;
        let raw = conn
            .query_row(
                "SELECT id, content_type, title, summary, content_json, source_url,
                        review_status, compatibility_json, content_hash, fetched_at, expires_at
                 FROM knowledge_cache
                 WHERE id = ?1
                   AND review_status = 'verified'
                   AND (expires_at IS NULL OR expires_at > ?2)",
                params![id, now.0],
                read_knowledge_row,
            )
            .optional()
            .ok()??;
        decode_knowledge_row(raw).ok()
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

        let mut sql = String::from(
            "SELECT id, content_type, title, summary, content_json, source_url,
                    review_status, compatibility_json, content_hash, fetched_at, expires_at
             FROM knowledge_cache
             WHERE review_status = 'verified'
               AND (expires_at IS NULL OR expires_at > ?1)
               AND (",
        );
        let mut sql_params: Vec<SqlValue> = Vec::with_capacity(terms.len() + 1);
        sql_params.push(SqlValue::Integer(now.0));
        for (idx, term) in terms.iter().enumerate() {
            if idx > 0 {
                sql.push_str(" OR ");
            }
            let bind_index = idx + 2;
            let _ = write!(
                &mut sql,
                "(LOWER(title) LIKE ?{bind_index} ESCAPE '\\' OR LOWER(summary) LIKE ?{bind_index} ESCAPE '\\')"
            );
            sql_params.push(SqlValue::Text(format!("%{}%", escape_like(term))));
        }
        sql.push(')');

        let Ok(conn) = self.lock_conn() else {
            return Vec::new();
        };
        let Ok(mut stmt) = conn.prepare(&sql) else {
            return Vec::new();
        };
        let Ok(rows) = stmt.query_map(params_from_iter(sql_params), read_knowledge_row) else {
            return Vec::new();
        };

        let mut ranked: Vec<(usize, KnowledgeCacheEntry)> = Vec::new();
        for row in rows.flatten() {
            let Ok(entry) = decode_knowledge_row(row) else {
                continue;
            };
            let haystack = format!(
                "{} {}",
                entry.title.to_ascii_lowercase(),
                entry.summary.to_ascii_lowercase()
            );
            let hits = terms.iter().filter(|t| haystack.contains(**t)).count();
            if hits > 0 {
                ranked.push((hits, entry));
            }
        }
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.id.cmp(&b.1.id)));
        ranked.into_iter().take(limit).map(|(_, e)| e).collect()
    }

    async fn put_playbook(&self, entry: PlaybookCacheEntry) -> Result<(), AppError> {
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

        let content_json = serde_json::to_string(&entry.content_json).map_err(|_| {
            storage_error(
                ErrorCode::InvalidArgument,
                "Failed to serialize playbook content_json.",
                false,
            )
        })?;
        let compatible_platforms_json = serde_json::to_string(&entry.compatible_platforms_json)
            .map_err(|_| {
                storage_error(
                    ErrorCode::InvalidArgument,
                    "Failed to serialize playbook compatible_platforms_json.",
                    false,
                )
            })?;
        let risk = serialize_enum(&entry.risk)?;

        let conn = self.lock_conn()?;
        // Cached playbooks are always persisted disabled (`enabled = 0`) regardless of caller input.
        conn.execute(
            "INSERT INTO playbook_cache (
                id, version, content_json, signature, signer_id, compatible_platforms_json,
                risk, content_hash, fetched_at, expires_at, enabled
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, 0)
             ON CONFLICT(id, version) DO UPDATE SET
                content_json = excluded.content_json,
                signature = excluded.signature,
                signer_id = excluded.signer_id,
                compatible_platforms_json = excluded.compatible_platforms_json,
                risk = excluded.risk,
                content_hash = excluded.content_hash,
                fetched_at = excluded.fetched_at,
                expires_at = excluded.expires_at,
                enabled = 0",
            params![
                entry.id,
                entry.version,
                content_json,
                entry.signature,
                entry.signer_id,
                compatible_platforms_json,
                risk,
                entry.content_hash,
                entry.fetched_at.0,
                entry.expires_at.map(|ts| ts.0),
            ],
        )
        .map_err(map_db_error)?;
        Ok(())
    }

    async fn get_playbook(
        &self,
        id: &str,
        version: &str,
        now: UnixMillis,
    ) -> Option<PlaybookCacheEntry> {
        let conn = self.lock_conn().ok()?;
        let raw = conn
            .query_row(
                "SELECT id, version, content_json, signature, signer_id,
                        compatible_platforms_json, risk, content_hash, fetched_at,
                        expires_at, enabled
                 FROM playbook_cache
                 WHERE id = ?1
                   AND version = ?2
                   AND (expires_at IS NULL OR expires_at > ?3)",
                params![id, version, now.0],
                read_playbook_row,
            )
            .optional()
            .ok()??;
        decode_playbook_row(raw).ok()
    }
}

fn validate_non_empty(value: &str, message: &str) -> Result<(), AppError> {
    if value.trim().is_empty() {
        return Err(storage_error(ErrorCode::InvalidArgument, message, false));
    }
    Ok(())
}

fn escape_like(input: &str) -> String {
    let mut escaped = String::with_capacity(input.len());
    for ch in input.chars() {
        if matches!(ch, '\\' | '%' | '_') {
            escaped.push('\\');
        }
        escaped.push(ch);
    }
    escaped
}

fn read_knowledge_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawKnowledgeRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
    ))
}

fn decode_knowledge_row(raw: RawKnowledgeRow) -> Result<KnowledgeCacheEntry, AppError> {
    let (
        id,
        content_type,
        title,
        summary,
        content_raw,
        source_url,
        review_status_raw,
        compatibility_raw,
        content_hash,
        fetched_at,
        expires_at,
    ) = raw;

    let content_json = serde_json::from_str(&content_raw).map_err(|_| {
        storage_error(
            ErrorCode::DatabaseUnavailable,
            "Stored knowledge content_json is corrupted.",
            false,
        )
    })?;
    let compatibility_json = serde_json::from_str(&compatibility_raw).map_err(|_| {
        storage_error(
            ErrorCode::DatabaseUnavailable,
            "Stored knowledge compatibility_json is corrupted.",
            false,
        )
    })?;
    let review_status = deserialize_enum::<ReviewStatus>(&review_status_raw)?;

    Ok(KnowledgeCacheEntry {
        id,
        content_type,
        title,
        summary,
        content_json,
        source_url,
        review_status,
        compatibility_json,
        content_hash,
        fetched_at: UnixMillis(fetched_at),
        expires_at: expires_at.map(UnixMillis),
    })
}

fn read_playbook_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawPlaybookRow> {
    Ok((
        row.get(0)?,
        row.get(1)?,
        row.get(2)?,
        row.get(3)?,
        row.get(4)?,
        row.get(5)?,
        row.get(6)?,
        row.get(7)?,
        row.get(8)?,
        row.get(9)?,
        row.get(10)?,
    ))
}

fn decode_playbook_row(raw: RawPlaybookRow) -> Result<PlaybookCacheEntry, AppError> {
    let (
        id,
        version,
        content_raw,
        signature,
        signer_id,
        compatible_platforms_raw,
        risk_raw,
        content_hash,
        fetched_at,
        expires_at,
        enabled_int,
    ) = raw;

    let content_json = serde_json::from_str(&content_raw).map_err(|_| {
        storage_error(
            ErrorCode::DatabaseUnavailable,
            "Stored playbook content_json is corrupted.",
            false,
        )
    })?;
    let compatible_platforms_json =
        serde_json::from_str(&compatible_platforms_raw).map_err(|_| {
            storage_error(
                ErrorCode::DatabaseUnavailable,
                "Stored playbook compatible_platforms_json is corrupted.",
                false,
            )
        })?;
    let risk = deserialize_enum::<RepairRisk>(&risk_raw)?;

    Ok(PlaybookCacheEntry {
        id,
        version,
        content_json,
        signature,
        signer_id,
        compatible_platforms_json,
        risk,
        content_hash,
        fetched_at: UnixMillis(fetched_at),
        expires_at: expires_at.map(UnixMillis),
        enabled: enabled_int != 0,
    })
}
