//! Integration tests for `SqliteStorage` implementing `KnowledgeCacheStore` (`migrations/0002_knowledge_cache.sql`).

use ld_domain::{ErrorCode, RepairRisk, ReviewStatus, UnixMillis};
use ld_knowledge::{KnowledgeCacheEntry, KnowledgeCacheStore, PlaybookCacheEntry};
use ld_storage::SqliteStorage;
use serde_json::json;
use std::fs;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

const NOW: UnixMillis = UnixMillis(1_760_000_000_000);
static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-knowledge-cache-test-{label}-{}-{seq}",
            std::process::id()
        ));
        fs::create_dir_all(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn verified_knowledge(id: &str, title: &str, summary: &str) -> KnowledgeCacheEntry {
    KnowledgeCacheEntry {
        id: id.to_owned(),
        content_type: "article".to_owned(),
        title: title.to_owned(),
        summary: summary.to_owned(),
        content_json: json!({ "body": "Diagnostic guidance" }),
        source_url: Some("https://knowledge.linuxdoctor.example/article".to_owned()),
        review_status: ReviewStatus::Verified,
        compatibility_json: json!({ "distribution_ids": ["fedora"] }),
        content_hash: "a".repeat(64),
        fetched_at: NOW,
        expires_at: Some(UnixMillis(NOW.0 + 60_000)),
    }
}

fn sample_playbook(id: &str, version: &str) -> PlaybookCacheEntry {
    PlaybookCacheEntry {
        id: id.to_owned(),
        version: version.to_owned(),
        content_json: json!({ "yaml": "id: test\n" }),
        signature: "ed25519:sig-bytes".to_owned(),
        signer_id: "release-key-2026".to_owned(),
        compatible_platforms_json: json!(["fedora", "ubuntu"]),
        risk: RepairRisk::Low,
        content_hash: "b".repeat(64),
        fetched_at: NOW,
        expires_at: Some(UnixMillis(NOW.0 + 60_000)),
        enabled: true,
    }
}

#[tokio::test]
async fn put_knowledge_rejects_unverified_and_empty_required_fields() {
    let storage = SqliteStorage::open_in_memory().unwrap();

    for status in [
        ReviewStatus::Draft,
        ReviewStatus::Submitted,
        ReviewStatus::Deprecated,
        ReviewStatus::Rejected,
    ] {
        let mut entry = verified_knowledge("kb-unverified", "Title", "Summary");
        entry.review_status = status;
        let err = storage.put_knowledge(entry).await.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    let mut bad_id = verified_knowledge("  ", "Title", "Summary");
    bad_id.id = "  ".to_owned();
    assert_eq!(
        storage.put_knowledge(bad_id).await.unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    let mut bad_type = verified_knowledge("kb-1", "Title", "Summary");
    bad_type.content_type = String::new();
    assert_eq!(
        storage.put_knowledge(bad_type).await.unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    let mut bad_title = verified_knowledge("kb-1", "", "Summary");
    bad_title.title = String::new();
    assert_eq!(
        storage.put_knowledge(bad_title).await.unwrap_err().code,
        ErrorCode::InvalidArgument
    );

    let mut bad_hash = verified_knowledge("kb-1", "Title", "Summary");
    bad_hash.content_hash = "   ".to_owned();
    assert_eq!(
        storage.put_knowledge(bad_hash).await.unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test]
async fn knowledge_round_trips_upserts_and_enforces_expiry_boundary() {
    let storage = SqliteStorage::open_in_memory().unwrap();
    let entry = verified_knowledge("kb-audio-1", "PipeWire Recovery", "Restart user audio.");
    let expires_at = entry.expires_at.unwrap();

    storage.put_knowledge(entry.clone()).await.unwrap();
    assert_eq!(storage.get_knowledge("kb-audio-1", NOW).await, Some(entry));
    assert!(
        storage
            .get_knowledge("kb-audio-1", UnixMillis(expires_at.0 - 1))
            .await
            .is_some()
    );
    // Boundary: now == expires_at must be treated as expired.
    assert!(
        storage
            .get_knowledge("kb-audio-1", expires_at)
            .await
            .is_none()
    );
    assert!(
        storage
            .get_knowledge("kb-audio-1", UnixMillis(expires_at.0 + 1))
            .await
            .is_none()
    );

    // Upsert with no expiry updates record cleanly.
    let mut updated = verified_knowledge("kb-audio-1", "PipeWire Recovery v2", "Updated summary.");
    updated.expires_at = None;
    storage.put_knowledge(updated.clone()).await.unwrap();
    assert_eq!(
        storage
            .get_knowledge("kb-audio-1", UnixMillis(NOW.0 + 999_999_999))
            .await,
        Some(updated)
    );
}

#[tokio::test]
async fn search_knowledge_ranks_deterministically_respects_limit_expiry_and_escapes_wildcards() {
    let storage = SqliteStorage::open_in_memory().unwrap();

    storage
        .put_knowledge(verified_knowledge(
            "kb-b",
            "PipeWire service guide",
            "General Linux notes",
        ))
        .await
        .unwrap();
    storage
        .put_knowledge(verified_knowledge(
            "kb-a",
            "PipeWire service guide",
            "Sound daemon checks",
        ))
        .await
        .unwrap();
    storage
        .put_knowledge(verified_knowledge(
            "kb-multi",
            "PipeWire audio daemon",
            "Restart sound output",
        ))
        .await
        .unwrap();

    let mut expired =
        verified_knowledge("kb-expired", "PipeWire audio daemon", "Expired audio entry");
    expired.expires_at = Some(NOW);
    storage.put_knowledge(expired).await.unwrap();

    // Empty, whitespace, 1-char query, and limit 0 must return empty Vec.
    assert!(storage.search_knowledge("", 10, NOW).await.is_empty());
    assert!(storage.search_knowledge("   ", 10, NOW).await.is_empty());
    assert!(storage.search_knowledge("p", 10, NOW).await.is_empty());
    assert!(
        storage
            .search_knowledge("pipewire", 0, NOW)
            .await
            .is_empty()
    );

    // Multi-term hit ("kb-multi") precedes single-term hits; tie breaks by id ("kb-a" < "kb-b").
    let results = storage.search_knowledge("PipeWire audio", 10, NOW).await;
    let ids: Vec<&str> = results.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(ids, vec!["kb-multi", "kb-a", "kb-b"]);

    // Respect limit.
    let limited = storage.search_knowledge("PipeWire audio", 2, NOW).await;
    let limited_ids: Vec<&str> = limited.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(limited_ids, vec!["kb-multi", "kb-a"]);

    // LIKE wildcards must be escaped literally and never match arbitrary entries.
    assert!(storage.search_knowledge("%%", 10, NOW).await.is_empty());
    assert!(storage.search_knowledge("__", 10, NOW).await.is_empty());
    assert!(storage.search_knowledge("\\\\", 10, NOW).await.is_empty());

    // Literal wildcard search matches only an entry actually containing those characters.
    storage
        .put_knowledge(verified_knowledge(
            "kb-percent",
            "Disk at 95%_full",
            "Threshold alert",
        ))
        .await
        .unwrap();
    let wildcard_hits = storage.search_knowledge("95%_full", 10, NOW).await;
    let wildcard_ids: Vec<&str> = wildcard_hits.iter().map(|e| e.id.as_str()).collect();
    assert_eq!(wildcard_ids, vec!["kb-percent"]);
}

#[tokio::test]
async fn playbook_forces_disabled_validates_fields_round_trips_and_expires() {
    let storage = SqliteStorage::open_in_memory().unwrap();

    for mut bad in [
        {
            let mut p = sample_playbook("pb-1", "1.0.0");
            p.id = String::new();
            p
        },
        {
            let mut p = sample_playbook("pb-1", "1.0.0");
            p.version = " ".to_owned();
            p
        },
        {
            let mut p = sample_playbook("pb-1", "1.0.0");
            p.signature = String::new();
            p
        },
        {
            let mut p = sample_playbook("pb-1", "1.0.0");
            p.signer_id = String::new();
            p
        },
        {
            let mut p = sample_playbook("pb-1", "1.0.0");
            p.content_hash = "  ".to_owned();
            p
        },
    ] {
        bad.enabled = true;
        assert_eq!(
            storage.put_playbook(bad).await.unwrap_err().code,
            ErrorCode::InvalidArgument
        );
    }

    let v1 = sample_playbook("audio.restart_pipewire", "1.0.0");
    let v2 = sample_playbook("audio.restart_pipewire", "2.0.0");
    let expires_at = v1.expires_at.unwrap();

    storage.put_playbook(v1.clone()).await.unwrap();
    storage.put_playbook(v2.clone()).await.unwrap();

    let got_v1 = storage
        .get_playbook("audio.restart_pipewire", "1.0.0", NOW)
        .await
        .unwrap();
    assert!(!got_v1.enabled, "cached playbooks must always be disabled");
    assert_eq!(got_v1.version, "1.0.0");
    assert_eq!(got_v1.signer_id, "release-key-2026");
    assert_eq!(got_v1.risk, RepairRisk::Low);

    let got_v2 = storage
        .get_playbook("audio.restart_pipewire", "2.0.0", NOW)
        .await
        .unwrap();
    assert!(!got_v2.enabled);
    assert_eq!(got_v2.version, "2.0.0");

    // Expiry boundary: now == expires_at returns None.
    assert!(
        storage
            .get_playbook("audio.restart_pipewire", "1.0.0", expires_at)
            .await
            .is_none()
    );
}

#[tokio::test]
async fn knowledge_and_playbook_cache_persist_across_reopen() {
    let tmp = TempDir::new("persist");
    let db_path = tmp.0.join("state").join("linux-doctor.db");

    {
        let storage = SqliteStorage::open(&db_path).unwrap();
        storage
            .put_knowledge(verified_knowledge(
                "kb-persist",
                "Network DNS Check",
                "Inspect systemd-resolved.",
            ))
            .await
            .unwrap();
        storage
            .put_playbook(sample_playbook("network.flush_dns", "1.2.3"))
            .await
            .unwrap();
    }

    let reopened = SqliteStorage::open(&db_path).unwrap();
    let kb = reopened.get_knowledge("kb-persist", NOW).await.unwrap();
    assert_eq!(kb.title, "Network DNS Check");

    let pb = reopened
        .get_playbook("network.flush_dns", "1.2.3", NOW)
        .await
        .unwrap();
    assert!(!pb.enabled);
    assert_eq!(pb.content_hash, "b".repeat(64));
}
