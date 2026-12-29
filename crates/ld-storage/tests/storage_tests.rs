//! Integration tests for canonical `ADR-010` `SQLite` schema, permissions, checksums, and repositories.

use ld_domain::{
    Confidence, ErrorCode, Evidence, EvidenceId, EvidenceSource, Finding, FindingId, FindingStatus,
    RedactionLevel, ResultStatus, ScanId, ScanStatus, ScanSummary, Severity, UnixMillis,
};
use ld_storage::{ScanRepository, SqliteStorage};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-storage-test-{label}-{}-{seq}",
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

#[test]
fn applies_all_15_canonical_adr010_tables() {
    let storage = SqliteStorage::open_in_memory().unwrap();
    let tables = storage.list_tables().unwrap();
    for expected in [
        "schema_migrations",
        "system_profiles",
        "hardware_devices",
        "diagnostic_scans",
        "evidence_records",
        "diagnostic_findings",
        "finding_evidence",
        "repair_transactions",
        "repair_steps",
        "repair_approvals",
        "backup_records",
        "rollback_records",
        "audit_events",
        "application_settings",
        "notifications",
    ] {
        assert!(
            tables.contains(&expected.to_owned()),
            "missing table {expected}; got {tables:?}"
        );
    }
}

#[test]
fn enforces_restrictive_permissions_and_detects_migration_checksum_mismatch() {
    let tmp = TempDir::new("perms");
    let db_dir = tmp.0.join("state");
    let db_path = db_dir.join("linux-doctor.db");

    {
        let _storage = SqliteStorage::open(&db_path).unwrap();
    }

    let dir_mode = fs::metadata(&db_dir).unwrap().permissions().mode() & 0o777;
    let file_mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(dir_mode, 0o700);
    assert_eq!(file_mode, 0o600);

    // Tamper with recorded checksum directly to confirm mismatch fails closed
    let conn = rusqlite::Connection::open(&db_path).unwrap();
    conn.execute(
        "UPDATE schema_migrations SET checksum = 'tampered' WHERE version = 1",
        [],
    )
    .unwrap();
    drop(conn);

    let err = SqliteStorage::open(&db_path).unwrap_err();
    assert_eq!(err.code, ErrorCode::DatabaseMigrationFailed);
}

#[test]
fn applies_migrations_0001_through_0003_and_excludes_token_column() {
    let storage = SqliteStorage::open_in_memory().unwrap();
    let tables = storage.list_tables().unwrap();
    for t in ["knowledge_cache", "playbook_cache", "retention_runs"] {
        assert!(tables.contains(&t.to_owned()), "missing {t}");
    }
    assert_eq!(storage.applied_migrations().unwrap(), vec![1, 2, 3, 4]);
    assert!(storage.integrity_check().unwrap());
    assert!(
        !storage
            .table_has_column("repair_approvals", "authorization_token")
            .unwrap()
    );
}

#[test]
fn refuses_corrupted_db_without_overwriting_file() {
    let tmp = TempDir::new("corrupt");
    let db_path = tmp.0.join("corrupt.db");
    let junk = b"not a valid sqlite database file contents";
    fs::write(&db_path, junk).unwrap();

    let err = SqliteStorage::open(&db_path).unwrap_err();
    assert_eq!(err.code, ErrorCode::DatabaseUnavailable);
    assert_eq!(fs::read(&db_path).unwrap(), junk);
}

#[tokio::test]
async fn retention_cleanup_deletes_old_evidence_and_protects_min_audit_window() {
    let storage = SqliteStorage::open_in_memory().unwrap();
    let scan_id = ScanId::new();
    storage
        .create_scan(&ScanSummary {
            id: scan_id,
            status: ScanStatus::Completed,
            started_at: UnixMillis(1),
            completed_at: Some(UnixMillis(2)),
            collectors_total: 1,
            collectors_completed: 1,
            findings_total: 0,
            errors_total: 0,
        })
        .await
        .unwrap();
    storage
        .save_evidence(&[
            Evidence {
                id: EvidenceId::new(),
                scan_id,
                collector_id: "c".to_owned(),
                key: "old".to_owned(),
                value: json!(1),
                unit: None,
                observed_at: UnixMillis(1_000),
                source: EvidenceSource::Procfs,
                redaction: RedactionLevel::Public,
            },
            Evidence {
                id: EvidenceId::new(),
                scan_id,
                collector_id: "c".to_owned(),
                key: "fresh".to_owned(),
                value: json!(2),
                unit: None,
                observed_at: UnixMillis(40 * 86_400_000),
                source: EvidenceSource::Procfs,
                redaction: RedactionLevel::Public,
            },
        ])
        .await
        .unwrap();

    let bad = storage.run_retention_cleanup(UnixMillis(45 * 86_400_000), 30, 7);
    assert_eq!(bad.unwrap_err().code, ErrorCode::InvalidArgument);

    let report = storage
        .run_retention_cleanup(UnixMillis(45 * 86_400_000), 30, 180)
        .unwrap();
    assert!(report.integrity_ok);
    assert_eq!(report.evidence_deleted, 1);

    let zero_ev = storage.run_retention_cleanup(UnixMillis(45 * 86_400_000), 0, 180);
    assert_eq!(zero_ev.unwrap_err().code, ErrorCode::InvalidArgument);
}

#[test]
fn rejects_opening_structurally_corrupted_db_and_empty_table_name() {
    let tmp = TempDir::new("bad_btree");
    let db_path = tmp.0.join("bad.db");
    {
        let _storage = SqliteStorage::open(&db_path).unwrap();
    }
    // Corrupt the page-1 B-tree header right after the 100-byte SQLite file header
    let mut bytes = fs::read(&db_path).unwrap();
    let len = bytes.len();
    assert!(len >= 4096);
    for b in &mut bytes[100..108] {
        *b = 0xff;
    }
    fs::write(&db_path, &bytes).unwrap();
    assert_eq!(
        SqliteStorage::open(&db_path).unwrap_err().code,
        ErrorCode::DatabaseUnavailable
    );

    let mem = SqliteStorage::open_in_memory().unwrap();
    assert_eq!(
        mem.table_has_column("", "id").unwrap_err().code,
        ErrorCode::InvalidArgument
    );
}

#[tokio::test]
async fn persists_and_reads_scan_evidence_and_findings_atomically() {
    let storage = SqliteStorage::open_in_memory().unwrap();
    let scan_id = ScanId::new();
    let ev_id = EvidenceId::new();
    let finding_id = FindingId::new();

    let scan = ScanSummary {
        id: scan_id,
        status: ScanStatus::Running,
        started_at: UnixMillis(1_000),
        completed_at: None,
        collectors_total: 1,
        collectors_completed: 0,
        findings_total: 0,
        errors_total: 0,
    };
    storage.create_scan(&scan).await.unwrap();

    let ev = Evidence {
        id: ev_id,
        scan_id,
        collector_id: "system.cpu_memory".to_owned(),
        key: "memory.available_bytes".to_owned(),
        value: json!(1_024_u64),
        unit: Some("bytes".to_owned()),
        observed_at: UnixMillis(1_500),
        source: EvidenceSource::Procfs,
        redaction: RedactionLevel::Public,
    };
    storage.save_evidence(&[ev]).await.unwrap();

    let finding = Finding {
        id: finding_id,
        scan_id,
        rule_id: "system.memory.low_available".to_owned(),
        rule_version: "1.0.0".to_owned(),
        title: "Available memory is low".to_owned(),
        summary: "Less than 20% of memory is currently available.".to_owned(),
        explanation: "Observed via bounded /proc/meminfo read.".to_owned(),
        severity: Severity::Medium,
        confidence: Confidence::High,
        status: FindingStatus::Open,
        result: ResultStatus::Detected,
        evidence_ids: vec![ev_id],
        remediation_ids: vec![],
        detected_at: UnixMillis(1_600),
        updated_at: UnixMillis(1_600),
        deduplication_key: "abc123".to_owned(),
        limitations: vec!["Software snapshot does not test physical RAM.".to_owned()],
    };
    storage
        .save_findings(std::slice::from_ref(&finding))
        .await
        .unwrap();

    let finished = ScanSummary {
        status: ScanStatus::Completed,
        completed_at: Some(UnixMillis(2_000)),
        collectors_completed: 1,
        findings_total: 1,
        ..scan
    };
    storage.finish_scan(&finished).await.unwrap();

    assert_eq!(storage.get_scan(scan_id).await.unwrap(), Some(finished));
    let listed = storage.list_findings(scan_id).await.unwrap();
    assert_eq!(listed, vec![finding]);
}

#[test]
fn open_does_not_chmod_preexisting_parent_directory() {
    let tmp = TempDir::new("preexisting-parent");
    let parent = tmp.0.join("shared");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
    let db_path = parent.join("test.db");

    {
        let _storage = SqliteStorage::open(&db_path).unwrap();
    }

    let parent_mode = fs::metadata(&parent).unwrap().permissions().mode() & 0o777;
    let file_mode = fs::metadata(&db_path).unwrap().permissions().mode() & 0o777;
    assert_eq!(
        parent_mode, 0o755,
        "pre-existing parent directory permissions must not be changed to 0700"
    );
    assert_eq!(file_mode, 0o600);
}

#[tokio::test]
async fn retention_cleanup_preserves_audit_chain_verification() {
    use ld_domain::AuditEventId;
    use ld_storage::{NewAuditEvent, RepairRepository};

    let storage = SqliteStorage::open_in_memory().unwrap();
    let day_ms = 86_400_000_i64;
    let now = UnixMillis(400 * day_ms);

    let old_event = NewAuditEvent {
        id: AuditEventId::new(),
        transaction_id: None,
        correlation_id: "corr-old".to_owned(),
        actor: "engine".to_owned(),
        event_type: "old.event".to_owned(),
        operation_id: None,
        authorization_result: None,
        outcome: "ok".to_owned(),
        details_json: json!({}),
        created_at: UnixMillis(10 * day_ms),
    };
    let old_event_2 = NewAuditEvent {
        id: AuditEventId::new(),
        created_at: UnixMillis(20 * day_ms),
        ..old_event.clone()
    };
    let recent_event = NewAuditEvent {
        id: AuditEventId::new(),
        correlation_id: "corr-recent".to_owned(),
        event_type: "recent.event".to_owned(),
        created_at: UnixMillis(350 * day_ms),
        ..old_event.clone()
    };
    storage.append_audit_event(&old_event).await.unwrap();
    storage.append_audit_event(&old_event_2).await.unwrap();
    storage.append_audit_event(&recent_event).await.unwrap();
    assert!(storage.verify_audit_chain().unwrap());

    let report = storage.run_retention_cleanup(now, 30, 180).unwrap();
    assert_eq!(report.audit_deleted, 2);
    assert!(
        storage.verify_audit_chain().unwrap(),
        "audit chain must remain valid after retention cleanup"
    );

    // A subsequent no-op retention run must keep the chain valid too.
    let report2 = storage.run_retention_cleanup(now, 30, 180).unwrap();
    assert_eq!(report2.audit_deleted, 0);
    assert!(storage.verify_audit_chain().unwrap());

    // Appending a new event continues the chain validly.
    let newer_event = NewAuditEvent {
        id: AuditEventId::new(),
        correlation_id: "corr-newer".to_owned(),
        created_at: UnixMillis(399 * day_ms),
        ..recent_event
    };
    storage.append_audit_event(&newer_event).await.unwrap();
    assert!(storage.verify_audit_chain().unwrap());
}
