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
