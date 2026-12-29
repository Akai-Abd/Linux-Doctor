//! Local-first `SQLite` repositories and checksum-verified migrations (ADR-004, ADR-010).

pub mod knowledge_cache;
pub mod repair;

pub use repair::{
    AuditEventRecord, BackupRecord, NewAuditEvent, RepairApprovalRecord, RepairRepository,
    RepairStepRecord, RepairTransactionRecord, RollbackRecord, is_terminal_state,
    redact_json_value, redact_summary,
};

use async_trait::async_trait;
use ld_domain::{
    AppError, Confidence, ErrorCode, Evidence, EvidenceId, Finding, FindingId, FindingStatus,
    ResultStatus, ScanId, ScanStatus, ScanSummary, Severity, UnixMillis,
};
use rusqlite::{Connection, OptionalExtension, params};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};
use uuid::Uuid;

/// Canonical initial migration SQL (`migrations/0001_initial.sql`).
pub const MIGRATION_0001_SQL: &str = include_str!("../../../migrations/0001_initial.sql");
/// Canonical knowledge & playbook cache migration SQL (`migrations/0002_knowledge_cache.sql`).
pub const MIGRATION_0002_SQL: &str = include_str!("../../../migrations/0002_knowledge_cache.sql");
/// Canonical repair integrity & retention migration SQL (`migrations/0003_repair_integrity.sql`).
pub const MIGRATION_0003_SQL: &str = include_str!("../../../migrations/0003_repair_integrity.sql");
/// Canonical retention audit-chain anchor migration SQL (`migrations/0004_retention_audit_anchor.sql`).
pub const MIGRATION_0004_SQL: &str =
    include_str!("../../../migrations/0004_retention_audit_anchor.sql");

pub mod queries;
pub use queries::{
    AppReadRepository, NotificationRecord, RepairStepSummaryRecord, RepairTransactionSummaryRecord,
    SettingRecord,
};

const MIGRATIONS: &[(i64, &str)] = &[
    (1, MIGRATION_0001_SQL),
    (2, MIGRATION_0002_SQL),
    (3, MIGRATION_0003_SQL),
    (4, MIGRATION_0004_SQL),
];

/// Summary returned by [`SqliteStorage::run_retention_cleanup`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetentionReport {
    /// Whether `PRAGMA integrity_check` reported `ok`.
    pub integrity_ok: bool,
    /// Number of expired `evidence_records` rows removed.
    pub evidence_deleted: usize,
    /// Number of expired `audit_events` rows removed.
    pub audit_deleted: usize,
}

const MIN_AUDIT_RETENTION_DAYS: u32 = 180;
const MILLIS_PER_DAY: i64 = 86_400_000;

/// Repository contract for diagnostic scans, evidence, and findings (TDD §3.5).
#[async_trait]
pub trait ScanRepository: Send + Sync {
    /// Persists a newly created scan summary.
    async fn create_scan(&self, scan: &ScanSummary) -> Result<(), AppError>;
    /// Updates a scan summary upon completion, partial finish, failure, or cancellation.
    async fn finish_scan(&self, scan: &ScanSummary) -> Result<(), AppError>;
    /// Persists collected evidence records atomically inside a short transaction.
    async fn save_evidence(&self, evidence: &[Evidence]) -> Result<(), AppError>;
    /// Persists findings and `finding_evidence` links atomically inside a short transaction.
    async fn save_findings(&self, findings: &[Finding]) -> Result<(), AppError>;
    /// Fetches a scan summary by identifier.
    async fn get_scan(&self, id: ScanId) -> Result<Option<ScanSummary>, AppError>;
    /// Lists all findings persisted for the given scan identifier.
    async fn list_findings(&self, scan_id: ScanId) -> Result<Vec<Finding>, AppError>;
}

/// Embedded `SQLite` storage engine enforcing WAL mode, foreign keys, and checksum-verified migrations.
#[derive(Debug)]
pub struct SqliteStorage {
    conn: Mutex<Connection>,
}

impl SqliteStorage {
    /// Opens (or creates) a `SQLite` database at `path` with `0700` parent dir and `0600` file permissions.
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` if opening fails or `DatabaseMigrationFailed` on checksum mismatch.
    pub fn open(path: &Path) -> Result<Self, AppError> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
            && !parent.exists()
        {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(parent)
                .map_err(|_| {
                    storage_error(
                        ErrorCode::DatabaseUnavailable,
                        "Failed to create database directory.",
                        false,
                    )
                })?;
            fs::set_permissions(parent, fs::Permissions::from_mode(0o700)).map_err(|_| {
                storage_error(
                    ErrorCode::DatabaseUnavailable,
                    "Failed to apply restrictive permissions on database directory.",
                    false,
                )
            })?;
        }

        let existed = path.exists() || path.symlink_metadata().is_ok();
        if existed {
            verify_existing_db_file(path)?;
        } else {
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
                .map_err(|_| {
                    storage_error(
                        ErrorCode::DatabaseUnavailable,
                        "Failed to create local SQLite database file with 0600 permissions.",
                        false,
                    )
                })?;
        }

        let mut conn = Connection::open(path).map_err(|_| {
            storage_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to open local SQLite database.",
                false,
            )
        })?;

        conn.pragma_update(None, "busy_timeout", 5000)
            .map_err(map_db_error)?;
        if !check_integrity_on_conn(&conn)? {
            return Err(storage_error(
                ErrorCode::DatabaseUnavailable,
                "SQLite integrity check failed; refusing to modify database.",
                false,
            ));
        }

        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| {
            storage_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to apply restrictive permissions on database file.",
                false,
            )
        })?;

        configure_connection(&conn, true)?;
        apply_migrations(&mut conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Opens an isolated in-memory `SQLite` database with all migrations applied.
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` or `DatabaseMigrationFailed`.
    pub fn open_in_memory() -> Result<Self, AppError> {
        let mut conn = Connection::open_in_memory().map_err(|_| {
            storage_error(
                ErrorCode::DatabaseUnavailable,
                "Failed to open in-memory SQLite database.",
                false,
            )
        })?;
        configure_connection(&conn, false)?;
        apply_migrations(&mut conn)?;

        Ok(Self {
            conn: Mutex::new(conn),
        })
    }

    /// Lists table names currently present in `sqlite_master` (excluding internal `sqlite_*` tables).
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` on query failure.
    pub fn list_tables(&self) -> Result<Vec<String>, AppError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name",
            )
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(map_db_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_db_error)
    }

    /// Returns the lowercase SHA-256 hex checksum of `sql`.
    pub fn checksum_sql(sql: &str) -> String {
        let digest = Sha256::digest(sql.as_bytes());
        let mut out = String::with_capacity(digest.len() * 2);
        for byte in digest {
            let _ = write!(&mut out, "{byte:02x}");
        }
        out
    }

    /// Returns applied migration version numbers in ascending order.
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` on query failure.
    pub fn applied_migrations(&self) -> Result<Vec<i64>, AppError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare("SELECT version FROM schema_migrations ORDER BY version ASC")
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, i64>(0))
            .map_err(map_db_error)?;
        rows.collect::<Result<Vec<_>, _>>().map_err(map_db_error)
    }

    /// Runs `PRAGMA integrity_check` and returns `true` iff the database reports `"ok"`.
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` if the check query fails.
    pub fn integrity_check(&self) -> Result<bool, AppError> {
        let conn = self.lock_conn()?;
        check_integrity_on_conn(&conn)
    }

    /// Returns whether `table` contains `column` (for schema-invariant verification).
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument` if `table` is empty or contains non-identifier characters.
    pub fn table_has_column(&self, table: &str, column: &str) -> Result<bool, AppError> {
        let mut bytes = table.bytes();
        let valid_first = bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_');
        if !valid_first || !bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            return Err(storage_error(
                ErrorCode::InvalidArgument,
                "Invalid table identifier.",
                false,
            ));
        }
        let conn = self.lock_conn()?;
        let pragma = format!("PRAGMA table_info({table})");
        let mut stmt = conn.prepare(&pragma).map_err(map_db_error)?;
        let rows = stmt
            .query_map([], |row| row.get::<_, String>(1))
            .map_err(map_db_error)?;
        for col in rows {
            if col.map_err(map_db_error)? == column {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Deletes expired evidence & audit rows only after a passing `PRAGMA integrity_check`.
    ///
    /// Holds a single connection lock across the integrity check and cleanup transaction.
    /// Does not delete `backup_records`.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument` if `raw_evidence_days == 0` or `audit_days < 180`.
    pub fn run_retention_cleanup(
        &self,
        now: UnixMillis,
        raw_evidence_days: u32,
        audit_days: u32,
    ) -> Result<RetentionReport, AppError> {
        if raw_evidence_days == 0 {
            return Err(storage_error(
                ErrorCode::InvalidArgument,
                "Raw evidence retention window must be greater than zero days.",
                false,
            ));
        }
        if audit_days < MIN_AUDIT_RETENTION_DAYS {
            return Err(storage_error(
                ErrorCode::InvalidArgument,
                "Audit retention window must be at least 180 days.",
                false,
            ));
        }

        let mut conn = self.lock_conn()?;
        if !check_integrity_on_conn(&conn)? {
            return Err(storage_error(
                ErrorCode::DatabaseUnavailable,
                "Retention cleanup aborted because database integrity check failed.",
                false,
            ));
        }

        let evidence_cutoff = now
            .0
            .saturating_sub(i64::from(raw_evidence_days).saturating_mul(MILLIS_PER_DAY));
        let audit_cutoff = now
            .0
            .saturating_sub(i64::from(audit_days).saturating_mul(MILLIS_PER_DAY));

        let tx = conn.transaction().map_err(map_db_error)?;
        let evidence_deleted = tx
            .execute(
                "DELETE FROM evidence_records WHERE observed_at < ?1",
                params![evidence_cutoff],
            )
            .map_err(map_db_error)?;
        // Prune only the contiguous oldest prefix of audit_events so the hash chain remains unbroken.
        let (prune_max_rowid, pruned_anchor_hash) = {
            let mut stmt = tx
                .prepare(
                    "SELECT rowid, created_at, event_hash FROM audit_events ORDER BY rowid ASC",
                )
                .map_err(map_db_error)?;
            let mut rows = stmt.query([]).map_err(map_db_error)?;
            let mut max_rowid: Option<i64> = None;
            let mut anchor_hash: Option<String> = None;
            while let Some(row) = rows.next().map_err(map_db_error)? {
                let rowid: i64 = row.get(0).map_err(map_db_error)?;
                let created_at: i64 = row.get(1).map_err(map_db_error)?;
                let event_hash: Option<String> = row.get(2).map_err(map_db_error)?;
                if created_at < audit_cutoff {
                    max_rowid = Some(rowid);
                    anchor_hash = event_hash;
                } else {
                    break;
                }
            }
            (max_rowid, anchor_hash)
        };
        let audit_deleted = if let Some(max_rowid) = prune_max_rowid {
            tx.execute(
                "DELETE FROM audit_events WHERE rowid <= ?1",
                params![max_rowid],
            )
            .map_err(map_db_error)?
        } else {
            0
        };
        let recorded_anchor = if audit_deleted > 0 {
            pruned_anchor_hash
        } else {
            None
        };
        tx.execute(
            "INSERT INTO retention_runs (
                id, ran_at, evidence_deleted, audit_deleted, integrity_ok, pruned_audit_anchor_hash
             ) VALUES (?1, ?2, ?3, ?4, 1, ?5)",
            params![
                Uuid::new_v4().to_string(),
                now.0,
                i64::try_from(evidence_deleted).unwrap_or(i64::MAX),
                i64::try_from(audit_deleted).unwrap_or(i64::MAX),
                recorded_anchor,
            ],
        )
        .map_err(map_db_error)?;
        tx.commit().map_err(map_db_error)?;

        Ok(RetentionReport {
            integrity_ok: true,
            evidence_deleted,
            audit_deleted,
        })
    }

    pub(crate) fn lock_conn(&self) -> Result<std::sync::MutexGuard<'_, Connection>, AppError> {
        self.conn.lock().map_err(|_| {
            storage_error(
                ErrorCode::DatabaseUnavailable,
                "Database connection lock was poisoned.",
                false,
            )
        })
    }
}

#[async_trait]
impl ScanRepository for SqliteStorage {
    async fn create_scan(&self, scan: &ScanSummary) -> Result<(), AppError> {
        let conn = self.lock_conn()?;
        let status = serialize_enum(&scan.status)?;
        conn.execute(
            "INSERT INTO diagnostic_scans (
                id, status, started_at, completed_at,
                collectors_total, collectors_completed, findings_total, errors_total
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8)",
            params![
                scan.id.to_string(),
                status,
                scan.started_at.0,
                scan.completed_at.map(|ts| ts.0),
                i64::from(scan.collectors_total),
                i64::from(scan.collectors_completed),
                i64::from(scan.findings_total),
                i64::from(scan.errors_total),
            ],
        )
        .map_err(map_db_error)?;
        Ok(())
    }

    async fn finish_scan(&self, scan: &ScanSummary) -> Result<(), AppError> {
        let conn = self.lock_conn()?;
        let status = serialize_enum(&scan.status)?;
        let updated = conn
            .execute(
                "UPDATE diagnostic_scans
                 SET status = ?2, completed_at = ?3, collectors_total = ?4,
                     collectors_completed = ?5, findings_total = ?6, errors_total = ?7
                 WHERE id = ?1",
                params![
                    scan.id.to_string(),
                    status,
                    scan.completed_at.map(|ts| ts.0),
                    i64::from(scan.collectors_total),
                    i64::from(scan.collectors_completed),
                    i64::from(scan.findings_total),
                    i64::from(scan.errors_total),
                ],
            )
            .map_err(map_db_error)?;
        if updated == 0 {
            return Err(storage_error(
                ErrorCode::NotFound,
                "Diagnostic scan record was not found for update.",
                false,
            ));
        }
        Ok(())
    }

    async fn save_evidence(&self, evidence: &[Evidence]) -> Result<(), AppError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_db_error)?;
        for item in evidence {
            let value_json = serde_json::to_string(&item.value).map_err(|_| {
                storage_error(
                    ErrorCode::InvalidArgument,
                    "Failed to serialize evidence value.",
                    false,
                )
            })?;
            let source = serialize_enum(&item.source)?;
            let redaction = serialize_enum(&item.redaction)?;
            tx.execute(
                "INSERT INTO evidence_records (
                    id, scan_id, collector_id, evidence_key, value_json,
                    unit, observed_at, source, redaction
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9)",
                params![
                    item.id.to_string(),
                    item.scan_id.to_string(),
                    item.collector_id,
                    item.key,
                    value_json,
                    item.unit,
                    item.observed_at.0,
                    source,
                    redaction,
                ],
            )
            .map_err(map_db_error)?;
        }
        tx.commit().map_err(map_db_error)?;
        Ok(())
    }

    async fn save_findings(&self, findings: &[Finding]) -> Result<(), AppError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_db_error)?;
        for finding in findings {
            let severity = serialize_enum(&finding.severity)?;
            let confidence = serialize_enum(&finding.confidence)?;
            let status = serialize_enum(&finding.status)?;
            let result = serialize_enum(&finding.result)?;
            let remediations = serde_json::to_string(&finding.remediation_ids).map_err(|_| {
                storage_error(
                    ErrorCode::InvalidArgument,
                    "Failed to serialize remediation IDs.",
                    false,
                )
            })?;
            let limitations = serde_json::to_string(&finding.limitations).map_err(|_| {
                storage_error(
                    ErrorCode::InvalidArgument,
                    "Failed to serialize finding limitations.",
                    false,
                )
            })?;
            let finding_id = finding.id.to_string();

            tx.execute(
                "INSERT INTO diagnostic_findings (
                    id, scan_id, rule_id, rule_version, title, summary, explanation,
                    severity, confidence, status, result, remediation_ids_json,
                    detected_at, updated_at, deduplication_key, limitations_json
                ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)",
                params![
                    finding_id,
                    finding.scan_id.to_string(),
                    finding.rule_id,
                    finding.rule_version,
                    finding.title,
                    finding.summary,
                    finding.explanation,
                    severity,
                    confidence,
                    status,
                    result,
                    remediations,
                    finding.detected_at.0,
                    finding.updated_at.0,
                    finding.deduplication_key,
                    limitations,
                ],
            )
            .map_err(map_db_error)?;

            for evidence_id in &finding.evidence_ids {
                tx.execute(
                    "INSERT INTO finding_evidence (finding_id, evidence_id, relationship)
                     VALUES (?1, ?2, 'supports')",
                    params![finding_id, evidence_id.to_string()],
                )
                .map_err(map_db_error)?;
            }
        }
        tx.commit().map_err(map_db_error)?;
        Ok(())
    }

    async fn get_scan(&self, id: ScanId) -> Result<Option<ScanSummary>, AppError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT id, status, started_at, completed_at,
                        collectors_total, collectors_completed, findings_total, errors_total
                 FROM diagnostic_scans WHERE id = ?1",
                params![id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                        row.get::<_, Option<i64>>(3)?,
                        row.get::<_, i64>(4)?,
                        row.get::<_, i64>(5)?,
                        row.get::<_, i64>(6)?,
                        row.get::<_, i64>(7)?,
                    ))
                },
            )
            .optional()
            .map_err(map_db_error)?;

        let Some((
            raw_id,
            raw_status,
            started_at,
            completed_at,
            collectors_total,
            collectors_completed,
            findings_total,
            errors_total,
        )) = row
        else {
            return Ok(None);
        };

        Ok(Some(ScanSummary {
            id: ScanId(parse_uuid(&raw_id)?),
            status: deserialize_enum::<ScanStatus>(&raw_status)?,
            started_at: UnixMillis(started_at),
            completed_at: completed_at.map(UnixMillis),
            collectors_total: to_u32(collectors_total)?,
            collectors_completed: to_u32(collectors_completed)?,
            findings_total: to_u32(findings_total)?,
            errors_total: to_u32(errors_total)?,
        }))
    }

    async fn list_findings(&self, scan_id: ScanId) -> Result<Vec<Finding>, AppError> {
        let conn = self.lock_conn()?;
        load_findings_with_evidence(
            &conn,
            "SELECT id, scan_id, rule_id, rule_version, title, summary, explanation,
                    severity, confidence, status, result, remediation_ids_json,
                    detected_at, updated_at, deduplication_key, limitations_json
             FROM diagnostic_findings
             WHERE scan_id = ?1
             ORDER BY detected_at ASC, id ASC",
            &[&scan_id.to_string()],
        )
    }
}

pub(crate) fn load_findings_with_evidence(
    conn: &Connection,
    sql: &str,
    bind_params: &[&dyn rusqlite::ToSql],
) -> Result<Vec<Finding>, AppError> {
    let mut stmt = conn.prepare(sql).map_err(map_db_error)?;
    let rows = stmt
        .query_map(bind_params, |row| {
            Ok((
                row.get::<_, String>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, String>(3)?,
                row.get::<_, String>(4)?,
                row.get::<_, String>(5)?,
                row.get::<_, String>(6)?,
                row.get::<_, String>(7)?,
                row.get::<_, String>(8)?,
                row.get::<_, String>(9)?,
                row.get::<_, String>(10)?,
                row.get::<_, String>(11)?,
                row.get::<_, i64>(12)?,
                row.get::<_, i64>(13)?,
                row.get::<_, String>(14)?,
                row.get::<_, String>(15)?,
            ))
        })
        .map_err(map_db_error)?;

    let mut ev_stmt = conn
        .prepare("SELECT evidence_id FROM finding_evidence WHERE finding_id = ?1 ORDER BY evidence_id ASC")
        .map_err(map_db_error)?;

    let mut findings = Vec::new();
    for row in rows {
        let (
            raw_id,
            raw_scan_id,
            rule_id,
            rule_version,
            title,
            summary,
            explanation,
            raw_severity,
            raw_confidence,
            raw_status,
            raw_result,
            raw_remediations,
            detected_at,
            updated_at,
            deduplication_key,
            raw_limitations,
        ) = row.map_err(map_db_error)?;

        let ev_rows = ev_stmt
            .query_map(params![raw_id], |r| r.get::<_, String>(0))
            .map_err(map_db_error)?;
        let mut evidence_ids = Vec::new();
        for ev_row in ev_rows {
            let raw_ev_id = ev_row.map_err(map_db_error)?;
            evidence_ids.push(EvidenceId(parse_uuid(&raw_ev_id)?));
        }

        findings.push(Finding {
            id: FindingId(parse_uuid(&raw_id)?),
            scan_id: ScanId(parse_uuid(&raw_scan_id)?),
            rule_id,
            rule_version,
            title,
            summary,
            explanation,
            severity: deserialize_enum::<Severity>(&raw_severity)?,
            confidence: deserialize_enum::<Confidence>(&raw_confidence)?,
            status: deserialize_enum::<FindingStatus>(&raw_status)?,
            result: deserialize_enum::<ResultStatus>(&raw_result)?,
            evidence_ids,
            remediation_ids: serde_json::from_str(&raw_remediations).map_err(|_| {
                storage_error(
                    ErrorCode::DatabaseUnavailable,
                    "Stored remediation_ids JSON is corrupted.",
                    false,
                )
            })?,
            detected_at: UnixMillis(detected_at),
            updated_at: UnixMillis(updated_at),
            deduplication_key,
            limitations: serde_json::from_str(&raw_limitations).map_err(|_| {
                storage_error(
                    ErrorCode::DatabaseUnavailable,
                    "Stored limitations JSON is corrupted.",
                    false,
                )
            })?,
        });
    }
    Ok(findings)
}

fn check_integrity_on_conn(conn: &Connection) -> Result<bool, AppError> {
    let mut stmt = conn
        .prepare("PRAGMA integrity_check;")
        .map_err(map_db_error)?;
    let rows = stmt
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(map_db_error)?;
    let mut seen_any = false;
    for row in rows {
        let msg = row.map_err(map_db_error)?;
        seen_any = true;
        if !msg.eq_ignore_ascii_case("ok") {
            return Ok(false);
        }
    }
    Ok(seen_any)
}

fn configure_connection(conn: &Connection, enable_wal: bool) -> Result<(), AppError> {
    conn.execute_batch("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;")
        .map_err(map_db_error)?;
    if enable_wal {
        let mode: String = conn
            .query_row("PRAGMA journal_mode = WAL;", [], |row| row.get(0))
            .map_err(map_db_error)?;
        if !mode.eq_ignore_ascii_case("wal") {
            return Err(storage_error(
                ErrorCode::DatabaseUnavailable,
                "SQLite WAL mode could not be enabled on this filesystem.",
                false,
            ));
        }
    }
    Ok(())
}

fn apply_migrations(conn: &mut Connection) -> Result<(), AppError> {
    let has_table: bool = conn
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_migrations')",
            [],
            |row| row.get(0),
        )
        .map_err(map_db_error)?;

    for &(version, sql) in MIGRATIONS {
        let expected_checksum = SqliteStorage::checksum_sql(sql);
        if has_table {
            let existing: Option<String> = conn
                .query_row(
                    "SELECT checksum FROM schema_migrations WHERE version = ?1",
                    params![version],
                    |row| row.get(0),
                )
                .optional()
                .map_err(map_db_error)?;
            if let Some(actual_checksum) = existing {
                if actual_checksum != expected_checksum {
                    return Err(storage_error(
                        ErrorCode::DatabaseMigrationFailed,
                        "Database migration checksum mismatch detected; refusing to modify database.",
                        false,
                    ));
                }
                continue;
            }
        }

        let tx = conn.transaction().map_err(map_db_error)?;
        tx.execute_batch(sql).map_err(|_| {
            storage_error(
                ErrorCode::DatabaseMigrationFailed,
                "Failed to apply database migration.",
                false,
            )
        })?;
        tx.execute(
            "INSERT INTO schema_migrations (version, checksum, applied_at) VALUES (?1, ?2, ?3)",
            params![version, expected_checksum, now_unix_millis()],
        )
        .map_err(|_| {
            storage_error(
                ErrorCode::DatabaseMigrationFailed,
                "Failed to record applied database migration.",
                false,
            )
        })?;
        tx.commit().map_err(|_| {
            storage_error(
                ErrorCode::DatabaseMigrationFailed,
                "Failed to commit database migration transaction.",
                false,
            )
        })?;
    }

    Ok(())
}

pub(crate) fn serialize_enum<T: serde::Serialize>(value: &T) -> Result<String, AppError> {
    serde_json::to_value(value)
        .ok()
        .and_then(|val| val.as_str().map(str::to_owned))
        .ok_or_else(|| {
            storage_error(
                ErrorCode::InvalidArgument,
                "Failed to serialize canonical enum value.",
                false,
            )
        })
}

pub(crate) fn deserialize_enum<T: serde::de::DeserializeOwned>(raw: &str) -> Result<T, AppError> {
    serde_json::from_value(serde_json::Value::String(raw.to_owned())).map_err(|_| {
        storage_error(
            ErrorCode::DatabaseUnavailable,
            "Stored enum value is invalid or unrecognized.",
            false,
        )
    })
}

pub(crate) fn parse_uuid(raw: &str) -> Result<Uuid, AppError> {
    Uuid::parse_str(raw).map_err(|_| {
        storage_error(
            ErrorCode::DatabaseUnavailable,
            "Stored identifier is not a valid UUID.",
            false,
        )
    })
}

pub(crate) fn to_u32(val: i64) -> Result<u32, AppError> {
    u32::try_from(val).map_err(|_| {
        storage_error(
            ErrorCode::DatabaseUnavailable,
            "Stored counter is out of valid range.",
            false,
        )
    })
}

fn verify_existing_db_file(path: &Path) -> Result<(), AppError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| {
            storage_error(
                ErrorCode::DatabaseUnavailable,
                "Refusing to open database file (missing, symlink, or unreadable).",
                false,
            )
        })?;
    let meta = file.metadata().map_err(|_| {
        storage_error(
            ErrorCode::DatabaseUnavailable,
            "Failed to inspect database file metadata.",
            false,
        )
    })?;
    if !meta.is_file() {
        return Err(storage_error(
            ErrorCode::DatabaseUnavailable,
            "Database path must be a regular file.",
            false,
        ));
    }
    if let Some(euid) = current_effective_uid()
        && meta.uid() != euid
    {
        return Err(storage_error(
            ErrorCode::DatabaseUnavailable,
            "Database file is not owned by the current user.",
            false,
        ));
    }
    Ok(())
}

fn current_effective_uid() -> Option<u32> {
    let status = fs::read_to_string("/proc/self/status").ok()?;
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Uid:") {
            return rest.split_whitespace().nth(1)?.parse().ok();
        }
    }
    None
}

fn now_unix_millis() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|dur| i64::try_from(dur.as_millis()).ok())
        .unwrap_or(0)
}

pub(crate) fn map_db_error(_err: rusqlite::Error) -> AppError {
    storage_error(
        ErrorCode::DatabaseUnavailable,
        "Local SQLite database operation failed.",
        false,
    )
}

pub(crate) fn storage_error(code: ErrorCode, message: &str, retryable: bool) -> AppError {
    AppError {
        code,
        message: message.to_owned(),
        retryable,
        user_action: Some(
            "Verify database file permissions and free disk space; back up before recovery."
                .to_owned(),
        ),
        correlation_id: "ld-storage".to_owned(),
        details: None,
    }
}
