//! Additive read-only and settings query repository for UI app services (`ADR-010`).
//!
//! Keeps [`crate::ScanRepository`] unchanged for merge compatibility with repair-engine branches.
//! All queries use parameterized SQL against existing `migrations/0001_initial.sql` tables.

use crate::{SqliteStorage, deserialize_enum, map_db_error, parse_uuid, storage_error, to_u32};
use async_trait::async_trait;
use ld_domain::{
    AppError, BackupId, Confidence, ErrorCode, Evidence, EvidenceId, EvidenceSource, Finding,
    FindingId, FindingStatus, NotificationId, RedactionLevel, RepairPlanId, RepairRisk,
    RepairStepId, RepairStepResult, RepairStepState, RepairTransaction, RepairTransactionId,
    RepairTransactionState, ResultStatus, ScanId, ScanStatus, ScanSummary, Severity, UnixMillis,
};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_LIST_LIMIT: u32 = 500;

/// Stored notification row mapped from `notifications`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NotificationRecord {
    /// Opaque notification identifier.
    pub id: NotificationId,
    /// Notification category.
    pub kind: String,
    /// Severity classification.
    pub severity: Severity,
    /// Short notification title.
    pub title: String,
    /// Notification body text.
    pub body: String,
    /// Read timestamp, if acknowledged.
    pub read_at: Option<UnixMillis>,
    /// Creation timestamp (UTC Unix milliseconds).
    pub created_at: UnixMillis,
}

/// Stored application setting row mapped from `application_settings`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SettingRecord {
    /// Setting key name.
    pub key: String,
    /// JSON value.
    pub value: Value,
    /// Last update timestamp (UTC Unix milliseconds).
    pub updated_at: UnixMillis,
}

/// Read-only repair step metadata including persisted `operation_id`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairStepSummaryRecord {
    /// Opaque step identifier.
    pub step_id: RepairStepId,
    /// Compiled operation ID recorded in `repair_steps.operation_id`.
    pub operation_id: String,
    /// Persisted step lifecycle state.
    pub state: RepairStepState,
    /// Step start timestamp, if recorded.
    pub started_at: Option<UnixMillis>,
    /// Step completion timestamp, if recorded.
    pub completed_at: Option<UnixMillis>,
    /// Redacted output summary, if recorded.
    pub output_summary: Option<String>,
    /// Stable error code, if recorded.
    pub error_code: Option<String>,
    /// Postcondition verification flag (`None` when unverified).
    pub verification_passed: Option<bool>,
    /// Associated backup ID, if recorded.
    pub backup_id: Option<BackupId>,
}

/// Read-only repair transaction summary including persisted `risk_level` and playbook metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairTransactionSummaryRecord {
    /// Opaque transaction identifier.
    pub id: RepairTransactionId,
    /// Associated repair plan identifier.
    pub plan_id: RepairPlanId,
    /// Playbook identifier recorded in `repair_transactions.playbook_id`.
    pub playbook_id: String,
    /// Playbook version recorded in `repair_transactions.playbook_version`.
    pub playbook_version: String,
    /// Persisted transaction lifecycle state.
    pub state: RepairTransactionState,
    /// Persisted risk level (`None` if missing or unrecognized — never silently `Informational`).
    pub risk_level: Option<RepairRisk>,
    /// Creation timestamp (UTC Unix milliseconds).
    pub created_at: UnixMillis,
    /// Last updated timestamp (UTC Unix milliseconds).
    pub updated_at: UnixMillis,
    /// Audit correlation ID.
    pub audit_correlation_id: String,
    /// Ordered step summaries with real `operation_id` values.
    pub steps: Vec<RepairStepSummaryRecord>,
}

/// Additive query trait consumed by `ld-app-service` without altering [`crate::ScanRepository`].
#[async_trait]
pub trait AppReadRepository: Send + Sync {
    /// Lists most recent diagnostic scans up to `limit` (clamped to `500`).
    async fn list_scans(&self, limit: u32) -> Result<Vec<ScanSummary>, AppError>;
    /// Lists all evidence records belonging to `scan_id`.
    async fn list_evidence(&self, scan_id: ScanId) -> Result<Vec<Evidence>, AppError>;
    /// Lists most recent findings across scans up to `limit` (clamped to `500`).
    async fn list_all_findings(&self, limit: u32) -> Result<Vec<Finding>, AppError>;
    /// Lists persisted repair transactions read-only up to `limit` (clamped to `500`).
    async fn list_repair_transactions_readonly(
        &self,
        limit: u32,
    ) -> Result<Vec<RepairTransaction>, AppError>;
    /// Lists persisted repair transaction summaries including `risk_level`, `playbook_id`,
    /// and per-step `operation_id` up to `limit` (clamped to `500`).
    async fn list_repair_transaction_summaries(
        &self,
        limit: u32,
    ) -> Result<Vec<RepairTransactionSummaryRecord>, AppError>;
    /// Lists most recent user notifications up to `limit` (clamped to `500`).
    async fn list_notifications(&self, limit: u32) -> Result<Vec<NotificationRecord>, AppError>;
    /// Reads a single setting by key.
    async fn get_setting(&self, key: &str) -> Result<Option<SettingRecord>, AppError>;
    /// Upserts a validated application setting.
    async fn set_setting(
        &self,
        key: &str,
        value: &Value,
        updated_at: UnixMillis,
    ) -> Result<(), AppError>;
}

#[async_trait]
impl AppReadRepository for SqliteStorage {
    async fn list_scans(&self, limit: u32) -> Result<Vec<ScanSummary>, AppError> {
        let bounded = i64::from(limit.min(MAX_LIST_LIMIT));
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, status, started_at, completed_at,
                        collectors_total, collectors_completed, findings_total, errors_total
                 FROM diagnostic_scans
                 ORDER BY started_at DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map(params![bounded], |row| {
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
            })
            .map_err(map_db_error)?;

        let mut scans = Vec::new();
        for row in rows {
            let (
                raw_id,
                raw_status,
                started_at,
                completed_at,
                collectors_total,
                collectors_completed,
                findings_total,
                errors_total,
            ) = row.map_err(map_db_error)?;
            scans.push(ScanSummary {
                id: ScanId(parse_uuid(&raw_id)?),
                status: deserialize_enum::<ScanStatus>(&raw_status)?,
                started_at: UnixMillis(started_at),
                completed_at: completed_at.map(UnixMillis),
                collectors_total: to_u32(collectors_total)?,
                collectors_completed: to_u32(collectors_completed)?,
                findings_total: to_u32(findings_total)?,
                errors_total: to_u32(errors_total)?,
            });
        }
        Ok(scans)
    }

    async fn list_evidence(&self, scan_id: ScanId) -> Result<Vec<Evidence>, AppError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, scan_id, collector_id, evidence_key, value_json,
                        unit, observed_at, source, redaction
                 FROM evidence_records
                 WHERE scan_id = ?1
                 ORDER BY observed_at ASC, id ASC",
            )
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map(params![scan_id.to_string()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<String>>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, String>(7)?,
                    row.get::<_, String>(8)?,
                ))
            })
            .map_err(map_db_error)?;

        let mut records = Vec::new();
        for row in rows {
            let (
                raw_id,
                raw_scan_id,
                collector_id,
                key,
                raw_value,
                unit,
                observed_at,
                raw_source,
                raw_redaction,
            ) = row.map_err(map_db_error)?;
            let value = serde_json::from_str(&raw_value).map_err(|_| {
                storage_error(
                    ErrorCode::DatabaseUnavailable,
                    "Stored evidence value JSON is corrupted.",
                    false,
                )
            })?;
            records.push(Evidence {
                id: EvidenceId(parse_uuid(&raw_id)?),
                scan_id: ScanId(parse_uuid(&raw_scan_id)?),
                collector_id,
                key,
                value,
                unit,
                observed_at: UnixMillis(observed_at),
                source: deserialize_enum::<EvidenceSource>(&raw_source)?,
                redaction: deserialize_enum::<RedactionLevel>(&raw_redaction)?,
            });
        }
        Ok(records)
    }

    async fn list_all_findings(&self, limit: u32) -> Result<Vec<Finding>, AppError> {
        let bounded = i64::from(limit.min(MAX_LIST_LIMIT));
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, scan_id, rule_id, rule_version, title, summary, explanation,
                        severity, confidence, status, result, remediation_ids_json,
                        detected_at, updated_at, deduplication_key, limitations_json
                 FROM diagnostic_findings
                 ORDER BY detected_at DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map(params![bounded], |row| {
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
            .prepare(
                "SELECT evidence_id FROM finding_evidence WHERE finding_id = ?1 ORDER BY evidence_id ASC",
            )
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
                evidence_ids.push(EvidenceId(parse_uuid(&ev_row.map_err(map_db_error)?)?));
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

    async fn list_repair_transactions_readonly(
        &self,
        limit: u32,
    ) -> Result<Vec<RepairTransaction>, AppError> {
        let bounded = i64::from(limit.min(MAX_LIST_LIMIT));
        let conn = self.lock_conn()?;
        let mut tx_stmt = conn
            .prepare(
                "SELECT id, plan_id, state, created_at, updated_at, audit_correlation_id
                 FROM repair_transactions
                 ORDER BY created_at DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(map_db_error)?;
        let tx_rows = tx_stmt
            .query_map(params![bounded], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, i64>(3)?,
                    row.get::<_, i64>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })
            .map_err(map_db_error)?;

        let mut step_stmt = conn
            .prepare(
                "SELECT id, state, started_at, completed_at, output_summary,
                        error_code, verification_passed, backup_id
                 FROM repair_steps
                 WHERE transaction_id = ?1
                 ORDER BY ordinal ASC",
            )
            .map_err(map_db_error)?;

        let mut transactions = Vec::new();
        for row in tx_rows {
            let (raw_id, raw_plan_id, raw_state, created_at, updated_at, audit_correlation_id) =
                row.map_err(map_db_error)?;
            let step_rows = step_stmt
                .query_map(params![raw_id], |srow| {
                    Ok((
                        srow.get::<_, String>(0)?,
                        srow.get::<_, String>(1)?,
                        srow.get::<_, Option<i64>>(2)?,
                        srow.get::<_, Option<i64>>(3)?,
                        srow.get::<_, Option<String>>(4)?,
                        srow.get::<_, Option<String>>(5)?,
                        srow.get::<_, Option<i64>>(6)?,
                        srow.get::<_, Option<String>>(7)?,
                    ))
                })
                .map_err(map_db_error)?;

            let mut steps = Vec::new();
            for srow in step_rows {
                let (
                    raw_step_id,
                    raw_step_state,
                    started_at,
                    completed_at,
                    output_summary,
                    error_code,
                    verification_passed,
                    raw_backup_id,
                ) = srow.map_err(map_db_error)?;
                let backup_id = match raw_backup_id {
                    Some(raw) => Some(BackupId(parse_uuid(&raw)?)),
                    None => None,
                };
                steps.push(RepairStepResult {
                    step_id: RepairStepId(parse_uuid(&raw_step_id)?),
                    state: deserialize_enum::<RepairStepState>(&raw_step_state)?,
                    started_at: started_at.map(UnixMillis),
                    completed_at: completed_at.map(UnixMillis),
                    output_summary,
                    error_code,
                    verification_passed: verification_passed.map(|v| v != 0),
                    backup_id,
                });
            }

            transactions.push(RepairTransaction {
                id: RepairTransactionId(parse_uuid(&raw_id)?),
                plan_id: RepairPlanId(parse_uuid(&raw_plan_id)?),
                state: deserialize_enum::<RepairTransactionState>(&raw_state)?,
                created_at: UnixMillis(created_at),
                updated_at: UnixMillis(updated_at),
                steps,
                audit_correlation_id,
            });
        }
        Ok(transactions)
    }

    async fn list_repair_transaction_summaries(
        &self,
        limit: u32,
    ) -> Result<Vec<RepairTransactionSummaryRecord>, AppError> {
        let bounded = i64::from(limit.min(MAX_LIST_LIMIT));
        let conn = self.lock_conn()?;
        let mut tx_stmt = conn
            .prepare(
                "SELECT id, plan_id, playbook_id, playbook_version, state, risk_level,
                        created_at, updated_at, audit_correlation_id
                 FROM repair_transactions
                 ORDER BY created_at DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(map_db_error)?;
        let tx_rows = tx_stmt
            .query_map(params![bounded], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                    row.get::<_, i64>(6)?,
                    row.get::<_, i64>(7)?,
                    row.get::<_, String>(8)?,
                ))
            })
            .map_err(map_db_error)?;

        let mut step_stmt = conn
            .prepare(
                "SELECT id, operation_id, state, started_at, completed_at, output_summary,
                        error_code, verification_passed, backup_id
                 FROM repair_steps
                 WHERE transaction_id = ?1
                 ORDER BY ordinal ASC",
            )
            .map_err(map_db_error)?;

        let mut summaries = Vec::new();
        for row in tx_rows {
            let (
                raw_id,
                raw_plan_id,
                playbook_id,
                playbook_version,
                raw_state,
                raw_risk,
                created_at,
                updated_at,
                audit_correlation_id,
            ) = row.map_err(map_db_error)?;
            let steps = load_repair_step_summaries(&mut step_stmt, &raw_id)?;

            summaries.push(RepairTransactionSummaryRecord {
                id: RepairTransactionId(parse_uuid(&raw_id)?),
                plan_id: RepairPlanId(parse_uuid(&raw_plan_id)?),
                playbook_id,
                playbook_version,
                state: deserialize_enum::<RepairTransactionState>(&raw_state)?,
                risk_level: deserialize_enum::<RepairRisk>(&raw_risk).ok(),
                created_at: UnixMillis(created_at),
                updated_at: UnixMillis(updated_at),
                audit_correlation_id,
                steps,
            });
        }
        Ok(summaries)
    }

    async fn list_notifications(&self, limit: u32) -> Result<Vec<NotificationRecord>, AppError> {
        let bounded = i64::from(limit.min(MAX_LIST_LIMIT));
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, kind, severity, title, body, read_at, created_at
                 FROM notifications
                 ORDER BY created_at DESC, id DESC
                 LIMIT ?1",
            )
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map(params![bounded], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(map_db_error)?;

        let mut items = Vec::new();
        for row in rows {
            let (raw_id, kind, raw_severity, title, body, read_at, created_at) =
                row.map_err(map_db_error)?;
            items.push(NotificationRecord {
                id: NotificationId(parse_uuid(&raw_id)?),
                kind,
                severity: deserialize_enum::<Severity>(&raw_severity)?,
                title,
                body,
                read_at: read_at.map(UnixMillis),
                created_at: UnixMillis(created_at),
            });
        }
        Ok(items)
    }

    async fn get_setting(&self, key: &str) -> Result<Option<SettingRecord>, AppError> {
        if key.trim().is_empty() {
            return Err(storage_error(
                ErrorCode::InvalidArgument,
                "Setting key must not be empty.",
                false,
            ));
        }
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT key, value_json, updated_at FROM application_settings WHERE key = ?1",
                params![key],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, i64>(2)?,
                    ))
                },
            )
            .optional()
            .map_err(map_db_error)?;
        let Some((stored_key, raw_json, updated_at)) = row else {
            return Ok(None);
        };
        let value = serde_json::from_str(&raw_json).map_err(|_| {
            storage_error(
                ErrorCode::DatabaseUnavailable,
                "Stored setting value JSON is corrupted.",
                false,
            )
        })?;
        Ok(Some(SettingRecord {
            key: stored_key,
            value,
            updated_at: UnixMillis(updated_at),
        }))
    }

    async fn set_setting(
        &self,
        key: &str,
        value: &Value,
        updated_at: UnixMillis,
    ) -> Result<(), AppError> {
        if key.trim().is_empty() {
            return Err(storage_error(
                ErrorCode::InvalidArgument,
                "Setting key must not be empty.",
                false,
            ));
        }
        let value_json = serde_json::to_string(value).map_err(|_| {
            storage_error(
                ErrorCode::InvalidArgument,
                "Failed to serialize setting value.",
                false,
            )
        })?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO application_settings (key, value_json, updated_at)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(key) DO UPDATE SET value_json = excluded.value_json, updated_at = excluded.updated_at",
            params![key, value_json, updated_at.0],
        )
        .map_err(map_db_error)?;
        Ok(())
    }
}

fn load_repair_step_summaries(
    step_stmt: &mut rusqlite::Statement<'_>,
    transaction_id: &str,
) -> Result<Vec<RepairStepSummaryRecord>, AppError> {
    let step_rows = step_stmt
        .query_map(params![transaction_id], |srow| {
            Ok((
                srow.get::<_, String>(0)?,
                srow.get::<_, String>(1)?,
                srow.get::<_, String>(2)?,
                srow.get::<_, Option<i64>>(3)?,
                srow.get::<_, Option<i64>>(4)?,
                srow.get::<_, Option<String>>(5)?,
                srow.get::<_, Option<String>>(6)?,
                srow.get::<_, Option<i64>>(7)?,
                srow.get::<_, Option<String>>(8)?,
            ))
        })
        .map_err(map_db_error)?;

    let mut steps = Vec::new();
    for srow in step_rows {
        let (
            raw_step_id,
            operation_id,
            raw_step_state,
            started_at,
            completed_at,
            output_summary,
            error_code,
            verification_passed,
            raw_backup_id,
        ) = srow.map_err(map_db_error)?;
        let backup_id = match raw_backup_id {
            Some(raw) => Some(BackupId(parse_uuid(&raw)?)),
            None => None,
        };
        steps.push(RepairStepSummaryRecord {
            step_id: RepairStepId(parse_uuid(&raw_step_id)?),
            operation_id,
            state: deserialize_enum::<RepairStepState>(&raw_step_state)?,
            started_at: started_at.map(UnixMillis),
            completed_at: completed_at.map(UnixMillis),
            output_summary,
            error_code,
            verification_passed: verification_passed.map(|v| v != 0),
            backup_id,
        });
    }
    Ok(steps)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ScanRepository;
    use serde_json::json;

    #[tokio::test]
    async fn app_read_repository_reads_settings_notifications_and_repair_transactions() {
        let storage = SqliteStorage::open_in_memory().unwrap();
        let now = UnixMillis(1_760_000_000_000);

        storage
            .set_setting("audit_retention_days", &json!(240), now)
            .await
            .unwrap();
        let setting = storage
            .get_setting("audit_retention_days")
            .await
            .unwrap()
            .unwrap();
        assert_eq!(setting.value, json!(240));
        assert!(storage.get_setting("missing_key").await.unwrap().is_none());

        let tx_id = RepairTransactionId::new();
        let unknown_tx_id = RepairTransactionId::new();
        let plan_id = RepairPlanId::new();
        let step_id = RepairStepId::new();
        let notif_id = NotificationId::new();
        {
            let conn = storage.lock_conn().unwrap();
            conn.execute(
                "INSERT INTO repair_transactions (
                    id, plan_id, playbook_id, playbook_version, state, risk_level,
                    created_at, updated_at, audit_correlation_id
                 ) VALUES (?1, ?2, 'pb.boot', '1.0.0', 'succeeded', 'high', ?3, ?3, 'corr-1')",
                params![tx_id.to_string(), plan_id.to_string(), now.0],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO repair_transactions (
                    id, plan_id, playbook_id, playbook_version, state, risk_level,
                    created_at, updated_at, audit_correlation_id
                 ) VALUES (?1, ?2, 'pb.legacy', '1.0.0', 'failed', 'unrecognized_risk', ?3, ?3, 'corr-2')",
                params![unknown_tx_id.to_string(), plan_id.to_string(), now.0 - 10],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO repair_steps (
                    id, transaction_id, ordinal, operation_id, state, verification_passed
                 ) VALUES (?1, ?2, 0, 'boot.rebuild_initramfs', 'succeeded', NULL)",
                params![step_id.to_string(), tx_id.to_string()],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO notifications (id, kind, severity, title, body, created_at)
                 VALUES (?1, 'scan', 'info', 'Scan ready', 'Completed', ?2)",
                params![notif_id.to_string(), now.0],
            )
            .unwrap();
        }

        let txs = storage.list_repair_transactions_readonly(10).await.unwrap();
        assert_eq!(txs.len(), 2);
        assert_eq!(txs[0].id, tx_id);
        assert_eq!(txs[0].steps.len(), 1);
        assert_eq!(txs[0].steps[0].verification_passed, None);

        let summaries = storage.list_repair_transaction_summaries(10).await.unwrap();
        assert_eq!(summaries.len(), 2);
        assert_eq!(summaries[0].risk_level, Some(RepairRisk::High));
        assert_eq!(summaries[0].playbook_id, "pb.boot");
        assert_eq!(summaries[0].steps[0].operation_id, "boot.rebuild_initramfs");
        assert_eq!(summaries[1].risk_level, None);

        let notifications = storage.list_notifications(10).await.unwrap();
        assert_eq!(notifications.len(), 1);
        assert_eq!(notifications[0].title, "Scan ready");

        let scans = storage.list_scans(10).await.unwrap();
        assert!(scans.is_empty());
        let findings = storage.list_all_findings(10).await.unwrap();
        assert!(findings.is_empty());
        let _ = storage.list_findings(ScanId::new()).await.unwrap();
    }
}
