//! Repair transaction, approval metadata, backup, rollback, and hash-chained audit repository.

use crate::{
    SqliteStorage, deserialize_enum, map_db_error, parse_uuid, serialize_enum, storage_error,
};
use async_trait::async_trait;
use ld_config::{is_sensitive_key, redact_text};
use ld_domain::{
    AppError, AuditEventId, BackupId, ErrorCode, FindingId, RepairPlanId, RepairRisk, RepairStepId,
    RepairStepState, RepairTransactionId, RepairTransactionState, UnixMillis,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use uuid::Uuid;

const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

/// Returns whether a transaction state is terminal (immutable except appended audit events).
///
/// `NeedsRecovery` is intentionally non-terminal so linked backups cannot be deleted
/// before crash reconciliation completes.
pub fn is_terminal_state(state: RepairTransactionState) -> bool {
    matches!(
        state,
        RepairTransactionState::Succeeded
            | RepairTransactionState::PartiallySucceeded
            | RepairTransactionState::Failed
            | RepairTransactionState::Cancelled
            | RepairTransactionState::RolledBack
            | RepairTransactionState::RollbackFailed
            | RepairTransactionState::NeedsManualIntervention
    )
}

/// Redacts sensitive patterns from free-form text using `ld-config::redact_text`.
pub fn redact_summary(text: &str) -> String {
    redact_text(text).0
}

/// Recursively redacts sensitive keys and string values within a JSON value.
pub fn redact_json_value(value: &Value) -> Value {
    match value {
        Value::String(s) => Value::String(redact_summary(s)),
        Value::Array(items) => Value::Array(items.iter().map(redact_json_value).collect()),
        Value::Object(map) => {
            let mut out = Map::with_capacity(map.len());
            for (k, v) in map {
                let clean_key = redact_summary(k);
                let clean_val = if is_sensitive_key(k) {
                    Value::String("[REDACTED]".to_owned())
                } else {
                    redact_json_value(v)
                };
                out.insert(clean_key, clean_val);
            }
            Value::Object(out)
        }
        other => other.clone(),
    }
}

/// Durable record mapped to `repair_transactions` (`ADR-010`).
#[derive(Debug, Clone, PartialEq)]
pub struct RepairTransactionRecord {
    /// Transaction identifier.
    pub id: RepairTransactionId,
    /// Associated repair plan identifier.
    pub plan_id: RepairPlanId,
    /// Optional triggering diagnostic finding.
    pub finding_id: Option<FindingId>,
    /// Exact playbook identifier.
    pub playbook_id: String,
    /// Exact playbook semantic version.
    pub playbook_version: String,
    /// Current canonical transaction state.
    pub state: RepairTransactionState,
    /// Highest risk level in the plan.
    pub risk_level: RepairRisk,
    /// Redacted normalized plan snapshot JSON.
    pub plan_json: Value,
    /// Optional actor who approved execution (no tokens).
    pub approval_actor: Option<String>,
    /// Creation timestamp (UTC Unix ms).
    pub created_at: UnixMillis,
    /// Last transition timestamp (UTC Unix ms).
    pub updated_at: UnixMillis,
    /// Correlation identifier linking logs, agent calls, and audit rows.
    pub audit_correlation_id: String,
    /// Optional canonical failure error code.
    pub failure_code: Option<String>,
}

/// Durable record mapped to `repair_steps` (`ADR-010`).
#[derive(Debug, Clone, PartialEq)]
pub struct RepairStepRecord {
    /// Step identifier.
    pub id: RepairStepId,
    /// Parent transaction identifier.
    pub transaction_id: RepairTransactionId,
    /// Zero-based execution order within the transaction.
    pub ordinal: u32,
    /// Registered allowlisted operation identifier.
    pub operation_id: String,
    /// Current step lifecycle state.
    pub state: RepairStepState,
    /// Redacted arguments JSON.
    pub arguments_redacted_json: Value,
    /// Safe redacted outcome summary.
    pub output_summary: Option<String>,
    /// Step start timestamp (UTC Unix ms).
    pub started_at: Option<UnixMillis>,
    /// Step completion timestamp (UTC Unix ms).
    pub completed_at: Option<UnixMillis>,
    /// Optional error code.
    pub error_code: Option<String>,
    /// Postcondition verification result.
    pub verification_passed: Option<bool>,
    /// Redacted verification details JSON.
    pub verification_details_json: Value,
    /// Associated backup identifier, when created before mutation.
    pub backup_id: Option<BackupId>,
    /// Whether rollback is supported for this step.
    pub rollback_supported: bool,
    /// Minimal redacted rollback handle JSON.
    pub rollback_handle_redacted_json: Option<Value>,
}

/// Approval metadata persisted to `repair_approvals` (NEVER contains `authorization_token`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairApprovalRecord {
    /// Approval metadata row identifier.
    pub id: Uuid,
    /// Parent transaction identifier.
    pub transaction_id: RepairTransactionId,
    /// Immutable SHA-256 plan digest (`sha256:<64 hex>`).
    pub plan_digest: String,
    /// Approved step IDs.
    pub approved_step_ids: Vec<RepairStepId>,
    /// Authorization method label (e.g., `"polkit"`).
    pub authorization_method: String,
    /// Approval timestamp (UTC Unix ms).
    pub approved_at: UnixMillis,
    /// Authorization expiry timestamp (UTC Unix ms).
    pub expires_at: UnixMillis,
}

/// Durable record mapped to `backup_records` (`ADR-010`).
#[derive(Debug, Clone, PartialEq)]
pub struct BackupRecord {
    /// Backup identifier.
    pub id: BackupId,
    /// Optional owning transaction identifier.
    pub transaction_id: Option<RepairTransactionId>,
    /// Backup kind (e.g., `"config"`).
    pub backup_type: String,
    /// Redacted resource identifier.
    pub resource_reference_redacted: String,
    /// Relative path inside the app-owned backup directory.
    pub storage_path: String,
    /// Redacted backup scope JSON.
    pub scope_json: Value,
    /// Lowercase SHA-256 hex digest.
    pub checksum_sha256: String,
    /// Size of the backup file in bytes.
    pub size_bytes: u64,
    /// Integrity status (`"verified"`, `"corrupted"`, etc.).
    pub integrity_status: String,
    /// Restore lifecycle status (`"available"`, `"restored"`, etc.).
    pub restore_status: String,
    /// Creation timestamp (UTC Unix ms).
    pub created_at: UnixMillis,
    /// Optional verification timestamp (UTC Unix ms).
    pub verified_at: Option<UnixMillis>,
    /// Optional expiry timestamp (UTC Unix ms).
    pub expires_at: Option<UnixMillis>,
}

/// Durable record mapped to `rollback_records` (`ADR-010`).
#[derive(Debug, Clone, PartialEq)]
pub struct RollbackRecord {
    /// Rollback record identifier.
    pub id: Uuid,
    /// Parent transaction identifier.
    pub transaction_id: RepairTransactionId,
    /// Outcome state (`"rolled_back"`, `"rollback_failed"`, etc.).
    pub state: String,
    /// Rollback method / operation identifier.
    pub method: String,
    /// Start timestamp (UTC Unix ms).
    pub started_at: Option<UnixMillis>,
    /// Completion timestamp (UTC Unix ms).
    pub completed_at: Option<UnixMillis>,
    /// Redacted result details JSON.
    pub result_json: Value,
}

/// Input payload for appending a tamper-evident hash-chained audit event.
#[derive(Debug, Clone, PartialEq)]
pub struct NewAuditEvent {
    /// Unique event identifier.
    pub id: AuditEventId,
    /// Optional linked repair transaction identifier.
    pub transaction_id: Option<RepairTransactionId>,
    /// Correlation identifier.
    pub correlation_id: String,
    /// Actor name (redacted).
    pub actor: String,
    /// Event type (e.g., `"transaction.succeeded"`).
    pub event_type: String,
    /// Optional registered operation identifier.
    pub operation_id: Option<String>,
    /// Optional authorization result label.
    pub authorization_result: Option<String>,
    /// Outcome label.
    pub outcome: String,
    /// Structured details (redacted before storage).
    pub details_json: Value,
    /// Creation timestamp (UTC Unix ms).
    pub created_at: UnixMillis,
}

/// Stored audit event row including SHA-256 hash chain fields.
#[derive(Debug, Clone, PartialEq)]
pub struct AuditEventRecord {
    /// Unique event identifier.
    pub id: AuditEventId,
    /// Optional linked repair transaction identifier.
    pub transaction_id: Option<RepairTransactionId>,
    /// Correlation identifier.
    pub correlation_id: String,
    /// Redacted actor name.
    pub actor: String,
    /// Event type.
    pub event_type: String,
    /// Optional operation identifier.
    pub operation_id: Option<String>,
    /// Optional authorization result.
    pub authorization_result: Option<String>,
    /// Outcome label.
    pub outcome: String,
    /// Redacted details JSON.
    pub details_redacted_json: Value,
    /// Creation timestamp (UTC Unix ms).
    pub created_at: UnixMillis,
    /// Previous event hash (`None` for genesis event).
    pub previous_hash: Option<String>,
    /// Lowercase SHA-256 hex digest linking to `previous_hash`.
    pub event_hash: String,
}

/// Durable repository contract for repair transactions, backups, rollbacks, and audit logs.
#[async_trait]
pub trait RepairRepository: Send + Sync {
    /// Inserts or updates a repair transaction record.
    async fn upsert_transaction(&self, tx: &RepairTransactionRecord) -> Result<(), AppError>;
    /// Fetches a repair transaction by identifier.
    async fn get_transaction(
        &self,
        id: RepairTransactionId,
    ) -> Result<Option<RepairTransactionRecord>, AppError>;
    /// Lists all transactions currently in `state`.
    async fn list_transactions_in_state(
        &self,
        state: RepairTransactionState,
    ) -> Result<Vec<RepairTransactionRecord>, AppError>;
    /// Inserts or updates a repair step record.
    async fn upsert_step(&self, step: &RepairStepRecord) -> Result<(), AppError>;
    /// Lists steps for `transaction_id` ordered by `ordinal ASC`.
    async fn list_steps(
        &self,
        transaction_id: RepairTransactionId,
    ) -> Result<Vec<RepairStepRecord>, AppError>;
    /// Persists approval metadata without any secret/capability token fields.
    async fn save_approval(&self, approval: &RepairApprovalRecord) -> Result<(), AppError>;
    /// Lists approval metadata records for `transaction_id`.
    async fn list_approvals(
        &self,
        transaction_id: RepairTransactionId,
    ) -> Result<Vec<RepairApprovalRecord>, AppError>;
    /// Persists a backup record with redacted reference and scope metadata.
    async fn save_backup(&self, backup: &BackupRecord) -> Result<(), AppError>;
    /// Fetches a backup record by identifier.
    async fn get_backup(&self, id: BackupId) -> Result<Option<BackupRecord>, AppError>;
    /// Deletes a backup record only if no non-terminal transaction references it.
    async fn delete_backup_if_deletable(&self, id: BackupId) -> Result<bool, AppError>;
    /// Persists a rollback record with redacted result metadata.
    async fn save_rollback(&self, rollback: &RollbackRecord) -> Result<(), AppError>;
    /// Lists rollback records for `transaction_id`.
    async fn list_rollbacks(
        &self,
        transaction_id: RepairTransactionId,
    ) -> Result<Vec<RollbackRecord>, AppError>;
    /// Appends a redacted, SHA-256 hash-chained audit event.
    async fn append_audit_event(&self, event: &NewAuditEvent)
    -> Result<AuditEventRecord, AppError>;
    /// Lists audit events (optionally filtered by `transaction_id`) in insertion order.
    async fn list_audit_events(
        &self,
        transaction_id: Option<RepairTransactionId>,
    ) -> Result<Vec<AuditEventRecord>, AppError>;
    /// Verifies the full SHA-256 hash chain over `audit_events`.
    ///
    /// # Errors
    ///
    /// Returns `DatabaseUnavailable` if reading `audit_events` fails.
    fn verify_audit_chain(&self) -> Result<bool, AppError>;
}

#[async_trait]
impl RepairRepository for SqliteStorage {
    async fn upsert_transaction(&self, tx: &RepairTransactionRecord) -> Result<(), AppError> {
        let conn = self.lock_conn()?;
        let state = serialize_enum(&tx.state)?;
        let risk = serialize_enum(&tx.risk_level)?;
        let plan_json = serde_json::to_string(&redact_json_value(&tx.plan_json)).map_err(|_| {
            storage_error(
                ErrorCode::InvalidArgument,
                "Failed to serialize redacted plan JSON.",
                false,
            )
        })?;
        let actor = tx.approval_actor.as_deref().map(redact_summary);
        let corr = redact_summary(&tx.audit_correlation_id);
        conn.execute(
            "INSERT INTO repair_transactions (
                id, plan_id, finding_id, playbook_id, playbook_version, state, risk_level,
                plan_json, approval_actor, created_at, updated_at, audit_correlation_id, failure_code
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ON CONFLICT(id) DO UPDATE SET
                state = excluded.state,
                plan_json = excluded.plan_json,
                approval_actor = excluded.approval_actor,
                updated_at = excluded.updated_at,
                failure_code = excluded.failure_code",
            params![
                tx.id.to_string(),
                tx.plan_id.to_string(),
                tx.finding_id.map(|id| id.to_string()),
                tx.playbook_id,
                tx.playbook_version,
                state,
                risk,
                plan_json,
                actor,
                tx.created_at.0,
                tx.updated_at.0,
                corr,
                tx.failure_code,
            ],
        )
        .map_err(map_db_error)?;
        Ok(())
    }

    async fn get_transaction(
        &self,
        id: RepairTransactionId,
    ) -> Result<Option<RepairTransactionRecord>, AppError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, finding_id, playbook_id, playbook_version, state, risk_level,
                        plan_json, approval_actor, created_at, updated_at, audit_correlation_id, failure_code
                 FROM repair_transactions WHERE id = ?1",
            )
            .map_err(map_db_error)?;
        let row = stmt
            .query_row(params![id.to_string()], read_tx_row)
            .optional()
            .map_err(map_db_error)?;
        row.map(decode_tx_row).transpose()
    }

    async fn list_transactions_in_state(
        &self,
        state: RepairTransactionState,
    ) -> Result<Vec<RepairTransactionRecord>, AppError> {
        let conn = self.lock_conn()?;
        let raw_state = serialize_enum(&state)?;
        let mut stmt = conn
            .prepare(
                "SELECT id, plan_id, finding_id, playbook_id, playbook_version, state, risk_level,
                        plan_json, approval_actor, created_at, updated_at, audit_correlation_id, failure_code
                 FROM repair_transactions WHERE state = ?1 ORDER BY created_at ASC, id ASC",
            )
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map(params![raw_state], read_tx_row)
            .map_err(map_db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode_tx_row(row.map_err(map_db_error)?)?);
        }
        Ok(out)
    }

    async fn upsert_step(&self, step: &RepairStepRecord) -> Result<(), AppError> {
        let conn = self.lock_conn()?;
        let state = serialize_enum(&step.state)?;
        let args_json = serde_json::to_string(&redact_json_value(&step.arguments_redacted_json))
            .map_err(|_| {
                storage_error(
                    ErrorCode::InvalidArgument,
                    "Failed to serialize redacted step arguments.",
                    false,
                )
            })?;
        let verify_json = serde_json::to_string(&redact_json_value(
            &step.verification_details_json,
        ))
        .map_err(|_| {
            storage_error(
                ErrorCode::InvalidArgument,
                "Failed to serialize redacted verification details.",
                false,
            )
        })?;
        let rollback_json = step
            .rollback_handle_redacted_json
            .as_ref()
            .map(|val| serde_json::to_string(&redact_json_value(val)))
            .transpose()
            .map_err(|_| {
                storage_error(
                    ErrorCode::InvalidArgument,
                    "Failed to serialize redacted rollback handle.",
                    false,
                )
            })?;
        let summary = step.output_summary.as_deref().map(redact_summary);
        let verification_int = step.verification_passed.map(i64::from);

        conn.execute(
            "INSERT INTO repair_steps (
                id, transaction_id, ordinal, operation_id, state, arguments_redacted_json,
                output_summary, started_at, completed_at, error_code, verification_passed,
                verification_details_json, backup_id, rollback_supported, rollback_handle_redacted_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15)
            ON CONFLICT(id) DO UPDATE SET
                state = excluded.state,
                output_summary = excluded.output_summary,
                started_at = excluded.started_at,
                completed_at = excluded.completed_at,
                error_code = excluded.error_code,
                verification_passed = excluded.verification_passed,
                verification_details_json = excluded.verification_details_json,
                backup_id = excluded.backup_id,
                rollback_handle_redacted_json = excluded.rollback_handle_redacted_json",
            params![
                step.id.to_string(),
                step.transaction_id.to_string(),
                i64::from(step.ordinal),
                step.operation_id,
                state,
                args_json,
                summary,
                step.started_at.map(|ts| ts.0),
                step.completed_at.map(|ts| ts.0),
                step.error_code,
                verification_int,
                verify_json,
                step.backup_id.map(|id| id.to_string()),
                i64::from(step.rollback_supported),
                rollback_json,
            ],
        )
        .map_err(map_db_error)?;
        Ok(())
    }

    async fn list_steps(
        &self,
        transaction_id: RepairTransactionId,
    ) -> Result<Vec<RepairStepRecord>, AppError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, transaction_id, ordinal, operation_id, state, arguments_redacted_json,
                        output_summary, started_at, completed_at, error_code, verification_passed,
                        verification_details_json, backup_id, rollback_supported, rollback_handle_redacted_json
                 FROM repair_steps WHERE transaction_id = ?1 ORDER BY ordinal ASC",
            )
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map(params![transaction_id.to_string()], read_step_row)
            .map_err(map_db_error)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(decode_step_row(row.map_err(map_db_error)?)?);
        }
        Ok(out)
    }

    async fn save_approval(&self, approval: &RepairApprovalRecord) -> Result<(), AppError> {
        if is_sensitive_key(&approval.authorization_method) {
            return Err(storage_error(
                ErrorCode::InvalidArgument,
                "authorization_method must not contain secret or token fields.",
                false,
            ));
        }
        let clean_method = redact_summary(&approval.authorization_method);
        let steps_json = serde_json::to_string(&approval.approved_step_ids).map_err(|_| {
            storage_error(
                ErrorCode::InvalidArgument,
                "Failed to serialize approved step IDs.",
                false,
            )
        })?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO repair_approvals (
                id, transaction_id, plan_digest, approved_steps_json,
                authorization_method, approved_at, expires_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                approval.id.to_string(),
                approval.transaction_id.to_string(),
                approval.plan_digest,
                steps_json,
                clean_method,
                approval.approved_at.0,
                approval.expires_at.0,
            ],
        )
        .map_err(map_db_error)?;
        Ok(())
    }

    async fn list_approvals(
        &self,
        transaction_id: RepairTransactionId,
    ) -> Result<Vec<RepairApprovalRecord>, AppError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, transaction_id, plan_digest, approved_steps_json,
                        authorization_method, approved_at, expires_at
                 FROM repair_approvals WHERE transaction_id = ?1 ORDER BY approved_at ASC, id ASC",
            )
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map(params![transaction_id.to_string()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, i64>(5)?,
                    row.get::<_, i64>(6)?,
                ))
            })
            .map_err(map_db_error)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, tx_id, plan_digest, steps_json, method, approved_at, expires_at) =
                row.map_err(map_db_error)?;
            let approved_step_ids: Vec<RepairStepId> =
                serde_json::from_str(&steps_json).map_err(|_| {
                    storage_error(
                        ErrorCode::DatabaseUnavailable,
                        "Stored approved_steps_json is corrupted.",
                        false,
                    )
                })?;
            out.push(RepairApprovalRecord {
                id: parse_uuid(&id)?,
                transaction_id: RepairTransactionId(parse_uuid(&tx_id)?),
                plan_digest,
                approved_step_ids,
                authorization_method: method,
                approved_at: UnixMillis(approved_at),
                expires_at: UnixMillis(expires_at),
            });
        }
        Ok(out)
    }

    async fn save_backup(&self, backup: &BackupRecord) -> Result<(), AppError> {
        let size_i64 = i64::try_from(backup.size_bytes).map_err(|_| {
            storage_error(
                ErrorCode::InvalidArgument,
                "Backup size exceeds supported SQLite integer range.",
                false,
            )
        })?;
        let scope_json =
            serde_json::to_string(&redact_json_value(&backup.scope_json)).map_err(|_| {
                storage_error(
                    ErrorCode::InvalidArgument,
                    "Failed to serialize redacted backup scope.",
                    false,
                )
            })?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO backup_records (
                id, transaction_id, backup_type, resource_reference_redacted, storage_path,
                scope_json, checksum_sha256, size_bytes, integrity_status, restore_status,
                created_at, verified_at, expires_at
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13)
            ON CONFLICT(id) DO UPDATE SET
                integrity_status = excluded.integrity_status,
                restore_status = excluded.restore_status,
                verified_at = excluded.verified_at,
                expires_at = excluded.expires_at",
            params![
                backup.id.to_string(),
                backup.transaction_id.map(|id| id.to_string()),
                backup.backup_type,
                redact_summary(&backup.resource_reference_redacted),
                backup.storage_path,
                scope_json,
                backup.checksum_sha256,
                size_i64,
                backup.integrity_status,
                backup.restore_status,
                backup.created_at.0,
                backup.verified_at.map(|ts| ts.0),
                backup.expires_at.map(|ts| ts.0),
            ],
        )
        .map_err(map_db_error)?;
        Ok(())
    }

    async fn get_backup(&self, id: BackupId) -> Result<Option<BackupRecord>, AppError> {
        let conn = self.lock_conn()?;
        let row = conn
            .query_row(
                "SELECT id, transaction_id, backup_type, resource_reference_redacted, storage_path,
                        scope_json, checksum_sha256, size_bytes, integrity_status, restore_status,
                        created_at, verified_at, expires_at
                 FROM backup_records WHERE id = ?1",
                params![id.to_string()],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, Option<String>>(1)?,
                        row.get::<_, String>(2)?,
                        row.get::<_, String>(3)?,
                        row.get::<_, String>(4)?,
                        row.get::<_, String>(5)?,
                        row.get::<_, String>(6)?,
                        row.get::<_, i64>(7)?,
                        row.get::<_, String>(8)?,
                        row.get::<_, String>(9)?,
                        row.get::<_, i64>(10)?,
                        row.get::<_, Option<i64>>(11)?,
                        row.get::<_, Option<i64>>(12)?,
                    ))
                },
            )
            .optional()
            .map_err(map_db_error)?;
        let Some((
            raw_id,
            raw_tx,
            backup_type,
            resource_ref,
            storage_path,
            raw_scope,
            checksum_sha256,
            size_i64,
            integrity_status,
            restore_status,
            created_at,
            verified_at,
            expires_at,
        )) = row
        else {
            return Ok(None);
        };
        let size_bytes = u64::try_from(size_i64).map_err(|_| {
            storage_error(
                ErrorCode::DatabaseUnavailable,
                "Stored backup size is negative.",
                false,
            )
        })?;
        Ok(Some(BackupRecord {
            id: BackupId(parse_uuid(&raw_id)?),
            transaction_id: raw_tx
                .as_deref()
                .map(parse_uuid)
                .transpose()?
                .map(RepairTransactionId),
            backup_type,
            resource_reference_redacted: resource_ref,
            storage_path,
            scope_json: parse_json(&raw_scope, "backup scope")?,
            checksum_sha256,
            size_bytes,
            integrity_status,
            restore_status,
            created_at: UnixMillis(created_at),
            verified_at: verified_at.map(UnixMillis),
            expires_at: expires_at.map(UnixMillis),
        }))
    }

    async fn delete_backup_if_deletable(&self, id: BackupId) -> Result<bool, AppError> {
        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_db_error)?;
        let tx_state: Option<Option<String>> = tx
            .query_row(
                "SELECT rt.state
                 FROM backup_records br
                 LEFT JOIN repair_transactions rt ON rt.id = br.transaction_id
                 WHERE br.id = ?1",
                params![id.to_string()],
                |row| row.get::<_, Option<String>>(0),
            )
            .optional()
            .map_err(map_db_error)?;
        let Some(maybe_state) = tx_state else {
            return Ok(false);
        };
        if let Some(raw_state) = maybe_state {
            let state: RepairTransactionState = deserialize_enum(&raw_state)?;
            if !is_terminal_state(state) {
                return Ok(false);
            }
        }
        let deleted = tx
            .execute(
                "DELETE FROM backup_records WHERE id = ?1",
                params![id.to_string()],
            )
            .map_err(map_db_error)?;
        tx.commit().map_err(map_db_error)?;
        Ok(deleted > 0)
    }

    async fn save_rollback(&self, rollback: &RollbackRecord) -> Result<(), AppError> {
        let result_json = serde_json::to_string(&redact_json_value(&rollback.result_json))
            .map_err(|_| {
                storage_error(
                    ErrorCode::InvalidArgument,
                    "Failed to serialize redacted rollback result.",
                    false,
                )
            })?;
        let conn = self.lock_conn()?;
        conn.execute(
            "INSERT INTO rollback_records (
                id, transaction_id, state, method, started_at, completed_at, result_json
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                rollback.id.to_string(),
                rollback.transaction_id.to_string(),
                rollback.state,
                rollback.method,
                rollback.started_at.map(|ts| ts.0),
                rollback.completed_at.map(|ts| ts.0),
                result_json,
            ],
        )
        .map_err(map_db_error)?;
        Ok(())
    }

    async fn list_rollbacks(
        &self,
        transaction_id: RepairTransactionId,
    ) -> Result<Vec<RollbackRecord>, AppError> {
        let conn = self.lock_conn()?;
        let mut stmt = conn
            .prepare(
                "SELECT id, transaction_id, state, method, started_at, completed_at, result_json
                 FROM rollback_records WHERE transaction_id = ?1 ORDER BY started_at ASC, id ASC",
            )
            .map_err(map_db_error)?;
        let rows = stmt
            .query_map(params![transaction_id.to_string()], |row| {
                Ok((
                    row.get::<_, String>(0)?,
                    row.get::<_, String>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, Option<i64>>(4)?,
                    row.get::<_, Option<i64>>(5)?,
                    row.get::<_, String>(6)?,
                ))
            })
            .map_err(map_db_error)?;
        let mut out = Vec::new();
        for row in rows {
            let (id, tx_id, state, method, started_at, completed_at, result_raw) =
                row.map_err(map_db_error)?;
            out.push(RollbackRecord {
                id: parse_uuid(&id)?,
                transaction_id: RepairTransactionId(parse_uuid(&tx_id)?),
                state,
                method,
                started_at: started_at.map(UnixMillis),
                completed_at: completed_at.map(UnixMillis),
                result_json: parse_json(&result_raw, "rollback result")?,
            });
        }
        Ok(out)
    }

    async fn append_audit_event(
        &self,
        event: &NewAuditEvent,
    ) -> Result<AuditEventRecord, AppError> {
        let clean_corr = redact_summary(&event.correlation_id);
        let clean_actor = redact_summary(&event.actor);
        let clean_type = redact_summary(&event.event_type);
        let clean_auth_result = event.authorization_result.as_deref().map(redact_summary);
        let clean_outcome = redact_summary(&event.outcome);
        let clean_details = redact_json_value(&event.details_json);
        let details_str = serde_json::to_string(&clean_details).map_err(|_| {
            storage_error(
                ErrorCode::InvalidArgument,
                "Failed to serialize redacted audit event details.",
                false,
            )
        })?;

        let mut conn = self.lock_conn()?;
        let tx = conn.transaction().map_err(map_db_error)?;
        let previous_hash: Option<String> = match tx
            .query_row(
                "SELECT event_hash FROM audit_events ORDER BY rowid DESC LIMIT 1",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(map_db_error)?
        {
            Some(hash) => Some(hash),
            None => latest_pruned_audit_anchor(&tx)?,
        };

        let tx_id_str = event.transaction_id.map(|id| id.to_string());
        let event_hash = compute_audit_hash(
            previous_hash.as_deref(),
            &event.id.to_string(),
            tx_id_str.as_deref(),
            &clean_corr,
            &clean_actor,
            &clean_type,
            event.operation_id.as_deref(),
            clean_auth_result.as_deref(),
            &clean_outcome,
            &details_str,
            event.created_at.0,
        );

        tx.execute(
            "INSERT INTO audit_events (
                id, transaction_id, correlation_id, actor, event_type, operation_id,
                authorization_result, outcome, details_redacted_json, created_at,
                previous_hash, event_hash
            ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                event.id.to_string(),
                tx_id_str,
                clean_corr,
                clean_actor,
                clean_type,
                event.operation_id,
                clean_auth_result,
                clean_outcome,
                details_str,
                event.created_at.0,
                previous_hash,
                event_hash,
            ],
        )
        .map_err(map_db_error)?;
        tx.commit().map_err(map_db_error)?;

        Ok(AuditEventRecord {
            id: event.id,
            transaction_id: event.transaction_id,
            correlation_id: clean_corr,
            actor: clean_actor,
            event_type: clean_type,
            operation_id: event.operation_id.clone(),
            authorization_result: clean_auth_result,
            outcome: clean_outcome,
            details_redacted_json: clean_details,
            created_at: event.created_at,
            previous_hash,
            event_hash,
        })
    }

    async fn list_audit_events(
        &self,
        transaction_id: Option<RepairTransactionId>,
    ) -> Result<Vec<AuditEventRecord>, AppError> {
        let conn = self.lock_conn()?;
        let (sql, filter) = if let Some(tx_id) = transaction_id {
            (
                "SELECT id, transaction_id, correlation_id, actor, event_type, operation_id,
                        authorization_result, outcome, details_redacted_json, created_at,
                        previous_hash, event_hash
                 FROM audit_events WHERE transaction_id = ?1 ORDER BY rowid ASC",
                Some(tx_id.to_string()),
            )
        } else {
            (
                "SELECT id, transaction_id, correlation_id, actor, event_type, operation_id,
                        authorization_result, outcome, details_redacted_json, created_at,
                        previous_hash, event_hash
                 FROM audit_events ORDER BY rowid ASC",
                None,
            )
        };
        let mut stmt = conn.prepare(sql).map_err(map_db_error)?;
        let mut out = Vec::new();
        if let Some(tx_filter) = filter {
            let rows = stmt
                .query_map(params![tx_filter], read_audit_row)
                .map_err(map_db_error)?;
            for row in rows {
                out.push(decode_audit_row(row.map_err(map_db_error)?)?);
            }
        } else {
            let rows = stmt.query_map([], read_audit_row).map_err(map_db_error)?;
            for row in rows {
                out.push(decode_audit_row(row.map_err(map_db_error)?)?);
            }
        }
        Ok(out)
    }

    fn verify_audit_chain(&self) -> Result<bool, AppError> {
        let conn = self.lock_conn()?;
        verify_audit_chain_on_conn(&conn)
    }
}

type RawTxRow = (
    String,
    String,
    Option<String>,
    String,
    String,
    String,
    String,
    String,
    Option<String>,
    i64,
    i64,
    String,
    Option<String>,
);

fn read_tx_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawTxRow> {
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
        row.get(11)?,
        row.get(12)?,
    ))
}

fn decode_tx_row(raw: RawTxRow) -> Result<RepairTransactionRecord, AppError> {
    let (
        id,
        plan_id,
        finding_id,
        playbook_id,
        playbook_version,
        state,
        risk,
        plan_json,
        approval_actor,
        created_at,
        updated_at,
        audit_correlation_id,
        failure_code,
    ) = raw;
    Ok(RepairTransactionRecord {
        id: RepairTransactionId(parse_uuid(&id)?),
        plan_id: RepairPlanId(parse_uuid(&plan_id)?),
        finding_id: finding_id
            .as_deref()
            .map(parse_uuid)
            .transpose()?
            .map(FindingId),
        playbook_id,
        playbook_version,
        state: deserialize_enum(&state)?,
        risk_level: deserialize_enum(&risk)?,
        plan_json: parse_json(&plan_json, "repair plan")?,
        approval_actor,
        created_at: UnixMillis(created_at),
        updated_at: UnixMillis(updated_at),
        audit_correlation_id,
        failure_code,
    })
}

type RawStepRow = (
    String,
    String,
    i64,
    String,
    String,
    String,
    Option<String>,
    Option<i64>,
    Option<i64>,
    Option<String>,
    Option<i64>,
    String,
    Option<String>,
    i64,
    Option<String>,
);

fn read_step_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawStepRow> {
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
        row.get(11)?,
        row.get(12)?,
        row.get(13)?,
        row.get(14)?,
    ))
}

fn decode_step_row(raw: RawStepRow) -> Result<RepairStepRecord, AppError> {
    let (
        id,
        transaction_id,
        ordinal,
        operation_id,
        state,
        args_json,
        output_summary,
        started_at,
        completed_at,
        error_code,
        verification_passed,
        verification_details_json,
        backup_id,
        rollback_supported,
        rollback_handle_json,
    ) = raw;
    let ord = u32::try_from(ordinal).map_err(|_| {
        storage_error(
            ErrorCode::DatabaseUnavailable,
            "Stored step ordinal is out of range.",
            false,
        )
    })?;
    Ok(RepairStepRecord {
        id: RepairStepId(parse_uuid(&id)?),
        transaction_id: RepairTransactionId(parse_uuid(&transaction_id)?),
        ordinal: ord,
        operation_id,
        state: deserialize_enum(&state)?,
        arguments_redacted_json: parse_json(&args_json, "step arguments")?,
        output_summary,
        started_at: started_at.map(UnixMillis),
        completed_at: completed_at.map(UnixMillis),
        error_code,
        verification_passed: verification_passed.map(|v| v != 0),
        verification_details_json: parse_json(&verification_details_json, "verification details")?,
        backup_id: backup_id
            .as_deref()
            .map(parse_uuid)
            .transpose()?
            .map(BackupId),
        rollback_supported: rollback_supported != 0,
        rollback_handle_redacted_json: rollback_handle_json
            .as_deref()
            .map(|s| parse_json(s, "rollback handle"))
            .transpose()?,
    })
}

type RawAuditRow = (
    String,
    Option<String>,
    String,
    String,
    String,
    Option<String>,
    Option<String>,
    String,
    String,
    i64,
    Option<String>,
    Option<String>,
);

fn read_audit_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RawAuditRow> {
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
        row.get(11)?,
    ))
}

fn decode_audit_row(raw: RawAuditRow) -> Result<AuditEventRecord, AppError> {
    let (
        id,
        transaction_id,
        correlation_id,
        actor,
        event_type,
        operation_id,
        authorization_result,
        outcome,
        details_raw,
        created_at,
        previous_hash,
        event_hash,
    ) = raw;
    let Some(event_hash) = event_hash else {
        return Err(storage_error(
            ErrorCode::DatabaseUnavailable,
            "Audit event row is missing required hash-chain digest.",
            false,
        ));
    };
    Ok(AuditEventRecord {
        id: AuditEventId(parse_uuid(&id)?),
        transaction_id: transaction_id
            .as_deref()
            .map(parse_uuid)
            .transpose()?
            .map(RepairTransactionId),
        correlation_id,
        actor,
        event_type,
        operation_id,
        authorization_result,
        outcome,
        details_redacted_json: parse_json(&details_raw, "audit details")?,
        created_at: UnixMillis(created_at),
        previous_hash,
        event_hash,
    })
}

fn latest_pruned_audit_anchor(conn: &Connection) -> Result<Option<String>, AppError> {
    let anchor: Option<String> = conn
        .query_row(
            "SELECT pruned_audit_anchor_hash
             FROM retention_runs
             WHERE pruned_audit_anchor_hash IS NOT NULL
             ORDER BY rowid DESC
             LIMIT 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(map_db_error)?;
    Ok(anchor)
}

fn verify_audit_chain_on_conn(conn: &Connection) -> Result<bool, AppError> {
    let mut stmt = conn
        .prepare(
            "SELECT id, transaction_id, correlation_id, actor, event_type, operation_id,
                    authorization_result, outcome, details_redacted_json, created_at,
                    previous_hash, event_hash
             FROM audit_events ORDER BY rowid ASC",
        )
        .map_err(map_db_error)?;
    let rows = stmt.query_map([], read_audit_row).map_err(map_db_error)?;
    let mut expected_prev: Option<String> = latest_pruned_audit_anchor(conn)?;
    for row in rows {
        let (
            id,
            transaction_id,
            correlation_id,
            actor,
            event_type,
            operation_id,
            authorization_result,
            outcome,
            details_str,
            created_at,
            previous_hash,
            event_hash,
        ) = row.map_err(map_db_error)?;
        let Some(actual_hash) = event_hash else {
            return Ok(false);
        };
        if previous_hash != expected_prev {
            return Ok(false);
        }
        let recomputed = compute_audit_hash(
            previous_hash.as_deref(),
            &id,
            transaction_id.as_deref(),
            &correlation_id,
            &actor,
            &event_type,
            operation_id.as_deref(),
            authorization_result.as_deref(),
            &outcome,
            &details_str,
            created_at,
        );
        if actual_hash != recomputed {
            return Ok(false);
        }
        expected_prev = Some(actual_hash);
    }
    Ok(true)
}

#[allow(clippy::too_many_arguments)]
fn compute_audit_hash(
    previous_hash: Option<&str>,
    id: &str,
    transaction_id: Option<&str>,
    correlation_id: &str,
    actor: &str,
    event_type: &str,
    operation_id: Option<&str>,
    authorization_result: Option<&str>,
    outcome: &str,
    details_redacted_json: &str,
    created_at_ms: i64,
) -> String {
    let payload = serde_json::json!([
        previous_hash.unwrap_or(GENESIS_HASH),
        id,
        transaction_id,
        correlation_id,
        actor,
        event_type,
        operation_id,
        authorization_result,
        outcome,
        details_redacted_json,
        created_at_ms
    ]);
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    let digest = Sha256::digest(&bytes);
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

fn parse_json(raw: &str, label: &str) -> Result<Value, AppError> {
    serde_json::from_str(raw).map_err(|_| {
        storage_error(
            ErrorCode::DatabaseUnavailable,
            &format!("Stored {label} JSON is corrupted."),
            false,
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[tokio::test]
    async fn audit_chain_detects_tampering_and_backup_guard_allows_terminal_delete() {
        let storage = SqliteStorage::open_in_memory().expect("open memory db");
        let tx_id = RepairTransactionId::new();
        let now = UnixMillis(1_800_000_000_000);
        storage
            .upsert_transaction(&RepairTransactionRecord {
                id: tx_id,
                plan_id: RepairPlanId::new(),
                finding_id: None,
                playbook_id: "test.pb".to_owned(),
                playbook_version: "1.0.0".to_owned(),
                state: RepairTransactionState::Succeeded,
                risk_level: RepairRisk::Low,
                plan_json: json!({ "plan_digest": format!("sha256:{}", "a".repeat(64)) }),
                approval_actor: Some("user".to_owned()),
                created_at: now,
                updated_at: now,
                audit_correlation_id: "corr-test".to_owned(),
                failure_code: None,
            })
            .await
            .expect("upsert tx");

        // Reject sensitive authorization_method values.
        let bad_approval = RepairApprovalRecord {
            id: Uuid::new_v4(),
            transaction_id: tx_id,
            plan_digest: format!("sha256:{}", "a".repeat(64)),
            approved_step_ids: Vec::new(),
            authorization_method: "authorization_token".to_owned(),
            approved_at: now,
            expires_at: UnixMillis(now.0 + 1_000),
        };
        assert!(storage.save_approval(&bad_approval).await.is_err());

        // Backup bound to terminal transaction may be deleted.
        let backup_id = BackupId::new();
        storage
            .save_backup(&BackupRecord {
                id: backup_id,
                transaction_id: Some(tx_id),
                backup_type: "config".to_owned(),
                resource_reference_redacted: "config:hosts".to_owned(),
                storage_path: format!("{backup_id}.bak"),
                scope_json: json!({ "config_id": "hosts" }),
                checksum_sha256: "b".repeat(64),
                size_bytes: 12,
                integrity_status: "verified".to_owned(),
                restore_status: "available".to_owned(),
                created_at: now,
                verified_at: Some(now),
                expires_at: None,
            })
            .await
            .expect("save backup");
        assert!(
            storage
                .delete_backup_if_deletable(backup_id)
                .await
                .expect("delete terminal backup")
        );

        // Hash chain integrity across multiple events and tamper detection.
        for label in ["started", "finished"] {
            storage
                .append_audit_event(&NewAuditEvent {
                    id: AuditEventId::new(),
                    transaction_id: Some(tx_id),
                    correlation_id: "corr-test".to_owned(),
                    actor: "engine".to_owned(),
                    event_type: format!("tx.{label}"),
                    operation_id: None,
                    authorization_result: None,
                    outcome: label.to_owned(),
                    details_json: json!({ "step": label }),
                    created_at: now,
                })
                .await
                .expect("append audit");
        }
        assert!(storage.verify_audit_chain().expect("valid chain"));
        {
            let conn = storage.lock_conn().expect("lock conn");
            conn.execute(
                "UPDATE audit_events SET outcome = 'tampered' WHERE outcome = 'started'",
                [],
            )
            .expect("tamper row");
        }
        assert!(!storage.verify_audit_chain().expect("detect tamper"));
    }
}
