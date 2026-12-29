//! Repair transaction state machine, risk policy, and 17-step execution engine (TDD §8.3–§8.6).

use ld_agent_client::AgentClient;
use ld_agent_protocol::{
    AuthorizePlanRequest, CheckOperationRequest, CheckOperationResponse, ExecuteOperationRequest,
    ExecuteOperationResponse, RollbackOperationRequest,
};
use ld_backup::BackupStore;
use ld_domain::{
    AppError, AuditEventId, BackupId, ErrorCode, RepairPlan, RepairPlanId, RepairRisk,
    RepairStepId, RepairStepPreview, RepairStepState, RepairTransactionId, RepairTransactionState,
    UnixMillis,
};
use ld_operation_registry::{OperationContext, OperationRegistry, resolve_allowlisted_config_path};
use ld_playbooks::{
    BackupRequirement, PlatformTarget, Playbook, PlaybookStep, SignatureVerifier, TrustStore,
    validate_playbook,
};
use ld_storage::{
    BackupRecord, NewAuditEvent, RepairApprovalRecord, RepairRepository, RepairStepRecord,
    RepairTransactionRecord, RollbackRecord, is_terminal_state, redact_json_value, redact_summary,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use uuid::Uuid;

/// Exact typed confirmation phrase required for `High` risk repairs (TDD §8.6).
pub const REQUIRED_HIGH_RISK_PHRASE: &str = "CONFIRM HIGH RISK REPAIR";

/// All 9 mandatory repair fault-injection points defined in TDD §12.2.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum FaultPoint {
    /// Before running non-mutating preflight checks.
    BeforePreflight,
    /// After preflight succeeds, before requesting Polkit authorization.
    AfterPreflightBeforeAuthorization,
    /// After authorization succeeds, before creating backups.
    AfterAuthorizationBeforeBackup,
    /// During backup creation / verification.
    DuringBackup,
    /// Immediately before persisting/calling a mutation.
    ImmediatelyBeforeMutation,
    /// Immediately after mutation returns.
    ImmediatelyAfterMutation,
    /// During postcondition verification.
    DuringVerification,
    /// During rollback of prior reversible steps.
    DuringRollback,
    /// Simulating privileged agent crash/restart mid-flight.
    DuringAgentRestart,
}

/// Action returned by a [`FaultInjector`] at a [`FaultPoint`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FaultAction {
    /// Continue execution normally.
    Continue,
    /// Inject a safe typed failure at this lifecycle point.
    InjectError(ErrorCode),
    /// Simulate an abrupt crash/restart leaving in-flight durable state intact.
    SimulateCrash,
}

/// Deterministic fault-injection hook for testing repair durability (TDD §12.2).
pub trait FaultInjector: Send + Sync {
    /// Inspects the current lifecycle point and step index.
    fn check(&self, point: FaultPoint, step_index: usize) -> FaultAction;
}

/// Default no-op fault injector for normal operation.
#[derive(Debug, Default, Clone, Copy)]
pub struct NoopFaultInjector;

impl FaultInjector for NoopFaultInjector {
    fn check(&self, _point: FaultPoint, _step_index: usize) -> FaultAction {
        FaultAction::Continue
    }
}

/// Risk policy controlling authorization and safeguards (TDD §8.6, ADR-009).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct RiskPolicy {
    /// Whether `Critical` risk operations are enabled (default `false`).
    pub allow_critical_specialist_workflow: bool,
}

/// User approval inputs supplied before executing a validated repair plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RepairApprovalInput {
    /// Step IDs explicitly approved by the user.
    pub approved_step_ids: Vec<String>,
    /// Typed confirmation phrase required for `High` risk operations.
    pub typed_confirmation: Option<String>,
    /// Whether impact disclosure was presented and acknowledged (`Medium`/`High`).
    pub impact_disclosed: bool,
    /// Offline/manual recovery guidance required for `High` risk operations.
    pub recovery_guidance: Option<String>,
    /// True when invoked from an automated / "fix all" action (`Low` only).
    pub is_fix_all: bool,
    /// Redacted actor label recorded in metadata/audit logs.
    pub actor: String,
}

/// Safe user-facing summary returned after a repair transaction settles.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairOutcome {
    /// Transaction identifier.
    pub transaction_id: RepairTransactionId,
    /// Immutable SHA-256 plan digest.
    pub plan_digest: String,
    /// Final durable transaction state.
    pub state: RepairTransactionState,
    /// Honest user-facing outcome label (never claims verified unless verified).
    pub result_label: String,
    /// Whether affected diagnostics should be refreshed (TDD §8.4 step 17).
    pub refresh_diagnostics_recommended: bool,
    /// Optional recovery guidance when rollback fails or manual action is needed.
    pub recovery_guidance: Option<String>,
    /// Explicit limitations reminder.
    pub limitations: Vec<String>,
    /// Optional safe error code when failed.
    pub failure_code: Option<String>,
}

/// Snapshot of a single repair step's durable state emitted in a [`RepairProgressEvent`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairProgressStepSnapshot {
    /// Step identifier.
    pub step_id: RepairStepId,
    /// Zero-based execution order within the transaction.
    pub ordinal: u32,
    /// Registered operation identifier executed by this step.
    pub operation_id: String,
    /// Current durable step state.
    pub state: RepairStepState,
    /// Redacted summary of step output, if available.
    pub output_summary: Option<String>,
    /// Postcondition verification result, if verification has run.
    pub verification_passed: Option<bool>,
    /// Whether this step declares a rollback operation.
    pub rollback_supported: bool,
    /// Identifier of the verified pre-mutation backup, if created.
    pub backup_id: Option<BackupId>,
}

/// Durable progress snapshot pushed immediately after transaction or step persistence.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RepairProgressEvent {
    /// Transaction identifier.
    pub transaction_id: RepairTransactionId,
    /// Associated repair plan identifier.
    pub plan_id: RepairPlanId,
    /// Playbook identifier.
    pub playbook_id: String,
    /// Playbook version string.
    pub playbook_version: String,
    /// Effective risk classification for the transaction.
    pub risk_level: RepairRisk,
    /// Current durable transaction state.
    pub state: RepairTransactionState,
    /// Transaction creation timestamp.
    pub created_at: UnixMillis,
    /// Timestamp of the latest durable update.
    pub updated_at: UnixMillis,
    /// Correlation identifier linking audit events.
    pub audit_correlation_id: String,
    /// Ordered snapshots of all steps in the transaction.
    pub steps: Vec<RepairProgressStepSnapshot>,
    /// Whether cooperative cancellation is currently possible at the next safe boundary.
    pub can_cancel: bool,
}

/// Non-blocking callback invoked after each durable transaction or step write.
pub type RepairProgressSink = Arc<dyn Fn(RepairProgressEvent) + Send + Sync>;

/// Validates canonical `ADR-009` transaction state transitions.
///
/// Terminal states are strictly immutable (only appended audit/recovery events are allowed).
pub fn can_transition(from: RepairTransactionState, to: RepairTransactionState) -> bool {
    if is_terminal_state(from) {
        return false;
    }
    matches!(
        (from, to),
        (
            RepairTransactionState::Planned,
            RepairTransactionState::Preflight
                | RepairTransactionState::Cancelled
                | RepairTransactionState::Failed
        ) | (
            RepairTransactionState::Preflight,
            RepairTransactionState::AwaitingApproval
                | RepairTransactionState::Failed
                | RepairTransactionState::Cancelled
        ) | (
            RepairTransactionState::AwaitingApproval,
            RepairTransactionState::Approved
                | RepairTransactionState::Cancelled
                | RepairTransactionState::Failed
        ) | (
            RepairTransactionState::Approved,
            RepairTransactionState::Executing
                | RepairTransactionState::Cancelled
                | RepairTransactionState::Failed
                | RepairTransactionState::NeedsRecovery
        ) | (
            RepairTransactionState::Executing,
            RepairTransactionState::Verifying
                | RepairTransactionState::RollingBack
                | RepairTransactionState::Failed
                | RepairTransactionState::Cancelled
                | RepairTransactionState::NeedsRecovery
                | RepairTransactionState::PartiallySucceeded
                | RepairTransactionState::NeedsManualIntervention
        ) | (
            RepairTransactionState::Verifying,
            RepairTransactionState::Executing
                | RepairTransactionState::Succeeded
                | RepairTransactionState::PartiallySucceeded
                | RepairTransactionState::RollingBack
                | RepairTransactionState::Failed
                | RepairTransactionState::Cancelled
                | RepairTransactionState::NeedsRecovery
                | RepairTransactionState::NeedsManualIntervention
        ) | (
            RepairTransactionState::RollingBack,
            RepairTransactionState::RolledBack
                | RepairTransactionState::RollbackFailed
                | RepairTransactionState::NeedsRecovery
                | RepairTransactionState::NeedsManualIntervention
        ) | (
            RepairTransactionState::NeedsRecovery,
            RepairTransactionState::NeedsManualIntervention
                | RepairTransactionState::Cancelled
                | RepairTransactionState::Failed
        )
    )
}

struct ReversibleHandle {
    step_record: RepairStepRecord,
    rollback_op_id: String,
    rollback_handle: Value,
}

#[derive(Clone, Copy)]
struct ProgressContext<'a> {
    sink: Option<&'a RepairProgressSink>,
    has_cancel_flag: bool,
}

/// Orchestrator implementing the 17-step TDD §8.4 repair execution algorithm.
pub struct RepairEngine {
    registry: Arc<OperationRegistry>,
    backup_store: Option<Arc<BackupStore>>,
    repository: Arc<dyn RepairRepository>,
    agent: Arc<dyn AgentClient>,
    verifier: Arc<dyn SignatureVerifier>,
    trust_store: TrustStore,
    fault_injector: Arc<dyn FaultInjector>,
    risk_policy: RiskPolicy,
    config_root: Option<PathBuf>,
    local_user_session: bool,
}

impl RepairEngine {
    /// Creates a new repair engine wired to explicit trust, backup, storage, and agent dependencies.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: Arc<OperationRegistry>,
        backup_store: Arc<BackupStore>,
        repository: Arc<dyn RepairRepository>,
        agent: Arc<dyn AgentClient>,
        verifier: Arc<dyn SignatureVerifier>,
        trust_store: TrustStore,
        fault_injector: Arc<dyn FaultInjector>,
        risk_policy: RiskPolicy,
    ) -> Self {
        Self {
            registry,
            backup_store: Some(backup_store),
            repository,
            agent,
            verifier,
            trust_store,
            fault_injector,
            risk_policy,
            config_root: None,
            local_user_session: false,
        }
    }

    /// Creates a remote-agent repair engine with no local `BackupStore`.
    ///
    /// Steps declaring `backup: required` are delegated to `file.backup_config` over `AgentClient`,
    /// and the returned backup metadata is persisted in `SQLite` `backup_records`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_remote(
        registry: Arc<OperationRegistry>,
        repository: Arc<dyn RepairRepository>,
        agent: Arc<dyn AgentClient>,
        verifier: Arc<dyn SignatureVerifier>,
        trust_store: TrustStore,
        fault_injector: Arc<dyn FaultInjector>,
        risk_policy: RiskPolicy,
    ) -> Self {
        Self {
            registry,
            backup_store: None,
            repository,
            agent,
            verifier,
            trust_store,
            fault_injector,
            risk_policy,
            config_root: None,
            local_user_session: false,
        }
    }

    /// Creates a repair engine configured to execute `systemd.user_service.*` locally without
    /// contacting the privileged root agent.
    #[allow(clippy::too_many_arguments)]
    pub fn new_local_user_session(
        registry: Arc<OperationRegistry>,
        repository: Arc<dyn RepairRepository>,
        agent: Arc<dyn AgentClient>,
        verifier: Arc<dyn SignatureVerifier>,
        trust_store: TrustStore,
        fault_injector: Arc<dyn FaultInjector>,
        risk_policy: RiskPolicy,
    ) -> Self {
        Self {
            registry,
            backup_store: None,
            repository,
            agent,
            verifier,
            trust_store,
            fault_injector,
            risk_policy,
            config_root: None,
            local_user_session: true,
        }
    }

    /// Overrides the optional local [`BackupStore`].
    ///
    /// Passing `None` switches `backup: required` steps to remote `file.backup_config` delegation.
    #[must_use]
    pub fn with_optional_backup_store(mut self, backup_store: Option<Arc<BackupStore>>) -> Self {
        self.backup_store = backup_store;
        self
    }

    /// Enables or disables local unprivileged execution of `systemd.user_service.*` operations.
    #[must_use]
    pub fn with_local_user_session(mut self, enabled: bool) -> Self {
        self.local_user_session = enabled;
        self
    }

    /// Configures the root directory used when capturing allowlisted config backups.
    #[must_use]
    pub fn with_config_root(mut self, config_root: PathBuf) -> Self {
        self.config_root = Some(config_root);
        self
    }

    /// Builds an immutable user-facing plan preview without mutating host state (TDD §8.4 step 4).
    ///
    /// # Errors
    ///
    /// Returns `PlaybookInvalid`, `PlaybookDeprecated`, `UnsafeOperation`, or `PlatformUnsupported`.
    pub fn build_plan_preview(
        &self,
        playbook: &Playbook,
        platform: &PlatformTarget,
        now: UnixMillis,
    ) -> Result<(RepairPlan, String), AppError> {
        let allowed = self.registry.ids();
        let validated = validate_playbook(
            playbook,
            platform,
            &allowed,
            self.verifier.as_ref(),
            &self.trust_store,
            now,
        )?;
        let effective_risk = self.effective_risk(&validated.playbook)?;
        let mut steps = Vec::with_capacity(validated.playbook.operations.len());
        for step in &validated.playbook.operations {
            let op_risk = self.registry.get(&step.operation_id)?.metadata().risk;
            steps.push(RepairStepPreview {
                id: RepairStepId::new(),
                title: step.id.clone(),
                description: format!("Execute registered operation {}", step.operation_id),
                operation_id: step.operation_id.clone(),
                risk: validated.playbook.risk.max(op_risk),
                reversible: step.rollback.is_some(),
            });
        }
        Ok((
            RepairPlan {
                id: RepairPlanId::new(),
                playbook_id: validated.playbook.id,
                playbook_version: validated.playbook.version,
                finding_ids: Vec::new(),
                title: validated.playbook.title,
                description: validated.playbook.description,
                risk: effective_risk,
                steps,
                requires_reboot: validated.playbook.requires_reboot,
                estimated_duration_seconds: None,
            },
            validated.plan_digest,
        ))
    }

    /// Executes a signed declarative playbook following all 17 steps of TDD §8.4.
    ///
    /// # Errors
    ///
    /// Returns safe, token-redacted [`AppError`] on validation/policy rejection or simulated crash.
    pub async fn execute_playbook(
        &self,
        playbook: &Playbook,
        platform: &PlatformTarget,
        approval: &RepairApprovalInput,
        now: UnixMillis,
    ) -> Result<RepairOutcome, AppError> {
        self.execute_playbook_inner(playbook, platform, approval, now, None, None, None)
            .await
    }

    /// Retries a prior terminal transaction by creating a brand-new linked transaction record.
    ///
    /// Never mutates the prior transaction's terminal state (TDD §8.3).
    ///
    /// # Errors
    ///
    /// Returns `Conflict` if the prior transaction is not yet terminal, or execution errors.
    pub async fn retry_transaction(
        &self,
        prior_tx_id: RepairTransactionId,
        playbook: &Playbook,
        platform: &PlatformTarget,
        approval: &RepairApprovalInput,
        now: UnixMillis,
    ) -> Result<RepairOutcome, AppError> {
        let prior = self
            .repository
            .get_transaction(prior_tx_id)
            .await?
            .ok_or_else(|| {
                repair_error(ErrorCode::NotFound, "Prior transaction not found.", "retry")
            })?;
        if !is_terminal_state(prior.state) {
            return Err(repair_error(
                ErrorCode::Conflict,
                "Cannot retry a non-terminal transaction; reconcile recovery state first.",
                &prior.audit_correlation_id,
            ));
        }
        self.execute_playbook_inner(
            playbook,
            platform,
            approval,
            now,
            Some(prior_tx_id),
            None,
            None,
        )
        .await
    }

    /// Variant accepting a cooperative cancellation flag checked only at safe step boundaries.
    ///
    /// # Errors
    ///
    /// Returns safe, token-redacted [`AppError`] on validation/policy rejection or simulated crash.
    pub async fn execute_playbook_with_cancel(
        &self,
        playbook: &Playbook,
        platform: &PlatformTarget,
        approval: &RepairApprovalInput,
        now: UnixMillis,
        cancel_flag: &AtomicBool,
    ) -> Result<RepairOutcome, AppError> {
        self.execute_playbook_inner(
            playbook,
            platform,
            approval,
            now,
            None,
            Some(cancel_flag),
            None,
        )
        .await
    }

    /// Variant accepting an optional cooperative cancellation flag and non-blocking progress sink.
    ///
    /// The sink is invoked immediately after each durable transaction or step persistence write.
    ///
    /// # Errors
    ///
    /// Returns safe, token-redacted [`AppError`] on validation/policy rejection or simulated crash.
    pub async fn execute_playbook_with_progress(
        &self,
        playbook: &Playbook,
        platform: &PlatformTarget,
        approval: &RepairApprovalInput,
        now: UnixMillis,
        cancel_flag: Option<&AtomicBool>,
        progress_sink: Option<RepairProgressSink>,
    ) -> Result<RepairOutcome, AppError> {
        self.execute_playbook_inner(
            playbook,
            platform,
            approval,
            now,
            None,
            cancel_flag,
            progress_sink.as_ref(),
        )
        .await
    }

    /// Marks any in-flight (`Executing`, `Verifying`, `RollingBack`) transaction as `NeedsRecovery`.
    ///
    /// Never automatically replays any mutation (TDD §8.5, §12.2).
    ///
    /// # Errors
    ///
    /// Returns repository errors if loading or updating state fails.
    pub async fn recover_in_flight_transactions(
        &self,
        now: UnixMillis,
    ) -> Result<Vec<RepairTransactionId>, AppError> {
        let mut recovered = Vec::new();
        for state in [
            RepairTransactionState::Executing,
            RepairTransactionState::Verifying,
            RepairTransactionState::RollingBack,
        ] {
            let txs = self.repository.list_transactions_in_state(state).await?;
            for mut tx in txs {
                if !can_transition(tx.state, RepairTransactionState::NeedsRecovery) {
                    continue;
                }
                tx.state = RepairTransactionState::NeedsRecovery;
                tx.updated_at = now;
                self.repository.upsert_transaction(&tx).await?;
                self.append_audit(
                    Some(tx.id),
                    &tx.audit_correlation_id,
                    "system",
                    "transaction.needs_recovery",
                    None,
                    None,
                    "needs_recovery",
                    json!({ "reason": "interrupted_in_flight" }),
                    now,
                    None,
                )
                .await?;
                recovered.push(tx.id);
            }
        }
        Ok(recovered)
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn execute_playbook_inner(
        &self,
        playbook: &Playbook,
        platform: &PlatformTarget,
        approval: &RepairApprovalInput,
        now: UnixMillis,
        retry_of: Option<RepairTransactionId>,
        cancel_flag: Option<&AtomicBool>,
        progress_sink: Option<&RepairProgressSink>,
    ) -> Result<RepairOutcome, AppError> {
        let progress = ProgressContext {
            sink: progress_sink,
            has_cancel_flag: cancel_flag.is_some(),
        };
        // Steps 1–3: Validate signature, trust store, schema, platform, allowlist, and plan digest.
        let allowed_ids = self.registry.ids();
        let validated = validate_playbook(
            playbook,
            platform,
            &allowed_ids,
            self.verifier.as_ref(),
            &self.trust_store,
            now,
        )?;
        for step in &validated.playbook.operations {
            self.registry
                .validate_operation_call(&step.operation_id, &step.arguments)?;
            if let Some(verify) = &step.verify {
                self.registry
                    .validate_operation_call(&verify.operation_id, &verify.arguments)?;
            }
            if let Some(rollback) = &step.rollback {
                self.registry
                    .validate_operation_call(&rollback.operation_id, &rollback.arguments)?;
                if rollback.operation_id != step.operation_id
                    && (!self.is_local_user_session_op(&step.operation_id)
                        || !self.is_local_user_session_op(&rollback.operation_id))
                {
                    return Err(repair_error(
                        ErrorCode::PlaybookInvalid,
                        "Asymmetric agent rollback operations require separate rollback capability authorization.",
                        "ld-repair",
                    ));
                }
            }
        }

        let effective_risk = self.effective_risk(&validated.playbook)?;
        enforce_risk_policy(
            effective_risk,
            &validated.playbook,
            approval,
            self.risk_policy,
        )?;

        // Check all declared steps are explicitly approved for non-informational plans.
        if effective_risk != RepairRisk::Informational {
            for step in &validated.playbook.operations {
                if !approval.approved_step_ids.contains(&step.id) {
                    return Err(repair_error(
                        ErrorCode::AuthorizationRequired,
                        "All steps must be explicitly approved before execution.",
                        "ld-repair",
                    ));
                }
            }
        }

        let tx_id = RepairTransactionId::new();
        let corr_id = format!("repair-{tx_id}");
        let mut tx = RepairTransactionRecord {
            id: tx_id,
            plan_id: RepairPlanId::new(),
            finding_id: None,
            playbook_id: validated.playbook.id.clone(),
            playbook_version: validated.playbook.version.clone(),
            state: RepairTransactionState::Planned,
            risk_level: effective_risk,
            plan_json: json!({
                "plan_digest": validated.plan_digest,
                "step_ids": validated.step_ids,
                "retry_of": retry_of,
            }),
            approval_actor: Some(redact_summary(&approval.actor)),
            created_at: now,
            updated_at: now,
            audit_correlation_id: corr_id.clone(),
            failure_code: None,
        };
        self.repository.upsert_transaction(&tx).await?;

        let mut step_records: Vec<RepairStepRecord> = validated
            .playbook
            .operations
            .iter()
            .enumerate()
            .map(|(idx, step)| RepairStepRecord {
                id: RepairStepId::new(),
                transaction_id: tx_id,
                ordinal: u32::try_from(idx).unwrap_or(u32::MAX),
                operation_id: step.operation_id.clone(),
                state: RepairStepState::Pending,
                arguments_redacted_json: redact_json_value(&step.arguments),
                output_summary: None,
                started_at: None,
                completed_at: None,
                error_code: None,
                verification_passed: None,
                verification_details_json: json!({}),
                backup_id: None,
                rollback_supported: step.rollback.is_some(),
                rollback_handle_redacted_json: None,
            })
            .collect();
        for rec in &step_records {
            self.repository.upsert_step(rec).await?;
        }
        emit_progress(progress, &tx, &step_records);

        // Fault point 1: BeforePreflight
        if let Some(outcome) = self
            .handle_pre_mutation_fault(
                FaultPoint::BeforePreflight,
                0,
                &mut tx,
                &mut step_records,
                &validated.plan_digest,
                &[],
                false,
                None,
                None,
                now,
                progress,
            )
            .await?
        {
            return Ok(outcome);
        }

        // Step 5: Non-mutating preflight for every step (and delegated remote backup ops).
        self.transition_tx(
            &mut tx,
            RepairTransactionState::Preflight,
            now,
            &step_records,
            progress,
        )
        .await?;
        for (idx, step) in validated.playbook.operations.iter().enumerate() {
            step_records[idx].state = RepairStepState::Checking;
            self.persist_step(&tx, &step_records, idx, progress).await?;
            let pre = if let BackupRequirement::Required { config_id } = &step.backup
                && self.backup_store.is_none()
            {
                if let Err(err) = resolve_allowlisted_config_path(config_id) {
                    Err(err)
                } else {
                    match self
                        .agent
                        .check_operation(CheckOperationRequest {
                            operation_id: "file.backup_config".to_owned(),
                            arguments: json!({ "config_id": config_id }),
                        })
                        .await
                    {
                        Ok(resp) if !resp.allowed => Ok(resp),
                        Ok(_) => {
                            self.preflight_step(
                                tx.id,
                                step_records[idx].id,
                                &tx.audit_correlation_id,
                                step,
                                now,
                            )
                            .await
                        }
                        Err(err) => Err(err),
                    }
                }
            } else {
                self.preflight_step(
                    tx.id,
                    step_records[idx].id,
                    &tx.audit_correlation_id,
                    step,
                    now,
                )
                .await
            };
            match pre {
                Ok(resp) if resp.allowed => {
                    step_records[idx].state = RepairStepState::Ready;
                    self.persist_step(&tx, &step_records, idx, progress).await?;
                }
                Ok(resp) => {
                    step_records[idx].state = RepairStepState::Failed;
                    step_records[idx].error_code = Some("PRECONDITION_FAILED".to_owned());
                    step_records[idx].output_summary =
                        Some(redact_summary(&resp.reasons.join("; ")));
                    self.persist_step(&tx, &step_records, idx, progress).await?;
                    return self
                        .finalize_failed(
                            &mut tx,
                            &validated.plan_digest,
                            "PRECONDITION_FAILED",
                            "Repair failed before changes were applied",
                            false,
                            None,
                            now,
                            &step_records,
                            progress,
                        )
                        .await;
                }
                Err(err) => {
                    let code_str = error_code_label(err.code);
                    step_records[idx].state = RepairStepState::Failed;
                    step_records[idx].error_code = Some(code_str.clone());
                    self.persist_step(&tx, &step_records, idx, progress).await?;
                    return self
                        .finalize_failed(
                            &mut tx,
                            &validated.plan_digest,
                            &code_str,
                            "Repair failed before changes were applied",
                            false,
                            None,
                            now,
                            &step_records,
                            progress,
                        )
                        .await;
                }
            }
        }

        // Step 6: Persist AwaitingApproval.
        self.transition_tx(
            &mut tx,
            RepairTransactionState::AwaitingApproval,
            now,
            &step_records,
            progress,
        )
        .await?;

        // Fault point 2: AfterPreflightBeforeAuthorization
        if let Some(outcome) = self
            .handle_pre_mutation_fault(
                FaultPoint::AfterPreflightBeforeAuthorization,
                0,
                &mut tx,
                &mut step_records,
                &validated.plan_digest,
                &[],
                false,
                None,
                None,
                now,
                progress,
            )
            .await?
        {
            return Ok(outcome);
        }

        // Steps 7–8: Obtain in-memory capability token (never persisted!) whenever any step
        // contacts the privileged agent — even when `effective_risk == Informational`.
        let mut active_token = String::new();
        let mut token_expires_ms = i64::MAX;
        let agent_op_ids = self.collect_agent_operation_ids(&validated.playbook);
        let has_agent_ops = !agent_op_ids.is_empty();
        let auth_method = if has_agent_ops {
            let auth = match self
                .agent
                .authorize_plan(AuthorizePlanRequest {
                    plan_digest: validated.plan_digest.clone(),
                    operation_ids: agent_op_ids,
                })
                .await
            {
                Ok(resp) => resp,
                Err(err) => {
                    let code_str = error_code_label(err.code);
                    return self
                        .finalize_failed(
                            &mut tx,
                            &validated.plan_digest,
                            &code_str,
                            "Repair failed before changes were applied",
                            false,
                            None,
                            now,
                            &step_records,
                            progress,
                        )
                        .await;
                }
            };
            active_token = auth.authorization_token;
            token_expires_ms = auth.expires_at_ms;
            "polkit"
        } else {
            "none_informational"
        };

        self.repository
            .save_approval(&RepairApprovalRecord {
                id: Uuid::new_v4(),
                transaction_id: tx_id,
                plan_digest: validated.plan_digest.clone(),
                approved_step_ids: step_records.iter().map(|s| s.id).collect(),
                authorization_method: auth_method.to_owned(),
                approved_at: now,
                expires_at: UnixMillis(token_expires_ms.min(now.0.saturating_add(300_000))),
            })
            .await?;
        self.transition_tx(
            &mut tx,
            RepairTransactionState::Approved,
            now,
            &step_records,
            progress,
        )
        .await?;

        let result = self
            .run_steps(
                &validated.playbook,
                &validated.plan_digest,
                effective_risk,
                has_agent_ops,
                &mut tx,
                &mut step_records,
                &active_token,
                token_expires_ms,
                approval.recovery_guidance.as_deref(),
                cancel_flag,
                now,
                progress,
            )
            .await;

        // Scrub in-memory token before returning regardless of outcome.
        let token_copy = std::mem::take(&mut active_token);
        result.map_err(|err| scrub_error(err, &token_copy))
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn run_steps(
        &self,
        playbook: &Playbook,
        plan_digest: &str,
        effective_risk: RepairRisk,
        has_agent_ops: bool,
        tx: &mut RepairTransactionRecord,
        step_records: &mut [RepairStepRecord],
        active_token: &str,
        token_expires_ms: i64,
        recovery_guidance: Option<&str>,
        cancel_flag: Option<&AtomicBool>,
        now: UnixMillis,
        progress: ProgressContext<'_>,
    ) -> Result<RepairOutcome, AppError> {
        let mut reversible_stack: Vec<ReversibleHandle> = Vec::new();
        let mut mutated_any = false;
        let mut all_verified = true;

        for (idx, step) in playbook.operations.iter().enumerate() {
            if cancel_flag.is_some_and(|flag| flag.load(Ordering::SeqCst)) {
                mark_remaining_skipped(self.repository.as_ref(), tx, step_records, idx, progress)
                    .await?;
                self.transition_tx(
                    tx,
                    RepairTransactionState::Cancelled,
                    now,
                    step_records,
                    progress,
                )
                .await?;
                self.append_audit(
                    Some(tx.id),
                    &tx.audit_correlation_id,
                    "user",
                    "transaction.cancelled",
                    None,
                    None,
                    "cancelled",
                    json!({ "safe_boundary_step": idx }),
                    now,
                    Some(active_token),
                )
                .await?;
                return Ok(RepairOutcome {
                    transaction_id: tx.id,
                    plan_digest: plan_digest.to_owned(),
                    state: RepairTransactionState::Cancelled,
                    result_label: "Cancelled at safe step boundary".to_owned(),
                    refresh_diagnostics_recommended: mutated_any,
                    recovery_guidance: None,
                    limitations: default_limitations(),
                    failure_code: None,
                });
            }

            // Step 9: Re-check authorization expiry and preconditions before each side effect.
            if has_agent_ops && now.0 >= token_expires_ms {
                mark_remaining_skipped(self.repository.as_ref(), tx, step_records, idx, progress)
                    .await?;
                return self
                    .settle_failure(
                        tx,
                        step_records,
                        plan_digest,
                        &reversible_stack,
                        active_token,
                        "AUTHORIZATION_EXPIRED",
                        if mutated_any {
                            "Repair attempted, not verified"
                        } else {
                            "Repair failed before changes were applied"
                        },
                        mutated_any,
                        recovery_guidance,
                        now,
                        progress,
                    )
                    .await;
            }

            if let Some(outcome) = self
                .handle_pre_mutation_fault(
                    FaultPoint::AfterAuthorizationBeforeBackup,
                    idx,
                    tx,
                    step_records,
                    plan_digest,
                    &reversible_stack,
                    mutated_any,
                    Some(active_token),
                    recovery_guidance,
                    now,
                    progress,
                )
                .await?
            {
                return Ok(outcome);
            }

            // Step 10: Create and verify required backup before mutation.
            if let BackupRequirement::Required { config_id } = &step.backup {
                if let Some(outcome) = self
                    .handle_pre_mutation_fault(
                        FaultPoint::DuringBackup,
                        idx,
                        tx,
                        step_records,
                        plan_digest,
                        &reversible_stack,
                        mutated_any,
                        Some(active_token),
                        recovery_guidance,
                        now,
                        progress,
                    )
                    .await?
                {
                    return Ok(outcome);
                }
                match self
                    .create_and_record_backup(
                        tx.id,
                        step_records[idx].id,
                        config_id,
                        plan_digest,
                        active_token,
                        now,
                    )
                    .await
                {
                    Ok(backup_id) => {
                        step_records[idx].backup_id = Some(backup_id);
                        self.persist_step(tx, step_records, idx, progress).await?;
                    }
                    Err(err) => {
                        let code_str = error_code_label(err.code);
                        step_records[idx].state = RepairStepState::Failed;
                        step_records[idx].error_code = Some(code_str.clone());
                        step_records[idx].completed_at = Some(now);
                        self.persist_step(tx, step_records, idx, progress).await?;
                        mark_remaining_skipped(
                            self.repository.as_ref(),
                            tx,
                            step_records,
                            idx + 1,
                            progress,
                        )
                        .await?;
                        return self
                            .settle_failure(
                                tx,
                                step_records,
                                plan_digest,
                                &reversible_stack,
                                active_token,
                                &code_str,
                                if mutated_any {
                                    "Repair attempted, not verified"
                                } else {
                                    "Repair failed before changes were applied"
                                },
                                mutated_any,
                                recovery_guidance,
                                now,
                                progress,
                            )
                            .await;
                    }
                }
            }

            // Fault point 5: ImmediatelyBeforeMutation
            if let Some(outcome) = self
                .handle_pre_mutation_fault(
                    FaultPoint::ImmediatelyBeforeMutation,
                    idx,
                    tx,
                    step_records,
                    plan_digest,
                    &reversible_stack,
                    mutated_any,
                    Some(active_token),
                    recovery_guidance,
                    now,
                    progress,
                )
                .await?
            {
                return Ok(outcome);
            }

            // Step 11: Persist Executing BEFORE calling the mutating operation.
            if tx.state != RepairTransactionState::Executing {
                self.transition_tx(
                    tx,
                    RepairTransactionState::Executing,
                    now,
                    step_records,
                    progress,
                )
                .await?;
            }
            step_records[idx].state = RepairStepState::Executing;
            step_records[idx].started_at = Some(now);
            self.persist_step(tx, step_records, idx, progress).await?;

            // Step 12: Execute one registered operation (locally for user-session mode or via agent).
            let exec_res = if self.is_local_user_session_op(&step.operation_id) {
                let ctx = self.local_op_context(
                    tx.id,
                    step_records[idx].id,
                    &tx.audit_correlation_id,
                    now,
                );
                match self.registry.get(&step.operation_id) {
                    Ok(op) => op.execute(&step.arguments, &ctx).await.map(|res| {
                        ExecuteOperationResponse {
                            summary: res.summary,
                            changed_resources: res.changed_resources,
                            rollback_handle: res.rollback_handle,
                        }
                    }),
                    Err(err) => Err(err),
                }
            } else {
                self.agent
                    .execute_operation(ExecuteOperationRequest {
                        authorization_token: active_token.to_owned(),
                        plan_digest: plan_digest.to_owned(),
                        operation_id: step.operation_id.clone(),
                        arguments: step.arguments.clone(),
                        transaction_id: tx.id.to_string(),
                        step_id: step_records[idx].id.to_string(),
                    })
                    .await
            };

            if step.operation_id != "systemd.user_service.inspect"
                && step.operation_id != "file.backup_config"
            {
                mutated_any = true;
            }

            // Fault point 9: DuringAgentRestart (simulates crash leaving durable state Executing!)
            match self
                .fault_injector
                .check(FaultPoint::DuringAgentRestart, idx)
            {
                FaultAction::Continue => {}
                FaultAction::SimulateCrash | FaultAction::InjectError(_) => {
                    return Err(repair_error(
                        ErrorCode::AgentUnavailable,
                        "Privileged agent restarted during execution; run recovery before retrying.",
                        &tx.audit_correlation_id,
                    ));
                }
            }

            // Fault point 6: ImmediatelyAfterMutation
            let after_mut_fault = self
                .fault_injector
                .check(FaultPoint::ImmediatelyAfterMutation, idx);
            if matches!(after_mut_fault, FaultAction::SimulateCrash) {
                return Err(repair_error(
                    ErrorCode::AgentUnavailable,
                    "Process interrupted immediately after mutation; recovery required.",
                    &tx.audit_correlation_id,
                ));
            }

            let resp = match exec_res {
                Ok(resp) => resp,
                Err(err) => {
                    let code_str = error_code_label(err.code);
                    step_records[idx].state = RepairStepState::Failed;
                    step_records[idx].error_code = Some(code_str.clone());
                    step_records[idx].completed_at = Some(now);
                    self.persist_step(tx, step_records, idx, progress).await?;
                    mark_remaining_skipped(
                        self.repository.as_ref(),
                        tx,
                        step_records,
                        idx + 1,
                        progress,
                    )
                    .await?;
                    return self
                        .settle_failure(
                            tx,
                            step_records,
                            plan_digest,
                            &reversible_stack,
                            active_token,
                            &code_str,
                            if mutated_any {
                                "Repair attempted, not verified"
                            } else {
                                "Repair failed before changes were applied"
                            },
                            mutated_any,
                            recovery_guidance,
                            now,
                            progress,
                        )
                        .await;
                }
            };

            // Step 13: Scrub and persist redacted outcome and rollback handle.
            let clean_summary = scrub_text(&resp.summary, Some(active_token));
            let clean_handle = resp
                .rollback_handle
                .as_ref()
                .map(|val| scrub_json(val, Some(active_token)));
            step_records[idx].output_summary = Some(clean_summary);
            step_records[idx]
                .rollback_handle_redacted_json
                .clone_from(&clean_handle);
            self.persist_step(tx, step_records, idx, progress).await?;

            if let (Some(rb), Some(handle)) = (&step.rollback, clean_handle) {
                reversible_stack.push(ReversibleHandle {
                    step_record: step_records[idx].clone(),
                    rollback_op_id: rb.operation_id.clone(),
                    rollback_handle: handle,
                });
            }

            if let FaultAction::InjectError(code) = after_mut_fault {
                let code_str = error_code_label(code);
                step_records[idx].state = RepairStepState::Failed;
                step_records[idx].error_code = Some(code_str.clone());
                step_records[idx].completed_at = Some(now);
                self.persist_step(tx, step_records, idx, progress).await?;
                mark_remaining_skipped(
                    self.repository.as_ref(),
                    tx,
                    step_records,
                    idx + 1,
                    progress,
                )
                .await?;
                return self
                    .settle_failure(
                        tx,
                        step_records,
                        plan_digest,
                        &reversible_stack,
                        active_token,
                        &code_str,
                        "Repair attempted, not verified",
                        true,
                        recovery_guidance,
                        now,
                        progress,
                    )
                    .await;
            }

            // Step 14: Postcondition verification.
            self.transition_tx(
                tx,
                RepairTransactionState::Verifying,
                now,
                step_records,
                progress,
            )
            .await?;
            step_records[idx].state = RepairStepState::Verifying;
            self.persist_step(tx, step_records, idx, progress).await?;

            let verify_op_id = step
                .verify
                .as_ref()
                .map_or(step.operation_id.as_str(), |v| v.operation_id.as_str());
            let verify_supported = self
                .registry
                .get(verify_op_id)?
                .metadata()
                .supports_verification;

            let verify_outcome = match self
                .fault_injector
                .check(FaultPoint::DuringVerification, idx)
            {
                FaultAction::Continue if !verify_supported => None,
                FaultAction::Continue => match self
                    .run_verification(
                        tx.id,
                        step_records[idx].id,
                        &tx.audit_correlation_id,
                        step,
                        now,
                    )
                    .await
                {
                    Ok(ok) => Some(ok),
                    Err(err) if err.code == ErrorCode::CapabilityUnavailable => None,
                    Err(_) => Some(false),
                },
                FaultAction::InjectError(_) => Some(false),
                FaultAction::SimulateCrash => {
                    return Err(repair_error(
                        ErrorCode::AgentUnavailable,
                        "Interrupted during verification; recovery required.",
                        &tx.audit_correlation_id,
                    ));
                }
            };

            // Step 15: Mark succeeded (or unverified) or trigger rollback.
            step_records[idx].verification_passed = verify_outcome;
            step_records[idx].completed_at = Some(now);
            match verify_outcome {
                Some(true) => {
                    step_records[idx].verification_details_json = json!({ "status": "verified" });
                    step_records[idx].state = RepairStepState::Succeeded;
                    self.persist_step(tx, step_records, idx, progress).await?;
                }
                None => {
                    all_verified = false;
                    step_records[idx].verification_details_json = json!({
                        "status": "unverified",
                        "reason": "postcondition_check_unsupported"
                    });
                    step_records[idx].state = RepairStepState::Succeeded;
                    self.persist_step(tx, step_records, idx, progress).await?;
                }
                Some(false) => {
                    step_records[idx].verification_details_json = json!({ "status": "failed" });
                    step_records[idx].state = RepairStepState::Failed;
                    step_records[idx].error_code = Some("VERIFICATION_FAILED".to_owned());
                    self.persist_step(tx, step_records, idx, progress).await?;
                    mark_remaining_skipped(
                        self.repository.as_ref(),
                        tx,
                        step_records,
                        idx + 1,
                        progress,
                    )
                    .await?;
                    return self
                        .settle_failure(
                            tx,
                            step_records,
                            plan_digest,
                            &reversible_stack,
                            active_token,
                            "VERIFICATION_FAILED",
                            "Repair attempted, not verified",
                            mutated_any,
                            recovery_guidance,
                            now,
                            progress,
                        )
                        .await;
                }
            }
        }

        // Steps 16–17: Persist terminal state, audit event, and honest label.
        let (final_state, event_type, outcome_label, label) = if all_verified {
            (
                RepairTransactionState::Succeeded,
                "transaction.succeeded",
                "succeeded",
                if effective_risk == RepairRisk::Informational {
                    "Inspection completed"
                } else {
                    "Repaired and verified"
                },
            )
        } else {
            (
                RepairTransactionState::PartiallySucceeded,
                "transaction.partially_succeeded",
                "attempted_unverified",
                "Repair attempted, not verified",
            )
        };
        self.transition_tx(tx, final_state, now, step_records, progress)
            .await?;
        self.append_audit(
            Some(tx.id),
            &tx.audit_correlation_id,
            "engine",
            event_type,
            None,
            Some("authorized"),
            outcome_label,
            json!({ "plan_digest": plan_digest, "steps": step_records.len(), "all_verified": all_verified }),
            now,
            Some(active_token),
        )
        .await?;
        Ok(RepairOutcome {
            transaction_id: tx.id,
            plan_digest: plan_digest.to_owned(),
            state: final_state,
            result_label: label.to_owned(),
            refresh_diagnostics_recommended: true,
            recovery_guidance: None,
            limitations: default_limitations(),
            failure_code: None,
        })
    }

    async fn run_verification(
        &self,
        tx_id: RepairTransactionId,
        step_id: RepairStepId,
        correlation_id: &str,
        step: &PlaybookStep,
        now: UnixMillis,
    ) -> Result<bool, AppError> {
        let (op_id, args, expected) = if let Some(verify) = &step.verify {
            (
                verify.operation_id.clone(),
                verify.arguments.clone(),
                verify.expected_ok,
            )
        } else {
            (step.operation_id.clone(), step.arguments.clone(), true)
        };
        let actual = if self.is_local_user_session_op(&op_id) {
            let ctx = self.local_op_context(tx_id, step_id, correlation_id, now);
            self.registry.get(&op_id)?.verify(&args, &ctx).await?
        } else {
            self.agent
                .verify_operation(tx_id.to_string(), op_id, args)
                .await?
        };
        Ok(actual == expected)
    }

    async fn preflight_step(
        &self,
        tx_id: RepairTransactionId,
        step_id: RepairStepId,
        correlation_id: &str,
        step: &PlaybookStep,
        now: UnixMillis,
    ) -> Result<CheckOperationResponse, AppError> {
        if self.is_local_user_session_op(&step.operation_id) {
            let ctx = self.local_op_context(tx_id, step_id, correlation_id, now);
            let op = self.registry.get(&step.operation_id)?;
            let res = op.preflight(&step.arguments, &ctx).await?;
            return Ok(CheckOperationResponse {
                allowed: res.allowed,
                risk: op.metadata().risk,
                reasons: res.reasons,
                requires_backup: res.requires_backup,
            });
        }
        self.agent
            .check_operation(CheckOperationRequest {
                operation_id: step.operation_id.clone(),
                arguments: step.arguments.clone(),
            })
            .await
    }

    fn is_local_user_session_op(&self, operation_id: &str) -> bool {
        self.local_user_session && operation_id.starts_with("systemd.user_service.")
    }

    fn local_op_context(
        &self,
        tx_id: RepairTransactionId,
        step_id: RepairStepId,
        correlation_id: &str,
        now: UnixMillis,
    ) -> OperationContext {
        OperationContext {
            transaction_id: tx_id,
            step_id,
            correlation_id: correlation_id.to_owned(),
            backup_store: self.backup_store.clone(),
            config_root: self.config_root.clone(),
            now,
        }
    }

    fn collect_agent_operation_ids(&self, playbook: &Playbook) -> Vec<String> {
        let mut op_ids = Vec::with_capacity(playbook.operations.len());
        for step in &playbook.operations {
            if matches!(step.backup, BackupRequirement::Required { .. })
                && self.backup_store.is_none()
            {
                op_ids.push("file.backup_config".to_owned());
            }
            if !self.is_local_user_session_op(&step.operation_id) {
                op_ids.push(step.operation_id.clone());
            }
        }
        op_ids
    }

    #[allow(clippy::too_many_arguments)]
    async fn settle_failure(
        &self,
        tx: &mut RepairTransactionRecord,
        step_records: &mut [RepairStepRecord],
        plan_digest: &str,
        reversible_stack: &[ReversibleHandle],
        active_token: &str,
        failure_code: &str,
        fallback_label: &str,
        mutated_any: bool,
        recovery_guidance: Option<&str>,
        now: UnixMillis,
        progress: ProgressContext<'_>,
    ) -> Result<RepairOutcome, AppError> {
        if !reversible_stack.is_empty() {
            return self
                .rollback_executed(
                    tx,
                    step_records,
                    plan_digest,
                    reversible_stack,
                    active_token,
                    failure_code,
                    recovery_guidance,
                    now,
                    progress,
                )
                .await;
        }
        self.finalize_failed(
            tx,
            plan_digest,
            failure_code,
            fallback_label,
            mutated_any,
            Some(active_token),
            now,
            step_records,
            progress,
        )
        .await
    }

    #[allow(clippy::too_many_arguments, clippy::too_many_lines)]
    async fn rollback_executed(
        &self,
        tx: &mut RepairTransactionRecord,
        step_records: &mut [RepairStepRecord],
        plan_digest: &str,
        reversible_stack: &[ReversibleHandle],
        active_token: &str,
        trigger_error: &str,
        recovery_guidance: Option<&str>,
        now: UnixMillis,
        progress: ProgressContext<'_>,
    ) -> Result<RepairOutcome, AppError> {
        self.transition_tx(
            tx,
            RepairTransactionState::RollingBack,
            now,
            step_records,
            progress,
        )
        .await?;
        let mut all_ok = true;
        for (rb_idx, item) in reversible_stack.iter().rev().enumerate() {
            let step_idx = step_records
                .iter()
                .position(|rec| rec.id == item.step_record.id);
            let step_id = item.step_record.id;
            let mut fallback_step = item.step_record.clone();
            if let Some(idx) = step_idx {
                step_records[idx].state = RepairStepState::RollingBack;
                self.persist_step(tx, step_records, idx, progress).await?;
            } else {
                fallback_step.state = RepairStepState::RollingBack;
                self.repository.upsert_step(&fallback_step).await?;
                emit_progress(progress, tx, step_records);
            }

            let fault = self
                .fault_injector
                .check(FaultPoint::DuringRollback, rb_idx);
            let rb_result = match fault {
                FaultAction::Continue if self.is_local_user_session_op(&item.rollback_op_id) => {
                    let ctx = self.local_op_context(tx.id, step_id, &tx.audit_correlation_id, now);
                    match self.registry.get(&item.rollback_op_id) {
                        Ok(op) => op.rollback(&item.rollback_handle, &ctx).await,
                        Err(err) => Err(err),
                    }
                }
                FaultAction::Continue => {
                    self.agent
                        .rollback_operation(RollbackOperationRequest {
                            authorization_token: active_token.to_owned(),
                            plan_digest: plan_digest.to_owned(),
                            transaction_id: tx.id.to_string(),
                            operation_id: item.rollback_op_id.clone(),
                            handle: item.rollback_handle.clone(),
                        })
                        .await
                }
                FaultAction::InjectError(code) => Err(repair_error(
                    code,
                    "Injected rollback failure.",
                    &tx.audit_correlation_id,
                )),
                FaultAction::SimulateCrash => {
                    return Err(repair_error(
                        ErrorCode::AgentUnavailable,
                        "Interrupted during rollback; recovery required.",
                        &tx.audit_correlation_id,
                    ));
                }
            };

            let (rb_state, step_state) = if rb_result.is_ok() {
                ("rolled_back", RepairStepState::RolledBack)
            } else {
                all_ok = false;
                ("rollback_failed", RepairStepState::RollbackFailed)
            };
            if let Some(idx) = step_idx {
                step_records[idx].state = step_state;
                step_records[idx].completed_at = Some(now);
                self.persist_step(tx, step_records, idx, progress).await?;
            } else {
                fallback_step.state = step_state;
                fallback_step.completed_at = Some(now);
                self.repository.upsert_step(&fallback_step).await?;
                emit_progress(progress, tx, step_records);
            }
            self.repository
                .save_rollback(&RollbackRecord {
                    id: Uuid::new_v4(),
                    transaction_id: tx.id,
                    state: rb_state.to_owned(),
                    method: item.rollback_op_id.clone(),
                    started_at: Some(now),
                    completed_at: Some(now),
                    result_json: scrub_json(
                        &json!({ "trigger_error": trigger_error, "outcome": rb_state }),
                        Some(active_token),
                    ),
                })
                .await?;
        }

        let (final_state, label, guidance) = if all_ok {
            (
                RepairTransactionState::RolledBack,
                "Repair failed / rolled back",
                None,
            )
        } else {
            (
                RepairTransactionState::RollbackFailed,
                "Rollback failed; manual recovery required",
                Some(
                    recovery_guidance
                        .unwrap_or(
                            "Automatic rollback failed. Review audit logs and restore from the verified backup manually.",
                        )
                        .to_owned(),
                ),
            )
        };
        tx.failure_code = Some(trigger_error.to_owned());
        self.transition_tx(tx, final_state, now, step_records, progress)
            .await?;
        self.append_audit(
            Some(tx.id),
            &tx.audit_correlation_id,
            "engine",
            if all_ok {
                "transaction.rolled_back"
            } else {
                "transaction.rollback_failed"
            },
            None,
            None,
            if all_ok {
                "rolled_back"
            } else {
                "rollback_failed"
            },
            json!({ "trigger_error": trigger_error }),
            now,
            Some(active_token),
        )
        .await?;

        Ok(RepairOutcome {
            transaction_id: tx.id,
            plan_digest: plan_digest.to_owned(),
            state: final_state,
            result_label: label.to_owned(),
            refresh_diagnostics_recommended: true,
            recovery_guidance: guidance,
            limitations: default_limitations(),
            failure_code: Some(trigger_error.to_owned()),
        })
    }

    async fn create_and_record_backup(
        &self,
        tx_id: RepairTransactionId,
        step_id: RepairStepId,
        config_id: &str,
        plan_digest: &str,
        active_token: &str,
        now: UnixMillis,
    ) -> Result<BackupId, AppError> {
        let rel_path = resolve_allowlisted_config_path(config_id)?;
        let (
            backup_id,
            storage_path,
            scope_json,
            checksum_sha256,
            size_bytes,
            created_at,
            verified_at,
        ) = if let Some(backup_store) = &self.backup_store {
            let config_root = self.config_root.as_ref().ok_or_else(|| {
                repair_error(
                    ErrorCode::BackupFailed,
                    "Config root is not configured for required pre-mutation backup.",
                    "ld-repair",
                )
            })?;
            let artifact =
                backup_store.create_backup(config_root, rel_path, config_id, tx_id, now)?;
            (
                artifact.id,
                artifact.storage_rel_path,
                json!({ "config_id": config_id }),
                artifact.checksum_sha256,
                artifact.size_bytes,
                artifact.created_at,
                artifact.verified_at,
            )
        } else {
            let resp = self
                .agent
                .execute_operation(ExecuteOperationRequest {
                    authorization_token: active_token.to_owned(),
                    plan_digest: plan_digest.to_owned(),
                    operation_id: "file.backup_config".to_owned(),
                    arguments: json!({ "config_id": config_id }),
                    transaction_id: tx_id.to_string(),
                    step_id: step_id.to_string(),
                })
                .await?;
            let (backup_id, checksum_sha256, size_bytes) =
                parse_remote_backup_metadata(resp.rollback_handle.as_ref())?;
            (
                backup_id,
                format!("agent-backup:{backup_id}"),
                json!({ "config_id": config_id, "delegated": true }),
                checksum_sha256,
                size_bytes,
                now,
                now,
            )
        };
        self.repository
            .save_backup(&BackupRecord {
                id: backup_id,
                transaction_id: Some(tx_id),
                backup_type: "config".to_owned(),
                resource_reference_redacted: format!("config:{config_id}"),
                storage_path,
                scope_json,
                checksum_sha256,
                size_bytes,
                integrity_status: "verified".to_owned(),
                restore_status: "available".to_owned(),
                created_at,
                verified_at: Some(verified_at),
                expires_at: None,
            })
            .await?;
        Ok(backup_id)
    }

    #[allow(clippy::too_many_arguments)]
    async fn handle_pre_mutation_fault(
        &self,
        point: FaultPoint,
        step_index: usize,
        tx: &mut RepairTransactionRecord,
        step_records: &mut [RepairStepRecord],
        plan_digest: &str,
        reversible_stack: &[ReversibleHandle],
        mutated_any: bool,
        active_token: Option<&str>,
        recovery_guidance: Option<&str>,
        now: UnixMillis,
        progress: ProgressContext<'_>,
    ) -> Result<Option<RepairOutcome>, AppError> {
        match self.fault_injector.check(point, step_index) {
            FaultAction::Continue => Ok(None),
            FaultAction::InjectError(code) => {
                let code_str = error_code_label(code);
                step_records[step_index].state = RepairStepState::Failed;
                step_records[step_index].error_code = Some(code_str.clone());
                step_records[step_index].completed_at = Some(now);
                self.persist_step(tx, step_records, step_index, progress)
                    .await?;
                mark_remaining_skipped(
                    self.repository.as_ref(),
                    tx,
                    step_records,
                    step_index + 1,
                    progress,
                )
                .await?;
                let label = if mutated_any {
                    "Repair attempted, not verified"
                } else {
                    "Repair failed before changes were applied"
                };
                if !reversible_stack.is_empty() {
                    return Ok(Some(
                        self.settle_failure(
                            tx,
                            step_records,
                            plan_digest,
                            reversible_stack,
                            active_token.unwrap_or_default(),
                            &code_str,
                            label,
                            mutated_any,
                            recovery_guidance,
                            now,
                            progress,
                        )
                        .await?,
                    ));
                }
                Ok(Some(
                    self.finalize_failed(
                        tx,
                        plan_digest,
                        &code_str,
                        label,
                        mutated_any,
                        active_token,
                        now,
                        step_records,
                        progress,
                    )
                    .await?,
                ))
            }
            FaultAction::SimulateCrash => Err(repair_error(
                ErrorCode::AgentUnavailable,
                "Interrupted before mutation; no side effects were executed.",
                &tx.audit_correlation_id,
            )),
        }
    }

    #[allow(clippy::too_many_arguments)]
    async fn finalize_failed(
        &self,
        tx: &mut RepairTransactionRecord,
        plan_digest: &str,
        failure_code: &str,
        label: &str,
        refresh_diagnostics_recommended: bool,
        active_token: Option<&str>,
        now: UnixMillis,
        step_records: &[RepairStepRecord],
        progress: ProgressContext<'_>,
    ) -> Result<RepairOutcome, AppError> {
        tx.failure_code = Some(failure_code.to_owned());
        self.transition_tx(
            tx,
            RepairTransactionState::Failed,
            now,
            step_records,
            progress,
        )
        .await?;
        self.append_audit(
            Some(tx.id),
            &tx.audit_correlation_id,
            "engine",
            "transaction.failed",
            None,
            None,
            "failed",
            json!({ "failure_code": failure_code }),
            now,
            active_token,
        )
        .await?;
        Ok(RepairOutcome {
            transaction_id: tx.id,
            plan_digest: plan_digest.to_owned(),
            state: RepairTransactionState::Failed,
            result_label: label.to_owned(),
            refresh_diagnostics_recommended,
            recovery_guidance: None,
            limitations: default_limitations(),
            failure_code: Some(failure_code.to_owned()),
        })
    }

    async fn transition_tx(
        &self,
        tx: &mut RepairTransactionRecord,
        next: RepairTransactionState,
        now: UnixMillis,
        step_records: &[RepairStepRecord],
        progress: ProgressContext<'_>,
    ) -> Result<(), AppError> {
        if !can_transition(tx.state, next) {
            return Err(repair_error(
                ErrorCode::Conflict,
                "Invalid repair transaction state transition.",
                &tx.audit_correlation_id,
            ));
        }
        tx.state = next;
        tx.updated_at = now;
        self.repository.upsert_transaction(tx).await?;
        emit_progress(progress, tx, step_records);
        Ok(())
    }

    async fn persist_step(
        &self,
        tx: &RepairTransactionRecord,
        step_records: &[RepairStepRecord],
        step_index: usize,
        progress: ProgressContext<'_>,
    ) -> Result<(), AppError> {
        self.repository
            .upsert_step(&step_records[step_index])
            .await?;
        emit_progress(progress, tx, step_records);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    async fn append_audit(
        &self,
        tx_id: Option<RepairTransactionId>,
        correlation_id: &str,
        actor: &str,
        event_type: &str,
        operation_id: Option<String>,
        authorization_result: Option<&str>,
        outcome: &str,
        details: Value,
        now: UnixMillis,
        active_token: Option<&str>,
    ) -> Result<(), AppError> {
        self.repository
            .append_audit_event(&NewAuditEvent {
                id: AuditEventId::new(),
                transaction_id: tx_id,
                correlation_id: scrub_text(correlation_id, active_token),
                actor: scrub_text(actor, active_token),
                event_type: scrub_text(event_type, active_token),
                operation_id,
                authorization_result: authorization_result.map(|s| scrub_text(s, active_token)),
                outcome: scrub_text(outcome, active_token),
                details_json: scrub_json(&details, active_token),
                created_at: now,
            })
            .await?;
        Ok(())
    }

    fn effective_risk(&self, playbook: &Playbook) -> Result<RepairRisk, AppError> {
        let mut risk = playbook.risk;
        for step in &playbook.operations {
            let meta = self.registry.get(&step.operation_id)?.metadata();
            if meta.risk > risk {
                risk = meta.risk;
            }
        }
        Ok(risk)
    }
}

fn enforce_risk_policy(
    risk: RepairRisk,
    playbook: &Playbook,
    approval: &RepairApprovalInput,
    policy: RiskPolicy,
) -> Result<(), AppError> {
    if risk == RepairRisk::Critical && !policy.allow_critical_specialist_workflow {
        return Err(repair_error(
            ErrorCode::UnsafeOperation,
            "Critical-risk operations are disabled by default and excluded from automation.",
            "ld-repair",
        ));
    }
    if approval.is_fix_all && risk > RepairRisk::Low {
        return Err(repair_error(
            ErrorCode::UnsafeOperation,
            "Automated 'fix all' permits only individually approved Low-risk operations.",
            "ld-repair",
        ));
    }
    if risk >= RepairRisk::Medium && !approval.impact_disclosed {
        return Err(repair_error(
            ErrorCode::AuthorizationRequired,
            "Medium-risk and higher repairs require explicit impact disclosure.",
            "ld-repair",
        ));
    }
    if risk >= RepairRisk::High {
        let has_backup = playbook
            .operations
            .iter()
            .any(|s| matches!(s.backup, BackupRequirement::Required { .. }));
        if !has_backup {
            return Err(repair_error(
                ErrorCode::BackupFailed,
                "High-risk and critical repairs require a verified pre-mutation backup.",
                "ld-repair",
            ));
        }
        if approval.typed_confirmation.as_deref() != Some(REQUIRED_HIGH_RISK_PHRASE) {
            return Err(repair_error(
                ErrorCode::AuthorizationRequired,
                "High-risk and critical repairs require the exact typed confirmation phrase.",
                "ld-repair",
            ));
        }
        if approval
            .recovery_guidance
            .as_deref()
            .is_none_or(|g| g.trim().is_empty())
        {
            return Err(repair_error(
                ErrorCode::PreconditionFailed,
                "High-risk and critical repairs require explicit recovery guidance.",
                "ld-repair",
            ));
        }
    }
    Ok(())
}

fn can_cancel_now(state: RepairTransactionState, has_cancel_flag: bool) -> bool {
    has_cancel_flag
        && !is_terminal_state(state)
        && matches!(
            state,
            RepairTransactionState::Planned
                | RepairTransactionState::Preflight
                | RepairTransactionState::AwaitingApproval
                | RepairTransactionState::Approved
                | RepairTransactionState::Executing
        )
}

fn emit_progress(
    progress: ProgressContext<'_>,
    tx: &RepairTransactionRecord,
    step_records: &[RepairStepRecord],
) {
    let Some(sink) = progress.sink else {
        return;
    };
    let steps = step_records
        .iter()
        .map(|step| RepairProgressStepSnapshot {
            step_id: step.id,
            ordinal: step.ordinal,
            operation_id: step.operation_id.clone(),
            state: step.state,
            output_summary: step.output_summary.clone(),
            verification_passed: step.verification_passed,
            rollback_supported: step.rollback_supported,
            backup_id: step.backup_id,
        })
        .collect();
    sink(RepairProgressEvent {
        transaction_id: tx.id,
        plan_id: tx.plan_id,
        playbook_id: tx.playbook_id.clone(),
        playbook_version: tx.playbook_version.clone(),
        risk_level: tx.risk_level,
        state: tx.state,
        created_at: tx.created_at,
        updated_at: tx.updated_at,
        audit_correlation_id: tx.audit_correlation_id.clone(),
        steps,
        can_cancel: can_cancel_now(tx.state, progress.has_cancel_flag),
    });
}

async fn mark_remaining_skipped(
    repo: &dyn RepairRepository,
    tx: &RepairTransactionRecord,
    step_records: &mut [RepairStepRecord],
    start_idx: usize,
    progress: ProgressContext<'_>,
) -> Result<(), AppError> {
    for idx in start_idx..step_records.len() {
        step_records[idx].state = RepairStepState::Skipped;
        repo.upsert_step(&step_records[idx]).await?;
        emit_progress(progress, tx, step_records);
    }
    Ok(())
}

fn scrub_text(input: &str, active_token: Option<&str>) -> String {
    let masked = match active_token {
        Some(tok) if !tok.is_empty() => input.replace(tok, "[REDACTED]"),
        _ => input.to_owned(),
    };
    redact_summary(&masked)
}

fn scrub_json(value: &Value, active_token: Option<&str>) -> Value {
    let scrubbed = match value {
        Value::String(s) => Value::String(scrub_text(s, active_token)),
        Value::Array(items) => {
            Value::Array(items.iter().map(|v| scrub_json(v, active_token)).collect())
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::with_capacity(map.len());
            for (k, v) in map {
                out.insert(scrub_text(k, active_token), scrub_json(v, active_token));
            }
            Value::Object(out)
        }
        other => other.clone(),
    };
    redact_json_value(&scrubbed)
}

fn scrub_error(mut err: AppError, active_token: &str) -> AppError {
    err.message = scrub_text(&err.message, Some(active_token));
    err.user_action = err.user_action.map(|s| scrub_text(&s, Some(active_token)));
    err.details = err.details.map(|v| scrub_json(&v, Some(active_token)));
    err
}

fn error_code_label(code: ErrorCode) -> String {
    serde_json::to_value(code)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "INTERNAL_ERROR".to_owned())
}

fn default_limitations() -> Vec<String> {
    vec![
        "A configuration backup is not a full-system backup or rollback guarantee.".to_owned(),
        "External state, hardware faults, or repository changes cannot be automatically reversed."
            .to_owned(),
    ]
}

fn parse_remote_backup_metadata(
    rollback_handle: Option<&Value>,
) -> Result<(BackupId, String, u64), AppError> {
    let handle = rollback_handle.and_then(Value::as_object).ok_or_else(|| {
        repair_error(
            ErrorCode::BackupFailed,
            "Remote file.backup_config response is missing rollback_handle metadata.",
            "ld-repair",
        )
    })?;
    let backup_id_val = handle.get("backup_id").ok_or_else(|| {
        repair_error(
            ErrorCode::BackupFailed,
            "Remote file.backup_config response is missing backup_id.",
            "ld-repair",
        )
    })?;
    let backup_id: BackupId = serde_json::from_value(backup_id_val.clone()).map_err(|_| {
        repair_error(
            ErrorCode::BackupFailed,
            "Remote file.backup_config response has invalid backup_id.",
            "ld-repair",
        )
    })?;
    let checksum_sha256 = handle
        .get("checksum_sha256")
        .and_then(Value::as_str)
        .filter(|s| {
            s.len() == 64
                && s.bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        })
        .ok_or_else(|| {
            repair_error(
                ErrorCode::BackupFailed,
                "Remote file.backup_config response has missing or invalid checksum_sha256.",
                "ld-repair",
            )
        })?
        .to_owned();
    let size_bytes = handle
        .get("size_bytes")
        .and_then(Value::as_u64)
        .ok_or_else(|| {
            repair_error(
                ErrorCode::BackupFailed,
                "Remote file.backup_config response has missing or invalid size_bytes.",
                "ld-repair",
            )
        })?;
    Ok((backup_id, checksum_sha256, size_bytes))
}

fn repair_error(code: ErrorCode, message: &str, correlation_id: &str) -> AppError {
    AppError {
        code,
        message: redact_summary(message),
        retryable: false,
        user_action: Some(
            "Inspect transaction audit logs and recovery guidance before retrying.".to_owned(),
        ),
        correlation_id: correlation_id.to_owned(),
        details: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use async_trait::async_trait;
    use ld_agent_protocol::{AgentInfoResponse, AuditPage, AuthorizePlanResponse};
    use ld_domain::{InitSystem, ReviewStatus};
    use ld_operation_registry::{CommandOutput, HostExecutor};
    use ld_playbooks::{
        PlaybookPlatforms, PlaybookStep, TrustedKey,
        test_support::{TEST_ALGORITHM, TestOnlyMockSignatureVerifier},
    };
    use ld_storage::SqliteStorage;
    use std::sync::atomic::AtomicUsize;
    use std::time::Duration;

    struct StubExecutor;

    #[async_trait]
    impl HostExecutor for StubExecutor {
        async fn run(
            &self,
            _program: &'static str,
            _args: &[String],
            _timeout: Duration,
        ) -> Result<CommandOutput, AppError> {
            Ok(CommandOutput {
                exit_code: 0,
                stdout: "active\n".to_owned(),
                stderr: String::new(),
            })
        }
    }

    struct CountingAgent {
        calls: AtomicUsize,
    }

    #[async_trait]
    impl AgentClient for CountingAgent {
        async fn get_agent_info(&self) -> Result<AgentInfoResponse, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(repair_error(
                ErrorCode::AgentUnavailable,
                "unexpected call",
                "test",
            ))
        }

        async fn get_system_snapshot(&self, _categories: Vec<String>) -> Result<Value, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(repair_error(
                ErrorCode::AgentUnavailable,
                "unexpected call",
                "test",
            ))
        }

        async fn check_operation(
            &self,
            _req: CheckOperationRequest,
        ) -> Result<CheckOperationResponse, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(repair_error(
                ErrorCode::AgentUnavailable,
                "unexpected call",
                "test",
            ))
        }

        async fn authorize_plan(
            &self,
            _req: AuthorizePlanRequest,
        ) -> Result<AuthorizePlanResponse, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(repair_error(
                ErrorCode::AgentUnavailable,
                "unexpected call",
                "test",
            ))
        }

        async fn execute_operation(
            &self,
            _req: ExecuteOperationRequest,
        ) -> Result<ExecuteOperationResponse, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(repair_error(
                ErrorCode::AgentUnavailable,
                "unexpected call",
                "test",
            ))
        }

        async fn verify_operation(
            &self,
            _transaction_id: String,
            _operation_id: String,
            _arguments: Value,
        ) -> Result<bool, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(repair_error(
                ErrorCode::AgentUnavailable,
                "unexpected call",
                "test",
            ))
        }

        async fn rollback_operation(&self, _req: RollbackOperationRequest) -> Result<(), AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(repair_error(
                ErrorCode::AgentUnavailable,
                "unexpected call",
                "test",
            ))
        }

        async fn get_operation_status(&self, _transaction_id: String) -> Result<Value, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(repair_error(
                ErrorCode::AgentUnavailable,
                "unexpected call",
                "test",
            ))
        }

        async fn cancel_transaction(&self, _transaction_id: String) -> Result<bool, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Ok(false)
        }

        async fn get_audit_events(&self, _cursor: u64, _limit: u32) -> Result<AuditPage, AppError> {
            self.calls.fetch_add(1, Ordering::SeqCst);
            Err(repair_error(
                ErrorCode::AgentUnavailable,
                "unexpected call",
                "test",
            ))
        }
    }

    #[test]
    fn parse_remote_backup_metadata_fails_closed_on_missing_or_invalid_fields() {
        let id = BackupId::new();
        let good_checksum = "0123456789abcdef".repeat(4);

        assert_eq!(
            parse_remote_backup_metadata(None)
                .expect_err("missing handle")
                .code,
            ErrorCode::BackupFailed
        );
        assert_eq!(
            parse_remote_backup_metadata(Some(&json!({
                "checksum_sha256": good_checksum,
                "size_bytes": 10u64,
            })))
            .expect_err("missing backup_id")
            .code,
            ErrorCode::BackupFailed
        );
        assert_eq!(
            parse_remote_backup_metadata(Some(&json!({
                "backup_id": id,
                "checksum_sha256": "A".repeat(64),
                "size_bytes": 10u64,
            })))
            .expect_err("uppercase checksum")
            .code,
            ErrorCode::BackupFailed
        );
        assert_eq!(
            parse_remote_backup_metadata(Some(&json!({
                "backup_id": id,
                "checksum_sha256": "abc",
                "size_bytes": 10u64,
            })))
            .expect_err("short checksum")
            .code,
            ErrorCode::BackupFailed
        );
        assert_eq!(
            parse_remote_backup_metadata(Some(&json!({
                "backup_id": id,
                "checksum_sha256": good_checksum,
            })))
            .expect_err("missing size_bytes")
            .code,
            ErrorCode::BackupFailed
        );
        assert_eq!(
            parse_remote_backup_metadata(Some(&json!({
                "backup_id": id,
                "checksum_sha256": good_checksum,
                "size_bytes": -1,
            })))
            .expect_err("negative size_bytes")
            .code,
            ErrorCode::BackupFailed
        );
        let parsed = parse_remote_backup_metadata(Some(&json!({
            "backup_id": id,
            "checksum_sha256": good_checksum,
            "size_bytes": 0u64,
        })))
        .expect("explicit zero bytes allowed");
        assert_eq!(parsed, (id, good_checksum, 0));
    }

    #[tokio::test]
    async fn local_user_session_engine_never_contacts_root_agent() {
        let now = UnixMillis(1_800_000_000_000);
        let storage = Arc::new(SqliteStorage::open_in_memory().expect("open db"));
        let registry = Arc::new(OperationRegistry::with_user_session_operations(Arc::new(
            StubExecutor,
        )));
        let agent = Arc::new(CountingAgent {
            calls: AtomicUsize::new(0),
        });
        let store = TrustStore::new(vec![TrustedKey {
            key_id: "test-key-1".to_owned(),
            algorithm: TEST_ALGORITHM.to_owned(),
            public_key_hex: "00112233445566778899aabbccddeeff".to_owned(),
            revoked: false,
            expires_at: UnixMillis(1_900_000_000_000),
        }])
        .expect("valid trust store");
        let mut pb = Playbook {
            id: "audio.inspect_local".to_owned(),
            version: "1.0.0".to_owned(),
            title: "Inspect PipeWire".to_owned(),
            description: "Local user-session inspection.".to_owned(),
            platforms: PlaybookPlatforms {
                distro_ids: vec!["fedora".to_owned()],
                architectures: vec!["x86_64".to_owned()],
                init_systems: vec![InitSystem::Systemd],
                min_kernel: None,
                max_kernel: None,
            },
            risk: RepairRisk::Informational,
            requires_reboot: false,
            review_status: ReviewStatus::Verified,
            deprecation: None,
            evidence_requirements: Vec::new(),
            operations: vec![PlaybookStep {
                id: "inspect_pipewire".to_owned(),
                operation_id: "systemd.user_service.inspect".to_owned(),
                arguments: json!({ "service_name": "pipewire" }),
                timeout_seconds: 15,
                preconditions: Vec::new(),
                backup: BackupRequirement::None,
                verify: None,
                rollback: None,
            }],
            signature: None,
        };
        pb.signature = Some(TestOnlyMockSignatureVerifier::sign_for_test(
            &pb,
            "test-key-1",
            &store,
            now,
        ));
        let engine = RepairEngine::new_local_user_session(
            registry,
            storage.clone(),
            agent.clone(),
            Arc::new(TestOnlyMockSignatureVerifier),
            store,
            Arc::new(NoopFaultInjector),
            RiskPolicy::default(),
        );
        let outcome = engine
            .execute_playbook(
                &pb,
                &PlatformTarget {
                    distro_id: "fedora".to_owned(),
                    architecture: "x86_64".to_owned(),
                    init_system: InitSystem::Systemd,
                    kernel_version: Some("6.12.0".to_owned()),
                },
                &RepairApprovalInput {
                    approved_step_ids: Vec::new(),
                    typed_confirmation: None,
                    impact_disclosed: false,
                    recovery_guidance: None,
                    is_fix_all: false,
                    actor: "local-user".to_owned(),
                },
                now,
            )
            .await
            .expect("local user-session execution succeeds");
        assert_eq!(outcome.state, RepairTransactionState::Succeeded);
        assert_eq!(agent.calls.load(Ordering::SeqCst), 0);
        let approvals = storage
            .list_approvals(outcome.transaction_id)
            .await
            .expect("list approvals");
        assert_eq!(approvals[0].authorization_method, "none_informational");
    }

    fn make_local_inspect_fixture(
        now: UnixMillis,
    ) -> (
        Arc<SqliteStorage>,
        Arc<OperationRegistry>,
        Arc<CountingAgent>,
        TrustStore,
        Playbook,
        PlatformTarget,
        RepairApprovalInput,
    ) {
        let storage = Arc::new(SqliteStorage::open_in_memory().expect("open db"));
        let registry = Arc::new(OperationRegistry::with_user_session_operations(Arc::new(
            StubExecutor,
        )));
        let agent = Arc::new(CountingAgent {
            calls: AtomicUsize::new(0),
        });
        let store = TrustStore::new(vec![TrustedKey {
            key_id: "test-key-1".to_owned(),
            algorithm: TEST_ALGORITHM.to_owned(),
            public_key_hex: "00112233445566778899aabbccddeeff".to_owned(),
            revoked: false,
            expires_at: UnixMillis(1_900_000_000_000),
        }])
        .expect("valid trust store");
        let mut pb = Playbook {
            id: "audio.inspect_local".to_owned(),
            version: "1.0.0".to_owned(),
            title: "Inspect PipeWire".to_owned(),
            description: "Local user-session inspection.".to_owned(),
            platforms: PlaybookPlatforms {
                distro_ids: vec!["ubuntu".to_owned()],
                architectures: vec!["x86_64".to_owned()],
                init_systems: vec![InitSystem::Systemd],
                min_kernel: None,
                max_kernel: None,
            },
            risk: RepairRisk::Informational,
            requires_reboot: false,
            review_status: ReviewStatus::Verified,
            deprecation: None,
            evidence_requirements: Vec::new(),
            operations: vec![PlaybookStep {
                id: "inspect_pipewire".to_owned(),
                operation_id: "systemd.user_service.inspect".to_owned(),
                arguments: json!({ "service_name": "pipewire" }),
                timeout_seconds: 15,
                preconditions: Vec::new(),
                backup: BackupRequirement::None,
                verify: None,
                rollback: None,
            }],
            signature: None,
        };
        pb.signature = Some(TestOnlyMockSignatureVerifier::sign_for_test(
            &pb,
            "test-key-1",
            &store,
            now,
        ));
        let platform = PlatformTarget {
            distro_id: "ubuntu".to_owned(),
            architecture: "x86_64".to_owned(),
            init_system: InitSystem::Systemd,
            kernel_version: Some("6.12.0".to_owned()),
        };
        let approval = RepairApprovalInput {
            approved_step_ids: Vec::new(),
            typed_confirmation: None,
            impact_disclosed: false,
            recovery_guidance: None,
            is_fix_all: false,
            actor: "local-user".to_owned(),
        };
        (storage, registry, agent, store, pb, platform, approval)
    }

    #[tokio::test]
    async fn execute_playbook_with_progress_emits_durable_states_in_order() {
        let now = UnixMillis(1_800_000_000_000);
        let (storage, registry, agent, store, pb, platform, approval) =
            make_local_inspect_fixture(now);
        let engine = RepairEngine::new_local_user_session(
            registry,
            storage,
            agent,
            Arc::new(TestOnlyMockSignatureVerifier),
            store,
            Arc::new(NoopFaultInjector),
            RiskPolicy::default(),
        );
        let events: Arc<std::sync::Mutex<Vec<RepairProgressEvent>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_sink = Arc::clone(&events);
        let sink: RepairProgressSink = Arc::new(move |event| {
            events_sink
                .lock()
                .expect("lock progress events")
                .push(event);
        });

        let outcome = engine
            .execute_playbook_with_progress(&pb, &platform, &approval, now, None, Some(sink))
            .await
            .expect("execution with progress succeeds");
        assert_eq!(outcome.state, RepairTransactionState::Succeeded);

        let recorded = events.lock().expect("lock recorded events");
        assert!(!recorded.is_empty());
        let states: Vec<RepairTransactionState> = recorded.iter().map(|e| e.state).collect();
        assert_eq!(
            states.first().copied(),
            Some(RepairTransactionState::Planned)
        );
        assert!(states.contains(&RepairTransactionState::Preflight));
        assert!(states.contains(&RepairTransactionState::Executing));
        assert!(states.contains(&RepairTransactionState::Verifying));
        assert_eq!(
            states.last().copied(),
            Some(RepairTransactionState::Succeeded)
        );

        for event in recorded.iter() {
            assert_eq!(event.steps.len(), 1);
            assert!(!event.can_cancel);
        }
        let last = recorded.last().expect("last event");
        assert_eq!(last.steps[0].state, RepairStepState::Succeeded);
        assert!(!last.can_cancel);
    }

    #[tokio::test]
    async fn execute_playbook_with_progress_respects_cancel_flag_and_sets_can_cancel() {
        let now = UnixMillis(1_800_000_000_000);
        let (storage, registry, agent, store, pb, platform, approval) =
            make_local_inspect_fixture(now);
        let engine = RepairEngine::new_local_user_session(
            registry,
            storage,
            agent,
            Arc::new(TestOnlyMockSignatureVerifier),
            store,
            Arc::new(NoopFaultInjector),
            RiskPolicy::default(),
        );
        let cancel_flag = Arc::new(AtomicBool::new(false));
        let cancel_for_sink = Arc::clone(&cancel_flag);
        let events: Arc<std::sync::Mutex<Vec<RepairProgressEvent>>> =
            Arc::new(std::sync::Mutex::new(Vec::new()));
        let events_sink = Arc::clone(&events);
        let sink: RepairProgressSink = Arc::new(move |event| {
            if event.state == RepairTransactionState::AwaitingApproval {
                cancel_for_sink.store(true, Ordering::SeqCst);
            }
            events_sink
                .lock()
                .expect("lock progress events")
                .push(event);
        });

        let outcome = engine
            .execute_playbook_with_progress(
                &pb,
                &platform,
                &approval,
                now,
                Some(cancel_flag.as_ref()),
                Some(sink),
            )
            .await
            .expect("cancelled execution returns ok outcome");
        assert_eq!(outcome.state, RepairTransactionState::Cancelled);

        let recorded = events.lock().expect("lock recorded events");
        assert!(
            recorded
                .iter()
                .any(|e| !is_terminal_state(e.state) && e.can_cancel)
        );
        let last = recorded.last().expect("last event");
        assert_eq!(last.state, RepairTransactionState::Cancelled);
        assert!(!last.can_cancel);
    }

    struct FailingVerifyExecutor;

    #[async_trait]
    impl HostExecutor for FailingVerifyExecutor {
        async fn run(
            &self,
            _program: &'static str,
            args: &[String],
            _timeout: Duration,
        ) -> Result<CommandOutput, AppError> {
            if args.iter().any(|a| a == "is-active") {
                Ok(CommandOutput {
                    exit_code: 3,
                    stdout: "failed\n".to_owned(),
                    stderr: String::new(),
                })
            } else {
                Ok(CommandOutput {
                    exit_code: 0,
                    stdout: "active\n".to_owned(),
                    stderr: String::new(),
                })
            }
        }
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn rollback_preserves_verification_failure_reason_and_details() {
        let now = UnixMillis(1_800_000_000_000);
        let storage = Arc::new(SqliteStorage::open_in_memory().expect("open db"));
        let registry = Arc::new(OperationRegistry::with_user_session_operations(Arc::new(
            FailingVerifyExecutor,
        )));
        let agent = Arc::new(CountingAgent {
            calls: AtomicUsize::new(0),
        });
        let store = TrustStore::new(vec![TrustedKey {
            key_id: "test-key-1".to_owned(),
            algorithm: TEST_ALGORITHM.to_owned(),
            public_key_hex: "00112233445566778899aabbccddeeff".to_owned(),
            revoked: false,
            expires_at: UnixMillis(1_900_000_000_000),
        }])
        .expect("valid trust store");
        let mut pb = Playbook {
            id: "audio.verify_fail_rollback".to_owned(),
            version: "1.0.0".to_owned(),
            title: "Restart PipeWire".to_owned(),
            description: "Local user-session restart with verify & rollback.".to_owned(),
            platforms: PlaybookPlatforms {
                distro_ids: vec!["ubuntu".to_owned()],
                architectures: vec!["x86_64".to_owned()],
                init_systems: vec![InitSystem::Systemd],
                min_kernel: None,
                max_kernel: None,
            },
            risk: RepairRisk::Low,
            requires_reboot: false,
            review_status: ReviewStatus::Verified,
            deprecation: None,
            evidence_requirements: Vec::new(),
            operations: vec![PlaybookStep {
                id: "restart_pipewire".to_owned(),
                operation_id: "systemd.user_service.restart".to_owned(),
                arguments: json!({ "service_name": "pipewire" }),
                timeout_seconds: 15,
                preconditions: Vec::new(),
                backup: BackupRequirement::None,
                verify: Some(ld_playbooks::StepVerification {
                    operation_id: "systemd.user_service.inspect".to_owned(),
                    arguments: json!({ "service_name": "pipewire" }),
                    expected_ok: true,
                }),
                rollback: Some(ld_playbooks::StepRollback {
                    operation_id: "systemd.user_service.restart".to_owned(),
                    arguments: json!({ "service_name": "pipewire" }),
                }),
            }],
            signature: None,
        };
        pb.signature = Some(TestOnlyMockSignatureVerifier::sign_for_test(
            &pb,
            "test-key-1",
            &store,
            now,
        ));
        let engine = RepairEngine::new_local_user_session(
            registry,
            storage.clone(),
            agent,
            Arc::new(TestOnlyMockSignatureVerifier),
            store,
            Arc::new(NoopFaultInjector),
            RiskPolicy::default(),
        );
        let outcome = engine
            .execute_playbook(
                &pb,
                &PlatformTarget {
                    distro_id: "ubuntu".to_owned(),
                    architecture: "x86_64".to_owned(),
                    init_system: InitSystem::Systemd,
                    kernel_version: Some("6.12.0".to_owned()),
                },
                &RepairApprovalInput {
                    approved_step_ids: vec!["restart_pipewire".to_owned()],
                    typed_confirmation: None,
                    impact_disclosed: true,
                    recovery_guidance: None,
                    is_fix_all: false,
                    actor: "local-user".to_owned(),
                },
                now,
            )
            .await
            .expect("execution returns rolled back outcome");
        assert!(
            matches!(
                outcome.state,
                RepairTransactionState::RolledBack | RepairTransactionState::RollbackFailed
            ),
            "expected rollback outcome, got {:?}",
            outcome.state
        );

        let steps = storage
            .list_steps(outcome.transaction_id)
            .await
            .expect("list steps");
        assert_eq!(steps.len(), 1);
        assert!(
            matches!(
                steps[0].state,
                RepairStepState::RolledBack | RepairStepState::RollbackFailed
            ),
            "expected rolled back step state, got {:?}",
            steps[0].state
        );
        assert!(
            steps[0].error_code.is_some(),
            "rollback must preserve step error_code, got {:#?}",
            steps[0]
        );
        assert_eq!(
            steps[0].verification_passed,
            Some(false),
            "rollback must preserve verification_passed=Some(false)"
        );
        assert_ne!(
            steps[0].verification_details_json,
            json!({}),
            "rollback must preserve verification_details_json"
        );
    }
}
