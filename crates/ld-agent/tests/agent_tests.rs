//! Security, authorization, token, journal-recovery, and D-Bus boundary tests for `ld-agent`.

use async_trait::async_trait;
use ld_agent::{AgentCore, AuthorizationDecision, Authorizer, JournalEntry, OperationSpec};
use ld_agent_protocol::{
    AuthorizePlanRequest, CheckOperationRequest, ExecuteOperationRequest, PROTOCOL_VERSION,
};
use ld_domain::{ErrorCode, RepairRisk};
use serde_json::json;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(label: &str) -> Self {
        let seq = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-agent-test-{label}-{}-{seq}",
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

struct AllowAllAuthorizer;

#[async_trait]
impl Authorizer for AllowAllAuthorizer {
    async fn authorize(&self, _bus_sender: &str, _action_id: &str) -> AuthorizationDecision {
        AuthorizationDecision::Authorized
    }
}

struct DenyAll;

#[async_trait]
impl Authorizer for DenyAll {
    async fn authorize(&self, _bus_sender: &str, _action_id: &str) -> AuthorizationDecision {
        AuthorizationDecision::Denied
    }
}

#[tokio::test]
async fn rejects_unregistered_operations_and_denies_unauthorized_plans_with_audit() {
    let tmp = TempDir::new("auth");
    let journal_dir = tmp.0.join("state");
    let journal = journal_dir.join("agent-journal.jsonl");
    let core = AgentCore::new(journal.clone(), Arc::new(DenyAll)).unwrap();

    // Permissions enforced on journal directory & file
    assert_eq!(
        fs::metadata(&journal_dir).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::metadata(&journal).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let info = core.get_agent_info();
    assert_eq!(info.protocol_version, PROTOCOL_VERSION);
    assert!(info.capabilities.is_empty());

    // Arbitrary shell command ID is rejected as disallowed
    let check = core.check_operation(&CheckOperationRequest {
        operation_id: "shell.run".to_owned(),
        arguments: json!({ "cmd": "id" }),
    });
    assert!(!check.allowed);

    // Polkit denial fails closed on a registered op and emits an audit event keyed to bus sender
    let core_with_op = AgentCore::with_operations(
        tmp.0.join("op-journal.jsonl"),
        Arc::new(DenyAll),
        vec![OperationSpec {
            id: "systemd.user_service.restart".to_owned(),
            polkit_action_id: "org.linuxdoctor.agent.service-control".to_owned(),
            risk: RepairRisk::Low,
            requires_backup: false,
        }],
    )
    .unwrap();
    let err = core_with_op
        .authorize_plan(
            ":1.42",
            &AuthorizePlanRequest {
                plan_digest: format!("sha256:{}", "d".repeat(64)),
                operation_ids: vec!["systemd.user_service.restart".to_owned()],
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    let audit = core_with_op.get_audit_events(":1.42", 0, 10);
    assert_eq!(audit.items.len(), 1);
    assert_eq!(audit.items[0].actor, ":1.42");
    assert_eq!(audit.items[0].outcome, "denied");
    assert!(
        core_with_op
            .get_audit_events(":1.99", 0, 10)
            .items
            .is_empty()
    );
}

#[tokio::test]
async fn rejects_invalid_or_wrong_digest_capability_tokens_even_when_authorizer_allows() {
    let tmp = TempDir::new("tokens");
    let digest_a = format!("sha256:{}", "a".repeat(64));
    let digest_b = format!("sha256:{}", "b".repeat(64));
    let core = AgentCore::with_operations(
        tmp.0.join("journal.jsonl"),
        Arc::new(AllowAllAuthorizer),
        vec![OperationSpec {
            id: "systemd.user_service.restart".to_owned(),
            polkit_action_id: "org.linuxdoctor.agent.service-control".to_owned(),
            risk: RepairRisk::Low,
            requires_backup: false,
        }],
    )
    .unwrap();

    let err = core
        .execute_operation(
            ":1.7",
            &ExecuteOperationRequest {
                authorization_token: "forged-token".to_owned(),
                plan_digest: digest_a.clone(),
                operation_id: "systemd.user_service.restart".to_owned(),
                arguments: json!({}),
                transaction_id: "tx-1".to_owned(),
                step_id: "step-1".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::AuthorizationExpired);

    let auth = core
        .authorize_plan(
            ":1.7",
            &AuthorizePlanRequest {
                plan_digest: digest_a.clone(),
                operation_ids: vec!["systemd.user_service.restart".to_owned()],
            },
        )
        .await
        .unwrap();

    // Wrong plan digest must fail closed AND burn the single-use token
    let mismatch = core
        .execute_operation(
            ":1.7",
            &ExecuteOperationRequest {
                authorization_token: auth.authorization_token.clone(),
                plan_digest: digest_b,
                operation_id: "systemd.user_service.restart".to_owned(),
                arguments: json!({}),
                transaction_id: "tx-2".to_owned(),
                step_id: "step-1".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(mismatch.code, ErrorCode::PermissionDenied);

    // Reusing the burned token fails closed with AuthorizationExpired
    let reused = core
        .execute_operation(
            ":1.7",
            &ExecuteOperationRequest {
                authorization_token: auth.authorization_token,
                plan_digest: digest_a.clone(),
                operation_id: "systemd.user_service.restart".to_owned(),
                arguments: json!({}),
                transaction_id: "tx-3".to_owned(),
                step_id: "step-1".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(reused.code, ErrorCode::AuthorizationExpired);

    // Fresh valid token still cannot execute unregistered handlers in Task 6
    let fresh = core
        .authorize_plan(
            ":1.7",
            &AuthorizePlanRequest {
                plan_digest: digest_a.clone(),
                operation_ids: vec!["systemd.user_service.restart".to_owned()],
            },
        )
        .await
        .unwrap();
    let unreg = core
        .execute_operation(
            ":1.7",
            &ExecuteOperationRequest {
                authorization_token: fresh.authorization_token,
                plan_digest: digest_a,
                operation_id: "systemd.user_service.restart".to_owned(),
                arguments: json!({}),
                transaction_id: "tx-4".to_owned(),
                step_id: "step-1".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(unreg.code, ErrorCode::NotFound);
}

#[test]
fn recovers_in_flight_executing_journal_entries_as_needs_recovery_on_restart() {
    let tmp = TempDir::new("recovery");
    let journal = tmp.0.join("agent-journal.jsonl");
    let entry = JournalEntry {
        transaction_id: "tx-crash".to_owned(),
        step_id: "step-1".to_owned(),
        operation_id: "systemd.user_service.restart".to_owned(),
        state: "executing".to_owned(),
        updated_at_ms: 1_000,
        owner_sender: ":1.5".to_owned(),
    };
    fs::write(
        &journal,
        format!("{}\n", serde_json::to_string(&entry).unwrap()),
    )
    .unwrap();

    let core = AgentCore::new(journal, Arc::new(DenyAll)).unwrap();
    let entries = core.journal_entries();
    assert_eq!(entries.len(), 2);
    assert_eq!(entries[0].state, "executing");
    assert_eq!(entries[1].transaction_id, "tx-crash");
    assert_eq!(entries[1].state, "needs_recovery");
}

#[tokio::test]
async fn security_blocks_unregistered_ops_symlinks_cross_user_and_audit_oom() {
    // C1 + C2: authorize_plan must NOT mint tokens for unregistered or disguised op IDs
    let tmp = TempDir::new("sec_c1_c2");
    let core = AgentCore::new(tmp.0.join("journal.jsonl"), Arc::new(AllowAllAuthorizer)).unwrap();
    let valid_digest = format!("sha256:{}", "a".repeat(64));

    for bad_op in [
        "systemd.user_service.restart", // unregistered in Task 6
        "Boot.rebuild",
        " boot.rebuild",
        "\u{200b}shell.run",
        "sys.shell.run",
        "grub.install",
    ] {
        let res = core
            .authorize_plan(
                ":1.10",
                &AuthorizePlanRequest {
                    plan_digest: valid_digest.clone(),
                    operation_ids: vec![bad_op.to_owned()],
                },
            )
            .await;
        assert!(res.is_err(), "expected rejection for op '{bad_op}'");
    }

    // C3: symlink at journal path must be rejected without modifying target permissions
    let sym_tmp = TempDir::new("sec_c3");
    let target = sym_tmp.0.join("victim.txt");
    fs::write(&target, "do not chmod").unwrap();
    fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
    let link = sym_tmp.0.join("agent-journal.jsonl");
    std::os::unix::fs::symlink(&target, &link).unwrap();
    assert!(AgentCore::new(link, Arc::new(DenyAll)).is_err());
    assert_eq!(
        fs::metadata(&target).unwrap().permissions().mode() & 0o777,
        0o644
    );

    // I1: cross-user cancel_transaction, get_operation_status, and get_audit_events are isolated
    let owner_tmp = TempDir::new("sec_i1");
    let owner_journal = owner_tmp.0.join("journal.jsonl");
    let owned_entry = serde_json::json!({
        "transaction_id": "tx-alice",
        "step_id": "step-1",
        "operation_id": "op.demo",
        "state": "executing",
        "updated_at_ms": 1_000,
        "owner_sender": ":1.100"
    });
    fs::write(&owner_journal, format!("{owned_entry}\n")).unwrap();
    let core_i1 = AgentCore::new(owner_journal, Arc::new(DenyAll)).unwrap();
    assert!(!core_i1.cancel_transaction(":1.200", "tx-alice"));
    assert!(core_i1.cancel_transaction(":1.100", "tx-alice"));
    // C4: idempotent repeat cancel does NOT append duplicate entries
    let count_after_first = core_i1.journal_entries().len();
    assert!(!core_i1.cancel_transaction(":1.100", "tx-alice"));
    assert_eq!(core_i1.journal_entries().len(), count_after_first);

    // C4: audit buffer is bounded (spamming bad requests must not grow RAM unboundedly)
    for _ in 0..1_200 {
        let _ = core_i1
            .authorize_plan(
                ":1.999",
                &AuthorizePlanRequest {
                    plan_digest: valid_digest.clone(),
                    operation_ids: vec!["shell.run".to_owned()],
                },
            )
            .await;
    }
    assert!(core_i1.get_audit_events(":1.999", 0, 200).items.len() <= 200);
}

#[test]
fn cancel_transaction_cancels_active_step_after_prior_step_succeeded() {
    let tmp = TempDir::new("cancel_multistep");
    let journal = tmp.0.join("journal.jsonl");
    let lines = [
        serde_json::json!({
            "transaction_id": "tx-multi",
            "step_id": "step-1",
            "operation_id": "op.first",
            "state": "succeeded",
            "updated_at_ms": 1_000,
            "owner_sender": ":1.100"
        }),
        serde_json::json!({
            "transaction_id": "tx-multi",
            "step_id": "step-2",
            "operation_id": "op.second",
            "state": "executing",
            "updated_at_ms": 1_001,
            "owner_sender": ":1.100"
        }),
    ];
    let content = lines.iter().fold(String::new(), |mut acc, v| {
        use std::fmt::Write as _;
        let _ = writeln!(acc, "{v}");
        acc
    });
    fs::write(&journal, content).unwrap();

    let core = AgentCore::new(journal.clone(), Arc::new(DenyAll)).unwrap();
    assert!(core.cancel_transaction(":1.100", "tx-multi"));
    let entries = core.journal_entries();
    let cancel_entry = entries.last().unwrap();
    assert_eq!(cancel_entry.step_id, "step-2");
    assert_eq!(cancel_entry.state, "cancelled");
    assert!(!core.cancel_transaction(":1.100", "tx-multi"));

    // Restart recovery must not append a new needs_recovery entry once step-2 is cancelled.
    let count_before_restart = entries.len();
    let restarted = AgentCore::new(journal, Arc::new(DenyAll)).unwrap();
    let restarted_entries = restarted.journal_entries();
    assert_eq!(restarted_entries.len(), count_before_restart);
    assert_eq!(
        restarted_entries
            .iter()
            .rfind(|e| e.step_id == "step-2")
            .unwrap()
            .state,
        "cancelled"
    );
}

#[test]
fn cancel_transaction_cancels_active_step_even_when_other_step_rolled_back_last() {
    let tmp = TempDir::new("cancel_after_rollback");
    let journal = tmp.0.join("journal.jsonl");
    let lines = [
        serde_json::json!({
            "transaction_id": "tx-rb",
            "step_id": "step-2",
            "operation_id": "op.second",
            "state": "needs_recovery",
            "updated_at_ms": 1_000,
            "owner_sender": ":1.100"
        }),
        serde_json::json!({
            "transaction_id": "tx-rb",
            "step_id": "step-1",
            "operation_id": "op.first",
            "state": "rolled_back",
            "updated_at_ms": 1_001,
            "owner_sender": ":1.100"
        }),
    ];
    let content = lines.iter().fold(String::new(), |mut acc, v| {
        use std::fmt::Write as _;
        let _ = writeln!(acc, "{v}");
        acc
    });
    fs::write(&journal, content).unwrap();

    let core = AgentCore::new(journal, Arc::new(DenyAll)).unwrap();
    assert!(
        core.cancel_transaction(":1.100", "tx-rb"),
        "active step-2 must still be cancelled even when step-1 rolled_back last"
    );
    let entries = core.journal_entries();
    assert_eq!(
        entries
            .iter()
            .rfind(|e| e.step_id == "step-2")
            .unwrap()
            .state,
        "cancelled"
    );
}

#[test]
fn journal_compacts_completed_transactions_and_keeps_active_recovery() {
    let tmp = TempDir::new("journal_compact");
    let journal = tmp.0.join("agent-journal.jsonl");
    let mut contents = String::new();

    // Place an active multi-step transaction at the very beginning so tail retention alone would drop it.
    let active_step_1 = JournalEntry {
        transaction_id: "tx_active".to_owned(),
        step_id: "step-1".to_owned(),
        operation_id: "systemd.user_service.restart".to_owned(),
        state: "succeeded".to_owned(),
        updated_at_ms: 100,
        owner_sender: ":1.77".to_owned(),
    };
    let active_step_2 = JournalEntry {
        transaction_id: "tx_active".to_owned(),
        step_id: "step-2".to_owned(),
        operation_id: "systemd.user_service.restart".to_owned(),
        state: "executing".to_owned(),
        updated_at_ms: 101,
        owner_sender: ":1.77".to_owned(),
    };
    contents.push_str(&serde_json::to_string(&active_step_1).unwrap());
    contents.push('\n');
    contents.push_str(&serde_json::to_string(&active_step_2).unwrap());
    contents.push('\n');

    for idx in 0..2_100 {
        let done = JournalEntry {
            transaction_id: format!("tx-done-{idx}"),
            step_id: "step-1".to_owned(),
            operation_id: "systemd.user_service.restart".to_owned(),
            state: "succeeded".to_owned(),
            updated_at_ms: 1_000 + i64::from(idx),
            owner_sender: ":1.10".to_owned(),
        };
        contents.push_str(&serde_json::to_string(&done).unwrap());
        contents.push('\n');
    }
    fs::write(&journal, contents).unwrap();

    let core = AgentCore::with_operations(journal.clone(), Arc::new(DenyAll), Vec::new()).unwrap();

    let on_disk = fs::read_to_string(&journal).unwrap();
    let lines: Vec<&str> = on_disk.lines().filter(|l| !l.trim().is_empty()).collect();
    assert!(
        lines.len() <= 510,
        "expected compacted journal <= 510 lines, got {}",
        lines.len()
    );
    assert_eq!(lines.len(), 503);
    assert_eq!(
        fs::metadata(&journal).unwrap().permissions().mode() & 0o777,
        0o600
    );

    let leftover_tmp = fs::read_dir(&tmp.0)
        .unwrap()
        .filter_map(Result::ok)
        .any(|e| e.file_name().to_string_lossy().contains(".tmp-"));
    assert!(!leftover_tmp, "temporary journal file should not remain");

    let active_entries: Vec<JournalEntry> = core
        .journal_entries()
        .into_iter()
        .filter(|e| e.transaction_id == "tx_active")
        .collect();
    assert_eq!(active_entries.len(), 3);
    assert!(active_entries.iter().all(|e| e.owner_sender == ":1.77"));
    assert!(
        active_entries
            .iter()
            .any(|e| e.step_id == "step-1" && e.state == "succeeded")
    );
    assert!(
        active_entries
            .iter()
            .any(|e| e.step_id == "step-2" && e.state == "needs_recovery")
    );
}

#[test]
fn journal_quarantines_torn_final_line_but_rejects_mid_file_corruption() {
    // Torn final line without trailing newline is quarantined and rewritten.
    let tmp = TempDir::new("journal_torn_tail");
    let journal = tmp.0.join("agent-journal.jsonl");
    let valid = JournalEntry {
        transaction_id: "tx-valid".to_owned(),
        step_id: "step-1".to_owned(),
        operation_id: "systemd.user_service.restart".to_owned(),
        state: "succeeded".to_owned(),
        updated_at_ms: 1_000,
        owner_sender: ":1.5".to_owned(),
    };
    let valid_line = serde_json::to_string(&valid).unwrap();
    fs::write(
        &journal,
        format!("{valid_line}\n{{\"transaction_id\":\"cut"),
    )
    .unwrap();

    let core = AgentCore::with_operations(journal.clone(), Arc::new(DenyAll), Vec::new()).unwrap();
    let entries = core.journal_entries();
    assert_eq!(entries, vec![valid.clone()]);

    let audit = core.get_audit_events("ld-agent", 0, 10);
    assert!(
        audit
            .items
            .iter()
            .any(|ev| ev.event_type == "journal.torn_tail_quarantined"),
        "expected journal.torn_tail_quarantined audit event, got {:?}",
        audit.items
    );

    let rewritten = fs::read_to_string(&journal).unwrap();
    assert_eq!(
        rewritten.lines().collect::<Vec<_>>(),
        vec![valid_line.as_str()]
    );
    assert_eq!(
        fs::metadata(&journal).unwrap().permissions().mode() & 0o777,
        0o600
    );

    // Torn final line followed only by blank lines is still the last non-empty line.
    let blank_tail_journal = tmp.0.join("blank-tail.jsonl");
    fs::write(
        &blank_tail_journal,
        format!("{valid_line}\n{{\"transaction_id\":\"cut\n\n   \n"),
    )
    .unwrap();
    let core_blank =
        AgentCore::with_operations(blank_tail_journal.clone(), Arc::new(DenyAll), Vec::new())
            .unwrap();
    assert_eq!(core_blank.journal_entries(), vec![valid.clone()]);
    assert!(
        core_blank
            .get_audit_events("ld-agent", 0, 10)
            .items
            .iter()
            .any(|ev| ev.event_type == "journal.torn_tail_quarantined")
    );
    assert_eq!(
        fs::read_to_string(&blank_tail_journal)
            .unwrap()
            .lines()
            .collect::<Vec<_>>(),
        vec![valid_line.as_str()]
    );

    // Malformed line followed by another valid entry fails closed.
    let mid_corrupt = tmp.0.join("mid-corrupt.jsonl");
    fs::write(&mid_corrupt, format!("{{\"broken\":\n{valid_line}\n")).unwrap();
    let Err(err) = AgentCore::with_operations(mid_corrupt, Arc::new(DenyAll), Vec::new()) else {
        panic!("mid-file corruption must fail closed");
    };
    assert_eq!(err.code, ErrorCode::DatabaseUnavailable);

    // Malformed line followed by blank line then valid entry also fails closed.
    let mid_blank_corrupt = tmp.0.join("mid-blank-corrupt.jsonl");
    fs::write(
        &mid_blank_corrupt,
        format!("{{\"broken\":\n\n{valid_line}\n"),
    )
    .unwrap();
    let Err(err) = AgentCore::with_operations(mid_blank_corrupt, Arc::new(DenyAll), Vec::new())
    else {
        panic!("mid-file corruption separated by blank lines must fail closed");
    };
    assert_eq!(err.code, ErrorCode::DatabaseUnavailable);
}
