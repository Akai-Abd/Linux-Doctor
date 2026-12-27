//! Security, authorization, token, journal-recovery, and D-Bus boundary tests for `ld-agent`.

use async_trait::async_trait;
use ld_agent::{AgentCore, AuthorizationDecision, Authorizer, JournalEntry};
use ld_agent_protocol::{
    AuthorizePlanRequest, CheckOperationRequest, ExecuteOperationRequest, PROTOCOL_VERSION,
};
use ld_domain::ErrorCode;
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

    // Polkit denial fails closed and emits an audit event keyed to bus sender
    let err = core
        .authorize_plan(
            ":1.42",
            &AuthorizePlanRequest {
                plan_digest: "sha256:deadbeef".to_owned(),
                operation_ids: vec!["systemd.user_service.restart".to_owned()],
            },
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);

    let audit = core.get_audit_events(0, 10);
    assert_eq!(audit.items.len(), 1);
    assert_eq!(audit.items[0].actor, ":1.42");
    assert_eq!(audit.items[0].outcome, "denied");
}

#[tokio::test]
async fn rejects_invalid_or_wrong_digest_capability_tokens_even_when_authorizer_allows() {
    let tmp = TempDir::new("tokens");
    let core = AgentCore::new(tmp.0.join("journal.jsonl"), Arc::new(AllowAllAuthorizer)).unwrap();

    let err = core
        .execute_operation(
            ":1.7",
            &ExecuteOperationRequest {
                authorization_token: "forged-token".to_owned(),
                plan_digest: "sha256:1111".to_owned(),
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
                plan_digest: "sha256:aaaa".to_owned(),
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
                plan_digest: "sha256:bbbb".to_owned(),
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
                plan_digest: "sha256:aaaa".to_owned(),
                operation_id: "systemd.user_service.restart".to_owned(),
                arguments: json!({}),
                transaction_id: "tx-3".to_owned(),
                step_id: "step-1".to_owned(),
            },
        )
        .await
        .unwrap_err();
    assert_eq!(reused.code, ErrorCode::AuthorizationExpired);

    // Fresh valid token still cannot execute unregistered operations in Task 6
    let fresh = core
        .authorize_plan(
            ":1.7",
            &AuthorizePlanRequest {
                plan_digest: "sha256:aaaa".to_owned(),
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
                plan_digest: "sha256:aaaa".to_owned(),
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
