//! Real system D-Bus client harness for the disposable QEMU/KVM Ubuntu 24.04 LTS VM tests (T1-T7).
//!
//! Invoked strictly inside the disposable VM by `tests/vm/run_polkit_vm_tests.sh`. Never prints
//! capability tokens or private keys.

use ed25519_dalek::{Signer as _, SigningKey};
use ld_agent_client::{AgentClient, DbusAgentClient};
use ld_agent_protocol::{
    AuthorizePlanRequest, ExecuteOperationRequest, PROTOCOL_VERSION, RollbackOperationRequest,
};
use ld_domain::{ErrorCode, InitSystem, RepairRisk, ReviewStatus, UnixMillis};
use ld_playbooks::{
    BackupRequirement, Ed25519SignatureVerifier, PlatformTarget, Playbook, PlaybookPlatforms,
    PlaybookSignature, PlaybookStep, TrustStore, TrustedKey, canonical_playbook_payload,
    compute_plan_digest, validate_playbook,
};
use serde_json::{Value, json};
use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::process::ExitCode;
use uuid::Uuid;

const WIREPLUMBER_PATH: &str = "/etc/wireplumber/wireplumber.conf";
const T5_MUTATED_CONTENT: &str = "# vm-test-t5-mutated\n";
const T3_ORIGINAL_CONTENT: &str = "# vm-test-original-v1\n";

const EXPECTED_CAPABILITIES: &[&str] = &[
    "boot.initramfs.rebuild",
    "file.apply_config_edit",
    "file.apply_fstab_edit",
    "file.backup_config",
    "file.restore_config_backup",
    "network.dns.flush_cache",
    "systemd.system_service.restart",
];

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd] if cmd == "info" => run_info().await,
        [cmd] if cmd == "t1" => run_t1_polkit_denied().await,
        [cmd] if cmd == "t2" => run_t2_ed25519_and_dbus().await,
        [cmd] if cmd == "t3-backup" => run_t3_backup().await,
        [cmd, backup_id] if cmd == "t3-restore" => run_t3_restore(backup_id).await,
        [cmd] if cmd == "t4" => run_t4_verify().await,
        [cmd, tx_id] if cmd == "t4-cross-user" => run_t4_cross_user(tx_id).await,
        [cmd] if cmd == "t5" => run_t5_multiset_and_rollback().await,
        [cmd] if cmd == "t7-symlink" => run_t7_symlink(None).await,
        [cmd, backup_id] if cmd == "t7-symlink" => run_t7_symlink(Some(backup_id)).await,
        _ => Err(
            "usage: polkit_vm_client <info|t1|t2|t3-backup|t3-restore ID|t4|t4-cross-user TX|t5|t7-symlink [ID]>".to_owned(),
        ),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(msg) => {
            eprintln!("FAIL: {msg}");
            ExitCode::FAILURE
        }
    }
}

async fn connect_client() -> Result<DbusAgentClient, String> {
    DbusAgentClient::connect_system()
        .await
        .map_err(|err| format!("connect_system failed: {:?}: {}", err.code, err.message))
}

fn encode_hex(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn sample_platform() -> PlatformTarget {
    PlatformTarget {
        distro_id: "ubuntu".to_owned(),
        architecture: "x86_64".to_owned(),
        init_system: InitSystem::Systemd,
        kernel_version: Some("6.8.0".to_owned()),
    }
}

fn sample_backup_playbook() -> Playbook {
    Playbook {
        id: "vm.config.backup".to_owned(),
        version: "1.0.0".to_owned(),
        title: "Backup WirePlumber Config".to_owned(),
        description: "Disposable VM verification playbook for file.backup_config.".to_owned(),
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
            id: "step-backup-1".to_owned(),
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "wireplumber_conf" }),
            timeout_seconds: 30,
            preconditions: Vec::new(),
            backup: BackupRequirement::None,
            verify: None,
            rollback: None,
        }],
        signature: None,
    }
}

fn make_plan_digest(ops: &[&str]) -> String {
    let mut playbook = sample_backup_playbook();
    playbook.operations = ops
        .iter()
        .enumerate()
        .map(|(idx, op)| PlaybookStep {
            id: format!("step-{idx}"),
            operation_id: (*op).to_owned(),
            arguments: json!({}),
            timeout_seconds: 30,
            preconditions: Vec::new(),
            backup: BackupRequirement::None,
            verify: None,
            rollback: None,
        })
        .collect();
    let step_ids: Vec<String> = playbook.operations.iter().map(|s| s.id.clone()).collect();
    compute_plan_digest(&playbook, &step_ids).expect("plan digest")
}

fn extract_backup_id(handle: Option<&Value>) -> Result<String, String> {
    handle
        .and_then(|v| v.get("backup_id"))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("missing backup_id in rollback_handle: {handle:?}"))
}

async fn run_info() -> Result<(), String> {
    let client = connect_client().await?;
    let info = client
        .get_agent_info()
        .await
        .map_err(|e| format!("get_agent_info failed: {:?}: {}", e.code, e.message))?;
    if info.protocol_version != PROTOCOL_VERSION {
        return Err(format!(
            "unexpected protocol_version: {}",
            info.protocol_version
        ));
    }
    let expected: Vec<String> = EXPECTED_CAPABILITIES
        .iter()
        .map(|s| (*s).to_owned())
        .collect();
    if info.capabilities != expected {
        return Err(format!(
            "unexpected capabilities: got {:?}, expected {:?}",
            info.capabilities, expected
        ));
    }
    println!(
        "INFO ok protocol={} version={} caps={}",
        info.protocol_version,
        info.agent_version,
        info.capabilities.join(",")
    );
    Ok(())
}

async fn run_t1_polkit_denied() -> Result<(), String> {
    let client = connect_client().await?;
    run_info().await?;

    for op in [
        "file.backup_config",
        "systemd.system_service.restart",
        "network.dns.flush_cache",
    ] {
        let req = AuthorizePlanRequest {
            plan_digest: make_plan_digest(&[op]),
            operation_ids: vec![op.to_owned()],
        };
        match client.authorize_plan(req).await {
            Err(err) if err.code == ErrorCode::PermissionDenied => {
                println!("T1 denied op={op} code={:?}", err.code);
            }
            Err(err) => {
                return Err(format!(
                    "expected PermissionDenied for {op}, got {:?}: {}",
                    err.code, err.message
                ));
            }
            Ok(_) => {
                return Err(format!(
                    "Polkit unexpectedly authorized {op} without any rule!"
                ));
            }
        }
    }

    let audit = client
        .get_audit_events(0, 50)
        .await
        .map_err(|e| format!("get_audit_events failed: {:?}: {}", e.code, e.message))?;
    let denied_count = audit
        .items
        .iter()
        .filter(|ev| ev.event_type == "authorization.denied" && ev.outcome == "denied")
        .count();
    if denied_count < 3 {
        return Err(format!(
            "expected >=3 authorization.denied audit events, got {denied_count} (total={})",
            audit.items.len()
        ));
    }
    println!("T1 PASS denied_audit_events={denied_count}");
    Ok(())
}

async fn run_t2_ed25519_and_dbus() -> Result<(), String> {
    let now = UnixMillis(1_766_880_000_000);
    let expires = UnixMillis(1_900_000_000_000);
    let seed = *Uuid::new_v4().as_bytes();
    let mut key_bytes = [0u8; 32];
    key_bytes[..16].copy_from_slice(&seed);
    key_bytes[16..].copy_from_slice(Uuid::new_v4().as_bytes());
    let key = SigningKey::from_bytes(&key_bytes);

    let trust_store = TrustStore::new([TrustedKey {
        key_id: "vm-ephemeral-2026".to_owned(),
        algorithm: "ed25519".to_owned(),
        public_key_hex: encode_hex(key.verifying_key().as_bytes()),
        revoked: false,
        expires_at: expires,
    }])
    .map_err(|e| format!("trust store error: {:?}: {}", e.code, e.message))?;

    let mut playbook = sample_backup_playbook();
    let payload = canonical_playbook_payload(&playbook)
        .map_err(|e| format!("canonical payload failed: {:?}: {}", e.code, e.message))?;
    let sig = key.sign(&payload);
    playbook.signature = Some(PlaybookSignature {
        key_id: "vm-ephemeral-2026".to_owned(),
        algorithm: "ed25519".to_owned(),
        signature_hex: encode_hex(&sig.to_bytes()),
        signed_at: now,
    });

    // Empty trust store must fail closed.
    let empty_err = validate_playbook(
        &playbook,
        &sample_platform(),
        EXPECTED_CAPABILITIES,
        &Ed25519SignatureVerifier,
        &TrustStore::default(),
        now,
    )
    .expect_err("empty trust store must fail closed");
    if empty_err.code != ErrorCode::PlaybookInvalid {
        return Err(format!(
            "expected PlaybookInvalid for empty trust store, got {:?}",
            empty_err.code
        ));
    }

    // Valid ephemeral signature must pass.
    let validated = validate_playbook(
        &playbook,
        &sample_platform(),
        EXPECTED_CAPABILITIES,
        &Ed25519SignatureVerifier,
        &trust_store,
        now,
    )
    .map_err(|e| {
        format!(
            "valid signed playbook rejected: {:?}: {}",
            e.code, e.message
        )
    })?;

    // Tampered playbook must be rejected.
    let mut tampered = playbook.clone();
    tampered.title.push_str(" (tampered)");
    let tampered_err = validate_playbook(
        &tampered,
        &sample_platform(),
        EXPECTED_CAPABILITIES,
        &Ed25519SignatureVerifier,
        &trust_store,
        now,
    )
    .expect_err("tampered playbook must fail");
    if tampered_err.code != ErrorCode::PlaybookInvalid {
        return Err(format!(
            "expected PlaybookInvalid for tampered playbook, got {:?}",
            tampered_err.code
        ));
    }

    let client = connect_client().await?;
    let auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: validated.plan_digest.clone(),
            operation_ids: vec!["file.backup_config".to_owned()],
        })
        .await
        .map_err(|e| format!("T2 authorize_plan failed: {:?}: {}", e.code, e.message))?;

    let tx_id = Uuid::new_v4().to_string();
    let step_id = Uuid::new_v4().to_string();
    let exec = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest: validated.plan_digest,
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "wireplumber_conf" }),
            transaction_id: tx_id,
            step_id,
        })
        .await
        .map_err(|e| format!("T2 execute_operation failed: {:?}: {}", e.code, e.message))?;

    let backup_id = extract_backup_id(exec.rollback_handle.as_ref())?;
    println!(
        "T2 PASS ed25519_ok=true tampered_rejected=true empty_store_rejected=true backup_id={backup_id}"
    );
    Ok(())
}

async fn run_t3_backup() -> Result<(), String> {
    let client = connect_client().await?;
    let plan_digest = make_plan_digest(&["file.backup_config"]);
    let auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: plan_digest.clone(),
            operation_ids: vec!["file.backup_config".to_owned()],
        })
        .await
        .map_err(|e| format!("T3 authorize backup failed: {:?}: {}", e.code, e.message))?;
    let exec = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest,
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "wireplumber_conf" }),
            transaction_id: Uuid::new_v4().to_string(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .map_err(|e| format!("T3 execute backup failed: {:?}: {}", e.code, e.message))?;
    let backup_id = extract_backup_id(exec.rollback_handle.as_ref())?;
    let checksum = exec
        .rollback_handle
        .as_ref()
        .and_then(|v| v.get("checksum_sha256"))
        .and_then(Value::as_str)
        .ok_or_else(|| "missing checksum_sha256".to_owned())?;
    println!("BACKUP_ID={backup_id}");
    println!("BACKUP_SHA={checksum}");
    Ok(())
}

async fn run_t3_restore(backup_id: &str) -> Result<(), String> {
    let client = connect_client().await?;
    let plan_digest = make_plan_digest(&["file.restore_config_backup"]);
    let auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: plan_digest.clone(),
            operation_ids: vec!["file.restore_config_backup".to_owned()],
        })
        .await
        .map_err(|e| format!("T3 authorize restore failed: {:?}: {}", e.code, e.message))?;
    let tx_id = Uuid::new_v4().to_string();
    let _exec = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest,
            operation_id: "file.restore_config_backup".to_owned(),
            arguments: json!({ "backup_id": backup_id }),
            transaction_id: tx_id.clone(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .map_err(|e| format!("T3 execute restore failed: {:?}: {}", e.code, e.message))?;

    let verified = client
        .verify_operation(
            tx_id,
            "file.restore_config_backup".to_owned(),
            json!({ "backup_id": backup_id }),
        )
        .await
        .map_err(|e| format!("T3 verify restore failed: {:?}: {}", e.code, e.message))?;
    if !verified {
        return Err("T3 verify_operation returned false for restore".to_owned());
    }
    println!("T3_RESTORE PASS verified=true backup_id={backup_id}");
    Ok(())
}

async fn run_t4_verify() -> Result<(), String> {
    let client = connect_client().await?;
    let ops = ["file.backup_config", "network.dns.flush_cache"];
    let plan_digest = make_plan_digest(&ops);
    let auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: plan_digest.clone(),
            operation_ids: ops.iter().map(|s| (*s).to_owned()).collect(),
        })
        .await
        .map_err(|e| format!("T4 authorize failed: {:?}: {}", e.code, e.message))?;

    let tx_backup = Uuid::new_v4().to_string();
    let _ = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token.clone(),
            plan_digest: plan_digest.clone(),
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "wireplumber_conf" }),
            transaction_id: tx_backup.clone(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .map_err(|e| format!("T4 backup execute failed: {:?}: {}", e.code, e.message))?;

    let backup_verified = client
        .verify_operation(
            tx_backup.clone(),
            "file.backup_config".to_owned(),
            json!({ "config_id": "wireplumber_conf" }),
        )
        .await
        .map_err(|e| format!("T4 backup verify failed: {:?}: {}", e.code, e.message))?;
    if !backup_verified {
        return Err("T4 verify_operation(file.backup_config) returned false".to_owned());
    }

    let tx_dns = Uuid::new_v4().to_string();
    let _ = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest,
            operation_id: "network.dns.flush_cache".to_owned(),
            arguments: json!({ "backend_id": "systemd-resolved" }),
            transaction_id: tx_dns.clone(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .map_err(|e| format!("T4 dns flush execute failed: {:?}: {}", e.code, e.message))?;

    match client
        .verify_operation(
            tx_dns,
            "network.dns.flush_cache".to_owned(),
            json!({ "backend_id": "systemd-resolved" }),
        )
        .await
    {
        Err(err) if err.code == ErrorCode::CapabilityUnavailable => {}
        other => {
            return Err(format!(
                "expected CapabilityUnavailable for network.dns.flush_cache verify, got {other:?}"
            ));
        }
    }

    println!("T4_OWNER PASS backup_verified=true dns_verify=CapabilityUnavailable");
    println!("TX_BACKUP={tx_backup}");
    Ok(())
}

async fn run_t4_cross_user(tx_id: &str) -> Result<(), String> {
    let client = connect_client().await?;
    match client
        .verify_operation(
            tx_id.to_owned(),
            "file.backup_config".to_owned(),
            json!({ "config_id": "wireplumber_conf" }),
        )
        .await
    {
        Err(err) if err.code == ErrorCode::PermissionDenied => {}
        other => {
            return Err(format!(
                "expected PermissionDenied for cross-user verify_operation, got {other:?}"
            ));
        }
    }

    let status = client
        .get_operation_status(tx_id.to_owned())
        .await
        .map_err(|e| format!("get_operation_status failed: {:?}: {}", e.code, e.message))?;
    let entry_count = status
        .get("entries")
        .and_then(Value::as_array)
        .map_or(usize::MAX, Vec::len);
    if entry_count != 0 {
        return Err(format!(
            "cross-user get_operation_status leaked {entry_count} entries"
        ));
    }

    println!("T4_CROSS_USER PASS verify=PermissionDenied status_entries=0");
    Ok(())
}

async fn run_t5_multiset_and_rollback() -> Result<(), String> {
    let client = connect_client().await?;
    run_t5a_repeated_step(&client).await?;
    run_t5b_distinct_and_rollback(&client).await?;
    println!(
        "T5 PASS repeated_2x_ok=true replay_rejected=true distinct_rollback_ok=true rollback_replay_rejected=true"
    );
    Ok(())
}

async fn run_t5a_repeated_step(client: &DbusAgentClient) -> Result<(), String> {
    // T5a: One token executes two repeated file.backup_config steps, rejects 3rd replay.
    let ops_a = ["file.backup_config", "file.backup_config"];
    let digest_a = make_plan_digest(&ops_a);
    let auth_a = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: digest_a.clone(),
            operation_ids: ops_a.iter().map(|s| (*s).to_owned()).collect(),
        })
        .await
        .map_err(|e| format!("T5a authorize failed: {:?}: {}", e.code, e.message))?;

    for idx in 1..=2 {
        let _ = client
            .execute_operation(ExecuteOperationRequest {
                authorization_token: auth_a.authorization_token.clone(),
                plan_digest: digest_a.clone(),
                operation_id: "file.backup_config".to_owned(),
                arguments: json!({ "config_id": "wireplumber_conf" }),
                transaction_id: Uuid::new_v4().to_string(),
                step_id: Uuid::new_v4().to_string(),
            })
            .await
            .map_err(|e| format!("T5a step {idx} failed: {:?}: {}", e.code, e.message))?;
    }

    match client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth_a.authorization_token,
            plan_digest: digest_a,
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "wireplumber_conf" }),
            transaction_id: Uuid::new_v4().to_string(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
    {
        Err(err)
            if matches!(
                err.code,
                ErrorCode::AuthorizationExpired | ErrorCode::PermissionDenied
            ) =>
        {
            Ok(())
        }
        other => Err(format!("T5a expected replay rejection, got {other:?}")),
    }
}

async fn run_t5b_distinct_and_rollback(client: &DbusAgentClient) -> Result<(), String> {
    // T5b: One token executes two distinct steps (backup + restore) and rolls back cleanly.
    let ops_b = ["file.backup_config", "file.restore_config_backup"];
    let digest_b = make_plan_digest(&ops_b);
    let auth_b = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: digest_b.clone(),
            operation_ids: ops_b.iter().map(|s| (*s).to_owned()).collect(),
        })
        .await
        .map_err(|e| format!("T5b authorize failed: {:?}: {}", e.code, e.message))?;

    let backup_exec = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth_b.authorization_token.clone(),
            plan_digest: digest_b.clone(),
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "wireplumber_conf" }),
            transaction_id: Uuid::new_v4().to_string(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .map_err(|e| format!("T5b backup failed: {:?}: {}", e.code, e.message))?;
    let backup_id = extract_backup_id(backup_exec.rollback_handle.as_ref())?;

    // Mutate file as owner (uid 1001) before restoring v1.
    fs::write(Path::new(WIREPLUMBER_PATH), T5_MUTATED_CONTENT)
        .map_err(|e| format!("T5b owner mutate failed: {e}"))?;

    let tx_restore = Uuid::new_v4().to_string();
    let restore_exec = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth_b.authorization_token.clone(),
            plan_digest: digest_b.clone(),
            operation_id: "file.restore_config_backup".to_owned(),
            arguments: json!({ "backup_id": backup_id }),
            transaction_id: tx_restore.clone(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .map_err(|e| format!("T5b restore failed: {:?}: {}", e.code, e.message))?;

    let after_restore = fs::read_to_string(Path::new(WIREPLUMBER_PATH))
        .map_err(|e| format!("T5b read after restore failed: {e}"))?;
    if after_restore != T3_ORIGINAL_CONTENT {
        return Err(format!(
            "T5b unexpected content after restore: {after_restore:?}"
        ));
    }

    let rollback_handle = restore_exec
        .rollback_handle
        .ok_or_else(|| "T5b missing restore rollback_handle".to_owned())?;
    client
        .rollback_operation(RollbackOperationRequest {
            authorization_token: auth_b.authorization_token.clone(),
            plan_digest: digest_b.clone(),
            transaction_id: tx_restore.clone(),
            operation_id: "file.restore_config_backup".to_owned(),
            handle: rollback_handle.clone(),
        })
        .await
        .map_err(|e| format!("T5b rollback failed: {:?}: {}", e.code, e.message))?;

    let after_rollback = fs::read_to_string(Path::new(WIREPLUMBER_PATH))
        .map_err(|e| format!("T5b read after rollback failed: {e}"))?;
    if after_rollback != T5_MUTATED_CONTENT {
        return Err(format!(
            "T5b unexpected content after rollback: {after_rollback:?}"
        ));
    }

    // Replaying rollback on exhausted token must fail closed.
    match client
        .rollback_operation(RollbackOperationRequest {
            authorization_token: auth_b.authorization_token,
            plan_digest: digest_b,
            transaction_id: tx_restore,
            operation_id: "file.restore_config_backup".to_owned(),
            handle: rollback_handle,
        })
        .await
    {
        Err(err)
            if matches!(
                err.code,
                ErrorCode::AuthorizationExpired | ErrorCode::PermissionDenied
            ) =>
        {
            Ok(())
        }
        other => Err(format!(
            "T5b expected rollback replay rejection, got {other:?}"
        )),
    }
}

async fn run_t7_symlink(backup_id: Option<&str>) -> Result<(), String> {
    let client = connect_client().await?;
    let backup_digest = make_plan_digest(&["file.backup_config"]);
    let auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: backup_digest.clone(),
            operation_ids: vec!["file.backup_config".to_owned()],
        })
        .await
        .map_err(|e| format!("T7 authorize backup failed: {:?}: {}", e.code, e.message))?;

    match client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest: backup_digest,
            operation_id: "file.backup_config".to_owned(),
            arguments: json!({ "config_id": "wireplumber_conf" }),
            transaction_id: Uuid::new_v4().to_string(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
    {
        Err(err) if err.code == ErrorCode::BackupFailed => {
            println!("T7 backup_symlink_rejected code={:?}", err.code);
        }
        other => {
            return Err(format!(
                "T7 expected BackupFailed on symlinked backup target, got {other:?}"
            ));
        }
    }

    if let Some(id) = backup_id {
        let restore_digest = make_plan_digest(&["file.restore_config_backup"]);
        let auth_r = client
            .authorize_plan(AuthorizePlanRequest {
                plan_digest: restore_digest.clone(),
                operation_ids: vec!["file.restore_config_backup".to_owned()],
            })
            .await
            .map_err(|e| format!("T7 authorize restore failed: {:?}: {}", e.code, e.message))?;
        match client
            .execute_operation(ExecuteOperationRequest {
                authorization_token: auth_r.authorization_token,
                plan_digest: restore_digest,
                operation_id: "file.restore_config_backup".to_owned(),
                arguments: json!({ "backup_id": id }),
                transaction_id: Uuid::new_v4().to_string(),
                step_id: Uuid::new_v4().to_string(),
            })
            .await
        {
            Err(err) if err.code == ErrorCode::BackupFailed => {
                println!("T7 restore_symlink_rejected code={:?}", err.code);
            }
            other => {
                return Err(format!(
                    "T7 expected BackupFailed on symlinked restore target, got {other:?}"
                ));
            }
        }
    }

    println!("T7 PASS symlink_targets_rejected=true");
    Ok(())
}
