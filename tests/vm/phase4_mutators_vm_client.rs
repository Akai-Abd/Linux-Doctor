//! Real system D-Bus client harness for the disposable QEMU/KVM Ubuntu 24.04 LTS VM tests
//! covering Phase 4 mutating recovery operations (M1-M6).
//!
//! Invoked strictly inside the disposable VM by `tests/vm/run_phase4_mutators_vm_tests.sh`.
//! Never prints capability tokens or private keys.

use ld_agent_client::{AgentClient, DbusAgentClient};
use ld_agent_protocol::{
    AuthorizePlanRequest, CheckOperationRequest, ExecuteOperationRequest, PROTOCOL_VERSION,
    RollbackOperationRequest,
};
use ld_domain::{ErrorCode, InitSystem, RepairRisk, ReviewStatus};
use ld_playbooks::{
    BackupRequirement, Playbook, PlaybookPlatforms, PlaybookStep, compute_plan_digest,
};
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::ExitCode;
use std::time::Instant;
use uuid::Uuid;

const HOSTS_PATH: &str = "/etc/hosts";
const FSTAB_PATH: &str = "/etc/fstab";
const MAX_OS_RELEASE_BYTES: u64 = 64 * 1024;
const M4_MARKER_COMMENT: &str = "# ld-vm-m4-test";
const M5_MARKER_COMMENT: &str = "# ld-vm-m5-test";
const INITRAMFS_EXEC_TIMEOUT_SECS: u32 = 120;
const TOKEN_TTL_WARN_SECS: u64 = 55;

const EXPECTED_CAPABILITIES: &[&str] = &[
    "boot.initramfs.rebuild",
    "file.apply_config_edit",
    "file.apply_fstab_edit",
    "file.backup_config",
    "file.restore_config_backup",
    "network.dns.flush_cache",
    "systemd.system_service.restart",
];

struct OsReleaseInfo {
    id: String,
    version_id: String,
}

#[tokio::main]
async fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd] if cmd == "info" => run_info().await,
        [cmd] if cmd == "m1-denied" => run_m1_denied().await,
        [cmd, kernel_ver, hosts_sha, fstab_sha] if cmd == "m2-preflight" => {
            run_m2_preflight(kernel_ver, hosts_sha, fstab_sha).await
        }
        [cmd] if cmd == "m3-polkit-split" => run_m3_polkit_split().await,
        [cmd, hosts_sha] if cmd == "m4-config-edit" => run_m4_config_edit(hosts_sha).await,
        [cmd, fstab_sha] if cmd == "m5-fstab-edit" => run_m5_fstab_edit(fstab_sha).await,
        [cmd, kernel_ver] if cmd == "m6-initramfs" => run_m6_initramfs(kernel_ver).await,
        _ => Err(
            "usage: phase4_mutators_vm_client <info|m1-denied|m2-preflight KERNEL HOSTS_SHA FSTAB_SHA|m3-polkit-split|m4-config-edit HOSTS_SHA|m5-fstab-edit FSTAB_SHA|m6-initramfs KERNEL>".to_owned(),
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
    DbusAgentClient::connect_system_with_exec_timeout(DbusAgentClient::execution_timeout_for(
        INITRAMFS_EXEC_TIMEOUT_SECS,
    ))
    .await
    .map_err(|err| format!("connect_system failed: {:?}: {}", err.code, err.message))
}

fn validate_sha256_arg(label: &str, digest: &str) -> Result<(), String> {
    let valid = digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
    if !valid {
        return Err(format!(
            "invalid {label} SHA-256 hex digest (expected 64 lowercase hex chars)"
        ));
    }
    Ok(())
}

fn strip_matching_quotes(value: &str) -> &str {
    if value.len() >= 2
        && ((value.starts_with('"') && value.ends_with('"'))
            || (value.starts_with('\'') && value.ends_with('\'')))
    {
        &value[1..value.len() - 1]
    } else {
        value
    }
}

fn read_os_release() -> Result<OsReleaseInfo, String> {
    let mut raw = None;
    for candidate in ["/etc/os-release", "/usr/lib/os-release"] {
        match File::open(candidate) {
            Ok(file) => {
                let mut buf = String::new();
                file.take(MAX_OS_RELEASE_BYTES)
                    .read_to_string(&mut buf)
                    .map_err(|e| format!("failed to read {candidate}: {e}"))?;
                raw = Some(buf);
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(err) => return Err(format!("failed to open {candidate}: {err}")),
        }
    }
    let content = raw.ok_or_else(|| "host os-release file is missing".to_owned())?;

    let mut id = None;
    let mut version_id = None;
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let Some((key, val)) = trimmed.split_once('=') else {
            continue;
        };
        match key.trim() {
            "ID" => {
                let parsed = strip_matching_quotes(val.trim())
                    .trim()
                    .to_ascii_lowercase();
                if !parsed.is_empty() {
                    id = Some(parsed);
                }
            }
            "VERSION_ID" => {
                let parsed = strip_matching_quotes(val.trim())
                    .trim()
                    .to_ascii_lowercase();
                if !parsed.is_empty() {
                    version_id = Some(parsed);
                }
            }
            _ => {}
        }
    }

    Ok(OsReleaseInfo {
        id: id.ok_or_else(|| "os-release missing ID".to_owned())?,
        version_id: version_id.ok_or_else(|| "os-release missing VERSION_ID".to_owned())?,
    })
}

fn append_comment_line(original: &str, comment: &str) -> String {
    let mut out = original.to_owned();
    if !out.is_empty() && !out.ends_with('\n') {
        out.push('\n');
    }
    out.push_str(comment);
    out.push('\n');
    out
}

fn make_plan_digest(ops: &[&str]) -> String {
    let operations = ops
        .iter()
        .enumerate()
        .map(|(idx, op)| PlaybookStep {
            id: format!("step-{idx}"),
            operation_id: (*op).to_owned(),
            arguments: json!({}),
            timeout_seconds: INITRAMFS_EXEC_TIMEOUT_SECS,
            preconditions: Vec::new(),
            backup: BackupRequirement::None,
            verify: None,
            rollback: None,
        })
        .collect();
    let playbook = Playbook {
        id: "vm.phase4.mutators".to_owned(),
        version: "1.0.0".to_owned(),
        title: "Phase 4 Mutators VM Verification".to_owned(),
        description: "Disposable VM verification plan for Phase 4 mutating operations.".to_owned(),
        platforms: PlaybookPlatforms {
            distro_ids: vec!["ubuntu".to_owned()],
            architectures: vec!["x86_64".to_owned()],
            init_systems: vec![InitSystem::Systemd],
            min_kernel: None,
            max_kernel: None,
        },
        risk: RepairRisk::High,
        requires_reboot: false,
        review_status: ReviewStatus::Verified,
        deprecation: None,
        evidence_requirements: Vec::new(),
        operations,
        signature: None,
    };
    let step_ids: Vec<String> = playbook.operations.iter().map(|s| s.id.clone()).collect();
    compute_plan_digest(&playbook, &step_ids).expect("plan digest")
}

fn extract_str_field(handle: Option<&Value>, key: &str) -> Result<String, String> {
    handle
        .and_then(|v| v.get(key))
        .and_then(Value::as_str)
        .map(str::to_owned)
        .ok_or_else(|| format!("missing {key} in rollback_handle: {handle:?}"))
}

fn format_file_stat(path: &Path) -> String {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            let mode = meta.mode() & 0o7777;
            format!(
                "{}:{}:{:04o} size={} mtime={}.{:09}",
                meta.uid(),
                meta.gid(),
                mode,
                meta.size(),
                meta.mtime(),
                meta.mtime_nsec()
            )
        }
        Err(err) => format!("unavailable({err})"),
    }
}

async fn assert_check_rejected(
    client: &DbusAgentClient,
    label: &str,
    operation_id: &str,
    arguments: Value,
) -> Result<(), String> {
    let resp = client
        .check_operation(CheckOperationRequest {
            operation_id: operation_id.to_owned(),
            arguments,
        })
        .await
        .map_err(|e| {
            format!(
                "M2 {label} check_operation error: {:?}: {}",
                e.code, e.message
            )
        })?;
    if resp.allowed {
        return Err(format!("M2 {label} unexpectedly returned allowed=true"));
    }
    if resp.reasons.is_empty() {
        return Err(format!(
            "M2 {label} returned allowed=false with empty reasons"
        ));
    }
    println!("M2 rejected label={label} op={operation_id}");
    Ok(())
}

async fn assert_check_allowed(
    client: &DbusAgentClient,
    label: &str,
    operation_id: &str,
    arguments: Value,
) -> Result<(), String> {
    let resp = client
        .check_operation(CheckOperationRequest {
            operation_id: operation_id.to_owned(),
            arguments,
        })
        .await
        .map_err(|e| {
            format!(
                "M2 {label} check_operation error: {:?}: {}",
                e.code, e.message
            )
        })?;
    if !resp.allowed {
        return Err(format!(
            "M2 {label} unexpectedly rejected: {:?}",
            resp.reasons
        ));
    }
    if !resp.requires_backup {
        return Err(format!(
            "M2 {label} unexpectedly returned requires_backup=false"
        ));
    }
    println!(
        "M2 allowed label={label} op={operation_id} risk={:?} requires_backup=true",
        resp.risk
    );
    Ok(())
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

async fn run_m1_denied() -> Result<(), String> {
    let client = connect_client().await?;
    run_info().await?;

    for op in [
        "file.apply_config_edit",
        "file.apply_fstab_edit",
        "boot.initramfs.rebuild",
    ] {
        let req = AuthorizePlanRequest {
            plan_digest: make_plan_digest(&[op]),
            operation_ids: vec![op.to_owned()],
        };
        match client.authorize_plan(req).await {
            Err(err) if err.code == ErrorCode::PermissionDenied => {
                println!("M1 denied op={op} code={:?}", err.code);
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
    println!("M1 PASS denied_audit_events={denied_count}");
    Ok(())
}

async fn run_m2_preflight(
    kernel_ver: &str,
    hosts_sha: &str,
    fstab_sha: &str,
) -> Result<(), String> {
    validate_sha256_arg("hosts_sha", hosts_sha)?;
    validate_sha256_arg("fstab_sha", fstab_sha)?;
    let os = read_os_release()?;
    let hosts_orig =
        fs::read_to_string(HOSTS_PATH).map_err(|e| format!("failed to read {HOSTS_PATH}: {e}"))?;
    let fstab_orig =
        fs::read_to_string(FSTAB_PATH).map_err(|e| format!("failed to read {FSTAB_PATH}: {e}"))?;
    let client = connect_client().await?;

    run_m2_rejections(&client, &os, &hosts_orig, &fstab_orig, hosts_sha, fstab_sha).await?;
    run_m2_allows(
        &client,
        &os,
        kernel_ver,
        &hosts_orig,
        &fstab_orig,
        hosts_sha,
        fstab_sha,
    )
    .await?;

    println!(
        "M2 PASS rejected=7 allowed=3 os={}/{}",
        os.id, os.version_id
    );
    Ok(())
}

async fn run_m2_rejections(
    client: &DbusAgentClient,
    os: &OsReleaseInfo,
    hosts_orig: &str,
    fstab_orig: &str,
    hosts_sha: &str,
    fstab_sha: &str,
) -> Result<(), String> {
    let stale_sha = "0".repeat(64);
    let cases = [
        (
            "hosts_stale_cas",
            "file.apply_config_edit",
            json!({
                "config_id": "hosts",
                "proposed_content": hosts_orig,
                "expected_current_sha256": stale_sha,
                "source_distro_id": os.id,
                "source_version_id": os.version_id,
            }),
        ),
        (
            "hosts_missing_localhost",
            "file.apply_config_edit",
            json!({
                "config_id": "hosts",
                "proposed_content": "127.0.1.1 ld-vm\n",
                "expected_current_sha256": hosts_sha,
                "source_distro_id": os.id,
                "source_version_id": os.version_id,
            }),
        ),
        (
            "hosts_cross_distro",
            "file.apply_config_edit",
            json!({
                "config_id": "hosts",
                "proposed_content": hosts_orig,
                "expected_current_sha256": hosts_sha,
                "source_distro_id": "fedora",
                "source_version_id": "41",
            }),
        ),
        (
            "config_edit_rejects_fstab",
            "file.apply_config_edit",
            json!({
                "config_id": "fstab",
                "proposed_content": fstab_orig,
                "expected_current_sha256": fstab_sha,
                "source_distro_id": os.id,
                "source_version_id": os.version_id,
            }),
        ),
        (
            "config_edit_rejects_resolv_conf",
            "file.apply_config_edit",
            json!({
                "config_id": "resolv_conf",
                "proposed_content": "nameserver 1.1.1.1\n",
                "expected_current_sha256": hosts_sha,
                "source_distro_id": os.id,
                "source_version_id": os.version_id,
            }),
        ),
        (
            "fstab_missing_root",
            "file.apply_fstab_edit",
            json!({
                "proposed_content": "tmpfs /tmp tmpfs defaults 0 0\n",
                "expected_current_sha256": fstab_sha,
                "source_distro_id": os.id,
                "source_version_id": os.version_id,
            }),
        ),
        (
            "initramfs_bad_kernel",
            "boot.initramfs.rebuild",
            json!({ "kernel_version": "../bad" }),
        ),
    ];

    for (label, op, args) in cases {
        assert_check_rejected(client, label, op, args).await?;
    }
    Ok(())
}

async fn run_m2_allows(
    client: &DbusAgentClient,
    os: &OsReleaseInfo,
    kernel_ver: &str,
    hosts_orig: &str,
    fstab_orig: &str,
    hosts_sha: &str,
    fstab_sha: &str,
) -> Result<(), String> {
    assert_check_allowed(
        client,
        "hosts_valid_noop",
        "file.apply_config_edit",
        json!({
            "config_id": "hosts",
            "proposed_content": hosts_orig,
            "expected_current_sha256": hosts_sha,
            "source_distro_id": os.id,
            "source_version_id": os.version_id,
        }),
    )
    .await?;
    assert_check_allowed(
        client,
        "fstab_valid_comment",
        "file.apply_fstab_edit",
        json!({
            "proposed_content": append_comment_line(fstab_orig, M5_MARKER_COMMENT),
            "expected_current_sha256": fstab_sha,
            "source_distro_id": os.id,
            "source_version_id": os.version_id,
        }),
    )
    .await?;
    assert_check_allowed(
        client,
        "initramfs_running_kernel",
        "boot.initramfs.rebuild",
        json!({ "kernel_version": kernel_ver }),
    )
    .await
}

async fn run_m3_polkit_split() -> Result<(), String> {
    let client = connect_client().await?;

    let allowed_op = "file.apply_config_edit";
    let _auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: make_plan_digest(&[allowed_op]),
            operation_ids: vec![allowed_op.to_owned()],
        })
        .await
        .map_err(|e| {
            format!(
                "expected storage-recovery to allow {allowed_op}, got {:?}: {}",
                e.code, e.message
            )
        })?;
    println!("M3 allowed op={allowed_op}");

    for denied_op in ["file.apply_fstab_edit", "boot.initramfs.rebuild"] {
        match client
            .authorize_plan(AuthorizePlanRequest {
                plan_digest: make_plan_digest(&[denied_op]),
                operation_ids: vec![denied_op.to_owned()],
            })
            .await
        {
            Err(err) if err.code == ErrorCode::PermissionDenied => {
                println!("M3 denied op={denied_op} code={:?}", err.code);
            }
            Err(err) => {
                return Err(format!(
                    "expected PermissionDenied for {denied_op}, got {:?}: {}",
                    err.code, err.message
                ));
            }
            Ok(_) => {
                return Err(format!(
                    "storage-recovery rule unexpectedly authorized boot-repair op {denied_op}!"
                ));
            }
        }
    }

    println!("M3 PASS storage_recovery_allowed=true boot_repair_denied=true");
    Ok(())
}

async fn run_m4_config_edit(hosts_sha: &str) -> Result<(), String> {
    validate_sha256_arg("hosts_sha", hosts_sha)?;
    let os = read_os_release()?;
    let original =
        fs::read_to_string(HOSTS_PATH).map_err(|e| format!("failed to read {HOSTS_PATH}: {e}"))?;
    let proposed = append_comment_line(&original, M4_MARKER_COMMENT);
    let client = connect_client().await?;

    let args = json!({
        "config_id": "hosts",
        "proposed_content": proposed,
        "expected_current_sha256": hosts_sha,
        "source_distro_id": os.id,
        "source_version_id": os.version_id,
    });
    assert_check_allowed(
        &client,
        "m4_hosts_edit",
        "file.apply_config_edit",
        args.clone(),
    )
    .await?;
    assert_check_allowed(
        &client,
        "m4_hosts_noop",
        "file.apply_config_edit",
        json!({
            "config_id": "hosts",
            "proposed_content": original,
            "expected_current_sha256": hosts_sha,
            "source_distro_id": os.id,
            "source_version_id": os.version_id,
        }),
    )
    .await?;

    let op = "file.apply_config_edit";
    let plan_digest = make_plan_digest(&[op]);
    let auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: plan_digest.clone(),
            operation_ids: vec![op.to_owned()],
        })
        .await
        .map_err(|e| format!("M4 authorize failed: {:?}: {}", e.code, e.message))?;

    let tx_id = Uuid::new_v4().to_string();
    let exec = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token.clone(),
            plan_digest: plan_digest.clone(),
            operation_id: op.to_owned(),
            arguments: args.clone(),
            transaction_id: tx_id.clone(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .map_err(|e| format!("M4 execute failed: {:?}: {}", e.code, e.message))?;

    let backup_id = extract_str_field(exec.rollback_handle.as_ref(), "pre_edit_backup_id")?;
    let verified = client
        .verify_operation(tx_id.clone(), op.to_owned(), args)
        .await
        .map_err(|e| format!("M4 verify failed: {:?}: {}", e.code, e.message))?;
    if !verified {
        return Err("M4 verify_operation returned false".to_owned());
    }

    let after_edit =
        fs::read_to_string(HOSTS_PATH).map_err(|e| format!("M4 read after edit failed: {e}"))?;
    if after_edit == original || after_edit != proposed {
        return Err("M4 /etc/hosts content after edit did not match proposed content".to_owned());
    }
    println!("BACKUP_ID={backup_id}");

    let handle = exec
        .rollback_handle
        .ok_or_else(|| "M4 missing rollback_handle".to_owned())?;
    client
        .rollback_operation(RollbackOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest,
            transaction_id: tx_id,
            operation_id: op.to_owned(),
            handle,
        })
        .await
        .map_err(|e| format!("M4 rollback failed: {:?}: {}", e.code, e.message))?;

    let after_rollback = fs::read_to_string(HOSTS_PATH)
        .map_err(|e| format!("M4 read after rollback failed: {e}"))?;
    if after_rollback != original {
        return Err("M4 /etc/hosts was not restored to exact original bytes".to_owned());
    }

    println!("M4 PASS verified=true rolled_back=true backup_id={backup_id}");
    Ok(())
}

async fn assert_m5_rejects_root_drop(
    client: &DbusAgentClient,
    os: &OsReleaseInfo,
    fstab_sha: &str,
) -> Result<(), String> {
    let op = "file.apply_fstab_edit";
    // Separate token for the rejected execute attempt because failed execute still consumes it.
    let reject_digest = make_plan_digest(&[op]);
    let reject_auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: reject_digest.clone(),
            operation_ids: vec![op.to_owned()],
        })
        .await
        .map_err(|e| {
            format!(
                "M5 reject-case authorize failed: {:?}: {}",
                e.code, e.message
            )
        })?;

    match client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: reject_auth.authorization_token,
            plan_digest: reject_digest,
            operation_id: op.to_owned(),
            arguments: json!({
                "proposed_content": "tmpfs /tmp tmpfs defaults 0 0\n",
                "expected_current_sha256": fstab_sha,
                "source_distro_id": os.id,
                "source_version_id": os.version_id,
            }),
            transaction_id: Uuid::new_v4().to_string(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
    {
        Err(err) if err.code == ErrorCode::InvalidArgument => {
            println!("M5 rejected_root_drop code={:?}", err.code);
            Ok(())
        }
        other => Err(format!(
            "M5 expected InvalidArgument when dropping active '/', got {other:?}"
        )),
    }
}

async fn run_m5_fstab_edit(fstab_sha: &str) -> Result<(), String> {
    validate_sha256_arg("fstab_sha", fstab_sha)?;
    let os = read_os_release()?;
    let original =
        fs::read_to_string(FSTAB_PATH).map_err(|e| format!("failed to read {FSTAB_PATH}: {e}"))?;
    let proposed = append_comment_line(&original, M5_MARKER_COMMENT);
    let op = "file.apply_fstab_edit";
    let client = connect_client().await?;

    assert_m5_rejects_root_drop(&client, &os, fstab_sha).await?;

    let args = json!({
        "proposed_content": proposed,
        "expected_current_sha256": fstab_sha,
        "source_distro_id": os.id,
        "source_version_id": os.version_id,
    });
    let plan_digest = make_plan_digest(&[op]);
    let auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: plan_digest.clone(),
            operation_ids: vec![op.to_owned()],
        })
        .await
        .map_err(|e| format!("M5 authorize failed: {:?}: {}", e.code, e.message))?;

    let tx_id = Uuid::new_v4().to_string();
    let exec = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token.clone(),
            plan_digest: plan_digest.clone(),
            operation_id: op.to_owned(),
            arguments: args.clone(),
            transaction_id: tx_id.clone(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .map_err(|e| format!("M5 execute failed: {:?}: {}", e.code, e.message))?;

    let backup_id = extract_str_field(exec.rollback_handle.as_ref(), "pre_edit_backup_id")?;
    let config_id = extract_str_field(exec.rollback_handle.as_ref(), "config_id")?;
    if config_id != "fstab" {
        return Err(format!(
            "M5 unexpected rollback_handle config_id={config_id}"
        ));
    }

    let verified = client
        .verify_operation(tx_id.clone(), op.to_owned(), args)
        .await
        .map_err(|e| format!("M5 verify failed: {:?}: {}", e.code, e.message))?;
    if !verified {
        return Err("M5 verify_operation returned false".to_owned());
    }

    let after_edit =
        fs::read_to_string(FSTAB_PATH).map_err(|e| format!("M5 read after edit failed: {e}"))?;
    if after_edit == original || after_edit != proposed {
        return Err("M5 /etc/fstab content after edit did not match proposed content".to_owned());
    }
    println!("BACKUP_ID={backup_id}");

    let handle = exec
        .rollback_handle
        .ok_or_else(|| "M5 missing rollback_handle".to_owned())?;
    client
        .rollback_operation(RollbackOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest,
            transaction_id: tx_id,
            operation_id: op.to_owned(),
            handle,
        })
        .await
        .map_err(|e| format!("M5 rollback failed: {:?}: {}", e.code, e.message))?;

    let after_rollback = fs::read_to_string(FSTAB_PATH)
        .map_err(|e| format!("M5 read after rollback failed: {e}"))?;
    if after_rollback != original {
        return Err("M5 /etc/fstab was not restored to exact original bytes".to_owned());
    }

    println!(
        "M5 PASS root_drop_rejected=true verified=true rolled_back=true backup_id={backup_id}"
    );
    Ok(())
}

fn verify_initramfs_contents(initrd_abs: &Path, kernel_ver: &str) -> Result<(), String> {
    let ls_out = std::process::Command::new("lsinitramfs")
        .arg(initrd_abs)
        .output()
        .map_err(|e| format!("M6 failed to run lsinitramfs: {e}"))?;
    if !ls_out.status.success() {
        return Err(format!(
            "M6 lsinitramfs exited with {}: {}",
            ls_out.status,
            String::from_utf8_lossy(&ls_out.stderr).trim()
        ));
    }
    let listing = String::from_utf8_lossy(&ls_out.stdout);
    let entries: Vec<&str> = listing.lines().filter(|line| !line.is_empty()).collect();
    let modules_prefix = format!("usr/lib/modules/{kernel_ver}/");
    let module_count = entries
        .iter()
        .filter(|entry| entry.starts_with(&modules_prefix) && entry.contains(".ko"))
        .count();
    let has_fsck = entries.contains(&"usr/sbin/fsck");
    let has_mtab = entries.contains(&"etc/mtab");
    println!(
        "INITRD_CONTENTS_AFTER_REBUILD entries={} modules={} has_fsck={} has_mtab={}",
        entries.len(),
        module_count,
        has_fsck,
        has_mtab
    );
    if module_count == 0 || !has_fsck || !has_mtab {
        return Err(format!(
            "M6 rebuilt initramfs missing critical boot content: modules={module_count} has_fsck={has_fsck} has_mtab={has_mtab}"
        ));
    }
    Ok(())
}

async fn run_m6_initramfs(kernel_ver: &str) -> Result<(), String> {
    let op = "boot.initramfs.rebuild";
    let expected_rel = format!("boot/initrd.img-{kernel_ver}");
    let initrd_abs = Path::new("/").join(&expected_rel);
    let client = connect_client().await?;

    println!("INITRD_STAT_BEFORE={}", format_file_stat(&initrd_abs));

    let plan_digest = make_plan_digest(&[op]);
    let auth = client
        .authorize_plan(AuthorizePlanRequest {
            plan_digest: plan_digest.clone(),
            operation_ids: vec![op.to_owned()],
        })
        .await
        .map_err(|e| format!("M6 authorize failed: {:?}: {}", e.code, e.message))?;

    let started = Instant::now();
    let tx_id = Uuid::new_v4().to_string();
    let args = json!({ "kernel_version": kernel_ver });
    let exec = client
        .execute_operation(ExecuteOperationRequest {
            authorization_token: auth.authorization_token.clone(),
            plan_digest: plan_digest.clone(),
            operation_id: op.to_owned(),
            arguments: args.clone(),
            transaction_id: tx_id.clone(),
            step_id: Uuid::new_v4().to_string(),
        })
        .await
        .map_err(|e| {
            format!(
                "M6 execute failed after {}ms: {:?}: {}",
                started.elapsed().as_millis(),
                e.code,
                e.message
            )
        })?;

    let backup_id = extract_str_field(exec.rollback_handle.as_ref(), "pre_rebuild_backup_id")?;
    let initramfs_rel = extract_str_field(exec.rollback_handle.as_ref(), "initramfs_rel_path")?;
    if initramfs_rel != expected_rel {
        return Err(format!(
            "M6 unexpected initramfs_rel_path: got {initramfs_rel}, expected {expected_rel}"
        ));
    }

    let verified = client
        .verify_operation(tx_id.clone(), op.to_owned(), args)
        .await
        .map_err(|e| format!("M6 verify failed: {:?}: {}", e.code, e.message))?;
    if !verified {
        return Err("M6 verify_operation returned false".to_owned());
    }

    let pre_rollback_elapsed = started.elapsed();
    println!("BACKUP_ID={backup_id}");
    println!("INITRAMFS_REL={initramfs_rel}");
    println!("ELAPSED_MS={}", pre_rollback_elapsed.as_millis());
    println!(
        "INITRD_STAT_AFTER_REBUILD={}",
        format_file_stat(&initrd_abs)
    );
    verify_initramfs_contents(&initrd_abs, kernel_ver)?;
    if pre_rollback_elapsed.as_secs() > TOKEN_TTL_WARN_SECS {
        eprintln!(
            "WARN: M6 elapsed {}ms exceeded {}s warning threshold (TOKEN_TTL=60s)",
            pre_rollback_elapsed.as_millis(),
            TOKEN_TTL_WARN_SECS
        );
    }

    let handle = exec
        .rollback_handle
        .ok_or_else(|| "M6 missing rollback_handle".to_owned())?;
    client
        .rollback_operation(RollbackOperationRequest {
            authorization_token: auth.authorization_token,
            plan_digest,
            transaction_id: tx_id,
            operation_id: op.to_owned(),
            handle,
        })
        .await
        .map_err(|e| {
            format!(
                "M6 rollback failed after {}ms (TOKEN_TTL=60s): {:?}: {}",
                started.elapsed().as_millis(),
                e.code,
                e.message
            )
        })?;

    let total_elapsed = started.elapsed();
    println!(
        "INITRD_STAT_AFTER_ROLLBACK={}",
        format_file_stat(&initrd_abs)
    );
    println!(
        "M6 PASS verified=true rolled_back=true backup_id={backup_id} elapsed_ms={} total_elapsed_ms={}",
        pre_rollback_elapsed.as_millis(),
        total_elapsed.as_millis()
    );
    Ok(())
}
