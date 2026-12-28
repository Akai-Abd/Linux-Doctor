//! Phase 4 privileged mutating recovery operations (`file.apply_config_edit`,
//! `file.apply_fstab_edit`, and `boot.initramfs.rebuild`).

use crate::{
    AllowlistedConfigId, EditableConfigId, HostExecutor, IdempotencyClass, OperationContext,
    OperationMetadata, OperationResult, POLKIT_BOOT_REPAIR, POLKIT_STORAGE_RECOVERY,
    PreflightResult, RepairOperation, op_error, parse_strict, validate_safe_strings,
};
use async_trait::async_trait;
use ld_backup::{
    BackupArtifact, BackupStore, MAX_BACKUP_BYTES, MAX_INITRAMFS_BACKUP_BYTES,
    available_bytes_on_dir, sha256_file_nofollow, sha256_hex, validate_relative_path,
    write_safe_file_preserving_stat,
};
use ld_collectors::{
    ConfigDiffPreview, ConfigDiffRequest, build_config_diff_preview, validate_fstab,
    validate_hosts, validate_ld_so_conf, validate_nsswitch, validate_resolved_conf,
};
use ld_config::redact_text;
use ld_domain::{AppError, BackupId, ErrorCode, RepairRisk};
use serde::Deserialize;
use serde_json::{Value, json};
use std::fs::{self, File};
use std::io::{ErrorKind, Read};
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Maximum proposed configuration edit payload size (`256 KiB`), keeping JSON-escaped
/// requests comfortably inside `ld-agent-protocol`'s `1 MiB` envelope.
pub(crate) const MAX_EDIT_CONTENT_BYTES: usize = 256 * 1024;
const MAX_OS_RELEASE_BYTES: u64 = 64 * 1024;
const MIN_BOOT_FREE_BYTES: u64 = 128 * 1024 * 1024;
const MAX_INITRAMFS_LISTING_BYTES: u64 = 16 * 1024 * 1024;
const INITRAMFS_INSPECT_TIMEOUT_SECS: u64 = 30;
/// Kept at 118 bytes so `"initramfs:{kernel_version}"` (10-byte prefix) fits
/// within `ld-backup::validate_resource_id`'s 128-byte ceiling.
const MAX_KERNEL_VERSION_LEN: usize = 118;
const MAX_SYNTAX_SUMMARY_BYTES: usize = 512;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyConfigEditArgs {
    config_id: EditableConfigId,
    proposed_content: String,
    expected_current_sha256: String,
    source_distro_id: String,
    source_version_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ApplyFstabEditArgs {
    proposed_content: String,
    expected_current_sha256: String,
    source_distro_id: String,
    source_version_id: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigEditRollbackHandle {
    pre_edit_backup_id: BackupId,
    config_id: EditableConfigId,
    expected_post_sha256: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
enum FstabOnlyId {
    #[serde(rename = "fstab")]
    Fstab,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FstabEditRollbackHandle {
    pre_edit_backup_id: BackupId,
    config_id: FstabOnlyId,
    expected_post_sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitramfsRebuildArgs {
    kernel_version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitramfsRollbackHandle {
    pre_rebuild_backup_id: BackupId,
    kernel_version: String,
    initramfs_rel_path: String,
}

#[derive(Debug, Clone)]
struct HostOsRelease {
    id: String,
    version_id: Option<String>,
}

struct NormalizedConfigEditRequest {
    config_id: AllowlistedConfigId,
    proposed_content: String,
    expected_current_sha256: String,
    source_distro_id: String,
    source_version_id: String,
}

struct PreparedConfigEdit {
    preview: ConfigDiffPreview,
    prior_state: Option<Value>,
}

struct EditPreflightFailure {
    code: ErrorCode,
    message: String,
    prior_state: Option<Value>,
}

impl EditPreflightFailure {
    fn new(code: ErrorCode, message: impl Into<String>, prior_state: Option<Value>) -> Self {
        Self {
            code,
            message: redact_text(&message.into()).0,
            prior_state,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InitramfsBackend {
    UpdateInitramfs,
    Dracut,
}

struct InitramfsPlan {
    backend: InitramfsBackend,
    program: &'static str,
    initramfs_rel: String,
}

struct PreparedInitramfsRebuild {
    plan: InitramfsPlan,
    has_prior: bool,
    prior_state: Option<Value>,
}

fn read_host_os_release(config_root: &Path) -> Result<HostOsRelease, AppError> {
    let candidates = [
        config_root.join("etc/os-release"),
        config_root.join("usr/lib/os-release"),
    ];
    let mut raw = None;
    for path in candidates {
        match File::open(&path) {
            Ok(file) => {
                let mut buf = String::new();
                file.take(MAX_OS_RELEASE_BYTES)
                    .read_to_string(&mut buf)
                    .map_err(|_| {
                        op_error(
                            ErrorCode::PreconditionFailed,
                            "Failed to read host os-release metadata.",
                        )
                    })?;
                raw = Some(buf);
                break;
            }
            Err(err) if err.kind() == ErrorKind::NotFound => {}
            Err(_) => {
                return Err(op_error(
                    ErrorCode::PreconditionFailed,
                    "Host os-release file is unreadable.",
                ));
            }
        }
    }
    let Some(content) = raw else {
        return Err(op_error(
            ErrorCode::PreconditionFailed,
            "Host os-release metadata is missing.",
        ));
    };

    let mut id: Option<String> = None;
    let mut version_id: Option<String> = None;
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

    let Some(id) = id else {
        return Err(op_error(
            ErrorCode::PreconditionFailed,
            "Host os-release is missing a valid ID field.",
        ));
    };
    Ok(HostOsRelease { id, version_id })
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

fn validate_proposed_content(content: &str) -> Result<(), AppError> {
    if content.len() > MAX_EDIT_CONTENT_BYTES {
        return Err(op_error(
            ErrorCode::InvalidArgument,
            "Proposed configuration content exceeds the 256 KiB limit.",
        ));
    }
    if content
        .chars()
        .any(|c| c == '\0' || (c.is_control() && !matches!(c, '\n' | '\r' | '\t')))
    {
        return Err(op_error(
            ErrorCode::InvalidArgument,
            "Proposed configuration content contains disallowed control characters.",
        ));
    }
    Ok(())
}

fn validate_sha256_hex(digest: &str) -> Result<(), AppError> {
    let valid = digest.len() == 64
        && digest
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'));
    if !valid {
        return Err(op_error(
            ErrorCode::InvalidArgument,
            "Expected SHA-256 digest must be exactly 64 lowercase hexadecimal characters.",
        ));
    }
    Ok(())
}

fn parse_config_edit_args<T: for<'de> Deserialize<'de>>(args: &Value) -> Result<T, AppError> {
    if let Value::Object(map) = args {
        for (k, v) in map {
            validate_safe_strings(&Value::String(k.clone()))?;
            if k == "proposed_content" && v.is_string() {
                continue;
            }
            validate_safe_strings(v)?;
        }
    } else {
        validate_safe_strings(args)?;
    }
    serde_json::from_value(args.clone()).map_err(|_| {
        op_error(
            ErrorCode::InvalidArgument,
            "Configuration edit arguments failed strict schema validation.",
        )
    })
}

fn validate_normalized_edit_request(req: &NormalizedConfigEditRequest) -> Result<(), AppError> {
    validate_proposed_content(&req.proposed_content)?;
    validate_sha256_hex(&req.expected_current_sha256)?;
    if req.source_distro_id.trim().is_empty() || req.source_version_id.trim().is_empty() {
        return Err(op_error(
            ErrorCode::InvalidArgument,
            "Source distribution ID and version must not be empty.",
        ));
    }
    Ok(())
}

fn parse_apply_config_edit(args: &Value) -> Result<NormalizedConfigEditRequest, AppError> {
    let parsed: ApplyConfigEditArgs = parse_config_edit_args(args)?;
    let req = NormalizedConfigEditRequest {
        config_id: parsed.config_id.to_allowlisted(),
        proposed_content: parsed.proposed_content,
        expected_current_sha256: parsed.expected_current_sha256,
        source_distro_id: parsed.source_distro_id,
        source_version_id: parsed.source_version_id,
    };
    validate_normalized_edit_request(&req)?;
    Ok(req)
}

fn parse_apply_fstab_edit(args: &Value) -> Result<NormalizedConfigEditRequest, AppError> {
    let parsed: ApplyFstabEditArgs = parse_config_edit_args(args)?;
    let req = NormalizedConfigEditRequest {
        config_id: AllowlistedConfigId::Fstab,
        proposed_content: parsed.proposed_content,
        expected_current_sha256: parsed.expected_current_sha256,
        source_distro_id: parsed.source_distro_id,
        source_version_id: parsed.source_version_id,
    };
    validate_normalized_edit_request(&req)?;
    Ok(req)
}

fn has_active_root_mount(content: &str) -> bool {
    content.lines().any(|raw_line| {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            return false;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        fields.len() == 6 && fields[1] == "/"
    })
}

fn validate_config_syntax(config_id: AllowlistedConfigId, content: &str) -> Vec<String> {
    match config_id {
        AllowlistedConfigId::Hosts => validate_hosts(content),
        AllowlistedConfigId::NsswitchConf => validate_nsswitch(content),
        AllowlistedConfigId::ResolvedConf => validate_resolved_conf(content),
        AllowlistedConfigId::LdSoConf => validate_ld_so_conf(content),
        AllowlistedConfigId::Fstab => {
            let mut issues = validate_fstab(content);
            if !has_active_root_mount(content) {
                issues.push("Proposed fstab is missing an active root ('/') mount entry.".into());
            }
            issues
        }
        AllowlistedConfigId::WireplumberConf => {
            vec!["Target configuration file is not editable.".to_owned()]
        }
    }
}

fn truncate_redacted_summary(text: &str, max_bytes: usize) -> String {
    let redacted = redact_text(text).0;
    if redacted.len() <= max_bytes {
        return redacted;
    }
    let mut end = max_bytes;
    while !redacted.is_char_boundary(end) {
        end -= 1;
    }
    redacted[..end].to_owned()
}

fn prepare_config_edit(
    req: &NormalizedConfigEditRequest,
    ctx: &OperationContext,
) -> Result<PreparedConfigEdit, EditPreflightFailure> {
    if ctx.backup_store.is_none() || ctx.config_root.is_none() {
        return Err(EditPreflightFailure::new(
            ErrorCode::PreconditionFailed,
            "Backup store or config root is not configured.",
            None,
        ));
    }
    let Some(root) = ctx.config_root.as_ref() else {
        return Err(EditPreflightFailure::new(
            ErrorCode::PreconditionFailed,
            "Config root is not configured.",
            None,
        ));
    };

    let os = read_host_os_release(root)
        .map_err(|err| EditPreflightFailure::new(err.code, err.message, None))?;
    let Some(host_version_id) = os.version_id.filter(|v| !v.is_empty()) else {
        return Err(EditPreflightFailure::new(
            ErrorCode::PreconditionFailed,
            "Host os-release is missing a valid VERSION_ID field.",
            None,
        ));
    };

    let current_bytes = BackupStore::read_safe_file(root, req.config_id.relative_path())
        .map_err(|err| EditPreflightFailure::new(err.code, err.message, None))?;
    let current_content = String::from_utf8(current_bytes).map_err(|_| {
        EditPreflightFailure::new(
            ErrorCode::PreconditionFailed,
            "Current configuration file is not valid UTF-8.",
            None,
        )
    })?;
    let current_sha256 = sha256_hex(current_content.as_bytes());
    let prior_state = Some(json!({
        "config_id": req.config_id.as_str(),
        "current_sha256": current_sha256,
    }));

    if current_sha256 != req.expected_current_sha256 {
        return Err(EditPreflightFailure::new(
            ErrorCode::Conflict,
            "Current configuration file digest does not match expected_current_sha256.",
            prior_state,
        ));
    }

    let preview = build_config_diff_preview(&ConfigDiffRequest {
        target_path: req.config_id.absolute_path().to_owned(),
        current_content,
        proposed_content: req.proposed_content.clone(),
        host_distro_id: os.id,
        host_version_id,
        source_distro_id: req.source_distro_id.clone(),
        source_version_id: req.source_version_id.clone(),
    })
    .map_err(|err| EditPreflightFailure::new(err.code, err.message, prior_state.clone()))?;

    let issues = validate_config_syntax(req.config_id, &req.proposed_content);
    if !issues.is_empty() {
        let joined = truncate_redacted_summary(&issues.join(" "), MAX_SYNTAX_SUMMARY_BYTES);
        return Err(EditPreflightFailure::new(
            ErrorCode::InvalidArgument,
            format!("Proposed configuration failed syntax validation: {joined}"),
            prior_state,
        ));
    }

    Ok(PreparedConfigEdit {
        preview,
        prior_state,
    })
}

fn preflight_config_edit(
    req: &NormalizedConfigEditRequest,
    ctx: &OperationContext,
) -> PreflightResult {
    match prepare_config_edit(req, ctx) {
        Ok(prepared) => PreflightResult {
            allowed: true,
            reasons: Vec::new(),
            requires_backup: true,
            prior_state: prepared.prior_state,
        },
        Err(failure) => PreflightResult {
            allowed: false,
            reasons: vec![failure.message],
            requires_backup: true,
            prior_state: failure.prior_state,
        },
    }
}

fn execute_config_edit(
    req: &NormalizedConfigEditRequest,
    ctx: &OperationContext,
) -> Result<OperationResult, AppError> {
    let prepared = prepare_config_edit(req, ctx)
        .map_err(|failure| op_error(failure.code, &failure.message))?;

    if !prepared.preview.has_changes {
        return Ok(OperationResult {
            summary: "No changes required.".to_owned(),
            changed_resources: Vec::new(),
            rollback_handle: None,
        });
    }

    let store = ctx.backup_store.as_ref().ok_or_else(|| {
        op_error(
            ErrorCode::PreconditionFailed,
            "Backup store is not configured.",
        )
    })?;
    let root = ctx.config_root.as_ref().ok_or_else(|| {
        op_error(
            ErrorCode::PreconditionFailed,
            "Config root is not configured.",
        )
    })?;
    let rel_path = req.config_id.relative_path();

    let pre_edit = store.create_backup(
        root,
        rel_path,
        req.config_id.as_str(),
        ctx.transaction_id,
        ctx.now,
    )?;

    if pre_edit.checksum_sha256 != req.expected_current_sha256 {
        return Err(AppError {
            code: ErrorCode::Conflict,
            message: redact_text(&format!(
                "Configuration file {} changed concurrently before backup completed; retained backup {}.",
                req.config_id.as_str(),
                pre_edit.id
            ))
            .0,
            retryable: false,
            user_action: Some(
                "Reload the current configuration file and retry the edit.".to_owned(),
            ),
            correlation_id: "ld-operation-registry".to_owned(),
            details: Some(json!({
                "pre_edit_backup_id": pre_edit.id,
                "restored_prior": false,
            })),
        });
    }

    if let Err(mut err) = write_safe_file_preserving_stat(
        root,
        rel_path,
        req.proposed_content.as_bytes(),
        MAX_BACKUP_BYTES,
    ) {
        err.message = redact_text(&format!(
            "{} (pre-edit backup {} retained).",
            err.message, pre_edit.id
        ))
        .0;
        err.details = Some(json!({
            "pre_edit_backup_id": pre_edit.id,
            "restored_prior": false,
        }));
        return Err(err);
    }

    verify_or_restore_config_edit(
        store,
        root,
        rel_path,
        req.config_id,
        &pre_edit,
        &prepared.preview.proposed_sha256,
    )?;

    Ok(OperationResult {
        summary: format!("Updated configuration {}.", req.config_id.as_str()),
        changed_resources: vec![format!("config:{}", req.config_id.as_str())],
        rollback_handle: Some(json!({
            "pre_edit_backup_id": pre_edit.id,
            "config_id": req.config_id.as_str(),
            "expected_post_sha256": prepared.preview.proposed_sha256,
        })),
    })
}

fn verify_or_restore_config_edit(
    store: &BackupStore,
    root: &Path,
    rel_path: &str,
    config_id: AllowlistedConfigId,
    pre_edit: &BackupArtifact,
    expected_proposed_sha256: &str,
) -> Result<(), AppError> {
    let verified = BackupStore::read_safe_file(root, rel_path)
        .is_ok_and(|bytes| sha256_hex(&bytes) == expected_proposed_sha256);
    if verified {
        return Ok(());
    }
    let restored = store.restore_backup(pre_edit, root, rel_path);
    let (msg, details) = match restored {
        Ok(()) => (
            format!(
                "Post-write verification failed for {}; restored backup {}.",
                config_id.as_str(),
                pre_edit.id
            ),
            json!({
                "pre_edit_backup_id": pre_edit.id,
                "restored_prior": true,
            }),
        ),
        Err(restore_err) => (
            format!(
                "Post-write verification failed for {} and automatic restore of backup {} failed.",
                config_id.as_str(),
                pre_edit.id
            ),
            json!({
                "pre_edit_backup_id": pre_edit.id,
                "restored_prior": false,
                "restore_error_code": serde_json::to_value(restore_err.code).unwrap_or(Value::Null),
            }),
        ),
    };
    Err(AppError {
        code: ErrorCode::OperationFailed,
        message: redact_text(&msg).0,
        retryable: false,
        user_action: Some(
            "Inspect the target configuration file and backup before retrying.".to_owned(),
        ),
        correlation_id: "ld-operation-registry".to_owned(),
        details: Some(details),
    })
}

fn verify_config_edit(
    config_id: AllowlistedConfigId,
    proposed_content: &str,
    ctx: &OperationContext,
) -> Result<bool, AppError> {
    let Some(root) = ctx.config_root.as_ref() else {
        return Ok(false);
    };
    let current = BackupStore::read_safe_file(root, config_id.relative_path())?;
    Ok(sha256_hex(&current) == sha256_hex(proposed_content.as_bytes()))
}

fn restore_pre_edit_backup(
    backup_id: BackupId,
    config_id: AllowlistedConfigId,
    ctx: &OperationContext,
) -> Result<(), AppError> {
    let store = ctx.backup_store.as_ref().ok_or_else(|| {
        op_error(
            ErrorCode::PreconditionFailed,
            "Backup store is not configured.",
        )
    })?;
    let root = ctx.config_root.as_ref().ok_or_else(|| {
        op_error(
            ErrorCode::PreconditionFailed,
            "Config root is not configured.",
        )
    })?;
    let pre_edit = store.find_backup(backup_id)?;
    if pre_edit.transaction_id != ctx.transaction_id {
        return Err(op_error(
            ErrorCode::BackupFailed,
            "Pre-edit backup does not belong to this transaction.",
        ));
    }
    if pre_edit.resource_id != config_id.as_str() {
        return Err(op_error(
            ErrorCode::BackupFailed,
            "Pre-edit backup does not match target config_id.",
        ));
    }
    store.restore_backup(&pre_edit, root, config_id.relative_path())
}

pub(crate) struct FileApplyConfigEditOp;

#[async_trait]
impl RepairOperation for FileApplyConfigEditOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "file.apply_config_edit",
            version: "1.0.0",
            polkit_action_id: POLKIT_STORAGE_RECOVERY,
            risk: RepairRisk::Medium,
            requires_backup: true,
            rollback_supported: true,
            supports_verification: true,
            idempotency: IdempotencyClass::Deduplicated,
            timeout_seconds: 30,
            audit_class: "config.edit",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _ = parse_apply_config_edit(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let req = parse_apply_config_edit(args)?;
        Ok(preflight_config_edit(&req, ctx))
    }

    async fn execute(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let req = parse_apply_config_edit(args)?;
        execute_config_edit(&req, ctx)
    }

    async fn verify(&self, args: &Value, ctx: &OperationContext) -> Result<bool, AppError> {
        let req = parse_apply_config_edit(args)?;
        verify_config_edit(req.config_id, &req.proposed_content, ctx)
    }

    async fn rollback(&self, handle: &Value, ctx: &OperationContext) -> Result<(), AppError> {
        let parsed: ConfigEditRollbackHandle = parse_strict(handle)?;
        // Intentionally format-validated only so corrupted post-edit files remain rollbackable.
        if let Some(ref digest) = parsed.expected_post_sha256 {
            validate_sha256_hex(digest)?;
        }
        restore_pre_edit_backup(
            parsed.pre_edit_backup_id,
            parsed.config_id.to_allowlisted(),
            ctx,
        )
    }
}

pub(crate) struct FileApplyFstabEditOp;

#[async_trait]
impl RepairOperation for FileApplyFstabEditOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "file.apply_fstab_edit",
            version: "1.0.0",
            polkit_action_id: POLKIT_BOOT_REPAIR,
            risk: RepairRisk::High,
            requires_backup: true,
            rollback_supported: true,
            supports_verification: true,
            idempotency: IdempotencyClass::Deduplicated,
            timeout_seconds: 30,
            audit_class: "config.fstab_edit",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _ = parse_apply_fstab_edit(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let req = parse_apply_fstab_edit(args)?;
        Ok(preflight_config_edit(&req, ctx))
    }

    async fn execute(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let req = parse_apply_fstab_edit(args)?;
        execute_config_edit(&req, ctx)
    }

    async fn verify(&self, args: &Value, ctx: &OperationContext) -> Result<bool, AppError> {
        let req = parse_apply_fstab_edit(args)?;
        verify_config_edit(AllowlistedConfigId::Fstab, &req.proposed_content, ctx)
    }

    async fn rollback(&self, handle: &Value, ctx: &OperationContext) -> Result<(), AppError> {
        let parsed: FstabEditRollbackHandle = parse_strict(handle)?;
        let _ = parsed.config_id;
        // Intentionally format-validated only so corrupted post-edit files remain rollbackable.
        validate_sha256_hex(&parsed.expected_post_sha256)?;
        restore_pre_edit_backup(parsed.pre_edit_backup_id, AllowlistedConfigId::Fstab, ctx)
    }
}

fn validate_kernel_version(version: &str) -> Result<(), AppError> {
    let bytes = version.as_bytes();
    let valid = !bytes.is_empty()
        && bytes.len() <= MAX_KERNEL_VERSION_LEN
        && bytes[0].is_ascii_alphanumeric()
        && !version.contains("..")
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'));
    if !valid {
        return Err(op_error(
            ErrorCode::InvalidArgument,
            "Invalid kernel_version format.",
        ));
    }
    Ok(())
}

fn canonical_initramfs_rel_path(distro_id: &str, kernel_version: &str) -> Result<String, AppError> {
    match distro_id {
        "ubuntu" | "debian" | "linuxmint" | "pop" => {
            Ok(format!("boot/initrd.img-{kernel_version}"))
        }
        "fedora" | "rocky" | "almalinux" => Ok(format!("boot/initramfs-{kernel_version}.img")),
        id if id.starts_with("opensuse") => Ok(format!("boot/initramfs-{kernel_version}.img")),
        "arch" => Err(op_error(
            ErrorCode::CapabilityUnavailable,
            "Arch mkinitcpio initramfs rebuild is deferred until preset resolution is implemented.",
        )),
        _ => Err(op_error(
            ErrorCode::CapabilityUnavailable,
            "Initramfs rebuild is not supported for this distribution.",
        )),
    }
}

fn select_initramfs_plan(
    config_root: &Path,
    kernel_version: &str,
) -> Result<InitramfsPlan, AppError> {
    let os = read_host_os_release(config_root)?;
    let initramfs_rel = canonical_initramfs_rel_path(&os.id, kernel_version)?;
    let (backend, program) = match os.id.as_str() {
        "ubuntu" | "debian" | "linuxmint" | "pop" => (
            InitramfsBackend::UpdateInitramfs,
            "/usr/sbin/update-initramfs",
        ),
        "fedora" | "rocky" | "almalinux" => (InitramfsBackend::Dracut, "/usr/bin/dracut"),
        id if id.starts_with("opensuse") => (InitramfsBackend::Dracut, "/usr/bin/dracut"),
        _ => {
            return Err(op_error(
                ErrorCode::CapabilityUnavailable,
                "Initramfs rebuild is not supported for this distribution.",
            ));
        }
    };

    let binary_path = config_root.join(program.trim_start_matches('/'));
    if !binary_path.is_file() {
        return Err(op_error(
            ErrorCode::CapabilityUnavailable,
            "Required initramfs rebuild tool is unavailable.",
        ));
    }

    Ok(InitramfsPlan {
        backend,
        program,
        initramfs_rel,
    })
}

fn inspect_regular_file_nofollow(root: &Path, rel_path: &str) -> Result<Option<u64>, AppError> {
    let segments = validate_relative_path(rel_path)?;
    let root_meta = fs::symlink_metadata(root).map_err(|_| {
        op_error(
            ErrorCode::BackupFailed,
            "Config root directory is unavailable or rejected.",
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(op_error(
            ErrorCode::BackupFailed,
            "Config root must be a regular directory (symlinks rejected).",
        ));
    }

    let mut cur = root.to_path_buf();
    let Some((leaf, parents)) = segments.split_last() else {
        return Err(op_error(
            ErrorCode::BackupFailed,
            "Target path must not be empty.",
        ));
    };

    for seg in parents {
        cur.push(seg);
        let meta = match fs::symlink_metadata(&cur) {
            Ok(meta) => meta,
            Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
            Err(_) => {
                return Err(op_error(
                    ErrorCode::BackupFailed,
                    "Failed to inspect parent directory safely.",
                ));
            }
        };
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(op_error(
                ErrorCode::BackupFailed,
                "Parent directory must not be a symlink or non-directory.",
            ));
        }
    }

    cur.push(leaf);
    let meta = match fs::symlink_metadata(&cur) {
        Ok(meta) => meta,
        Err(err) if err.kind() == ErrorKind::NotFound => return Ok(None),
        Err(_) => {
            return Err(op_error(
                ErrorCode::BackupFailed,
                "Failed to inspect target file safely.",
            ));
        }
    };
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Err(op_error(
            ErrorCode::BackupFailed,
            "Target file must be a regular file (symlinks rejected).",
        ));
    }
    Ok(Some(meta.len()))
}

fn max_initramfs_bytes_u64() -> u64 {
    u64::try_from(MAX_INITRAMFS_BACKUP_BYTES).unwrap_or(u64::MAX)
}

fn prepare_initramfs_rebuild(
    kernel_version: &str,
    ctx: &OperationContext,
) -> Result<PreparedInitramfsRebuild, AppError> {
    if ctx.backup_store.is_none() || ctx.config_root.is_none() {
        return Err(op_error(
            ErrorCode::PreconditionFailed,
            "Backup store or config root is not configured.",
        ));
    }
    let root = ctx.config_root.as_ref().ok_or_else(|| {
        op_error(
            ErrorCode::PreconditionFailed,
            "Config root is not configured.",
        )
    })?;

    let plan = select_initramfs_plan(root, kernel_version)?;

    let vmlinuz_rel = format!("boot/vmlinuz-{kernel_version}");
    if inspect_regular_file_nofollow(root, &vmlinuz_rel)?.is_none() {
        return Err(op_error(
            ErrorCode::PreconditionFailed,
            "Matching kernel image is missing under boot/.",
        ));
    }

    let existing_opt = inspect_regular_file_nofollow(root, &plan.initramfs_rel)?;
    let max_bytes = max_initramfs_bytes_u64();
    if let Some(size) = existing_opt
        && size > max_bytes
    {
        return Err(op_error(
            ErrorCode::BackupFailed,
            "Existing initramfs image exceeds maximum backup size limit.",
        ));
    }
    let existing_size = existing_opt.unwrap_or(0);
    let has_prior = existing_opt.is_some();

    let free_bytes = available_bytes_on_dir(&root.join("boot"))?;
    let required_bytes = existing_size.saturating_mul(2).max(MIN_BOOT_FREE_BYTES);
    if free_bytes < required_bytes {
        return Err(op_error(
            ErrorCode::PreconditionFailed,
            "Insufficient free space under boot/ for safe initramfs rebuild.",
        ));
    }

    let prior_state = Some(json!({
        "kernel_version": kernel_version,
        "initramfs_rel_path": plan.initramfs_rel,
        "had_prior_image": has_prior,
        "existing_size_bytes": existing_size,
    }));

    Ok(PreparedInitramfsRebuild {
        plan,
        has_prior,
        prior_state,
    })
}

fn build_initramfs_args(
    backend: InitramfsBackend,
    kernel_version: &str,
    has_prior: bool,
) -> Vec<String> {
    match backend {
        InitramfsBackend::UpdateInitramfs => {
            let mode = if has_prior { "-u" } else { "-c" };
            vec![mode.to_owned(), "-k".to_owned(), kernel_version.to_owned()]
        }
        InitramfsBackend::Dracut => vec![
            "--force".to_owned(),
            format!("/boot/initramfs-{kernel_version}.img"),
            kernel_version.to_owned(),
        ],
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct InitramfsInspectionSummary {
    entries: usize,
    module_count: usize,
    has_fsck: bool,
    has_mtab: bool,
}

fn inspector_program(backend: InitramfsBackend) -> &'static str {
    match backend {
        InitramfsBackend::UpdateInitramfs => "/usr/bin/lsinitramfs",
        InitramfsBackend::Dracut => "/usr/bin/lsinitrd",
    }
}

fn is_ls_mode_token(token: &str) -> bool {
    let bytes = token.as_bytes();
    bytes.len() >= 10
        && matches!(bytes[0], b'-' | b'd' | b'l' | b'c' | b'b' | b'p' | b's')
        && bytes[1..10]
            .iter()
            .all(|b| matches!(b, b'r' | b'w' | b'x' | b's' | b'S' | b't' | b'T' | b'-'))
        && bytes[10..].iter().all(|b| matches!(b, b'.' | b'+'))
}

fn extract_dracut_entry_path(line: &str) -> Option<&str> {
    let mut fields = line.split_whitespace();
    let mode = fields.next()?;
    if !is_ls_mode_token(mode) {
        return None;
    }
    let left = line.split_once(" -> ").map_or(line, |(lhs, _)| lhs);
    let mut left_fields = left.split_whitespace();
    let _ = left_fields.next()?;
    left_fields.last()
}

fn parse_initramfs_listing(
    backend: InitramfsBackend,
    kernel_version: &str,
    stdout: &str,
) -> InitramfsInspectionSummary {
    let usr_modules_prefix = format!("usr/lib/modules/{kernel_version}/");
    let lib_modules_prefix = format!("lib/modules/{kernel_version}/");
    let mut summary = InitramfsInspectionSummary {
        entries: 0,
        module_count: 0,
        has_fsck: false,
        has_mtab: false,
    };

    for raw_line in stdout.lines() {
        let trimmed = raw_line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let raw_path = match backend {
            InitramfsBackend::Dracut => {
                let Some(path) = extract_dracut_entry_path(trimmed) else {
                    continue;
                };
                path
            }
            InitramfsBackend::UpdateInitramfs => trimmed,
        };
        let path = raw_path.strip_prefix("./").unwrap_or(raw_path);
        summary.entries += 1;
        if (path.starts_with(&usr_modules_prefix) || path.starts_with(&lib_modules_prefix))
            && path.contains(".ko")
        {
            summary.module_count += 1;
        }
        if path == "usr/sbin/fsck" || path == "sbin/fsck" {
            summary.has_fsck = true;
        }
        if path == "etc/mtab" {
            summary.has_mtab = true;
        }
    }

    summary
}

fn ensure_inspector_available(
    root: &Path,
    backend: InitramfsBackend,
) -> Result<&'static str, AppError> {
    let inspector = inspector_program(backend);
    let inspector_path = root.join(inspector.trim_start_matches('/'));
    if !inspector_path.is_file() {
        return Err(op_error(
            ErrorCode::CapabilityUnavailable,
            "Required initramfs inspection tool is unavailable.",
        ));
    }
    Ok(inspector)
}

async fn inspect_initramfs_archive(
    executor: &dyn HostExecutor,
    backend: InitramfsBackend,
    root: &Path,
    initramfs_rel: &str,
    kernel_version: &str,
    remaining_timeout: Duration,
) -> Result<InitramfsInspectionSummary, AppError> {
    let max_bytes = max_initramfs_bytes_u64();
    match inspect_regular_file_nofollow(root, initramfs_rel)? {
        Some(size) if size > 0 && size <= max_bytes => {}
        _ => {
            return Err(op_error(
                ErrorCode::OperationFailed,
                "Generated initramfs image is missing, empty, or invalid.",
            ));
        }
    }

    let inspector = ensure_inspector_available(root, backend)?;

    let inspect_timeout =
        remaining_timeout.min(Duration::from_secs(INITRAMFS_INSPECT_TIMEOUT_SECS));
    if inspect_timeout.is_zero() {
        return Err(op_error(
            ErrorCode::OperationTimeout,
            "Initramfs inspection exceeded operation timeout budget.",
        ));
    }

    let abs_path = format!("/{initramfs_rel}");
    let output = executor
        .run_with_output_limit(
            inspector,
            &[abs_path],
            inspect_timeout,
            MAX_INITRAMFS_LISTING_BYTES,
        )
        .await?;
    if output.exit_code != 0 {
        return Err(op_error(
            ErrorCode::OperationFailed,
            "Initramfs archive inspection failed.",
        ));
    }

    let summary = parse_initramfs_listing(backend, kernel_version, &output.stdout);
    let requires_mtab = backend == InitramfsBackend::UpdateInitramfs;
    let valid = summary.entries > 0
        && summary.module_count > 0
        && summary.has_fsck
        && (!requires_mtab || summary.has_mtab);
    if !valid {
        return Err(AppError {
            code: ErrorCode::OperationFailed,
            message: redact_text("Generated initramfs archive is missing required boot content.")
                .0,
            retryable: false,
            user_action: Some(
                "Inspect the initramfs generator configuration and restore the prior image before rebooting."
                    .to_owned(),
            ),
            correlation_id: "ld-operation-registry".to_owned(),
            details: Some(json!({
                "entries": summary.entries,
                "module_count": summary.module_count,
                "has_fsck": summary.has_fsck,
                "has_mtab": summary.has_mtab,
            })),
        });
    }

    Ok(summary)
}

fn is_valid_initramfs_image(root: &Path, initramfs_rel: &str) -> bool {
    let max_bytes = max_initramfs_bytes_u64();
    matches!(
        inspect_regular_file_nofollow(root, initramfs_rel),
        Ok(Some(size)) if size > 0 && size <= max_bytes
    )
}

async fn run_and_validate_initramfs_rebuild(
    executor: &dyn HostExecutor,
    plan: &InitramfsPlan,
    root: &Path,
    kernel_version: &str,
    has_prior: bool,
    timeout: Duration,
) -> Result<InitramfsInspectionSummary, AppError> {
    let cmd_args = build_initramfs_args(plan.backend, kernel_version, has_prior);
    let started_at = Instant::now();
    let output = executor.run(plan.program, &cmd_args, timeout).await?;
    if output.exit_code != 0 {
        return Err(op_error(
            ErrorCode::OperationFailed,
            "Initramfs rebuild command failed.",
        ));
    }
    if !is_valid_initramfs_image(root, &plan.initramfs_rel) {
        return Err(op_error(
            ErrorCode::OperationFailed,
            "Generated initramfs image is missing, empty, or invalid.",
        ));
    }
    let remaining = timeout.saturating_sub(started_at.elapsed());
    inspect_initramfs_archive(
        executor,
        plan.backend,
        root,
        &plan.initramfs_rel,
        kernel_version,
        remaining,
    )
    .await
}

fn attach_backup_or_restore(
    mut err: AppError,
    store: &BackupStore,
    root: &Path,
    initramfs_rel: &str,
    prior_backup: Option<&BackupArtifact>,
    kernel_version: &str,
) -> AppError {
    let Some(backup) = prior_backup else {
        return err;
    };
    let mut details_map = match err.details.take() {
        Some(Value::Object(map)) => map,
        _ => serde_json::Map::new(),
    };
    details_map.insert("pre_rebuild_backup_id".to_owned(), json!(backup.id));

    let matches_prior = sha256_file_nofollow(root, initramfs_rel, MAX_INITRAMFS_BACKUP_BYTES)
        .is_ok_and(|digest| digest == backup.checksum_sha256);
    if matches_prior {
        err.message = redact_text(&format!(
            "Initramfs rebuild failed for {kernel_version}; prior backup {} retained.",
            backup.id
        ))
        .0;
        details_map.insert("restored_prior".to_owned(), json!(false));
        err.details = Some(Value::Object(details_map));
        return err;
    }

    let restored =
        store.restore_backup_with_limit(backup, root, initramfs_rel, MAX_INITRAMFS_BACKUP_BYTES);
    let (msg, restored_prior, restore_error_code) = match restored {
        Ok(()) => (
            format!(
                "Initramfs rebuild failed for {kernel_version}; immediately restored backup {}.",
                backup.id
            ),
            true,
            None,
        ),
        Err(restore_err) => (
            format!(
                "Initramfs rebuild failed for {kernel_version} and automatic restore of backup {} failed.",
                backup.id
            ),
            false,
            Some(serde_json::to_value(restore_err.code).unwrap_or(Value::Null)),
        ),
    };
    details_map.insert("restored_prior".to_owned(), json!(restored_prior));
    if let Some(code) = restore_error_code {
        details_map.insert("restore_error_code".to_owned(), code);
    }
    err.message = redact_text(&msg).0;
    err.user_action =
        Some("Verify /boot contents and backup integrity before rebooting.".to_owned());
    err.details = Some(Value::Object(details_map));
    err
}

pub(crate) struct BootInitramfsRebuildOp {
    pub(crate) executor: Arc<dyn HostExecutor>,
}

#[async_trait]
impl RepairOperation for BootInitramfsRebuildOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "boot.initramfs.rebuild",
            version: "1.0.0",
            polkit_action_id: POLKIT_BOOT_REPAIR,
            risk: RepairRisk::High,
            requires_backup: true,
            rollback_supported: true,
            supports_verification: true,
            idempotency: IdempotencyClass::NonIdempotent,
            timeout_seconds: 120,
            audit_class: "boot.initramfs_rebuild",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let parsed: InitramfsRebuildArgs = parse_strict(args)?;
        validate_kernel_version(&parsed.kernel_version)
    }

    async fn preflight(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let parsed: InitramfsRebuildArgs = parse_strict(args)?;
        validate_kernel_version(&parsed.kernel_version)?;
        match prepare_initramfs_rebuild(&parsed.kernel_version, ctx) {
            Ok(prepared) => Ok(PreflightResult {
                allowed: true,
                reasons: Vec::new(),
                requires_backup: true,
                prior_state: prepared.prior_state,
            }),
            Err(err) => Ok(PreflightResult {
                allowed: false,
                reasons: vec![err.message],
                requires_backup: true,
                prior_state: None,
            }),
        }
    }

    async fn execute(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let parsed: InitramfsRebuildArgs = parse_strict(args)?;
        let kernel_version = parsed.kernel_version;
        validate_kernel_version(&kernel_version)?;
        let prepared = prepare_initramfs_rebuild(&kernel_version, ctx)?;

        let store = ctx.backup_store.as_ref().ok_or_else(|| {
            op_error(
                ErrorCode::PreconditionFailed,
                "Backup store is not configured.",
            )
        })?;
        let root = ctx.config_root.as_ref().ok_or_else(|| {
            op_error(
                ErrorCode::PreconditionFailed,
                "Config root is not configured.",
            )
        })?;
        // Fail fast before backing up or mutating /boot when inspection cannot run.
        let _ = ensure_inspector_available(root, prepared.plan.backend)?;

        let resource_id = format!("initramfs:{kernel_version}");
        let prior_backup = if prepared.has_prior {
            Some(store.create_backup_with_limit(
                root,
                &prepared.plan.initramfs_rel,
                &resource_id,
                ctx.transaction_id,
                ctx.now,
                MAX_INITRAMFS_BACKUP_BYTES,
            )?)
        } else {
            None
        };

        let timeout = Duration::from_secs(u64::from(self.metadata().timeout_seconds));
        let inspection = run_and_validate_initramfs_rebuild(
            self.executor.as_ref(),
            &prepared.plan,
            root,
            &kernel_version,
            prepared.has_prior,
            timeout,
        )
        .await
        .map_err(|err| {
            attach_backup_or_restore(
                err,
                store,
                root,
                &prepared.plan.initramfs_rel,
                prior_backup.as_ref(),
                &kernel_version,
            )
        })?;

        let (summary, rollback_handle) = if let Some(backup) = prior_backup {
            (
                format!(
                    "Rebuilt initramfs for kernel {kernel_version} ({} entries, {} modules).",
                    inspection.entries, inspection.module_count
                ),
                Some(json!({
                    "pre_rebuild_backup_id": backup.id,
                    "kernel_version": kernel_version,
                    "initramfs_rel_path": prepared.plan.initramfs_rel,
                })),
            )
        } else {
            (
                format!(
                    "Created initramfs for kernel {kernel_version} ({} entries, {} modules; no prior image available for rollback).",
                    inspection.entries, inspection.module_count
                ),
                None,
            )
        };

        Ok(OperationResult {
            summary,
            changed_resources: vec![resource_id],
            rollback_handle,
        })
    }

    async fn verify(&self, args: &Value, ctx: &OperationContext) -> Result<bool, AppError> {
        let parsed: InitramfsRebuildArgs = parse_strict(args)?;
        validate_kernel_version(&parsed.kernel_version)?;
        let Some(root) = ctx.config_root.as_ref() else {
            return Ok(false);
        };
        let plan = select_initramfs_plan(root, &parsed.kernel_version)?;
        let max_bytes = max_initramfs_bytes_u64();
        let Some(size) = inspect_regular_file_nofollow(root, &plan.initramfs_rel)? else {
            return Ok(false);
        };
        if size == 0 || size > max_bytes {
            return Ok(false);
        }
        match inspect_initramfs_archive(
            self.executor.as_ref(),
            plan.backend,
            root,
            &plan.initramfs_rel,
            &parsed.kernel_version,
            Duration::from_secs(INITRAMFS_INSPECT_TIMEOUT_SECS),
        )
        .await
        {
            Ok(_) => Ok(true),
            Err(err) if err.code == ErrorCode::OperationFailed => Ok(false),
            Err(err) => Err(err),
        }
    }

    async fn rollback(&self, handle: &Value, ctx: &OperationContext) -> Result<(), AppError> {
        let parsed: InitramfsRollbackHandle = parse_strict(handle)?;
        validate_kernel_version(&parsed.kernel_version)?;

        let store = ctx.backup_store.as_ref().ok_or_else(|| {
            op_error(
                ErrorCode::PreconditionFailed,
                "Backup store is not configured.",
            )
        })?;
        let root = ctx.config_root.as_ref().ok_or_else(|| {
            op_error(
                ErrorCode::PreconditionFailed,
                "Config root is not configured.",
            )
        })?;

        let os = read_host_os_release(root)?;
        let expected_rel = canonical_initramfs_rel_path(&os.id, &parsed.kernel_version)?;
        if parsed.initramfs_rel_path != expected_rel {
            return Err(op_error(
                ErrorCode::InvalidArgument,
                "Rollback initramfs_rel_path does not match canonical path for host distribution and kernel_version.",
            ));
        }

        let backup = store.find_backup(parsed.pre_rebuild_backup_id)?;
        if backup.transaction_id != ctx.transaction_id {
            return Err(op_error(
                ErrorCode::BackupFailed,
                "Pre-rebuild backup does not belong to this transaction.",
            ));
        }
        let expected_resource_id = format!("initramfs:{}", parsed.kernel_version);
        if backup.resource_id != expected_resource_id {
            return Err(op_error(
                ErrorCode::BackupFailed,
                "Pre-rebuild backup does not match requested kernel_version.",
            ));
        }
        store.restore_backup_with_limit(
            &backup,
            root,
            &parsed.initramfs_rel_path,
            MAX_INITRAMFS_BACKUP_BYTES,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_initramfs_listing_handles_update_initramfs_and_dracut_formats() {
        let ubuntu_listing = "\
.
./usr/lib/modules/6.8.0-155+custom/kernel/fs/ext4/ext4.ko.zst
lib/modules/6.8.0-155+custom/kernel/drivers/nvme/host/nvme.ko.xz
usr/lib/modules/6.7.0-other/kernel/fs/ext4/ext4.ko.zst
./usr/sbin/fsck
etc/mtab
";
        let ubuntu_summary = parse_initramfs_listing(
            InitramfsBackend::UpdateInitramfs,
            "6.8.0-155+custom",
            ubuntu_listing,
        );
        assert_eq!(
            ubuntu_summary,
            InitramfsInspectionSummary {
                entries: 6,
                module_count: 2,
                has_fsck: true,
                has_mtab: true,
            }
        );

        let dracut_listing = "\
Image: /boot/initramfs-6.11.4-301.fc41.x86_64.img: 45M
========================================================================
Version: dracut-103-1.fc41
drwxr-xr-x   2 root     root            0 Oct 20 12:00 .
lrwxrwxrwx   1 root     root           17 Oct 20 12:00 etc/mtab -> /proc/self/mounts
-rwxr-xr-x   1 root     root        56789 Oct 20 12:00 usr/sbin/fsck
-rw-r--r--   1 root     root       123456 Oct 20 12:00 usr/lib/modules/6.11.4-301.fc41.x86_64/kernel/fs/ext4/ext4.ko.xz
-rw-r--r--   1 root     root        65432 Oct 20 12:00 usr/lib/modules/6.11.4-301.fc41.x86_64/kernel/drivers/nvme/nvme.ko.zst
";
        let dracut_summary = parse_initramfs_listing(
            InitramfsBackend::Dracut,
            "6.11.4-301.fc41.x86_64",
            dracut_listing,
        );
        assert_eq!(
            dracut_summary,
            InitramfsInspectionSummary {
                entries: 5,
                module_count: 2,
                has_fsck: true,
                has_mtab: true,
            }
        );
    }
}
