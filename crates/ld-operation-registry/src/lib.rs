//! Compiled allowlisted repair operation registry (ADR-003, TDD §8.2).

use async_trait::async_trait;
use ld_agent_protocol::is_valid_operation_id;
use ld_backup::{BackupStore, sha256_hex};
use ld_config::redact_text;
use ld_domain::{
    AppError, BackupId, ErrorCode, RepairRisk, RepairStepId, RepairTransactionId, UnixMillis,
};
use rustix::process::{Pid, Signal, kill_process_group};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

mod phase4_ops;

use phase4_ops::{BootInitramfsRebuildOp, FileApplyConfigEditOp, FileApplyFstabEditOp};

/// Explicitly prohibited generic execution operation IDs (ADR-003, TDD §8.2).
pub const PROHIBITED_OPERATIONS: &[&str] = &[
    "shell.run",
    "command.execute",
    "write_arbitrary_file",
    "delete_path",
];

const MAX_COMMAND_OUTPUT_BYTES: u64 = 64 * 1024;
const MAX_INSPECTION_OUTPUT_BYTES: u64 = 16 * 1024 * 1024;
const ALLOWED_BINARIES: &[&str] = &[
    "/usr/bin/systemctl",
    "/usr/bin/apt-get",
    "/usr/bin/dnf",
    "/usr/bin/resolvectl",
    "/usr/bin/nscd",
    "/usr/sbin/update-initramfs",
    "/usr/bin/dracut",
    "/usr/bin/lsinitramfs",
    "/usr/bin/lsinitrd",
];

/// Polkit action IDs aligned with `packaging/polkit/org.linuxdoctor.agent.policy`.
pub const POLKIT_SERVICE_CONTROL: &str = "org.linuxdoctor.agent.service-control";
/// Polkit action ID for package metadata refresh operations.
pub const POLKIT_PACKAGE_REPAIR: &str = "org.linuxdoctor.agent.package-repair";
/// Polkit action ID for scoped config backup/restore operations.
pub const POLKIT_STORAGE_RECOVERY: &str = "org.linuxdoctor.agent.storage-recovery";
/// Polkit action ID for boot-critical recovery operations (`fstab` edits, initramfs rebuilds).
pub const POLKIT_BOOT_REPAIR: &str = "org.linuxdoctor.agent.boot-repair";

/// Idempotency classification required for every compiled operation (`ADR-003`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum IdempotencyClass {
    /// Safe to repeat when state is verified.
    Idempotent,
    /// Deduplicated by opaque identifier or backup handle.
    Deduplicated,
    /// Must require fresh preflight and user approval before retry.
    NonIdempotent,
}

/// Static metadata declared by each compiled repair operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OperationMetadata {
    /// Canonical operation identifier.
    pub id: &'static str,
    /// Semantic version of the operation contract.
    pub version: &'static str,
    /// Associated Polkit action ID.
    pub polkit_action_id: &'static str,
    /// Canonical risk classification (`ADR-009`).
    pub risk: RepairRisk,
    /// Whether a verified backup is required prior to execution.
    pub requires_backup: bool,
    /// Whether a rollback path is supported.
    pub rollback_supported: bool,
    /// Whether `verify()` performs a real postcondition check rather than reporting unsupported.
    pub supports_verification: bool,
    /// Idempotency class (`ADR-003`).
    pub idempotency: IdempotencyClass,
    /// Bounded execution timeout in seconds.
    pub timeout_seconds: u32,
    /// Audit classification label.
    pub audit_class: &'static str,
}

/// Per-invocation execution context passed to compiled operations.
#[derive(Debug, Clone)]
pub struct OperationContext {
    /// Owning repair transaction identifier.
    pub transaction_id: RepairTransactionId,
    /// Executing repair step identifier.
    pub step_id: RepairStepId,
    /// Request/audit correlation identifier.
    pub correlation_id: String,
    /// Optional app-owned backup store for config backup/restore operations.
    pub backup_store: Option<Arc<BackupStore>>,
    /// Optional root directory containing allowlisted config files.
    pub config_root: Option<PathBuf>,
    /// Execution timestamp (UTC Unix ms).
    pub now: UnixMillis,
}

/// Outcome of a non-mutating precondition check.
#[derive(Debug, Clone, PartialEq)]
pub struct PreflightResult {
    /// Whether execution preconditions passed.
    pub allowed: bool,
    /// Safe explanatory reasons when blocked or warning.
    pub reasons: Vec<String>,
    /// Whether a backup is required before mutation.
    pub requires_backup: bool,
    /// Optional redacted snapshot of prior state.
    pub prior_state: Option<Value>,
}

/// Safe redacted outcome of a compiled operation invocation.
#[derive(Debug, Clone, PartialEq)]
pub struct OperationResult {
    /// Redacted summary string.
    pub summary: String,
    /// Logical identifiers of changed resources.
    pub changed_resources: Vec<String>,
    /// Minimal redacted rollback handle, if rollback is supported.
    pub rollback_handle: Option<Value>,
}

/// Output captured from a fixed-binary [`HostExecutor`] invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CommandOutput {
    /// Process exit code.
    pub exit_code: i32,
    /// Bounded stdout text.
    pub stdout: String,
    /// Bounded stderr text.
    pub stderr: String,
}

/// Injectable non-shell executor enforcing static executable paths (`program: &'static str`).
#[async_trait]
pub trait HostExecutor: Send + Sync {
    /// Executes an allowlisted fixed binary directly (zero shell invocation/interpolation).
    async fn run(
        &self,
        program: &'static str,
        args: &[String],
        timeout: Duration,
    ) -> Result<CommandOutput, AppError>;

    /// Executes an allowlisted fixed binary with a caller-specified raw stdout/stderr cap.
    ///
    /// Implementations enforcing the raw limit return `OperationFailed` if raw stdout exceeds
    /// `max_output_bytes` (checked before UTF-8 lossy conversion and redaction).
    async fn run_with_output_limit(
        &self,
        program: &'static str,
        args: &[String],
        timeout: Duration,
        max_output_bytes: u64,
    ) -> Result<CommandOutput, AppError> {
        let _ = max_output_bytes;
        self.run(program, args, timeout).await
    }
}

/// Production fixed-binary executor (no `/bin/sh`, bounded reads, kills child on timeout).
#[derive(Debug, Default, Clone, Copy)]
pub struct DirectHostExecutor;

impl DirectHostExecutor {
    async fn run_with_limit_impl(
        &self,
        program: &'static str,
        args: &[String],
        timeout: Duration,
        max_output_bytes: u64,
        fail_on_stdout_overflow: bool,
    ) -> Result<CommandOutput, AppError> {
        if !ALLOWED_BINARIES.contains(&program) {
            return Err(op_error(
                ErrorCode::UnsafeOperation,
                "Executable path is not in the compiled binary allowlist.",
            ));
        }
        let limit = max_output_bytes.clamp(1, MAX_INSPECTION_OUTPUT_BYTES);
        let owned_args = args.to_vec();
        tokio::task::spawn_blocking(move || {
            run_direct_blocking(
                program,
                &owned_args,
                timeout,
                limit,
                fail_on_stdout_overflow,
            )
        })
        .await
        .map_err(|_| op_error(ErrorCode::OperationFailed, "Command worker task panicked."))?
    }
}

#[async_trait]
impl HostExecutor for DirectHostExecutor {
    async fn run(
        &self,
        program: &'static str,
        args: &[String],
        timeout: Duration,
    ) -> Result<CommandOutput, AppError> {
        self.run_with_limit_impl(program, args, timeout, MAX_COMMAND_OUTPUT_BYTES, false)
            .await
    }

    async fn run_with_output_limit(
        &self,
        program: &'static str,
        args: &[String],
        timeout: Duration,
        max_output_bytes: u64,
    ) -> Result<CommandOutput, AppError> {
        self.run_with_limit_impl(program, args, timeout, max_output_bytes, true)
            .await
    }
}

fn kill_child_process_group(child: &mut Child) {
    if let Ok(raw_pid) = i32::try_from(child.id())
        && let Some(pgid) = Pid::from_raw(raw_pid)
    {
        let _ = kill_process_group(pgid, Signal::KILL);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn run_direct_blocking(
    program: &'static str,
    args: &[String],
    timeout: Duration,
    max_output_bytes: u64,
    fail_on_stdout_overflow: bool,
) -> Result<CommandOutput, AppError> {
    let mut child = Command::new(program)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0)
        .spawn()
        .map_err(|_| {
            op_error(
                ErrorCode::CapabilityUnavailable,
                "Required tool is unavailable.",
            )
        })?;

    let stdout_reader = spawn_bounded_reader(child.stdout.take(), max_output_bytes);
    let stderr_reader = spawn_bounded_reader(child.stderr.take(), max_output_bytes);

    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Ok(None) => {
                kill_child_process_group(&mut child);
                let _ = stdout_reader.1.recv_timeout(Duration::from_millis(200));
                let _ = stderr_reader.1.recv_timeout(Duration::from_millis(200));
                return Err(op_error(
                    ErrorCode::OperationTimeout,
                    "Operation exceeded its timeout budget and was terminated.",
                ));
            }
            Err(_) => {
                kill_child_process_group(&mut child);
                let _ = stdout_reader.1.recv_timeout(Duration::from_millis(200));
                let _ = stderr_reader.1.recv_timeout(Duration::from_millis(200));
                return Err(op_error(
                    ErrorCode::OperationFailed,
                    "Failed while waiting for operation process.",
                ));
            }
        }
    };

    let stdout = finalize_stdout(join_bounded_reader(stdout_reader), fail_on_stdout_overflow)?;
    let stderr = join_bounded_reader(stderr_reader).text;
    Ok(CommandOutput {
        exit_code: status.code().unwrap_or(-1),
        stdout,
        stderr,
    })
}

struct BoundedReadOutput {
    text: String,
    truncated: bool,
}

fn finalize_stdout(
    output: BoundedReadOutput,
    fail_on_stdout_overflow: bool,
) -> Result<String, AppError> {
    if fail_on_stdout_overflow && output.truncated {
        return Err(op_error(
            ErrorCode::OperationFailed,
            "Command output exceeded maximum inspection limit.",
        ));
    }
    Ok(output.text)
}

fn spawn_bounded_reader<R: Read + Send + 'static>(
    reader: Option<R>,
    max_output_bytes: u64,
) -> (
    std::thread::JoinHandle<()>,
    std::sync::mpsc::Receiver<BoundedReadOutput>,
) {
    let (tx, rx) = std::sync::mpsc::sync_channel(1);
    let handle = std::thread::spawn(move || {
        let Some(mut r) = reader else {
            let _ = tx.send(BoundedReadOutput {
                text: String::new(),
                truncated: false,
            });
            return;
        };
        let mut buf = Vec::new();
        let _ = r
            .by_ref()
            .take(max_output_bytes.saturating_add(1))
            .read_to_end(&mut buf);
        let truncated = u64::try_from(buf.len()).unwrap_or(u64::MAX) > max_output_bytes;
        if truncated {
            let cap = usize::try_from(max_output_bytes).unwrap_or(usize::MAX);
            buf.truncate(cap);
            // Drain excess bytes so the child never deadlocks on a full pipe buffer.
            let _ = io::copy(&mut r, &mut io::sink());
        }
        let _ = tx.send(BoundedReadOutput {
            text: redact_text(&String::from_utf8_lossy(&buf)).0,
            truncated,
        });
    });
    (handle, rx)
}

fn join_bounded_reader(
    reader: (
        std::thread::JoinHandle<()>,
        std::sync::mpsc::Receiver<BoundedReadOutput>,
    ),
) -> BoundedReadOutput {
    let _ = reader.0.join();
    reader.1.try_recv().unwrap_or(BoundedReadOutput {
        text: String::new(),
        truncated: false,
    })
}

/// Trait implemented by every compiled, allowlisted repair operation (`ADR-003`).
#[async_trait]
pub trait RepairOperation: Send + Sync {
    /// Returns immutable static operation metadata.
    fn metadata(&self) -> OperationMetadata;
    /// Validates typed arguments strictly without side effects.
    ///
    /// # Errors
    ///
    /// Returns `InvalidArgument` on unknown fields, bad types, or disallowed values.
    fn validate_arguments(&self, args: &Value) -> Result<(), AppError>;
    /// Checks preconditions without mutating host state.
    async fn preflight(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError>;
    /// Executes one allowlisted operation.
    async fn execute(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<OperationResult, AppError>;
    /// Verifies postconditions (read-only).
    async fn verify(&self, args: &Value, ctx: &OperationContext) -> Result<bool, AppError>;
    /// Attempts rollback using a minimal redacted handle.
    async fn rollback(&self, handle: &Value, ctx: &OperationContext) -> Result<(), AppError>;
}

/// Allowlisted user systemd service names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserServiceName {
    /// `PipeWire` audio server.
    #[serde(rename = "pipewire")]
    Pipewire,
    /// `PipeWire` `PulseAudio` compatibility service.
    #[serde(rename = "pipewire-pulse")]
    PipewirePulse,
    /// `WirePlumber` session manager.
    #[serde(rename = "wireplumber")]
    Wireplumber,
    /// `PulseAudio` server.
    #[serde(rename = "pulseaudio")]
    Pulseaudio,
}

impl UserServiceName {
    fn as_str(self) -> &'static str {
        match self {
            Self::Pipewire => "pipewire",
            Self::PipewirePulse => "pipewire-pulse",
            Self::Wireplumber => "wireplumber",
            Self::Pulseaudio => "pulseaudio",
        }
    }
}

/// Allowlisted system systemd service names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SystemServiceName {
    /// `NetworkManager` daemon.
    #[serde(rename = "NetworkManager")]
    NetworkManager,
    /// systemd-resolved DNS stub resolver.
    #[serde(rename = "systemd-resolved")]
    SystemdResolved,
    /// `BlueZ` Bluetooth daemon.
    #[serde(rename = "bluetooth")]
    Bluetooth,
    /// CUPS printing daemon.
    #[serde(rename = "cups")]
    Cups,
    /// Avahi mDNS daemon.
    #[serde(rename = "avahi-daemon")]
    AvahiDaemon,
}

impl SystemServiceName {
    fn as_str(self) -> &'static str {
        match self {
            Self::NetworkManager => "NetworkManager",
            Self::SystemdResolved => "systemd-resolved",
            Self::Bluetooth => "bluetooth",
            Self::Cups => "cups",
            Self::AvahiDaemon => "avahi-daemon",
        }
    }
}

/// Allowlisted configuration identifiers mapped strictly to fixed relative paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AllowlistedConfigId {
    /// `etc/systemd/resolved.conf`
    ResolvedConf,
    /// `etc/fstab`
    Fstab,
    /// `etc/hosts`
    Hosts,
    /// `etc/nsswitch.conf`
    NsswitchConf,
    /// `etc/wireplumber/wireplumber.conf`
    WireplumberConf,
    /// `etc/ld.so.conf`
    LdSoConf,
}

impl AllowlistedConfigId {
    /// Returns the canonical `snake_case` identifier string.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ResolvedConf => "resolved_conf",
            Self::Fstab => "fstab",
            Self::Hosts => "hosts",
            Self::NsswitchConf => "nsswitch_conf",
            Self::WireplumberConf => "wireplumber_conf",
            Self::LdSoConf => "ld_so_conf",
        }
    }

    /// Returns the fixed relative path under `config_root`.
    pub fn relative_path(self) -> &'static str {
        match self {
            Self::ResolvedConf => "etc/systemd/resolved.conf",
            Self::Fstab => "etc/fstab",
            Self::Hosts => "etc/hosts",
            Self::NsswitchConf => "etc/nsswitch.conf",
            Self::WireplumberConf => "etc/wireplumber/wireplumber.conf",
            Self::LdSoConf => "etc/ld.so.conf",
        }
    }

    /// Returns the canonical absolute configuration file path.
    pub fn absolute_path(self) -> &'static str {
        match self {
            Self::ResolvedConf => "/etc/systemd/resolved.conf",
            Self::Fstab => "/etc/fstab",
            Self::Hosts => "/etc/hosts",
            Self::NsswitchConf => "/etc/nsswitch.conf",
            Self::WireplumberConf => "/etc/wireplumber/wireplumber.conf",
            Self::LdSoConf => "/etc/ld.so.conf",
        }
    }
}

/// Configuration identifiers editable via `file.apply_config_edit` (`storage-recovery`).
///
/// Structurally excludes `fstab` (handled separately by `file.apply_fstab_edit` under
/// `boot-repair`), `ld_so_conf`, `resolv.conf`, and `wireplumber_conf`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EditableConfigId {
    /// `etc/hosts`
    Hosts,
    /// `etc/nsswitch.conf`
    NsswitchConf,
    /// `etc/systemd/resolved.conf`
    ResolvedConf,
}

impl EditableConfigId {
    /// Converts to the broader [`AllowlistedConfigId`].
    pub fn to_allowlisted(self) -> AllowlistedConfigId {
        match self {
            Self::Hosts => AllowlistedConfigId::Hosts,
            Self::NsswitchConf => AllowlistedConfigId::NsswitchConf,
            Self::ResolvedConf => AllowlistedConfigId::ResolvedConf,
        }
    }

    /// Returns the canonical `snake_case` identifier string.
    pub fn as_str(self) -> &'static str {
        self.to_allowlisted().as_str()
    }

    /// Returns the fixed relative path under `config_root`.
    pub fn relative_path(self) -> &'static str {
        self.to_allowlisted().relative_path()
    }

    /// Returns the canonical absolute configuration file path.
    pub fn absolute_path(self) -> &'static str {
        self.to_allowlisted().absolute_path()
    }
}

/// Resolves an allowlisted logical `config_id` to its fixed relative path (zero user paths).
///
/// # Errors
///
/// Returns `InvalidArgument` if `config_id` is not in [`AllowlistedConfigId`].
pub fn resolve_allowlisted_config_path(config_id: &str) -> Result<&'static str, AppError> {
    let parsed: AllowlistedConfigId =
        serde_json::from_value(Value::String(config_id.to_owned()))
            .map_err(|_| op_error(ErrorCode::InvalidArgument, "Unknown allowlisted config_id."))?;
    Ok(parsed.relative_path())
}

/// Allowlisted DNS cache backend identifiers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DnsBackendId {
    /// `systemd-resolved` via `resolvectl flush-caches`.
    #[serde(rename = "systemd-resolved")]
    SystemdResolved,
    /// `nscd` via `nscd -i hosts`.
    #[serde(rename = "nscd")]
    Nscd,
    /// `dnsmasq` reload via `systemctl reload dnsmasq`.
    #[serde(rename = "dnsmasq")]
    Dnsmasq,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UserServiceArgs {
    service_name: UserServiceName,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SystemServiceArgs {
    service_name: SystemServiceName,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct BackupConfigArgs {
    config_id: AllowlistedConfigId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreConfigBackupArgs {
    backup_id: BackupId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FlushDnsArgs {
    backend_id: DnsBackendId,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ServiceRollbackHandle {
    service_name: String,
    previous_state: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct RestoreRollbackHandle {
    pre_restore_backup_id: BackupId,
    config_id: AllowlistedConfigId,
}

/// Compiled operation registry disallowing arbitrary execution and duplicate IDs.
#[derive(Default)]
pub struct OperationRegistry {
    ops: BTreeMap<&'static str, Arc<dyn RepairOperation>>,
}

impl OperationRegistry {
    /// Creates an empty registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates a registry populated with all 11 canonical TDD §8.2 and Phase 4 operations.
    ///
    /// # Panics
    ///
    /// Panics only if a built-in static operation violates registry invariants.
    pub fn with_default_operations(executor: Arc<dyn HostExecutor>) -> Self {
        Self::from_built_in(vec![
            Arc::new(UserServiceInspectOp {
                executor: executor.clone(),
            }),
            Arc::new(UserServiceRestartOp {
                executor: executor.clone(),
            }),
            Arc::new(SystemServiceRestartOp {
                executor: executor.clone(),
            }),
            Arc::new(AptRefreshMetadataOp {
                executor: executor.clone(),
            }),
            Arc::new(DnfRefreshMetadataOp {
                executor: executor.clone(),
            }),
            Arc::new(FileBackupConfigOp),
            Arc::new(FileRestoreConfigBackupOp),
            Arc::new(FileApplyConfigEditOp),
            Arc::new(FileApplyFstabEditOp),
            Arc::new(BootInitramfsRebuildOp {
                executor: executor.clone(),
            }),
            Arc::new(FlushDnsCacheOp { executor }),
        ])
    }

    /// Creates a registry populated strictly with the 7 offline root-agent operations.
    ///
    /// # Panics
    ///
    /// Panics only if a built-in static operation violates registry invariants.
    pub fn with_privileged_offline_operations(executor: Arc<dyn HostExecutor>) -> Self {
        Self::from_built_in(vec![
            Arc::new(FileBackupConfigOp),
            Arc::new(FileRestoreConfigBackupOp),
            Arc::new(FileApplyConfigEditOp),
            Arc::new(FileApplyFstabEditOp),
            Arc::new(BootInitramfsRebuildOp {
                executor: executor.clone(),
            }),
            Arc::new(SystemServiceRestartOp {
                executor: executor.clone(),
            }),
            Arc::new(FlushDnsCacheOp { executor }),
        ])
    }

    /// Creates a registry populated strictly with the 2 unprivileged user-session operations.
    ///
    /// # Panics
    ///
    /// Panics only if a built-in static operation violates registry invariants.
    pub fn with_user_session_operations(executor: Arc<dyn HostExecutor>) -> Self {
        Self::from_built_in(vec![
            Arc::new(UserServiceInspectOp {
                executor: executor.clone(),
            }),
            Arc::new(UserServiceRestartOp { executor }),
        ])
    }

    fn from_built_in(ops: Vec<Arc<dyn RepairOperation>>) -> Self {
        let mut reg = Self::new();
        for op in ops {
            reg.register(op).expect("built-in operation must register");
        }
        reg
    }

    /// Registers one compiled operation, rejecting prohibited, malformed, or duplicate IDs.
    ///
    /// # Errors
    ///
    /// Returns `UnsafeOperation`, `InvalidArgument`, or `Conflict`.
    pub fn register(&mut self, op: Arc<dyn RepairOperation>) -> Result<(), AppError> {
        let meta = op.metadata();
        if PROHIBITED_OPERATIONS.contains(&meta.id) {
            return Err(op_error(
                ErrorCode::UnsafeOperation,
                "Refusing to register prohibited generic execution operation.",
            ));
        }
        if !is_valid_operation_id(meta.id) {
            return Err(op_error(
                ErrorCode::InvalidArgument,
                "Operation identifier violates allowlist format.",
            ));
        }
        if self.ops.contains_key(meta.id) {
            return Err(op_error(
                ErrorCode::Conflict,
                "Operation identifier is already registered.",
            ));
        }
        self.ops.insert(meta.id, op);
        Ok(())
    }

    /// Returns a registered operation by ID, explicitly rejecting prohibited IDs.
    ///
    /// # Errors
    ///
    /// Returns `UnsafeOperation` for prohibited IDs and `NotFound` for unknown IDs.
    pub fn get(&self, operation_id: &str) -> Result<Arc<dyn RepairOperation>, AppError> {
        if PROHIBITED_OPERATIONS.contains(&operation_id) {
            return Err(op_error(
                ErrorCode::UnsafeOperation,
                "Operation is prohibited; generic execution is never supported.",
            ));
        }
        self.ops.get(operation_id).cloned().ok_or_else(|| {
            op_error(
                ErrorCode::NotFound,
                "Requested operation_id is not registered.",
            )
        })
    }

    /// Lists all registered static operation identifiers in sorted order.
    pub fn ids(&self) -> Vec<&'static str> {
        self.ops.keys().copied().collect()
    }

    /// Lists metadata for all registered operations in deterministic sorted ID order.
    pub fn list_metadata(&self) -> Vec<OperationMetadata> {
        self.ops.values().map(|op| op.metadata()).collect()
    }

    /// Validates an operation ID and its strict typed arguments without executing it.
    ///
    /// # Errors
    ///
    /// Returns `UnsafeOperation`, `NotFound`, or `InvalidArgument`.
    pub fn validate_operation_call(
        &self,
        operation_id: &str,
        args: &Value,
    ) -> Result<OperationMetadata, AppError> {
        let op = self.get(operation_id)?;
        validate_safe_strings_for_op(operation_id, args)?;
        op.validate_arguments(args)?;
        Ok(op.metadata())
    }
}

fn validate_safe_strings_for_op(operation_id: &str, args: &Value) -> Result<(), AppError> {
    let exempt_proposed_content = matches!(
        operation_id,
        "file.apply_config_edit" | "file.apply_fstab_edit"
    );
    if exempt_proposed_content && let Value::Object(map) = args {
        for (k, v) in map {
            validate_safe_strings(&Value::String(k.clone()))?;
            if k == "proposed_content" && v.is_string() {
                continue;
            }
            validate_safe_strings(v)?;
        }
        return Ok(());
    }
    validate_safe_strings(args)
}

pub(crate) fn validate_safe_strings(value: &Value) -> Result<(), AppError> {
    match value {
        Value::String(s)
            if s.contains("..")
                || s.contains('\0')
                || s.chars()
                    .any(|c| c.is_control() || matches!(c, ';' | '|' | '&' | '`' | '$')) =>
        {
            return Err(op_error(
                ErrorCode::InvalidArgument,
                "Argument string contains disallowed traversal or shell metacharacters.",
            ));
        }
        Value::Array(items) => {
            for item in items {
                validate_safe_strings(item)?;
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                validate_safe_strings(&Value::String(k.clone()))?;
                validate_safe_strings(v)?;
            }
        }
        _ => {}
    }
    Ok(())
}

pub(crate) fn parse_strict<T: for<'de> Deserialize<'de>>(args: &Value) -> Result<T, AppError> {
    validate_safe_strings(args)?;
    serde_json::from_value(args.clone()).map_err(|_| {
        op_error(
            ErrorCode::InvalidArgument,
            "Operation arguments failed strict schema validation.",
        )
    })
}

async fn query_service_state(
    executor: &dyn HostExecutor,
    user_scope: bool,
    service: &str,
    timeout: Duration,
) -> Result<String, AppError> {
    let mut cmd_args = Vec::new();
    if user_scope {
        cmd_args.push("--user".to_owned());
    }
    cmd_args.push("is-active".to_owned());
    cmd_args.push(service.to_owned());
    let out = executor
        .run("/usr/bin/systemctl", &cmd_args, timeout)
        .await?;
    Ok(out.stdout.trim().to_owned())
}

async fn run_service_action(
    executor: &dyn HostExecutor,
    user_scope: bool,
    action: &str,
    service: &str,
    timeout: Duration,
) -> Result<CommandOutput, AppError> {
    let mut cmd_args = Vec::new();
    if user_scope {
        cmd_args.push("--user".to_owned());
    }
    cmd_args.push(action.to_owned());
    cmd_args.push(service.to_owned());
    executor.run("/usr/bin/systemctl", &cmd_args, timeout).await
}

struct UserServiceInspectOp {
    executor: Arc<dyn HostExecutor>,
}

#[async_trait]
impl RepairOperation for UserServiceInspectOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "systemd.user_service.inspect",
            version: "1.0.0",
            polkit_action_id: POLKIT_SERVICE_CONTROL,
            risk: RepairRisk::Informational,
            requires_backup: false,
            rollback_supported: false,
            supports_verification: true,
            idempotency: IdempotencyClass::Idempotent,
            timeout_seconds: 15,
            audit_class: "service.inspect",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _: UserServiceArgs = parse_strict(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let _: UserServiceArgs = parse_strict(args)?;
        Ok(PreflightResult {
            allowed: true,
            reasons: Vec::new(),
            requires_backup: false,
            prior_state: None,
        })
    }

    async fn execute(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let parsed: UserServiceArgs = parse_strict(args)?;
        let state = query_service_state(
            self.executor.as_ref(),
            true,
            parsed.service_name.as_str(),
            Duration::from_secs(u64::from(self.metadata().timeout_seconds)),
        )
        .await?;
        Ok(OperationResult {
            summary: redact_text(&format!(
                "User service {} state: {state}",
                parsed.service_name.as_str()
            ))
            .0,
            changed_resources: Vec::new(),
            rollback_handle: None,
        })
    }

    async fn verify(&self, args: &Value, _ctx: &OperationContext) -> Result<bool, AppError> {
        let parsed: UserServiceArgs = parse_strict(args)?;
        let state = query_service_state(
            self.executor.as_ref(),
            true,
            parsed.service_name.as_str(),
            Duration::from_secs(u64::from(self.metadata().timeout_seconds)),
        )
        .await?;
        Ok(state == "active")
    }

    async fn rollback(&self, _handle: &Value, _ctx: &OperationContext) -> Result<(), AppError> {
        Err(op_error(
            ErrorCode::InvalidArgument,
            "Read-only inspect operation does not support rollback.",
        ))
    }
}

struct UserServiceRestartOp {
    executor: Arc<dyn HostExecutor>,
}

#[async_trait]
impl RepairOperation for UserServiceRestartOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "systemd.user_service.restart",
            version: "1.0.0",
            polkit_action_id: POLKIT_SERVICE_CONTROL,
            risk: RepairRisk::Low,
            requires_backup: false,
            rollback_supported: true,
            supports_verification: true,
            idempotency: IdempotencyClass::Idempotent,
            timeout_seconds: 30,
            audit_class: "service.restart",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _: UserServiceArgs = parse_strict(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let parsed: UserServiceArgs = parse_strict(args)?;
        let state = query_service_state(
            self.executor.as_ref(),
            true,
            parsed.service_name.as_str(),
            Duration::from_secs(15),
        )
        .await?;
        Ok(PreflightResult {
            allowed: true,
            reasons: Vec::new(),
            requires_backup: false,
            prior_state: Some(json!({ "active_state": state })),
        })
    }

    async fn execute(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let parsed: UserServiceArgs = parse_strict(args)?;
        let service = parsed.service_name.as_str();
        let timeout = Duration::from_secs(u64::from(self.metadata().timeout_seconds));
        let prior = query_service_state(self.executor.as_ref(), true, service, timeout).await?;
        let out =
            run_service_action(self.executor.as_ref(), true, "restart", service, timeout).await?;
        if out.exit_code != 0 {
            return Err(op_error(
                ErrorCode::OperationFailed,
                "Failed to restart allowlisted user service.",
            ));
        }
        Ok(OperationResult {
            summary: format!("Restarted user service {service}"),
            changed_resources: vec![format!("user-service:{service}")],
            rollback_handle: Some(json!({
                "service_name": service,
                "previous_state": prior,
            })),
        })
    }

    async fn verify(&self, args: &Value, _ctx: &OperationContext) -> Result<bool, AppError> {
        let parsed: UserServiceArgs = parse_strict(args)?;
        let state = query_service_state(
            self.executor.as_ref(),
            true,
            parsed.service_name.as_str(),
            Duration::from_secs(15),
        )
        .await?;
        Ok(state == "active")
    }

    async fn rollback(&self, handle: &Value, _ctx: &OperationContext) -> Result<(), AppError> {
        let parsed: ServiceRollbackHandle = parse_strict(handle)?;
        let service: UserServiceName = serde_json::from_value(Value::String(parsed.service_name))
            .map_err(|_| {
            op_error(
                ErrorCode::InvalidArgument,
                "Rollback handle contains unknown user service name.",
            )
        })?;
        let action = match parsed.previous_state.as_str() {
            "active" => "restart",
            "inactive" | "dead" => "stop",
            _ => {
                return Err(op_error(
                    ErrorCode::PreconditionFailed,
                    "Prior user service state is unknown; cannot safely roll back.",
                ));
            }
        };
        let out = run_service_action(
            self.executor.as_ref(),
            true,
            action,
            service.as_str(),
            Duration::from_secs(30),
        )
        .await?;
        if out.exit_code != 0 {
            return Err(op_error(
                ErrorCode::RollbackFailed,
                "Rollback action failed for user service.",
            ));
        }
        Ok(())
    }
}

struct SystemServiceRestartOp {
    executor: Arc<dyn HostExecutor>,
}

#[async_trait]
impl RepairOperation for SystemServiceRestartOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "systemd.system_service.restart",
            version: "1.0.0",
            polkit_action_id: POLKIT_SERVICE_CONTROL,
            risk: RepairRisk::Medium,
            requires_backup: false,
            rollback_supported: true,
            supports_verification: true,
            idempotency: IdempotencyClass::Idempotent,
            timeout_seconds: 30,
            audit_class: "service.restart",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _: SystemServiceArgs = parse_strict(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let parsed: SystemServiceArgs = parse_strict(args)?;
        let state = query_service_state(
            self.executor.as_ref(),
            false,
            parsed.service_name.as_str(),
            Duration::from_secs(15),
        )
        .await?;
        Ok(PreflightResult {
            allowed: true,
            reasons: Vec::new(),
            requires_backup: false,
            prior_state: Some(json!({ "active_state": state })),
        })
    }

    async fn execute(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let parsed: SystemServiceArgs = parse_strict(args)?;
        let service = parsed.service_name.as_str();
        let timeout = Duration::from_secs(u64::from(self.metadata().timeout_seconds));
        let prior = query_service_state(self.executor.as_ref(), false, service, timeout).await?;
        let out =
            run_service_action(self.executor.as_ref(), false, "restart", service, timeout).await?;
        if out.exit_code != 0 {
            return Err(op_error(
                ErrorCode::OperationFailed,
                "Failed to restart allowlisted system service.",
            ));
        }
        Ok(OperationResult {
            summary: format!("Restarted system service {service}"),
            changed_resources: vec![format!("system-service:{service}")],
            rollback_handle: Some(json!({
                "service_name": service,
                "previous_state": prior,
            })),
        })
    }

    async fn verify(&self, args: &Value, _ctx: &OperationContext) -> Result<bool, AppError> {
        let parsed: SystemServiceArgs = parse_strict(args)?;
        let state = query_service_state(
            self.executor.as_ref(),
            false,
            parsed.service_name.as_str(),
            Duration::from_secs(15),
        )
        .await?;
        Ok(state == "active")
    }

    async fn rollback(&self, handle: &Value, _ctx: &OperationContext) -> Result<(), AppError> {
        let parsed: ServiceRollbackHandle = parse_strict(handle)?;
        let service: SystemServiceName = serde_json::from_value(Value::String(parsed.service_name))
            .map_err(|_| {
                op_error(
                    ErrorCode::InvalidArgument,
                    "Rollback handle contains unknown system service name.",
                )
            })?;
        let action = match parsed.previous_state.as_str() {
            "active" => "restart",
            "inactive" | "dead" => "stop",
            _ => {
                return Err(op_error(
                    ErrorCode::PreconditionFailed,
                    "Prior system service state is unknown; cannot safely roll back.",
                ));
            }
        };
        let out = run_service_action(
            self.executor.as_ref(),
            false,
            action,
            service.as_str(),
            Duration::from_secs(30),
        )
        .await?;
        if out.exit_code != 0 {
            return Err(op_error(
                ErrorCode::RollbackFailed,
                "Rollback action failed for system service.",
            ));
        }
        Ok(())
    }
}

struct AptRefreshMetadataOp {
    executor: Arc<dyn HostExecutor>,
}

#[async_trait]
impl RepairOperation for AptRefreshMetadataOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "package.apt.refresh_metadata",
            version: "1.0.0",
            polkit_action_id: POLKIT_PACKAGE_REPAIR,
            risk: RepairRisk::Low,
            requires_backup: false,
            rollback_supported: false,
            supports_verification: false,
            idempotency: IdempotencyClass::Idempotent,
            timeout_seconds: 120,
            audit_class: "package.refresh",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _: EmptyArgs = parse_strict(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let _: EmptyArgs = parse_strict(args)?;
        Ok(PreflightResult {
            allowed: true,
            reasons: Vec::new(),
            requires_backup: false,
            prior_state: None,
        })
    }

    async fn execute(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let _: EmptyArgs = parse_strict(args)?;
        let out = self
            .executor
            .run(
                "/usr/bin/apt-get",
                &["update".to_owned()],
                Duration::from_secs(u64::from(self.metadata().timeout_seconds)),
            )
            .await?;
        if out.exit_code != 0 {
            return Err(op_error(
                ErrorCode::OperationFailed,
                "APT metadata refresh failed.",
            ));
        }
        Ok(OperationResult {
            summary: "Refreshed APT package metadata.".to_owned(),
            changed_resources: vec!["package-cache:apt".to_owned()],
            rollback_handle: None,
        })
    }

    async fn verify(&self, args: &Value, _ctx: &OperationContext) -> Result<bool, AppError> {
        let _: EmptyArgs = parse_strict(args)?;
        Err(op_error(
            ErrorCode::CapabilityUnavailable,
            "APT metadata refresh has no independent postcondition verifier.",
        ))
    }

    async fn rollback(&self, _handle: &Value, _ctx: &OperationContext) -> Result<(), AppError> {
        Err(op_error(
            ErrorCode::InvalidArgument,
            "APT metadata refresh does not support rollback.",
        ))
    }
}

struct DnfRefreshMetadataOp {
    executor: Arc<dyn HostExecutor>,
}

#[async_trait]
impl RepairOperation for DnfRefreshMetadataOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "package.dnf.refresh_metadata",
            version: "1.0.0",
            polkit_action_id: POLKIT_PACKAGE_REPAIR,
            risk: RepairRisk::Low,
            requires_backup: false,
            rollback_supported: false,
            supports_verification: false,
            idempotency: IdempotencyClass::Idempotent,
            timeout_seconds: 120,
            audit_class: "package.refresh",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _: EmptyArgs = parse_strict(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let _: EmptyArgs = parse_strict(args)?;
        Ok(PreflightResult {
            allowed: true,
            reasons: Vec::new(),
            requires_backup: false,
            prior_state: None,
        })
    }

    async fn execute(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let _: EmptyArgs = parse_strict(args)?;
        let out = self
            .executor
            .run(
                "/usr/bin/dnf",
                &["makecache".to_owned(), "--refresh".to_owned()],
                Duration::from_secs(u64::from(self.metadata().timeout_seconds)),
            )
            .await?;
        if out.exit_code != 0 {
            return Err(op_error(
                ErrorCode::OperationFailed,
                "DNF metadata refresh failed.",
            ));
        }
        Ok(OperationResult {
            summary: "Refreshed DNF package metadata.".to_owned(),
            changed_resources: vec!["package-cache:dnf".to_owned()],
            rollback_handle: None,
        })
    }

    async fn verify(&self, args: &Value, _ctx: &OperationContext) -> Result<bool, AppError> {
        let _: EmptyArgs = parse_strict(args)?;
        Err(op_error(
            ErrorCode::CapabilityUnavailable,
            "DNF metadata refresh has no independent postcondition verifier.",
        ))
    }

    async fn rollback(&self, _handle: &Value, _ctx: &OperationContext) -> Result<(), AppError> {
        Err(op_error(
            ErrorCode::InvalidArgument,
            "DNF metadata refresh does not support rollback.",
        ))
    }
}

struct FileBackupConfigOp;

#[async_trait]
impl RepairOperation for FileBackupConfigOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "file.backup_config",
            version: "1.0.0",
            polkit_action_id: POLKIT_STORAGE_RECOVERY,
            risk: RepairRisk::Informational,
            requires_backup: false,
            rollback_supported: false,
            supports_verification: true,
            idempotency: IdempotencyClass::Idempotent,
            timeout_seconds: 30,
            audit_class: "config.backup",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _: BackupConfigArgs = parse_strict(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let parsed: BackupConfigArgs = parse_strict(args)?;
        let allowed = ctx.backup_store.is_some() && ctx.config_root.is_some();
        let mut reasons = Vec::new();
        if !allowed {
            reasons.push("Backup store or config root is not configured.".to_owned());
        } else if let Some(root) = &ctx.config_root
            && BackupStore::read_safe_file(root, parsed.config_id.relative_path()).is_err()
        {
            return Ok(PreflightResult {
                allowed: false,
                reasons: vec![
                    "Target allowlisted configuration file is unavailable or rejected.".to_owned(),
                ],
                requires_backup: false,
                prior_state: None,
            });
        }
        Ok(PreflightResult {
            allowed,
            reasons,
            requires_backup: false,
            prior_state: None,
        })
    }

    async fn execute(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let parsed: BackupConfigArgs = parse_strict(args)?;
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
        let artifact = store.create_backup(
            root,
            parsed.config_id.relative_path(),
            parsed.config_id.as_str(),
            ctx.transaction_id,
            ctx.now,
        )?;
        Ok(OperationResult {
            summary: format!(
                "Created verified backup for config {}",
                parsed.config_id.as_str()
            ),
            changed_resources: vec![format!("backup:{}", artifact.id)],
            rollback_handle: Some(json!({
                "backup_id": artifact.id,
                "checksum_sha256": artifact.checksum_sha256,
                "size_bytes": artifact.size_bytes,
            })),
        })
    }

    async fn verify(&self, args: &Value, ctx: &OperationContext) -> Result<bool, AppError> {
        let parsed: BackupConfigArgs = parse_strict(args)?;
        let store = ctx.backup_store.as_ref().ok_or_else(|| {
            op_error(
                ErrorCode::CapabilityUnavailable,
                "Backup store is not configured for backup verification.",
            )
        })?;
        store.verify_latest_backup(ctx.transaction_id, parsed.config_id.as_str())
    }

    async fn rollback(&self, _handle: &Value, _ctx: &OperationContext) -> Result<(), AppError> {
        Err(op_error(
            ErrorCode::InvalidArgument,
            "Backup creation does not support rollback.",
        ))
    }
}

struct FileRestoreConfigBackupOp;

#[async_trait]
impl RepairOperation for FileRestoreConfigBackupOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "file.restore_config_backup",
            version: "1.0.0",
            polkit_action_id: POLKIT_STORAGE_RECOVERY,
            risk: RepairRisk::Medium,
            requires_backup: true,
            rollback_supported: true,
            supports_verification: true,
            idempotency: IdempotencyClass::Deduplicated,
            timeout_seconds: 30,
            audit_class: "config.restore",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _: RestoreConfigBackupArgs = parse_strict(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let parsed: RestoreConfigBackupArgs = parse_strict(args)?;
        let (Some(store), Some(_root)) = (&ctx.backup_store, &ctx.config_root) else {
            return Ok(PreflightResult {
                allowed: false,
                reasons: vec!["Backup store or config root is not configured.".to_owned()],
                requires_backup: true,
                prior_state: None,
            });
        };
        let artifact = store.find_backup(parsed.backup_id)?;
        let _ = resolve_allowlisted_config_path(&artifact.resource_id)?;
        let _ = store.verify_backup(&artifact)?;
        Ok(PreflightResult {
            allowed: true,
            reasons: Vec::new(),
            requires_backup: true,
            prior_state: Some(json!({ "config_id": artifact.resource_id })),
        })
    }

    async fn execute(
        &self,
        args: &Value,
        ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let parsed: RestoreConfigBackupArgs = parse_strict(args)?;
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
        let artifact = store.find_backup(parsed.backup_id)?;
        let rel_path = resolve_allowlisted_config_path(&artifact.resource_id)?;
        // Always capture a pre-restore backup before overwriting the target config.
        let pre_restore = store.create_backup(
            root,
            rel_path,
            &artifact.resource_id,
            ctx.transaction_id,
            ctx.now,
        )?;
        store.restore_backup(&artifact, root, rel_path)?;
        Ok(OperationResult {
            summary: format!(
                "Restored config {} from verified backup",
                artifact.resource_id
            ),
            changed_resources: vec![format!("config:{}", artifact.resource_id)],
            rollback_handle: Some(json!({
                "pre_restore_backup_id": pre_restore.id,
                "config_id": artifact.resource_id,
            })),
        })
    }

    async fn verify(&self, args: &Value, ctx: &OperationContext) -> Result<bool, AppError> {
        let parsed: RestoreConfigBackupArgs = parse_strict(args)?;
        let (Some(store), Some(root)) = (&ctx.backup_store, &ctx.config_root) else {
            return Ok(false);
        };
        let artifact = store.find_backup(parsed.backup_id)?;
        let rel_path = resolve_allowlisted_config_path(&artifact.resource_id)?;
        let current = BackupStore::read_safe_file(root, rel_path)?;
        Ok(sha256_hex(&current) == artifact.checksum_sha256)
    }

    async fn rollback(&self, handle: &Value, ctx: &OperationContext) -> Result<(), AppError> {
        let parsed: RestoreRollbackHandle = parse_strict(handle)?;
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
        let pre_restore = store.find_backup(parsed.pre_restore_backup_id)?;
        if pre_restore.transaction_id != ctx.transaction_id {
            return Err(op_error(
                ErrorCode::BackupFailed,
                "Pre-restore backup does not belong to this transaction.",
            ));
        }
        if pre_restore.resource_id != parsed.config_id.as_str() {
            return Err(op_error(
                ErrorCode::BackupFailed,
                "Pre-restore backup does not match target config_id.",
            ));
        }
        store.restore_backup(&pre_restore, root, parsed.config_id.relative_path())
    }
}

struct FlushDnsCacheOp {
    executor: Arc<dyn HostExecutor>,
}

#[async_trait]
impl RepairOperation for FlushDnsCacheOp {
    fn metadata(&self) -> OperationMetadata {
        OperationMetadata {
            id: "network.dns.flush_cache",
            version: "1.0.0",
            polkit_action_id: POLKIT_SERVICE_CONTROL,
            risk: RepairRisk::Low,
            requires_backup: false,
            rollback_supported: false,
            supports_verification: false,
            idempotency: IdempotencyClass::Idempotent,
            timeout_seconds: 20,
            audit_class: "network.dns_flush",
        }
    }

    fn validate_arguments(&self, args: &Value) -> Result<(), AppError> {
        let _: FlushDnsArgs = parse_strict(args)?;
        Ok(())
    }

    async fn preflight(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<PreflightResult, AppError> {
        let _: FlushDnsArgs = parse_strict(args)?;
        Ok(PreflightResult {
            allowed: true,
            reasons: Vec::new(),
            requires_backup: false,
            prior_state: None,
        })
    }

    async fn execute(
        &self,
        args: &Value,
        _ctx: &OperationContext,
    ) -> Result<OperationResult, AppError> {
        let parsed: FlushDnsArgs = parse_strict(args)?;
        let timeout = Duration::from_secs(u64::from(self.metadata().timeout_seconds));
        let (program, cmd_args, label) = match parsed.backend_id {
            DnsBackendId::SystemdResolved => (
                "/usr/bin/resolvectl",
                vec!["flush-caches".to_owned()],
                "systemd-resolved",
            ),
            DnsBackendId::Nscd => (
                "/usr/bin/nscd",
                vec!["-i".to_owned(), "hosts".to_owned()],
                "nscd",
            ),
            DnsBackendId::Dnsmasq => (
                "/usr/bin/systemctl",
                vec!["reload".to_owned(), "dnsmasq".to_owned()],
                "dnsmasq",
            ),
        };
        let out = self.executor.run(program, &cmd_args, timeout).await?;
        if out.exit_code != 0 {
            return Err(op_error(
                ErrorCode::OperationFailed,
                "Failed to flush DNS cache for requested backend.",
            ));
        }
        Ok(OperationResult {
            summary: format!("Flushed DNS cache via {label}."),
            changed_resources: vec![format!("dns-cache:{label}")],
            rollback_handle: None,
        })
    }

    async fn verify(&self, args: &Value, _ctx: &OperationContext) -> Result<bool, AppError> {
        let _: FlushDnsArgs = parse_strict(args)?;
        Err(op_error(
            ErrorCode::CapabilityUnavailable,
            "DNS cache flush has no independent postcondition verifier.",
        ))
    }

    async fn rollback(&self, _handle: &Value, _ctx: &OperationContext) -> Result<(), AppError> {
        Err(op_error(
            ErrorCode::InvalidArgument,
            "DNS cache flush does not support rollback.",
        ))
    }
}

pub(crate) fn op_error(code: ErrorCode, message: &str) -> AppError {
    AppError {
        code,
        message: redact_text(message).0,
        retryable: false,
        user_action: Some("Review operation arguments and system prerequisites.".to_owned()),
        correlation_id: "ld-operation-registry".to_owned(),
        details: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use uuid::Uuid;

    #[tokio::test]
    async fn direct_executor_rejects_shell_binary() {
        let exec = DirectHostExecutor;
        let err = exec
            .run(
                "/bin/sh",
                &["-c".to_owned(), "true".to_owned()],
                Duration::from_secs(1),
            )
            .await
            .expect_err("shell binary must be rejected");
        assert_eq!(err.code, ErrorCode::UnsafeOperation);
        let err = exec
            .run_with_output_limit(
                "/bin/sh",
                &["-c".to_owned(), "true".to_owned()],
                Duration::from_secs(1),
                MAX_INSPECTION_OUTPUT_BYTES,
            )
            .await
            .expect_err("shell binary must be rejected by run_with_output_limit");
        assert_eq!(err.code, ErrorCode::UnsafeOperation);
    }

    #[test]
    fn spawn_bounded_reader_supports_limits_above_64kib_and_caps_excess() {
        let payload_len = 128 * 1024;
        let payload = vec![b'a'; payload_len];

        let full = join_bounded_reader(spawn_bounded_reader(
            Some(io::Cursor::new(payload.clone())),
            MAX_INSPECTION_OUTPUT_BYTES,
        ));
        assert!(!full.truncated);
        assert_eq!(full.text.len(), payload_len);

        let capped = join_bounded_reader(spawn_bounded_reader(
            Some(io::Cursor::new(payload)),
            MAX_COMMAND_OUTPUT_BYTES,
        ));
        assert!(capped.truncated);
        assert_eq!(
            capped.text.len(),
            usize::try_from(MAX_COMMAND_OUTPUT_BYTES).expect("fits usize")
        );
        // Default `run()` path does not error on truncation; `run_with_output_limit()` does.
        let capped_len = capped.text.len();
        assert_eq!(
            finalize_stdout(capped, false)
                .expect("default run allows cap")
                .len(),
            capped_len
        );
    }

    #[test]
    fn spawn_bounded_reader_checks_raw_overflow_before_redaction_and_utf8_expansion() {
        // Length-shrinking redaction must NOT bypass raw stdout overflow detection.
        let raw_secret = format!("token={}", "a".repeat(80));
        let limit = u64::try_from(raw_secret.len() - 1).expect("fits u64");
        let redacted_overflow = join_bounded_reader(spawn_bounded_reader(
            Some(io::Cursor::new(raw_secret.into_bytes())),
            limit,
        ));
        assert!(redacted_overflow.truncated);
        assert!(
            u64::try_from(redacted_overflow.text.len()).expect("fits u64") < limit,
            "redaction shrunk text below limit"
        );
        let err = finalize_stdout(redacted_overflow, true)
            .expect_err("raw overflow must fail closed even after shrinking redaction");
        assert_eq!(err.code, ErrorCode::OperationFailed);

        // Invalid UTF-8 bytes expanded to 3-byte U+FFFD must NOT false-positive under raw limit.
        let invalid_utf8 = vec![0xff_u8; 50];
        let utf8_limit = 64_u64;
        let expanded_ok = join_bounded_reader(spawn_bounded_reader(
            Some(io::Cursor::new(invalid_utf8)),
            utf8_limit,
        ));
        assert!(!expanded_ok.truncated);
        assert!(
            u64::try_from(expanded_ok.text.len()).expect("fits u64") > utf8_limit,
            "lossy UTF-8 expanded text past raw byte limit"
        );
        assert!(finalize_stdout(expanded_ok, true).is_ok());
    }

    #[tokio::test]
    async fn backup_and_restore_roundtrip_creates_pre_restore_backup_and_rolls_back() {
        let root = std::env::temp_dir().join(format!("ld-opreg-{}", Uuid::new_v4()));
        let backup_root = root.join("backups");
        let cfg_root = root.join("rootfs");
        fs::create_dir_all(cfg_root.join("etc/systemd")).expect("mkdir etc/systemd");
        let target = cfg_root.join("etc/systemd/resolved.conf");
        fs::write(&target, b"original\n").expect("write original");

        let store = Arc::new(BackupStore::open_or_create(&backup_root).expect("backup store"));
        let reg = OperationRegistry::with_default_operations(Arc::new(DirectHostExecutor));
        let ctx = OperationContext {
            transaction_id: RepairTransactionId::new(),
            step_id: RepairStepId::new(),
            correlation_id: "opreg-test".to_owned(),
            backup_store: Some(store.clone()),
            config_root: Some(cfg_root.clone()),
            now: UnixMillis(1_800_000_000_000),
        };

        let backup_op = reg.get("file.backup_config").expect("backup op");
        let backup_res = backup_op
            .execute(&json!({ "config_id": "resolved_conf" }), &ctx)
            .await
            .expect("create backup");
        let handle = backup_res
            .rollback_handle
            .as_ref()
            .expect("backup rollback_handle present");
        let backup_id = handle
            .get("backup_id")
            .cloned()
            .expect("backup_id in handle");
        let parsed_backup_id: BackupId =
            serde_json::from_value(backup_id.clone()).expect("valid BackupId");
        let artifact = store
            .find_backup(parsed_backup_id)
            .expect("find backup artifact");
        assert_eq!(handle["backup_id"], json!(artifact.id));
        assert_eq!(handle["checksum_sha256"], json!(artifact.checksum_sha256));
        assert_eq!(handle["size_bytes"], json!(artifact.size_bytes));
        assert_eq!(
            handle["size_bytes"],
            json!(u64::try_from(b"original\n".len()).expect("len fits u64"))
        );

        fs::write(&target, b"modified\n").expect("modify target");
        let restore_op = reg.get("file.restore_config_backup").expect("restore op");
        let restore_res = restore_op
            .execute(&json!({ "backup_id": backup_id }), &ctx)
            .await
            .expect("restore backup");
        assert_eq!(fs::read(&target).expect("read restored"), b"original\n");
        assert!(
            restore_op
                .verify(&json!({ "backup_id": backup_id }), &ctx)
                .await
                .expect("verify restored")
        );

        let rb_handle = restore_res.rollback_handle.expect("pre-restore handle");
        restore_op
            .rollback(&rb_handle, &ctx)
            .await
            .expect("rollback restore");
        assert_eq!(fs::read(&target).expect("read rolled back"), b"modified\n");

        let _ = fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn backup_verify_checks_artifact_and_unverified_ops_return_capability_unavailable() {
        let root = std::env::temp_dir().join(format!("ld-opreg-ver-{}", Uuid::new_v4()));
        let backup_root = root.join("backups");
        let cfg_root = root.join("rootfs");
        fs::create_dir_all(cfg_root.join("etc/systemd")).expect("mkdir etc/systemd");
        fs::write(cfg_root.join("etc/systemd/resolved.conf"), b"[Resolve]\n")
            .expect("write resolved.conf");

        let store = Arc::new(BackupStore::open_or_create(&backup_root).expect("backup store"));
        let reg = OperationRegistry::with_default_operations(Arc::new(DirectHostExecutor));
        let ctx = OperationContext {
            transaction_id: RepairTransactionId::new(),
            step_id: RepairStepId::new(),
            correlation_id: "opreg-verify-test".to_owned(),
            backup_store: Some(store),
            config_root: Some(cfg_root),
            now: UnixMillis(1_800_000_000_000),
        };

        let backup_op = reg.get("file.backup_config").expect("backup op");
        assert!(backup_op.metadata().supports_verification);
        assert!(
            !backup_op
                .verify(&json!({ "config_id": "resolved_conf" }), &ctx)
                .await
                .expect("verify before backup returns false")
        );
        backup_op
            .execute(&json!({ "config_id": "resolved_conf" }), &ctx)
            .await
            .expect("create backup");
        assert!(
            backup_op
                .verify(&json!({ "config_id": "resolved_conf" }), &ctx)
                .await
                .expect("verify after backup returns true")
        );

        for (op_id, args) in [
            ("package.apt.refresh_metadata", json!({})),
            ("package.dnf.refresh_metadata", json!({})),
            (
                "network.dns.flush_cache",
                json!({ "backend_id": "systemd-resolved" }),
            ),
        ] {
            let op = reg.get(op_id).expect("op registered");
            assert!(
                !op.metadata().supports_verification,
                "{op_id} must not claim supports_verification"
            );
            let err = op
                .verify(&args, &ctx)
                .await
                .expect_err("unverified op must not return Ok(true)");
            assert_eq!(err.code, ErrorCode::CapabilityUnavailable);
        }

        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn privileged_offline_and_user_session_registries_split_and_list_metadata() {
        let executor = Arc::new(DirectHostExecutor);

        let offline = OperationRegistry::with_privileged_offline_operations(executor.clone());
        assert_eq!(
            offline.ids(),
            vec![
                "boot.initramfs.rebuild",
                "file.apply_config_edit",
                "file.apply_fstab_edit",
                "file.backup_config",
                "file.restore_config_backup",
                "network.dns.flush_cache",
                "systemd.system_service.restart",
            ]
        );
        assert!(offline.get("systemd.user_service.inspect").is_err());
        assert!(offline.get("systemd.user_service.restart").is_err());
        assert!(offline.get("package.apt.refresh_metadata").is_err());
        assert!(offline.get("package.dnf.refresh_metadata").is_err());

        let offline_meta = offline.list_metadata();
        let offline_meta_ids: Vec<&str> = offline_meta.iter().map(|m| m.id).collect();
        assert_eq!(offline_meta_ids, offline.ids());

        let user_session = OperationRegistry::with_user_session_operations(executor);
        assert_eq!(
            user_session.ids(),
            vec![
                "systemd.user_service.inspect",
                "systemd.user_service.restart",
            ]
        );
        assert!(user_session.get("file.backup_config").is_err());
        assert!(user_session.get("systemd.system_service.restart").is_err());

        let user_meta = user_session.list_metadata();
        let user_meta_ids: Vec<&str> = user_meta.iter().map(|m| m.id).collect();
        assert_eq!(user_meta_ids, user_session.ids());
    }

    #[test]
    fn run_direct_blocking_timeout_kills_grandchild_process_group() {
        let dir = std::env::temp_dir().join(format!("ld-opreg-pgid-{}", Uuid::new_v4()));
        fs::create_dir_all(&dir).expect("mkdir temp dir");
        let pid_file = dir.join("grandchild.pid");
        let script = format!("sleep 30 & echo $! > '{}'; wait", pid_file.display());
        let args = vec!["-c".to_owned(), script];

        let started = Instant::now();
        let result = run_direct_blocking(
            "/bin/sh",
            &args,
            Duration::from_millis(200),
            MAX_COMMAND_OUTPUT_BYTES,
            false,
        );
        let elapsed = started.elapsed();

        let pid_text = fs::read_to_string(&pid_file).unwrap_or_default();
        let pid = pid_text.trim();
        let is_alive = |pid: &str| -> bool {
            let stat_path = format!("/proc/{pid}/stat");
            let Ok(stat) = fs::read_to_string(stat_path) else {
                return false;
            };
            stat.rsplit_once(") ")
                .is_some_and(|(_, rest)| !rest.starts_with('Z'))
        };

        let mut alive_after_timeout = !pid.is_empty() && is_alive(pid);
        if alive_after_timeout {
            let deadline = Instant::now() + Duration::from_millis(500);
            while Instant::now() < deadline && is_alive(pid) {
                std::thread::sleep(Duration::from_millis(20));
            }
            alive_after_timeout = is_alive(pid);
        }

        // Always clean up leaked grandchild on failure (RED run).
        if alive_after_timeout {
            let _ = Command::new("/bin/kill").args(["-9", pid]).status();
        }
        let _ = fs::remove_dir_all(&dir);

        let err = result.expect_err("expected OperationTimeout");
        assert_eq!(err.code, ErrorCode::OperationTimeout);
        assert!(
            elapsed < Duration::from_secs(2),
            "timed out command blocked on grandchild stdout: {elapsed:?}"
        );
        assert!(!pid.is_empty(), "expected grandchild PID in pid_file");
        assert!(
            !alive_after_timeout,
            "grandchild PID {pid} stayed alive after command timeout"
        );
    }
}
