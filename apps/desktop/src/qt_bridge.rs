//! Feature-gated `cxx-qt` 0.10 `QObject` bridge connecting Qt 6/QML to `ld-app-service`.
//!
//! All `AppService` async operations execute on a dedicated background Tokio worker thread and
//! marshal property updates and signals back onto the Qt event loop via `CxxQtThread::queue`.

use crate::view_models::{DesktopShellViewModel, FindingDetailViewModel, RepairReviewViewModel};
use core::pin::Pin;
use cxx_qt::casting::Upcast;
use cxx_qt::{CxxQtType, Threading};
use cxx_qt_lib::{QGuiApplication, QQmlApplicationEngine, QQmlEngine, QString, QUrl};
use ld_app_service::{
    AppService, AppSnapshotDto, AsyncActionState, CancellationHandle, ProgressState,
    RepairApprovalDto, RepairPathsConfig, RepairProgressScreenDto, SafeUiError, ScreenId,
    default_db_path,
};
use std::future::Future;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use tokio::sync::mpsc;

const DEFAULT_SCAN_TIMEOUT_MS: u64 = 30_000;
const DEFAULT_SEARCH_LIMIT: usize = 10;
const QML_MAIN_URL: &str = "qrc:/qt/qml/org/linuxdoctor/desktop/qml/Main.qml";
const QT_RUNTIME_STATUS: &str = "Native Qt 6/QML desktop UI active via cxx-qt bridge.";

pub(crate) fn shell_from_snapshot(snapshot: &AppSnapshotDto) -> DesktopShellViewModel {
    let mut shell = DesktopShellViewModel::from_snapshot(snapshot);
    QT_RUNTIME_STATUS.clone_into(&mut shell.settings.ui_runtime_status);
    shell
}

fn shell_from_snapshot_with_service(
    service: &AppService,
    snapshot: &AppSnapshotDto,
) -> DesktopShellViewModel {
    let mut shell = shell_from_snapshot(snapshot);
    shell.available_playbooks = service.list_available_playbooks().unwrap_or_default();
    shell
}

fn resolve_reports_dir() -> Result<PathBuf, String> {
    let cfg = runtime_config()
        .lock()
        .map_err(|_| "Desktop bridge configuration lock poisoned.".to_owned())?
        .clone();
    let db_path = match cfg.db_path {
        Some(path) => path,
        None => default_db_path().map_err(|err| err.message)?,
    };
    let parent = db_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    Ok(parent.join("reports"))
}

pub(crate) fn sanitize_report_filename(scan_id: &str) -> Result<String, String> {
    let trimmed = scan_id.trim();
    if trimmed.is_empty()
        || trimmed.contains("..")
        || !trimmed
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err("Report scan identifier is invalid for file export.".to_owned());
    }
    Ok(format!("linux-doctor-report-{trimmed}.json"))
}

pub(crate) fn write_report_file_atomic(
    dir: &std::path::Path,
    filename: &str,
    payload: &str,
) -> Result<PathBuf, String> {
    use std::io::Write as _;
    use std::time::{SystemTime, UNIX_EPOCH};

    static TMP_SEQ: AtomicU64 = AtomicU64::new(0);

    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            std::fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(dir)
                .map_err(|_| "Failed to create local reports directory.".to_owned())?;
            std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700)).map_err(
                |_| "Failed to restrict local reports directory permissions.".to_owned(),
            )?;
        }
    }
    #[cfg(not(unix))]
    std::fs::create_dir_all(dir)
        .map_err(|_| "Failed to create local reports directory.".to_owned())?;

    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let target = dir.join(filename);
    let tmp = dir.join(format!(
        ".{filename}.tmp.{}.{nanos}.{seq}",
        std::process::id()
    ));

    #[cfg(unix)]
    let file_result = {
        use std::os::unix::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .mode(0o600)
            .open(&tmp)
    };
    #[cfg(not(unix))]
    let file_result = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&tmp);

    let mut file =
        file_result.map_err(|_| "Failed to create temporary report export file.".to_owned())?;
    if file.write_all(payload.as_bytes()).is_err() || file.sync_all().is_err() {
        let _ = std::fs::remove_file(&tmp);
        return Err("Failed to write redacted report export file.".to_owned());
    }
    drop(file);
    std::fs::rename(&tmp, &target).map_err(|_| {
        let _ = std::fs::remove_file(&tmp);
        "Failed to finalize redacted report export file.".to_owned()
    })?;
    Ok(target)
}

#[cxx_qt::bridge]
mod ffi {
    unsafe extern "C++" {
        include!("cxx-qt-lib/qstring.h");
        type QString = cxx_qt_lib::QString;
    }

    extern "RustQt" {
        #[qobject]
        #[qml_element]
        #[qproperty(QString, shell_json)]
        #[qproperty(QString, current_page)]
        #[qproperty(bool, is_scanning)]
        #[qproperty(bool, is_repairing)]
        #[qproperty(QString, status_message)]
        #[qproperty(QString, search_results_json)]
        #[qproperty(QString, report_preview_json)]
        #[qproperty(QString, approval_message)]
        type LinuxDoctorBridge = super::LinuxDoctorBridgeRust;

        #[qsignal]
        fn error_occurred(self: Pin<&mut LinuxDoctorBridge>, message: QString);

        #[qinvokable]
        fn refresh_snapshot(self: Pin<&mut LinuxDoctorBridge>);

        #[qinvokable]
        fn navigate(self: Pin<&mut LinuxDoctorBridge>, page_id: &QString);

        #[qinvokable]
        fn select_finding(self: Pin<&mut LinuxDoctorBridge>, finding_id: &QString);

        #[qinvokable]
        fn run_scan(self: Pin<&mut LinuxDoctorBridge>, categories_csv: &QString);

        #[qinvokable]
        fn cancel_scan(self: Pin<&mut LinuxDoctorBridge>);

        #[qinvokable]
        fn search_knowledge(self: Pin<&mut LinuxDoctorBridge>, query: &QString);

        #[qinvokable]
        fn submit_repair_approval(
            self: Pin<&mut LinuxDoctorBridge>,
            acknowledged: bool,
            typed_phrase: &QString,
        );

        #[qinvokable]
        fn select_repair_playbook(self: Pin<&mut LinuxDoctorBridge>, playbook_id: &QString);

        #[qinvokable]
        fn cancel_repair(self: Pin<&mut LinuxDoctorBridge>);

        #[qinvokable]
        fn export_report_preview(self: Pin<&mut LinuxDoctorBridge>);

        #[qinvokable]
        fn save_report_preview(self: Pin<&mut LinuxDoctorBridge>);

        #[qinvokable]
        fn save_setting(self: Pin<&mut LinuxDoctorBridge>, key: &QString, value_json: &QString);
    }

    impl cxx_qt::Threading for LinuxDoctorBridge {}
}

/// Monotonic per-operation request counters preventing stale async completions from overwriting
/// newer UI state on the Qt event loop.
#[derive(Default)]
pub(crate) struct RequestCounters {
    snapshot: AtomicU64,
    finding: AtomicU64,
    search: AtomicU64,
    report: AtomicU64,
    repair_review: AtomicU64,
}

impl RequestCounters {
    fn begin(counter: &AtomicU64) -> u64 {
        counter.fetch_add(1, Ordering::SeqCst) + 1
    }

    fn is_latest(counter: &AtomicU64, id: u64) -> bool {
        counter.load(Ordering::SeqCst) == id
    }

    pub(crate) fn begin_snapshot(&self) -> u64 {
        Self::begin(&self.snapshot)
    }

    pub(crate) fn is_latest_snapshot(&self, id: u64) -> bool {
        Self::is_latest(&self.snapshot, id)
    }

    pub(crate) fn begin_finding(&self) -> u64 {
        Self::begin(&self.finding)
    }

    pub(crate) fn is_latest_finding(&self, id: u64) -> bool {
        Self::is_latest(&self.finding, id)
    }

    pub(crate) fn invalidate_finding(&self) {
        let _ = self.begin_finding();
    }

    pub(crate) fn begin_search(&self) -> u64 {
        Self::begin(&self.search)
    }

    pub(crate) fn is_latest_search(&self, id: u64) -> bool {
        Self::is_latest(&self.search, id)
    }

    pub(crate) fn begin_report(&self) -> u64 {
        Self::begin(&self.report)
    }

    pub(crate) fn is_latest_report(&self, id: u64) -> bool {
        Self::is_latest(&self.report, id)
    }

    pub(crate) fn invalidate_report(&self) {
        let _ = self.begin_report();
    }

    pub(crate) fn begin_repair_review(&self) -> u64 {
        Self::begin(&self.repair_review)
    }

    pub(crate) fn is_latest_repair_review(&self, id: u64) -> bool {
        Self::is_latest(&self.repair_review, id)
    }

    pub(crate) fn invalidate_repair_review(&self) {
        let _ = self.begin_repair_review();
    }
}

/// Inner Rust state backing `LinuxDoctorBridge`.
pub struct LinuxDoctorBridgeRust {
    shell_json: QString,
    current_page: QString,
    is_scanning: bool,
    is_repairing: bool,
    status_message: QString,
    search_results_json: QString,
    report_preview_json: QString,
    approval_message: QString,
    active_cancel: Option<CancellationHandle>,
    active_repair_cancel: Option<CancellationHandle>,
    cached_shell: Option<DesktopShellViewModel>,
    requests: RequestCounters,
}

impl Default for LinuxDoctorBridgeRust {
    fn default() -> Self {
        Self {
            shell_json: QString::from("{}"),
            current_page: QString::from("overview"),
            is_scanning: false,
            is_repairing: false,
            status_message: QString::from("Ready"),
            search_results_json: QString::default(),
            report_preview_json: QString::default(),
            approval_message: QString::default(),
            active_cancel: None,
            active_repair_cancel: None,
            cached_shell: None,
            requests: RequestCounters::default(),
        }
    }
}

#[derive(Clone, Default)]
struct BridgeRuntimeConfig {
    db_path: Option<PathBuf>,
    root: Option<PathBuf>,
    repair_paths: RepairPathsConfig,
}

type BridgeFuture = Pin<Box<dyn Future<Output = ()> + Send + 'static>>;

static RUNTIME_CONFIG: OnceLock<Mutex<BridgeRuntimeConfig>> = OnceLock::new();
static BRIDGE_SERVICE: OnceLock<Mutex<Option<Arc<AppService>>>> = OnceLock::new();
static WORKER_TX: OnceLock<Option<mpsc::UnboundedSender<BridgeFuture>>> = OnceLock::new();

fn runtime_config() -> &'static Mutex<BridgeRuntimeConfig> {
    RUNTIME_CONFIG.get_or_init(|| Mutex::new(BridgeRuntimeConfig::default()))
}

fn bridge_service_cache() -> &'static Mutex<Option<Arc<AppService>>> {
    BRIDGE_SERVICE.get_or_init(|| Mutex::new(None))
}

fn set_runtime_config(
    db_path: Option<PathBuf>,
    root: Option<PathBuf>,
    repair_paths: RepairPathsConfig,
) {
    if let Ok(mut cfg) = runtime_config().lock() {
        cfg.db_path = db_path;
        cfg.root = root;
        cfg.repair_paths = repair_paths;
    }
    if let Ok(mut cached) = bridge_service_cache().lock() {
        *cached = None;
    }
}

fn open_bridge_service() -> Result<Arc<AppService>, String> {
    let mut cache = bridge_service_cache()
        .lock()
        .map_err(|_| "Desktop bridge service cache lock poisoned.".to_owned())?;
    if let Some(existing) = cache.as_ref() {
        return Ok(Arc::clone(existing));
    }
    let cfg = runtime_config()
        .lock()
        .map_err(|_| "Desktop bridge configuration lock poisoned.".to_owned())?
        .clone();
    let resolved_db = match cfg.db_path {
        Some(path) => path,
        None => default_db_path().map_err(|err| err.message)?,
    };
    let service = match cfg.root {
        Some(custom_root) => AppService::open(&resolved_db, custom_root, std::env::consts::ARCH),
        None => AppService::open_host(&resolved_db),
    }
    .map(|svc| Arc::new(svc.with_repair_paths(cfg.repair_paths)))
    .map_err(|err| err.message)?;
    *cache = Some(Arc::clone(&service));
    Ok(service)
}

fn spawn_background(future: impl Future<Output = ()> + Send + 'static) -> bool {
    let tx_opt = WORKER_TX.get_or_init(|| {
        let (tx, mut rx) = mpsc::unbounded_channel::<BridgeFuture>();
        let spawn_result = std::thread::Builder::new()
            .name("ld-desktop-worker".to_owned())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                else {
                    return;
                };
                runtime.block_on(async move {
                    while let Some(job) = rx.recv().await {
                        tokio::spawn(job);
                    }
                });
            });
        spawn_result.ok().map(|_| tx)
    });

    tx_opt
        .as_ref()
        .is_some_and(|tx| tx.send(Box::pin(future)).is_ok())
}

fn format_safe_error(err: &SafeUiError) -> String {
    format!("{:?}: {}", err.code, err.message)
}

fn queue_error_if_latest(
    qt_thread: &cxx_qt::CxxQtThread<ffi::LinuxDoctorBridge>,
    req_id: u64,
    is_latest: fn(&RequestCounters, u64) -> bool,
    message: String,
) {
    let _ = qt_thread.queue(move |mut qobject| {
        if !is_latest(&qobject.rust().requests, req_id) {
            return;
        }
        let qmsg = QString::from(message.as_str());
        qobject.as_mut().set_status_message(qmsg.clone());
        qobject.as_mut().error_occurred(qmsg);
    });
}

fn queue_scan_failure(qt_thread: &cxx_qt::CxxQtThread<ffi::LinuxDoctorBridge>, message: String) {
    let _ = qt_thread.queue(move |mut qobject| {
        qobject.as_mut().rust_mut().active_cancel = None;
        qobject.as_mut().set_is_scanning(false);
        let qmsg = QString::from(message.as_str());
        qobject.as_mut().set_status_message(qmsg.clone());
        qobject.as_mut().error_occurred(qmsg);
    });
}

fn queue_repair_failure(qt_thread: &cxx_qt::CxxQtThread<ffi::LinuxDoctorBridge>, message: String) {
    let _ = qt_thread.queue(move |mut qobject| {
        qobject.as_mut().rust_mut().active_repair_cancel = None;
        qobject.as_mut().set_is_repairing(false);
        apply_terminal_repair_progress_on_qobject(qobject.as_mut(), "failure", &message);
        let qmsg = QString::from(message.as_str());
        qobject.as_mut().set_approval_message(qmsg.clone());
        qobject.as_mut().set_status_message(qmsg.clone());
        qobject.as_mut().error_occurred(qmsg);
    });
}

/// Validates a requested QML navigation page identifier against the 16 canonical `ScreenId`s.
pub(crate) fn validate_page_id(page_id: &str) -> Option<&'static str> {
    let trimmed = page_id.trim();
    match trimmed {
        "overview" => Some("overview"),
        "diagnostics" => Some("diagnostics"),
        "finding_detail" => Some("finding_detail"),
        "hardware" => Some("hardware"),
        "cpu_memory" => Some("cpu_memory"),
        "gpu_display" => Some("gpu_display"),
        "audio" => Some("audio"),
        "storage" => Some("storage"),
        "network" => Some("network"),
        "packages" => Some("packages"),
        "boot_kernel" => Some("boot_kernel"),
        "repair_review" => Some("repair_review"),
        "repair_progress" => Some("repair_progress"),
        "repair_history" => Some("repair_history"),
        "reports" => Some("reports"),
        "settings" => Some("settings"),
        _ => None,
    }
}

/// Splits a comma-separated category string into trimmed, non-empty category IDs.
pub(crate) fn parse_categories_csv(csv: &str) -> Vec<String> {
    csv.split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect()
}

/// Updates the active finding detail on a [`DesktopShellViewModel`].
pub(crate) fn apply_selected_finding(
    shell: &mut DesktopShellViewModel,
    detail: Option<FindingDetailViewModel>,
) {
    shell.finding_detail = detail;
}

/// Updates the active finding detail on a cached shell view model and serializes it to JSON.
///
/// Fails closed with a user-safe error if no snapshot is cached yet or serialization fails.
pub(crate) fn apply_and_serialize_finding(
    cached_shell: Option<&DesktopShellViewModel>,
    detail: Option<FindingDetailViewModel>,
) -> Result<(DesktopShellViewModel, String), String> {
    let Some(mut shell) = cached_shell.cloned() else {
        return Err(
            "Cannot display finding detail before a diagnostic snapshot is loaded.".to_owned(),
        );
    };
    apply_selected_finding(&mut shell, detail);
    let json = serde_json::to_string(&shell)
        .map_err(|_| "Failed to serialize updated finding detail snapshot.".to_owned())?;
    Ok((shell, json))
}

/// Updates the active repair review on a cached shell view model and serializes it to JSON.
///
/// Fails closed with a user-safe error if no snapshot is cached yet or serialization fails.
pub(crate) fn apply_repair_review(
    cached_shell: Option<&DesktopShellViewModel>,
    review: Option<RepairReviewViewModel>,
) -> Result<(DesktopShellViewModel, String), String> {
    let Some(mut shell) = cached_shell.cloned() else {
        return Err(
            "Cannot display repair review before a diagnostic snapshot is loaded.".to_owned(),
        );
    };
    shell.repair_review = review;
    let json = serde_json::to_string(&shell)
        .map_err(|_| "Failed to serialize updated repair review snapshot.".to_owned())?;
    Ok((shell, json))
}

/// Builds a terminal repair progress DTO that clears `can_cancel` and replaces loading state
/// while preserving any existing active transaction metadata.
pub(crate) fn terminal_repair_progress_dto(
    existing: Option<&RepairProgressScreenDto>,
    banner_status: &str,
    label: &str,
) -> RepairProgressScreenDto {
    RepairProgressScreenDto {
        active_transaction: existing.and_then(|dto| dto.active_transaction.clone()),
        banner_status: banner_status.to_owned(),
        progress: ProgressState::Indeterminate {
            label: label.to_owned(),
        },
        can_cancel: false,
        backend_status: label.to_owned(),
    }
}

fn apply_terminal_repair_progress_on_qobject(
    mut qobject: Pin<&mut ffi::LinuxDoctorBridge>,
    banner_status: &str,
    label: &str,
) {
    let progress = terminal_repair_progress_dto(
        qobject
            .rust()
            .cached_shell
            .as_ref()
            .map(|shell| &shell.repair_progress),
        banner_status,
        label,
    );
    if let Ok((shell, json)) = apply_repair_progress(qobject.rust().cached_shell.as_ref(), progress)
    {
        qobject.as_mut().rust_mut().cached_shell = Some(shell);
        qobject
            .as_mut()
            .set_shell_json(QString::from(json.as_str()));
    }
}

/// Updates the active repair progress state on a cached shell view model and serializes it to JSON.
///
/// Fails closed with a user-safe error if no snapshot is cached yet or serialization fails.
pub(crate) fn apply_repair_progress(
    cached_shell: Option<&DesktopShellViewModel>,
    progress: RepairProgressScreenDto,
) -> Result<(DesktopShellViewModel, String), String> {
    let Some(mut shell) = cached_shell.cloned() else {
        return Err(
            "Cannot display repair progress before a diagnostic snapshot is loaded.".to_owned(),
        );
    };
    shell.repair_progress = progress;
    let json = serde_json::to_string(&shell)
        .map_err(|_| "Failed to serialize updated repair progress snapshot.".to_owned())?;
    Ok((shell, json))
}

/// Evaluates repair approval inputs strictly fail-closed before invoking repair execution.
pub(crate) fn evaluate_bridge_approval(
    review: Option<&RepairReviewViewModel>,
    is_repairing: bool,
    acknowledged: bool,
    typed_phrase: &str,
) -> Result<RepairApprovalDto, String> {
    if is_repairing {
        return Err("A repair is already running.".to_owned());
    }

    let Some(review) = review else {
        return Err("No repair plan is currently selected for review.".to_owned());
    };

    if !review.can_execute {
        let reason = review.execution_availability.trim();
        return Err(if reason.is_empty() {
            "This repair plan is currently blocked from execution.".to_owned()
        } else {
            reason.to_owned()
        });
    }

    if !acknowledged {
        return Err(
            "You must review and acknowledge the repair plan before submitting.".to_owned(),
        );
    }

    if review.risk.requires_typed_confirmation {
        let expected = review
            .required_confirmation_phrase
            .as_deref()
            .map(str::trim)
            .filter(|phrase| !phrase.is_empty());
        if expected.is_none_or(|phrase| typed_phrase.trim() != phrase) {
            return Err("Typed confirmation phrase does not match the required phrase.".to_owned());
        }
    }

    let trimmed = typed_phrase.trim();
    Ok(RepairApprovalDto {
        approved_step_ids: review
            .steps
            .iter()
            .map(|step| step.step_id.clone())
            .collect(),
        typed_confirmation: (!trimmed.is_empty()).then(|| trimmed.to_owned()),
        impact_disclosed: true,
        recovery_guidance: None,
        is_fix_all: false,
        actor: "desktop-user".to_owned(),
    })
}

pub(crate) struct RepairCompletionUpdate {
    pub(crate) shell_update: Option<(DesktopShellViewModel, String)>,
    pub(crate) status_message: String,
    pub(crate) approval_message: Option<String>,
    pub(crate) error_message: Option<String>,
}

fn apply_terminal_progress(
    target: &mut Option<(DesktopShellViewModel, String)>,
    preserve_tx: bool,
    banner: &str,
    label: &str,
) {
    let base = target.as_ref().map(|(shell, _)| shell);
    let existing = if preserve_tx {
        base.map(|shell| &shell.repair_progress)
    } else {
        None
    };
    let progress = terminal_repair_progress_dto(existing, banner, label);
    if let Ok(updated) = apply_repair_progress(base, progress) {
        *target = Some(updated);
    }
}

fn needs_terminal_override(
    shell: Option<&(DesktopShellViewModel, String)>,
    had_progress: bool,
) -> bool {
    !had_progress
        || shell.is_some_and(|(s, _)| {
            matches!(s.repair_progress.banner_status.as_str(), "idle" | "loading")
        })
}

/// Reconciles a completed repair result with the reloaded snapshot without letting stale
/// historical rows mask a pre-transaction failure or cancellation.
pub(crate) fn resolve_repair_completion(
    cached_shell: Option<&DesktopShellViewModel>,
    result: AsyncActionState<ld_app_service::RepairTransactionDto>,
    snapshot_result: Result<(DesktopShellViewModel, String), String>,
    had_progress: bool,
) -> RepairCompletionUpdate {
    let (mut active_shell, snapshot_err) = match snapshot_result {
        Ok((shell, json)) => (Some((shell, json)), None),
        Err(err_msg) => (
            cached_shell.and_then(|shell| {
                serde_json::to_string(shell)
                    .ok()
                    .map(|json| (shell.clone(), json))
            }),
            Some(err_msg),
        ),
    };

    match result {
        AsyncActionState::Success { data } => {
            let msg = data.outcome_label;
            let Some(err_msg) = snapshot_err else {
                return RepairCompletionUpdate {
                    shell_update: active_shell,
                    status_message: msg,
                    approval_message: None,
                    error_message: None,
                };
            };
            let banner = if msg == "Repaired and verified" {
                "success"
            } else {
                "failure"
            };
            apply_terminal_progress(
                &mut active_shell,
                true,
                banner,
                &format!("{msg} ({err_msg})"),
            );
            RepairCompletionUpdate {
                shell_update: active_shell,
                status_message: err_msg.clone(),
                approval_message: None,
                error_message: Some(err_msg),
            }
        }
        AsyncActionState::Cancelled { message } => {
            let Some(err_msg) = snapshot_err else {
                if needs_terminal_override(active_shell.as_ref(), had_progress) {
                    apply_terminal_progress(&mut active_shell, had_progress, "cancelled", &message);
                }
                return RepairCompletionUpdate {
                    shell_update: active_shell,
                    status_message: message,
                    approval_message: None,
                    error_message: None,
                };
            };
            apply_terminal_progress(
                &mut active_shell,
                had_progress,
                "cancelled",
                &format!("{message} ({err_msg})"),
            );
            RepairCompletionUpdate {
                shell_update: active_shell,
                status_message: err_msg.clone(),
                approval_message: None,
                error_message: Some(err_msg),
            }
        }
        AsyncActionState::Failure { error } => {
            let mut msg = format_safe_error(&error);
            if let Some(err_msg) = snapshot_err {
                msg = format!("{msg} (snapshot reload failed: {err_msg})");
                apply_terminal_progress(&mut active_shell, had_progress, "failure", &msg);
            } else if needs_terminal_override(active_shell.as_ref(), had_progress) {
                apply_terminal_progress(&mut active_shell, had_progress, "failure", &msg);
            }
            RepairCompletionUpdate {
                shell_update: active_shell,
                status_message: msg.clone(),
                approval_message: Some(msg.clone()),
                error_message: Some(msg),
            }
        }
        AsyncActionState::Idle | AsyncActionState::Loading { .. } => {
            let has_err = snapshot_err.is_some();
            let msg =
                snapshot_err.unwrap_or_else(|| "Repair ended without a final result.".to_owned());
            if has_err || needs_terminal_override(active_shell.as_ref(), had_progress) {
                apply_terminal_progress(&mut active_shell, had_progress, "failure", &msg);
            }
            RepairCompletionUpdate {
                shell_update: active_shell,
                status_message: msg.clone(),
                approval_message: Some(msg.clone()),
                error_message: Some(msg),
            }
        }
    }
}

fn apply_repair_completion_on_qobject(
    mut qobject: Pin<&mut ffi::LinuxDoctorBridge>,
    result: AsyncActionState<ld_app_service::RepairTransactionDto>,
    snapshot_result: Result<(DesktopShellViewModel, String), String>,
    had_progress: bool,
) {
    let _ = qobject.rust().requests.begin_snapshot();
    qobject.rust().requests.invalidate_finding();
    qobject.rust().requests.invalidate_repair_review();
    qobject.rust().requests.invalidate_report();
    qobject.as_mut().rust_mut().active_repair_cancel = None;
    qobject.as_mut().set_is_repairing(false);

    let update = resolve_repair_completion(
        qobject.rust().cached_shell.as_ref(),
        result,
        snapshot_result,
        had_progress,
    );

    if let Some((shell, json)) = update.shell_update {
        qobject.as_mut().rust_mut().cached_shell = Some(shell);
        qobject
            .as_mut()
            .set_shell_json(QString::from(json.as_str()));
    }
    if let Some(approval_msg) = update.approval_message {
        qobject
            .as_mut()
            .set_approval_message(QString::from(approval_msg.as_str()));
    }
    qobject
        .as_mut()
        .set_status_message(QString::from(update.status_message.as_str()));
    if let Some(err_msg) = update.error_message {
        qobject
            .as_mut()
            .error_occurred(QString::from(err_msg.as_str()));
    }
}

async fn run_repair_background(
    qt_thread: cxx_qt::CxxQtThread<ffi::LinuxDoctorBridge>,
    playbook_id: String,
    approval_dto: RepairApprovalDto,
    cancel: CancellationHandle,
) {
    let service = match open_bridge_service() {
        Ok(svc) => svc,
        Err(msg) => {
            queue_repair_failure(&qt_thread, msg);
            return;
        }
    };

    let (progress_tx, mut progress_rx) = mpsc::unbounded_channel::<RepairProgressScreenDto>();
    let had_progress = Arc::new(AtomicBool::new(false));
    let had_progress_fwd = Arc::clone(&had_progress);
    let forward_qt_thread = qt_thread.clone();
    let forward_handle = tokio::spawn(async move {
        while let Some(progress_dto) = progress_rx.recv().await {
            had_progress_fwd.store(true, Ordering::SeqCst);
            let _ = forward_qt_thread.queue(move |mut qobject| {
                if !qobject.rust().is_repairing {
                    return;
                }
                if let Ok((shell, json)) =
                    apply_repair_progress(qobject.rust().cached_shell.as_ref(), progress_dto)
                {
                    qobject.as_mut().rust_mut().cached_shell = Some(shell);
                    qobject
                        .as_mut()
                        .set_shell_json(QString::from(json.as_str()));
                }
            });
        }
    });

    let result = service
        .execute_playbook_repair_with_progress(
            &playbook_id,
            approval_dto,
            Some(&cancel),
            progress_tx,
        )
        .await;

    // Await the progress forwarder after `progress_tx` is dropped so every progress event is
    // queued on the Qt event loop strictly before the final snapshot reload.
    let _ = forward_handle.await;
    let saw_progress = had_progress.load(Ordering::SeqCst);

    let snapshot_result = match service.load_snapshot().await {
        Ok(snapshot) => {
            let shell = shell_from_snapshot_with_service(&service, &snapshot);
            serde_json::to_string(&shell)
                .map(|json| (shell, json))
                .map_err(|_| "Failed to serialize updated desktop snapshot.".to_owned())
        }
        Err(err) => Err(format_safe_error(&err)),
    };

    let _ = qt_thread.queue(move |qobject| {
        apply_repair_completion_on_qobject(qobject, result, snapshot_result, saw_progress);
    });
}

impl ffi::LinuxDoctorBridge {
    /// Loads the latest persisted snapshot from `ld-app-service` on the background worker.
    pub fn refresh_snapshot(mut self: Pin<&mut Self>) {
        if self.rust().is_repairing {
            self.as_mut().set_status_message(QString::from(
                "Cannot refresh snapshot while a repair is running.",
            ));
            return;
        }
        let req_id = self.rust().requests.begin_snapshot();
        self.as_mut()
            .set_status_message(QString::from("Loading diagnostic snapshot…"));
        let qt_thread = self.qt_thread();
        let spawned = spawn_background(async move {
            let service = match open_bridge_service() {
                Ok(svc) => svc,
                Err(msg) => {
                    queue_error_if_latest(
                        &qt_thread,
                        req_id,
                        RequestCounters::is_latest_snapshot,
                        msg,
                    );
                    return;
                }
            };
            match service.load_snapshot().await {
                Ok(snapshot) => {
                    let shell = shell_from_snapshot_with_service(&service, &snapshot);
                    let Ok(json) = serde_json::to_string(&shell) else {
                        queue_error_if_latest(
                            &qt_thread,
                            req_id,
                            RequestCounters::is_latest_snapshot,
                            "Failed to serialize desktop shell snapshot.".to_owned(),
                        );
                        return;
                    };
                    let findings_total = shell.overview.findings_total;
                    let _ = qt_thread.queue(move |mut qobject| {
                        if !qobject.rust().requests.is_latest_snapshot(req_id)
                            || qobject.rust().is_repairing
                        {
                            return;
                        }
                        // Prevent any in-flight finding or repair review lookup from an earlier
                        // snapshot from splicing stale detail into this replacement snapshot.
                        qobject.rust().requests.invalidate_finding();
                        qobject.rust().requests.invalidate_repair_review();
                        qobject.rust().requests.invalidate_report();
                        qobject.as_mut().rust_mut().cached_shell = Some(shell);
                        qobject
                            .as_mut()
                            .set_shell_json(QString::from(json.as_str()));
                        qobject.as_mut().set_status_message(QString::from(
                            format!("Loaded snapshot ({findings_total} finding(s))").as_str(),
                        ));
                    });
                }
                Err(err) => queue_error_if_latest(
                    &qt_thread,
                    req_id,
                    RequestCounters::is_latest_snapshot,
                    format_safe_error(&err),
                ),
            }
        });
        if !spawned {
            let msg = QString::from("Failed to dispatch snapshot refresh to background worker.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }

    /// Validates and updates the active screen identifier.
    pub fn navigate(mut self: Pin<&mut Self>, page_id: &QString) {
        let raw = page_id.to_string();
        if let Some(valid) = validate_page_id(&raw) {
            if valid != "finding_detail" {
                self.rust().requests.invalidate_finding();
            }
            if valid != "repair_review" {
                self.rust().requests.invalidate_repair_review();
            }
            self.as_mut().set_current_page(QString::from(valid));
            let title = ScreenId::ALL
                .into_iter()
                .find(|screen| {
                    serde_json::to_string(screen).ok().as_deref() == Some(&format!("\"{valid}\""))
                })
                .map_or(valid, ScreenId::title);
            self.as_mut()
                .set_status_message(QString::from(format!("Viewing {title}").as_str()));
        } else {
            let msg = QString::from(format!("Unknown navigation target: '{raw}'.").as_str());
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }

    /// Loads full finding details for `finding_id` from the latest scan without blocking the GUI.
    pub fn select_finding(mut self: Pin<&mut Self>, finding_id: &QString) {
        let req_id = self.rust().requests.begin_finding();
        self.rust().requests.invalidate_repair_review();
        let id = finding_id.to_string();
        let trimmed = id.trim().to_owned();
        if trimmed.is_empty() {
            if self.rust().cached_shell.is_some() {
                match apply_and_serialize_finding(self.rust().cached_shell.as_ref(), None) {
                    Ok((shell, json)) => {
                        self.as_mut().rust_mut().cached_shell = Some(shell);
                        self.as_mut().set_shell_json(QString::from(json.as_str()));
                    }
                    Err(err_msg) => {
                        let qmsg = QString::from(err_msg.as_str());
                        self.as_mut().set_status_message(qmsg.clone());
                        self.as_mut().error_occurred(qmsg);
                        return;
                    }
                }
            }
            self.as_mut()
                .set_status_message(QString::from("Cleared selected finding."));
            return;
        }

        let qt_thread = self.qt_thread();
        let spawned = spawn_background(async move {
            let service = match open_bridge_service() {
                Ok(svc) => svc,
                Err(msg) => {
                    queue_error_if_latest(
                        &qt_thread,
                        req_id,
                        RequestCounters::is_latest_finding,
                        msg,
                    );
                    return;
                }
            };
            match service.load_finding_detail(&trimmed).await {
                Ok(Some(detail)) => {
                    let _ = qt_thread.queue(move |mut qobject| {
                        if !qobject.rust().requests.is_latest_finding(req_id) {
                            return;
                        }
                        let title = detail.header.title.clone();
                        match apply_and_serialize_finding(
                            qobject.rust().cached_shell.as_ref(),
                            Some(detail),
                        ) {
                            Ok((shell, json)) => {
                                qobject.as_mut().rust_mut().cached_shell = Some(shell);
                                qobject
                                    .as_mut()
                                    .set_shell_json(QString::from(json.as_str()));
                                qobject
                                    .as_mut()
                                    .set_current_page(QString::from("finding_detail"));
                                qobject.as_mut().set_status_message(QString::from(
                                    format!("Viewing finding: {title}").as_str(),
                                ));
                            }
                            Err(err_msg) => {
                                let qmsg = QString::from(err_msg.as_str());
                                qobject.as_mut().set_status_message(qmsg.clone());
                                qobject.as_mut().error_occurred(qmsg);
                            }
                        }
                    });
                }
                Ok(None) => queue_error_if_latest(
                    &qt_thread,
                    req_id,
                    RequestCounters::is_latest_finding,
                    format!("Finding '{trimmed}' was not found in the latest scan."),
                ),
                Err(err) => queue_error_if_latest(
                    &qt_thread,
                    req_id,
                    RequestCounters::is_latest_finding,
                    format_safe_error(&err),
                ),
            }
        });
        if !spawned {
            let msg = QString::from("Failed to dispatch finding lookup to background worker.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }

    /// Starts a read-only diagnostic scan for the given comma-separated category IDs.
    pub fn run_scan(mut self: Pin<&mut Self>, categories_csv: &QString) {
        if self.rust().is_repairing {
            self.as_mut().set_status_message(QString::from(
                "Cannot start a diagnostic scan while a repair is running.",
            ));
            return;
        }
        if self.rust().is_scanning {
            self.as_mut()
                .set_status_message(QString::from("A diagnostic scan is already running."));
            return;
        }

        let categories = parse_categories_csv(&categories_csv.to_string());
        let cancel = CancellationHandle::new();
        self.as_mut().rust_mut().active_cancel = Some(cancel.clone());
        self.as_mut().set_is_scanning(true);
        self.as_mut()
            .set_status_message(QString::from("Running diagnostic scan…"));

        let qt_thread = self.qt_thread();
        let spawned = spawn_background(async move {
            let service = match open_bridge_service() {
                Ok(svc) => svc,
                Err(msg) => {
                    queue_scan_failure(&qt_thread, msg);
                    return;
                }
            };
            match service
                .run_categories_scan(&categories, DEFAULT_SCAN_TIMEOUT_MS, Some(&cancel))
                .await
            {
                AsyncActionState::Success { data } => match service.load_snapshot().await {
                    Ok(snapshot) => {
                        let shell = shell_from_snapshot_with_service(&service, &snapshot);
                        let Ok(json) = serde_json::to_string(&shell) else {
                            queue_scan_failure(
                                &qt_thread,
                                "Failed to serialize updated diagnostic snapshot.".to_owned(),
                            );
                            return;
                        };
                        let findings_count = data.findings.len();
                        let _ = qt_thread.queue(move |mut qobject| {
                            if qobject.rust().is_repairing {
                                qobject.as_mut().rust_mut().active_cancel = None;
                                qobject.as_mut().set_is_scanning(false);
                                return;
                            }
                            // Advance snapshot sequence and invalidate dependent lookups so older
                            // refresh_snapshot, select_finding, or select_repair_playbook work
                            // cannot corrupt post-scan state.
                            let _ = qobject.rust().requests.begin_snapshot();
                            qobject.rust().requests.invalidate_finding();
                            qobject.rust().requests.invalidate_repair_review();
                            qobject.rust().requests.invalidate_report();
                            qobject.as_mut().rust_mut().active_cancel = None;
                            qobject.as_mut().rust_mut().cached_shell = Some(shell);
                            qobject.as_mut().set_is_scanning(false);
                            qobject
                                .as_mut()
                                .set_shell_json(QString::from(json.as_str()));
                            qobject.as_mut().set_status_message(QString::from(
                                format!("Scan completed ({findings_count} finding(s))").as_str(),
                            ));
                        });
                    }
                    Err(err) => queue_scan_failure(&qt_thread, format_safe_error(&err)),
                },
                AsyncActionState::Cancelled { message } => {
                    let _ = qt_thread.queue(move |mut qobject| {
                        qobject.as_mut().rust_mut().active_cancel = None;
                        qobject.as_mut().set_is_scanning(false);
                        qobject
                            .as_mut()
                            .set_status_message(QString::from(message.as_str()));
                    });
                }
                AsyncActionState::Failure { error } => {
                    queue_scan_failure(&qt_thread, format_safe_error(&error));
                }
                AsyncActionState::Idle | AsyncActionState::Loading { .. } => {
                    queue_scan_failure(
                        &qt_thread,
                        "Diagnostic scan ended without a final result.".to_owned(),
                    );
                }
            }
        });
        if !spawned {
            self.as_mut().rust_mut().active_cancel = None;
            self.as_mut().set_is_scanning(false);
            let msg = QString::from("Failed to dispatch diagnostic scan to background worker.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }

    /// Signals cooperative cancellation for an active diagnostic scan, if any.
    pub fn cancel_scan(mut self: Pin<&mut Self>) {
        if let Some(cancel) = self.rust().active_cancel.as_ref() {
            cancel.cancel();
            self.as_mut()
                .set_status_message(QString::from("Cancelling diagnostic scan…"));
        } else {
            self.as_mut()
                .set_status_message(QString::from("No active diagnostic scan to cancel."));
        }
    }

    /// Searches bundled and local offline knowledge sources on the background worker.
    pub fn search_knowledge(mut self: Pin<&mut Self>, query: &QString) {
        let req_id = self.rust().requests.begin_search();
        let query_text = query.to_string();
        if query_text.trim().is_empty() {
            self.as_mut().set_search_results_json(QString::default());
            self.as_mut()
                .set_status_message(QString::from("Cleared offline knowledge search."));
            return;
        }

        let qt_thread = self.qt_thread();
        let spawned = spawn_background(async move {
            let service = match open_bridge_service() {
                Ok(svc) => svc,
                Err(msg) => {
                    queue_error_if_latest(
                        &qt_thread,
                        req_id,
                        RequestCounters::is_latest_search,
                        msg,
                    );
                    return;
                }
            };
            match service
                .search_offline_knowledge(&query_text, DEFAULT_SEARCH_LIMIT)
                .await
            {
                Ok(response) => {
                    let Ok(json) = serde_json::to_string(&response) else {
                        queue_error_if_latest(
                            &qt_thread,
                            req_id,
                            RequestCounters::is_latest_search,
                            "Failed to serialize offline search results.".to_owned(),
                        );
                        return;
                    };
                    let total = response.total_matches;
                    let _ = qt_thread.queue(move |mut qobject| {
                        if !qobject.rust().requests.is_latest_search(req_id) {
                            return;
                        }
                        qobject
                            .as_mut()
                            .set_search_results_json(QString::from(json.as_str()));
                        qobject.as_mut().set_status_message(QString::from(
                            format!("Found {total} offline knowledge match(es)").as_str(),
                        ));
                    });
                }
                Err(err) => queue_error_if_latest(
                    &qt_thread,
                    req_id,
                    RequestCounters::is_latest_search,
                    format_safe_error(&err),
                ),
            }
        });
        if !spawned {
            let msg = QString::from("Failed to dispatch knowledge search to background worker.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }

    /// Loads a playbook repair review from `ld-app-service` and navigates to `repair_review`.
    pub fn select_repair_playbook(mut self: Pin<&mut Self>, playbook_id: &QString) {
        if self.rust().is_scanning {
            self.as_mut().set_status_message(QString::from(
                "Cannot open a repair plan while a diagnostic scan is running.",
            ));
            return;
        }
        if self.rust().is_repairing {
            self.as_mut().set_status_message(QString::from(
                "Cannot open a different repair plan while a repair is running.",
            ));
            return;
        }
        let trimmed = playbook_id.to_string().trim().to_owned();
        if trimmed.is_empty() {
            let msg = QString::from("No repair playbook identifier was provided.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
            return;
        }
        let req_id = self.rust().requests.begin_repair_review();
        self.rust().requests.invalidate_finding();

        self.as_mut()
            .set_status_message(QString::from("Loading repair plan review…"));
        let qt_thread = self.qt_thread();
        let spawned = spawn_background(async move {
            let service = match open_bridge_service() {
                Ok(svc) => svc,
                Err(msg) => {
                    queue_error_if_latest(
                        &qt_thread,
                        req_id,
                        RequestCounters::is_latest_repair_review,
                        msg,
                    );
                    return;
                }
            };
            match service.prepare_repair_review(&trimmed).await {
                Ok(review) => {
                    let _ = qt_thread.queue(move |mut qobject| {
                        if !qobject.rust().requests.is_latest_repair_review(req_id)
                            || qobject.rust().is_repairing
                            || qobject.rust().is_scanning
                        {
                            return;
                        }
                        let title = review.title.clone();
                        match apply_repair_review(
                            qobject.rust().cached_shell.as_ref(),
                            Some(review),
                        ) {
                            Ok((shell, json)) => {
                                qobject.as_mut().rust_mut().cached_shell = Some(shell);
                                qobject
                                    .as_mut()
                                    .set_shell_json(QString::from(json.as_str()));
                                qobject.as_mut().set_approval_message(QString::default());
                                qobject
                                    .as_mut()
                                    .set_current_page(QString::from("repair_review"));
                                qobject.as_mut().set_status_message(QString::from(
                                    format!("Reviewing repair plan: {title}").as_str(),
                                ));
                            }
                            Err(err_msg) => {
                                let qmsg = QString::from(err_msg.as_str());
                                qobject.as_mut().set_status_message(qmsg.clone());
                                qobject.as_mut().error_occurred(qmsg);
                            }
                        }
                    });
                }
                Err(err) => queue_error_if_latest(
                    &qt_thread,
                    req_id,
                    RequestCounters::is_latest_repair_review,
                    format_safe_error(&err),
                ),
            }
        });
        if !spawned {
            let msg =
                QString::from("Failed to dispatch repair review lookup to background worker.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }

    /// Signals cooperative cancellation for an active repair execution, if any.
    pub fn cancel_repair(mut self: Pin<&mut Self>) {
        if let Some(cancel) = self.rust().active_repair_cancel.as_ref() {
            cancel.cancel();
            self.as_mut()
                .set_status_message(QString::from("Cancelling repair…"));
        } else {
            self.as_mut()
                .set_status_message(QString::from("No active repair to cancel."));
        }
    }

    /// Validates approval inputs fail-closed and runs the signed playbook repair with live progress.
    pub fn submit_repair_approval(
        mut self: Pin<&mut Self>,
        acknowledged: bool,
        typed_phrase: &QString,
    ) {
        if self.rust().is_scanning {
            let qmsg = QString::from("Cannot start a repair while a diagnostic scan is running.");
            self.as_mut().set_approval_message(qmsg.clone());
            self.as_mut().set_status_message(qmsg.clone());
            self.as_mut().error_occurred(qmsg);
            return;
        }
        let phrase = typed_phrase.to_string();
        let (playbook_id, approval_result) = {
            let review = self
                .rust()
                .cached_shell
                .as_ref()
                .and_then(|shell| shell.repair_review.as_ref());
            let playbook_id = review.map(|r| r.playbook_id.clone());
            let result =
                evaluate_bridge_approval(review, self.rust().is_repairing, acknowledged, &phrase);
            (playbook_id, result)
        };

        let approval_dto = match approval_result {
            Ok(dto) => dto,
            Err(message) => {
                let qmsg = QString::from(message.as_str());
                self.as_mut().set_approval_message(qmsg.clone());
                self.as_mut().set_status_message(qmsg.clone());
                self.as_mut().error_occurred(qmsg);
                return;
            }
        };
        let Some(playbook_id) = playbook_id else {
            let qmsg = QString::from("No repair plan is currently selected for review.");
            self.as_mut().set_approval_message(qmsg.clone());
            self.as_mut().set_status_message(qmsg.clone());
            self.as_mut().error_occurred(qmsg);
            return;
        };

        let cancel = CancellationHandle::new();
        let _ = self.rust().requests.begin_snapshot();
        self.rust().requests.invalidate_finding();
        self.rust().requests.invalidate_repair_review();
        self.as_mut().rust_mut().active_repair_cancel = Some(cancel.clone());
        self.as_mut().set_is_repairing(true);
        self.as_mut().set_approval_message(QString::default());
        self.as_mut()
            .set_current_page(QString::from("repair_progress"));
        self.as_mut()
            .set_status_message(QString::from("Preparing repair transaction…"));

        let initial_progress = RepairProgressScreenDto {
            active_transaction: None,
            banner_status: "loading".to_owned(),
            progress: ProgressState::Indeterminate {
                label: "Preparing repair transaction…".to_owned(),
            },
            can_cancel: true,
            backend_status: "Preparing repair transaction…".to_owned(),
        };
        if let Ok((shell, json)) =
            apply_repair_progress(self.rust().cached_shell.as_ref(), initial_progress)
        {
            self.as_mut().rust_mut().cached_shell = Some(shell);
            self.as_mut().set_shell_json(QString::from(json.as_str()));
        }

        let qt_thread = self.qt_thread();
        let spawned = spawn_background(run_repair_background(
            qt_thread,
            playbook_id,
            approval_dto,
            cancel,
        ));
        if !spawned {
            self.as_mut().rust_mut().active_repair_cancel = None;
            self.as_mut().set_is_repairing(false);
            let err_text = "Failed to dispatch repair execution to background worker.";
            apply_terminal_repair_progress_on_qobject(self.as_mut(), "failure", err_text);
            let msg = QString::from(err_text);
            self.as_mut().set_approval_message(msg.clone());
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }

    /// Generates a redacted report preview JSON payload on the background worker.
    pub fn export_report_preview(mut self: Pin<&mut Self>) {
        let req_id = self.rust().requests.begin_report();
        self.as_mut()
            .set_status_message(QString::from("Generating redacted report preview…"));
        let qt_thread = self.qt_thread();
        let spawned = spawn_background(async move {
            let service = match open_bridge_service() {
                Ok(svc) => svc,
                Err(msg) => {
                    queue_error_if_latest(
                        &qt_thread,
                        req_id,
                        RequestCounters::is_latest_report,
                        msg,
                    );
                    return;
                }
            };
            match service.build_report_preview(None).await {
                Ok(preview) => {
                    let Ok(json) = serde_json::to_string(&preview) else {
                        queue_error_if_latest(
                            &qt_thread,
                            req_id,
                            RequestCounters::is_latest_report,
                            "Failed to serialize redacted report preview.".to_owned(),
                        );
                        return;
                    };
                    let excluded = preview.excluded_evidence_count;
                    let _ = qt_thread.queue(move |mut qobject| {
                        if !qobject.rust().requests.is_latest_report(req_id) {
                            return;
                        }
                        qobject
                            .as_mut()
                            .set_report_preview_json(QString::from(json.as_str()));
                        qobject.as_mut().set_status_message(QString::from(
                            format!(
                                "Prepared redacted report preview ({excluded} non-public evidence item(s) excluded)"
                            )
                            .as_str(),
                        ));
                    });
                }
                Err(err) => queue_error_if_latest(
                    &qt_thread,
                    req_id,
                    RequestCounters::is_latest_report,
                    format_safe_error(&err),
                ),
            }
        });
        if !spawned {
            let msg = QString::from("Failed to dispatch report preview to background worker.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }

    /// Generates and atomically saves a redacted report preview JSON file under the local reports directory.
    pub fn save_report_preview(mut self: Pin<&mut Self>) {
        let req_id = self.rust().requests.begin_report();
        self.as_mut()
            .set_status_message(QString::from("Saving redacted report preview…"));
        let qt_thread = self.qt_thread();
        let spawned = spawn_background(async move {
            let service = match open_bridge_service() {
                Ok(svc) => svc,
                Err(msg) => {
                    queue_error_if_latest(
                        &qt_thread,
                        req_id,
                        RequestCounters::is_latest_report,
                        msg,
                    );
                    return;
                }
            };
            let reports_dir = match resolve_reports_dir() {
                Ok(dir) => dir,
                Err(msg) => {
                    queue_error_if_latest(
                        &qt_thread,
                        req_id,
                        RequestCounters::is_latest_report,
                        msg,
                    );
                    return;
                }
            };
            match service.build_report_preview(None).await {
                Ok(preview) => {
                    let filename = match sanitize_report_filename(&preview.scan_id) {
                        Ok(name) => name,
                        Err(msg) => {
                            queue_error_if_latest(
                                &qt_thread,
                                req_id,
                                RequestCounters::is_latest_report,
                                msg,
                            );
                            return;
                        }
                    };
                    let Ok(compact_json) = serde_json::to_string(&preview) else {
                        queue_error_if_latest(
                            &qt_thread,
                            req_id,
                            RequestCounters::is_latest_report,
                            "Failed to serialize redacted report preview.".to_owned(),
                        );
                        return;
                    };
                    let Ok(pretty_json) = serde_json::to_string_pretty(&preview) else {
                        queue_error_if_latest(
                            &qt_thread,
                            req_id,
                            RequestCounters::is_latest_report,
                            "Failed to format redacted report preview.".to_owned(),
                        );
                        return;
                    };
                    match write_report_file_atomic(&reports_dir, &filename, &pretty_json) {
                        Ok(path) => {
                            let saved_label = path.display().to_string();
                            let _ = qt_thread.queue(move |mut qobject| {
                                if !qobject.rust().requests.is_latest_report(req_id) {
                                    return;
                                }
                                qobject
                                    .as_mut()
                                    .set_report_preview_json(QString::from(compact_json.as_str()));
                                qobject.as_mut().set_status_message(QString::from(
                                    format!("Saved redacted report to {saved_label}").as_str(),
                                ));
                            });
                        }
                        Err(msg) => queue_error_if_latest(
                            &qt_thread,
                            req_id,
                            RequestCounters::is_latest_report,
                            msg,
                        ),
                    }
                }
                Err(err) => queue_error_if_latest(
                    &qt_thread,
                    req_id,
                    RequestCounters::is_latest_report,
                    format_safe_error(&err),
                ),
            }
        });
        if !spawned {
            let msg = QString::from("Failed to dispatch report save to background worker.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }

    /// Validates and persists an application setting, then refreshes the snapshot on success.
    pub fn save_setting(mut self: Pin<&mut Self>, key: &QString, value_json: &QString) {
        if self.rust().is_repairing {
            self.as_mut().set_status_message(QString::from(
                "Cannot change settings while a repair is running.",
            ));
            return;
        }
        let key_str = key.to_string().trim().to_owned();
        let raw_val = value_json.to_string();
        let Ok(parsed_val) = serde_json::from_str::<serde_json::Value>(&raw_val) else {
            let msg = QString::from("Invalid setting value format.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
            return;
        };

        let req_id = self.rust().requests.begin_snapshot();
        self.as_mut()
            .set_status_message(QString::from("Saving setting…"));
        let qt_thread = self.qt_thread();
        let spawned = spawn_background(async move {
            let service = match open_bridge_service() {
                Ok(svc) => svc,
                Err(msg) => {
                    queue_error_if_latest(
                        &qt_thread,
                        req_id,
                        RequestCounters::is_latest_snapshot,
                        msg,
                    );
                    return;
                }
            };
            if let Err(err) = service.save_setting(&key_str, parsed_val).await {
                queue_error_if_latest(
                    &qt_thread,
                    req_id,
                    RequestCounters::is_latest_snapshot,
                    format_safe_error(&err),
                );
                return;
            }
            match service.load_snapshot().await {
                Ok(snapshot) => {
                    let shell = shell_from_snapshot_with_service(&service, &snapshot);
                    let Ok(json) = serde_json::to_string(&shell) else {
                        queue_error_if_latest(
                            &qt_thread,
                            req_id,
                            RequestCounters::is_latest_snapshot,
                            "Setting saved, but failed to serialize refreshed snapshot.".to_owned(),
                        );
                        return;
                    };
                    let _ = qt_thread.queue(move |mut qobject| {
                        if !qobject.rust().requests.is_latest_snapshot(req_id)
                            || qobject.rust().is_repairing
                        {
                            return;
                        }
                        qobject.as_mut().rust_mut().cached_shell = Some(shell);
                        qobject
                            .as_mut()
                            .set_shell_json(QString::from(json.as_str()));
                        qobject
                            .as_mut()
                            .set_status_message(QString::from("Setting saved."));
                    });
                }
                Err(err) => queue_error_if_latest(
                    &qt_thread,
                    req_id,
                    RequestCounters::is_latest_snapshot,
                    format_safe_error(&err),
                ),
            }
        });
        if !spawned {
            let msg = QString::from("Failed to dispatch setting update to background worker.");
            self.as_mut().set_status_message(msg.clone());
            self.as_mut().error_occurred(msg);
        }
    }
}

/// Starts the Qt 6/QML desktop GUI event loop using the static `org.linuxdoctor.desktop` module.
pub fn run_qt_gui(
    db_path: Option<PathBuf>,
    root: Option<PathBuf>,
    repair_paths: RepairPathsConfig,
) -> ExitCode {
    set_runtime_config(db_path, root, repair_paths);
    cxx_qt::init_qml_module!("org.linuxdoctor.desktop");

    let mut app = QGuiApplication::new();
    if let Some(mut pinned_app) = app.as_mut() {
        pinned_app
            .as_mut()
            .set_application_name(&QString::from("Linux Doctor"));
        pinned_app
            .as_mut()
            .set_organization_name(&QString::from("LinuxDoctor"));
        pinned_app
            .as_mut()
            .set_organization_domain(&QString::from("linuxdoctor.org"));
    }

    let mut engine = QQmlApplicationEngine::new();
    let failed = Arc::new(AtomicBool::new(false));
    let failed_flag = Arc::clone(&failed);
    let _object_creation_guard = engine.pin_mut().on_object_creation_failed(move |eng, url| {
        eprintln!("Failed to load QML root object from {url}");
        failed_flag.store(true, Ordering::SeqCst);
        Upcast::<QQmlEngine>::upcast_pin(eng).exit(1);
    });

    engine.pin_mut().load(&QUrl::from(QML_MAIN_URL));

    if failed.load(Ordering::SeqCst) {
        return ExitCode::FAILURE;
    }

    let exit_code = app
        .as_mut()
        .map_or(1, |mut pinned_app| pinned_app.as_mut().exec());
    if exit_code == 0 && !failed.load(Ordering::SeqCst) {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ld_app_service::{AppService, AsyncActionState, RiskDisplay, ScanProfile};
    use std::fs;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQ: AtomicU64 = AtomicU64::new(0);

    struct TempRoot(PathBuf);

    impl TempRoot {
        fn new() -> Self {
            let id = SEQ.fetch_add(1, Ordering::Relaxed);
            let dir =
                std::env::temp_dir().join(format!("ld-desktop-qt-{}-{id}", std::process::id()));
            fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn write(&self, rel: &str, content: &str) {
            let path = self.0.join(rel);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent).unwrap();
            }
            fs::write(path, content).unwrap();
        }
    }

    impl Drop for TempRoot {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn sample_review(
        requires_typed_confirmation: bool,
        phrase: Option<&str>,
    ) -> RepairReviewViewModel {
        RepairReviewViewModel {
            plan_id: "plan-1".to_owned(),
            playbook_id: "pb-1".to_owned(),
            playbook_version: "1.0.0".to_owned(),
            title: "Sample repair".to_owned(),
            description: "Sample description".to_owned(),
            risk: RiskDisplay {
                label: if requires_typed_confirmation {
                    "High".to_owned()
                } else {
                    "Low".to_owned()
                },
                icon: "warning".to_owned(),
                requires_separate_step: requires_typed_confirmation,
                requires_typed_confirmation,
            },
            steps: Vec::new(),
            requires_reboot: false,
            required_confirmation_phrase: phrase.map(ToOwned::to_owned),
            bulk_fix_all_allowed: !requires_typed_confirmation,
            backup_notice: "Backup required".to_owned(),
            execution_availability: "Gated".to_owned(),
            can_execute: false,
            execution_mode_label: "Blocked".to_owned(),
        }
    }

    #[test]
    fn validate_page_id_accepts_all_16_screens_and_rejects_unknown() {
        for screen in ScreenId::ALL {
            let serialized = serde_json::to_string(&screen).unwrap();
            let id = serialized.trim_matches('"');
            assert_eq!(validate_page_id(id), Some(id));
        }
        assert_eq!(validate_page_id("  overview  "), Some("overview"));
        assert_eq!(validate_page_id(""), None);
        assert_eq!(validate_page_id("unknown_page"), None);
        assert_eq!(validate_page_id("../settings"), None);
    }

    #[test]
    fn parse_categories_csv_trims_and_filters_empties() {
        assert_eq!(
            parse_categories_csv(" system , cpu_memory ,, storage , "),
            vec!["system", "cpu_memory", "storage"]
        );
        assert!(parse_categories_csv("").is_empty());
        assert!(parse_categories_csv(" , , ").is_empty());
    }

    #[tokio::test]
    async fn apply_selected_finding_replaces_detail_on_shell_vm() {
        let root = TempRoot::new();
        root.write("etc/os-release", "ID=ubuntu\nNAME=\"Ubuntu\"\n");
        root.write("proc/sys/kernel/osrelease", "6.8.0\n");
        root.write("proc/cpuinfo", "processor : 0\nmodel name : Test CPU\n");
        root.write(
            "proc/meminfo",
            "MemTotal: 1000000 kB\nMemAvailable: 50000 kB\n",
        );

        let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
        let state = service
            .run_profile_scan(ScanProfile::VerticalSlice, 5_000, None)
            .await;
        assert!(matches!(state, AsyncActionState::Success { .. }));
        let snapshot = service.load_snapshot().await.unwrap();
        let mut shell = DesktopShellViewModel::from_snapshot(&snapshot);
        let original = shell.finding_detail.clone();
        assert!(original.is_some());

        apply_selected_finding(&mut shell, None);
        assert!(shell.finding_detail.is_none());

        apply_selected_finding(&mut shell, original.clone());
        assert_eq!(shell.finding_detail, original);
    }

    #[tokio::test]
    async fn apply_and_serialize_finding_fails_when_snapshot_not_loaded() {
        let err =
            apply_and_serialize_finding(None, None).expect_err("expected error without cache");
        assert!(err.contains("before a diagnostic snapshot is loaded"));

        let root = TempRoot::new();
        root.write("etc/os-release", "ID=ubuntu\nNAME=\"Ubuntu\"\n");
        root.write("proc/sys/kernel/osrelease", "6.8.0\n");
        root.write("proc/cpuinfo", "processor : 0\nmodel name : Test CPU\n");
        root.write(
            "proc/meminfo",
            "MemTotal: 1000000 kB\nMemAvailable: 50000 kB\n",
        );

        let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
        let state = service
            .run_profile_scan(ScanProfile::VerticalSlice, 5_000, None)
            .await;
        assert!(matches!(state, AsyncActionState::Success { .. }));
        let snapshot = service.load_snapshot().await.unwrap();
        let shell = DesktopShellViewModel::from_snapshot(&snapshot);
        let detail = shell.finding_detail.clone();
        assert!(detail.is_some());

        let (updated, json) = apply_and_serialize_finding(Some(&shell), detail.clone())
            .expect("expected serialized shell");
        assert_eq!(updated.finding_detail, detail);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert!(parsed.get("finding_detail").is_some_and(|v| !v.is_null()));

        let (cleared, cleared_json) =
            apply_and_serialize_finding(Some(&updated), None).expect("expected cleared shell");
        assert!(cleared.finding_detail.is_none());
        let cleared_parsed: serde_json::Value = serde_json::from_str(&cleared_json).unwrap();
        assert!(
            cleared_parsed
                .get("finding_detail")
                .is_some_and(serde_json::Value::is_null)
        );
    }

    #[test]
    fn request_counters_keep_only_latest_id_per_lane() {
        let counters = RequestCounters::default();

        let s1 = counters.begin_snapshot();
        let s2 = counters.begin_snapshot();
        assert!(!counters.is_latest_snapshot(s1));
        assert!(counters.is_latest_snapshot(s2));

        let f1 = counters.begin_finding();
        let f2 = counters.begin_finding();
        assert!(!counters.is_latest_finding(f1));
        assert!(counters.is_latest_finding(f2));

        let q1 = counters.begin_search();
        let q2 = counters.begin_search();
        assert!(!counters.is_latest_search(q1));
        assert!(counters.is_latest_search(q2));

        let r1 = counters.begin_report();
        let r2 = counters.begin_report();
        assert!(!counters.is_latest_report(r1));
        assert!(counters.is_latest_report(r2));
    }

    #[test]
    fn request_counters_invalidate_finding_makes_pending_id_stale() {
        let counters = RequestCounters::default();
        let pending = counters.begin_finding();
        assert!(counters.is_latest_finding(pending));

        counters.invalidate_finding();
        assert!(!counters.is_latest_finding(pending));

        let next = counters.begin_finding();
        assert!(next > pending);
        assert!(counters.is_latest_finding(next));
    }

    #[test]
    fn request_counters_lanes_are_independent() {
        let counters = RequestCounters::default();
        let snap = counters.begin_snapshot();
        let finding = counters.begin_finding();
        let search = counters.begin_search();
        let report = counters.begin_report();

        let _ = counters.begin_search();
        assert!(counters.is_latest_snapshot(snap));
        assert!(counters.is_latest_finding(finding));
        assert!(!counters.is_latest_search(search));
        assert!(counters.is_latest_report(report));

        counters.invalidate_finding();
        assert!(counters.is_latest_snapshot(snap));
        assert!(!counters.is_latest_finding(finding));
        assert!(counters.is_latest_report(report));
    }

    #[test]
    fn request_counters_scan_completion_bump_invalidates_prior_snapshot() {
        let counters = RequestCounters::default();
        let in_flight_refresh = counters.begin_snapshot();
        assert!(counters.is_latest_snapshot(in_flight_refresh));

        // Simulates run_scan / repair completion advancing the snapshot counter and invalidating
        // any in-flight finding, repair review, or report preview lookup before applying fresh state.
        let in_flight_finding = counters.begin_finding();
        let in_flight_review = counters.begin_repair_review();
        let in_flight_report = counters.begin_report();
        let in_flight_search = counters.begin_search();
        let post_scan = counters.begin_snapshot();
        counters.invalidate_finding();
        counters.invalidate_repair_review();
        counters.invalidate_report();
        assert!(post_scan > in_flight_refresh);
        assert!(!counters.is_latest_snapshot(in_flight_refresh));
        assert!(counters.is_latest_snapshot(post_scan));
        assert!(!counters.is_latest_finding(in_flight_finding));
        assert!(!counters.is_latest_repair_review(in_flight_review));
        assert!(!counters.is_latest_report(in_flight_report));
        assert!(counters.is_latest_search(in_flight_search));
    }

    #[test]
    fn evaluate_bridge_approval_blocks_when_busy_missing_unexecutable_unacknowledged_or_wrong_phrase()
     {
        use ld_app_service::RepairStepDisplayDto;

        let step = RepairStepDisplayDto {
            step_id: "step-1".to_owned(),
            operation_id: "systemd.user_service.restart".to_owned(),
            title: "Restart PipeWire".to_owned(),
            risk: RiskDisplay {
                label: "Low".to_owned(),
                icon: "info".to_owned(),
                requires_separate_step: false,
                requires_typed_confirmation: false,
            },
            reversible: true,
            state_label: "Pending".to_owned(),
            output_summary: None,
            verification_passed: None,
        };

        let mut ready = sample_review(false, None);
        ready.can_execute = true;
        ready.execution_mode_label = "Unprivileged user session".to_owned();
        ready.execution_availability = "Ready to run".to_owned();
        ready.steps = vec![step.clone()];

        // Busy
        let err = evaluate_bridge_approval(Some(&ready), true, true, "")
            .expect_err("must block when repair is already running");
        assert!(err.to_ascii_lowercase().contains("already running"));

        // Missing review
        let err = evaluate_bridge_approval(None, false, true, "")
            .expect_err("must block when no review is selected");
        assert!(err.contains("No repair plan"));

        // Unexecutable review
        let blocked = sample_review(false, None);
        let err = evaluate_bridge_approval(Some(&blocked), false, true, "")
            .expect_err("must block when can_execute is false");
        assert!(err.contains("Gated"));

        // Unacknowledged
        let err = evaluate_bridge_approval(Some(&ready), false, false, "")
            .expect_err("must block when unacknowledged");
        assert!(err.contains("acknowledge"));

        // High-risk wrong or missing phrase
        let mut high = sample_review(true, Some("CONFIRM HIGH RISK REPAIR"));
        high.can_execute = true;
        high.steps = vec![step];
        let err = evaluate_bridge_approval(Some(&high), false, true, "wrong phrase")
            .expect_err("must block on mismatched confirmation phrase");
        assert!(err.contains("does not match"));

        let mut high_missing_phrase = sample_review(true, None);
        high_missing_phrase.can_execute = true;
        let err = evaluate_bridge_approval(Some(&high_missing_phrase), false, true, "anything")
            .expect_err("must block when required phrase is missing");
        assert!(err.contains("does not match"));

        // Valid low-risk ready review
        let approval = evaluate_bridge_approval(Some(&ready), false, true, "   ")
            .expect("valid low-risk ready review should produce approval DTO");
        assert_eq!(approval.approved_step_ids, vec!["step-1".to_owned()]);
        assert!(!approval.is_fix_all);
        assert!(approval.impact_disclosed);
        assert_eq!(approval.typed_confirmation, None);

        // Valid high-risk ready review trims typed confirmation
        let approval_high =
            evaluate_bridge_approval(Some(&high), false, true, "  CONFIRM HIGH RISK REPAIR  ")
                .expect("valid high-risk ready review should trim phrase");
        assert_eq!(approval_high.approved_step_ids, vec!["step-1".to_owned()]);
        assert!(!approval_high.is_fix_all);
        assert!(approval_high.impact_disclosed);
        assert_eq!(
            approval_high.typed_confirmation.as_deref(),
            Some("CONFIRM HIGH RISK REPAIR")
        );
    }

    #[tokio::test]
    async fn apply_repair_review_and_progress_update_shell_json() {
        use ld_app_service::{ProgressState, RepairProgressScreenDto};

        let review = sample_review(false, None);
        let progress = RepairProgressScreenDto {
            active_transaction: None,
            banner_status: "loading".to_owned(),
            progress: ProgressState::Indeterminate {
                label: "Preparing repair transaction…".to_owned(),
            },
            can_cancel: true,
            backend_status: "Preparing repair transaction…".to_owned(),
        };

        // Fail closed without cached snapshot
        assert!(apply_repair_review(None, Some(review.clone())).is_err());
        assert!(apply_repair_progress(None, progress.clone()).is_err());

        let root = TempRoot::new();
        root.write("etc/os-release", "ID=ubuntu\nNAME=\"Ubuntu\"\n");
        root.write("proc/sys/kernel/osrelease", "6.8.0\n");
        root.write("proc/cpuinfo", "processor : 0\nmodel name : Test CPU\n");
        root.write(
            "proc/meminfo",
            "MemTotal: 1000000 kB\nMemAvailable: 50000 kB\n",
        );

        let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
        let state = service
            .run_profile_scan(ScanProfile::VerticalSlice, 5_000, None)
            .await;
        assert!(matches!(state, AsyncActionState::Success { .. }));
        let snapshot = service.load_snapshot().await.unwrap();
        let shell = DesktopShellViewModel::from_snapshot(&snapshot);

        let (with_review, review_json) =
            apply_repair_review(Some(&shell), Some(review.clone())).expect("review update ok");
        assert_eq!(with_review.repair_review, Some(review));
        let parsed_review: serde_json::Value = serde_json::from_str(&review_json).unwrap();
        assert_eq!(
            parsed_review["repair_review"]["playbook_id"].as_str(),
            Some("pb-1")
        );

        let (with_progress, progress_json) =
            apply_repair_progress(Some(&with_review), progress.clone())
                .expect("progress update ok");
        assert_eq!(with_progress.repair_progress, progress);
        let parsed_progress: serde_json::Value = serde_json::from_str(&progress_json).unwrap();
        assert_eq!(
            parsed_progress["repair_progress"]["banner_status"].as_str(),
            Some("loading")
        );
        assert_eq!(
            parsed_progress["repair_progress"]["can_cancel"].as_bool(),
            Some(true)
        );
    }

    #[test]
    fn terminal_repair_progress_dto_clears_cancel_replaces_loading_and_preserves_tx() {
        use ld_app_service::{ProgressState, RepairProgressScreenDto, RepairTransactionDto};

        let tx: RepairTransactionDto = serde_json::from_value(serde_json::json!({
            "id": "tx-42",
            "plan_id": "plan-1",
            "playbook_id": "audio.restart_pipewire_user_service",
            "risk": {
                "label": "Low",
                "icon": "info",
                "requires_separate_step": false,
                "requires_typed_confirmation": false
            },
            "state": "executing",
            "outcome_label": "Running",
            "created_at": 1_000,
            "updated_at": 1_500,
            "steps": [],
            "audit_correlation_id": "corr-42",
            "rollback_status": "Backup ready"
        }))
        .expect("sample RepairTransactionDto JSON should deserialize");
        let existing = RepairProgressScreenDto {
            active_transaction: Some(tx.clone()),
            banner_status: "loading".to_owned(),
            progress: ProgressState::Indeterminate {
                label: "Preparing repair transaction…".to_owned(),
            },
            can_cancel: true,
            backend_status: "Preparing repair transaction…".to_owned(),
        };

        let updated = terminal_repair_progress_dto(
            Some(&existing),
            "failure",
            "Failed to dispatch repair execution to background worker.",
        );
        assert_eq!(updated.active_transaction, Some(tx));
        assert_eq!(updated.banner_status, "failure");
        assert!(!updated.can_cancel);
        assert_eq!(
            updated.backend_status,
            "Failed to dispatch repair execution to background worker."
        );
        assert_eq!(
            updated.progress,
            ProgressState::Indeterminate {
                label: "Failed to dispatch repair execution to background worker.".to_owned(),
            }
        );

        let without_existing =
            terminal_repair_progress_dto(None, "cancelled", "Cancelled by user.");
        assert!(without_existing.active_transaction.is_none());
        assert_eq!(without_existing.banner_status, "cancelled");
        assert!(!without_existing.can_cancel);
        assert_eq!(without_existing.backend_status, "Cancelled by user.");
    }

    #[test]
    fn request_counters_repair_review_lane_drops_stale_ids() {
        let counters = RequestCounters::default();
        let snap = counters.begin_snapshot();
        let finding = counters.begin_finding();
        let search = counters.begin_search();
        let report = counters.begin_report();

        let rr1 = counters.begin_repair_review();
        let rr2 = counters.begin_repair_review();
        assert!(!counters.is_latest_repair_review(rr1));
        assert!(counters.is_latest_repair_review(rr2));

        // Other lanes remain untouched
        assert!(counters.is_latest_snapshot(snap));
        assert!(counters.is_latest_finding(finding));
        assert!(counters.is_latest_search(search));
        assert!(counters.is_latest_report(report));

        // Invalidating repair_review drops rr2 without affecting other lanes
        counters.invalidate_repair_review();
        assert!(!counters.is_latest_repair_review(rr2));
        assert!(counters.is_latest_snapshot(snap));
        assert!(counters.is_latest_finding(finding));
        assert!(counters.is_latest_search(search));
        assert!(counters.is_latest_report(report));
    }

    #[tokio::test]
    async fn shell_from_snapshot_reports_live_qt_runtime_status() {
        let root = TempRoot::new();
        root.write("etc/os-release", "ID=ubuntu\nNAME=\"Ubuntu\"\n");
        root.write("proc/sys/kernel/osrelease", "6.8.0\n");

        let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
        let snapshot = service.load_snapshot().await.unwrap();
        assert!(
            !snapshot
                .settings
                .ui_runtime_status
                .contains("headers absent")
        );
        assert!(snapshot.settings.ui_runtime_status.contains("Headless"));

        let shell = shell_from_snapshot(&snapshot);
        assert_eq!(shell.settings.ui_runtime_status, QT_RUNTIME_STATUS);
    }

    #[tokio::test]
    #[allow(clippy::too_many_lines)]
    async fn resolve_repair_completion_prevents_stale_banner_and_handles_all_outcomes() {
        use ld_app_service::{ProgressState, RepairProgressScreenDto, RepairTransactionDto};

        let root = TempRoot::new();
        root.write("etc/os-release", "ID=ubuntu\nNAME=\"Ubuntu\"\n");
        root.write("proc/sys/kernel/osrelease", "6.8.0\n");

        let service = AppService::open_in_memory(root.0.clone(), "x86_64").unwrap();
        let base_snapshot = service.load_snapshot().await.unwrap();
        let base_shell = shell_from_snapshot(&base_snapshot);

        let mk_tx = |state: &str, outcome_label: &str| -> RepairTransactionDto {
            serde_json::from_value(serde_json::json!({
                "id": "tx-prev",
                "plan_id": "plan-prev",
                "playbook_id": "audio.restart_pipewire_user_service",
                "risk": {
                    "label": "Low",
                    "icon": "shield-check",
                    "requires_separate_step": true,
                    "requires_typed_confirmation": false
                },
                "state": state,
                "outcome_label": outcome_label,
                "created_at": 1_000,
                "updated_at": 1_500,
                "steps": [],
                "audit_correlation_id": "corr-prev",
                "rollback_status": "No backup recorded"
            }))
            .expect("sample RepairTransactionDto")
        };

        let mk_err = |msg: &str| -> SafeUiError {
            serde_json::from_value(serde_json::json!({
                "code": "PLAYBOOK_INVALID",
                "message": msg,
                "retryable": false,
                "user_action": null,
                "correlation_id": "corr-err"
            }))
            .expect("sample SafeUiError")
        };

        let mk_shell_with = |banner: &str, tx: RepairTransactionDto| {
            let mut shell = base_shell.clone();
            shell.repair_progress = RepairProgressScreenDto {
                active_transaction: Some(tx),
                banner_status: banner.to_owned(),
                progress: ProgressState::Indeterminate {
                    label: banner.to_owned(),
                },
                can_cancel: false,
                backend_status: banner.to_owned(),
            };
            let json = serde_json::to_string(&shell).unwrap();
            (shell, json)
        };

        // 1. Pre-transaction Failure must NOT show previous repair's green success banner.
        let prev_success = mk_shell_with("success", mk_tx("succeeded", "Repaired and verified"));
        let update = resolve_repair_completion(
            Some(&base_shell),
            AsyncActionState::Failure {
                error: mk_err("Signature invalid"),
            },
            Ok(prev_success.clone()),
            false,
        );
        let (shell, json) = update.shell_update.expect("shell update expected");
        assert_eq!(shell.repair_progress.banner_status, "failure");
        assert!(!shell.repair_progress.can_cancel);
        assert!(shell.repair_progress.active_transaction.is_none());
        assert!(
            update
                .error_message
                .as_deref()
                .is_some_and(|m| m.contains("Signature invalid"))
        );
        assert_eq!(update.approval_message, update.error_message);
        let parsed: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed["repair_progress"]["banner_status"], "failure");

        // 2. Pre-transaction Cancelled must NOT show previous repair's success banner.
        let update = resolve_repair_completion(
            Some(&base_shell),
            AsyncActionState::Cancelled {
                message: "Cancelled before start".to_owned(),
            },
            Ok(prev_success),
            false,
        );
        let (shell, _) = update.shell_update.expect("shell update expected");
        assert_eq!(shell.repair_progress.banner_status, "cancelled");
        assert!(!shell.repair_progress.can_cancel);
        assert!(shell.repair_progress.active_transaction.is_none());
        assert!(update.error_message.is_none());
        assert_eq!(update.status_message, "Cancelled before start");

        // 3. Mid-flight Failure with non-terminal DB row turns loading into failure, keeping tx.
        let stuck_loading = mk_shell_with("loading", mk_tx("executing", "Executing"));
        let update = resolve_repair_completion(
            Some(&stuck_loading.0),
            AsyncActionState::Failure {
                error: mk_err("Agent restarted"),
            },
            Ok(stuck_loading.clone()),
            true,
        );
        let (shell, _) = update.shell_update.expect("shell update expected");
        assert_eq!(shell.repair_progress.banner_status, "failure");
        assert!(!shell.repair_progress.can_cancel);
        assert!(shell.repair_progress.active_transaction.is_some());

        // 4. Failure with snapshot reload error keeps cached tx and combines error text.
        let update = resolve_repair_completion(
            Some(&stuck_loading.0),
            AsyncActionState::Failure {
                error: mk_err("Execution failed"),
            },
            Err("DB locked".to_owned()),
            true,
        );
        let (shell, _) = update.shell_update.expect("shell update expected");
        assert_eq!(shell.repair_progress.banner_status, "failure");
        assert!(shell.repair_progress.active_transaction.is_some());
        assert!(update.status_message.contains("DB locked"));

        // 5. Success with reloaded snapshot keeps snapshot and clears error/approval messages.
        let tx_ok = mk_tx("succeeded", "Repaired and verified");
        let fresh_ok = mk_shell_with("success", tx_ok.clone());
        let update = resolve_repair_completion(
            Some(&stuck_loading.0),
            AsyncActionState::Success {
                data: tx_ok.clone(),
            },
            Ok(fresh_ok),
            true,
        );
        let (shell, _) = update.shell_update.expect("shell update expected");
        assert_eq!(shell.repair_progress.banner_status, "success");
        assert!(update.error_message.is_none());
        assert!(update.approval_message.is_none());
        assert_eq!(update.status_message, "Repaired and verified");

        // 6. Success with snapshot reload failure reports error and terminal banner.
        let update = resolve_repair_completion(
            Some(&stuck_loading.0),
            AsyncActionState::Success { data: tx_ok },
            Err("Snapshot unavailable".to_owned()),
            true,
        );
        let (shell, _) = update.shell_update.expect("shell update expected");
        assert_eq!(shell.repair_progress.banner_status, "success");
        assert!(!shell.repair_progress.can_cancel);
        assert_eq!(
            update.error_message.as_deref(),
            Some("Snapshot unavailable")
        );
    }

    #[test]
    fn sanitize_report_filename_and_atomic_write_are_safe() {
        assert_eq!(
            sanitize_report_filename("1de6527f-90d7-49bf-95cf-6ab445f49d09").unwrap(),
            "linux-doctor-report-1de6527f-90d7-49bf-95cf-6ab445f49d09.json"
        );
        for bad in ["", "   ", "../evil", "a/b", "id with spaces", "id;rm"] {
            assert!(
                sanitize_report_filename(bad).is_err(),
                "expected invalid scan_id '{bad}' to be rejected"
            );
        }

        let dir = TempRoot::new();
        let reports_dir = dir.0.join("reports");
        let saved = write_report_file_atomic(
            &reports_dir,
            "linux-doctor-report-test-1.json",
            "{\"ok\":true}",
        )
        .expect("atomic report write should succeed");
        assert_eq!(fs::read_to_string(&saved).unwrap(), "{\"ok\":true}");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let dir_mode = fs::metadata(&reports_dir).unwrap().permissions().mode() & 0o777;
            assert_eq!(dir_mode, 0o700);
            let mode = fs::metadata(&saved).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);

            // Pre-existing directory permissions must not be overwritten.
            let shared_dir = dir.0.join("shared");
            fs::create_dir_all(&shared_dir).unwrap();
            fs::set_permissions(&shared_dir, fs::Permissions::from_mode(0o755)).unwrap();
            let shared_saved = write_report_file_atomic(
                &shared_dir,
                "linux-doctor-report-test-2.json",
                "{\"ok\":true}",
            )
            .expect("atomic write into pre-existing dir should succeed");
            assert_eq!(
                fs::metadata(&shared_dir).unwrap().permissions().mode() & 0o777,
                0o755
            );
            assert_eq!(
                fs::metadata(&shared_saved).unwrap().permissions().mode() & 0o777,
                0o600
            );
        }
    }
}
