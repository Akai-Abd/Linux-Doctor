//! Unprivileged Linux Doctor desktop vertical-slice binary (no Qt dev headers required).
//!
//! Native Qt 6/QML linking, `cxx-qt` bridge pinning, and live Wayland/X11/high-DPI/AT-SPI
//! rendering require `qt6-base-dev` and `qt6-declarative-dev` (`ADR-006`).

use ld_app_service::{
    AppService, AsyncActionState, ScanProfile, default_db_path, is_running_as_root,
};
use ld_desktop::view_models::DesktopShellViewModel;
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

enum Command {
    Help,
    ScanOnce {
        db_path: Option<PathBuf>,
        root: Option<PathBuf>,
        profile: ScanProfile,
    },
    DumpSnapshot {
        db_path: Option<PathBuf>,
        root: Option<PathBuf>,
    },
}

fn parse_args() -> Result<Command, String> {
    let mut args = env::args().skip(1);
    let mut mode: Option<&'static str> = None;
    let mut db_path: Option<PathBuf> = None;
    let mut root: Option<PathBuf> = None;
    let mut profile = ScanProfile::VerticalSlice;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--scan-once" => mode = Some("scan"),
            "--dump-snapshot" => mode = Some("dump"),
            "--db" => {
                let val = args
                    .next()
                    .ok_or_else(|| "Missing path after --db.".to_owned())?;
                db_path = Some(PathBuf::from(val));
            }
            "--root" => {
                let val = args
                    .next()
                    .ok_or_else(|| "Missing path after --root.".to_owned())?;
                root = Some(PathBuf::from(val));
            }
            "--scope" => {
                let val = args.next().ok_or_else(|| {
                    "Missing value after --scope (vertical-slice|all).".to_owned()
                })?;
                profile = match val.as_str() {
                    "vertical-slice" => ScanProfile::VerticalSlice,
                    "all" => ScanProfile::FullReadOnly,
                    other => {
                        return Err(format!(
                            "Unsupported --scope value '{other}' (expected 'vertical-slice' or 'all')."
                        ));
                    }
                };
            }
            "--json" => {
                // JSON is the default output format for headless vertical-slice mode.
            }
            other => return Err(format!("Unrecognized argument: {other}")),
        }
    }

    match mode {
        Some("scan") => Ok(Command::ScanOnce {
            db_path,
            root,
            profile,
        }),
        Some("dump") => Ok(Command::DumpSnapshot { db_path, root }),
        _ => Ok(Command::Help),
    }
}

fn open_service(db_path: Option<PathBuf>, root: Option<PathBuf>) -> Result<AppService, String> {
    let resolved_db = match db_path {
        Some(path) => path,
        None => default_db_path().map_err(|err| err.message)?,
    };
    match root {
        Some(custom_root) => AppService::open(&resolved_db, custom_root, env::consts::ARCH),
        None => AppService::open_host(&resolved_db),
    }
    .map_err(|err| err.message)
}

fn print_usage() {
    println!("linux-doctor-desktop — unprivileged Linux Doctor desktop vertical slice");
    println!();
    println!("Usage:");
    println!(
        "  linux-doctor-desktop --scan-once [--db <path>] [--root <path>] [--scope vertical-slice|all] [--json]"
    );
    println!("  linux-doctor-desktop --dump-snapshot [--db <path>] [--root <path>]");
    println!("  linux-doctor-desktop --help");
    println!();
    println!("Note: Declarative Qt 6/QML tree lives under apps/desktop/qml/, but native Qt 6/QML");
    println!(
        "linking and live rendering are not compiled on hosts lacking qt6-base-dev and qt6-declarative-dev."
    );
}

fn emit_json<T: serde::Serialize>(value: &T) -> ExitCode {
    if let Ok(json) = serde_json::to_string_pretty(value) {
        println!("{json}");
        ExitCode::SUCCESS
    } else {
        eprintln!("Failed to serialize desktop view-model snapshot.");
        ExitCode::FAILURE
    }
}

fn main() -> ExitCode {
    let cmd = match parse_args() {
        Ok(cmd) => cmd,
        Err(msg) => {
            eprintln!("{msg}");
            print_usage();
            return ExitCode::FAILURE;
        }
    };

    if matches!(cmd, Command::Help) {
        print_usage();
        return ExitCode::SUCCESS;
    }

    if is_running_as_root() {
        eprintln!(
            "Warning: linux-doctor-desktop must run unprivileged; privileged actions remain disabled."
        );
    }

    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("Failed to initialize async desktop runtime.");
        return ExitCode::FAILURE;
    };

    runtime.block_on(async move {
        match cmd {
            Command::Help => ExitCode::SUCCESS,
            Command::ScanOnce {
                db_path,
                root,
                profile,
            } => {
                let service = match open_service(db_path, root) {
                    Ok(svc) => svc,
                    Err(msg) => {
                        eprintln!("{msg}");
                        return ExitCode::FAILURE;
                    }
                };
                match service.run_profile_scan(profile, 30_000, None).await {
                    AsyncActionState::Success { .. } => match service.load_snapshot().await {
                        Ok(snapshot) => emit_json(&DesktopShellViewModel::from_snapshot(&snapshot)),
                        Err(err) => {
                            eprintln!("{}", err.message);
                            ExitCode::FAILURE
                        }
                    },
                    AsyncActionState::Failure { error } => {
                        eprintln!("{:?}: {}", error.code, error.message);
                        ExitCode::FAILURE
                    }
                    AsyncActionState::Cancelled { message } => {
                        eprintln!("{message}");
                        ExitCode::FAILURE
                    }
                    AsyncActionState::Idle | AsyncActionState::Loading { .. } => ExitCode::FAILURE,
                }
            }
            Command::DumpSnapshot { db_path, root } => {
                let service = match open_service(db_path, root) {
                    Ok(svc) => svc,
                    Err(msg) => {
                        eprintln!("{msg}");
                        return ExitCode::FAILURE;
                    }
                };
                match service.load_snapshot().await {
                    Ok(snapshot) => emit_json(&DesktopShellViewModel::from_snapshot(&snapshot)),
                    Err(err) => {
                        eprintln!("{}", err.message);
                        ExitCode::FAILURE
                    }
                }
            }
        }
    })
}
