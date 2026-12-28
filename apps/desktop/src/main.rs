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
    Gui {
        db_path: Option<PathBuf>,
        root: Option<PathBuf>,
    },
    ScanOnce {
        db_path: Option<PathBuf>,
        root: Option<PathBuf>,
        profile: ScanProfile,
    },
    DumpSnapshot {
        db_path: Option<PathBuf>,
        root: Option<PathBuf>,
    },
    Correlate {
        db_path: Option<PathBuf>,
        root: Option<PathBuf>,
    },
    Recommend {
        db_path: Option<PathBuf>,
        root: Option<PathBuf>,
    },
    Search {
        query: String,
        limit: usize,
        db_path: Option<PathBuf>,
        root: Option<PathBuf>,
    },
}

const DEFAULT_SEARCH_LIMIT: usize = 10;

fn parse_args() -> Result<Command, String> {
    parse_args_from(env::args().skip(1))
}

fn parse_args_from<I>(iter: I) -> Result<Command, String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = iter.into_iter();
    let mut mode: Option<&'static str> = None;
    let mut db_path: Option<PathBuf> = None;
    let mut root: Option<PathBuf> = None;
    let mut profile = ScanProfile::VerticalSlice;
    let mut search_query: Option<String> = None;
    let mut search_limit = DEFAULT_SEARCH_LIMIT;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--gui" => mode = Some("gui"),
            "--scan-once" => mode = Some("scan"),
            "--dump-snapshot" => mode = Some("dump"),
            "--correlate" => mode = Some("correlate"),
            "--recommend" => mode = Some("recommend"),
            "--search" => {
                mode = Some("search");
                let val = args
                    .next()
                    .ok_or_else(|| "Missing query after --search.".to_owned())?;
                search_query = Some(val);
            }
            "--limit" => {
                let val = args
                    .next()
                    .ok_or_else(|| "Missing value after --limit.".to_owned())?;
                let parsed = val.parse::<usize>().map_err(|_| {
                    format!("Invalid --limit value '{val}' (expected a non-negative integer).")
                })?;
                search_limit = parsed;
            }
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
        Some("gui") => Ok(Command::Gui { db_path, root }),
        Some("scan") => Ok(Command::ScanOnce {
            db_path,
            root,
            profile,
        }),
        Some("dump") => Ok(Command::DumpSnapshot { db_path, root }),
        Some("correlate") => Ok(Command::Correlate { db_path, root }),
        Some("recommend") => Ok(Command::Recommend { db_path, root }),
        Some("search") => Ok(Command::Search {
            query: search_query.ok_or_else(|| "Missing query after --search.".to_owned())?,
            limit: search_limit,
            db_path,
            root,
        }),
        _ => {
            #[cfg(feature = "qt")]
            {
                Ok(Command::Gui { db_path, root })
            }
            #[cfg(not(feature = "qt"))]
            {
                Ok(Command::Help)
            }
        }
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
    println!("  linux-doctor-desktop [--gui] [--db <path>] [--root <path>]");
    println!(
        "  linux-doctor-desktop --scan-once [--db <path>] [--root <path>] [--scope vertical-slice|all] [--json]"
    );
    println!("  linux-doctor-desktop --dump-snapshot [--db <path>] [--root <path>]");
    println!("  linux-doctor-desktop --correlate [--db <path>] [--root <path>] [--json]");
    println!("  linux-doctor-desktop --recommend [--db <path>] [--root <path>] [--json]");
    println!(
        "  linux-doctor-desktop --search <query> [--limit <n>] [--db <path>] [--root <path>] [--json]"
    );
    println!("  linux-doctor-desktop --help");
    println!();
    println!("Note: Native Qt 6/QML GUI launch requires building ld-desktop with --features qt");
    println!("(qt6-base-dev and qt6-declarative-dev installed).");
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

    if let Command::Gui { db_path, root } = cmd {
        #[cfg(feature = "qt")]
        {
            return ld_desktop::qt_bridge::run_qt_gui(db_path, root);
        }
        #[cfg(not(feature = "qt"))]
        {
            let _ = (db_path, root);
            eprintln!(
                "GUI mode requires building ld-desktop with --features qt (with qt6-base-dev and qt6-declarative-dev)."
            );
            return ExitCode::FAILURE;
        }
    }

    let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    else {
        eprintln!("Failed to initialize async desktop runtime.");
        return ExitCode::FAILURE;
    };

    runtime.block_on(run_command(cmd))
}

fn open_or_print_err(db_path: Option<PathBuf>, root: Option<PathBuf>) -> Option<AppService> {
    match open_service(db_path, root) {
        Ok(svc) => Some(svc),
        Err(msg) => {
            eprintln!("{msg}");
            None
        }
    }
}

fn emit_service_result<T: serde::Serialize>(
    result: Result<T, ld_app_service::SafeUiError>,
) -> ExitCode {
    match result {
        Ok(value) => emit_json(&value),
        Err(err) => {
            eprintln!("{:?}: {}", err.code, err.message);
            ExitCode::FAILURE
        }
    }
}

async fn run_command(cmd: Command) -> ExitCode {
    match cmd {
        Command::Help | Command::Gui { .. } => ExitCode::SUCCESS,
        Command::ScanOnce {
            db_path,
            root,
            profile,
        } => {
            let Some(service) = open_or_print_err(db_path, root) else {
                return ExitCode::FAILURE;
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
            let Some(service) = open_or_print_err(db_path, root) else {
                return ExitCode::FAILURE;
            };
            match service.load_snapshot().await {
                Ok(snapshot) => emit_json(&DesktopShellViewModel::from_snapshot(&snapshot)),
                Err(err) => {
                    eprintln!("{}", err.message);
                    ExitCode::FAILURE
                }
            }
        }
        Command::Correlate { db_path, root } => {
            let Some(service) = open_or_print_err(db_path, root) else {
                return ExitCode::FAILURE;
            };
            emit_service_result(service.correlate_latest_scan().await)
        }
        Command::Recommend { db_path, root } => {
            let Some(service) = open_or_print_err(db_path, root) else {
                return ExitCode::FAILURE;
            };
            emit_service_result(service.recommend_for_latest_scan().await)
        }
        Command::Search {
            query,
            limit,
            db_path,
            root,
        } => {
            let Some(service) = open_or_print_err(db_path, root) else {
                return ExitCode::FAILURE;
            };
            emit_service_result(service.search_offline_knowledge(&query, limit).await)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn args(items: &[&str]) -> Vec<String> {
        items.iter().map(|s| (*s).to_owned()).collect()
    }

    #[test]
    fn parse_search_uses_default_limit_10() {
        let cmd = parse_args_from(args(&["--search", "fstab"])).expect("valid --search");
        match cmd {
            Command::Search {
                query,
                limit,
                db_path,
                root,
            } => {
                assert_eq!(query, "fstab");
                assert_eq!(limit, 10);
                assert_eq!(db_path, None);
                assert_eq!(root, None);
            }
            _ => panic!("expected Command::Search"),
        }
    }

    #[test]
    fn parse_search_accepts_limit_db_root_and_json() {
        let cmd = parse_args_from(args(&[
            "--search",
            "pipewire audio",
            "--limit",
            "5",
            "--db",
            "/tmp/test.db",
            "--root",
            "/tmp/fixture",
            "--json",
        ]))
        .expect("valid --search with flags");
        match cmd {
            Command::Search {
                query,
                limit,
                db_path,
                root,
            } => {
                assert_eq!(query, "pipewire audio");
                assert_eq!(limit, 5);
                assert_eq!(db_path, Some(PathBuf::from("/tmp/test.db")));
                assert_eq!(root, Some(PathBuf::from("/tmp/fixture")));
            }
            _ => panic!("expected Command::Search"),
        }
    }

    #[test]
    fn parse_search_rejects_missing_query_and_invalid_limit() {
        assert!(parse_args_from(args(&["--search"])).is_err());
        assert!(parse_args_from(args(&["--search", "fstab", "--limit"])).is_err());
        assert!(parse_args_from(args(&["--search", "fstab", "--limit", "abc"])).is_err());
        assert!(parse_args_from(args(&["--search", "fstab", "--limit", "-1"])).is_err());
    }

    #[test]
    fn parse_correlate_bare_defaults_to_none_paths() {
        let cmd = parse_args_from(args(&["--correlate"])).expect("valid --correlate");
        match cmd {
            Command::Correlate { db_path, root } => {
                assert_eq!(db_path, None);
                assert_eq!(root, None);
            }
            _ => panic!("expected Command::Correlate"),
        }
    }

    #[test]
    fn parse_correlate_accepts_db_root_and_json() {
        let cmd = parse_args_from(args(&[
            "--correlate",
            "--db",
            "/tmp/doctor.db",
            "--root",
            "/tmp/fixture",
            "--json",
        ]))
        .expect("valid --correlate with flags");
        match cmd {
            Command::Correlate { db_path, root } => {
                assert_eq!(db_path, Some(PathBuf::from("/tmp/doctor.db")));
                assert_eq!(root, Some(PathBuf::from("/tmp/fixture")));
            }
            _ => panic!("expected Command::Correlate"),
        }
    }

    #[test]
    fn parse_recommend_bare_defaults_to_none_paths() {
        let cmd = parse_args_from(args(&["--recommend"])).expect("valid --recommend");
        match cmd {
            Command::Recommend { db_path, root } => {
                assert_eq!(db_path, None);
                assert_eq!(root, None);
            }
            _ => panic!("expected Command::Recommend"),
        }
    }

    #[test]
    fn parse_recommend_accepts_db_root_and_json() {
        let cmd = parse_args_from(args(&[
            "--recommend",
            "--db",
            "/tmp/doctor.db",
            "--root",
            "/tmp/fixture",
            "--json",
        ]))
        .expect("valid --recommend with flags");
        match cmd {
            Command::Recommend { db_path, root } => {
                assert_eq!(db_path, Some(PathBuf::from("/tmp/doctor.db")));
                assert_eq!(root, Some(PathBuf::from("/tmp/fixture")));
            }
            _ => panic!("expected Command::Recommend"),
        }
    }
}
