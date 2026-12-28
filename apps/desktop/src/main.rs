//! Unprivileged Linux Doctor desktop vertical-slice binary (no Qt dev headers required).
//!
//! Native Qt 6/QML linking, `cxx-qt` bridge pinning, and live Wayland/X11/high-DPI/AT-SPI
//! rendering require `qt6-base-dev` and `qt6-declarative-dev` (`ADR-006`).

use ld_app_service::{
    AppService, AsyncActionState, RepairPathsConfig, ScanProfile, TrustStoreConfig,
    default_db_path, is_running_as_root, validate_trust_override_files,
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
        trusted_keys: Option<PathBuf>,
        revoked_keys: Option<PathBuf>,
        playbooks_dir: Option<PathBuf>,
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

fn next_flag_value<I>(args: &mut I, flag: &str, label: &str) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    args.next()
        .ok_or_else(|| format!("Missing {label} after {flag}."))
}

fn parse_args_from<I>(iter: I) -> Result<Command, String>
where
    I: IntoIterator<Item = String>,
{
    let mut args = iter.into_iter();
    let mut mode: Option<&'static str> = None;
    let mut db_path: Option<PathBuf> = None;
    let mut root: Option<PathBuf> = None;
    let mut trusted_keys: Option<PathBuf> = None;
    let mut revoked_keys: Option<PathBuf> = None;
    let mut playbooks_dir: Option<PathBuf> = None;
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
                search_query = Some(next_flag_value(&mut args, "--search", "query")?);
            }
            "--limit" => {
                let val = next_flag_value(&mut args, "--limit", "value")?;
                search_limit = val.parse::<usize>().map_err(|_| {
                    format!("Invalid --limit value '{val}' (expected a non-negative integer).")
                })?;
            }
            "--db" => db_path = Some(PathBuf::from(next_flag_value(&mut args, "--db", "path")?)),
            "--root" => root = Some(PathBuf::from(next_flag_value(&mut args, "--root", "path")?)),
            "--trusted-keys" => {
                trusted_keys = Some(PathBuf::from(next_flag_value(
                    &mut args,
                    "--trusted-keys",
                    "path",
                )?));
            }
            "--revoked-keys" => {
                revoked_keys = Some(PathBuf::from(next_flag_value(
                    &mut args,
                    "--revoked-keys",
                    "path",
                )?));
            }
            "--playbooks-dir" => {
                playbooks_dir = Some(PathBuf::from(next_flag_value(
                    &mut args,
                    "--playbooks-dir",
                    "path",
                )?));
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
            "--json" => {}
            other => return Err(format!("Unrecognized argument: {other}")),
        }
    }

    build_command(ParsedArgs {
        mode,
        db_path,
        root,
        trusted_keys,
        revoked_keys,
        playbooks_dir,
        profile,
        search_query,
        search_limit,
    })
}

struct ParsedArgs {
    mode: Option<&'static str>,
    db_path: Option<PathBuf>,
    root: Option<PathBuf>,
    trusted_keys: Option<PathBuf>,
    revoked_keys: Option<PathBuf>,
    playbooks_dir: Option<PathBuf>,
    profile: ScanProfile,
    search_query: Option<String>,
    search_limit: usize,
}

fn build_command(parsed: ParsedArgs) -> Result<Command, String> {
    match parsed.mode {
        Some("gui") => Ok(Command::Gui {
            db_path: parsed.db_path,
            root: parsed.root,
            trusted_keys: parsed.trusted_keys,
            revoked_keys: parsed.revoked_keys,
            playbooks_dir: parsed.playbooks_dir,
        }),
        Some("scan") => Ok(Command::ScanOnce {
            db_path: parsed.db_path,
            root: parsed.root,
            profile: parsed.profile,
        }),
        Some("dump") => Ok(Command::DumpSnapshot {
            db_path: parsed.db_path,
            root: parsed.root,
        }),
        Some("correlate") => Ok(Command::Correlate {
            db_path: parsed.db_path,
            root: parsed.root,
        }),
        Some("recommend") => Ok(Command::Recommend {
            db_path: parsed.db_path,
            root: parsed.root,
        }),
        Some("search") => Ok(Command::Search {
            query: parsed
                .search_query
                .ok_or_else(|| "Missing query after --search.".to_owned())?,
            limit: parsed.search_limit,
            db_path: parsed.db_path,
            root: parsed.root,
        }),
        _ => {
            #[cfg(feature = "qt")]
            {
                Ok(Command::Gui {
                    db_path: parsed.db_path,
                    root: parsed.root,
                    trusted_keys: parsed.trusted_keys,
                    revoked_keys: parsed.revoked_keys,
                    playbooks_dir: parsed.playbooks_dir,
                })
            }
            #[cfg(not(feature = "qt"))]
            {
                Ok(Command::Help)
            }
        }
    }
}

fn build_repair_paths_config(
    trusted_keys: Option<PathBuf>,
    revoked_keys: Option<PathBuf>,
    playbooks_dir: Option<PathBuf>,
) -> RepairPathsConfig {
    let mut config = RepairPathsConfig {
        trust: TrustStoreConfig::from_cli_overrides(trusted_keys, revoked_keys),
        ..RepairPathsConfig::default()
    };
    if let Some(dir) = playbooks_dir {
        config.playbooks_dir = dir;
    }
    config
}

fn format_trust_override_warnings(config: &TrustStoreConfig) -> Vec<String> {
    validate_trust_override_files(
        config.override_keys_path.as_deref(),
        config.override_revocations_path.as_deref(),
    )
    .into_iter()
    .map(|(flag, err)| {
        format!(
            "Warning: invalid {flag} override file: {} Playbook signature verification will fail closed.",
            err.message
        )
    })
    .collect()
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
        "  linux-doctor-desktop [--gui] [--db <path>] [--root <path>] [--trusted-keys <path>] [--revoked-keys <path>] [--playbooks-dir <path>]"
    );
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

    if let Command::Gui {
        db_path,
        root,
        trusted_keys,
        revoked_keys,
        playbooks_dir,
    } = cmd
    {
        let repair_paths = build_repair_paths_config(trusted_keys, revoked_keys, playbooks_dir);
        for warning in format_trust_override_warnings(&repair_paths.trust) {
            eprintln!("{warning}");
        }
        #[cfg(feature = "qt")]
        {
            return ld_desktop::qt_bridge::run_qt_gui(db_path, root, repair_paths);
        }
        #[cfg(not(feature = "qt"))]
        {
            let _ = (db_path, root, repair_paths);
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

    #[test]
    fn parse_gui_accepts_repair_path_overrides() {
        let cmd = parse_args_from(args(&[
            "--gui",
            "--trusted-keys",
            "/tmp/k.json",
            "--revoked-keys",
            "/tmp/r.json",
            "--playbooks-dir",
            "/tmp/pb",
        ]))
        .expect("valid --gui with repair path overrides");
        match cmd {
            Command::Gui {
                trusted_keys,
                revoked_keys,
                playbooks_dir,
                ..
            } => {
                let cfg = build_repair_paths_config(trusted_keys, revoked_keys, playbooks_dir);
                assert!(!cfg.trust.system_paths_enabled);
                assert_eq!(
                    cfg.trust.override_keys_path,
                    Some(PathBuf::from("/tmp/k.json"))
                );
                assert_eq!(
                    cfg.trust.override_revocations_path,
                    Some(PathBuf::from("/tmp/r.json"))
                );
                assert_eq!(cfg.playbooks_dir, PathBuf::from("/tmp/pb"));
            }
            _ => panic!("expected Command::Gui"),
        }
    }

    #[test]
    fn format_trust_override_warnings_handles_valid_missing_and_malformed_overrides() {
        use std::fs;
        use std::sync::atomic::{AtomicU64, Ordering};

        static COUNTER: AtomicU64 = AtomicU64::new(1);
        const VALID_KEY_HEX: &str =
            "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";

        let id = COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "linux-doctor-desktop-trust-warn-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp test dir");

        assert!(format_trust_override_warnings(&TrustStoreConfig::default()).is_empty());

        let valid_keys = dir.join("trusted-keys.json");
        fs::write(
            &valid_keys,
            format!(
                r#"[{{"key_id":"k1","algorithm":"ed25519","public_key_hex":"{VALID_KEY_HEX}","revoked":false,"expires_at":4102444800000}}]"#
            ),
        )
        .expect("write valid keys");
        let valid_rev = dir.join("revoked-keys.json");
        fs::write(&valid_rev, r#"{"revoked_key_ids":["k1"]}"#).expect("write valid revocations");
        let valid_cfg = TrustStoreConfig::from_cli_overrides(Some(valid_keys), Some(valid_rev));
        assert!(format_trust_override_warnings(&valid_cfg).is_empty());

        let missing = dir.join("missing.json");
        let malformed = dir.join("malformed.json");
        fs::write(&malformed, r#"{"private":"DO_NOT_LEAK_TOKEN""#).expect("write malformed json");

        let bad_cfg = TrustStoreConfig::from_cli_overrides(Some(missing), Some(malformed));
        let warnings = format_trust_override_warnings(&bad_cfg);
        assert_eq!(warnings.len(), 2);
        assert!(warnings[0].starts_with("Warning: invalid --trusted-keys override file:"));
        assert!(warnings[0].contains("fail closed"));
        assert!(warnings[1].starts_with("Warning: invalid --revoked-keys override file:"));
        assert!(warnings[1].contains("fail closed"));
        for warning in &warnings {
            assert!(!warning.contains("DO_NOT_LEAK_TOKEN"));
            assert!(!warning.contains(VALID_KEY_HEX));
            assert!(!warning.contains(&dir.display().to_string()));
        }

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn parse_gui_with_only_revoked_keys_keeps_system_paths_enabled() {
        let cmd = parse_args_from(args(&["--gui", "--revoked-keys", "/tmp/r.json"]))
            .expect("valid --gui with --revoked-keys");
        match cmd {
            Command::Gui {
                trusted_keys,
                revoked_keys,
                playbooks_dir,
                ..
            } => {
                let cfg = build_repair_paths_config(trusted_keys, revoked_keys, playbooks_dir);
                assert!(cfg.trust.system_paths_enabled);
                assert_eq!(cfg.trust.override_keys_path, None);
                assert_eq!(
                    cfg.trust.override_revocations_path,
                    Some(PathBuf::from("/tmp/r.json"))
                );
            }
            _ => panic!("expected Command::Gui"),
        }
    }
}
