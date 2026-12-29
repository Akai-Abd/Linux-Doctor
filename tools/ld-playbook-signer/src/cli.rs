//! Command-line argument parsing and output formatting for `ld-playbook-signer`.

use crate::{keygen, revoke_key, sign_playbooks, verify_catalog};
use ld_domain::UnixMillis;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

const DEFAULT_EXPIRES_IN_DAYS: u64 = 365;
const MIN_EXPIRES_IN_DAYS: u64 = 1;
const MAX_EXPIRES_IN_DAYS: u64 = 1825;
const MILLIS_PER_DAY: i64 = 86_400_000;

const USAGE: &str = "\
Usage:
  ld-playbook-signer keygen --key-id <id> --private-key-out <path> --trusted-keys <path> [--expires-in-days <1..=1825> | --expires-at <unix_ms>]
  ld-playbook-signer sign --key-id <id> --private-key <path> --trusted-keys <path> --playbook <path>... [--signed-at <unix_ms>]
  ld-playbook-signer revoke --key-id <id> --trusted-keys <path>
  ld-playbook-signer verify --catalog <dir> --trusted-keys <path> [--require-signed] [--now <unix_ms>]
";

enum Command {
    Help,
    Keygen {
        key_id: String,
        private_key_out: PathBuf,
        trusted_keys: PathBuf,
        expires_at: UnixMillis,
    },
    Sign {
        key_id: String,
        private_key: PathBuf,
        trusted_keys: PathBuf,
        playbooks: Vec<PathBuf>,
        signed_at: UnixMillis,
    },
    Revoke {
        key_id: String,
        trusted_keys: PathBuf,
    },
    Verify {
        catalog: PathBuf,
        trusted_keys: PathBuf,
        require_signed: bool,
        now: UnixMillis,
    },
}

/// Runs the `ld-playbook-signer` CLI with the given arguments (excluding `argv[0]`).
///
/// Writes concise non-secret summaries to `out` and warnings/errors to `err`.
pub fn run(
    args: impl IntoIterator<Item = String>,
    out: &mut impl Write,
    err: &mut impl Write,
) -> ExitCode {
    let command = match parse_args(args) {
        Ok(cmd) => cmd,
        Err(message) => {
            let _ = writeln!(err, "error: {message}");
            return ExitCode::FAILURE;
        }
    };

    let result = match command {
        Command::Help => {
            let _ = write!(out, "{USAGE}");
            return ExitCode::SUCCESS;
        }
        Command::Keygen {
            key_id,
            private_key_out,
            trusted_keys,
            expires_at,
        } => run_keygen(
            &key_id,
            &private_key_out,
            &trusted_keys,
            expires_at,
            out,
            err,
        ),
        Command::Sign {
            key_id,
            private_key,
            trusted_keys,
            playbooks,
            signed_at,
        } => run_sign(
            &key_id,
            &private_key,
            &trusted_keys,
            &playbooks,
            signed_at,
            out,
        ),
        Command::Revoke {
            key_id,
            trusted_keys,
        } => run_revoke(&key_id, &trusted_keys, out),
        Command::Verify {
            catalog,
            trusted_keys,
            require_signed,
            now,
        } => run_verify(&catalog, &trusted_keys, require_signed, now, out),
    };

    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(err, "error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn run_keygen(
    key_id: &str,
    private_key_out: &std::path::Path,
    trusted_keys: &std::path::Path,
    expires_at: UnixMillis,
    out: &mut impl Write,
    err: &mut impl Write,
) -> Result<(), String> {
    let result = keygen(key_id, private_key_out, trusted_keys, expires_at)?;
    if result.inside_git_warning {
        let _ = writeln!(
            err,
            "warning: private key path '{}' appears to be inside a git working tree; move it offline outside the repository.",
            result.private_key_path.display()
        );
    }
    let _ = writeln!(out, "key_id: {}", result.key_id);
    let _ = writeln!(out, "public_key_hex: {}", result.public_key_hex);
    let _ = writeln!(out, "expires_at: {}", result.expires_at.0);
    let _ = writeln!(
        out,
        "private_key_path: {}",
        result.private_key_path.display()
    );
    let _ = writeln!(
        out,
        "trusted_keys_path: {}",
        result.trusted_keys_path.display()
    );
    Ok(())
}

fn run_sign(
    key_id: &str,
    private_key: &std::path::Path,
    trusted_keys: &std::path::Path,
    playbooks: &[PathBuf],
    signed_at: UnixMillis,
    out: &mut impl Write,
) -> Result<(), String> {
    let signed = sign_playbooks(key_id, private_key, trusted_keys, playbooks, signed_at)?;
    let _ = writeln!(
        out,
        "Signed {} playbook(s) with key '{key_id}':",
        signed.len()
    );
    for path in signed {
        let _ = writeln!(out, "  {}", path.display());
    }
    Ok(())
}

fn run_revoke(
    key_id: &str,
    trusted_keys: &std::path::Path,
    out: &mut impl Write,
) -> Result<(), String> {
    let newly_revoked = revoke_key(key_id, trusted_keys)?;
    if newly_revoked {
        let _ = writeln!(out, "Revoked key '{key_id}' in {}.", trusted_keys.display());
    } else {
        let _ = writeln!(
            out,
            "Key '{key_id}' was already revoked in {}.",
            trusted_keys.display()
        );
    }
    Ok(())
}

fn run_verify(
    catalog: &std::path::Path,
    trusted_keys: &std::path::Path,
    require_signed: bool,
    now: UnixMillis,
    out: &mut impl Write,
) -> Result<(), String> {
    let summary = verify_catalog(catalog, trusted_keys, require_signed, now)?;
    let _ = writeln!(
        out,
        "Verified {} signed playbook(s); {} unsigned playbook(s).",
        summary.verified_signed,
        summary.unsigned_ids.len()
    );
    if !summary.unsigned_ids.is_empty() {
        let _ = writeln!(out, "Unsigned: {}", summary.unsigned_ids.join(", "));
    }
    Ok(())
}

fn parse_args(iter: impl IntoIterator<Item = String>) -> Result<Command, String> {
    let mut args = iter.into_iter();
    let Some(subcommand) = args.next() else {
        return Err(format!("Missing subcommand.\n{USAGE}"));
    };

    match subcommand.as_str() {
        "-h" | "--help" => Ok(Command::Help),
        "keygen" => parse_keygen(&mut args),
        "sign" => parse_sign(&mut args),
        "revoke" => parse_revoke(&mut args),
        "verify" => parse_verify(&mut args),
        other => Err(format!("Unknown subcommand '{other}'.\n{USAGE}")),
    }
}

fn parse_keygen(args: &mut impl Iterator<Item = String>) -> Result<Command, String> {
    let mut key_id: Option<String> = None;
    let mut private_key_out: Option<PathBuf> = None;
    let mut trusted_keys: Option<PathBuf> = None;
    let mut expires_in_days: Option<u64> = None;
    let mut expires_at: Option<UnixMillis> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--key-id" => set_once(&mut key_id, next_value(args, "--key-id")?, "--key-id")?,
            "--private-key-out" => set_once(
                &mut private_key_out,
                PathBuf::from(next_value(args, "--private-key-out")?),
                "--private-key-out",
            )?,
            "--trusted-keys" => set_once(
                &mut trusted_keys,
                PathBuf::from(next_value(args, "--trusted-keys")?),
                "--trusted-keys",
            )?,
            "--expires-in-days" => {
                let raw = next_value(args, "--expires-in-days")?;
                let days = raw.parse::<u64>().map_err(|_| {
                    "Invalid --expires-in-days value (expected integer 1..=1825).".to_owned()
                })?;
                if !(MIN_EXPIRES_IN_DAYS..=MAX_EXPIRES_IN_DAYS).contains(&days) {
                    return Err("--expires-in-days must be within 1..=1825.".to_owned());
                }
                set_once(&mut expires_in_days, days, "--expires-in-days")?;
            }
            "--expires-at" => {
                let raw = next_value(args, "--expires-at")?;
                set_once(
                    &mut expires_at,
                    parse_unix_ms(&raw, "--expires-at")?,
                    "--expires-at",
                )?;
            }
            other => return Err(format!("Unknown argument '{other}' for keygen.")),
        }
    }

    if expires_in_days.is_some() && expires_at.is_some() {
        return Err("--expires-in-days and --expires-at are mutually exclusive.".to_owned());
    }

    let resolved_expiry = if let Some(ts) = expires_at {
        ts
    } else {
        let days = expires_in_days.unwrap_or(DEFAULT_EXPIRES_IN_DAYS);
        let now = current_unix_millis()?;
        let delta = i64::try_from(days)
            .ok()
            .and_then(|d| d.checked_mul(MILLIS_PER_DAY))
            .ok_or_else(|| "Expiry duration overflowed.".to_owned())?;
        UnixMillis(
            now.0
                .checked_add(delta)
                .ok_or_else(|| "Computed expiry timestamp overflowed.".to_owned())?,
        )
    };

    Ok(Command::Keygen {
        key_id: require_arg(key_id, "--key-id")?,
        private_key_out: require_arg(private_key_out, "--private-key-out")?,
        trusted_keys: require_arg(trusted_keys, "--trusted-keys")?,
        expires_at: resolved_expiry,
    })
}

fn parse_sign(args: &mut impl Iterator<Item = String>) -> Result<Command, String> {
    let mut key_id: Option<String> = None;
    let mut private_key: Option<PathBuf> = None;
    let mut trusted_keys: Option<PathBuf> = None;
    let mut playbooks: Vec<PathBuf> = Vec::new();
    let mut signed_at: Option<UnixMillis> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--key-id" => set_once(&mut key_id, next_value(args, "--key-id")?, "--key-id")?,
            "--private-key" => set_once(
                &mut private_key,
                PathBuf::from(next_value(args, "--private-key")?),
                "--private-key",
            )?,
            "--trusted-keys" => set_once(
                &mut trusted_keys,
                PathBuf::from(next_value(args, "--trusted-keys")?),
                "--trusted-keys",
            )?,
            "--playbook" => playbooks.push(PathBuf::from(next_value(args, "--playbook")?)),
            "--signed-at" => {
                let raw = next_value(args, "--signed-at")?;
                set_once(
                    &mut signed_at,
                    parse_unix_ms(&raw, "--signed-at")?,
                    "--signed-at",
                )?;
            }
            other => return Err(format!("Unknown argument '{other}' for sign.")),
        }
    }

    if playbooks.is_empty() {
        return Err("At least one --playbook <path> is required for sign.".to_owned());
    }

    let resolved_signed_at = match signed_at {
        Some(ts) => ts,
        None => current_unix_millis()?,
    };

    Ok(Command::Sign {
        key_id: require_arg(key_id, "--key-id")?,
        private_key: require_arg(private_key, "--private-key")?,
        trusted_keys: require_arg(trusted_keys, "--trusted-keys")?,
        playbooks,
        signed_at: resolved_signed_at,
    })
}

fn parse_revoke(args: &mut impl Iterator<Item = String>) -> Result<Command, String> {
    let mut key_id: Option<String> = None;
    let mut trusted_keys: Option<PathBuf> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--key-id" => set_once(&mut key_id, next_value(args, "--key-id")?, "--key-id")?,
            "--trusted-keys" => set_once(
                &mut trusted_keys,
                PathBuf::from(next_value(args, "--trusted-keys")?),
                "--trusted-keys",
            )?,
            other => return Err(format!("Unknown argument '{other}' for revoke.")),
        }
    }

    Ok(Command::Revoke {
        key_id: require_arg(key_id, "--key-id")?,
        trusted_keys: require_arg(trusted_keys, "--trusted-keys")?,
    })
}

fn parse_verify(args: &mut impl Iterator<Item = String>) -> Result<Command, String> {
    let mut catalog: Option<PathBuf> = None;
    let mut trusted_keys: Option<PathBuf> = None;
    let mut require_signed = false;
    let mut now: Option<UnixMillis> = None;

    while let Some(arg) = args.next() {
        match arg.as_str() {
            "-h" | "--help" => return Ok(Command::Help),
            "--catalog" => set_once(
                &mut catalog,
                PathBuf::from(next_value(args, "--catalog")?),
                "--catalog",
            )?,
            "--trusted-keys" => set_once(
                &mut trusted_keys,
                PathBuf::from(next_value(args, "--trusted-keys")?),
                "--trusted-keys",
            )?,
            "--require-signed" => require_signed = true,
            "--now" => {
                let raw = next_value(args, "--now")?;
                set_once(&mut now, parse_unix_ms(&raw, "--now")?, "--now")?;
            }
            other => return Err(format!("Unknown argument '{other}' for verify.")),
        }
    }

    let resolved_now = match now {
        Some(ts) => ts,
        None => current_unix_millis()?,
    };

    Ok(Command::Verify {
        catalog: require_arg(catalog, "--catalog")?,
        trusted_keys: require_arg(trusted_keys, "--trusted-keys")?,
        require_signed,
        now: resolved_now,
    })
}

fn next_value(args: &mut impl Iterator<Item = String>, flag: &str) -> Result<String, String> {
    args.next()
        .ok_or_else(|| format!("Missing value after {flag}."))
}

fn set_once<T>(slot: &mut Option<T>, value: T, flag: &str) -> Result<(), String> {
    if slot.is_some() {
        return Err(format!("Flag {flag} may only be specified once."));
    }
    *slot = Some(value);
    Ok(())
}

fn require_arg<T>(slot: Option<T>, flag: &str) -> Result<T, String> {
    slot.ok_or_else(|| format!("Missing required flag {flag}."))
}

fn parse_unix_ms(raw: &str, flag: &str) -> Result<UnixMillis, String> {
    raw.parse::<i64>()
        .map(UnixMillis)
        .map_err(|_| format!("Invalid {flag} value (expected UTC Unix timestamp in milliseconds)."))
}

fn current_unix_millis() -> Result<UnixMillis, String> {
    let duration = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| "System clock is before the Unix epoch.".to_owned())?;
    let millis = i64::try_from(duration.as_millis())
        .map_err(|_| "System clock timestamp overflowed.".to_owned())?;
    Ok(UnixMillis(millis))
}
