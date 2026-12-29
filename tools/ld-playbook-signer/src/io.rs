//! Safe filesystem I/O and lowercase hex helpers for `ld-playbook-signer`.

use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

/// Maximum accepted size of a trust-store JSON file (64 KiB).
pub const MAX_TRUST_FILE_BYTES: u64 = 64 * 1024;

/// Maximum accepted size of a playbook YAML file (128 KiB).
pub const MAX_PLAYBOOK_FILE_BYTES: u64 = 128 * 1024;

/// Maximum accepted size of a hex-encoded 32-byte private key seed file (64 hex chars + CRLF).
const MAX_PRIVATE_KEY_FILE_BYTES: u64 = 66;

/// Linux `O_NOFOLLOW` flag (prevents following symlinks on open).
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
const O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(target_os = "linux", target_arch = "aarch64"))]
const O_NOFOLLOW: i32 = 0o100_000;
#[cfg(not(any(
    all(target_os = "linux", target_arch = "x86_64"),
    all(target_os = "linux", target_arch = "aarch64")
)))]
compile_error!("Unsupported target for O_NOFOLLOW constant");

/// Linux `O_NONBLOCK` flag (prevents blocking if path is a FIFO before `is_file` check).
/// Identical on Linux `x86_64` and `aarch64`.
const O_NONBLOCK: i32 = 0o4000;

static ATOMIC_TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Reads a regular UTF-8 file up to `max_bytes` without following symlinks or blocking on FIFOs.
///
/// # Errors
///
/// Returns a static error message if the path is missing, a symlink, not a regular file,
/// exceeds `max_bytes`, or is not valid UTF-8.
pub fn read_regular_nofollow(path: &Path, max_bytes: u64) -> Result<String, String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|_| "File could not be opened safely without following symlinks.".to_owned())?;

    let metadata = file
        .metadata()
        .map_err(|_| "Failed to inspect file metadata.".to_owned())?;
    if !metadata.is_file() {
        return Err("Path must be a regular file.".to_owned());
    }
    if metadata.len() > max_bytes {
        return Err("File exceeds maximum allowed size.".to_owned());
    }

    let mut contents = String::new();
    let bytes_read = file
        .take(max_bytes.saturating_add(1))
        .read_to_string(&mut contents)
        .map_err(|_| "File could not be read as valid UTF-8.".to_owned())?;
    if (bytes_read as u64) > max_bytes {
        return Err("File exceeds maximum allowed size.".to_owned());
    }

    Ok(contents)
}

/// Reads a 32-byte Ed25519 private key seed encoded as 64 lowercase hex characters.
///
/// Requires a regular non-symlink file with no group or world permission bits (`mode & 0o077 == 0`).
/// Strips at most one trailing `\n` or `\r\n`. Error messages never echo file contents.
///
/// # Errors
///
/// Returns a static error message if opening, metadata validation, permission checks, size checks,
/// UTF-8 decoding, or exact 64-character lowercase hex decoding fail.
pub fn read_private_key_hex(path: &Path) -> Result<[u8; 32], String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW | O_NONBLOCK)
        .open(path)
        .map_err(|_| {
            "Private key file could not be opened safely without following symlinks.".to_owned()
        })?;

    let metadata = file
        .metadata()
        .map_err(|_| "Failed to inspect private key file metadata.".to_owned())?;
    if !metadata.is_file() {
        return Err("Private key path must be a regular file.".to_owned());
    }
    if (metadata.mode() & 0o077) != 0 {
        return Err(
            "Private key file permissions are too permissive; expected no group or world access (0600)."
                .to_owned(),
        );
    }
    if metadata.len() > MAX_PRIVATE_KEY_FILE_BYTES {
        return Err(
            "Private key file must contain exactly 64 lowercase hex characters.".to_owned(),
        );
    }

    let mut contents = String::new();
    let bytes_read = file
        .take(MAX_PRIVATE_KEY_FILE_BYTES.saturating_add(1))
        .read_to_string(&mut contents)
        .map_err(|_| "Private key file could not be read as valid UTF-8.".to_owned())?;
    if (bytes_read as u64) > MAX_PRIVATE_KEY_FILE_BYTES {
        return Err(
            "Private key file must contain exactly 64 lowercase hex characters.".to_owned(),
        );
    }

    let trimmed = contents
        .strip_suffix("\r\n")
        .or_else(|| contents.strip_suffix('\n'))
        .unwrap_or(&contents);

    decode_hex_exact::<32>(trimmed).ok_or_else(|| {
        "Private key file must contain exactly 64 lowercase hex characters.".to_owned()
    })
}

/// Writes a 32-byte Ed25519 private key seed to a brand-new file with mode `0o600`.
///
/// Never overwrites existing files or symlinks (including dangling symlinks). Removes the newly
/// created file only if setting permissions, writing, or syncing fails.
///
/// # Errors
///
/// Returns a static error message if the target already exists, is a symlink, or writing fails.
pub fn write_private_key_new(path: &Path, seed: &[u8; 32]) -> Result<(), String> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|_| {
            "Refusing to create private key file (path may already exist or be a symlink)."
                .to_owned()
        })?;

    let mut payload = encode_hex_lower(seed);
    payload.push('\n');

    let write_result = (|| -> Result<(), String> {
        file.set_permissions(fs::Permissions::from_mode(0o600))
            .map_err(|_| "Failed to enforce 0600 permissions on private key file.".to_owned())?;
        file.write_all(payload.as_bytes())
            .map_err(|_| "Failed to write private key file.".to_owned())?;
        file.sync_all()
            .map_err(|_| "Failed to sync private key file to disk.".to_owned())?;
        Ok(())
    })();

    drop(file);
    if write_result.is_err() {
        let _ = fs::remove_file(path);
    }
    write_result
}

/// Atomically writes `bytes` to `path` with exact Unix `mode` via a sibling temporary file.
///
/// Creates `.tmp-<pid>-<counter>` alongside `path` using `create_new(true)` and `O_NOFOLLOW`,
/// enforces `mode` regardless of process `umask`, calls `sync_all`, and renames it into place.
/// Removes the temporary file if any step fails.
///
/// # Errors
///
/// Returns a static error message if creating, writing, chmodding, syncing, or renaming fails.
pub fn write_atomic(path: &Path, bytes: &[u8], mode: u32) -> Result<(), String> {
    let parent = match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    };
    let counter = ATOMIC_TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".tmp-{}-{counter}", std::process::id()));

    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .custom_flags(O_NOFOLLOW)
        .open(&tmp_path)
        .map_err(|_| "Failed to create temporary file for atomic write.".to_owned())?;

    let result = (|| -> Result<(), String> {
        file.set_permissions(fs::Permissions::from_mode(mode))
            .map_err(|_| "Failed to set permissions on temporary file.".to_owned())?;
        file.write_all(bytes)
            .map_err(|_| "Failed to write temporary file.".to_owned())?;
        file.sync_all()
            .map_err(|_| "Failed to sync temporary file to disk.".to_owned())?;
        drop(file);
        fs::rename(&tmp_path, path)
            .map_err(|_| "Failed to rename temporary file into place.".to_owned())?;
        Ok(())
    })();

    if result.is_err() {
        let _ = fs::remove_file(&tmp_path);
    }
    result
}

/// Returns `true` if `path` or any ancestor directory contains a `.git` entry.
///
/// Uses `symlink_metadata` directly without spawning subprocesses.
pub fn is_inside_git_worktree(path: &Path) -> bool {
    let resolved = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().map_or_else(|_| path.to_path_buf(), |cwd| cwd.join(path))
    };
    let normalized = normalize_lexical(&resolved);

    normalized
        .ancestors()
        .any(|ancestor| ancestor.join(".git").symlink_metadata().is_ok())
}

fn normalize_lexical(path: &Path) -> PathBuf {
    let mut normalized = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => match normalized.components().next_back() {
                Some(Component::Normal(_)) => {
                    normalized.pop();
                }
                Some(Component::RootDir | Component::Prefix(_)) => {}
                Some(Component::ParentDir | Component::CurDir) | None => {
                    normalized.push(component);
                }
            },
            other => normalized.push(other),
        }
    }
    normalized
}

/// Encodes `bytes` as lowercase hexadecimal characters.
pub fn encode_hex_lower(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Decodes exactly `N * 2` lowercase hexadecimal characters into `[u8; N]`.
pub fn decode_hex_exact<const N: usize>(hex: &str) -> Option<[u8; N]> {
    let bytes = hex.as_bytes();
    if bytes.len() != N * 2 {
        return None;
    }
    let mut out = [0_u8; N];
    for (dst, pair) in out.iter_mut().zip(bytes.chunks_exact(2)) {
        let hi = decode_hex_nibble_lower(pair[0])?;
        let lo = decode_hex_nibble_lower(pair[1])?;
        *dst = (hi << 4) | lo;
    }
    Some(out)
}

fn decode_hex_nibble_lower(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::{PermissionsExt, symlink};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(1);

    fn unique_temp_dir(prefix: &str) -> PathBuf {
        let id = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!(
            "ld-playbook-signer-io-{prefix}-{}-{id}",
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("create temp dir");
        dir
    }

    #[test]
    fn private_key_write_creates_0600_refuses_overwrite_and_symlinks() {
        let dir = unique_temp_dir("privkey");
        let seed: [u8; 32] = [0xab; 32];
        let key_path = dir.join("release.key");

        write_private_key_new(&key_path, &seed).expect("write new private key");
        let mode = fs::metadata(&key_path)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "private key mode must be 0o600");

        let raw = fs::read_to_string(&key_path).expect("read written key");
        assert_eq!(raw, format!("{}\n", encode_hex_lower(&seed)));

        let round_trip = read_private_key_hex(&key_path).expect("read back private key");
        assert_eq!(round_trip, seed);

        // Second write must refuse overwrite without altering contents.
        let other_seed: [u8; 32] = [0xcd; 32];
        let err = write_private_key_new(&key_path, &other_seed).expect_err("must not overwrite");
        assert!(!err.contains(&encode_hex_lower(&other_seed)));
        assert!(!err.contains(&encode_hex_lower(&seed)));
        assert_eq!(read_private_key_hex(&key_path).expect("unchanged"), seed);

        // Symlink to existing file must be refused.
        let existing_link = dir.join("link-existing.key");
        symlink(&key_path, &existing_link).expect("create symlink");
        let err = write_private_key_new(&existing_link, &other_seed)
            .expect_err("must refuse existing symlink");
        assert!(!err.contains(&encode_hex_lower(&other_seed)));
        assert_eq!(
            read_private_key_hex(&key_path).expect("target unchanged"),
            seed
        );

        // Dangling symlink must also be refused.
        let dangling_target = dir.join("does-not-exist.key");
        let dangling_link = dir.join("link-dangling.key");
        symlink(&dangling_target, &dangling_link).expect("create dangling symlink");
        let err = write_private_key_new(&dangling_link, &other_seed)
            .expect_err("must refuse dangling symlink");
        assert!(!err.contains(&encode_hex_lower(&other_seed)));
        assert!(
            !dangling_target.exists(),
            "dangling target must not be created"
        );

        // Loose permissions must fail read_private_key_hex.
        for bad_mode in [0o644_u32, 0o640_u32] {
            let loose = dir.join(format!("loose-{bad_mode:o}.key"));
            write_private_key_new(&loose, &seed).expect("write loose");
            fs::set_permissions(&loose, fs::Permissions::from_mode(bad_mode)).expect("chmod");
            let err = read_private_key_hex(&loose).expect_err("loose mode must fail");
            assert!(!err.contains(&encode_hex_lower(&seed)));
        }

        // Reading through a symlink must fail.
        let err = read_private_key_hex(&existing_link).expect_err("symlink read must fail");
        assert!(!err.contains(&encode_hex_lower(&seed)));

        // Uppercase hex or wrong length must fail without echoing file contents.
        let upper = dir.join("upper.key");
        let upper_contents = format!("{}\n", encode_hex_lower(&seed).to_ascii_uppercase());
        fs::write(&upper, &upper_contents).expect("write upper");
        fs::set_permissions(&upper, fs::Permissions::from_mode(0o600)).expect("chmod upper");
        let err = read_private_key_hex(&upper).expect_err("uppercase must fail");
        assert!(!err.contains(upper_contents.trim()));

        let short = dir.join("short.key");
        fs::write(&short, "deadbeef\n").expect("write short");
        fs::set_permissions(&short, fs::Permissions::from_mode(0o600)).expect("chmod short");
        let err = read_private_key_hex(&short).expect_err("short must fail");
        assert!(!err.contains("deadbeef"));

        // CRLF trailing newline is accepted.
        let crlf = dir.join("crlf.key");
        fs::write(&crlf, format!("{}\r\n", encode_hex_lower(&seed))).expect("write crlf");
        fs::set_permissions(&crlf, fs::Permissions::from_mode(0o600)).expect("chmod crlf");
        assert_eq!(read_private_key_hex(&crlf).expect("crlf ok"), seed);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn read_regular_nofollow_rejects_symlink_and_oversized() {
        let dir = unique_temp_dir("nofollow");
        let regular = dir.join("data.txt");
        fs::write(&regular, "hello").expect("write regular");
        assert_eq!(
            read_regular_nofollow(&regular, 5).expect("exact limit"),
            "hello"
        );

        let link = dir.join("link.txt");
        symlink(&regular, &link).expect("create symlink");
        assert!(
            read_regular_nofollow(&link, 100).is_err(),
            "symlink must fail"
        );

        let oversized = dir.join("big.txt");
        fs::write(&oversized, "123456").expect("write oversized");
        assert!(
            read_regular_nofollow(&oversized, 5).is_err(),
            "oversized file must fail"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn write_atomic_sets_mode_and_preserves_target_on_error() {
        let dir = unique_temp_dir("atomic");
        let target = dir.join("trust.json");
        write_atomic(&target, b"[]\n", 0o644).expect("initial atomic write");
        assert_eq!(fs::read_to_string(&target).expect("read"), "[]\n");
        let mode = fs::metadata(&target)
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o644, "atomic write mode must be 0o644");

        // Writing over a directory fails without replacing it and leaves no temp files.
        let target_dir = dir.join("subdir");
        fs::create_dir(&target_dir).expect("create subdir");
        let sentinel = target_dir.join("keep.txt");
        fs::write(&sentinel, "keep").expect("write sentinel");
        assert!(write_atomic(&target_dir, b"overwrite", 0o644).is_err());
        assert_eq!(
            fs::read_to_string(&sentinel).expect("sentinel kept"),
            "keep"
        );
        let leftovers: Vec<_> = fs::read_dir(&dir)
            .expect("read dir")
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp-"))
            .collect();
        assert!(
            leftovers.is_empty(),
            "temp file must be cleaned up on error"
        );

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn is_inside_git_worktree_detects_dot_git_ancestor() {
        let dir = unique_temp_dir("gitcheck");
        assert!(!is_inside_git_worktree(&dir.join("release.key")));

        fs::create_dir(dir.join(".git")).expect("create .git dir");
        assert!(is_inside_git_worktree(&dir.join("release.key")));

        let nested = dir.join("a/b/c");
        fs::create_dir_all(&nested).expect("create nested");
        assert!(is_inside_git_worktree(&nested.join("release.key")));
        assert!(is_inside_git_worktree(&dir.join("./release.key")));

        // Paths containing `..` that escape the `.git`-bearing directory must return false.
        assert!(!is_inside_git_worktree(&dir.join("../outside/release.key")));
        assert!(!is_inside_git_worktree(
            &nested.join("../../../../outside/release.key")
        ));
        assert!(!is_inside_git_worktree(
            &nested.join("../.././../../outside/release.key")
        ));

        // `.git` as a file (git worktree) must also be detected.
        let wt = unique_temp_dir("gitwt");
        fs::write(wt.join(".git"), "gitdir: /somewhere\n").expect("create .git file");
        assert!(is_inside_git_worktree(&wt.join("sub/release.key")));

        let _ = fs::remove_dir_all(&dir);
        let _ = fs::remove_dir_all(&wt);
    }

    #[test]
    fn hex_helpers_round_trip_and_reject_invalid() {
        let bytes = [0x00_u8, 0x0f, 0x10, 0xab, 0xff];
        let hex = encode_hex_lower(&bytes);
        assert_eq!(hex, "000f10abff");
        assert_eq!(decode_hex_exact::<5>(&hex), Some(bytes));
        assert_eq!(decode_hex_exact::<4>(&hex), None);
        assert_eq!(decode_hex_exact::<5>(&hex.to_ascii_uppercase()), None);
        assert_eq!(decode_hex_exact::<5>("000f10abfg"), None);
    }
}
