//! Dirfd-safe, SHA-256 checksummed configuration backup store (TDD §8.7, §10 #6).

use ld_config::redact_text;
use ld_domain::{AppError, BackupId, ErrorCode, RepairTransactionId, UnixMillis};
use rustix::fd::OwnedFd;
use rustix::fs::{
    AtFlags, CWD, FileType, Gid, Mode, OFlags, Uid, fchmod, fchown, fstat, fstatvfs, fsync,
    mkdirat, openat, renameat, unlinkat,
};
use rustix::io::Errno;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fmt::Write as _;
use std::fs::File;
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};
use uuid::Uuid;

/// Maximum size for a single configuration backup (`16 MiB`).
pub const MAX_BACKUP_BYTES: usize = 16 * 1024 * 1024;

/// Maximum size for a single initramfs backup (`256 MiB`).
pub const MAX_INITRAMFS_BACKUP_BYTES: usize = 256 * 1024 * 1024;

/// Streaming I/O chunk size (`64 KiB`) to avoid buffering large images in memory.
const STREAM_CHUNK_BYTES: usize = 64 * 1024;

/// Verified metadata artifact for a stored backup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupArtifact {
    /// Opaque backup identifier.
    pub id: BackupId,
    /// Owning repair transaction identifier.
    pub transaction_id: RepairTransactionId,
    /// Bound logical resource identifier (e.g., `"resolved_conf"`).
    pub resource_id: String,
    /// Safe relative filename inside the backup store root.
    pub storage_rel_path: String,
    /// Lowercase SHA-256 hex digest of the backed-up bytes.
    pub checksum_sha256: String,
    /// Exact byte length of the backed-up content.
    pub size_bytes: u64,
    /// Backup creation timestamp (UTC Unix ms).
    pub created_at: UnixMillis,
    /// Timestamp when readability and checksum were verified (UTC Unix ms).
    pub verified_at: UnixMillis,
    /// Original owner user ID captured at backup creation time (`None` for legacy metadata).
    #[serde(default)]
    pub original_uid: Option<u32>,
    /// Original owner group ID captured at backup creation time (`None` for legacy metadata).
    #[serde(default)]
    pub original_gid: Option<u32>,
    /// Original permission mode bits (`st_mode & 0o7777`) captured at backup creation time.
    #[serde(default)]
    pub original_mode: Option<u32>,
}

/// Application-owned backup directory enforcing dirfd-safe `O_NOFOLLOW` traversal,
/// `0700` directory / `0600` file permissions, SHA-256 checksums, and atomic writes.
#[derive(Debug)]
pub struct BackupStore {
    root_path: PathBuf,
    root_fd: OwnedFd,
}

impl BackupStore {
    /// Opens or creates a backup store at `root`, rejecting symlink traversal at every segment.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` if `root` is relative, traverses a symlink, or has insecure mode bits.
    pub fn open_or_create(root: &Path) -> Result<Self, AppError> {
        let root_fd = open_abs_dir_nofollow(root, true, true)?;
        let stat = fstat(&root_fd).map_err(|_| backup_error("Failed to stat backup directory."))?;
        if (stat.st_mode & 0o077) != 0 {
            return Err(backup_error(
                "Backup store directory must not allow group or other access (expected 0700).",
            ));
        }
        Ok(Self {
            root_path: root.to_path_buf(),
            root_fd,
        })
    }

    /// Returns the absolute path of the store root.
    pub fn root_path(&self) -> &Path {
        &self.root_path
    }

    /// Reads bounded bytes from `source_root/source_rel_path` without following symlinks.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` on path traversal, symlink escape, non-regular file, or I/O error.
    pub fn read_safe_file(source_root: &Path, source_rel_path: &str) -> Result<Vec<u8>, AppError> {
        Self::read_safe_file_with_limit(source_root, source_rel_path, MAX_BACKUP_BYTES)
    }

    /// Reads up to `max_bytes` from `source_root/source_rel_path` without following symlinks.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` on path traversal, symlink escape, non-regular file, oversized input,
    /// or I/O error.
    pub fn read_safe_file_with_limit(
        source_root: &Path,
        source_rel_path: &str,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AppError> {
        let segments = validate_relative_path(source_rel_path)?;
        let source_fd = open_abs_dir_nofollow(source_root, false, false)?;
        read_regular_file_segments(&source_fd, &segments, max_bytes, false)
    }

    /// Creates, fsyncs, and immediately re-verifies a backup from `source_root/source_rel_path`.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` on path traversal, symlink escape, oversized input, or I/O failure.
    pub fn create_backup(
        &self,
        source_root: &Path,
        source_rel_path: &str,
        resource_id: &str,
        transaction_id: RepairTransactionId,
        now: UnixMillis,
    ) -> Result<BackupArtifact, AppError> {
        self.create_backup_with_limit(
            source_root,
            source_rel_path,
            resource_id,
            transaction_id,
            now,
            MAX_BACKUP_BYTES,
        )
    }

    /// Creates, fsyncs, and immediately re-verifies a backup bounded by `max_bytes`.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` on path traversal, symlink escape, oversized input, or I/O failure.
    pub fn create_backup_with_limit(
        &self,
        source_root: &Path,
        source_rel_path: &str,
        resource_id: &str,
        transaction_id: RepairTransactionId,
        now: UnixMillis,
        max_bytes: usize,
    ) -> Result<BackupArtifact, AppError> {
        validate_resource_id(resource_id)?;
        let segments = validate_relative_path(source_rel_path)?;
        let source_fd = open_abs_dir_nofollow(source_root, false, false)?;
        let (mut src_file, ownership, _) =
            open_regular_file_segments_with_stat(&source_fd, &segments, max_bytes, false)?;

        let id = BackupId::new();
        let storage_rel_path = format!("{id}.bak");
        let meta_rel_path = format!("{id}.meta.json");
        let bak_target = TempFileTarget {
            dir_fd: &self.root_fd,
            filename: &storage_rel_path,
            mode: 0o600,
            desired_owner: None,
        };
        let (checksum_sha256, size_bytes) =
            atomic_copy_file_nofollow(&bak_target, &mut src_file, max_bytes, None)?;

        let artifact = BackupArtifact {
            id,
            transaction_id,
            resource_id: resource_id.to_owned(),
            storage_rel_path: storage_rel_path.clone(),
            checksum_sha256,
            size_bytes,
            created_at: now,
            verified_at: now,
            original_uid: Some(ownership.0),
            original_gid: Some(ownership.1),
            original_mode: Some(ownership.2),
        };
        let meta_bytes = serde_json::to_vec(&artifact)
            .map_err(|_| backup_error("Failed to encode backup metadata."))?;

        if let Err(err) =
            atomic_write_file_nofollow(&self.root_fd, &meta_rel_path, &meta_bytes, 0o600, None)
        {
            let _ = unlinkat(&self.root_fd, storage_rel_path.as_str(), AtFlags::empty());
            return Err(err);
        }

        // Verify readability, mode bits, metadata binding, and SHA-256 via streaming read.
        self.verify_backup_streaming(&artifact, max_bytes)?;
        Ok(artifact)
    }

    /// Loads and validates a stored backup artifact descriptor by identifier.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` if metadata is missing, corrupted, insecure, or mismatched.
    pub fn find_backup(&self, backup_id: BackupId) -> Result<BackupArtifact, AppError> {
        let meta_name = format!("{backup_id}.meta.json");
        let meta_bytes = read_regular_file_segments(&self.root_fd, &[&meta_name], 65_536, true)?;
        let artifact: BackupArtifact = serde_json::from_slice(&meta_bytes)
            .map_err(|_| backup_error("Stored backup metadata is corrupted."))?;
        let expected_bak = format!("{backup_id}.bak");
        if artifact.id != backup_id || artifact.storage_rel_path != expected_bak {
            return Err(backup_error(
                "Stored backup metadata failed identifier binding check.",
            ));
        }
        validate_resource_id(&artifact.resource_id)?;
        if artifact.original_uid.is_some() != artifact.original_gid.is_some() {
            return Err(backup_error(
                "Stored backup metadata must specify both original_uid and original_gid or neither.",
            ));
        }
        if artifact.original_mode.is_some_and(|mode| mode > 0o7777) {
            return Err(backup_error(
                "Stored backup metadata has invalid original_mode bits.",
            ));
        }
        Ok(artifact)
    }

    /// Verifies restrictive mode bits, metadata binding, readability, byte length, and SHA-256.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` if any integrity or permission check fails.
    pub fn verify_backup(&self, artifact: &BackupArtifact) -> Result<Vec<u8>, AppError> {
        self.verify_backup_with_limit(artifact, MAX_BACKUP_BYTES)
    }

    /// Verifies restrictive mode bits, metadata binding, readability, byte length within
    /// `max_bytes`, and SHA-256.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` if any integrity, size limit, or permission check fails.
    pub fn verify_backup_with_limit(
        &self,
        artifact: &BackupArtifact,
        max_bytes: usize,
    ) -> Result<Vec<u8>, AppError> {
        let segments = self.verify_backup_metadata(artifact)?;
        let bytes = read_regular_file_segments(&self.root_fd, &segments, max_bytes, true)?;
        let actual_len = u64::try_from(bytes.len())
            .map_err(|_| backup_error("Backup size exceeds supported range."))?;
        if actual_len != artifact.size_bytes {
            return Err(backup_error("Backup file length does not match metadata."));
        }
        let actual_hash = sha256_hex(&bytes);
        if actual_hash != artifact.checksum_sha256 {
            return Err(backup_error("Backup SHA-256 checksum verification failed."));
        }
        Ok(bytes)
    }

    /// Verifies metadata binding, `0600` permissions, exact byte length within `max_bytes`,
    /// and SHA-256 digest using bounded `64 KiB` streaming reads.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` if any integrity, size limit, or permission check fails.
    pub fn verify_backup_streaming(
        &self,
        artifact: &BackupArtifact,
        max_bytes: usize,
    ) -> Result<(), AppError> {
        let segments = self.verify_backup_metadata(artifact)?;
        let (mut file, _, _) =
            open_regular_file_segments_with_stat(&self.root_fd, &segments, max_bytes, true)?;
        let (actual_hash, actual_len) =
            stream_file_with_hash(&mut file, &mut std::io::sink(), max_bytes)?;
        if actual_len != artifact.size_bytes {
            return Err(backup_error("Backup file length does not match metadata."));
        }
        if actual_hash != artifact.checksum_sha256 {
            return Err(backup_error("Backup SHA-256 checksum verification failed."));
        }
        Ok(())
    }

    fn verify_backup_metadata<'a>(
        &self,
        artifact: &'a BackupArtifact,
    ) -> Result<Vec<&'a str>, AppError> {
        let stored = self.find_backup(artifact.id)?;
        if stored.transaction_id != artifact.transaction_id
            || stored.resource_id != artifact.resource_id
            || stored.checksum_sha256 != artifact.checksum_sha256
            || stored.size_bytes != artifact.size_bytes
            || stored.original_uid != artifact.original_uid
            || stored.original_gid != artifact.original_gid
            || stored.original_mode != artifact.original_mode
        {
            return Err(backup_error(
                "Backup metadata does not match expected transaction/resource binding.",
            ));
        }
        let segments = validate_relative_path(&artifact.storage_rel_path)?;
        if segments.len() != 1 {
            return Err(backup_error(
                "Backup storage path must be a single filename.",
            ));
        }
        Ok(segments)
    }

    /// Verifies the most recent backup matching `transaction_id` and `resource_id`, if any.
    ///
    /// Returns `Ok(false)` when no matching backup artifact exists.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` if the store cannot be read or the matched artifact fails integrity checks.
    pub fn verify_latest_backup(
        &self,
        transaction_id: RepairTransactionId,
        resource_id: &str,
    ) -> Result<bool, AppError> {
        validate_resource_id(resource_id)?;
        let entries = std::fs::read_dir(&self.root_path)
            .map_err(|_| backup_error("Failed to list backup store directory."))?;
        let mut latest: Option<BackupArtifact> = None;
        for entry in entries {
            let entry =
                entry.map_err(|_| backup_error("Failed to read backup directory entry."))?;
            let name = entry.file_name();
            let Some(name_str) = name.to_str() else {
                continue;
            };
            let Some(raw_id) = name_str.strip_suffix(".meta.json") else {
                continue;
            };
            let Ok(uuid) = Uuid::parse_str(raw_id) else {
                continue;
            };
            let artifact = self.find_backup(BackupId(uuid))?;
            if artifact.transaction_id != transaction_id || artifact.resource_id != resource_id {
                continue;
            }
            let replace = latest
                .as_ref()
                .is_none_or(|prev| artifact.created_at >= prev.created_at);
            if replace {
                latest = Some(artifact);
            }
        }
        let Some(artifact) = latest else {
            return Ok(false);
        };
        self.verify_backup_streaming(&artifact, MAX_BACKUP_BYTES)?;
        Ok(true)
    }

    /// Verifies `artifact` and atomically restores it to `target_root/target_rel_path`.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` if verification fails or any path segment traverses a symlink.
    pub fn restore_backup(
        &self,
        artifact: &BackupArtifact,
        target_root: &Path,
        target_rel_path: &str,
    ) -> Result<(), AppError> {
        self.restore_backup_with_limit(artifact, target_root, target_rel_path, MAX_BACKUP_BYTES)
    }

    /// Verifies `artifact` within `max_bytes` and atomically restores it to
    /// `target_root/target_rel_path`.
    ///
    /// # Errors
    ///
    /// Returns `BackupFailed` if verification fails, the artifact exceeds `max_bytes`, or any path
    /// segment traverses a symlink.
    pub fn restore_backup_with_limit(
        &self,
        artifact: &BackupArtifact,
        target_root: &Path,
        target_rel_path: &str,
        max_bytes: usize,
    ) -> Result<(), AppError> {
        self.verify_backup_streaming(artifact, max_bytes)?;
        let bak_segments = validate_relative_path(&artifact.storage_rel_path)?;
        if bak_segments.len() != 1 {
            return Err(backup_error(
                "Backup storage path must be a single filename.",
            ));
        }
        let (mut bak_file, _, _) =
            open_regular_file_segments_with_stat(&self.root_fd, &bak_segments, max_bytes, true)?;
        let segments = validate_relative_path(target_rel_path)?;
        let Some((leaf, parents)) = segments.split_last() else {
            return Err(backup_error("Restore target path must not be empty."));
        };
        let target_root_fd = open_abs_dir_nofollow(target_root, false, false)?;
        let parent_fd = open_dir_segments(&target_root_fd, parents, false, false)?;
        let (desired_owner, file_mode) =
            if let Some((uid, gid, mode)) = existing_file_stat_reject_symlink(&parent_fd, leaf)? {
                (Some((uid, gid)), mode)
            } else {
                let owner = match (artifact.original_uid, artifact.original_gid) {
                    (Some(uid), Some(gid)) => Some((uid, gid)),
                    _ => None,
                };
                let mode = artifact.original_mode.map_or(0o644, |m| m & 0o7777);
                (owner, mode)
            };
        let target = TempFileTarget {
            dir_fd: &parent_fd,
            filename: leaf,
            mode: file_mode,
            desired_owner,
        };
        let _ = atomic_copy_file_nofollow(
            &target,
            &mut bak_file,
            max_bytes,
            Some((&artifact.checksum_sha256, artifact.size_bytes)),
        )?;
        Ok(())
    }
}

/// Atomically overwrites an existing regular file at `target_root/target_rel_path`,
/// preserving its `(uid, gid, mode)` and rejecting symlinks or oversized payloads.
///
/// # Errors
///
/// Returns `BackupFailed` if `bytes` exceeds `max_bytes`, any path segment is invalid or
/// traverses a symlink, the target file does not exist or is not a regular file, or I/O fails.
pub fn write_safe_file_preserving_stat(
    target_root: &Path,
    target_rel_path: &str,
    bytes: &[u8],
    max_bytes: usize,
) -> Result<(), AppError> {
    if bytes.len() > max_bytes {
        return Err(backup_error("Payload exceeds maximum permitted size."));
    }
    let segments = validate_relative_path(target_rel_path)?;
    let Some((leaf, parents)) = segments.split_last() else {
        return Err(backup_error("Write target path must not be empty."));
    };
    let target_root_fd = open_abs_dir_nofollow(target_root, false, false)?;
    let parent_fd = open_dir_segments(&target_root_fd, parents, false, false)?;
    let Some((uid, gid, mode)) = existing_file_stat_reject_symlink(&parent_fd, leaf)? else {
        return Err(backup_error(
            "Target file does not exist; refusing to create new file.",
        ));
    };
    atomic_write_file_nofollow(&parent_fd, leaf, bytes, mode, Some((uid, gid)))
}

/// Returns unprivileged available bytes on the filesystem containing `dir`.
///
/// # Errors
///
/// Returns `BackupFailed` if `dir` is relative, traverses a symlink, or `fstatvfs` fails.
pub fn available_bytes_on_dir(dir: &Path) -> Result<u64, AppError> {
    let fd = open_abs_dir_nofollow(dir, false, false)?;
    let stat = fstatvfs(&fd).map_err(|_| backup_error("Failed to query filesystem free space."))?;
    let block_size = if stat.f_frsize == 0 {
        stat.f_bsize
    } else {
        stat.f_frsize
    };
    Ok(stat.f_bavail.saturating_mul(block_size))
}

/// Computes lowercase SHA-256 hex digest of `source_root/source_rel_path` using bounded
/// `64 KiB` streaming reads while rejecting symlinks, non-regular files, and files over `max_bytes`.
///
/// # Errors
///
/// Returns `BackupFailed` on path traversal, symlink escape, non-regular file, oversized input,
/// or I/O failure.
pub fn sha256_file_nofollow(
    source_root: &Path,
    source_rel_path: &str,
    max_bytes: usize,
) -> Result<String, AppError> {
    let segments = validate_relative_path(source_rel_path)?;
    let source_fd = open_abs_dir_nofollow(source_root, false, false)?;
    let (mut file, _, _) =
        open_regular_file_segments_with_stat(&source_fd, &segments, max_bytes, false)?;
    let (digest, _) = stream_file_with_hash(&mut file, &mut std::io::sink(), max_bytes)?;
    Ok(digest)
}

/// Computes lowercase SHA-256 hex digest of `bytes`.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    finish_sha256_hex(hasher)
}

fn finish_sha256_hex(hasher: Sha256) -> String {
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(digest.len() * 2);
    for b in digest {
        let _ = write!(&mut hex, "{b:02x}");
    }
    hex
}

/// Validates a relative path strictly, rejecting empty, absolute, `.`, `..`, NUL, and backslashes.
///
/// # Errors
///
/// Returns `BackupFailed` if any segment violates path safety constraints.
pub fn validate_relative_path(rel_path: &str) -> Result<Vec<&str>, AppError> {
    if rel_path.is_empty()
        || rel_path.starts_with('/')
        || rel_path.ends_with('/')
        || rel_path.contains('\0')
        || rel_path.contains('\\')
    {
        return Err(backup_error(
            "Path must be relative and must not contain NUL, leading/trailing slash, or backslash.",
        ));
    }
    let mut segments = Vec::new();
    for seg in rel_path.split('/') {
        if seg.is_empty() || seg == "." || seg == ".." || seg.chars().any(char::is_control) {
            return Err(backup_error(
                "Path contains empty, traversal (./..), or control-character segment.",
            ));
        }
        segments.push(seg);
    }
    Ok(segments)
}

fn validate_resource_id(resource_id: &str) -> Result<(), AppError> {
    let ok = !resource_id.is_empty()
        && resource_id.len() <= 128
        && !resource_id.contains("..")
        && resource_id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b':' | b'-' | b'+'));
    if !ok {
        return Err(backup_error(
            "Backup resource_id contains disallowed characters.",
        ));
    }
    Ok(())
}

fn open_abs_dir_nofollow(
    path: &Path,
    create_leaf: bool,
    private_leaf: bool,
) -> Result<OwnedFd, AppError> {
    if !path.is_absolute() {
        return Err(backup_error("Directory path must be absolute."));
    }
    let mut segments = Vec::new();
    for comp in path.components() {
        match comp {
            Component::RootDir => {}
            Component::Normal(os_seg) => {
                let seg = os_seg
                    .to_str()
                    .ok_or_else(|| backup_error("Directory segment must be valid UTF-8."))?;
                if seg.is_empty() || seg.contains('\0') || seg.contains('/') {
                    return Err(backup_error("Directory segment is invalid."));
                }
                segments.push(seg);
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(backup_error(
                    "Directory path must not contain traversal segments.",
                ));
            }
        }
    }
    let root_fd = openat(
        CWD,
        "/",
        OFlags::RDONLY | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| backup_error("Failed to open filesystem root directory."))?;
    open_dir_segments(&root_fd, &segments, create_leaf, private_leaf)
}

fn open_dir_segments(
    base_fd: &OwnedFd,
    segments: &[&str],
    create_leaf: bool,
    private_leaf: bool,
) -> Result<OwnedFd, AppError> {
    let mut current = base_fd
        .try_clone()
        .map_err(|_| backup_error("Failed to clone directory descriptor."))?;
    let last_idx = segments.len().saturating_sub(1);
    for (idx, seg) in segments.iter().enumerate() {
        let is_leaf = idx == last_idx;
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let next = match openat(&current, *seg, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(Errno::NOENT) if create_leaf && is_leaf => {
                let mode = if private_leaf {
                    Mode::from_raw_mode(0o700)
                } else {
                    Mode::from_raw_mode(0o755)
                };
                mkdirat(&current, *seg, mode)
                    .map_err(|_| backup_error("Failed to create directory segment safely."))?;
                let fd = openat(&current, *seg, flags, Mode::empty())
                    .map_err(|_| backup_error("Failed to reopen created directory safely."))?;
                if private_leaf {
                    fchmod(&fd, Mode::from_raw_mode(0o700)).map_err(|_| {
                        backup_error("Failed to set 0700 permissions on backup dir.")
                    })?;
                }
                fsync(&current).map_err(|_| {
                    backup_error("Failed to fsync parent directory after directory creation.")
                })?;
                fd
            }
            Err(_) => {
                return Err(backup_error(
                    "Directory segment is missing or rejected (symlink/permission escape).",
                ));
            }
        };
        current = next;
    }
    Ok(current)
}

type FileOwnership = (u32, u32, u32);

fn read_regular_file_segments(
    base_fd: &OwnedFd,
    segments: &[&str],
    max_bytes: usize,
    require_private_mode: bool,
) -> Result<Vec<u8>, AppError> {
    read_regular_file_segments_with_stat(base_fd, segments, max_bytes, require_private_mode)
        .map(|(bytes, _)| bytes)
}

struct TempFileTarget<'a> {
    dir_fd: &'a OwnedFd,
    filename: &'a str,
    mode: u32,
    desired_owner: Option<(u32, u32)>,
}

fn open_regular_file_segments_with_stat(
    base_fd: &OwnedFd,
    segments: &[&str],
    max_bytes: usize,
    require_private_mode: bool,
) -> Result<(File, FileOwnership, u64), AppError> {
    let Some((leaf, parents)) = segments.split_last() else {
        return Err(backup_error("File path must not be empty."));
    };
    let parent_fd = open_dir_segments(base_fd, parents, false, false)?;
    let fd = openat(
        &parent_fd,
        *leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| backup_error("Failed to open file safely (missing or symlink rejected)."))?;
    let stat = fstat(&fd).map_err(|_| backup_error("Failed to stat file descriptor."))?;
    if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
        return Err(backup_error("Target path is not a regular file."));
    }
    if require_private_mode && (stat.st_mode & 0o077) != 0 {
        return Err(backup_error(
            "Backup file permissions are too permissive (expected 0600).",
        ));
    }
    let ownership = (stat.st_uid, stat.st_gid, stat.st_mode & 0o7777);
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    if stat.st_size < 0 {
        return Err(backup_error("File exceeds maximum permitted backup size."));
    }
    let file_size = u64::try_from(stat.st_size).unwrap_or(u64::MAX);
    if file_size > cap {
        return Err(backup_error("File exceeds maximum permitted backup size."));
    }
    Ok((File::from(fd), ownership, file_size))
}

fn stream_file_with_hash<W: Write>(
    src: &mut File,
    dst: &mut W,
    max_bytes: usize,
) -> Result<(String, u64), AppError> {
    let mut buf = vec![0u8; STREAM_CHUNK_BYTES];
    let mut hasher = Sha256::new();
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let mut total: u64 = 0;
    loop {
        let n = match src.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => n,
            Err(err) if err.kind() == ErrorKind::Interrupted => continue,
            Err(_) => return Err(backup_error("Failed to read file bytes.")),
        };
        let n_u64 = u64::try_from(n).unwrap_or(u64::MAX);
        if n_u64 > cap.saturating_sub(total) {
            return Err(backup_error(
                "File grew past maximum permitted backup size.",
            ));
        }
        let chunk = &buf[..n];
        dst.write_all(chunk)
            .map_err(|_| backup_error("Failed to write temporary backup file."))?;
        hasher.update(chunk);
        total = total.saturating_add(n_u64);
    }
    Ok((finish_sha256_hex(hasher), total))
}

fn read_regular_file_segments_with_stat(
    base_fd: &OwnedFd,
    segments: &[&str],
    max_bytes: usize,
    require_private_mode: bool,
) -> Result<(Vec<u8>, FileOwnership), AppError> {
    let (mut file, ownership, _) =
        open_regular_file_segments_with_stat(base_fd, segments, max_bytes, require_private_mode)?;
    let cap = u64::try_from(max_bytes).unwrap_or(u64::MAX);
    let mut buf = Vec::new();
    let mut limited = Read::by_ref(&mut file).take(cap.saturating_add(1));
    limited
        .read_to_end(&mut buf)
        .map_err(|_| backup_error("Failed to read file bytes."))?;
    if buf.len() > max_bytes {
        return Err(backup_error(
            "File grew past maximum permitted backup size.",
        ));
    }
    Ok((buf, ownership))
}

fn existing_file_stat_reject_symlink(
    dir_fd: &OwnedFd,
    leaf: &str,
) -> Result<Option<(u32, u32, u32)>, AppError> {
    match openat(
        dir_fd,
        leaf,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    ) {
        Ok(fd) => {
            let stat = fstat(&fd).map_err(|_| backup_error("Failed to stat restore target."))?;
            if FileType::from_raw_mode(stat.st_mode) != FileType::RegularFile {
                return Err(backup_error(
                    "Restore target exists and is not a regular file.",
                ));
            }
            Ok(Some((stat.st_uid, stat.st_gid, stat.st_mode & 0o7777)))
        }
        Err(Errno::NOENT) => Ok(None),
        Err(Errno::LOOP) => Err(backup_error(
            "Restore target is a symlink; refusing overwrite.",
        )),
        Err(_) => Err(backup_error("Failed to inspect restore target safely.")),
    }
}

fn create_temp_file_nofollow(dir_fd: &OwnedFd) -> Result<(File, String), AppError> {
    let tmp_name = format!(".tmp-{}", Uuid::new_v4());
    let flags = OFlags::WRONLY | OFlags::CREATE | OFlags::EXCL | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    let tmp_fd = openat(dir_fd, tmp_name.as_str(), flags, Mode::from_raw_mode(0o600))
        .map_err(|_| backup_error("Failed to create temporary backup file."))?;
    Ok((File::from(tmp_fd), tmp_name))
}

fn finalize_temp_file_nofollow(
    file: &File,
    mode: u32,
    desired_owner: Option<(u32, u32)>,
) -> Result<(), AppError> {
    let desired_mode = mode & 0o7777;
    if let Some((uid, gid)) = desired_owner {
        let current_stat =
            fstat(file).map_err(|_| backup_error("Failed to stat temporary backup file."))?;
        if current_stat.st_uid != uid || current_stat.st_gid != gid {
            fchown(file, Some(Uid::from_raw(uid)), Some(Gid::from_raw(gid))).map_err(|_| {
                backup_error("Failed to restore original ownership (uid/gid) on temporary file.")
            })?;
        }
    }
    // Apply mode after fchown so setuid/setgid bits are preserved if requested.
    fchmod(file, Mode::from_raw_mode(desired_mode))
        .map_err(|_| backup_error("Failed to set permissions on temporary backup file."))?;
    file.sync_all()
        .map_err(|_| backup_error("Failed to fsync temporary backup file."))?;
    let final_stat =
        fstat(file).map_err(|_| backup_error("Failed to stat temporary backup file."))?;
    if let Some((uid, gid)) = desired_owner
        && (final_stat.st_uid != uid || final_stat.st_gid != gid)
    {
        return Err(backup_error(
            "Temporary backup file ownership does not match expected uid/gid.",
        ));
    }
    if (final_stat.st_mode & 0o7777) != desired_mode {
        return Err(backup_error(
            "Temporary backup file mode does not match expected permissions.",
        ));
    }
    Ok(())
}

fn commit_temp_file_nofollow(
    dir_fd: &OwnedFd,
    tmp_name: &str,
    filename: &str,
) -> Result<(), AppError> {
    if renameat(dir_fd, tmp_name, dir_fd, filename).is_err() {
        let _ = unlinkat(dir_fd, tmp_name, AtFlags::empty());
        return Err(backup_error("Failed to atomically commit backup file."));
    }
    fsync(dir_fd).map_err(|_| backup_error("Failed to fsync parent directory."))?;
    Ok(())
}

fn atomic_copy_file_nofollow(
    target: &TempFileTarget<'_>,
    src: &mut File,
    max_bytes: usize,
    expected: Option<(&str, u64)>,
) -> Result<(String, u64), AppError> {
    let (mut file, tmp_name) = create_temp_file_nofollow(target.dir_fd)?;
    let write_res = (|| -> Result<(String, u64), AppError> {
        let (digest, total) = stream_file_with_hash(src, &mut file, max_bytes)?;
        if let Some((expected_hash, expected_len)) = expected
            && (total != expected_len || digest != expected_hash)
        {
            return Err(backup_error(
                "Backup content failed integrity verification during streaming restore.",
            ));
        }
        finalize_temp_file_nofollow(&file, target.mode, target.desired_owner)?;
        Ok((digest, total))
    })();
    drop(file);
    let outcome = match write_res {
        Ok(val) => val,
        Err(err) => {
            let _ = unlinkat(target.dir_fd, tmp_name.as_str(), AtFlags::empty());
            return Err(err);
        }
    };
    commit_temp_file_nofollow(target.dir_fd, tmp_name.as_str(), target.filename)?;
    Ok(outcome)
}

fn atomic_write_file_nofollow(
    dir_fd: &OwnedFd,
    filename: &str,
    bytes: &[u8],
    mode: u32,
    desired_owner: Option<(u32, u32)>,
) -> Result<(), AppError> {
    let (mut file, tmp_name) = create_temp_file_nofollow(dir_fd)?;
    let write_res = (|| -> Result<(), AppError> {
        file.write_all(bytes)
            .map_err(|_| backup_error("Failed to write temporary backup file."))?;
        finalize_temp_file_nofollow(&file, mode, desired_owner)
    })();
    drop(file);
    if let Err(err) = write_res {
        let _ = unlinkat(dir_fd, tmp_name.as_str(), AtFlags::empty());
        return Err(err);
    }
    commit_temp_file_nofollow(dir_fd, tmp_name.as_str(), filename)
}

fn backup_error(message: &str) -> AppError {
    AppError {
        code: ErrorCode::BackupFailed,
        message: redact_text(message).0,
        retryable: false,
        user_action: Some(
            "Verify backup directory permissions (0700) and ensure no symlinks exist.".to_owned(),
        ),
        correlation_id: "ld-backup".to_owned(),
        details: None,
    }
}
