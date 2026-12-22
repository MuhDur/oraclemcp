//! Shared file-store primitives for service-owned state.
//!
//! This is deliberately files-first and SQLite-free. Mutations require a
//! process-wide service ownership capability, then use write-temp/fsync/rename/fsync-dir so
//! callers can build durable config, metrics, proposal, and idempotency stores
//! without inventing their own path handling.

#[cfg(not(windows))]
use std::fs::OpenOptions;
use std::fs::{self, File, TryLockError};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use parking_lot::{ReentrantMutex, ReentrantMutexGuard};
use sha2::{Digest, Sha256};
use thiserror::Error;

#[cfg(windows)]
use oraclemcp_audit::WindowsPrivateOpenMode;
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};

const APP_STATE_DIR: &str = "oraclemcp";
const SERVICE_LOCK_FILE: &str = ".service.lock";
const MAX_SEGMENT_LEN: usize = 64;

/// File-store operation errors.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum FileStoreError {
    /// An I/O operation failed.
    #[error("file-store io error: {0}")]
    Io(String),
    /// A path segment was empty, too long, or contained traversal characters.
    #[error("invalid path segment for {kind}: {value:?}")]
    InvalidSegment { kind: &'static str, value: String },
    /// A path component that must be a directory is a symlink or non-directory.
    #[error("unsafe file-store path: {0}")]
    UnsafePath(String),
    /// Another service owner already holds the single-writer lock.
    #[error("file-store service lock is already held")]
    Locked,
    /// A mutation was attempted without the owner capability for this store root.
    #[error("file-store mutation requires the matching service owner")]
    LockRequired,
    /// Audit data is never pruned by retention.
    #[error("audit data is not prunable")]
    AuditNotPrunable,
    /// A JSONL append record must be one complete line without embedded line
    /// terminators.
    #[error("invalid jsonl record: embedded line terminator")]
    InvalidJsonlRecord,
}

type Result<T> = std::result::Result<T, FileStoreError>;

/// A sanitized, bounded ID safe to use as one path segment.
#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
pub struct StoreId(String);

impl StoreId {
    /// Build an ID from trusted material that is already path-safe.
    pub fn from_safe_segment(value: impl Into<String>) -> Result<Self> {
        let value = value.into();
        validate_segment("id", &value)?;
        Ok(Self(value))
    }

    /// Build a path-safe ID from untrusted material by combining a sanitized
    /// label with a SHA-256 content hash. Raw profile, author, principal, or
    /// proposal names should use this path, not direct interpolation.
    pub fn content_hashed(label: &str, parts: &[&str]) -> Result<Self> {
        let label = sanitize_label(label)?;
        let mut hasher = Sha256::new();
        for part in parts {
            hasher.update((part.len() as u64).to_le_bytes());
            hasher.update(part.as_bytes());
        }
        let digest = hex_lower(&hasher.finalize());
        Self::from_safe_segment(format!("{label}-{}", &digest[..40]))
    }

    /// The path-safe segment.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Cloneable capability proving this process owns the service state root.
///
/// Ownership is an advisory OS lock tied to the open descriptor. The
/// `.service.lock` sidecar persists as an operator hint and must not be
/// manually removed; process exit releases ownership automatically. Clones
/// share one in-process mutation gate and temporary-name sequence, so every
/// file-store domain composes under one process owner without weakening
/// cross-process exclusion.
#[derive(Clone)]
pub struct ServiceOwner {
    inner: Arc<ServiceOwnerInner>,
}

struct ServiceOwnerInner {
    root: PathBuf,
    file: File,
    mutation_gate: ReentrantMutex<()>,
    tmp_counter: AtomicU64,
}

impl ServiceOwner {
    fn assert_for(&self, store: &FileStore) -> Result<()> {
        if self.inner.root == store.root {
            Ok(())
        } else {
            Err(FileStoreError::LockRequired)
        }
    }

    /// The canonical state root owned by this process.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.inner.root
    }

    pub(crate) fn mutation_guard(&self) -> ReentrantMutexGuard<'_, ()> {
        self.inner.mutation_gate.lock()
    }
}

impl Drop for ServiceOwnerInner {
    fn drop(&mut self) {
        // SAFETY: ownership is the advisory OS lock on this exact open file,
        // never the mutable pathname. Closing the descriptor also releases it
        // after a crash. The sidecar is deliberately persistent: unlinking it
        // could let another process lock a replacement inode while this one is
        // still live, and an old holder must never delete a replacement lock.
        let _ = self.file.unlock();
    }
}

/// Classification for retention.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum RetentionClass {
    /// Prunable service data such as metrics snapshots.
    Prunable,
    /// Audit data. This class is never pruned.
    Audit,
}

/// Report from JSONL tail repair.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RecoveryReport {
    /// Bytes removed from an unterminated tail.
    pub repaired_tail_bytes: u64,
    /// Rebuilt line index.
    pub index: JsonlIndex,
}

/// A rebuilt byte-offset index for a JSONL file.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct JsonlIndex {
    /// Complete line spans in byte offsets.
    pub records: Vec<JsonlRecord>,
}

/// One complete JSONL record span.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct JsonlRecord {
    /// Starting byte offset.
    pub offset: u64,
    /// Length including the trailing newline.
    pub len: u64,
}

/// Report from pruning a collection.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PruneReport {
    /// Number of regular files removed.
    pub removed: usize,
    /// Number of regular files left in the collection.
    pub retained: usize,
}

/// Service-owned file store rooted under XDG state.
pub struct FileStore {
    root: PathBuf,
}

impl FileStore {
    /// Open a store rooted at `$XDG_STATE_HOME/oraclemcp`, or
    /// `$HOME/.local/state/oraclemcp` when XDG is not set.
    pub fn open_default() -> Result<Self> {
        Self::open(Self::default_state_dir()?)
    }

    /// The default state directory for oraclemcp.
    pub fn default_state_dir() -> Result<PathBuf> {
        if let Some(xdg) = std::env::var_os("XDG_STATE_HOME") {
            return Ok(PathBuf::from(xdg).join(APP_STATE_DIR));
        }
        if let Some(home) = std::env::var_os("HOME") {
            return Ok(PathBuf::from(home).join(".local/state").join(APP_STATE_DIR));
        }
        Err(FileStoreError::Io(
            "neither XDG_STATE_HOME nor HOME is set".to_owned(),
        ))
    }

    /// Open a store at `root`, creating it with private permissions when absent.
    pub fn open(root: impl AsRef<Path>) -> Result<Self> {
        let root = root.as_ref();
        ensure_private_dir(root)?;
        let root = root
            .canonicalize()
            .map_err(|e| FileStoreError::Io(e.to_string()))?;
        Ok(Self { root })
    }

    /// The canonical store root.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Acquire the mandatory process-wide ownership capability for this store.
    /// The pid the current service-owner lock holder recorded, if readable.
    /// Best-effort and read-only (an operator hint for a `Locked` refusal);
    /// it never takes or tests the lock.
    #[must_use]
    pub fn service_owner_holder_pid(&self) -> Option<u32> {
        let text = fs::read_to_string(self.root.join(SERVICE_LOCK_FILE)).ok()?;
        text.lines()
            .find_map(|line| line.strip_prefix("pid="))
            .and_then(|pid| pid.trim().parse().ok())
    }

    pub fn acquire_service_owner(&self, owner: &str) -> Result<ServiceOwner> {
        self.acquire_service_owner_with_metadata(owner, write_service_lock_metadata)
    }

    fn acquire_service_owner_with_metadata(
        &self,
        owner: &str,
        write_metadata: impl FnOnce(&mut File, &str) -> std::io::Result<()>,
    ) -> Result<ServiceOwner> {
        let path = self.root.join(SERVICE_LOCK_FILE);
        let (mut file, _) = open_private_read_write_file(&path).map_err(|e| {
            // Another process has the lock file open and would not let go of it.
            #[cfg(windows)]
            if e.raw_os_error() == Some(ERROR_SHARING_VIOLATION) {
                return FileStoreError::Locked;
            }
            private_open_error(&path, &e)
        })?;
        // Authenticate the sidecar before anything touches it: the descriptor is
        // truncated below, so a linked or special-file sidecar must be refused
        // while that is still harmless.
        authenticate_private_file(&file, &path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => return Err(FileStoreError::Locked),
            Err(TryLockError::Error(error)) => {
                return Err(FileStoreError::Io(format!(
                    "cannot lock {}: {error}",
                    path.display()
                )));
            }
        }

        // A fork duplicates this descriptor's open file description. Dropping
        // only the parent descriptor after a failed initialization can therefore
        // leave the flock live until the child reaches exec, even though this
        // acquisition has already failed. Explicit unlock releases that
        // exclusive lock immediately on every failure path; the sidecar may remain
        // partial, but it is never interpreted as ownership by a future process.
        let initialization = (|| -> Result<()> {
            #[cfg(windows)]
            harden_existing_contents(&self.root)?;
            file.set_len(0)
                .and_then(|()| file.seek(SeekFrom::Start(0)).map(|_| ()))
                .and_then(|()| write_metadata(&mut file, owner))
                .map_err(|e| FileStoreError::Io(e.to_string()))?;
            file.sync_all()
                .map_err(|e| FileStoreError::Io(e.to_string()))?;
            fsync_dir(&self.root)
        })();
        if let Err(error) = initialization {
            return Err(release_failed_service_lock_initialization(&file, error));
        }
        Ok(ServiceOwner {
            inner: Arc::new(ServiceOwnerInner {
                root: self.root.clone(),
                file,
                mutation_gate: ReentrantMutex::new(()),
                tmp_counter: AtomicU64::new(0),
            }),
        })
    }

    /// Compute the path for a safe collection/id/extension tuple.
    pub fn path_for(&self, collection: &str, id: &StoreId, extension: &str) -> Result<PathBuf> {
        validate_segment("collection", collection)?;
        validate_segment("extension", extension)?;
        Ok(self
            .root
            .join(collection)
            .join(format!("{}.{}", id.as_str(), extension)))
    }

    /// Compute the path for a fixed root-level service file.
    ///
    /// This is for code-owned state files named by constants such as
    /// `clients.json`. Untrusted profile/principal/author material must still
    /// use [`StoreId::content_hashed`] under a collection.
    pub fn root_path_for(&self, id: &StoreId, extension: &str) -> Result<PathBuf> {
        validate_segment("extension", extension)?;
        Ok(self.root.join(format!("{}.{}", id.as_str(), extension)))
    }

    /// Atomically replace a file with `bytes`.
    pub fn write_atomic(
        &self,
        owner: &ServiceOwner,
        collection: &str,
        id: &StoreId,
        extension: &str,
        bytes: &[u8],
    ) -> Result<PathBuf> {
        owner.assert_for(self)?;
        let _guard = owner.inner.mutation_gate.lock();
        let dir = self.collection_dir(collection)?;
        let final_path = self.path_for(collection, id, extension)?;
        let tmp_path = self.tmp_path(owner, &dir, id, extension);

        let mut tmp =
            create_new_private_file(&tmp_path).map_err(|e| FileStoreError::Io(e.to_string()))?;
        tmp.write_all(bytes)
            .and_then(|()| tmp.sync_all())
            .map_err(|e| FileStoreError::Io(e.to_string()))?;
        drop(tmp);

        fs::rename(&tmp_path, &final_path).map_err(|e| FileStoreError::Io(e.to_string()))?;
        fsync_dir(&dir)?;
        Ok(final_path)
    }

    /// Atomically replace a fixed root-level service file with `bytes`.
    pub fn write_root_atomic(
        &self,
        owner: &ServiceOwner,
        id: &StoreId,
        extension: &str,
        bytes: &[u8],
    ) -> Result<PathBuf> {
        owner.assert_for(self)?;
        let _guard = owner.inner.mutation_gate.lock();
        let final_path = self.root_path_for(id, extension)?;
        let tmp_path = self.tmp_path(owner, &self.root, id, extension);

        let mut tmp =
            create_new_private_file(&tmp_path).map_err(|e| FileStoreError::Io(e.to_string()))?;
        tmp.write_all(bytes)
            .and_then(|()| tmp.sync_all())
            .map_err(|e| FileStoreError::Io(e.to_string()))?;
        drop(tmp);

        fs::rename(&tmp_path, &final_path).map_err(|e| FileStoreError::Io(e.to_string()))?;
        fsync_dir(&self.root)?;
        Ok(final_path)
    }

    /// Recover an append-style JSONL file by truncating any unterminated tail and
    /// rebuilding the byte-offset index from complete lines.
    pub fn recover_jsonl(
        &self,
        owner: &ServiceOwner,
        collection: &str,
        id: &StoreId,
    ) -> Result<RecoveryReport> {
        owner.assert_for(self)?;
        let _guard = owner.inner.mutation_gate.lock();
        let dir = self.collection_dir(collection)?;
        let path = self.path_for(collection, id, "jsonl")?;
        let (mut file, created) =
            open_private_read_write_file(&path).map_err(|e| private_open_error(&path, &e))?;
        authenticate_private_file(&file, &path)?;
        if created {
            file.sync_all()
                .map_err(|e| FileStoreError::Io(e.to_string()))?;
            fsync_dir(&dir)?;
        }
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)
            .map_err(|e| FileStoreError::Io(e.to_string()))?;
        let valid_len = bytes
            .iter()
            .rposition(|b| *b == b'\n')
            .map_or(0usize, |pos| pos + 1);
        let repaired = bytes.len().saturating_sub(valid_len) as u64;
        if repaired > 0 {
            file.set_len(valid_len as u64)
                .and_then(|()| file.sync_all())
                .map_err(|e| FileStoreError::Io(e.to_string()))?;
            fsync_dir(&dir)?;
            bytes.truncate(valid_len);
        }
        Ok(RecoveryReport {
            repaired_tail_bytes: repaired,
            index: rebuild_jsonl_index(&bytes),
        })
    }

    /// Append one complete JSON record to a JSONL file and fsync before
    /// returning. `record` must not include the trailing newline; the store adds
    /// exactly one line terminator.
    pub fn append_jsonl(
        &self,
        owner: &ServiceOwner,
        collection: &str,
        id: &StoreId,
        record: &[u8],
    ) -> Result<PathBuf> {
        owner.assert_for(self)?;
        if record.iter().any(|b| *b == b'\n' || *b == b'\r') {
            return Err(FileStoreError::InvalidJsonlRecord);
        }
        let _guard = owner.inner.mutation_gate.lock();
        let dir = self.collection_dir(collection)?;
        let path = self.path_for(collection, id, "jsonl")?;
        let (mut file, created) =
            open_append_private_file(&path).map_err(|e| private_open_error(&path, &e))?;
        // Authenticate before the first write: a linked or special-file target
        // must be refused while refusing is still harmless.
        authenticate_private_file(&file, &path)?;
        file.write_all(record)
            .and_then(|()| file.write_all(b"\n"))
            .and_then(|()| file.sync_all())
            .map_err(|e| FileStoreError::Io(e.to_string()))?;
        if created {
            fsync_dir(&dir)?;
        }
        Ok(path)
    }

    /// Prune regular files from a collection, retaining the newest `keep_latest`
    /// by modified time. Audit-class data is refused.
    pub fn prune_collection(
        &self,
        owner: &ServiceOwner,
        collection: &str,
        keep_latest: usize,
        class: RetentionClass,
    ) -> Result<PruneReport> {
        owner.assert_for(self)?;
        if class == RetentionClass::Audit {
            return Err(FileStoreError::AuditNotPrunable);
        }
        let _guard = owner.inner.mutation_gate.lock();
        let dir = self.collection_dir(collection)?;
        let mut entries = Vec::new();
        for entry in fs::read_dir(&dir).map_err(|e| FileStoreError::Io(e.to_string()))? {
            let entry = entry.map_err(|e| FileStoreError::Io(e.to_string()))?;
            if !entry
                .file_type()
                .map_err(|e| FileStoreError::Io(e.to_string()))?
                .is_file()
            {
                continue;
            }
            let metadata = entry
                .metadata()
                .map_err(|e| FileStoreError::Io(e.to_string()))?;
            let modified = metadata.modified().unwrap_or(SystemTime::UNIX_EPOCH);
            entries.push((modified, entry.file_name(), entry.path()));
        }
        entries.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

        let remove_count = entries.len().saturating_sub(keep_latest);
        for (_, _, path) in entries.iter().take(remove_count) {
            fs::remove_file(path).map_err(|e| FileStoreError::Io(e.to_string()))?;
        }
        if remove_count > 0 {
            fsync_dir(&dir)?;
        }
        Ok(PruneReport {
            removed: remove_count,
            retained: entries.len() - remove_count,
        })
    }

    /// Compute a cheap, content-sensitive validator (an ETag) for a collection.
    ///
    /// The digest covers each regular file's name, byte length, and modified
    /// time — no record is opened or parsed — so an unchanged collection yields a
    /// stable value a polling client can use for conditional (`304 Not Modified`)
    /// requests, while any append, rewrite, or removal changes it. A missing
    /// collection hashes to a stable empty marker rather than erroring, and this
    /// read never creates the collection directory.
    pub fn collection_etag(&self, collection: &str) -> Result<String> {
        validate_segment("collection", collection)?;
        let dir = self.root.join(collection);
        let mut entries: Vec<(Vec<u8>, u64, u128)> = Vec::new();
        match fs::read_dir(&dir) {
            Ok(read_dir) => {
                for entry in read_dir {
                    let entry = entry.map_err(|e| FileStoreError::Io(e.to_string()))?;
                    let metadata = entry
                        .metadata()
                        .map_err(|e| FileStoreError::Io(e.to_string()))?;
                    if !metadata.is_file() {
                        continue;
                    }
                    let modified = metadata
                        .modified()
                        .ok()
                        .and_then(|time| time.duration_since(SystemTime::UNIX_EPOCH).ok())
                        .map_or(0, |elapsed| elapsed.as_nanos());
                    entries.push((
                        entry.file_name().as_encoded_bytes().to_vec(),
                        metadata.len(),
                        modified,
                    ));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(FileStoreError::Io(err.to_string())),
        }
        entries.sort();
        let mut hasher = Sha256::new();
        hasher.update((entries.len() as u64).to_be_bytes());
        for (name, len, modified) in &entries {
            hasher.update((name.len() as u64).to_be_bytes());
            hasher.update(name);
            hasher.update(len.to_be_bytes());
            hasher.update(modified.to_be_bytes());
        }
        Ok(hasher
            .finalize()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect())
    }

    fn collection_dir(&self, collection: &str) -> Result<PathBuf> {
        validate_segment("collection", collection)?;
        let dir = self.root.join(collection);
        ensure_private_dir(&dir)?;
        Ok(dir)
    }

    fn tmp_path(&self, owner: &ServiceOwner, dir: &Path, id: &StoreId, extension: &str) -> PathBuf {
        let counter = owner.inner.tmp_counter.fetch_add(1, Ordering::Relaxed);
        dir.join(format!(
            ".{}.{}.tmp.{}.{}",
            id.as_str(),
            extension,
            std::process::id(),
            counter
        ))
    }
}

fn rebuild_jsonl_index(bytes: &[u8]) -> JsonlIndex {
    let mut records = Vec::new();
    let mut offset = 0u64;
    for line in bytes.split_inclusive(|b| *b == b'\n') {
        if line.ends_with(b"\n") {
            records.push(JsonlRecord {
                offset,
                len: line.len() as u64,
            });
        }
        offset += line.len() as u64;
    }
    JsonlIndex { records }
}

#[cfg(windows)]
fn ensure_private_dir(path: &Path) -> Result<()> {
    // The audit producer pins the directory walk and authenticates existing
    // owners. Only a directory it actually creates may have its owner set.
    oraclemcp_audit::create_windows_private_audit_directory(path).map_err(|error| {
        let reason = match error {
            oraclemcp_audit::AuditError::Io(reason) => reason,
            other => other.to_string(),
        };
        FileStoreError::UnsafePath(format!("{}: {reason}", path.display()))
    })
}

/// Make what older versions left in the state directory private. Only the lock
/// holder does this, before it reads any of it.
#[cfg(windows)]
fn harden_existing_contents(root: &Path) -> Result<()> {
    oraclemcp_audit::harden_windows_private_contents(root).map_err(|error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            FileStoreError::UnsafePath(error.to_string())
        } else {
            FileStoreError::Io(format!("cannot make the state files private: {error}"))
        }
    })
}

#[cfg(not(windows))]
fn ensure_private_dir(path: &Path) -> Result<()> {
    if let Ok(meta) = fs::symlink_metadata(path) {
        if meta.file_type().is_symlink() || !meta.is_dir() {
            return Err(FileStoreError::UnsafePath(path.display().to_string()));
        }
        harden_private_dir(path, meta)?;
        return Ok(());
    }

    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    builder.mode(0o700);
    builder
        .create(path)
        .map_err(|e| FileStoreError::Io(e.to_string()))?;
    Ok(())
}

#[cfg(unix)]
fn harden_private_dir(path: &Path, meta: fs::Metadata) -> Result<()> {
    let mode = meta.permissions().mode() & 0o777;
    if mode == 0o700 {
        return Ok(());
    }
    let mut permissions = meta.permissions();
    permissions.set_mode(0o700);
    fs::set_permissions(path, permissions).map_err(|e| FileStoreError::Io(e.to_string()))
}

#[cfg(not(any(unix, windows)))]
fn harden_private_dir(_path: &Path, _meta: fs::Metadata) -> Result<()> {
    Ok(())
}

#[cfg(windows)]
fn create_new_private_file(path: &Path) -> std::io::Result<File> {
    oraclemcp_audit::create_new_windows_private_file(path).map_err(std::io::Error::other)
}

#[cfg(not(windows))]
fn create_new_private_file(path: &Path) -> std::io::Result<File> {
    let mut options = OpenOptions::new();
    // `create_new` is `O_EXCL`: it refuses to open an existing path at all,
    // including a pre-planted link, so it needs no no-follow flag on either
    // platform.
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    options.open(path)
}

/// Set on a file whose contents are a reparse point (symlink, junction, mount
/// point), i.e. exactly what must never be accepted as a service-owned file.
///
/// <https://learn.microsoft.com/windows/win32/fileio/file-attribute-constants>
#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

#[cfg(windows)]
const ERROR_SHARING_VIOLATION: i32 = 32;

/// Open a no-follow, non-truncating handle for lock metadata or tail repair.
#[cfg(windows)]
fn open_private_read_write_file(path: &Path) -> std::io::Result<(File, bool)> {
    WindowsPrivateOpenMode::ReadWrite.open(path)
}

#[cfg(not(windows))]
fn open_private_read_write_file(path: &Path) -> std::io::Result<(File, bool)> {
    open_or_create_private_file(path, OpenOptions::new().read(true).write(true))
}

#[cfg(not(windows))]
fn open_or_create_private_file(
    path: &Path,
    options: &mut OpenOptions,
) -> std::io::Result<(File, bool)> {
    #[cfg(unix)]
    options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
    match options.open(path) {
        Ok(file) => return Ok((file, false)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    match options.create_new(true).open(path) {
        Ok(file) => Ok((file, true)),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => options
            .create_new(false)
            .open(path)
            .map(|file| (file, false)),
        Err(error) => Err(error),
    }
}

/// Refuse a service-owned file that is not a lone regular file (beads
/// oraclemcp-siry, oraclemcp-em39).
///
/// This authenticates the **open descriptor**, never the path: `fstat` on the
/// fd we already hold cannot be swapped underneath us, so there is no window
/// between inspection and use.
///
/// `O_NOFOLLOW` already refused a symlink, but it does not refuse a hard link
/// or a special file. A pre-planted hard link shares an inode with a victim
/// file, so writing "ours" writes theirs; a FIFO or device diverts the write
/// entirely. Both are refused as `UnsafePath` rather than acted on.
///
/// `nlink == 1` is safe for every file this store owns: they are created with
/// `O_EXCL`, nothing here hard-links them, and `service restore` already
/// refuses a hard-linked bundle.
fn authenticate_private_file(file: &File, path: &Path) -> Result<()> {
    let meta = file
        .metadata()
        .map_err(|e| FileStoreError::Io(format!("cannot inspect {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(FileStoreError::UnsafePath(format!(
            "{} is not a regular file",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let links = meta.nlink();
        if links != 1 {
            return Err(FileStoreError::UnsafePath(format!(
                "{} has {links} hard links; a service-owned file must be a lone regular file",
                path.display()
            )));
        }
    }
    // Windows (bead oraclemcp-7oaa). `is_file()` above does not cover either of
    // these: a file symlink opened with `FILE_FLAG_OPEN_REPARSE_POINT` still
    // reports as a file, and a hard link IS a regular file — it just happens to
    // be the victim's.
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return Err(FileStoreError::UnsafePath(format!(
                "{} is a reparse point; a service-owned file must be a lone regular file",
                path.display()
            )));
        }
        match meta.number_of_links() {
            Some(1) => {}
            Some(links) => {
                return Err(FileStoreError::UnsafePath(format!(
                    "{} has {links} hard links; a service-owned file must be a lone regular file",
                    path.display()
                )));
            }
            // Refuse rather than assume. `File::metadata` documents `Some` for a
            // handle-backed stat, so `None` means we could not authenticate this
            // descriptor at all — and an unverifiable sidecar is exactly what
            // must not be truncated or appended to.
            None => {
                return Err(FileStoreError::UnsafePath(format!(
                    "{} did not report a link count; a service-owned file must be provably a lone regular file",
                    path.display()
                )));
            }
        }
    }
    Ok(())
}

/// Map a refused no-follow open onto the fail-closed [`FileStoreError`].
///
/// `ELOOP` here means the path existed and was a symlink, which is a
/// path-safety refusal, not an ordinary I/O fault — surfacing it as `Io` would
/// bury an attack signal in transient-error noise.
fn private_open_error(path: &Path, error: &std::io::Error) -> FileStoreError {
    #[cfg(windows)]
    if error.kind() == std::io::ErrorKind::InvalidData {
        return FileStoreError::UnsafePath(format!("{}: {error}", path.display()));
    }
    #[cfg(unix)]
    if error.raw_os_error() == Some(libc::ELOOP) {
        return FileStoreError::UnsafePath(format!(
            "{} is a symlink; a service-owned file must be a lone regular file",
            path.display()
        ));
    }
    FileStoreError::Io(format!("cannot open {}: {error}", path.display()))
}

/// Release a partially initialized service lock before its descriptor drops.
///
/// `flock` is associated with the open file description, so a child created by
/// `fork` can transiently retain a duplicate while the parent reports an
/// initialization failure. Calling `unlock` on the parent's descriptor releases
/// that exclusive lock immediately; waiting for every duplicate to close would make
/// the error path spuriously report [`FileStoreError::Locked`].
fn release_failed_service_lock_initialization(
    file: &File,
    initialization_error: FileStoreError,
) -> FileStoreError {
    match file.unlock() {
        Ok(()) => initialization_error,
        Err(unlock_error) => FileStoreError::Io(format!(
            "{initialization_error}; additionally could not explicitly release the service lock: {unlock_error}"
        )),
    }
}

fn write_service_lock_metadata(file: &mut File, owner: &str) -> std::io::Result<()> {
    writeln!(file, "pid={}", std::process::id())?;
    // Debug formatting escapes control characters so this operator hint stays
    // one physical line even if a caller supplied an unusual owner label.
    writeln!(file, "owner={owner:?}")
}

/// Open a service-owned JSONL file for append without following a link (bead
/// oraclemcp-em39).
///
/// Same class as the lock sidecar: the caller appends to this descriptor, so a
/// followed link would append service records — including audit chain records —
/// into a file of the attacker's choosing.
#[cfg(windows)]
fn open_append_private_file(path: &Path) -> std::io::Result<(File, bool)> {
    WindowsPrivateOpenMode::Append.open(path)
}

#[cfg(not(windows))]
fn open_append_private_file(path: &Path) -> std::io::Result<(File, bool)> {
    open_or_create_private_file(path, OpenOptions::new().read(true).append(true))
}

/// Flush a directory's entries to disk so a freshly created/renamed child is
/// durable across a crash.
///
/// On Unix this opens the directory read-only and `fsync`s the handle — the
/// portable POSIX idiom.
#[cfg(unix)]
fn fsync_dir(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|e| FileStoreError::Io(e.to_string()))
}

/// Windows (and any non-Unix target) has no directory-`fsync` analogue, so this
/// is a deliberate no-op rather than the hard failure the Unix path's approach
/// would produce: `std::fs::File::open` cannot obtain a *directory* handle
/// without `FILE_FLAG_BACKUP_SEMANTICS`, and even with it `FlushFileBuffers`
/// (what `sync_all` calls) returns `ERROR_ACCESS_DENIED` on a directory handle.
/// Running the Unix code here would make every durable write in this store fail
/// on Windows (the observed symptom: `acquire_service_owner` panics in tests).
///
/// Directory-entry durability is still provided on NTFS by metadata journaling
/// plus this store's create-temp-then-atomically-rename pattern; the child
/// file's own `sync_all` (which succeeds on Windows) still runs before the
/// rename. This is the standard cross-platform treatment — directory fsync is a
/// Unix concept — and it is confined to the metadata-durability step, never the
/// data-durability step.
#[cfg(not(unix))]
fn fsync_dir(_path: &Path) -> Result<()> {
    Ok(())
}

fn validate_segment(kind: &'static str, value: &str) -> Result<()> {
    if value.is_empty()
        || value.len() > MAX_SEGMENT_LEN
        || value == "."
        || value == ".."
        || !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return Err(FileStoreError::InvalidSegment {
            kind,
            value: value.to_owned(),
        });
    }
    Ok(())
}

fn sanitize_label(label: &str) -> Result<String> {
    let mut out = String::with_capacity(label.len().min(24));
    for byte in label.bytes() {
        if byte.is_ascii_alphanumeric() {
            out.push((byte as char).to_ascii_lowercase());
        } else if (byte == b'-' || byte == b'_') && !out.ends_with('-') {
            out.push('-');
        }
        if out.len() == 24 {
            break;
        }
    }
    while out.ends_with('-') {
        out.pop();
    }
    if out.is_empty() {
        out.push_str("id");
    }
    validate_segment("label", &out)?;
    Ok(out)
}

fn hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::{Command, Stdio};
    #[cfg(unix)]
    use std::sync::atomic::AtomicBool;
    use std::thread;
    use std::time::{Duration, Instant, UNIX_EPOCH};

    const LOCK_HELPER_ROOT_ENV: &str = "ORACLEMCP_FILE_STORE_LOCK_HELPER_ROOT";
    const LOCK_HELPER_READY_ENV: &str = "ORACLEMCP_FILE_STORE_LOCK_HELPER_READY";

    fn test_root(name: &str) -> PathBuf {
        let stamp = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock after epoch")
            .as_nanos();
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../target/file-store-tests")
            .join(format!("{name}-{}-{stamp}", std::process::id()))
    }

    #[cfg(windows)]
    fn assert_private_store_path(path: &Path, directory: bool) {
        assert_eq!(
            windows_owner(path),
            windows_permissions::utilities::current_process_sid()
                .unwrap()
                .to_string(),
            "owner of {path:?}"
        );
        assert_private_windows_dacl(path, directory);
    }

    #[cfg(windows)]
    fn windows_owner(path: &Path) -> String {
        use windows_permissions::constants::{SeObjectType, SecurityInformation};

        windows_permissions::wrappers::GetNamedSecurityInfo(
            path.as_os_str(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner,
        )
        .unwrap()
        .owner()
        .expect("owner")
        .to_string()
    }

    #[cfg(windows)]
    fn assert_private_windows_dacl(path: &Path, directory: bool) {
        use windows_permissions::constants::{
            AccessRights, AceFlags, AceType, SeObjectType, SecurityInformation,
        };
        use windows_permissions::wrappers::{
            ConvertSecurityDescriptorToStringSecurityDescriptor, GetNamedSecurityInfo,
        };

        let current = windows_permissions::utilities::current_process_sid().unwrap();
        let descriptor = GetNamedSecurityInfo(
            path.as_os_str(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Dacl,
        )
        .unwrap();
        let dacl = descriptor.dacl().expect("non-null DACL");
        assert_eq!(dacl.len(), 1, "DACL of {path:?}");
        let ace = dacl.get_ace(0).expect("owner ACE");
        assert_eq!(ace.sid(), Some(&*current));
        assert_eq!(ace.mask(), AccessRights::FileAllAccess);
        assert_eq!(ace.ace_type(), AceType::ACCESS_ALLOWED_ACE_TYPE);
        let flags = if directory {
            AceFlags::ContainerInherit | AceFlags::ObjectInherit
        } else {
            AceFlags::empty()
        };
        assert_eq!(ace.flags(), flags, "ACE flags of {path:?}");
        let rendered = ConvertSecurityDescriptorToStringSecurityDescriptor(
            &descriptor,
            SecurityInformation::Dacl,
        )
        .unwrap();
        let sddl = rendered.to_string_lossy();
        let (control, _) = sddl.strip_prefix("D:").unwrap().split_once('(').unwrap();
        assert!(control.contains('P'), "unprotected DACL at {path:?}");
    }

    #[cfg(unix)]
    fn assert_private_store_path(path: &Path, directory: bool) {
        let permissions = fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            permissions,
            if directory { 0o700 } else { 0o600 },
            "{path:?}"
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn durable_store_paths_are_private_after_creation_replacement_and_reopen() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("state");
        let store = FileStore::open(&root).unwrap();
        let owner = store.acquire_service_owner("test").unwrap();
        let id = StoreId::from_safe_segment("entry").unwrap();
        let log_id = StoreId::from_safe_segment("log").unwrap();
        let root_file = store
            .write_root_atomic(&owner, &id, "json", b"root")
            .unwrap();
        let object = store
            .write_atomic(&owner, "objects", &id, "json", b"first")
            .unwrap();
        store
            .write_atomic(&owner, "objects", &id, "json", b"second")
            .unwrap();
        let log = store
            .append_jsonl(&owner, "objects", &log_id, b"1")
            .unwrap();
        store.recover_jsonl(&owner, "objects", &id).unwrap();
        drop(owner);
        let reopened = FileStore::open(&root).unwrap();
        let owner = reopened.acquire_service_owner("reopened").unwrap();
        reopened
            .append_jsonl(&owner, "objects", &log_id, b"2")
            .unwrap();
        assert_eq!(fs::read(&object).unwrap(), b"second");
        assert_eq!(fs::read(&log).unwrap(), b"1\n2\n");
        assert_private_store_path(&root, true);
        assert_private_store_path(&root.join("objects"), true);
        for path in [
            root_file,
            object,
            log,
            root.join(SERVICE_LOCK_FILE),
            root.join("objects/entry.jsonl"),
        ] {
            assert_private_store_path(&path, false);
        }
    }

    #[cfg(windows)]
    const ADMINISTRATORS: &str = "S-1-5-32-544";
    #[cfg(windows)]
    const SYSTEM: &str = "S-1-5-18";
    /// Stands for any account that is neither the user nor an administrator.
    #[cfg(windows)]
    const LOCAL_SERVICE: &str = "S-1-5-19";
    #[cfg(windows)]
    const EVERYONE_FULL: &str = "D:(A;OICI;FA;;;WD)";

    /// A state directory written by plain file calls: one collection, one log.
    #[cfg(windows)]
    fn plant_windows_state(root: &Path, owner: &str, sddl: &str) -> PathBuf {
        fs::create_dir_all(root.join("objects")).unwrap();
        let log = root.join("objects/log.jsonl");
        fs::write(&log, b"1\n").unwrap();
        fs::write(root.join(SERVICE_LOCK_FILE), b"").unwrap();
        // The owner first: the inherited access list still allows the rest.
        icacls(root, &["/setowner", &format!("*{owner}"), "/T"]);
        set_windows_dacl(root, sddl);
        log
    }

    #[cfg(windows)]
    fn set_windows_dacl(path: &Path, sddl: &str) {
        use windows_permissions::constants::{SeObjectType, SecurityInformation};
        use windows_permissions::{LocalBox, SecurityDescriptor};

        let descriptor: LocalBox<SecurityDescriptor> = sddl.parse().unwrap();
        windows_permissions::wrappers::SetNamedSecurityInfo(
            path.as_os_str(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Dacl | SecurityInformation::ProtectedDacl,
            None,
            None,
            descriptor.dacl(),
            None,
        )
        .unwrap();
    }

    #[cfg(windows)]
    fn assert_windows_state_opens_private(root: &Path, log: &Path) {
        let store = FileStore::open(root).expect("existing state opens");
        let owner = store.acquire_service_owner("test").expect("service lock");
        let id = StoreId::from_safe_segment("log").unwrap();
        store.append_jsonl(&owner, "objects", &id, b"2").unwrap();
        assert_eq!(fs::read(log).unwrap(), b"1\n2\n");
        assert_private_windows_dacl(root, true);
        assert_private_windows_dacl(&root.join("objects"), true);
        assert_private_windows_dacl(&root.join(SERVICE_LOCK_FILE), false);
        assert_private_windows_dacl(log, false);
        // Whoever owns the old state, what this process creates is the user's.
        let new = StoreId::from_safe_segment("new").unwrap();
        let created = store
            .write_atomic(&owner, "objects", &new, "json", b"{}")
            .unwrap();
        assert_private_store_path(&created, false);
    }

    #[cfg(windows)]
    #[test]
    fn windows_existing_broad_state_of_a_trusted_owner_is_tightened() {
        let user = windows_permissions::utilities::current_process_sid()
            .unwrap()
            .to_string();
        for owner in [user.as_str(), ADMINISTRATORS, SYSTEM] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("state");
            let log = plant_windows_state(&root, owner, EVERYONE_FULL);
            assert_windows_state_opens_private(&root, &log);
            assert_eq!(windows_owner(&root), owner, "an owner is never taken over");
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_unusable_state_is_refused_and_the_printed_commands_repair_it() {
        let user = windows_permissions::utilities::current_process_sid()
            .unwrap()
            .to_string();
        let foreign_only = format!("D:P(A;OICI;FA;;;{LOCAL_SERVICE})");
        let read_only = format!("D:P(A;OICI;FRFX;;;{user})(A;OICI;FA;;;SY)");
        for (owner, sddl, reason) in [
            (LOCAL_SERVICE, EVERYONE_FULL, "is not owned by"),
            (LOCAL_SERVICE, foreign_only.as_str(), "access list"),
            (SYSTEM, read_only.as_str(), "access list"),
            (
                ADMINISTRATORS,
                "D:P(A;OICI;FA;;;S-1-5-21-1-2-3-1001)",
                "an account that Windows cannot find",
            ),
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("state dir");
            let log = plant_windows_state(&root, owner, sddl);
            let error = FileStore::open(&root).err().expect("must be refused");
            assert!(matches!(error, FileStoreError::UnsafePath(_)), "{error:?}");
            let message = error.to_string();
            assert!(message.contains(reason), "{message}");
            assert!(message.contains(&root.display().to_string()), "{message}");

            run_printed_commands(&message);
            assert_windows_state_opens_private(&root, &log);
        }
    }

    /// Files written by this version have an access list of their own, so the
    /// grant on the state directory does not reach them. After the repair of the
    /// directory they are named one by one.
    #[cfg(windows)]
    #[test]
    fn windows_printed_commands_repair_entries_with_their_own_access_list() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("state");
        let log = plant_windows_state(&root, LOCAL_SERVICE, EVERYONE_FULL);
        let private = format!("D:P(A;OICI;FA;;;{LOCAL_SERVICE})");
        for path in [&log, &root.join("objects"), &root] {
            set_windows_dacl(path, &private);
        }
        let mut refusals = Vec::new();
        while let Err(error) =
            FileStore::open(&root).and_then(|store| store.acquire_service_owner("test"))
        {
            refusals.push(error.to_string());
            assert!(refusals.len() < 4, "{refusals:#?}");
            run_printed_commands(refusals.last().unwrap());
        }
        assert!(refusals[1].contains("log.jsonl"), "{refusals:#?}");
        assert_windows_state_opens_private(&root, &log);
    }

    #[cfg(windows)]
    fn icacls(path: &Path, args: &[&str]) {
        let status = Command::new("icacls.exe")
            .arg(path)
            .args(args)
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(status.success(), "icacls {path:?} {args:?}");
    }

    #[cfg(windows)]
    fn windows_dacl(path: &Path) -> String {
        use windows_permissions::constants::{SeObjectType, SecurityInformation};
        use windows_permissions::wrappers::{
            ConvertSecurityDescriptorToStringSecurityDescriptor, GetNamedSecurityInfo,
        };

        let descriptor = GetNamedSecurityInfo(
            path.as_os_str(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Dacl,
        )
        .unwrap();
        ConvertSecurityDescriptorToStringSecurityDescriptor(&descriptor, SecurityInformation::Dacl)
            .unwrap()
            .to_string_lossy()
            .into_owned()
    }

    #[cfg(windows)]
    #[test]
    fn windows_existing_files_below_the_state_directory_are_made_private() {
        let user = windows_permissions::utilities::current_process_sid()
            .unwrap()
            .to_string();
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("state");
        plant_windows_state(&root, &user, EVERYONE_FULL);
        // Everyone's access: inherited here ...
        let inherited = root.join("clients.json");
        fs::write(&inherited, b"{}").unwrap();
        assert!(windows_dacl(&inherited).contains(";;;WD)"));
        // ... and here an entry of the file's own, which the parent cannot remove.
        let explicit = root.join("objects/deep/proposal.json");
        fs::create_dir(explicit.parent().unwrap()).unwrap();
        fs::write(&explicit, b"{}").unwrap();
        icacls(&explicit, &["/inheritance:r", "/grant", "*S-1-1-0:F"]);
        // A link is left alone, and so is what it points to.
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("theirs"), b"").unwrap();
        let before = [
            windows_dacl(&outside),
            windows_dacl(&outside.join("theirs")),
        ];
        plant_junction(&root.join("objects").join("link"), &outside);

        let store = FileStore::open(&root).unwrap();
        drop(store.acquire_service_owner("test").expect("start"));
        assert_private_windows_dacl(&explicit, false);
        // These may keep the one entry that they inherit from the private parent.
        for path in [inherited.as_path(), explicit.parent().unwrap()] {
            let dacl = windows_dacl(path);
            assert_eq!(dacl.matches('(').count(), 1, "{path:?}: {dacl}");
            assert!(!dacl.contains(";;;WD)"), "{path:?}: {dacl}");
        }
        assert_eq!(
            [
                windows_dacl(&outside),
                windows_dacl(&outside.join("theirs"))
            ],
            before
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_large_private_state_does_not_slow_a_start() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileStore::open(tmp.path().join("state")).unwrap();
        let objects = store.root().join("objects");
        ensure_private_dir(&objects).unwrap();
        for index in 0..2_000 {
            fs::write(objects.join(format!("{index}.json")), b"{}").unwrap();
        }
        let started = Instant::now();
        drop(store.acquire_service_owner("test").unwrap());
        let elapsed = started.elapsed();
        assert!(
            windows_dacl(&objects.join("0.json")).contains("ID"),
            "an inherited private list is left as it is"
        );
        assert!(elapsed < Duration::from_secs(5), "2000 files: {elapsed:?}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_state_private_to_another_account_is_refused_by_name() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("state");
        // What a SYSTEM service leaves when Administrators own the directory.
        plant_windows_state(&root, ADMINISTRATORS, "D:P(A;OICI;FA;;;SY)");
        let before = windows_dacl(&root);
        let message = FileStore::open(&root).err().expect("refused").to_string();
        assert!(message.contains("is private to"), "{message}");
        assert!(message.contains(SYSTEM), "{message}");
        assert!(!message.contains("icacls"), "{message}");
        assert_eq!(windows_dacl(&root), before, "the service keeps its access");
    }

    #[cfg(windows)]
    fn plant_junction(junction: &Path, target: &Path) {
        let output = Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(junction)
            .arg(target)
            .output()
            .unwrap();
        assert!(output.status.success(), "mklink {junction:?}: {output:?}");
    }

    #[cfg(windows)]
    #[test]
    fn windows_printed_commands_do_not_reach_through_a_planted_junction() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("state");
        plant_windows_state(&root, LOCAL_SERVICE, EVERYONE_FULL);
        let outside = tmp.path().join("outside");
        fs::create_dir(&outside).unwrap();
        fs::write(outside.join("theirs"), b"").unwrap();
        icacls(&outside, &["/setowner", &format!("*{LOCAL_SERVICE}"), "/T"]);
        plant_junction(&root.join("objects").join("link"), &outside);
        let state = |path: &Path| (windows_owner(path), windows_dacl(path));
        let before = [state(&outside), state(&outside.join("theirs"))];

        let message = FileStore::open(&root).err().expect("refused").to_string();
        run_printed_commands(&message);
        assert_eq!(windows_owner(&root), ADMINISTRATORS, "the commands ran");
        assert_eq!([state(&outside), state(&outside.join("theirs"))], before);
    }

    #[cfg(windows)]
    fn run_printed_commands(message: &str) {
        use std::os::windows::process::CommandExt as _;

        let commands: Vec<&str> = message.split('`').skip(1).step_by(2).collect();
        assert!(commands.len() >= 2, "{message}");
        for command in commands {
            let mut child = Command::new("cmd.exe")
                .raw_arg(format!("/S /C \"{command}\""))
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn()
                .unwrap();
            // takeown asks before it enters a directory that it cannot list. A
            // command that asks nothing may be gone before it reads this.
            let _ = child.stdin.take().unwrap().write_all(b"Y\r\n");
            let output = child.wait_with_output().unwrap();
            assert!(
                output.status.success(),
                "{command}\n{}{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            );
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_lock_left_by_an_interrupted_start_is_used() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileStore::open(tmp.path().join("state")).unwrap();
        // A crash between creating the file and making it private.
        let lock = store.root().join(SERVICE_LOCK_FILE);
        fs::write(&lock, b"").unwrap();
        drop(store.acquire_service_owner("next-start").expect("usable"));
        assert_private_windows_dacl(&lock, false);
    }

    #[cfg(windows)]
    #[test]
    fn windows_sharing_violation_is_locked_for_the_lock_and_io_for_data() {
        let tmp = tempfile::tempdir().unwrap();
        let store = FileStore::open(tmp.path().join("state")).unwrap();
        let lock = store.root().join(SERVICE_LOCK_FILE);
        // Not private yet, so it can only be tightened while nobody holds it.
        fs::write(&lock, b"").unwrap();
        let holder = File::open(&lock).unwrap();
        let error = store.acquire_service_owner("second").err().expect("held");
        assert!(matches!(error, FileStoreError::Locked), "{error:?}");
        drop(holder);

        let owner = store.acquire_service_owner("first").unwrap();
        let id = StoreId::from_safe_segment("log").unwrap();
        let log = store.append_jsonl(&owner, "objects", &id, b"1").unwrap();
        fs::remove_file(&log).unwrap();
        fs::write(&log, b"1\n").unwrap();
        let holder = File::open(&log).unwrap();
        let error = store
            .append_jsonl(&owner, "objects", &id, b"2")
            .expect_err("held");
        assert!(
            matches!(&error, FileStoreError::Io(text) if text.contains("os error 32")),
            "{error:?}"
        );
        drop(holder);
    }

    #[cfg(windows)]
    #[test]
    fn windows_state_behind_a_junction_is_refused_with_path_and_reason() {
        let tmp = tempfile::tempdir().unwrap();
        let target = tmp.path().join("target");
        fs::create_dir(&target).unwrap();
        let junction = tmp.path().join("junction");
        plant_junction(&junction, &target);
        let state = junction.join("state");
        let message = FileStore::open(&state).err().expect("refused").to_string();
        for part in [
            state.display().to_string(),
            format!("refusing the directory {}:", junction.display()),
            "junction".to_owned(),
            "XDG_STATE_HOME".to_owned(),
        ] {
            assert!(message.contains(&part), "missing {part} in {message}");
        }
        assert!(!target.join("state").exists(), "nothing was created");
    }

    #[test]
    fn concurrent_first_starts_get_the_lock_or_report_it_held() {
        const STARTS: usize = 8;
        for round in 0..20 {
            let tmp = tempfile::tempdir().unwrap();
            let root = tmp.path().join("new/state");
            let barrier = std::sync::Barrier::new(STARTS);
            let outcomes: Vec<_> = thread::scope(|scope| {
                let starts: Vec<_> = (0..STARTS)
                    .map(|_| {
                        scope.spawn(|| {
                            barrier.wait();
                            FileStore::open(&root)?.acquire_service_owner("start")
                        })
                    })
                    .collect();
                starts.into_iter().map(|s| s.join().unwrap()).collect()
            });
            for error in outcomes.iter().filter_map(|outcome| outcome.as_ref().err()) {
                assert!(
                    matches!(error, FileStoreError::Locked),
                    "round {round}: {error:?}"
                );
            }
            assert_eq!(
                outcomes.iter().filter(|outcome| outcome.is_ok()).count(),
                1,
                "round {round}: exactly one start owns the store"
            );
        }
    }

    #[test]
    fn collection_etag_is_stable_and_moves_with_mutations() {
        let store = FileStore::open(test_root("etag")).expect("store");
        let owner = store.acquire_service_owner("test").expect("lock");

        // A missing collection hashes to a stable marker without creating it.
        let empty = store.collection_etag("board").expect("empty etag");
        assert_eq!(
            empty,
            store.collection_etag("board").expect("empty etag again"),
            "the empty-collection validator is stable"
        );
        assert!(
            !store.root().join("board").exists(),
            "reading the validator must not create the collection directory"
        );

        let id = StoreId::content_hashed("row", &["a"]).expect("id");
        store
            .write_atomic(&owner, "board", &id, "json", br#"{"n":1}"#)
            .expect("write one");
        let one = store.collection_etag("board").expect("one etag");
        assert_ne!(one, empty, "adding a file changes the validator");
        assert_eq!(
            one,
            store.collection_etag("board").expect("one etag again"),
            "an unchanged collection yields the same validator"
        );

        // Rewriting the same id with new content must change the validator.
        store
            .write_atomic(&owner, "board", &id, "json", br#"{"n":22}"#)
            .expect("rewrite");
        let two = store.collection_etag("board").expect("two etag");
        assert_ne!(two, one, "rewriting a record changes the validator");
    }

    #[test]
    fn file_store_atomic_fsync_lock_path_safe() {
        let store = FileStore::open(test_root("atomic")).expect("store");
        let lock = store.acquire_service_owner("test").expect("lock");
        assert!(
            store.acquire_service_owner("other").is_err(),
            "second writer must not acquire the service lock"
        );

        let id =
            StoreId::content_hashed("proposal", &["../../prod", "author/../x"]).expect("hashed id");
        assert!(id.as_str().starts_with("proposal-"));
        assert!(!id.as_str().contains(".."));
        assert!(!id.as_str().contains('/'));
        assert!(id.as_str().len() <= MAX_SEGMENT_LEN);

        let path = store
            .write_atomic(&lock, "proposals", &id, "json", br#"{"ok":true}"#)
            .expect("atomic write");
        assert!(path.starts_with(store.root()));
        assert_eq!(
            fs::read_to_string(&path).expect("read atomically written file"),
            r#"{"ok":true}"#
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;

            assert_eq!(
                fs::metadata(store.root())
                    .expect("root metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o700
            );
            assert_eq!(
                fs::metadata(&path)
                    .expect("file metadata")
                    .permissions()
                    .mode()
                    & 0o777,
                0o600
            );
        }
        assert!(
            store.path_for("../escape", &id, "json").is_err(),
            "collection traversal is rejected"
        );
        assert!(
            StoreId::from_safe_segment("../escape").is_err(),
            "id traversal is rejected"
        );

        let clients_id = StoreId::from_safe_segment("clients").expect("clients id");
        let clients_path = store
            .write_root_atomic(&lock, &clients_id, "json", br#"{"schema_version":1}"#)
            .expect("root atomic write");
        assert_eq!(clients_path, store.root().join("clients.json"));
        assert_eq!(
            fs::read_to_string(&clients_path).expect("read clients file"),
            r#"{"schema_version":1}"#
        );
        #[cfg(unix)]
        assert_eq!(
            fs::metadata(&clients_path)
                .expect("clients metadata")
                .permissions()
                .mode()
                & 0o777,
            0o600
        );
    }

    #[test]
    fn all_file_store_domains_compose_under_one_process_owner() {
        use crate::change_proposal::{
            ChangeProposalAuthorKind, ChangeProposalDraftRequest, ChangeProposalStatementDraft,
        };
        use crate::client_credentials::ClientCredentialIssueRequest;
        use crate::source_history::{SourceHistoryStore, SourceSnapshotDraft};
        use crate::write_intent::{WriteIntent, WriteIntentDetails, WriteIntentOutcome};
        use oraclemcp_guard::{ExecGrantBinding, OperatingLevel};

        let root = test_root("process-composition");
        let store = FileStore::open(&root).expect("service store");
        let owner = store.acquire_service_owner("serve").expect("service owner");
        assert!(
            matches!(
                FileStore::open(&root)
                    .expect("competing store")
                    .acquire_service_owner("second-process"),
                Err(FileStoreError::Locked)
            ),
            "an independent owner must remain excluded"
        );

        let write_intents = crate::write_intent::WriteIntentLog::open_with_owner(owner.clone())
            .expect("write intents share owner");
        let clients =
            crate::client_credentials::ClientCredentialStore::open_with_owner(owner.clone())
                .expect("client credentials share owner");
        let config = crate::config_ops::ConfigOpsBackend::open_with_owner(owner.clone())
            .expect("config ops share owner");
        let proposals = crate::change_proposal::ChangeProposalStore::open_with_owner(owner.clone())
            .expect("change proposals share owner");
        let history = SourceHistoryStore::open_with_owner(owner.clone())
            .expect("source history shares owner");

        clients
            .issue(ClientCredentialIssueRequest::new(
                "operator",
                vec!["oracle:read".to_owned()],
            ))
            .expect("credential mutation");

        let binding = ExecGrantBinding::new("session", "lane", "principal", 1);
        let intent = WriteIntent::new(WriteIntentDetails {
            idempotency_key_material: "grant",
            subject: "profile:dev",
            active_profile: Some("dev"),
            tool: "oracle_execute",
            sql: "UPDATE employees SET name = name WHERE employee_id = 1",
            required_level: OperatingLevel::ReadWrite,
            binding: &binding,
        });
        let intent_id = write_intents
            .append_pending(intent)
            .expect("write-intent mutation");
        write_intents
            .resolve(&intent_id, WriteIntentOutcome::RolledBack)
            .expect("write-intent resolution");

        let config_path = store.root().join("profiles.toml");
        let plan = config
            .stage_config_draft(&config_path, "")
            .expect("config draft");
        config.apply_config_draft(&plan).expect("config mutation");

        proposals
            .draft(
                ChangeProposalDraftRequest {
                    profile: "dev".to_owned(),
                    author: ChangeProposalAuthorKind::Agent,
                    title: Some("No-op update".to_owned()),
                    statements: vec![ChangeProposalStatementDraft {
                        sql_template: "UPDATE employees SET name = name WHERE employee_id = 1"
                            .to_owned(),
                        binds: Vec::new(),
                        unit: None,
                        commit: Some(false),
                        capture_dbms_output: None,
                        stored_verdict: None,
                    }],
                    stored_verdict: None,
                },
                "subject-sha256:test".to_owned(),
            )
            .expect("proposal mutation");

        history
            .record_snapshot(SourceSnapshotDraft {
                profile: "dev".to_owned(),
                owner: "app".to_owned(),
                owner_quoted: false,
                name: "p".to_owned(),
                name_quoted: false,
                object_type: "procedure".to_owned(),
                target_identity_sha256: crate::source_history::source_identity_sha256(
                    "APP",
                    "P",
                    "PROCEDURE",
                ),
                source_kind: "all_source".to_owned(),
                source: "CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END;".to_owned(),
                proposal_id: "cp-1".to_owned(),
                statement_id: "stmt-1".to_owned(),
                statement_sql_sha256: "sha256:stmt".to_owned(),
                lane_id: Some("operator".to_owned()),
                subject_id_hash: "subject-sha256:test".to_owned(),
            })
            .expect("source-history mutation");
    }

    #[test]
    fn owner_serializes_concurrent_file_store_instances_without_temp_collisions() {
        let root = test_root("shared-owner-concurrency");
        let store = FileStore::open(&root).expect("service store");
        let owner = store.acquire_service_owner("serve").expect("service owner");
        let id = StoreId::from_safe_segment("shared").expect("safe id");

        let threads: Vec<_> = (0..16)
            .map(|index| {
                let root = root.clone();
                let owner = owner.clone();
                let id = id.clone();
                thread::spawn(move || {
                    let store = FileStore::open(root).expect("thread store");
                    store
                        .write_atomic(
                            &owner,
                            "concurrent",
                            &id,
                            "json",
                            format!("{{\"writer\":{index}}}").as_bytes(),
                        )
                        .expect("serialized write")
                })
            })
            .collect();
        for thread in threads {
            thread.join().expect("writer thread");
        }

        let final_path = store
            .path_for("concurrent", &id, "json")
            .expect("final path");
        let final_bytes = fs::read(&final_path).expect("final bytes");
        serde_json::from_slice::<serde_json::Value>(&final_bytes).expect("whole JSON write");
        let leftovers = fs::read_dir(final_path.parent().expect("collection dir"))
            .expect("read collection")
            .filter_map(std::result::Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().contains(".tmp."))
            .count();
        assert_eq!(leftovers, 0, "atomic writes must not strand temp files");
    }

    #[test]
    fn service_lock_subprocess_holder() {
        let Some(root) = std::env::var_os(LOCK_HELPER_ROOT_ENV) else {
            return;
        };
        let ready = std::env::var_os(LOCK_HELPER_READY_ENV).expect("helper ready path");
        let store = FileStore::open(root).expect("helper store");
        let _lock = store
            .acquire_service_owner("subprocess-holder")
            .expect("helper service lock");
        let ready = PathBuf::from(ready);
        fs::write(&ready, b"ready\n").expect("publish helper readiness");
        // Directory fsync is a Unix concept and a no-op elsewhere. Doing it
        // inline via `File::open(dir).sync_all()` panics on Windows, where a
        // directory handle needs `FILE_FLAG_BACKUP_SEMANTICS` that
        // `std::fs::File::open` never sets. That panic would unwind this helper,
        // drop the service lock, and release the OS lock *after* the readiness
        // file already exists — letting the parent contender win a lock it must
        // be excluded from. Route the durability step through the same
        // cross-platform helper the store itself uses (see `fsync_dir`).
        fsync_dir(ready.parent().expect("ready parent")).expect("fsync helper readiness");
        loop {
            thread::sleep(Duration::from_secs(60));
        }
    }

    #[test]
    fn service_lock_recovers_after_holder_process_is_killed() {
        let root = test_root("crash-recovery");
        let contender = FileStore::open(&root).expect("contender store");

        // Ten crash/restart cycles exercise the exact workload at 10x the
        // original reproducer, not merely a clean-drop happy path.
        for round in 0..10 {
            let ready = root.with_extension(format!("ready-{round}"));
            let mut child = Command::new(std::env::current_exe().expect("test executable"))
                .arg("--exact")
                .arg("file_store::tests::service_lock_subprocess_holder")
                .arg("--nocapture")
                .env(LOCK_HELPER_ROOT_ENV, &root)
                .env(LOCK_HELPER_READY_ENV, &ready)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .expect("spawn service-lock holder");

            let deadline = Instant::now() + Duration::from_secs(10);
            while !ready.exists() && Instant::now() < deadline {
                if let Some(status) = child.try_wait().expect("poll helper") {
                    panic!("service-lock helper exited before readiness: {status}");
                }
                thread::sleep(Duration::from_millis(10));
            }
            if !ready.exists() {
                let _ = child.kill();
                let _ = child.wait();
                panic!("service-lock helper did not become ready");
            }

            let live_contender_was_excluded = matches!(
                contender.acquire_service_owner("live-contender"),
                Err(FileStoreError::Locked)
            );

            child
                .kill()
                .expect("forcibly terminate service-lock holder");
            child.wait().expect("reap service-lock holder");
            assert!(
                live_contender_was_excluded,
                "a second process must not acquire while the holder is live"
            );
            let recovered = contender
                .acquire_service_owner("post-crash-owner")
                .expect("process death must release the service lock immediately");
            drop(recovered);
        }
    }

    #[test]
    fn service_lock_initialization_failure_releases_os_lock() {
        let store = FileStore::open(test_root("partial-lock-init")).expect("store");
        let error = match store
            .acquire_service_owner_with_metadata("failing-owner", |_file, _owner| {
                Err(std::io::Error::other("injected metadata failure"))
            }) {
            Ok(_) => panic!("metadata initialization must fail"),
            Err(error) => error,
        };
        assert!(matches!(error, FileStoreError::Io(_)));

        let recovered = store
            .acquire_service_owner("recovered-owner")
            .expect("partial initialization must not leave a permanent lock");
        drop(recovered);
    }

    #[cfg(unix)]
    #[test]
    fn service_lock_initialization_failure_releases_a_duplicated_open_file_description() {
        let store = FileStore::open(test_root("partial-lock-init-duplicated-fd")).expect("store");
        let duplicated_descriptor = Arc::new(std::sync::Mutex::new(None::<File>));
        let duplicate_for_failure = Arc::clone(&duplicated_descriptor);

        let error =
            match store.acquire_service_owner_with_metadata("failing-owner", move |file, _owner| {
                // `try_clone` is `dup(2)`: it shares the lock's open file
                // description exactly like the transient child descriptor in
                // the fork-to-exec window that exposed this flake.
                *duplicate_for_failure.lock().expect("duplicate slot") = Some(file.try_clone()?);
                Err(std::io::Error::other("injected metadata failure"))
            }) {
                Ok(_) => panic!("metadata initialization must fail"),
                Err(error) => error,
            };
        assert!(matches!(error, FileStoreError::Io(_)));

        let recovered = store.acquire_service_owner("recovered-owner").expect(
            "initialization failure must explicitly unlock even while a duplicated descriptor lives",
        );
        drop(recovered);
        drop(duplicated_descriptor.lock().expect("duplicate slot").take());
    }

    #[test]
    fn old_lock_drop_does_not_unlink_replacement_lock() {
        let store = FileStore::open(test_root("replacement-identity")).expect("store");
        let old_lock = store.acquire_service_owner("old-owner").expect("old lock");
        let lock_path = store.root().join(SERVICE_LOCK_FILE);
        let displaced_path = store.root().join(".service.lock.displaced");
        fs::rename(&lock_path, &displaced_path).expect("displace old lock pathname");

        let replacement = store
            .acquire_service_owner("replacement-owner")
            .expect("replacement lock");
        drop(old_lock);

        assert!(
            lock_path.exists(),
            "dropping an old handle must not unlink a replacement pathname"
        );
        assert!(
            matches!(
                store.acquire_service_owner("third-owner"),
                Err(FileStoreError::Locked)
            ),
            "the replacement must continue excluding a third writer"
        );
        drop(replacement);
    }

    #[test]
    fn jsonl_recovery_repairs_torn_tail_and_rebuilds_index() {
        let store = FileStore::open(test_root("jsonl")).expect("store");
        let lock = store.acquire_service_owner("test").expect("lock");
        let id = StoreId::from_safe_segment("metrics").expect("id");
        let path = store.path_for("metrics", &id, "jsonl").expect("path");
        ensure_private_dir(path.parent().expect("parent")).expect("metrics dir");
        create_new_private_file(&path)
            .expect("create private log")
            .write_all(b"{\"seq\":1}\n{\"seq\":2}")
            .expect("write torn jsonl fixture");

        let recovered = store
            .recover_jsonl(&lock, "metrics", &id)
            .expect("recover jsonl");
        assert_eq!(recovered.repaired_tail_bytes, 9);
        assert_eq!(recovered.index.records.len(), 1);
        assert_eq!(
            recovered.index.records[0],
            JsonlRecord { offset: 0, len: 10 }
        );
        assert_eq!(
            fs::read_to_string(&path).expect("read repaired jsonl"),
            "{\"seq\":1}\n"
        );
    }

    #[test]
    fn jsonl_append_fsyncs_complete_single_line_records() {
        let store = FileStore::open(test_root("append-jsonl")).expect("store");
        let lock = store.acquire_service_owner("test").expect("lock");
        let id = StoreId::from_safe_segment("intents").expect("id");

        let path = store
            .append_jsonl(&lock, "write-intents", &id, br#"{"seq":1}"#)
            .expect("append first record");
        store
            .append_jsonl(&lock, "write-intents", &id, br#"{"seq":2}"#)
            .expect("append second record");
        assert_eq!(
            fs::read_to_string(&path).expect("read jsonl"),
            "{\"seq\":1}\n{\"seq\":2}\n"
        );
        assert!(matches!(
            store.append_jsonl(&lock, "write-intents", &id, b"{\"seq\":3}\n"),
            Err(FileStoreError::InvalidJsonlRecord)
        ));
    }

    /// An append-mode handle must still be authenticatable by inspecting the
    /// descriptor itself. This is the Windows `windows_by_handle` regression
    /// (bead oraclemcp-vzui): `authenticate_private_file` reads `metadata()` and
    /// `number_of_links()` off this handle, and on Windows those need
    /// `FILE_READ_ATTRIBUTES`. An append-only open lacks it (→ `ERROR_ACCESS_DENIED`,
    /// os error 5), so `open_append_private_file` requests read access. The
    /// assertion runs on every platform and pins the whole inspection path; it
    /// is the durable-append surface (write-intent log, metrics, source history)
    /// that fails on Windows when it regresses.
    #[test]
    fn append_handle_is_authenticatable_from_its_own_descriptor() {
        let store = FileStore::open(test_root("append-authenticates")).expect("store");
        let dir = store
            .collection_dir("write-intents")
            .expect("collection dir");
        let path = dir.join("record.jsonl");

        let (file, created) = open_append_private_file(&path).expect("open append handle");
        assert!(created);
        // The inspection `append_jsonl` performs before its first write must
        // succeed on this handle — this is precisely `metadata()` +
        // `number_of_links()` that ERROR_ACCESS_DENIED on a read-attributes-less
        // append handle on Windows.
        authenticate_private_file(&file, &path)
            .expect("an append handle must be authenticatable from its own descriptor");
        file.metadata()
            .expect("append handle metadata must be readable (FILE_READ_ATTRIBUTES)");
    }

    #[test]
    fn retention_prunes_metrics_but_never_audit() {
        let store = FileStore::open(test_root("retention")).expect("store");
        let lock = store.acquire_service_owner("test").expect("lock");
        for i in 0..3 {
            let id = StoreId::from_safe_segment(format!("snap-{i}")).expect("id");
            store
                .write_atomic(&lock, "metrics", &id, "json", format!("{i}\n").as_bytes())
                .expect("write metric snapshot");
            thread::sleep(Duration::from_millis(2));
        }

        let report = store
            .prune_collection(&lock, "metrics", 1, RetentionClass::Prunable)
            .expect("prune metrics");
        assert_eq!(report.removed, 2);
        assert_eq!(report.retained, 1);

        let audit_id = StoreId::from_safe_segment("audit").expect("id");
        store
            .write_atomic(&lock, "audit", &audit_id, "jsonl", b"{}\n")
            .expect("write audit fixture");
        assert!(
            matches!(
                store.prune_collection(&lock, "audit", 0, RetentionClass::Audit),
                Err(FileStoreError::AuditNotPrunable)
            ),
            "audit retention must fail closed"
        );
        assert!(
            store
                .path_for("audit", &audit_id, "jsonl")
                .expect("audit path")
                .exists(),
            "audit file remains after refused prune"
        );
    }

    // Bead oraclemcp-siry. A same-UID actor who can write the state directory
    // must not be able to turn lock acquisition into a write to a file of their
    // choosing. Each test asserts the victim's bytes SURVIVE — refusing with the
    // right error but still truncating would be a passing test and a live bug.

    const VICTIM_BYTES: &[u8] = b"victim-content-must-survive";

    #[cfg(unix)]
    #[test]
    fn service_lock_refuses_a_symlinked_sidecar_without_touching_the_target() {
        let root = test_root("lock-symlink");
        let store = FileStore::open(root.clone()).expect("store");
        let victim = root.join("victim.txt");
        fs::write(&victim, VICTIM_BYTES).expect("plant victim");
        let lock_path = root.join(SERVICE_LOCK_FILE);
        let _ = fs::remove_file(&lock_path);
        std::os::unix::fs::symlink(&victim, &lock_path).expect("plant symlink sidecar");

        let error = match store.acquire_service_owner("attacked-owner") {
            Ok(_) => panic!("a symlinked lock sidecar must be refused"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a symlinked sidecar is a path-safety refusal, not generic io: {error:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim still readable"),
            VICTIM_BYTES,
            "the symlink target must never be truncated or written"
        );
    }

    #[cfg(unix)]
    #[test]
    fn service_lock_refuses_a_hard_linked_sidecar_without_touching_the_target() {
        let root = test_root("lock-hardlink");
        let store = FileStore::open(root.clone()).expect("store");
        let victim = root.join("victim.txt");
        fs::write(&victim, VICTIM_BYTES).expect("plant victim");
        let lock_path = root.join(SERVICE_LOCK_FILE);
        let _ = fs::remove_file(&lock_path);
        // O_NOFOLLOW does not refuse a hard link: it shares the victim's inode,
        // so truncating "our" lock would truncate theirs.
        fs::hard_link(&victim, &lock_path).expect("plant hard-linked sidecar");

        let error = match store.acquire_service_owner("attacked-owner") {
            Ok(_) => panic!("a hard-linked lock sidecar must be refused"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a hard-linked sidecar is a path-safety refusal, not generic io: {error:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim still readable"),
            VICTIM_BYTES,
            "a shared inode must never be truncated or written"
        );
    }

    #[cfg(unix)]
    #[test]
    fn service_lock_refuses_a_non_regular_sidecar() {
        let root = test_root("lock-fifo");
        let store = FileStore::open(root.clone()).expect("store");
        let lock_path = root.join(SERVICE_LOCK_FILE);
        let _ = fs::remove_file(&lock_path);
        // A FIFO would divert the metadata write to whoever is reading it.
        // mkfifo via the shell keeps this test free of an unsafe libc call.
        let made = Command::new("mkfifo")
            .arg(&lock_path)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if !made {
            eprintln!("skipping: mkfifo unavailable");
            return;
        }

        let error = match store.acquire_service_owner("attacked-owner") {
            Ok(_) => panic!("a non-regular lock sidecar must be refused"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a fifo sidecar is a path-safety refusal, not generic io: {error:?}"
        );
    }

    // Windows counterpart of the refusals above (bead oraclemcp-7oaa). Same
    // attack, different primitive: a reparse point instead of a symlink, and a
    // hard link that — unlike the symlink — needs NO privilege to plant, which
    // makes it the more reachable of the two on Windows.
    #[cfg(windows)]
    #[test]
    fn service_lock_refuses_a_hard_linked_sidecar_without_touching_the_target() {
        let root = test_root("win-lock-hardlink");
        let store = FileStore::open(root.clone()).expect("store");
        let victim = root.join("victim.txt");
        fs::write(&victim, VICTIM_BYTES).expect("plant victim");
        let lock_path = root.join(SERVICE_LOCK_FILE);
        let _ = fs::remove_file(&lock_path);
        // NTFS hard links need no privilege and no Developer Mode: this is
        // plantable by any same-user actor who can write the state directory.
        fs::hard_link(&victim, &lock_path).expect("plant hard-linked sidecar");

        let error = match store.acquire_service_owner("attacked-owner") {
            Ok(_) => panic!("a hard-linked lock sidecar must be refused on Windows"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a hard-linked sidecar is a path-safety refusal, not generic io: {error:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim still readable"),
            VICTIM_BYTES,
            "a shared file must never be truncated or written"
        );
    }

    #[cfg(windows)]
    #[test]
    fn service_lock_refuses_a_reparse_point_sidecar_without_touching_the_target() {
        let root = test_root("win-lock-reparse");
        let store = FileStore::open(root.clone()).expect("store");
        let victim = root.join("victim.txt");
        fs::write(&victim, VICTIM_BYTES).expect("plant victim");
        let lock_path = root.join(SERVICE_LOCK_FILE);
        let _ = fs::remove_file(&lock_path);

        // Creating a file symlink needs SeCreateSymbolicLinkPrivilege or
        // Developer Mode. Skipping when we cannot plant one keeps the suite
        // honest on a stock runner -- but the privilege default is NOT the
        // boundary this refusal rests on, which is exactly why the hard-link
        // test above carries the load.
        if std::os::windows::fs::symlink_file(&victim, &lock_path).is_err() {
            eprintln!(
                "SKIP service_lock_refuses_a_reparse_point_sidecar: this runner cannot create \
                 a file symlink (no SeCreateSymbolicLinkPrivilege / Developer Mode)"
            );
            return;
        }

        let error = match store.acquire_service_owner("attacked-owner") {
            Ok(_) => panic!("a reparse-point lock sidecar must be refused on Windows"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a reparse-point sidecar is a path-safety refusal, not generic io: {error:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim still readable"),
            VICTIM_BYTES,
            "the reparse-point target must never be truncated or written"
        );
    }

    #[cfg(windows)]
    #[test]
    fn jsonl_append_refuses_a_hard_linked_target_without_writing_it() {
        // The append path (bead oraclemcp-em39) carries audit-chain records, so
        // a followed link would append service records into the victim. Same
        // Windows gap as the lock sidecar, same refusal.
        let store = FileStore::open(test_root("win-jsonl-append-hardlink")).expect("store");
        let lock = store.acquire_service_owner("test").expect("lock");
        let id = StoreId::from_safe_segment("metrics").expect("id");
        let path = store.path_for("metrics", &id, "jsonl").expect("path");
        ensure_private_dir(path.parent().expect("parent")).expect("metrics dir");
        let victim = store.root().join("victim.txt");
        fs::write(&victim, VICTIM_BYTES).expect("plant victim");
        fs::hard_link(&victim, &path).expect("plant hard-linked jsonl target");

        let error = match store.append_jsonl(&lock, "metrics", &id, b"{\"seq\":1}") {
            Ok(_) => panic!("a hard-linked jsonl target must be refused on Windows"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a hard-linked append target is a path-safety refusal: {error:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim readable"),
            VICTIM_BYTES,
            "service records must never be appended into a shared file"
        );
    }

    #[cfg(unix)]
    #[test]
    fn service_lock_survives_a_symlink_swap_race() {
        // The refusal must hold under a concurrent attacker swapping the sidecar
        // between a real file and a symlink: the open is no-follow, so there is
        // no inspect-then-open window to win. Either outcome is acceptable —
        // acquiring a genuine lock, or an UnsafePath refusal — but the victim
        // must never be written, and a follow must never be an Io error that
        // silently truncated it.
        let root = test_root("lock-symlink-race");
        let store = FileStore::open(root.clone()).expect("store");
        let victim = root.join("victim.txt");
        fs::write(&victim, VICTIM_BYTES).expect("plant victim");
        let lock_path = root.join(SERVICE_LOCK_FILE);

        let swap_path = lock_path.clone();
        let swap_victim = victim.clone();
        let stop = Arc::new(AtomicBool::new(false));
        let swapper_stop = Arc::clone(&stop);
        let swapper = thread::spawn(move || {
            while !swapper_stop.load(Ordering::Relaxed) {
                let _ = fs::remove_file(&swap_path);
                let _ = std::os::unix::fs::symlink(&swap_victim, &swap_path);
                let _ = fs::remove_file(&swap_path);
                let _ = fs::write(&swap_path, b"");
            }
        });

        for _ in 0..400 {
            match store.acquire_service_owner("racing-owner") {
                Ok(owner) => drop(owner),
                Err(FileStoreError::UnsafePath(_) | FileStoreError::Io(_)) => {}
                Err(other) => panic!("unexpected lock error under race: {other:?}"),
            }
            assert_eq!(
                fs::read(&victim).expect("victim still readable"),
                VICTIM_BYTES,
                "no interleaving may write through a symlinked sidecar"
            );
        }
        stop.store(true, Ordering::Relaxed);
        swapper.join().expect("swapper thread joins");
    }

    // Bead oraclemcp-em39. siry hardened the lock sidecar; the same
    // link-following class lived on the data path. These assert the victim's
    // bytes SURVIVE — a refusal that still appended or shortened would be a
    // passing test and a live bug.

    #[cfg(unix)]
    #[test]
    fn jsonl_append_refuses_a_symlinked_target_without_writing_it() {
        let store = FileStore::open(test_root("jsonl-append-symlink")).expect("store");
        let lock = store.acquire_service_owner("test").expect("lock");
        let id = StoreId::from_safe_segment("metrics").expect("id");
        let path = store.path_for("metrics", &id, "jsonl").expect("path");
        ensure_private_dir(path.parent().expect("parent")).expect("metrics dir");
        let victim = store.root().join("victim.txt");
        fs::write(&victim, VICTIM_BYTES).expect("plant victim");
        std::os::unix::fs::symlink(&victim, &path).expect("plant symlinked jsonl");

        let error = match store.append_jsonl(&lock, "metrics", &id, b"{\"seq\":1}") {
            Ok(_) => panic!("a symlinked jsonl target must be refused"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a symlinked append target is a path-safety refusal: {error:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim readable"),
            VICTIM_BYTES,
            "service records must never be appended into a symlink target"
        );
    }

    #[cfg(unix)]
    #[test]
    fn jsonl_append_refuses_a_hard_linked_target_without_writing_it() {
        let store = FileStore::open(test_root("jsonl-append-hardlink")).expect("store");
        let lock = store.acquire_service_owner("test").expect("lock");
        let id = StoreId::from_safe_segment("metrics").expect("id");
        let path = store.path_for("metrics", &id, "jsonl").expect("path");
        ensure_private_dir(path.parent().expect("parent")).expect("metrics dir");
        let victim = store.root().join("victim.txt");
        fs::write(&victim, VICTIM_BYTES).expect("plant victim");
        fs::hard_link(&victim, &path).expect("plant hard-linked jsonl");

        let error = match store.append_jsonl(&lock, "metrics", &id, b"{\"seq\":1}") {
            Ok(_) => panic!("a hard-linked jsonl target must be refused"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a hard-linked append target is a path-safety refusal: {error:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim readable"),
            VICTIM_BYTES,
            "a shared inode must never receive service records"
        );
    }

    #[cfg(any(unix, windows))]
    #[test]
    fn jsonl_recovery_refuses_a_hard_linked_target_without_shortening_it() {
        let store = FileStore::open(test_root("jsonl-recover-hardlink")).expect("store");
        let lock = store.acquire_service_owner("test").expect("lock");
        let id = StoreId::from_safe_segment("metrics").expect("id");
        let path = store.path_for("metrics", &id, "jsonl").expect("path");
        ensure_private_dir(path.parent().expect("parent")).expect("metrics dir");
        let victim = store.root().join("victim.txt");
        // The torn tail makes an unchecked recovery shorten the victim.
        fs::write(&victim, b"{\"seq\":1}\n{\"seq\":2}").expect("plant victim");
        let before = fs::read(&victim).expect("victim readable");
        fs::hard_link(&victim, &path).expect("plant hard-linked jsonl");

        let error = store
            .recover_jsonl(&lock, "metrics", &id)
            .expect_err("a hard-linked recovery target must be refused");
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a hard-linked recovery target is a path-safety refusal: {error:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim readable"),
            before,
            "tail repair must never shorten a shared inode"
        );
    }

    #[cfg(unix)]
    #[test]
    fn jsonl_recovery_refuses_a_symlinked_target_without_shortening_it() {
        let store = FileStore::open(test_root("jsonl-recover-symlink")).expect("store");
        let lock = store.acquire_service_owner("test").expect("lock");
        let id = StoreId::from_safe_segment("metrics").expect("id");
        let path = store.path_for("metrics", &id, "jsonl").expect("path");
        ensure_private_dir(path.parent().expect("parent")).expect("metrics dir");
        let victim = store.root().join("victim.txt");
        // A torn tail is what makes recovery call set_len; without the fix that
        // shortening lands on the victim.
        fs::write(&victim, b"{\"seq\":1}\n{\"seq\":2}").expect("plant victim");
        let before = fs::read(&victim).expect("victim readable");
        std::os::unix::fs::symlink(&victim, &path).expect("plant symlinked jsonl");

        let error = match store.recover_jsonl(&lock, "metrics", &id) {
            Ok(_) => panic!("a symlinked recovery target must be refused"),
            Err(error) => error,
        };
        assert!(
            matches!(error, FileStoreError::UnsafePath(_)),
            "a symlinked recovery target is a path-safety refusal: {error:?}"
        );
        assert_eq!(
            fs::read(&victim).expect("victim readable"),
            before,
            "tail repair must never shorten a symlink target"
        );
    }
}
