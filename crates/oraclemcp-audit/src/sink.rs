//! Out-of-band durable audit sinks + the fsync-before-execute [`Auditor`]
//! (plan §5.13).
//!
//! **The sink is out-of-band on purpose** — an append-only local file, *never*
//! the Oracle session that runs the audited statement: an INSERT on that
//! connection would share the statement's transaction, so any ROLLBACK (the
//! savepoint preview, the cancel-rollback, an error) would erase the audit row,
//! violating "logged before it runs." For `Guarded`/`Destructive`/escalation
//! calls the record is fsynced *before* the statement executes (at-least-once
//! log, at-most-once execute); pure reads may use a batched group-commit flush.

use std::fs::{File, OpenOptions, TryLockError};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};

#[cfg(any(unix, windows))]
use std::path::Component;

use parking_lot::Mutex;
use thiserror::Error;

#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};

#[cfg(any(unix, windows))]
use cap_fs_ext::{FollowSymlinks, OpenOptionsFollowExt as _};
#[cfg(unix)]
use cap_std::ambient_authority;
#[cfg(any(unix, windows))]
use cap_std::fs::Dir as CapDir;
#[cfg(any(unix, windows))]
use cap_std::fs::OpenOptions as CapOpenOptions;
#[cfg(unix)]
use cap_std::fs::OpenOptionsExt as CapOpenOptionsExt;

#[cfg(windows)]
use std::os::windows::fs::OpenOptionsExt;

use crate::anchor::{AnchorFile, ChainAnchor};
use crate::keyring::AuditKeyring;
use crate::record::{
    AuditCorrelation, AuditEntryDraft, AuditFailureCause, AuditFailureCauseError,
    AuditImpactBinding, AuditRecord, AuditVerdictCertificate, BoundAuditVerdictCertificate,
    GENESIS_HASH, SigningKey,
};
use crate::rekor::{AsyncRekorAnchor, AuditChainHead};
use crate::verify::{BrokenReason, ChainVerifier, JsonlError, JsonlReader, VerifyOutcome};

/// Stable identity of an already-open filesystem object. Comparing identities
/// from the open handles (rather than path strings) catches symlink, hard-link,
/// case-folding, and mount aliases without a check/open race.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct OpenFileIdentity {
    volume: u64,
    file: u64,
}

#[cfg(unix)]
pub(crate) fn open_file_identity(file: &File) -> std::io::Result<OpenFileIdentity> {
    use std::os::unix::fs::MetadataExt;

    let metadata = file.metadata()?;
    Ok(OpenFileIdentity {
        volume: metadata.dev(),
        file: metadata.ino(),
    })
}

#[cfg(unix)]
#[cfg_attr(unix, allow(dead_code))]
fn metadata_identity(metadata: &std::fs::Metadata) -> std::io::Result<OpenFileIdentity> {
    use std::os::unix::fs::MetadataExt as _;

    Ok(OpenFileIdentity {
        volume: metadata.dev(),
        file: metadata.ino(),
    })
}

#[cfg(windows)]
fn metadata_identity(metadata: &std::fs::Metadata) -> std::io::Result<OpenFileIdentity> {
    use std::os::windows::fs::MetadataExt as _;

    let volume = metadata.volume_serial_number().ok_or_else(|| {
        std::io::Error::other("filesystem did not provide a volume serial number")
    })?;
    let file_index = metadata
        .file_index()
        .ok_or_else(|| std::io::Error::other("filesystem did not provide a file index"))?;
    Ok(OpenFileIdentity {
        volume: u64::from(volume),
        file: file_index,
    })
}

#[cfg(not(any(unix, windows)))]
fn metadata_identity(_metadata: &std::fs::Metadata) -> std::io::Result<OpenFileIdentity> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "filesystem identity is unavailable on this platform",
    ))
}

/// Identity reached by a path lookup. This is used only for early alias
/// classification; callers must still perform a no-follow descriptor open
/// before any read or write.
#[cfg(not(any(unix, windows)))]
pub(crate) fn path_identity(path: &Path) -> std::io::Result<OpenFileIdentity> {
    metadata_identity(&std::fs::metadata(path)?)
}

/// Stable identity for metadata obtained through an already-held audit
/// directory capability.  Callers must not fall back to resolving a raw path
/// after a no-follow parent walk just to perform this comparison.
#[cfg(unix)]
pub(crate) fn cap_metadata_identity(metadata: &cap_std::fs::Metadata) -> OpenFileIdentity {
    OpenFileIdentity {
        volume: cap_fs_ext::MetadataExt::dev(metadata),
        file: cap_fs_ext::MetadataExt::ino(metadata),
    }
}

#[cfg(windows)]
pub(crate) fn open_file_identity(file: &File) -> std::io::Result<OpenFileIdentity> {
    use std::os::windows::fs::MetadataExt;

    let metadata = file.metadata()?;
    let volume = metadata.volume_serial_number().ok_or_else(|| {
        std::io::Error::other("filesystem did not provide a volume serial number")
    })?;
    let file_index = metadata
        .file_index()
        .ok_or_else(|| std::io::Error::other("filesystem did not provide a file index"))?;
    Ok(OpenFileIdentity {
        volume: u64::from(volume),
        file: file_index,
    })
}

#[cfg(not(any(unix, windows)))]
pub(crate) fn open_file_identity(_file: &File) -> std::io::Result<OpenFileIdentity> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "open-file identity is unavailable on this platform",
    ))
}

/// Audit sink errors.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AuditError {
    /// An I/O error writing or flushing the sink.
    #[error("audit io error: {0}")]
    Io(String),
    /// Chain verification failed at the given sequence number.
    #[error("audit chain broken at seq {0}")]
    ChainBroken(u64),
    /// A previous append/flush failed or panicked after the next record may have
    /// reached the byte stream. The auditor is poisoned: it refuses further
    /// appends rather than re-issue that sequence number and fork the hash chain.
    /// Operator action (inspect/repair the audit log) is required.
    #[error("audit sink poisoned after uncertain append")]
    Poisoned,
    /// The verdict-certificate core hash is not canonical `sha256:<lowercase
    /// hex>`. Refuse it before an audit record can attest to an unverifiable
    /// certificate.
    #[error("invalid verdict certificate core hash")]
    InvalidVerdictCertificateCoreHash,
    /// An approval fingerprint was not a canonical SHA-256 digest.
    #[error("invalid impact binding digest")]
    InvalidImpactBinding,
    /// A failure cause failed the category-token/ORA-code redaction checks.
    #[error(transparent)]
    InvalidFailureCause(#[from] AuditFailureCauseError),
    /// A cause may only be attached to an entry whose outcome is FAILED.
    #[error("audit failure cause requires a FAILED outcome")]
    FailureCauseOnNonFailure,
    /// The configured sink cannot durably persist a certificate beside its
    /// signed record. Refuse rather than emit an uninspectable proof.
    #[error("audit sink cannot persist verdict certificates")]
    VerdictCertificatePersistenceUnsupported,
    /// The supplied certificate does not match the signed record the auditor
    /// just constructed, so it cannot become audit evidence.
    #[error("invalid verdict certificate evidence: {0}")]
    InvalidVerdictCertificateEvidence(String),
    /// Chain resume refused at startup: an existing audit log cannot seed a
    /// continuing hash chain without forking it or masking a truncation (a
    /// malformed tail, or a tail that contradicts the head anchor). The server
    /// must not start until an operator inspects/repairs the log — the message
    /// names the file and the repair path. See [`Auditor::resume_from`].
    #[error("audit chain resume refused: {0}")]
    ResumeRefused(String),
    /// A writable [`FileAuditSink`] could not take the exclusive advisory OS
    /// lock on the audit log because another oraclemcp instance already holds
    /// it (bead oraclemcp-mbu1). Two writers on one log would each resume from
    /// the same tail and both issue seq=N+1, FORKING the tamper-evident hash
    /// chain. The second instance fails closed at open time rather than forking.
    /// This is advisory `flock`/`LockFileEx`: a crashed holder releases the lock
    /// on process exit, so a clean restart re-acquires without operator action.
    #[error(
        "audit log {path} is locked by another oraclemcp instance{}; \
         refusing to fork the hash-chain",
        .holder_pid.map_or_else(String::new, |pid| format!(" (pid {pid})"))
    )]
    Locked {
        /// The audit log path whose lock is contended.
        path: String,
        /// The holding process id, if the lock sidecar recorded a readable one
        /// (best-effort operator hint; `None` when it could not be read).
        holder_pid: Option<u32>,
    },
}

fn is_canonical_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

/// An append-only, durable audit sink.
pub trait AuditSink: Send + Sync {
    /// Append one record. Implementations must write the full record before
    /// returning.
    fn append(&self, record: &AuditRecord) -> Result<(), AuditError>;
    /// Append a record together with its already-bound, redacted verdict
    /// certificate. Implementations that cannot preserve the pair must refuse:
    /// silently dropping evidence would make the audit-tail proof dishonest.
    fn append_with_verdict_certificate(
        &self,
        _record: &AuditRecord,
        _certificate: &BoundAuditVerdictCertificate,
    ) -> Result<(), AuditError> {
        Err(AuditError::VerdictCertificatePersistenceUnsupported)
    }
    /// Flush + fsync any buffered data to durable storage.
    fn flush(&self) -> Result<(), AuditError>;
}

/// The sidecar lock path for an audit log: `<audit path>.lock`. The advisory
/// OS lock is taken on this sibling file, never the data file itself, so the
/// lock is independent of the append fd and of the separate read fds that
/// `Auditor::resume_from` / `audit verify` open, and so the sidecar can carry
/// the holder pid as an operator hint on contention.
fn lock_path_for(audit_path: &Path) -> PathBuf {
    let mut path = audit_path.as_os_str().to_owned();
    path.push(".lock");
    PathBuf::from(path)
}

/// An exclusive advisory OS lock held for a writable audit sink's lifetime
/// (bead oraclemcp-mbu1). Acquired on the `<audit>.lock` sibling with
/// `File::try_lock` (`flock(LOCK_EX|LOCK_NB)` on Unix, `LockFileEx` on
/// Windows). A second oraclemcp opening the same log fails closed with
/// [`AuditError::Locked`] instead of silently forking the hash chain. The lock
/// releases on `Drop` (and, since it is an OS advisory lock tied to the open
/// file description, also on process exit — a crashed holder never permanently
/// wedges a restart).
struct AuditLogLock {
    file: File,
}

impl AuditLogLock {
    /// Take the exclusive advisory lock guarding writes to `audit_path`, or
    /// fail closed if another instance already holds it.
    #[cfg(not(unix))]
    fn acquire(audit_path: &Path) -> Result<(Self, bool), AuditError> {
        let lock_path = lock_path_for(audit_path);
        // Symlink-safe, private (0600), never-truncate-on-open sidecar: a
        // contender must not wipe the holder's recorded pid, and a pre-planted
        // symlink at the lock path must not redirect the truncate/pid write onto
        // another operator-writable file (bead oraclemcp-qa100 .15). The holder
        // truncates via `set_len(0)` only AFTER it owns the lock (below).
        let OpenedPrivateAuditFile { mut file, created } = open_private_lock_file(&lock_path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(AuditError::Locked {
                    path: audit_path.display().to_string(),
                    // The lock contender already holds an authenticated,
                    // no-follow descriptor for this exact sidecar. Reusing it
                    // avoids a second pathname lookup between validation and
                    // the best-effort PID hint, and bounds a maliciously large
                    // sidecar before returning the fail-closed contention
                    // error.
                    holder_pid: read_holder_pid(&mut file),
                });
            }
            Err(TryLockError::Error(e)) => {
                return Err(AuditError::Io(format!(
                    "cannot lock audit log {}: {e}",
                    audit_path.display()
                )));
            }
        }
        // We hold the lock. Record our pid so the NEXT contender can name us in
        // its fail-closed message. Best-effort: a failure here does not
        // surrender the lock (the lock is the fd's, not the file content's).
        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(file, "{}", std::process::id());
        Ok((AuditLogLock { file }, created))
    }

    /// Unix creation is relative to one retained parent capability, so a
    /// directory rename cannot send the lock and ledger into one directory and
    /// the required durability sync into another.
    #[cfg(unix)]
    fn acquire_at(parent: &HeldAuditParent, audit_path: &Path) -> Result<(Self, bool), AuditError> {
        let lock_path = lock_path_for(audit_path);
        let lock_name = audit_file_name(&lock_path)?;
        let OpenedPrivateAuditFile { mut file, created } =
            open_private_lock_file_at(parent, lock_name, &lock_path)?;
        match file.try_lock() {
            Ok(()) => {}
            Err(TryLockError::WouldBlock) => {
                return Err(AuditError::Locked {
                    path: audit_path.display().to_string(),
                    holder_pid: read_holder_pid(&mut file),
                });
            }
            Err(TryLockError::Error(e)) => {
                return Err(AuditError::Io(format!(
                    "cannot lock audit log {}: {e}",
                    audit_path.display()
                )));
            }
        }
        let _ = file.set_len(0);
        let _ = file.seek(SeekFrom::Start(0));
        let _ = writeln!(file, "{}", std::process::id());
        Ok((AuditLogLock { file }, created))
    }
}

impl Drop for AuditLogLock {
    fn drop(&mut self) {
        // The OS releases the advisory lock when this fd closes (and on process
        // exit), so this explicit unlock is belt-and-braces for a prompt,
        // well-documented release on clean shutdown.
        let _ = self.file.unlock();
    }
}

/// What a read-only probe of an audit log's writer lock found.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuditLockProbe {
    /// No lock sidecar exists: no instance has opened this log for writing.
    Absent,
    /// The sidecar exists and no instance holds the writer lock.
    Free,
    /// Another instance holds the writer lock; a writable open would fail
    /// with [`AuditError::Locked`].
    Held {
        /// The holder's pid, when the sidecar records a readable one.
        holder_pid: Option<u32>,
    },
}

/// Report whether another oraclemcp instance holds `audit_path`'s writer
/// lock, for `doctor` (#51). Never creates, writes or truncates anything: it
/// opens an existing lock sidecar read-only and no-follow (refusing a
/// non-regular one, so a FIFO cannot block it), and a successful shared
/// try-lock is released at once.
///
/// # Errors
/// [`AuditError::Io`] when the sidecar is not a private regular file or
/// cannot be inspected.
pub fn probe_audit_writer_lock(audit_path: &Path) -> Result<AuditLockProbe, AuditError> {
    let lock_path = lock_path_for(audit_path);
    reject_unsafe_existing(&lock_path)?;
    let mut options = OpenOptions::new();
    options.read(true);
    configure_no_follow(&mut options);
    let mut file = match options.open(&lock_path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(AuditLockProbe::Absent),
        Err(e) => {
            return Err(AuditError::Io(format!(
                "cannot inspect audit lock {}: {e}",
                lock_path.display()
            )));
        }
    };
    match file.try_lock_shared() {
        Ok(()) => {
            let _ = file.unlock();
            Ok(AuditLockProbe::Free)
        }
        Err(TryLockError::WouldBlock) => Ok(AuditLockProbe::Held {
            holder_pid: read_holder_pid(&mut file),
        }),
        Err(TryLockError::Error(e)) => Err(AuditError::Io(format!(
            "cannot probe audit lock {}: {e}",
            lock_path.display()
        ))),
    }
}

/// Read a PID previously written to an already-open lock sidecar descriptor.
/// Best-effort: any I/O or parse failure yields `None` (the contention message
/// just omits the PID). On Windows the holder's exclusive `LockFileEx` lock is
/// mandatory and blocks the contender descriptor read, so a PID hint is
/// legitimately absent there; the fail-closed refusal itself does not depend on
/// it.
const MAX_LOCK_HOLDER_PID_BYTES: u64 = 64;

fn read_holder_pid(file: &mut File) -> Option<u32> {
    file.seek(SeekFrom::Start(0)).ok()?;
    let mut contents = String::new();
    (&mut *file)
        .take(MAX_LOCK_HOLDER_PID_BYTES)
        .read_to_string(&mut contents)
        .ok()?;
    contents.trim().parse::<u32>().ok()
}

// Test-only observability for the parent-directory fsync (bead
// oraclemcp-g4xi). Thread-local so it is immune to other tests opening sinks
// in parallel: `fsync_parent_dir` runs synchronously on the caller's thread,
// so a test reads the count it caused and nothing else.
#[cfg(test)]
thread_local! {
    pub(crate) static PARENT_DIR_FSYNCS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

// The hook lands exactly between the historical stale path-existence probes
// and the secure opens. It proves that parent-directory durability follows
// the actual create outcome, rather than a pre-open pathname observation.
#[cfg(all(test, unix))]
thread_local! {
    static FILE_AUDIT_OPEN_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

// The second hook is deliberately after both child files have been securely
// opened but before their directory entry is made crash-durable. It proves a
// parent-directory rename cannot redirect the fsync to an attacker-selected
// replacement (bead oraclemcp-xoflp.5.31).
#[cfg(all(test, unix))]
thread_local! {
    static FILE_AUDIT_PARENT_SYNC_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

// This hook runs after the no-follow parent walk but before the descriptor used
// for its durability sync is derived.  It proves that deriving that descriptor
// never reopens a newly substituted configured pathname.
#[cfg(all(test, unix))]
thread_local! {
    static FILE_AUDIT_PARENT_HANDLE_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

// This hook runs only after `resume_from` has streamed the exact ledger
// descriptor but before it resolves the head anchor. It pins the historical
// parent-substitution gap: the anchor must come from the held parent, not an
// ordinary empty replacement installed at the configured path.
#[cfg(all(test, unix))]
thread_local! {
    static AUDIT_RESUME_ANCHOR_HOOK: std::cell::RefCell<Option<Box<dyn FnOnce()>>> =
        const { std::cell::RefCell::new(None) };
}

#[cfg(all(test, unix))]
pub(crate) fn set_file_audit_open_hook(hook: impl FnOnce() + 'static) {
    FILE_AUDIT_OPEN_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(all(test, unix))]
fn run_file_audit_open_hook() {
    FILE_AUDIT_OPEN_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(all(test, unix))]
fn set_file_audit_parent_sync_hook(hook: impl FnOnce() + 'static) {
    FILE_AUDIT_PARENT_SYNC_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(all(test, unix))]
fn set_file_audit_parent_handle_hook(hook: impl FnOnce() + 'static) {
    FILE_AUDIT_PARENT_HANDLE_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(all(test, unix))]
fn set_audit_resume_anchor_hook(hook: impl FnOnce() + 'static) {
    AUDIT_RESUME_ANCHOR_HOOK.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
}

#[cfg(all(test, unix))]
fn run_file_audit_parent_sync_hook() {
    FILE_AUDIT_PARENT_SYNC_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(all(test, unix))]
fn run_file_audit_parent_handle_hook() {
    FILE_AUDIT_PARENT_HANDLE_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(all(test, unix))]
fn run_audit_resume_anchor_hook() {
    AUDIT_RESUME_ANCHOR_HOOK.with(|slot| {
        if let Some(hook) = slot.borrow_mut().take() {
            hook();
        }
    });
}

#[cfg(all(unix, not(test)))]
fn run_file_audit_parent_sync_hook() {}

#[cfg(all(unix, not(test)))]
fn run_file_audit_parent_handle_hook() {}

#[cfg(not(all(test, unix)))]
fn run_audit_resume_anchor_hook() {}

#[cfg(not(all(test, unix)))]
fn run_file_audit_open_hook() {}

struct OpenedPrivateAuditFile {
    file: File,
    created: bool,
}

/// Normalize an audit directory without resolving any filesystem links.  The
/// subsequent capability walk owns each component with a no-follow open, so a
/// configured `..` path remains supported without giving a substituted parent
/// directory a chance to redirect the audit log.
#[cfg(unix)]
fn lexically_normalize_audit_directory(path: &Path) -> Result<PathBuf, AuditError> {
    let mut normalized = if path.is_absolute() {
        PathBuf::from("/")
    } else {
        std::env::current_dir().map_err(|error| {
            AuditError::Io(format!(
                "cannot determine the current directory while opening audit directory {}: {error}",
                path.display()
            ))
        })?
    };
    for component in path.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized = PathBuf::from("/"),
            Component::CurDir => {}
            Component::Normal(name) => normalized.push(name),
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(AuditError::Io(format!(
                        "audit directory {} escapes its filesystem root",
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(normalized)
}

/// Open every existing audit-directory component relative to a stable root
/// without following a symlink.  Holding the resulting capability keeps all
/// subsequent child operations bound to this exact directory even if its
/// configured pathname is replaced.
#[cfg(unix)]
#[derive(Debug)]
pub(crate) enum AuditDirectoryOpenError {
    /// A real component was absent. Anchor readers preserve the historical
    /// absent-sidecar result only for this precise outcome.
    Missing,
    /// A present component could not be opened safely.
    Rejected(AuditError),
}

#[cfg(unix)]
impl std::fmt::Display for AuditDirectoryOpenError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing => formatter.write_str("audit directory is missing"),
            Self::Rejected(error) => error.fmt(formatter),
        }
    }
}

#[cfg(unix)]
impl From<AuditDirectoryOpenError> for AuditError {
    fn from(error: AuditDirectoryOpenError) -> Self {
        match error {
            AuditDirectoryOpenError::Missing => Self::Io("audit directory is missing".to_owned()),
            AuditDirectoryOpenError::Rejected(error) => error,
        }
    }
}

#[cfg(unix)]
fn open_existing_audit_directory_nofollow(path: &Path) -> Result<CapDir, AuditDirectoryOpenError> {
    walk_audit_directory(
        path,
        AuditDirectoryWalk::NoFollow,
        rustix::process::geteuid().as_raw(),
    )
    .map(|(directory, _)| directory)
}

/// Resolve admitted system links only during the initial open. Callers retain
/// the physical path for subsequent strict no-follow identity checks.
#[cfg(unix)]
pub(crate) fn open_existing_audit_directory(
    path: &Path,
) -> Result<(CapDir, PathBuf), AuditDirectoryOpenError> {
    walk_audit_directory(
        path,
        AuditDirectoryWalk::Configured,
        rustix::process::geteuid().as_raw(),
    )
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum AuditDirectoryWalk {
    Configured,
    NoFollow,
    RootLinkTarget,
}

#[cfg(unix)]
fn trusted_audit_root_link(link_uid: u32, parent_uid: u32, parent_mode: u32) -> bool {
    // Symlink permission bits are not enforced on Unix. The containing
    // directory's ownership and permissions protect the link from replacement.
    link_uid == 0 && parent_uid == 0 && parent_mode & 0o022 == 0
}

#[cfg(unix)]
fn trusted_audit_root_target(uid: u32, mode: u32, final_component: bool) -> bool {
    uid == 0 && (mode & 0o022 == 0 || (final_component && mode & 0o1000 != 0))
}

#[cfg(unix)]
fn private_audit_sticky_child(uid: u32, mode: u32, expected_uid: u32) -> bool {
    uid == expected_uid && mode & 0o777 == 0o700
}

#[cfg(unix)]
fn walk_audit_directory(
    path: &Path,
    policy: AuditDirectoryWalk,
    expected_uid: u32,
) -> Result<(CapDir, PathBuf), AuditDirectoryOpenError> {
    use cap_fs_ext::DirExt as _;
    use cap_std::fs::MetadataExt as _;

    // A target must be walked before interpreting `..`: lexical cancellation
    // could otherwise hide an extra symlink in e.g. `link/../directory`.
    let normalized = if policy == AuditDirectoryWalk::RootLinkTarget {
        path.to_path_buf()
    } else {
        lexically_normalize_audit_directory(path).map_err(AuditDirectoryOpenError::Rejected)?
    };
    let rejected = |detail: String| {
        AuditDirectoryOpenError::Rejected(AuditError::Io(format!(
            "audit directory {} contains an unsafe or unreadable component: {detail}",
            path.display()
        )))
    };
    let mut current = CapDir::open_ambient_dir("/", ambient_authority()).map_err(|error| {
        AuditDirectoryOpenError::Rejected(AuditError::Io(format!(
            "cannot open audit directory root while resolving {}: {error}",
            path.display()
        )))
    })?;
    if policy == AuditDirectoryWalk::RootLinkTarget {
        let root = current
            .dir_metadata()
            .map_err(|e| rejected(e.to_string()))?;
        if !trusted_audit_root_target(root.uid(), root.mode(), false) {
            return Err(rejected("filesystem root is not trusted".to_owned()));
        }
    }
    let mut physical = PathBuf::from("/");
    let mut target_parents = Vec::new();
    let mut require_private_child = false;
    let mut components = normalized.components().peekable();
    while let Some(component) = components.next() {
        if component == Component::ParentDir {
            if !physical.pop() {
                return Err(rejected(
                    "system symlink target escapes its filesystem root".to_owned(),
                ));
            }
            current = target_parents
                .pop()
                .ok_or_else(|| rejected("system symlink target has no held parent".to_owned()))?;
            continue;
        }
        let Component::Normal(name) = component else {
            continue;
        };
        let next = match current.open_dir_nofollow(name) {
            Ok(next) => {
                physical.push(name);
                next
            }
            Err(error) => {
                let link = current.symlink_metadata(name).ok();
                let Some(link) = link.filter(|metadata| metadata.file_type().is_symlink()) else {
                    return if error.kind() == std::io::ErrorKind::NotFound {
                        Err(AuditDirectoryOpenError::Missing)
                    } else {
                        Err(rejected(error.to_string()))
                    };
                };
                if policy != AuditDirectoryWalk::Configured || require_private_child {
                    return Err(rejected(
                        "symlink is not an admitted system ancestor".to_owned(),
                    ));
                }
                let parent = current
                    .dir_metadata()
                    .map_err(|e| rejected(e.to_string()))?;
                if !trusted_audit_root_link(link.uid(), parent.uid(), parent.mode()) {
                    return Err(rejected(
                        "symlink or its containing directory is not root-trusted".to_owned(),
                    ));
                }
                let target = current
                    .read_link_contents(name)
                    .map_err(|e| rejected(e.to_string()))?;
                let target = if target.is_absolute() {
                    target
                } else {
                    physical.join(target)
                };
                let (target_directory, target_path) =
                    walk_audit_directory(&target, AuditDirectoryWalk::RootLinkTarget, expected_uid)
                        .map_err(|e| rejected(format!("unsafe system symlink target: {e}")))?;
                let visible = current
                    .symlink_metadata(name)
                    .map_err(|e| rejected(e.to_string()))?;
                let parent_after = current
                    .dir_metadata()
                    .map_err(|e| rejected(e.to_string()))?;
                if (link.dev(), link.ino()) != (visible.dev(), visible.ino())
                    || !visible.file_type().is_symlink()
                    || !trusted_audit_root_link(
                        visible.uid(),
                        parent_after.uid(),
                        parent_after.mode(),
                    )
                {
                    return Err(rejected(
                        "system symlink changed while opening its target".to_owned(),
                    ));
                }
                let target_metadata = target_directory
                    .dir_metadata()
                    .map_err(|e| rejected(e.to_string()))?;
                if !trusted_audit_root_target(target_metadata.uid(), target_metadata.mode(), true) {
                    return Err(rejected(
                        "system symlink target is not root-trusted".to_owned(),
                    ));
                }
                require_private_child = target_metadata.mode() & 0o022 != 0;
                physical = target_path;
                current = target_directory;
                continue;
            }
        };
        let metadata = next.dir_metadata().map_err(|e| rejected(e.to_string()))?;
        if require_private_child
            && !private_audit_sticky_child(metadata.uid(), metadata.mode(), expected_uid)
        {
            return Err(rejected(
                "sticky system target requires an owned 0700 child directory".to_owned(),
            ));
        }
        require_private_child = false;
        if policy == AuditDirectoryWalk::RootLinkTarget
            && !trusted_audit_root_target(
                metadata.uid(),
                metadata.mode(),
                components.peek().is_none(),
            )
        {
            return Err(rejected(
                "system symlink target has an untrusted ancestor".to_owned(),
            ));
        }
        if policy == AuditDirectoryWalk::RootLinkTarget {
            target_parents.push(current);
        }
        current = next;
    }
    if require_private_child {
        return Err(rejected(
            "sticky system target requires a private child directory".to_owned(),
        ));
    }
    Ok((current, physical))
}

/// Fail closed if a configured audit parent was replaced after it was opened.
/// The comparison is against another no-follow component walk, never a fresh
/// ambient pathname open that could accept a redirected parent.
#[cfg(unix)]
pub(crate) fn authenticate_held_audit_directory(
    held: &CapDir,
    configured_path: &Path,
) -> Result<(), AuditError> {
    let current =
        open_existing_audit_directory_nofollow(configured_path).map_err(AuditError::from)?;
    let held_metadata = held.dir_metadata().map_err(|error| {
        AuditError::Io(format!(
            "cannot stat held audit directory {}: {error}",
            configured_path.display()
        ))
    })?;
    let current_metadata = current.dir_metadata().map_err(|error| {
        AuditError::Io(format!(
            "cannot stat current audit directory {}: {error}",
            configured_path.display()
        ))
    })?;
    if cap_fs_ext::MetadataExt::dev(&held_metadata)
        != cap_fs_ext::MetadataExt::dev(&current_metadata)
        || cap_fs_ext::MetadataExt::ino(&held_metadata)
            != cap_fs_ext::MetadataExt::ino(&current_metadata)
    {
        return Err(AuditError::Io(format!(
            "audit directory {} changed identity while an audit file was opened; refusing to \
             report an audit result whose durable files are no longer at the configured path",
            configured_path.display()
        )));
    }
    Ok(())
}

/// Capability for the exact directory in which a writable audit ledger and
/// its lock sidecar live.  Keeping this descriptor from child creation through
/// the durability sync prevents a directory rename from redirecting `fsync` to
/// a replacement path.
#[cfg(unix)]
struct HeldAuditParent {
    dir: CapDir,
    /// A read-capable descriptor for the same directory as `dir`. `cap_std`
    /// may retain an O_PATH-like capability that is intentionally unsuitable
    /// for `fsync`, so the durable operation uses this separately authenticated
    /// descriptor rather than reopening the pathname after child creation.
    sync_handle: File,
    /// Physical pathname fixed by the initial system-link resolution.
    resolved_path: PathBuf,
}

#[cfg(unix)]
impl HeldAuditParent {
    fn open(audit_path: &Path) -> Result<Self, AuditError> {
        let configured_path = audit_path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."))
            .to_path_buf();
        let (dir, resolved_path) =
            open_existing_audit_directory(&configured_path).map_err(AuditError::from)?;
        run_file_audit_parent_handle_hook();
        // Derive the durable descriptor from the held capability instead of
        // reopening `configured_path`.  An ambient reopen would follow a
        // replacement symlink (or block on a replacement FIFO) between the
        // no-follow walk and this identity check.
        let sync_handle = dir
            .open(Path::new("."))
            .map(|file| file.into_std())
            .map_err(|e| {
                AuditError::Io(format!(
                    "cannot open held audit directory {} for durability sync: {e}",
                    configured_path.display()
                ))
            })?;
        let capability_metadata = dir.dir_metadata().map_err(|e| {
            AuditError::Io(format!(
                "cannot stat audit directory capability {}: {e}",
                configured_path.display()
            ))
        })?;
        let sync_metadata = sync_handle.metadata().map_err(|e| {
            AuditError::Io(format!(
                "cannot stat audit directory sync handle {}: {e}",
                configured_path.display()
            ))
        })?;
        use std::os::unix::fs::MetadataExt as _;
        if cap_fs_ext::MetadataExt::dev(&capability_metadata) != sync_metadata.dev()
            || cap_fs_ext::MetadataExt::ino(&capability_metadata) != sync_metadata.ino()
        {
            return Err(AuditError::Io(format!(
                "audit directory {} changed identity while its capability was opened",
                configured_path.display()
            )));
        }
        Ok(Self {
            dir,
            sync_handle,
            resolved_path,
        })
    }

    /// Ensure the configured pathname still resolves to this exact held
    /// directory before success is reported.  A replacement is fail-closed;
    /// the subsequent sync always targets the descriptor that contained the
    /// just-created entries.
    pub(crate) fn authenticate_current_path(&self) -> Result<(), AuditError> {
        authenticate_held_audit_directory(&self.dir, &self.resolved_path)
    }

    /// Sync the *held* directory descriptor, never a freshly resolved pathname.
    fn sync(&self) -> Result<(), AuditError> {
        #[cfg(test)]
        PARENT_DIR_FSYNCS.with(|c| c.set(c.get() + 1));
        self.sync_handle.sync_all().map_err(|e| {
            AuditError::Io(format!(
                "cannot fsync held audit directory {}: {e}",
                self.resolved_path.display()
            ))
        })
    }
}

#[cfg(any(unix, windows))]
fn audit_file_name(path: &Path) -> Result<&Path, AuditError> {
    path.file_name()
        .filter(|name| !name.is_empty())
        .map(Path::new)
        .ok_or_else(|| AuditError::Io(format!("audit path {} has no file name", path.display())))
}

#[cfg(unix)]
fn reject_unsafe_existing_at(
    parent: &CapDir,
    name: &Path,
    display_path: &Path,
) -> Result<(), AuditError> {
    match parent.symlink_metadata(name) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() || !file_type.is_file() {
                Err(AuditError::Io(format!(
                    "refusing to open audit path {} — it is a symlink, directory, FIFO, device, or \
                     other non-regular object; audit files must be private regular files (inspect \
                     the path and its parent directory ownership/mode, then retry)",
                    display_path.display()
                )))
            } else {
                Ok(())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AuditError::Io(format!(
            "cannot inspect audit path {} before opening it: {e}",
            display_path.display()
        ))),
    }
}

#[cfg(unix)]
fn harden_open_regular_file_at(
    parent: &CapDir,
    file: &File,
    name: &Path,
    display_path: &Path,
) -> Result<(), AuditError> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = file.metadata().map_err(|e| {
        AuditError::Io(format!(
            "cannot stat opened audit file {} to confirm it is a private regular file: {e}",
            display_path.display()
        ))
    })?;
    if !metadata.file_type().is_file() {
        return Err(AuditError::Io(format!(
            "audit path {} is not a regular file after opening (the path may have been swapped); \
             refusing to write audit records to it",
            display_path.display()
        )));
    }
    let path_metadata = parent.symlink_metadata(name).map_err(|e| {
        AuditError::Io(format!(
            "cannot authenticate audit path {} after opening it: {e}",
            display_path.display()
        ))
    })?;
    if path_metadata.file_type().is_symlink() || !path_metadata.file_type().is_file() {
        return Err(AuditError::Io(format!(
            "audit path {} changed to a link or non-regular object while it was opened",
            display_path.display()
        )));
    }
    let opened_identity = open_file_identity(file).map_err(|e| {
        AuditError::Io(format!(
            "cannot authenticate opened audit file {}: {e}",
            display_path.display()
        ))
    })?;
    let path_identity = OpenFileIdentity {
        volume: cap_fs_ext::MetadataExt::dev(&path_metadata),
        file: cap_fs_ext::MetadataExt::ino(&path_metadata),
    };
    if opened_identity != path_identity {
        return Err(AuditError::Io(format!(
            "audit path {} changed identity while it was opened",
            display_path.display()
        )));
    }
    if metadata.nlink() != 1 {
        return Err(AuditError::Io(format!(
            "audit path {} has {} hard links; refusing a file that can alias another path",
            display_path.display(),
            metadata.nlink()
        )));
    }
    let expected_uid = rustix::process::geteuid().as_raw();
    if metadata.uid() != expected_uid {
        return Err(AuditError::Io(format!(
            "audit path {} is owned by uid {}, expected the effective uid {expected_uid}",
            display_path.display(),
            metadata.uid()
        )));
    }
    let mode = metadata.permissions().mode() & 0o777;
    if mode != 0o600 {
        let mut permissions = metadata.permissions();
        permissions.set_mode(0o600);
        file.set_permissions(permissions).map_err(|e| {
            AuditError::Io(format!(
                "cannot set private 0600 mode on audit file {}: {e}",
                display_path.display()
            ))
        })?;
    }
    Ok(())
}

#[cfg(unix)]
fn configure_private_cap_open(options: &mut CapOpenOptions) {
    options
        .mode(0o600)
        .follow(FollowSymlinks::No)
        // A final-component race to a FIFO must not make server startup block.
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32);
}

#[cfg(unix)]
fn open_private_append_file_with_creation_at(
    parent: &CapDir,
    name: &Path,
    display_path: &Path,
) -> Result<OpenedPrivateAuditFile, AuditError> {
    reject_unsafe_existing_at(parent, name, display_path)?;
    let open_existing = || {
        let mut options = CapOpenOptions::new();
        options.read(true).append(true);
        configure_private_cap_open(&mut options);
        parent.open_with(name, &options).map(|file| file.into_std())
    };
    let (file, created) = match open_existing() {
        Ok(file) => (file, false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut create = CapOpenOptions::new();
            create.create_new(true).read(true).append(true);
            configure_private_cap_open(&mut create);
            match parent.open_with(name, &create) {
                Ok(file) => (file.into_std(), true),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let file = open_existing().map_err(|error| {
                        AuditError::Io(format!(
                            "failed to authenticate concurrently created audit log {}: {error}",
                            display_path.display()
                        ))
                    })?;
                    (file, false)
                }
                Err(error) => {
                    return Err(AuditError::Io(format!(
                        "failed to create audit log {}: {error}",
                        display_path.display()
                    )));
                }
            }
        }
        Err(error) => {
            return Err(AuditError::Io(format!(
                "failed to open audit log {}: {error}",
                display_path.display()
            )));
        }
    };
    harden_open_regular_file_at(parent, &file, name, display_path)?;
    Ok(OpenedPrivateAuditFile { file, created })
}

/// Open a private append-only audit file through an already authenticated
/// directory capability.  This is intentionally Unix-only: the Windows path
/// has a separate DACL creation protocol.
#[cfg(unix)]
pub(crate) fn open_private_append_file_at(
    parent: &CapDir,
    name: &Path,
    display_path: &Path,
) -> Result<File, AuditError> {
    Ok(open_private_append_file_with_creation_at(parent, name, display_path)?.file)
}

#[cfg(unix)]
fn open_private_lock_file_at(
    parent: &HeldAuditParent,
    name: &Path,
    display_path: &Path,
) -> Result<OpenedPrivateAuditFile, AuditError> {
    reject_unsafe_existing_at(&parent.dir, name, display_path)?;
    let open_existing = || {
        let mut options = CapOpenOptions::new();
        options.read(true).write(true).truncate(false);
        configure_private_cap_open(&mut options);
        parent
            .dir
            .open_with(name, &options)
            .map(|file| file.into_std())
    };
    let (file, created) = match open_existing() {
        Ok(file) => (file, false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let mut create = CapOpenOptions::new();
            create
                .read(true)
                .write(true)
                .create_new(true)
                .truncate(false);
            configure_private_cap_open(&mut create);
            match parent.dir.open_with(name, &create) {
                Ok(file) => (file.into_std(), true),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let file = open_existing().map_err(|error| {
                        AuditError::Io(format!(
                            "cannot authenticate concurrently created audit lock sidecar {}: {error}",
                            display_path.display()
                        ))
                    })?;
                    (file, false)
                }
                Err(error) => {
                    return Err(AuditError::Io(format!(
                        "cannot create audit lock sidecar {}: {error}",
                        display_path.display()
                    )));
                }
            }
        }
        Err(error) => {
            return Err(AuditError::Io(format!(
                "cannot open audit lock sidecar {}: {error}",
                display_path.display()
            )));
        }
    };
    harden_open_regular_file_at(&parent.dir, &file, name, display_path)?;
    Ok(OpenedPrivateAuditFile { file, created })
}

/// Reject a pre-planted symlink or non-regular filesystem object at `path`
/// *before* creating/opening it (bead oraclemcp-qa100 .15). In a shared or
/// attacker-writable audit directory a symlink at the log/lock/anchor path would
/// otherwise redirect or truncate an operator-writable target; a FIFO/device
/// would block or corrupt. Audit files must be private *regular* files, so
/// anything else fails closed. An absent path is fine — the open creates it.
#[cfg_attr(unix, allow(dead_code))]
fn reject_unsafe_existing(path: &Path) -> Result<(), AuditError> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) => {
            let file_type = metadata.file_type();
            if file_type.is_symlink() || !file_type.is_file() {
                Err(AuditError::Io(format!(
                    "refusing to open audit path {} — it is a symlink, directory, FIFO, device, or \
                     other non-regular object; audit files must be private regular files (inspect \
                     the path and its parent directory ownership/mode, then retry)",
                    path.display()
                )))
            } else {
                Ok(())
            }
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(AuditError::Io(format!(
            "cannot inspect audit path {} before opening it: {e}",
            path.display()
        ))),
    }
}

#[cfg(windows)]
const FILE_FLAG_OPEN_REPARSE_POINT: u32 = 0x0020_0000;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0000_0400;

#[cfg(windows)]
const FILE_FLAG_BACKUP_SEMANTICS: u32 = 0x0200_0000;

#[cfg(windows)]
const FILE_SHARE_READ_WRITE_DELETE: u32 = 0x0000_0001 | 0x0000_0002 | 0x0000_0004;

#[cfg(windows)]
const FILE_SHARE_READ_WRITE: u32 = 0x0000_0001 | 0x0000_0002;

#[cfg(windows)]
const FILE_READ_ATTRIBUTES: u32 = 0x0000_0080;
#[cfg(windows)]
const FILE_READ_DATA: u32 = 0x0000_0001;

/// Retained no-follow handles for every lexical component of a Windows audit
/// directory. They identify what was checked; they do not stop a rename, so
/// `authenticate_current_path` compares the path again after a child is opened.
#[cfg(windows)]
pub(crate) struct WindowsAuditParent {
    _component_handles: Vec<File>,
    final_handle: File,
    cap_dir: CapDir,
    final_identity: OpenFileIdentity,
    configured_path: PathBuf,
}

#[cfg(windows)]
fn lexically_normalize_windows_audit_directory(path: &Path) -> Result<PathBuf, AuditError> {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()
            .map_err(|error| {
                AuditError::Io(format!(
                    "cannot determine the current directory while opening audit directory {}: {error}",
                    path.display()
                ))
            })?
            .join(path)
    };
    let mut normalized = PathBuf::new();
    for component in absolute.components() {
        match component {
            Component::Prefix(prefix) => normalized.push(prefix.as_os_str()),
            Component::RootDir => normalized.push(component.as_os_str()),
            Component::CurDir => {}
            Component::Normal(name) => normalized.push(name),
            Component::ParentDir => {
                if !normalized.pop() {
                    return Err(AuditError::Io(format!(
                        "audit directory {} escapes its filesystem root",
                        path.display()
                    )));
                }
            }
        }
    }
    Ok(normalized)
}

#[cfg(windows)]
fn require_real_windows_directory(
    metadata: &std::fs::Metadata,
    path: &Path,
) -> Result<(), AuditError> {
    use std::os::windows::fs::MetadataExt as _;

    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(AuditError::Io(format!(
            "refusing the directory {}: it is a reparse point (a junction, symbolic link or \
             mounted folder), which can be pointed somewhere else later; configure the real path \
             instead (XDG_STATE_HOME for service state, [audit].path for the audit log)",
            path.display()
        )));
    }
    if !metadata.file_type().is_dir() {
        return Err(AuditError::Io(format!(
            "{} is not a directory",
            path.display()
        )));
    }
    Ok(())
}

#[cfg(windows)]
fn open_windows_audit_directory_component(path: &Path) -> Result<File, AuditError> {
    use windows_permissions::constants::AccessRights;

    let access = AccessRights::ReadControl.bits() | FILE_READ_ATTRIBUTES;
    let mut options = OpenOptions::new();
    options
        .access_mode(access)
        // This handle has no data access, so Windows ignores its share mode: it
        // identifies the component but does not stop a rename. Callers check
        // the path again afterwards (`authenticate_current_path`).
        .share_mode(FILE_SHARE_READ_WRITE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS);
    let directory = options.open(path).map_err(|error| {
        AuditError::Io(format!(
            "cannot open audit directory component {} without following reparse points: {error}",
            path.display()
        ))
    })?;
    let metadata = directory.metadata().map_err(|error| {
        AuditError::Io(format!(
            "cannot inspect audit directory component {}: {error}",
            path.display()
        ))
    })?;
    require_real_windows_directory(&metadata, path)?;
    // `open_file_identity` reads the handle's FileIdInfo through the
    // windows_by_handle path. Refuse rather than accepting an unverifiable
    // component: pathname metadata is not an identity binding.
    open_file_identity(&directory).map_err(|error| {
        AuditError::Io(format!(
            "cannot establish audit directory component handle identity {}: {error}",
            path.display()
        ))
    })?;
    Ok(directory)
}

/// Open every existing Windows audit-directory component without following a
/// reparse point: `FILE_FLAG_OPEN_REPARSE_POINT` alone protects only the final
/// component of a single pathname open. After its child operation the caller
/// compares the path again with `authenticate_current_path`.
#[cfg(windows)]
pub(crate) fn open_windows_audit_directory_nofollow(
    path: &Path,
) -> Result<WindowsAuditParent, AuditError> {
    let configured_path = lexically_normalize_windows_audit_directory(path)?;
    let mut current = PathBuf::new();
    let mut component_handles = Vec::new();
    for component in configured_path.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir | Component::Normal(_) => {
                current.push(component.as_os_str());
                component_handles.push(open_windows_audit_directory_component(&current)?);
            }
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(AuditError::Io(format!(
                    "audit directory {} was not lexically normalized",
                    path.display()
                )));
            }
        }
    }
    let final_handle = open_windows_audit_directory_component(&configured_path)?;
    let final_identity = open_file_identity(&final_handle).map_err(|error| {
        AuditError::Io(format!(
            "cannot establish audit directory handle identity {}: {error}",
            configured_path.display()
        ))
    })?;
    let cap_dir = CapDir::from_std_file(final_handle.try_clone().map_err(|error| {
        AuditError::Io(format!(
            "cannot duplicate audit directory handle {} for capability-relative access: {error}",
            configured_path.display()
        ))
    })?);
    Ok(WindowsAuditParent {
        _component_handles: component_handles,
        final_handle,
        cap_dir,
        final_identity,
        configured_path,
    })
}

#[cfg(windows)]
fn open_windows_audit_parent_for_file(path: &Path) -> Result<WindowsAuditParent, AuditError> {
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    open_windows_audit_directory_nofollow(parent)
}

#[cfg(windows)]
impl WindowsAuditParent {
    pub(crate) fn directory(&self) -> &CapDir {
        &self.cap_dir
    }

    pub(crate) fn authenticate_current_path(&self) -> Result<(), AuditError> {
        let current = open_windows_audit_directory_nofollow(&self.configured_path)?;
        if current.final_identity != self.final_identity {
            return Err(AuditError::Io(format!(
                "audit directory {} changed identity while an audit file was opened",
                self.configured_path.display()
            )));
        }
        Ok(())
    }

    fn require_private_creation_policy(&self) -> Result<(), AuditError> {
        let current_sid = windows_permissions::utilities::current_process_sid().map_err(|error| {
            AuditError::Io(format!(
                "cannot resolve the current Windows process SID for audit creation parent {}: {error}",
                self.configured_path.display()
            ))
        })?;
        verify_windows_private_acl(
            &self.final_handle,
            &self.configured_path,
            true,
            &current_sid,
            false,
        )
        .map_err(|error| {
            AuditError::Io(format!(
                "audit file creation requires an exact protected owner-only parent DACL at {}: {error}",
                self.configured_path.display()
            ))
        })
    }
}

#[cfg(any(test, windows))]
fn windows_private_dacl_sddl(sid: &str, directory: bool) -> String {
    let inheritance = if directory { "OICI" } else { "" };
    format!("D:P(A;{inheritance};FA;;;{sid})")
}

#[cfg(any(test, windows))]
const WINDOWS_ADMINISTRATORS_SID: &str = "S-1-5-32-544";
#[cfg(any(test, windows))]
const WINDOWS_SYSTEM_SID: &str = "S-1-5-18";
#[cfg(any(test, windows))]
const WINDOWS_ERROR_SHARING_VIOLATION: i32 = 32;

/// Whether an object that already exists may be used, judged by its owner.
///
/// Besides the process user, `BUILTIN\Administrators` and `NT AUTHORITY\SYSTEM`
/// are trusted, as OpenSSH for Windows does. Windows makes Administrators the
/// owner of whatever an elevated process creates, so refusing that owner would
/// lock people out of their own state. It would also protect nothing: an
/// administrator can take over any file, whoever owns it. The owner is only half
/// of the check: the access list must still be, or become, private to the
/// process user. Objects this process creates always get the user as owner.
#[cfg(any(test, windows))]
fn is_trusted_existing_windows_owner(owner_sid: &str, current_sid: &str) -> bool {
    owner_sid == current_sid
        || owner_sid == WINDOWS_ADMINISTRATORS_SID
        || owner_sid == WINDOWS_SYSTEM_SID
}

/// Refuse an existing object and say how to repair it. Only `takeown` gets into
/// an object whose access list shuts administrators out. The grant is inherited,
/// and `/SKIPSL` stays out of links: `icacls /T` goes through a junction, even
/// with `/L`, and would change files elsewhere. The next start then replaces the
/// whole access list with the private one.
#[cfg(any(test, windows))]
fn windows_repair_refusal(
    path: &Path,
    directory: bool,
    current_sid: &str,
    reason: &str,
) -> AuditError {
    let display = path.display().to_string();
    // `canonicalize` returns the verbatim form, which not every tool accepts.
    let shell_path = match display.strip_prefix(r"\\?\") {
        Some(rest) => match rest.strip_prefix(r"UNC\") {
            Some(share) => format!(r"\\{share}"),
            None => rest.to_owned(),
        },
        None => display,
    };
    let kind = if directory { "directory" } else { "file" };
    let advice = "Check its contents. If you do not trust them, move it away; if you do,";
    if !is_plain_windows_shell_path(&shell_path) {
        return AuditError::Io(format!(
            "refusing the {kind} {shell_path}: {reason}. {advice} make BUILTIN\\Administrators its \
             owner and give {current_sid} full access, including everything in it, then start \
             again. No commands are shown because a shell would change this path"
        ));
    }
    let take = format!("`takeown /F \"{shell_path}\" /A`");
    let commands = if directory {
        format!(
            "{take}, `icacls \"{shell_path}\" /grant \"*{current_sid}:(OI)(CI)F\"`, \
             `takeown /F \"{shell_path}\" /A /R /SKIPSL`"
        )
    } else {
        format!("{take}, `icacls \"{shell_path}\" /grant \"*{current_sid}:F\" /L`")
    };
    AuditError::Io(format!(
        "refusing the {kind} {shell_path}: {reason}. {advice} run these commands in this order in \
         an elevated prompt and start again: {commands}"
    ))
}

/// Whether cmd.exe and PowerShell both leave the double-quoted path as it is.
/// U+201C to U+201E close a PowerShell string; U+FFFD marks a name that could
/// not be shown exactly.
#[cfg(any(test, windows))]
fn is_plain_windows_shell_path(path: &str) -> bool {
    !path.ends_with('\\')
        && !path.contains([
            '$', '`', '%', '"', '\u{201c}', '\u{201d}', '\u{201e}', '\u{fffd}',
        ])
}

/// Whether `path` is the root of a drive or network share.
#[cfg(any(test, windows))]
fn is_volume_root(path: &Path) -> bool {
    !path
        .components()
        .any(|component| matches!(component, Component::Normal(_)))
}

/// Refuse to make a directory private that others use too. It gets no repair
/// commands: they would take that directory away from everyone else.
#[cfg(any(test, windows))]
fn windows_shared_directory_refusal(path: &Path, reason: &str) -> AuditError {
    AuditError::Io(format!(
        "refusing the directory {}: {reason}. Making it private would lock out everyone else who \
         uses it. Use a dedicated folder for the audit log and for its WORM copy ([audit].path and \
         [audit.shipping].worm_path)",
        path.display()
    ))
}

/// Whether a name in a log's directory belongs to one of `logs`: the log,
/// whatever is named `<log>.…` (lock, anchor, spool and rotated copies) or a
/// temporary anchor. Windows names have no case.
#[cfg(any(test, windows))]
fn is_log_directory_entry(name: &str, logs: &[&Path]) -> bool {
    let name = name.to_lowercase();
    logs.iter().filter_map(|log| log.file_name()).any(|log| {
        let log = log.to_string_lossy().to_lowercase();
        name.strip_prefix(log.as_str())
            .is_some_and(|suffix| suffix.is_empty() || suffix.starts_with('.'))
            || name.starts_with(&format!(".{log}.anchor.tmp."))
    })
}

/// Refuse what is private to another account. A directory may be in use by that
/// account, so it is left to it. There is a way out when the account has no name,
/// because it was most likely deleted, and for what lies `inside` a directory
/// that is already this account's: only this account can reach that.
#[cfg(any(test, windows))]
fn windows_other_account_refusal(
    path: &Path,
    directory: bool,
    inside: bool,
    current_sid: &str,
    other_sid: &str,
    other_name: Option<&str>,
) -> AuditError {
    let reason = match other_name {
        Some(name) if inside => format!("it is private to {name} ({other_sid})"),
        Some(name) => {
            return AuditError::Io(format!(
                "refusing the {} {}: it is private to {name} ({other_sid}), and only one account \
                 can use it. Run oraclemcp as that account, or give this account a folder of its \
                 own",
                if directory { "directory" } else { "file" },
                path.display()
            ));
        }
        None => format!(
            "it is private to {other_sid}, an account that Windows cannot find; it was deleted, \
             or its domain cannot be reached"
        ),
    };
    windows_repair_refusal(path, directory, current_sid, &reason)
}

/// Whether a SID can be the user a process runs as, and not only a group.
/// A domain group looks like a domain user here, which errs towards refusing.
#[cfg(any(test, windows))]
fn is_windows_account_sid(sid: &str) -> bool {
    matches!(sid, "S-1-5-18" | "S-1-5-19" | "S-1-5-20")
        || ["S-1-5-21-", "S-1-5-80-", "S-1-5-82-", "S-1-12-1-"]
            .iter()
            .any(|prefix| sid.starts_with(prefix))
}

/// Call `harden` for everything below `root` that `include` accepts: a directory
/// before what is in it, a link never. An entry that disappears meanwhile is not
/// an error.
#[cfg(any(test, windows))]
fn visit_private_contents(
    root: &Path,
    include: impl Fn(&Path) -> bool,
    mut harden: impl FnMut(&Path, bool) -> std::io::Result<()>,
) -> std::io::Result<()> {
    let located = |path: &Path, error: std::io::Error| {
        if error.kind() == std::io::ErrorKind::InvalidData {
            // A refusal already names its path.
            return error;
        }
        std::io::Error::new(error.kind(), format!("{}: {error}", path.display()))
    };
    let missing = |error: &std::io::Error| error.kind() == std::io::ErrorKind::NotFound;
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        let entries = match std::fs::read_dir(&directory) {
            Ok(entries) => entries,
            Err(error) if missing(&error) => continue,
            Err(error) => return Err(located(&directory, error)),
        };
        for entry in entries {
            let entry = entry.map_err(|error| located(&directory, error))?;
            let path = entry.path();
            let kind = entry.file_type().map_err(|error| located(&path, error))?;
            if kind.is_symlink() || !include(&path) {
                continue;
            }
            match harden(&path, kind.is_dir()) {
                Ok(()) if kind.is_dir() => pending.push(path),
                Ok(()) => {}
                Err(error) if missing(&error) => {}
                Err(error) => return Err(located(&path, error)),
            }
        }
    }
    Ok(())
}

/// Repeat `attempt` for about a second while another process is creating or
/// tightening the same file. That takes milliseconds; a holder that stays is
/// reported with its own OS error.
#[cfg(any(test, windows))]
fn retry_while_file_is_contended<T>(
    mut attempt: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    const RETRIES: u32 = 40;
    const DELAY: std::time::Duration = std::time::Duration::from_millis(25);
    for _ in 0..RETRIES {
        match attempt() {
            Err(error)
                if error.kind() == std::io::ErrorKind::AlreadyExists
                    || error.raw_os_error() == Some(WINDOWS_ERROR_SHARING_VIOLATION) =>
            {
                std::thread::sleep(DELAY);
            }
            outcome => return outcome,
        }
    }
    attempt()
}

#[cfg_attr(unix, allow(dead_code))]
fn configure_no_follow(options: &mut OpenOptions) {
    #[cfg(unix)]
    {
        let flags = i32::try_from(rustix::fs::OFlags::NOFOLLOW.bits())
            .expect("O_NOFOLLOW fits OpenOptionsExt::custom_flags");
        options.custom_flags(flags);
    }
    #[cfg(windows)]
    {
        options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
}

#[cfg(windows)]
fn windows_security_handle(
    path: &Path,
    directory: bool,
    freshly_created: bool,
    exclusive: bool,
) -> std::io::Result<File> {
    use windows_permissions::constants::AccessRights;

    let mut access =
        (AccessRights::ReadControl | AccessRights::WriteDac).bits() | FILE_READ_ATTRIBUTES;
    // ACL-only access does not conflict with another process's data handle,
    // even when share_mode is zero. Request data access while taking an
    // exclusive file handle so a pre-existing reader/writer makes hardening
    // fail closed before its already-open access can outlive a DACL change.
    if exclusive && !directory {
        access |= FILE_READ_DATA;
    }
    if freshly_created {
        access |= AccessRights::WriteOwner.bits();
    }
    let mut options = OpenOptions::new();
    options
        .access_mode(access)
        // A directory is opened without data access, so an exclusive share mode
        // would lock nobody out. It would only keep Windows from passing the new
        // list on to what is in the directory.
        .share_mode(if exclusive && !directory {
            0
        } else {
            FILE_SHARE_READ_WRITE_DELETE
        })
        .custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        );
    options.open(path)
}

#[cfg(windows)]
fn windows_security_handle_error(
    path: &Path,
    directory: bool,
    error: &std::io::Error,
) -> AuditError {
    AuditError::Io(format!(
        "cannot open audit {} {} for Windows ACL validation: {error}",
        if directory { "directory" } else { "file" },
        path.display()
    ))
}

/// Carry a refusal through `io::Error`, so that a plain OS error keeps its code
/// and the caller can tell the two apart (`InvalidData` is a refusal).
#[cfg(windows)]
fn windows_refusal(error: AuditError) -> std::io::Error {
    let reason = match error {
        AuditError::Io(reason) => reason,
        other => other.to_string(),
    };
    std::io::Error::new(std::io::ErrorKind::InvalidData, reason)
}

/// Hold an authenticated, non-replaceable private parent directory across a
/// Windows file creation. Rust's `OpenOptions` cannot pass a security
/// descriptor to `CreateFileW`; requiring this exact inheritable DACL makes a
/// newly created child owner-only from its first observable instant.
#[cfg(windows)]
fn windows_private_creation_parent(path: &Path) -> Result<WindowsAuditParent, AuditError> {
    let directory = open_windows_audit_parent_for_file(path)?;
    directory.require_private_creation_policy()?;
    Ok(directory)
}

/// Access required for a persistent private Windows file. An existing file needs a
/// trusted owner and is made private; only a file this open creates gets a new owner.
#[cfg(windows)]
#[derive(Clone, Copy)]
pub enum WindowsPrivateOpenMode {
    /// Append without overwriting existing bytes.
    Append,
    /// Read and write without truncating, for lock metadata or tail repair.
    ReadWrite,
}

#[cfg(windows)]
impl WindowsPrivateOpenMode {
    /// Open with a verified protected DACL. The flag records whether this exact
    /// operation created the file. A refusal is `InvalidData`; anything else is the
    /// OS error, such as the sharing violation of a file another process holds.
    pub fn open(self, path: &Path) -> std::io::Result<(File, bool)> {
        let opened = open_or_create_private_windows_file(path, self)?;
        Ok((opened.file, opened.created))
    }
}

#[cfg(windows)]
fn windows_private_open_options(mode: WindowsPrivateOpenMode) -> OpenOptions {
    let mut options = OpenOptions::new();
    match mode {
        WindowsPrivateOpenMode::Append => {
            options.read(true).append(true);
        }
        WindowsPrivateOpenMode::ReadWrite => {
            options.read(true).write(true).truncate(false);
        }
    }
    configure_no_follow(&mut options);
    options
}

#[cfg(windows)]
fn open_or_create_private_windows_file(
    path: &Path,
    mode: WindowsPrivateOpenMode,
) -> std::io::Result<OpenedPrivateAuditFile> {
    // A second process can meet the file between its creation and its private
    // DACL, or while it is being tightened. Both end by themselves.
    retry_while_file_is_contended(|| try_open_or_create_private_windows_file(path, mode))
}

#[cfg(windows)]
fn try_open_or_create_private_windows_file(
    path: &Path,
    mode: WindowsPrivateOpenMode,
) -> std::io::Result<OpenedPrivateAuditFile> {
    // Identify every parent component before the first child-path operation and
    // compare them again after it, so an intermediate junction cannot redirect
    // the existing-file branch or the create branch below.
    let parent = open_windows_audit_parent_for_file(path).map_err(windows_refusal)?;
    match harden_existing_windows_path(path, false, true) {
        Ok(()) => {
            let file = windows_private_open_options(mode).open(path)?;
            harden_open_regular_file(&file, path).map_err(windows_refusal)?;
            parent
                .authenticate_current_path()
                .map_err(windows_refusal)?;
            return Ok(OpenedPrivateAuditFile {
                file,
                created: false,
            });
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }

    parent
        .require_private_creation_policy()
        .map_err(windows_refusal)?;
    let mut create = windows_private_open_options(mode);
    create.create_new(true);
    let file = create.open(path)?;
    harden_windows_private_acl(&file, path, false, true, false).map_err(windows_refusal)?;
    parent
        .authenticate_current_path()
        .map_err(windows_refusal)?;
    Ok(OpenedPrivateAuditFile {
        file,
        created: true,
    })
}

/// `freshly_created` objects must belong to the process user itself; an existing
/// one may have any owner that [`is_trusted_existing_windows_owner`] accepts.
#[cfg(windows)]
fn verify_windows_private_acl(
    handle: &File,
    path: &Path,
    directory: bool,
    current_sid: &windows_permissions::Sid,
    freshly_created: bool,
) -> Result<(), AuditError> {
    use windows_permissions::constants::{SeObjectType, SecurityInformation};

    let descriptor = windows_permissions::wrappers::GetSecurityInfo(
        handle,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Owner | SecurityInformation::Dacl,
    )
    .map_err(|error| {
        AuditError::Io(format!(
            "cannot read the Windows owner/DACL for audit path {}: {error}",
            path.display()
        ))
    })?;
    let owner_accepted = descriptor.owner().is_some_and(|owner| {
        owner == current_sid
            || (!freshly_created
                && is_trusted_existing_windows_owner(&owner.to_string(), &current_sid.to_string()))
    });
    if !owner_accepted {
        return Err(AuditError::Io(format!(
            "audit path {} is not owned by the current Windows process user",
            path.display()
        )));
    }
    verify_private_windows_dacl(&descriptor, path, directory, current_sid, false)
}

/// Require the one-entry owner-only access list for `sid`. With
/// `inherited_too` the entry may also come from the private parent, as it does
/// on everything that plain file calls create below it.
#[cfg(windows)]
fn verify_private_windows_dacl(
    descriptor: &windows_permissions::SecurityDescriptor,
    path: &Path,
    directory: bool,
    sid: &windows_permissions::Sid,
    inherited_too: bool,
) -> Result<(), AuditError> {
    use windows_permissions::constants::{AccessRights, AceFlags, AceType, SecurityInformation};

    let dacl = descriptor.dacl().ok_or_else(|| {
        AuditError::Io(format!(
            "audit path {} has no Windows DACL; refusing a null DACL",
            path.display()
        ))
    })?;
    if dacl.len() != 1 {
        return Err(AuditError::Io(format!(
            "audit path {} has {} Windows DACL entries, expected one owner-only entry",
            path.display(),
            dacl.len()
        )));
    }
    let ace = dacl.get_ace(0).ok_or_else(|| {
        AuditError::Io(format!(
            "audit path {} did not expose its sole Windows DACL entry",
            path.display()
        ))
    })?;
    let expected_flags = if directory {
        AceFlags::ObjectInherit | AceFlags::ContainerInherit
    } else {
        AceFlags::empty()
    };
    let flags = if inherited_too {
        ace.flags() - AceFlags::Inherited
    } else {
        ace.flags()
    };
    if ace.ace_type() != AceType::ACCESS_ALLOWED_ACE_TYPE
        || flags != expected_flags
        || ace.mask() != AccessRights::FileAllAccess
        || ace.sid() != Some(sid)
    {
        return Err(AuditError::Io(format!(
            "audit path {} Windows DACL is not the exact protected owner-only policy",
            path.display()
        )));
    }
    if inherited_too {
        return Ok(());
    }
    let dacl_sddl =
        windows_permissions::wrappers::ConvertSecurityDescriptorToStringSecurityDescriptor(
            descriptor,
            SecurityInformation::Dacl,
        )
        .map_err(|error| {
            AuditError::Io(format!(
                "cannot render the Windows DACL control flags for audit path {}: {error}",
                path.display()
            ))
        })?;
    let dacl_sddl = dacl_sddl.to_string_lossy();
    let control_flags = dacl_sddl
        .strip_prefix("D:")
        .and_then(|value| value.split_once('(').map(|(flags, _)| flags))
        .ok_or_else(|| {
            AuditError::Io(format!(
                "audit path {} returned a malformed Windows DACL descriptor",
                path.display()
            ))
        })?;
    if !control_flags.contains('P') {
        return Err(AuditError::Io(format!(
            "audit path {} Windows DACL is inheritable instead of protected",
            path.display()
        )));
    }
    Ok(())
}

/// Refuse a link, a wrong type or a multiply linked file on the open handle.
#[cfg(windows)]
fn require_plain_windows_object(
    handle: &File,
    path: &Path,
    directory: bool,
) -> Result<(), AuditError> {
    use std::os::windows::fs::MetadataExt as _;

    let metadata = handle.metadata().map_err(|error| {
        AuditError::Io(format!(
            "cannot stat the Windows ACL handle for audit path {}: {error}",
            path.display()
        ))
    })?;
    if directory {
        return require_real_windows_directory(&metadata, path);
    }
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || !metadata.file_type().is_file()
    {
        return Err(AuditError::Io(format!(
            "audit path {} is a reparse point or not a regular file",
            path.display()
        )));
    }
    match metadata.number_of_links() {
        Some(1) => Ok(()),
        Some(links) => Err(AuditError::Io(format!(
            "audit path {} has {links} hard links; refusing Windows ACL hardening",
            path.display()
        ))),
        None => Err(AuditError::Io(format!(
            "audit path {} did not report a link count for Windows ACL hardening",
            path.display()
        ))),
    }
}

/// Refuse an object that this program already made private to another account.
/// That account's service may be running on it.
#[cfg(windows)]
fn refuse_other_windows_account(
    descriptor: &windows_permissions::SecurityDescriptor,
    path: &Path,
    directory: bool,
    inside: bool,
    current_sid: &windows_permissions::Sid,
) -> Result<(), AuditError> {
    let Some(account) = descriptor
        .dacl()
        .filter(|dacl| dacl.len() == 1)
        .and_then(|dacl| dacl.get_ace(0))
        .and_then(|ace| ace.sid())
    else {
        return Ok(());
    };
    let sid = account.to_string();
    if account == current_sid
        || !is_windows_account_sid(&sid)
        || verify_private_windows_dacl(descriptor, path, directory, account, false).is_err()
    {
        return Ok(());
    }
    let name = windows_permissions::wrappers::LookupAccountSid(account)
        .ok()
        .map(|(name, domain)| format!("{}\\{}", domain.to_string_lossy(), name.to_string_lossy()));
    Err(windows_other_account_refusal(
        path,
        directory,
        inside,
        &current_sid.to_string(),
        &sid,
        name.as_deref(),
    ))
}

/// Refuse an existing object whose owner is not trusted.
#[cfg(windows)]
fn require_trusted_windows_owner(
    handle: &File,
    path: &Path,
    directory: bool,
    current_sid: &windows_permissions::Sid,
) -> Result<(), AuditError> {
    use windows_permissions::constants::{SeObjectType, SecurityInformation};

    let descriptor = windows_permissions::wrappers::GetSecurityInfo(
        handle,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Owner,
    )
    .map_err(|error| {
        AuditError::Io(format!(
            "cannot validate the Windows owner for audit path {}: {error}",
            path.display()
        ))
    })?;
    let owner = descriptor.owner().map(ToString::to_string);
    let current = current_sid.to_string();
    if owner
        .as_deref()
        .is_some_and(|owner| is_trusted_existing_windows_owner(owner, &current))
    {
        return Ok(());
    }
    Err(windows_repair_refusal(
        path,
        directory,
        &current,
        &format!(
            "it belongs to {} and is not owned by the current user, BUILTIN\\Administrators or \
             NT AUTHORITY\\SYSTEM",
            owner.as_deref().unwrap_or("nobody")
        ),
    ))
}

#[cfg(windows)]
fn set_windows_private_acl(
    security_handle: &mut File,
    path: &Path,
    directory: bool,
    current_sid: &windows_permissions::Sid,
    freshly_created: bool,
) -> Result<(), AuditError> {
    use windows_permissions::constants::{SeObjectType, SecurityInformation};
    use windows_permissions::{LocalBox, SecurityDescriptor};

    let desired: LocalBox<SecurityDescriptor> =
        windows_private_dacl_sddl(&current_sid.to_string(), directory)
            .parse()
            .map_err(|error| {
                AuditError::Io(format!(
                    "cannot construct the private Windows DACL for audit path {}: {error}",
                    path.display()
                ))
            })?;
    let desired_dacl = desired.dacl().ok_or_else(|| {
        AuditError::Io("constructed private Windows audit descriptor has no DACL".to_owned())
    })?;
    windows_permissions::wrappers::SetSecurityInfo(
        security_handle,
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl
            | SecurityInformation::ProtectedDacl
            | if freshly_created {
                SecurityInformation::Owner
            } else {
                SecurityInformation::empty()
            },
        if freshly_created {
            Some(current_sid)
        } else {
            None
        },
        None,
        Some(desired_dacl),
        None,
    )
    .map_err(|error| {
        AuditError::Io(format!(
            "cannot set the protected owner-only Windows DACL on audit path {}: {error}",
            path.display()
        ))
    })?;
    verify_windows_private_acl(
        security_handle,
        path,
        directory,
        current_sid,
        freshly_created,
    )
}

#[cfg(windows)]
fn harden_windows_private_acl(
    opened: &File,
    path: &Path,
    directory: bool,
    freshly_created: bool,
    exclusive: bool,
) -> Result<(), AuditError> {
    let expected_identity = open_file_identity(opened).map_err(|error| {
        AuditError::Io(format!(
            "cannot identify opened audit path {} before Windows ACL hardening: {error}",
            path.display()
        ))
    })?;
    let mut security_handle = if exclusive {
        opened.try_clone().map_err(|error| {
            AuditError::Io(format!(
                "cannot duplicate exclusive Windows ACL handle for {}: {error}",
                path.display()
            ))
        })?
    } else {
        windows_security_handle(path, directory, freshly_created, false)
            .map_err(|error| windows_security_handle_error(path, directory, &error))?
    };
    require_plain_windows_object(&security_handle, path, directory)?;
    let security_identity = open_file_identity(&security_handle).map_err(|error| {
        AuditError::Io(format!(
            "cannot identify the Windows ACL handle for audit path {}: {error}",
            path.display()
        ))
    })?;
    if security_identity != expected_identity {
        return Err(AuditError::Io(format!(
            "audit path {} changed identity before Windows ACL hardening",
            path.display()
        )));
    }

    let current_sid = windows_permissions::utilities::current_process_sid().map_err(|error| {
        AuditError::Io(format!(
            "cannot resolve the current Windows process SID for audit path {}: {error}",
            path.display()
        ))
    })?;
    if !freshly_created {
        require_trusted_windows_owner(&security_handle, path, directory, &current_sid)?;
    }

    if freshly_created || exclusive {
        set_windows_private_acl(
            &mut security_handle,
            path,
            directory,
            &current_sid,
            freshly_created,
        )?;
    } else {
        // Already private, so there is nothing to set. Setting it again would
        // also make Windows walk every child of a directory on each write.
        verify_windows_private_acl(&security_handle, path, directory, &current_sid, false)
            .map_err(|_| {
                AuditError::Io(format!(
                    "audit path {} has a non-private Windows DACL and requires an exclusive handle before hardening",
                    path.display()
                ))
            })?;
    }

    // An exclusive file handle has data access, so nobody else can open, rename
    // or delete the file meanwhile. A directory handle has none and holds
    // nothing in place, so the path is checked again below.
    if exclusive && !directory {
        return Ok(());
    }

    let final_metadata = std::fs::symlink_metadata(path).map_err(|error| {
        AuditError::Io(format!(
            "cannot re-authenticate audit path {} after Windows ACL hardening: {error}",
            path.display()
        ))
    })?;
    if final_metadata.file_type().is_symlink()
        || final_metadata.file_type().is_dir() != directory
        || final_metadata.file_type().is_file() == directory
        || metadata_identity(&final_metadata).map_err(|error| {
            AuditError::Io(format!(
                "cannot identify audit path {} after Windows ACL hardening: {error}",
                path.display()
            ))
        })? != expected_identity
    {
        return Err(AuditError::Io(format!(
            "audit path {} changed after Windows ACL hardening",
            path.display()
        )));
    }
    Ok(())
}

/// Tighten and authenticate an existing Windows audit parent directory before
/// any control or record file is opened beneath it.
///
/// The directory must already have a trusted owner. The helper
/// installs and reads back the exact protected, inheritable owner-only DACL
/// required for children to be created safely from their first observable
/// instant.
#[cfg(windows)]
pub fn harden_windows_private_directory(path: &Path) -> Result<(), AuditError> {
    retry_while_file_is_contended(|| harden_existing_windows_path(path, true, false)).map_err(
        |error| {
            if error.kind() == std::io::ErrorKind::InvalidData {
                AuditError::Io(error.to_string())
            } else {
                windows_security_handle_error(path, true, &error)
            }
        },
    )
}

/// Make an existing object private, or refuse it. An OS error on opening it
/// (missing, held by another process) is returned as it is. `inside`: the
/// directory it lies in is already private to this account.
#[cfg(windows)]
fn harden_existing_windows_path(path: &Path, directory: bool, inside: bool) -> std::io::Result<()> {
    let current_sid = windows_permissions::utilities::current_process_sid().map_err(|error| {
        windows_refusal(AuditError::Io(format!(
            "cannot resolve current Windows process SID for audit path {}: {error}",
            path.display()
        )))
    })?;
    let volume_root = directory && is_volume_root(path);
    let shared_root = || {
        windows_refusal(windows_shared_directory_refusal(
            path,
            "it is the root of a drive or share",
        ))
    };
    let open = |exclusive| {
        windows_security_handle(path, directory, false, exclusive).map_err(|error| {
            if error.kind() != std::io::ErrorKind::PermissionDenied {
                return error;
            }
            if volume_root {
                return shared_root();
            }
            if !directory && path.is_dir() {
                return windows_refusal(AuditError::Io(format!(
                    "{} is a directory, expected a file",
                    path.display()
                )));
            }
            // An owner may read the list even when it grants him nothing.
            if let Ok(descriptor) = windows_permissions::wrappers::GetNamedSecurityInfo(
                path.as_os_str(),
                windows_permissions::constants::SeObjectType::SE_FILE_OBJECT,
                windows_permissions::constants::SecurityInformation::Dacl,
            ) && let Err(refusal) =
                refuse_other_windows_account(&descriptor, path, directory, inside, &current_sid)
            {
                return windows_refusal(refusal);
            }
            windows_refusal(windows_repair_refusal(
                path,
                directory,
                &current_sid.to_string(),
                "its access list does not let this process open it and make it private; another \
                 account may be using it",
            ))
        })
    };
    let probe = open(false)?;
    require_plain_windows_object(&probe, path, directory).map_err(windows_refusal)?;
    let private = verify_windows_private_acl(&probe, path, directory, &current_sid, false).is_ok();
    if volume_root && !private {
        return Err(shared_root());
    }
    if !private {
        let descriptor = windows_permissions::wrappers::GetSecurityInfo(
            &probe,
            windows_permissions::constants::SeObjectType::SE_FILE_OBJECT,
            windows_permissions::constants::SecurityInformation::Dacl,
        )?;
        refuse_other_windows_account(&descriptor, path, directory, inside, &current_sid)
            .map_err(windows_refusal)?;
    }
    require_trusted_windows_owner(&probe, path, directory, &current_sid)
        .map_err(windows_refusal)?;
    if private {
        return harden_windows_private_acl(&probe, path, directory, false, false)
            .map_err(windows_refusal);
    }
    drop(probe);
    let exclusive = open(true)?;
    harden_windows_private_acl(&exclusive, path, directory, false, true).map_err(windows_refusal)
}

/// Make everything below an already private `root` private as well. Tightening
/// a directory is not enough: entries that a file has of its own stay, and a
/// file opened by plain read calls is never checked again.
///
/// What is private already, also by inheriting from a private parent, costs one
/// open and is left alone. Links are not followed. A refusal is `InvalidData`.
#[cfg(windows)]
pub fn harden_windows_private_contents(root: &Path) -> std::io::Result<()> {
    harden_included_windows_contents(root, |_| true)
}

#[cfg(windows)]
fn harden_included_windows_contents(
    root: &Path,
    include: impl Fn(&Path) -> bool,
) -> std::io::Result<()> {
    let current_sid = windows_permissions::utilities::current_process_sid()?;
    visit_private_contents(root, include, |path, directory| {
        retry_while_file_is_contended(|| {
            if is_private_windows_content(path, directory, &current_sid) {
                return Ok(());
            }
            harden_existing_windows_path(path, directory, true)
        })
    })
}

#[cfg(windows)]
fn is_private_windows_content(
    path: &Path,
    directory: bool,
    current_sid: &windows_permissions::Sid,
) -> bool {
    use windows_permissions::constants::{SeObjectType, SecurityInformation};

    windows_security_handle(path, directory, false, false)
        .and_then(|handle| {
            windows_permissions::wrappers::GetSecurityInfo(
                &handle,
                SeObjectType::SE_FILE_OBJECT,
                SecurityInformation::Owner | SecurityInformation::Dacl,
            )
        })
        .is_ok_and(|descriptor| {
            descriptor.owner().is_some_and(|owner| {
                is_trusted_existing_windows_owner(&owner.to_string(), &current_sid.to_string())
            }) && verify_private_windows_dacl(&descriptor, path, directory, current_sid, true)
                .is_ok()
        })
}

/// Prepare the directory of an audit log or WORM copy. `logs` are the
/// configured log files. The directory comes from the configuration, so it can
/// be one that others use, such as `C:\ProgramData`. An existing one is
/// therefore only made private if it is empty or holds nothing but these logs.
#[cfg(windows)]
pub fn create_windows_private_log_directory(path: &Path, logs: &[&Path]) -> Result<(), AuditError> {
    let directory = lexically_normalize_windows_audit_directory(path)?;
    match std::fs::symlink_metadata(&directory) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(AuditError::Io(format!(
                "cannot inspect the directory {}: {error}",
                directory.display()
            )));
        }
        Ok(metadata) => {
            require_real_windows_directory(&metadata, &directory)?;
            require_dedicated_log_directory(&directory, logs)?;
        }
    }
    let sid = windows_permissions::utilities::current_process_sid().unwrap();
    let done = windows_permissions::wrappers::GetNamedSecurityInfo(
        directory.as_os_str(),
        windows_permissions::constants::SeObjectType::SE_FILE_OBJECT,
        windows_permissions::constants::SecurityInformation::Dacl,
    )
    .is_ok_and(|descriptor| {
        verify_private_windows_dacl(&descriptor, &directory, true, &sid, false).is_ok()
    });
    create_windows_private_audit_directory(&directory)?;
    if done {
        return Ok(());
    }
    // On every start: a private directory does not show that an earlier start,
    // or an earlier version, got through all its audit files. Anything else in a
    // directory that was private before is the user's own and stays as it is.
    harden_included_windows_contents(&directory, |path| {
        path.parent() != Some(directory.as_path())
            || path
                .file_name()
                .is_some_and(|name| is_log_directory_entry(&name.to_string_lossy(), logs))
    })
    .map_err(|error| AuditError::Io(error.to_string()))
}

/// Refuse an existing directory that others use too.
#[cfg(windows)]
fn require_dedicated_log_directory(path: &Path, logs: &[&Path]) -> Result<(), AuditError> {
    use windows_permissions::constants::{SeObjectType, SecurityInformation};

    let current_sid = windows_permissions::utilities::current_process_sid().map_err(|error| {
        AuditError::Io(format!(
            "cannot resolve the current Windows process SID for {}: {error}",
            path.display()
        ))
    })?;
    if let Ok(descriptor) = windows_permissions::wrappers::GetNamedSecurityInfo(
        path.as_os_str(),
        SeObjectType::SE_FILE_OBJECT,
        SecurityInformation::Dacl,
    ) {
        // Also when the entry is inherited from a private parent.
        if verify_private_windows_dacl(&descriptor, path, true, &current_sid, true).is_ok() {
            return Ok(());
        }
        if !is_volume_root(path) {
            refuse_other_windows_account(&descriptor, path, true, false, &current_sid)?;
        }
    }
    if is_volume_root(path) {
        return Err(windows_shared_directory_refusal(
            path,
            "it is the root of a drive or share",
        ));
    }
    let names = std::fs::read_dir(path)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.file_name().to_string_lossy().into_owned()))
                .collect::<std::io::Result<Vec<_>>>()
        })
        .map_err(|error| {
            windows_shared_directory_refusal(
                path,
                &format!("cannot tell whether only the audit log uses it ({error})"),
            )
        })?;
    match names
        .into_iter()
        .find(|name| !is_log_directory_entry(name, logs))
    {
        Some(name) => Err(windows_shared_directory_refusal(
            path,
            &format!("it also holds {name:?}, which is not an audit file"),
        )),
        None => Ok(()),
    }
}

/// Only call after this process's non-recursive `create_dir` succeeded for this
/// exact path. Existing paths must use the owner check in
/// `harden_windows_private_directory`; so does a new directory that already has
/// an entry, because another process got there first.
#[cfg(windows)]
pub fn harden_fresh_windows_private_directory(path: &Path) -> Result<(), AuditError> {
    use std::os::windows::fs::MetadataExt as _;

    let directory = windows_security_handle(path, true, true, false)
        .map_err(|error| windows_security_handle_error(path, true, &error))?;
    let identity = open_file_identity(&directory).map_err(|error| {
        AuditError::Io(format!(
            "cannot identify fresh Windows audit directory {}: {error}",
            path.display()
        ))
    })?;
    let metadata = directory.metadata().map_err(|error| {
        AuditError::Io(format!(
            "cannot inspect fresh Windows audit directory {}: {error}",
            path.display()
        ))
    })?;
    if !metadata.is_dir() || metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(AuditError::Io(format!(
            "fresh Windows audit directory {} is a reparse point or non-directory",
            path.display()
        )));
    }
    let mut entries = std::fs::read_dir(path).map_err(|error| {
        AuditError::Io(format!(
            "cannot inspect entries in fresh Windows audit directory {}: {error}",
            path.display()
        ))
    })?;
    if let Some(entry) = entries.next() {
        entry.map_err(|error| {
            AuditError::Io(format!(
                "cannot inspect entry in fresh Windows audit directory {}: {error}",
                path.display()
            ))
        })?;
        return harden_windows_private_directory(path);
    }
    let current = std::fs::symlink_metadata(path).map_err(|error| {
        AuditError::Io(format!(
            "cannot recheck fresh Windows audit directory {}: {error}",
            path.display()
        ))
    })?;
    if metadata_identity(&current).map_err(|error| {
        AuditError::Io(format!(
            "cannot identify fresh Windows audit directory path {}: {error}",
            path.display()
        ))
    })? != identity
    {
        return Err(AuditError::Io(format!(
            "fresh Windows audit directory {} changed identity before owner hardening",
            path.display()
        )));
    }
    harden_windows_private_acl(&directory, path, true, true, false)
}

/// Prepare startup's directory tree one component at a time. Each successful
/// non-recursive creation carries its own fresh-object proof; a raced or
/// pre-existing final directory needs a trusted owner and is made private.
#[cfg(windows)]
pub fn create_windows_private_audit_directory(path: &Path) -> Result<(), AuditError> {
    let normalized = lexically_normalize_windows_audit_directory(path)?;
    let mut current = PathBuf::new();
    let mut hardened_final = false;
    let mut inside_private_subtree = false;
    for component in normalized.components() {
        match component {
            Component::Prefix(prefix) => current.push(prefix.as_os_str()),
            Component::RootDir => current.push(component.as_os_str()),
            Component::Normal(name) => {
                let parent = open_windows_audit_directory_nofollow(&current)?;
                current.push(name);
                match std::fs::create_dir(&current) {
                    Ok(()) => {
                        harden_fresh_windows_private_directory(&current)?;
                        inside_private_subtree = true;
                        hardened_final = current == normalized;
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        // The check inside also refuses a junction, and it names
                        // the repair when the access list locks this process out.
                        if current == normalized || inside_private_subtree {
                            harden_windows_private_directory(&current)?;
                            hardened_final = current == normalized;
                        }
                        open_windows_audit_directory_nofollow(&current)?;
                    }
                    Err(error) => {
                        return Err(AuditError::Io(format!(
                            "cannot create private Windows audit directory {}: {error}",
                            current.display()
                        )));
                    }
                }
                parent.authenticate_current_path()?;
            }
            Component::CurDir | Component::ParentDir => unreachable!("normalized path"),
        }
    }
    if !hardened_final {
        harden_windows_private_directory(&normalized)?;
    }
    Ok(())
}

/// Harden a directory that was already opened through a no-follow capability.
/// The pathname is re-opened only to prove it still identifies that held
/// directory before the DACL is changed.
#[cfg(windows)]
pub(crate) fn harden_windows_private_directory_handle(
    directory: &File,
    display_path: &Path,
) -> Result<(), AuditError> {
    harden_windows_private_acl(directory, display_path, true, false, false)
}

/// Harden an already-open private regular file without resolving its pathname
/// again. Capability-scoped callers use this after opening a child through an
/// already-verified directory handle: re-opening `display_path` here would
/// reintroduce a parent-directory replacement race.
#[cfg(windows)]
pub(crate) fn harden_windows_private_file_handle(
    file: &File,
    display_path: &Path,
) -> Result<(), AuditError> {
    use std::os::windows::fs::MetadataExt as _;

    let metadata = file.metadata().map_err(|error| {
        AuditError::Io(format!(
            "cannot stat opened audit file {} to confirm it is a private regular file: {error}",
            display_path.display()
        ))
    })?;
    if !metadata.file_type().is_file() {
        return Err(AuditError::Io(format!(
            "audit path {} is not a regular file after opening; refusing to write audit records to it",
            display_path.display()
        )));
    }
    if metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
        return Err(AuditError::Io(format!(
            "audit path {} is a reparse point; refusing to follow it",
            display_path.display()
        )));
    }
    match metadata.number_of_links() {
        Some(1) => {}
        Some(links) => {
            return Err(AuditError::Io(format!(
                "audit path {} has {links} hard links; refusing a file that can alias another path",
                display_path.display()
            )));
        }
        None => {
            return Err(AuditError::Io(format!(
                "audit path {} did not report a link count",
                display_path.display()
            )));
        }
    }
    harden_windows_private_acl(file, display_path, false, false, false)
}

/// Normalize a spool file created by this process with `create_new(true)`
/// beneath an authenticated private directory. A pre-existing file must use
/// [`harden_windows_private_file_handle`], which checks its owner.
#[cfg(windows)]
pub(crate) fn harden_fresh_windows_private_file_handle(
    file: &File,
    display_path: &Path,
) -> Result<(), AuditError> {
    harden_windows_private_acl(file, display_path, false, true, false)
}

/// After opening, confirm the OPEN handle is a regular file — catching a TOCTOU
/// swap between [`reject_unsafe_existing`] and the open — and harden it to its
/// platform's owner-only policy. Unix applies `0600` to the descriptor. Windows
/// authenticates a second no-follow handle to the same file and requires a
/// trusted owner and one protected full-control ACE for the current user.
#[cfg_attr(unix, allow(dead_code))]
pub(crate) fn harden_open_regular_file(file: &File, path: &Path) -> Result<(), AuditError> {
    let metadata = file.metadata().map_err(|e| {
        AuditError::Io(format!(
            "cannot stat opened audit file {} to confirm it is a private regular file: {e}",
            path.display()
        ))
    })?;
    if !metadata.file_type().is_file() {
        return Err(AuditError::Io(format!(
            "audit path {} is not a regular file after opening (the path may have been swapped); \
             refusing to write audit records to it",
            path.display()
        )));
    }
    let path_metadata = std::fs::symlink_metadata(path).map_err(|e| {
        AuditError::Io(format!(
            "cannot authenticate audit path {} after opening it: {e}",
            path.display()
        ))
    })?;
    if path_metadata.file_type().is_symlink() || !path_metadata.file_type().is_file() {
        return Err(AuditError::Io(format!(
            "audit path {} changed to a link or non-regular object while it was opened",
            path.display()
        )));
    }
    let opened_identity = open_file_identity(file).map_err(|e| {
        AuditError::Io(format!(
            "cannot authenticate opened audit file {}: {e}",
            path.display()
        ))
    })?;
    let path_identity = metadata_identity(&path_metadata).map_err(|e| {
        AuditError::Io(format!(
            "cannot authenticate audit path {}: {e}",
            path.display()
        ))
    })?;
    if opened_identity != path_identity {
        return Err(AuditError::Io(format!(
            "audit path {} changed identity while it was opened",
            path.display()
        )));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;

        if metadata.nlink() != 1 {
            return Err(AuditError::Io(format!(
                "audit path {} has {} hard links; refusing a file that can alias another path",
                path.display(),
                metadata.nlink()
            )));
        }
        let expected_uid = rustix::process::geteuid().as_raw();
        if metadata.uid() != expected_uid {
            return Err(AuditError::Io(format!(
                "audit path {} is owned by uid {}, expected the effective uid {expected_uid}",
                path.display(),
                metadata.uid()
            )));
        }
        let mode = metadata.permissions().mode() & 0o777;
        if mode != 0o600 {
            let mut permissions = metadata.permissions();
            permissions.set_mode(0o600);
            file.set_permissions(permissions).map_err(|e| {
                AuditError::Io(format!(
                    "cannot set private 0600 mode on audit file {}: {e}",
                    path.display()
                ))
            })?;
        }
    }
    #[cfg(windows)]
    {
        harden_windows_private_file_handle(file, path)?;
    }
    Ok(())
}

/// Open (creating when absent) a private, symlink-safe append handle and
/// report whether this exact open created its directory entry. That outcome,
/// rather than an earlier path observation, determines the required parent
/// directory fsync.
#[cfg_attr(unix, allow(dead_code))]
fn open_private_append_file_with_creation(
    path: &Path,
) -> Result<OpenedPrivateAuditFile, AuditError> {
    reject_unsafe_existing(path)?;
    #[cfg(windows)]
    {
        open_or_create_private_windows_file(path, WindowsPrivateOpenMode::Append).map_err(|error| {
            AuditError::Io(format!("cannot open audit log {}: {error}", path.display()))
        })
    }
    #[cfg(not(windows))]
    {
        let open_existing = || {
            let mut options = OpenOptions::new();
            options.read(true).append(true);
            #[cfg(unix)]
            options.mode(0o600);
            configure_no_follow(&mut options);
            options.open(path)
        };
        let (file, created) = match open_existing() {
            Ok(file) => (file, false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut create = OpenOptions::new();
                create.create_new(true).read(true).append(true);
                #[cfg(unix)]
                create.mode(0o600);
                configure_no_follow(&mut create);
                match create.open(path) {
                    Ok(file) => (file, true),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        let file = open_existing().map_err(|error| {
                            AuditError::Io(format!(
                                "failed to authenticate concurrently created audit log {}: {error}",
                                path.display()
                            ))
                        })?;
                        (file, false)
                    }
                    Err(error) => {
                        return Err(AuditError::Io(format!(
                            "failed to create audit log {}: {error}",
                            path.display()
                        )));
                    }
                }
            }
            Err(error) => {
                return Err(AuditError::Io(format!(
                    "failed to open audit log {}: {error}",
                    path.display()
                )));
            }
        };
        harden_open_regular_file(&file, path)?;
        Ok(OpenedPrivateAuditFile { file, created })
    }
}

/// Open (creating when absent) a private, symlink-safe append handle for the
/// audit log at `path`: reject a pre-planted non-regular target, create with
/// mode `0600` on Unix, then confirm/harden the opened inode.
#[cfg_attr(unix, allow(dead_code))]
pub(crate) fn open_private_append_file(path: &Path) -> Result<File, AuditError> {
    Ok(open_private_append_file_with_creation(path)?.file)
}

/// Open (creating when absent) a private, symlink-safe read/write handle and
/// report whether this exact open created the lock sidecar.
#[cfg(not(unix))]
fn open_private_lock_file(path: &Path) -> Result<OpenedPrivateAuditFile, AuditError> {
    reject_unsafe_existing(path)?;
    #[cfg(windows)]
    {
        open_or_create_private_windows_file(path, WindowsPrivateOpenMode::ReadWrite).map_err(
            |error| {
                AuditError::Io(format!(
                    "cannot open audit lock sidecar {}: {error}",
                    path.display()
                ))
            },
        )
    }
    #[cfg(not(windows))]
    {
        let open_existing = || {
            let mut options = OpenOptions::new();
            options.read(true).write(true).truncate(false);
            #[cfg(unix)]
            options.mode(0o600);
            configure_no_follow(&mut options);
            options.open(path)
        };
        let (file, created) = match open_existing() {
            Ok(file) => (file, false),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let mut create = OpenOptions::new();
                create
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .truncate(false);
                #[cfg(unix)]
                create.mode(0o600);
                configure_no_follow(&mut create);
                match create.open(path) {
                    Ok(file) => (file, true),
                    Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                        let file = open_existing().map_err(|error| {
                            AuditError::Io(format!(
                                "cannot authenticate concurrently created audit lock sidecar {}: {error}",
                                path.display()
                            ))
                        })?;
                        (file, false)
                    }
                    Err(error) => {
                        return Err(AuditError::Io(format!(
                            "cannot create audit lock sidecar {}: {error}",
                            path.display()
                        )));
                    }
                }
            }
            Err(error) => {
                return Err(AuditError::Io(format!(
                    "cannot open audit lock sidecar {}: {error}",
                    path.display()
                )));
            }
        };
        harden_open_regular_file(&file, path)?;
        Ok(OpenedPrivateAuditFile { file, created })
    }
}

/// Create a brand-new private file at `path`, failing closed if it already
/// exists (`O_CREAT|O_EXCL`, which also refuses a pre-planted symlink). Used for
/// the anchor's unpredictable same-directory temporary (bead oraclemcp-qa100 .15).
#[cfg_attr(unix, allow(dead_code))]
pub fn create_new_private_file(path: &Path) -> Result<File, AuditError> {
    #[cfg(windows)]
    let creation_parent = windows_private_creation_parent(path)?;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let file = options.open(path).map_err(|e| {
        AuditError::Io(format!(
            "cannot create private audit temporary {}: {e}",
            path.display()
        ))
    })?;
    #[cfg(windows)]
    {
        harden_windows_private_acl(&file, path, false, true, false)?;
        creation_parent.authenticate_current_path()?;
    }
    #[cfg(not(windows))]
    harden_open_regular_file(&file, path)?;
    Ok(file)
}

/// Create a private audit file relative to an already authenticated parent
/// directory.  The returned descriptor and all identity checks stay bound to
/// that parent capability, so a parent-path replacement cannot redirect an
/// anchor temporary after it was accepted.
#[cfg(unix)]
pub(crate) fn create_new_private_file_at(
    parent: &CapDir,
    name: &Path,
    display_path: &Path,
) -> Result<File, AuditError> {
    let mut options = CapOpenOptions::new();
    options.write(true).create_new(true);
    configure_private_cap_open(&mut options);
    let file = parent
        .open_with(name, &options)
        .map(|file| file.into_std())
        .map_err(|error| {
            AuditError::Io(format!(
                "cannot create private audit temporary {}: {error}",
                display_path.display()
            ))
        })?;
    harden_open_regular_file_at(parent, &file, name, display_path)?;
    Ok(file)
}

/// fsync the parent directory of `path` so a *newly created* file's directory
/// entry is itself durable (bead oraclemcp-g4xi). Creating and even fsyncing a
/// file only guarantees its contents are on disk once the directory entry that
/// names it is also fsynced; without this a crash immediately after creating the
/// audit log (or its lock sidecar) could lose the file entirely, taking with it
/// the tamper-evidence for everything logged in that window. Fails closed: audit
/// durability is not best-effort.
#[cfg(all(unix, test))]
fn fsync_parent_dir(path: &Path) -> Result<(), AuditError> {
    #[cfg(test)]
    PARENT_DIR_FSYNCS.with(|c| c.set(c.get() + 1));
    let dir = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let handle = File::open(dir).map_err(|e| {
        AuditError::Io(format!(
            "cannot open audit directory {} to fsync it: {e}",
            dir.display()
        ))
    })?;
    handle.sync_all().map_err(|e| {
        AuditError::Io(format!(
            "cannot fsync audit directory {}: {e}",
            dir.display()
        ))
    })
}

/// Non-Unix fallback: `fsync` of a directory handle is a POSIX primitive and
/// `File::open` on a directory is unsupported on Windows, whose create/rename
/// durability story differs. The append-fd fsync in [`FileAuditSink::flush`]
/// remains the durability guarantee there.
#[cfg(not(unix))]
fn fsync_parent_dir(_path: &Path) -> Result<(), AuditError> {
    #[cfg(test)]
    PARENT_DIR_FSYNCS.with(|c| c.set(c.get() + 1));
    Ok(())
}

/// A durable append-only file sink. Each record is one JSON line; `flush`
/// performs an `fsync` (`File::sync_all`).
///
/// Opening a writable sink takes an exclusive advisory OS lock on the log's
/// `<path>.lock` sidecar (bead oraclemcp-mbu1). A second oraclemcp instance
/// pointed at the same log fails closed at open time with
/// [`AuditError::Locked`] rather than both instances resuming from the same
/// tail and forking the tamper-evident hash chain. The lock is held for the
/// sink's lifetime and released on drop / process exit.
pub struct FileAuditSink {
    file: Mutex<File>,
    /// The advisory lock guarding this log against a concurrent writer. Held
    /// for the sink's lifetime; released when the sink drops. Never read after
    /// construction — its lifetime IS its purpose.
    _lock: AuditLogLock,
    #[cfg(unix)]
    parent: HeldAuditParent,
    #[cfg(windows)]
    parent: WindowsAuditParent,
}

/// Opaque proof that one exact open primary audit ledger was fully
/// authenticated under a particular keyring and checked against its head
/// anchor. Shipping recovery and auditor resume share this token so neither can
/// trust a merely structural tail or re-read a path after a worker starts.
#[derive(Clone, Debug)]
pub struct AuthenticatedAuditTail {
    tail: Option<ResumeTail>,
    keyring_proof: Vec<(String, String)>,
}

impl AuthenticatedAuditTail {
    pub(crate) fn chain_tail(&self) -> Option<(u64, String)> {
        self.tail
            .as_ref()
            .map(|tail| (tail.seq, tail.entry_hash.clone()))
    }

    fn matches_keyring(&self, keys: &[SigningKey]) -> bool {
        self.keyring_proof == authenticated_tail_keyring_proof(keys)
    }
}

const AUTHENTICATED_TAIL_KEYRING_DOMAIN: &str = "oraclemcp:audit-authenticated-tail-keyring:v1";

fn authenticated_tail_keyring_proof(keys: &[SigningKey]) -> Vec<(String, String)> {
    keys.iter()
        .map(|key| {
            (
                key.key_id().to_owned(),
                key.sign(AUTHENTICATED_TAIL_KEYRING_DOMAIN),
            )
        })
        .collect()
}

fn verify_anchor_with_keys(anchor: &ChainAnchor, keys: &[SigningKey]) -> Result<(), AuditError> {
    let Some(key) = keys.iter().find(|key| key.key_id() == anchor.key_id) else {
        return Err(AuditError::ResumeRefused(format!(
            "head anchor names audit key_id {:?}, which is absent from the configured active+historical keyring; add the authentic historical verification key and run `oraclemcp audit verify` before restarting",
            anchor.key_id
        )));
    };
    if !anchor.mac_is_valid(key) {
        return Err(AuditError::ResumeRefused(
            "head anchor MAC does not verify under its configured audit key - the sidecar was rewritten, forged, or the key bytes changed behind an existing key_id; inspect with `oraclemcp audit verify` and restore the authentic key/tail before restarting"
                .to_owned(),
        ));
    }
    Ok(())
}

impl FileAuditSink {
    /// Open (creating + appending) the audit file at `path`, taking the
    /// exclusive advisory writer lock first so a concurrent oraclemcp instance
    /// on the same log fails closed instead of forking the hash chain.
    pub fn open(path: impl AsRef<Path>) -> Result<Self, AuditError> {
        let path = path.as_ref();
        // A pathname can be deleted or replaced between an existence probe and
        // a no-follow open. The test hook occupies that historical gap; only
        // each secure open's actual create result controls directory durability.
        run_file_audit_open_hook();
        #[cfg(unix)]
        let (lock, file, parent) = {
            // Hold the parent capability before either sibling is opened. Both
            // child opens and the later fsync are relative to this exact
            // descriptor, so a path rename cannot split their durability
            // relationship.
            let parent = HeldAuditParent::open(path)?;
            let (lock, lock_created) = AuditLogLock::acquire_at(&parent, path)?;
            let audit_name = audit_file_name(path)?;
            let OpenedPrivateAuditFile {
                file,
                created: audit_created,
            } = open_private_append_file_with_creation_at(&parent.dir, audit_name, path)?;
            if audit_created || lock_created {
                run_file_audit_parent_sync_hook();
            }
            // A newly created child needs a directory sync, but every
            // successful reopen must prove that the configured parent still
            // names the held directory. Otherwise a parent replacement after
            // the capability walk can be reported as a successful reopen of a
            // different configured location.
            parent.authenticate_current_path()?;
            if audit_created || lock_created {
                parent.sync()?;
            }
            (lock, file, parent)
        };
        #[cfg(windows)]
        let (lock, file, parent) = {
            // The Windows child opens use no-follow handles, but those flags
            // protect only a pathname's final component. Retain the complete
            // parent walk across both sibling opens so an intermediate junction
            // cannot split the lock and ledger into different directories.
            let parent = open_windows_audit_parent_for_file(path)?;
            let (lock, lock_created) = AuditLogLock::acquire(path)?;
            let OpenedPrivateAuditFile {
                file,
                created: audit_created,
            } = open_private_append_file_with_creation(path)?;
            parent.authenticate_current_path()?;
            if audit_created || lock_created {
                fsync_parent_dir(path)?;
            }
            (lock, file, parent)
        };
        #[cfg(not(any(unix, windows)))]
        let (lock, file) = {
            // Lock BEFORE opening the append fd: fail fast on contention, and
            // never leave a half-armed writer if the lock is already held.
            let (lock, lock_created) = AuditLogLock::acquire(path)?;
            let OpenedPrivateAuditFile {
                file,
                created: audit_created,
            } = open_private_append_file_with_creation(path)?;
            if audit_created || lock_created {
                fsync_parent_dir(path)?;
            }
            (lock, file)
        };
        Ok(FileAuditSink {
            file: Mutex::new(file),
            _lock: lock,
            #[cfg(unix)]
            parent,
            #[cfg(windows)]
            parent,
        })
    }

    /// Identity of the exact open primary-log handle. Used by the WORM
    /// forwarder constructor to prove the two destinations are independent.
    pub(crate) fn open_identity(&self) -> Result<OpenFileIdentity, AuditError> {
        open_file_identity(&self.file.lock()).map_err(|error| {
            AuditError::Io(format!(
                "cannot establish primary audit file identity: {error}"
            ))
        })
    }

    /// Stream and structurally verify the exact open primary ledger, retaining
    /// only its tail. WORM startup uses this to reject a new or lagging mirror
    /// before the server can accept work.
    pub(crate) fn structural_tail(&self) -> Result<Option<(u64, String)>, AuditError> {
        let mut file = self.file.lock();
        file.seek(SeekFrom::Start(0)).map_err(|error| {
            AuditError::Io(format!(
                "cannot seek primary audit log for mirror verification: {error}"
            ))
        })?;
        let result = (|| {
            let mut reader = JsonlReader::new(BufReader::new(&mut *file));
            let mut expected_seq = 1_u64;
            let mut previous_hash = GENESIS_HASH.to_owned();
            let mut tail = None;
            while let Some(record) = reader.next_record().map_err(|error| {
                AuditError::Io(format!(
                    "cannot stream primary audit log for mirror verification: {error}"
                ))
            })? {
                if record.seq != expected_seq
                    || record.prev_hash != previous_hash
                    || !record.hash_is_valid()
                {
                    return Err(AuditError::ChainBroken(record.seq));
                }
                expected_seq = expected_seq.saturating_add(1);
                previous_hash.clone_from(&record.entry_hash);
                tail = Some((record.seq, record.entry_hash));
            }
            Ok(tail)
        })();
        file.seek(SeekFrom::End(0)).map_err(|error| {
            AuditError::Io(format!(
                "cannot restore primary audit log append position: {error}"
            ))
        })?;
        result
    }

    /// Authenticate the complete exact-open primary ledger before any shipping
    /// recovery can mutate state or start a worker. The walk verifies hashes,
    /// signatures, monotonic sequence, one-way key epochs, and the optional
    /// authenticated head anchor with bounded memory.
    pub fn authenticate_existing_chain(
        &self,
        audit_path: &Path,
        anchor_path: &Path,
        keys: &[SigningKey],
    ) -> Result<AuthenticatedAuditTail, AuditError> {
        #[cfg(unix)]
        self.parent.authenticate_current_path()?;
        #[cfg(windows)]
        self.parent.authenticate_current_path()?;
        require_anchor_in_ledger_parent(audit_path, anchor_path).map_err(|error| {
            AuditError::ResumeRefused(format!(
                "head anchor sidecar {} cannot authenticate primary audit ledger {} ({error}); refusing to arm audit shipping",
                anchor_path.display(),
                audit_path.display()
            ))
        })?;
        #[cfg(unix)]
        let anchor =
            crate::anchor::load_anchor_from_open_audit_parent(anchor_path, &self.parent.dir);
        #[cfg(windows)]
        let anchor =
            crate::anchor::load_anchor_from_open_audit_parent(anchor_path, self.parent.directory());
        #[cfg(not(any(unix, windows)))]
        let anchor = Err(crate::AnchorLoadError {
            message: "cannot authenticate an open audit ledger because this platform cannot bind its parent directory capability".to_owned(),
        });
        let anchor = anchor.map_err(|error| {
            AuditError::ResumeRefused(format!(
                "head anchor sidecar {} is present but unreadable ({error}); refusing to arm audit shipping without confirming the durable chain head",
                anchor_path.display()
            ))
        })?;
        if let Some(anchor) = anchor.as_ref() {
            verify_anchor_with_keys(anchor, keys)?;
        }

        let mut file = self.file.lock();
        file.seek(SeekFrom::Start(0)).map_err(|error| {
            AuditError::Io(format!(
                "cannot seek primary audit log for authenticated shipping recovery: {error}"
            ))
        })?;
        let result = (|| {
            let mut reader = JsonlReader::new(BufReader::new(&mut *file));
            let mut verifier = ChainVerifier::new(keys);
            let mut tail = None;
            let mut anchored_hash = None;
            let mut index = 0_usize;
            loop {
                let record = match reader.next_record() {
                    Ok(Some(record)) => record,
                    Ok(None) => break,
                    Err(error) => {
                        return Err(AuditError::ResumeRefused(format!(
                            "cannot authenticate primary audit log {} before shipping recovery: {error}",
                            audit_path.display()
                        )));
                    }
                };
                if let Some(VerifyOutcome::Broken { seq, reason, .. }) =
                    verifier.observe(index, &record)
                {
                    return Err(map_resume_break(audit_path, seq, &reason));
                }
                if anchor
                    .as_ref()
                    .is_some_and(|anchor| anchor.seq == record.seq)
                {
                    anchored_hash = Some(record.entry_hash.clone());
                }
                tail = Some(ResumeTail {
                    seq: record.seq,
                    entry_hash: record.entry_hash.clone(),
                    key_id: record.key_id.clone(),
                });
                index = index.saturating_add(1);
            }

            if let Some(anchor) = anchor.as_ref() {
                let chain_seq = tail.as_ref().map_or(0, |tail| tail.seq);
                if anchor.seq > chain_seq {
                    return Err(AuditError::ResumeRefused(format!(
                        "head anchor attests durable seq {} but the audit log {} ends at seq {} - trailing records were removed",
                        anchor.seq,
                        audit_path.display(),
                        chain_seq
                    )));
                }
                if anchored_hash.as_deref() != Some(anchor.entry_hash.as_str()) {
                    return Err(AuditError::ResumeRefused(format!(
                        "record at the anchored seq {} in {} does not match the authenticated head anchor",
                        anchor.seq,
                        audit_path.display()
                    )));
                }
            }

            Ok(AuthenticatedAuditTail {
                tail,
                keyring_proof: authenticated_tail_keyring_proof(keys),
            })
        })();
        file.seek(SeekFrom::End(0)).map_err(|error| {
            AuditError::Io(format!(
                "cannot restore primary audit log append position after authentication: {error}"
            ))
        })?;
        result
    }

    fn write_record(
        &self,
        record: &AuditRecord,
        certificate: Option<&BoundAuditVerdictCertificate>,
    ) -> Result<(), AuditError> {
        let serialized = if let Some(certificate) = certificate {
            let mut value =
                serde_json::to_value(record).map_err(|e| AuditError::Io(e.to_string()))?;
            let object = value
                .as_object_mut()
                .expect("audit record always serializes as an object");
            object.insert(
                "verdict_certificate".to_owned(),
                serde_json::to_value(certificate).map_err(|e| AuditError::Io(e.to_string()))?,
            );
            serde_json::to_vec(&value).map_err(|e| AuditError::Io(e.to_string()))?
        } else {
            // Preserve the existing byte-exact JSONL representation for normal
            // records so WORM mirrors remain byte-identical.
            serde_json::to_vec(record).map_err(|e| AuditError::Io(e.to_string()))?
        };
        // Escape U+2028/U+2029 so a client-controlled field value cannot forge a
        // line boundary for a line-oriented downstream reader. The WORM mirror
        // applies the identical transform, so the two stay byte-identical.
        let mut line = crate::record::escape_json_line_separators(serialized);
        line.push(b'\n');
        let mut file = self.file.lock();
        file.write_all(&line)
            .map_err(|e| AuditError::Io(e.to_string()))
    }
}

impl AuditSink for FileAuditSink {
    fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
        self.write_record(record, None)
    }

    fn append_with_verdict_certificate(
        &self,
        record: &AuditRecord,
        certificate: &BoundAuditVerdictCertificate,
    ) -> Result<(), AuditError> {
        self.write_record(record, Some(certificate))
    }

    fn flush(&self) -> Result<(), AuditError> {
        let f = self.file.lock();
        // fsync: the bytes are durably on disk before we return.
        f.sync_all().map_err(|e| AuditError::Io(e.to_string()))
    }
}

/// An in-memory sink for tests: records every appended entry and counts flushes
/// so tests can assert fsync-before-execute ordering.
#[derive(Default)]
pub struct MemoryAuditSink {
    records: Mutex<Vec<AuditRecord>>,
    certificates: Mutex<Vec<Option<BoundAuditVerdictCertificate>>>,
    flushes: Mutex<usize>,
}

impl MemoryAuditSink {
    /// A new empty memory sink.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// A snapshot of appended records.
    #[must_use]
    pub fn records(&self) -> Vec<AuditRecord> {
        self.records.lock().clone()
    }

    /// Redacted certificates aligned by index with [`Self::records`].
    #[must_use]
    pub fn certificates(&self) -> Vec<Option<BoundAuditVerdictCertificate>> {
        self.certificates.lock().clone()
    }

    /// How many times `flush` was called.
    #[must_use]
    pub fn flush_count(&self) -> usize {
        *self.flushes.lock()
    }
}

impl AuditSink for MemoryAuditSink {
    fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
        self.records.lock().push(record.clone());
        self.certificates.lock().push(None);
        Ok(())
    }

    fn append_with_verdict_certificate(
        &self,
        record: &AuditRecord,
        certificate: &BoundAuditVerdictCertificate,
    ) -> Result<(), AuditError> {
        self.records.lock().push(record.clone());
        self.certificates.lock().push(Some(certificate.clone()));
        Ok(())
    }

    fn flush(&self) -> Result<(), AuditError> {
        *self.flushes.lock() += 1;
        Ok(())
    }
}

/// Keyless structural walk of a persisted chain prefix: each record's own
/// `entry_hash` must recompute from its content, `prev_hash` must link to the
/// previous record's `entry_hash` (genesis for the first), and `seq` must
/// increase by exactly one. Returns a human description of the first break, or
/// `None` for a structurally intact prefix.
///
/// This is the subset of [`crate::verify_records`] that needs no signing key.
/// The production resume path now folds this walk into the single streaming
/// [`ChainVerifier`] pass (bead oraclemcp-qa100 .29); this standalone helper is
/// retained only so a test can assert a forgery is *structurally* intact.
#[cfg(test)]
fn structural_break(records: &[AuditRecord]) -> Option<String> {
    let mut prev_hash: &str = GENESIS_HASH;
    let mut prev_seq: Option<u64> = None;
    for (index, record) in records.iter().enumerate() {
        let pos = index + 1;
        if !record.hash_is_valid() {
            return Some(format!(
                "record #{pos} (seq {}) entry_hash does not recompute from its content \
                 (in-place edit)",
                record.seq
            ));
        }
        if record.prev_hash.as_str() != prev_hash {
            return Some(format!(
                "record #{pos} (seq {}) prev_hash does not link to the previous record's \
                 entry_hash (reordered, inserted, or deleted record)",
                record.seq
            ));
        }
        let expected = prev_seq.map_or(1, |s| s + 1);
        if record.seq != expected {
            return Some(format!(
                "record #{pos} has a non-monotonic seq (expected {expected}, found {})",
                record.seq
            ));
        }
        prev_hash = &record.entry_hash;
        prev_seq = Some(record.seq);
    }
    None
}

/// A read-only audit ledger plus the no-follow parent capability that opened
/// it.  Recovery keeps this pair alive through every anchor and divergence
/// check: a caller cannot verify a ledger from one directory and then inspect
/// an anchor through a replacement pathname.
struct BoundAuditLedger {
    // `None` means the primary child is genuinely absent beneath this held
    // parent. Retaining the parent is still essential: a surviving anchor
    // proves that absence is a removed ledger, not a first-run genesis state.
    file: Option<File>,
    #[cfg(unix)]
    parent: CapDir,
    #[cfg(windows)]
    parent: WindowsAuditParent,
}

/// A bound primary ledger can authenticate only a sibling anchor. A sidecar
/// in another directory has no relationship to the parent capability that
/// opened the ledger, so accepting it would recreate the path-substitution
/// ambiguity this type exists to remove.
fn require_anchor_in_ledger_parent(
    audit_path: &Path,
    anchor_path: &Path,
) -> Result<(), crate::AnchorLoadError> {
    let audit_parent = audit_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let anchor_parent = anchor_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    #[cfg(unix)]
    let same_parent = {
        let audit_parent = lexically_normalize_audit_directory(audit_parent).map_err(|error| {
            crate::AnchorLoadError {
                message: format!(
                    "cannot normalize primary audit parent {}: {error}",
                    audit_parent.display()
                ),
            }
        })?;
        let anchor_parent =
            lexically_normalize_audit_directory(anchor_parent).map_err(|error| {
                crate::AnchorLoadError {
                    message: format!(
                        "cannot normalize anchor parent {}: {error}",
                        anchor_parent.display()
                    ),
                }
            })?;
        audit_parent == anchor_parent
    };
    #[cfg(windows)]
    let same_parent =
        {
            let audit_parent =
                lexically_normalize_windows_audit_directory(audit_parent).map_err(|error| {
                    crate::AnchorLoadError {
                        message: format!(
                            "cannot normalize primary audit parent {}: {error}",
                            audit_parent.display()
                        ),
                    }
                })?;
            let anchor_parent = lexically_normalize_windows_audit_directory(anchor_parent)
                .map_err(|error| crate::AnchorLoadError {
                    message: format!(
                        "cannot normalize anchor parent {}: {error}",
                        anchor_parent.display()
                    ),
                })?;
            audit_parent == anchor_parent
        };
    #[cfg(not(any(unix, windows)))]
    let same_parent = audit_parent == anchor_parent;
    if same_parent {
        Ok(())
    } else {
        Err(crate::AnchorLoadError {
            message: format!(
                "anchor {} is not a sibling of the bound primary audit ledger {}; refusing an unbound sidecar",
                anchor_path.display(),
                audit_path.display()
            ),
        })
    }
}

impl BoundAuditLedger {
    /// Open an existing primary ledger and bind its parent for the remainder
    /// of recovery. A genuinely absent ledger still means first-run genesis;
    /// an unsafe or unreadable existing path fails closed.
    fn open(path: &Path) -> Result<Option<Self>, AuditError> {
        #[cfg(unix)]
        {
            let parent_path = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            let parent = match open_existing_audit_directory(parent_path) {
                Ok((parent, _)) => parent,
                Err(AuditDirectoryOpenError::Missing) => return Ok(None),
                Err(AuditDirectoryOpenError::Rejected(error)) => return Err(error),
            };
            let name = audit_file_name(path)?;
            reject_unsafe_existing_at(&parent, name, path)?;
            let mut options = CapOpenOptions::new();
            options.read(true);
            configure_private_cap_open(&mut options);
            let file = match parent.open_with(name, &options) {
                Ok(file) => Some(file.into_std()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(AuditError::ResumeRefused(format!(
                        "cannot open audit log {} through its bound parent to resume the hash chain: {error}",
                        path.display()
                    )));
                }
            };
            if let Some(file) = file.as_ref() {
                harden_open_regular_file_at(&parent, file, name, path)?;
            }
            Ok(Some(Self { file, parent }))
        }

        #[cfg(windows)]
        {
            let parent_path = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or_else(|| Path::new("."));
            match std::fs::symlink_metadata(parent_path) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
                Err(error) => {
                    return Err(AuditError::ResumeRefused(format!(
                        "cannot inspect audit parent {} to resume the hash chain: {error}",
                        parent_path.display()
                    )));
                }
            }
            let parent = open_windows_audit_directory_nofollow(parent_path)?;
            let name = audit_file_name(path)?;
            let mut options = CapOpenOptions::new();
            options.read(true).follow(FollowSymlinks::No);
            let file = match parent.directory().open_with(name, &options) {
                Ok(file) => Some(file.into_std()),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
                Err(error) => {
                    return Err(AuditError::ResumeRefused(format!(
                        "cannot open audit log {} through its bound parent to resume the hash chain: {error}",
                        path.display()
                    )));
                }
            };
            // The retained Windows component handles deny parent replacement;
            // this existing identity check then rejects a final-file swap.
            if let Some(file) = file.as_ref() {
                harden_open_regular_file(file, path)?;
            }
            Ok(Some(Self { file, parent }))
        }

        #[cfg(not(any(unix, windows)))]
        {
            Err(AuditError::ResumeRefused(format!(
                "cannot resume audit log {} because this platform cannot bind its parent directory capability",
                path.display()
            )))
        }
    }

    fn load_anchor(
        &self,
        audit_path: &Path,
        anchor_path: &Path,
    ) -> Result<Option<ChainAnchor>, crate::AnchorLoadError> {
        require_anchor_in_ledger_parent(audit_path, anchor_path)?;
        #[cfg(unix)]
        {
            crate::anchor::load_anchor_from_open_audit_parent(anchor_path, &self.parent)
        }
        #[cfg(windows)]
        {
            crate::anchor::load_anchor_from_open_audit_parent(anchor_path, self.parent.directory())
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = anchor_path;
            Err(crate::AnchorLoadError {
                message: "audit parent capability binding is unavailable on this platform"
                    .to_owned(),
            })
        }
    }
}

/// The resume seed captured from the last durable record of an existing audit
/// log: enough to continue the ONE hash chain without retaining every record.
#[derive(Clone, Debug)]
struct ResumeTail {
    seq: u64,
    entry_hash: String,
    key_id: Option<String>,
}

/// Stream one already-open audit ledger line by line with **bounded memory**,
/// running the same structural (keyless) + keyed verification the previous
/// whole-file resume path ran, and return the last record as the resume seed
/// (bead oraclemcp-qa100 .29). An empty ledger yields `Ok(None)`.
///
/// The caller owns the open descriptor so resume cannot authenticate a ledger
/// from one parent directory and then resolve its anchor from a substituted
/// pathname.
fn analyze_open_resume_log(
    file: impl Read,
    audit_path: &Path,
    keys: &[SigningKey],
) -> Result<Option<ResumeTail>, AuditError> {
    let disp = audit_path.display();
    let mut reader = JsonlReader::new(BufReader::new(file));
    let mut verifier = ChainVerifier::new(keys);
    let mut index = 0usize;
    let mut tail: Option<ResumeTail> = None;
    loop {
        let record = match reader.next_record() {
            Ok(Some(record)) => record,
            Ok(None) => break,
            Err(JsonlError::Io(e)) => {
                return Err(AuditError::ResumeRefused(format!(
                    "cannot read audit log {disp} to resume the hash chain: {e}; inspect the file \
                     and its permissions, then restart"
                )));
            }
            Err(JsonlError::Malformed(e)) => {
                return Err(AuditError::ResumeRefused(format!(
                    "audit log {disp} has a malformed record ({e}); a torn or tampered tail cannot \
                     seed a continuing chain — run `oraclemcp audit verify {disp}`, then repair or \
                     roll the file back to its last well-formed line before restarting"
                )));
            }
        };
        if let Some(VerifyOutcome::Broken { seq, reason, .. }) = verifier.observe(index, &record) {
            return Err(map_resume_break(audit_path, seq, &reason));
        }
        tail = Some(ResumeTail {
            seq: record.seq,
            entry_hash: record.entry_hash.clone(),
            key_id: record.key_id.clone(),
        });
        index += 1;
    }
    Ok(tail)
}

/// Render the whole-file resume refusal messages from a streamed
/// [`VerifyOutcome::Broken`], preserving the structural-vs-keyed wording the old
/// two-phase (`structural_break` then `verify_records`) path produced.
fn map_resume_break(audit_path: &Path, seq: u64, reason: &BrokenReason) -> AuditError {
    let disp = audit_path.display();
    match reason {
        BrokenReason::HashMismatch
        | BrokenReason::PrevHashMismatch
        | BrokenReason::SeqNotMonotonic { .. } => AuditError::ResumeRefused(format!(
            "audit log {disp} has a broken chain interior ({reason}); a tampered or torn interior \
             cannot seed a continuing chain — run `oraclemcp audit verify {disp}`, then repair \
             before restarting"
        )),
        BrokenReason::UnknownKeyId(key_id) => AuditError::ResumeRefused(format!(
            "audit log {disp} record at seq {seq} names audit key_id {key_id:?}, which is absent \
             from the configured active+historical keyring; run `oraclemcp audit verify {disp}` \
             with the complete keyring and restore the authentic records before restarting"
        )),
        BrokenReason::SignatureMismatch => AuditError::ResumeRefused(format!(
            "audit log {disp} record at seq {seq} has a keyed MAC that does not verify under its \
             configured audit key; run `oraclemcp audit verify {disp}` with the complete keyring \
             and restore the authentic records before restarting"
        )),
        BrokenReason::Unsigned => AuditError::ResumeRefused(format!(
            "audit log {disp} record at seq {seq} is unsigned and cannot seed a signed chain; run \
             `oraclemcp audit verify {disp}` with the complete keyring and restore the authentic \
             records before restarting"
        )),
        other => AuditError::ResumeRefused(format!(
            "audit log {disp} record at seq {seq} failed verification: {other}; run `oraclemcp \
             audit verify {disp}` with the complete keyring and restore the authentic records \
             before restarting"
        )),
    }
}

/// Second bounded streaming pass over the same open ledger used only by the
/// anchor divergence check:
/// return the `entry_hash` of the record at `target_seq`, or `None` if the log
/// is shorter (already handled as truncation by the caller). Never materializes
/// the whole chain.
fn find_entry_hash_at_seq_in_open_log(
    file: impl Read,
    audit_path: &Path,
    target_seq: u64,
) -> Result<Option<String>, AuditError> {
    let disp = audit_path.display();
    let mut reader = JsonlReader::new(BufReader::new(file));
    loop {
        match reader.next_record() {
            Ok(Some(record)) => {
                if record.seq == target_seq {
                    return Ok(Some(record.entry_hash));
                }
            }
            Ok(None) => return Ok(None),
            Err(e) => {
                return Err(AuditError::ResumeRefused(format!(
                    "cannot re-read audit log {disp} to confirm the anchored record: {e}"
                )));
            }
        }
    }
}

struct ChainState {
    seq: u64,
    last_hash: String,
    /// An authenticated historical head was resumed, but no record under the
    /// active key exists yet. A plain flush must preserve the old anchor; only
    /// fsyncing the first active-key record authorizes the anchor transition.
    anchor_transition_pending: bool,
    /// Set once an append or flush failed/panicked after the seq=N line may have
    /// reached the byte stream. The in-memory state was NOT advanced, so
    /// re-issuing seq=N from the un-advanced state would fork the tamper-evident
    /// hash chain. Once poisoned, every subsequent `append` fails closed.
    poisoned: bool,
}

/// The audit orchestrator: assigns monotonic sequence numbers, maintains the
/// hash chain, signs each record with a keyed MAC, and enforces
/// fsync-before-execute for durable records.
pub struct Auditor {
    sink: Box<dyn AuditSink>,
    /// The keyed MAC identity. Always present — a signed chain is the point of
    /// the auditor; construction is the place to fail closed if no key is
    /// configured (the binary does this before any operating level above
    /// ReadOnly is reachable).
    keyring: AuditKeyring,
    /// Optional sidecar head anchor (bead oraclemcp-xb51): after every durable
    /// fsync the anchor is atomically rewritten to name the durable chain head,
    /// so `audit verify` can detect tail truncation. Record fsync always comes
    /// FIRST — the anchor can be behind (explainable crash window) but never
    /// ahead of the durable chain. See `crate::anchor` for the semantics.
    anchor: Option<AnchorFile>,
    /// Best-effort external transparency anchoring. It only observes heads
    /// that already passed local fsync; an outage is never an admission gate.
    rekor_anchor: Option<AsyncRekorAnchor>,
    state: Mutex<ChainState>,
}

impl Auditor {
    /// A new signing auditor over the given sink and keyed MAC identity.
    #[must_use]
    pub fn new(sink: Box<dyn AuditSink>, key: SigningKey) -> Self {
        Self::new_with_keyring(sink, AuditKeyring::single(key))
    }

    /// A new signing auditor with one active signer plus historical
    /// verification keys for authenticated rotation and mixed-key resume.
    #[must_use]
    pub fn new_with_keyring(sink: Box<dyn AuditSink>, keyring: AuditKeyring) -> Self {
        Auditor {
            sink,
            keyring,
            anchor: None,
            rekor_anchor: None,
            state: Mutex::new(ChainState {
                seq: 0,
                last_hash: GENESIS_HASH.to_owned(),
                anchor_transition_pending: false,
                poisoned: false,
            }),
        }
    }

    /// Maintain a sidecar head anchor at `path` (normally
    /// [`crate::anchor_path_for`] of the audit log), signed with this
    /// auditor's key. The anchor is updated after every durable append and
    /// every explicit flush; an anchor update failure fails the call closed
    /// (the record is already durably logged, so the chain state still
    /// advances and the chain never forks).
    #[must_use]
    pub fn with_head_anchor(mut self, path: impl Into<PathBuf>) -> Self {
        self.anchor = Some(AnchorFile::new(path.into(), self.keyring.active().clone()));
        self
    }

    /// Attach a bounded asynchronous Rekor anchor worker. The worker observes
    /// durable audit heads after their local fsync; submission failure and queue
    /// pressure are visible through its status handle but never alter whether a
    /// guarded database operation may proceed.
    #[must_use]
    pub fn with_rekor_anchor(mut self, rekor_anchor: AsyncRekorAnchor) -> Self {
        self.rekor_anchor = Some(rekor_anchor);
        self
    }

    /// Resume the hash chain from an existing on-disk audit log so a server
    /// **restart continues ONE verifiable chain** instead of re-issuing seq=1
    /// off genesis into the same file (bead oraclemcp-ow3v).
    ///
    /// Reads the audit log at `audit_path`. If it is absent or empty the chain
    /// starts fresh at genesis (state stays seq=0). Otherwise its LAST record
    /// seeds the chain state (`seq` + `entry_hash`), so the next append chains
    /// onto it and the head anchor **advances** rather than regressing below the
    /// prior run's head.
    ///
    /// Fails closed — the server must not start — when:
    ///  - the log exists but cannot be read, or any record is malformed: a torn
    ///    or tampered tail must be inspected/repaired by an operator, never
    ///    silently continued;
    ///  - a head anchor sidecar is present and the on-disk tail contradicts it,
    ///    i.e. the chain ends *before* the anchored durable head (tail
    ///    truncation) or the record at the anchored `seq` diverges from the
    ///    attested `entry_hash` (rewritten history).
    ///
    /// Call this AFTER [`with_head_anchor`](Self::with_head_anchor) so the
    /// anchor cross-check runs. It writes nothing, so the
    /// record-fsync-before-anchor ordering the writer maintains is untouched.
    pub fn resume_from(self, audit_path: &Path) -> Result<Self, AuditError> {
        let disp = audit_path.display();

        // Stream the whole on-disk prefix with BOUNDED MEMORY (bead
        // oraclemcp-qa100 .29): a permanent, never-pruned audit log can be
        // multi-gigabyte, so resume must NOT `read_to_string` + parse every
        // record into a `Vec`. `analyze_resume_log` walks the file line by line
        // through a capped buffer, keeping only O(1) chain state, and still runs
        // the identical checks the old whole-file path did:
        //  - each line must parse (a torn/tampered tail fails closed);
        //  - the keyless structural walk (hash link + monotonic seq) rejects a
        //    forked interior — a deleted/reordered middle record or an in-place
        //    edit — that a bare parse or the head-anchor check would miss (the
        //    anchor attests only the head seq/hash);
        //  - every record is authenticated under the configured active+historical
        //    keyring (an unknown key or bad MAC on any record fails closed;
        //    rotation is explicit only when the prior key is present).
        // It retains just the last record as the resume seed. The exact parent
        // capability stays held across this stream and every later anchor
        // lookup, so an empty replacement directory cannot hide a real
        // parked sidecar after the primary descriptor was opened.
        let Some(mut ledger) = BoundAuditLedger::open(audit_path)? else {
            // A genuinely absent ledger is a first-run genesis state.
            return Ok(self);
        };
        let tail = match ledger.file.as_mut() {
            Some(file) => {
                analyze_open_resume_log(file, audit_path, self.keyring.verification_keys())?
            }
            None => None,
        };

        run_audit_resume_anchor_hook();

        // Anchor cross-check: the sidecar attests the durable chain head. The
        // tail we are about to resume from must neither fall short of it
        // (truncation) nor diverge from it (rewritten history). A tail AHEAD of
        // the anchor is the explainable crash/group-commit window — accepted.
        if let Some(anchor_file) = &self.anchor
            && let Some(anchor) = ledger.load_anchor(audit_path, anchor_file.path()).map_err(|e| {
                AuditError::ResumeRefused(format!(
                    "head anchor sidecar {} is present but unreadable ({e}); refusing to resume \
                     without confirming the durable chain head",
                    anchor_file.path().display()
                ))
            })?
        {
            // The anchor's keyed MAC is what binds its plaintext seq/entry_hash
            // to the real durable head — verify it BEFORE trusting either, or a
            // forged/rewritten sidecar defeats the truncation/divergence checks
            // below (multi-pass 2026-07).
            self.verify_anchor_authenticity(&anchor)?;
            let chain_seq = tail.as_ref().map_or(0, |tail| tail.seq);
            if anchor.seq > chain_seq {
                return Err(AuditError::ResumeRefused(format!(
                    "head anchor attests durable seq {} but the audit log {disp} ends at seq {} — \
                     trailing records were removed (tail truncation); restore the missing tail, or \
                     only if the loss is understood reset the anchor, before restarting",
                    anchor.seq, chain_seq
                )));
            }
            // Divergence at the anchored seq: a second bounded streaming pass
            // fetches only that one record's entry_hash (the verified chain is
            // contiguous, so it exists at or before the tail) — never the whole
            // Vec.
            let Some(file) = ledger.file.as_mut() else {
                return Err(AuditError::ResumeRefused(format!(
                    "head anchor attests impossible seq 0 while audit log {disp} is absent; \
                     restore the authenticated ledger before restarting"
                )));
            };
            file.seek(SeekFrom::Start(0)).map_err(|error| {
                AuditError::ResumeRefused(format!(
                    "cannot rewind audit log {disp} to confirm the anchored record: {error}"
                ))
            })?;
            let anchored_hash =
                find_entry_hash_at_seq_in_open_log(file, audit_path, anchor.seq)?;
            if anchored_hash.as_deref() != Some(anchor.entry_hash.as_str()) {
                return Err(AuditError::ResumeRefused(format!(
                    "record at the anchored seq {} in {disp} does not match the head anchor's \
                     attested entry_hash — the chain diverged from the attested history; inspect \
                     with `oraclemcp audit verify {disp}` before restarting",
                    anchor.seq
                )));
            }
        }

        let Some(tail) = tail else {
            // An absent or empty ledger with no anchor is a first-run genesis
            // state. A present anchor was authenticated above first, so an
            // attacker cannot turn a real durable head into this legacy case by
            // truncating the ledger to zero records.
            return Ok(self);
        };

        {
            let mut state = self.state.lock();
            state.seq = tail.seq;
            state.last_hash = tail.entry_hash.clone();
            state.anchor_transition_pending =
                tail.key_id.as_deref() != Some(self.keyring.active().key_id());
        }
        Ok(self)
    }

    /// Resume from a token produced by
    /// [`FileAuditSink::authenticate_existing_chain`]. This is the startup path
    /// used when shipping is configured: the exact primary ledger and anchor
    /// are authenticated before any recovery worker is armed, and the auditor
    /// then consumes that same proof without a path-based re-read.
    pub fn resume_from_authenticated(
        self,
        authenticated: &AuthenticatedAuditTail,
    ) -> Result<Self, AuditError> {
        if !authenticated.matches_keyring(self.keyring.verification_keys()) {
            return Err(AuditError::ResumeRefused(
                "authenticated primary-tail proof was produced under a different audit keyring"
                    .to_owned(),
            ));
        }
        if let Some(tail) = authenticated.tail.as_ref() {
            let mut state = self.state.lock();
            state.seq = tail.seq;
            state.last_hash.clone_from(&tail.entry_hash);
            state.anchor_transition_pending =
                tail.key_id.as_deref() != Some(self.keyring.active().key_id());
        }
        Ok(self)
    }

    /// Fail-closed MAC/keyring cross-check of a loaded head anchor at resume time,
    /// mirroring [`crate::anchor::check_anchor`]'s posture (the `oraclemcp audit
    /// verify` reference): an anchor under an unknown `key_id`, or whose keyed
    /// MAC does not verify under the active key, is refused BEFORE its plaintext
    /// `seq`/`entry_hash` are trusted.
    ///
    /// This closes the tail-truncation bypass (multi-pass 2026-07): the anchor's
    /// keyed MAC is the *only* thing binding its `seq`/`entry_hash` to the real
    /// durable head. Trusting the anchor's plaintext without verifying its MAC let
    /// a tamperer with file-write access (but no signing key) delete durable
    /// records, truncate the log, and rewrite the sidecar plaintext down to the
    /// truncated tail — the old cross-check compared only plaintext and passed. An
    /// unknown `key_id` (e.g. an attacker swapping it to dodge verification) is
    /// itself a refusal, exactly as `check_anchor` treats `UnknownKeyId`; a
    /// genuine cross-run key rotation is reconciled by an operator via `audit
    /// verify`, never by silently resuming past an unverifiable anchor.
    fn verify_anchor_authenticity(&self, anchor: &ChainAnchor) -> Result<(), AuditError> {
        verify_anchor_with_keys(anchor, self.keyring.verification_keys())
    }

    /// Append a chained record. When `durable` is true the record is fsynced
    /// before this returns — use it for `Guarded`/`Destructive`/escalation calls
    /// so the statement is durably logged *before* it executes. Pure reads pass
    /// `durable=false` (group-commit; flush periodically).
    pub fn append(
        &self,
        draft: &AuditEntryDraft,
        timestamp: String,
        durable: bool,
    ) -> Result<AuditRecord, AuditError> {
        self.append_correlated_with_observed_scn(draft, timestamp, durable, None, None)
    }

    /// Append a failed tool record with its redaction-safe typed cause covered
    /// by the signed hash chain.
    pub fn append_with_failure(
        &self,
        draft: &AuditEntryDraft,
        timestamp: String,
        durable: bool,
        failure: AuditFailureCause,
    ) -> Result<AuditRecord, AuditError> {
        if draft.outcome != crate::AuditOutcome::Failed {
            return Err(AuditError::FailureCauseOnNonFailure);
        }
        if !failure.is_redaction_safe() {
            return Err(AuditError::InvalidFailureCause(
                AuditFailureCauseError::InvalidCategory,
            ));
        }
        self.append_correlated_with_observed_scn_and_certificate_internal(
            draft,
            timestamp,
            durable,
            None,
            None,
            None,
            None,
            Some(failure),
            None,
        )
    }

    /// Append a failed record while preserving its read SCN, correlation and
    /// verdict certificate alongside the typed cause.
    #[allow(clippy::too_many_arguments)]
    pub fn append_correlated_with_observed_scn_and_verdict_certificate_and_failure(
        &self,
        draft: &AuditEntryDraft,
        timestamp: String,
        durable: bool,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
        verdict_certificate: Option<&AuditVerdictCertificate>,
        failure: AuditFailureCause,
    ) -> Result<AuditRecord, AuditError> {
        if draft.outcome != crate::AuditOutcome::Failed {
            return Err(AuditError::FailureCauseOnNonFailure);
        }
        if !failure.is_redaction_safe() {
            return Err(AuditError::InvalidFailureCause(
                AuditFailureCauseError::InvalidCategory,
            ));
        }
        let core_hash = verdict_certificate.map(AuditVerdictCertificate::core_hash);
        self.append_correlated_with_observed_scn_and_certificate_internal(
            draft,
            timestamp,
            durable,
            correlation,
            observed_scn,
            core_hash.as_deref(),
            verdict_certificate,
            Some(failure),
            None,
        )
    }

    /// Append a chained record carrying optional attempt/terminal correlation.
    /// Durability and poisoning semantics are identical to [`Self::append`].
    pub fn append_correlated(
        &self,
        draft: &AuditEntryDraft,
        timestamp: String,
        durable: bool,
        correlation: Option<AuditCorrelation>,
    ) -> Result<AuditRecord, AuditError> {
        self.append_correlated_with_observed_scn(draft, timestamp, durable, correlation, None)
    }

    /// Append a chained record carrying an optional observed read snapshot SCN.
    /// The SCN is stored in the current hash-covered record schema, so a caller
    /// can use it as a tamper-evident flashback replay target. Durability and
    /// poisoning semantics are identical to [`Self::append`].
    pub fn append_correlated_with_observed_scn(
        &self,
        draft: &AuditEntryDraft,
        timestamp: String,
        durable: bool,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
    ) -> Result<AuditRecord, AuditError> {
        self.append_correlated_with_observed_scn_and_certificate_core_hash(
            draft,
            timestamp,
            durable,
            correlation,
            observed_scn,
            None,
        )
    }

    /// Append a record carrying an optional observed SCN and a certificate-core
    /// hash. The hash must be canonical SHA-256 before it becomes signed audit
    /// evidence; a malformed certificate therefore fails closed before append
    /// or execution can proceed.
    pub fn append_correlated_with_observed_scn_and_certificate_core_hash(
        &self,
        draft: &AuditEntryDraft,
        timestamp: String,
        durable: bool,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
        verdict_certificate_core_hash: Option<&str>,
    ) -> Result<AuditRecord, AuditError> {
        self.append_correlated_with_observed_scn_and_certificate_internal(
            draft,
            timestamp,
            durable,
            correlation,
            observed_scn,
            verdict_certificate_core_hash,
            None,
            None,
            None,
        )
    }

    /// Append a record with a typed, redaction-safe verdict certificate. The
    /// auditor computes the core hash itself, includes it in the signed record,
    /// then binds the persisted certificate to the resulting `entry_hash`
    /// before either object reaches the sink.
    pub fn append_correlated_with_observed_scn_and_verdict_certificate(
        &self,
        draft: &AuditEntryDraft,
        timestamp: String,
        durable: bool,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
        verdict_certificate: Option<&AuditVerdictCertificate>,
    ) -> Result<AuditRecord, AuditError> {
        let core_hash = verdict_certificate.map(AuditVerdictCertificate::core_hash);
        self.append_correlated_with_observed_scn_and_certificate_internal(
            draft,
            timestamp,
            durable,
            correlation,
            observed_scn,
            core_hash.as_deref(),
            verdict_certificate,
            None,
            None,
        )
    }

    /// Durably append the statement and decisive digests at an approval
    /// checkpoint, optionally retaining the classifier's verdict certificate.
    pub fn append_with_impact(
        &self,
        draft: &AuditEntryDraft,
        timestamp: String,
        durable: bool,
        impact: AuditImpactBinding,
        verdict_certificate: Option<&AuditVerdictCertificate>,
        failure: Option<AuditFailureCause>,
    ) -> Result<AuditRecord, AuditError> {
        if !is_canonical_sha256(&impact.statement_digest)
            || !is_canonical_sha256(&impact.decisive_digest)
        {
            return Err(AuditError::InvalidImpactBinding);
        }
        if let Some(failure) = &failure {
            if draft.outcome != crate::AuditOutcome::Failed {
                return Err(AuditError::FailureCauseOnNonFailure);
            }
            if !failure.is_redaction_safe() {
                return Err(AuditError::InvalidFailureCause(
                    AuditFailureCauseError::InvalidCategory,
                ));
            }
        }
        let core_hash = verdict_certificate.map(AuditVerdictCertificate::core_hash);
        self.append_correlated_with_observed_scn_and_certificate_internal(
            draft,
            timestamp,
            durable,
            None,
            None,
            core_hash.as_deref(),
            verdict_certificate,
            failure,
            Some(impact),
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn append_correlated_with_observed_scn_and_certificate_internal(
        &self,
        draft: &AuditEntryDraft,
        timestamp: String,
        durable: bool,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
        verdict_certificate_core_hash: Option<&str>,
        verdict_certificate: Option<&AuditVerdictCertificate>,
        failure: Option<AuditFailureCause>,
        impact: Option<AuditImpactBinding>,
    ) -> Result<AuditRecord, AuditError> {
        if verdict_certificate_core_hash.is_some_and(|hash| !is_canonical_sha256(hash)) {
            return Err(AuditError::InvalidVerdictCertificateCoreHash);
        }
        let mut state = self.state.lock();
        // Fail closed: once an append/flush failure or panic may have left a
        // record in the byte stream without advancing state, issuing any further
        // record would either reuse that seq or chain past an uncertain record.
        if state.poisoned {
            return Err(AuditError::Poisoned);
        }
        let seq = state.seq + 1;
        let record =
            AuditRecord::chained_signed_correlated_with_observed_scn_and_certificate_core_hash_and_failure(
                draft,
                seq,
                &state.last_hash,
                timestamp,
                self.keyring.active(),
                correlation,
                observed_scn,
                verdict_certificate_core_hash.map(str::to_owned),
                failure,
            );
        let record = match impact {
            Some(impact) => record.bind_impact(impact, self.keyring.active()),
            None => record,
        };
        let bound_certificate = verdict_certificate
            .cloned()
            .map(|certificate| certificate.bind_to_record(&record))
            .transpose()
            .map_err(|error| AuditError::InvalidVerdictCertificateEvidence(error.to_string()))?;
        match catch_unwind(AssertUnwindSafe(|| match bound_certificate.as_ref() {
            Some(certificate) => self
                .sink
                .append_with_verdict_certificate(&record, certificate),
            None => self.sink.append(&record),
        })) {
            Ok(Ok(())) => {}
            Ok(Err(err)) => {
                state.poisoned = true;
                return Err(err);
            }
            Err(_) => {
                state.poisoned = true;
                return Err(AuditError::Poisoned);
            }
        }
        let mut anchor_outcome: Result<(), AuditError> = Ok(());
        if durable {
            // The seq=N line is now in the byte stream but not yet durable. If
            // the fsync fails or panics we must NOT advance state and must NOT
            // later re-issue seq=N off the same prev_hash.
            match catch_unwind(AssertUnwindSafe(|| self.sink.flush())) {
                Ok(Ok(())) => {}
                Ok(Err(err)) => {
                    state.poisoned = true;
                    return Err(err);
                }
                Err(_) => {
                    state.poisoned = true;
                    return Err(AuditError::Poisoned);
                }
            }
            // Head anchor, strictly AFTER the record fsync (never anchor-ahead;
            // see `crate::anchor`). An anchor failure does not fork the chain —
            // the record is durably on disk, so state advances below either
            // way — but it fails this call closed: privileged statements must
            // not run while truncation tamper-evidence cannot be maintained. A
            // later successful durable append re-anchors (self-healing), so
            // this does not poison.
            if let Some(anchor) = &self.anchor {
                anchor_outcome = catch_unwind(AssertUnwindSafe(|| {
                    anchor.record_head(seq, &record.entry_hash)
                }))
                .unwrap_or_else(|_| {
                    Err(AuditError::Io(
                        "audit head anchor update panicked".to_owned(),
                    ))
                });
            }
        }
        state.seq = seq;
        state.last_hash = record.entry_hash.clone();
        // Every new record is signed under the active key. For a non-durable
        // append, a later flush fsyncs it before writing the active anchor; for
        // a durable append, fsync already preceded the anchor attempt above.
        state.anchor_transition_pending = false;
        anchor_outcome?;
        if durable && let Some(rekor_anchor) = &self.rekor_anchor {
            rekor_anchor.enqueue(AuditChainHead::from_record(&record));
        }
        Ok(record)
    }

    /// Force a flush (group-commit point for buffered reads). Holding the
    /// chain-state lock across the fsync keeps the subsequent anchor update
    /// consistent with the exact head that was flushed.
    pub fn flush(&self) -> Result<(), AuditError> {
        let state = self.state.lock();
        // Fail closed while poisoned: the byte stream may hold an uncertain
        // record past `state`, so neither a fresh fsync promise nor a
        // re-anchor of the stale head is trustworthy.
        if state.poisoned {
            return Err(AuditError::Poisoned);
        }
        self.sink.flush()?;
        if let Some(anchor) = &self.anchor
            && state.seq > 0
            && !state.anchor_transition_pending
        {
            anchor.record_head(state.seq, &state.last_hash)?;
        }
        if let Some(rekor_anchor) = &self.rekor_anchor
            && state.seq > 0
            && !state.anchor_transition_pending
        {
            rekor_anchor.enqueue(AuditChainHead {
                seq: state.seq,
                entry_hash: state.last_hash.clone(),
            });
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod open_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::load_anchor;
    use crate::record::{AuditDecision, AuditFailureCause, AuditOutcome, AuditSubject};
    use crate::test_tempfile as tempfile;
    use crate::verify::{parse_jsonl, verify_records};
    use std::sync::Arc;
    use std::thread;

    fn test_key() -> SigningKey {
        SigningKey::new("test", b"0123456789abcdef0123456789abcdef".to_vec())
            .expect("valid test key")
    }

    fn draft(sql: &str, danger: &str) -> AuditEntryDraft {
        AuditEntryDraft {
            subject: AuditSubject::new("agent", "agent"),
            db_evidence: None,
            cancel: None,
            result_masking: None,
            tool: "oracle_query".to_owned(),
            sql: sql.to_owned(),
            danger_level: danger.to_owned(),
            decision: AuditDecision::Allowed,
            rows_affected: None,
            outcome: AuditOutcome::Pending,
        }
    }

    #[test]
    fn durable_append_fsyncs_before_returning() {
        // The fsync-before-execute contract (§5.13): a Guarded call's record is
        // flushed (fsynced) before append() returns, so a kill between this and
        // the (separate) execute leaves the log written and the DB untouched.
        let sink = Arc::new(MemoryAuditSink::new());
        let auditor = Auditor::new(Box::new(SharedSink(sink.clone())), test_key());
        auditor
            .append(
                &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                "t0".to_owned(),
                true,
            )
            .expect("append");
        assert_eq!(sink.records().len(), 1, "record written");
        assert_eq!(sink.flush_count(), 1, "fsynced before returning");
    }

    #[test]
    fn append_with_failure_signs_the_redaction_safe_cause() {
        let sink = Arc::new(MemoryAuditSink::new());
        let auditor = Auditor::new(Box::new(SharedSink(sink.clone())), test_key());
        let mut failed = draft("SELECT private_value FROM synthetic_table", "READ_ONLY");
        failed.outcome = AuditOutcome::Failed;
        let cause = AuditFailureCause::new("INVALID_ARGUMENTS", Some(904), Some("OTHER"))
            .expect("cause tokens are valid");
        let record = auditor
            .append_with_failure(&failed, "t0".to_owned(), true, cause)
            .expect("failure cause append");
        assert_eq!(
            record.failure.as_ref().map(AuditFailureCause::error_class),
            Some("INVALID_ARGUMENTS")
        );
        assert_eq!(
            record
                .failure
                .as_ref()
                .and_then(AuditFailureCause::ora_code),
            Some(904)
        );
        assert!(record.hash_is_valid());
        assert!(record.signature_is_valid(&test_key()));
        let serialized = serde_json::to_string(&record).expect("serialized record");
        assert!(!serialized.contains("private_value"));
        assert!(!serialized.contains("synthetic_table"));
        assert_eq!(
            verify_records(&sink.records(), &[test_key()]),
            VerifyOutcome::Ok { records: 1 }
        );
    }

    #[test]
    fn durable_jsonl_escapes_unicode_line_separators_and_still_verifies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        // A client-controlled field carrying the Unicode line separators: a
        // line-oriented downstream reader must not be tricked into seeing two
        // records where the log wrote one.
        let mut poisoned = draft("SELECT 1 FROM dual", "SAFE");
        poisoned.tool = "oracle\u{2028}query\u{2029}x".to_owned();
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            );
            auditor
                .append(&poisoned, "t0".to_owned(), true)
                .expect("append");
        }

        let raw = std::fs::read(&path).expect("read durable log");
        // The durable bytes carry NO literal separator...
        assert!(
            !raw.windows(3)
                .any(|w| w == [0xE2, 0x80, 0xA8] || w == [0xE2, 0x80, 0xA9]),
            "no raw U+2028/U+2029 may reach the durable log"
        );
        let text = String::from_utf8(raw).expect("utf8");
        assert!(
            text.contains("\\u2028") && text.contains("\\u2029"),
            "the separators are present in escaped form"
        );
        // ...yet it decodes back to the identical record and the chain verifies,
        // so escaping does not disturb the hash-chain integrity.
        let records = parse_jsonl(&text).expect("parse escaped log");
        assert_eq!(records.len(), 1);
        assert_eq!(
            records[0].tool, "oracle\u{2028}query\u{2029}x",
            "the field value round-trips exactly"
        );
        assert!(records[0].hash_is_valid());
        assert_eq!(
            verify_records(&records, &[test_key()]),
            VerifyOutcome::Ok { records: 1 }
        );
    }

    #[test]
    fn certificate_core_hash_is_durable_and_malformed_evidence_refuses_before_append() {
        let sink = Arc::new(MemoryAuditSink::new());
        let auditor = Auditor::new(Box::new(SharedSink(sink.clone())), test_key());
        let certificate_core_hash = crate::sha256_hex(b"verdict certificate core");
        let record = auditor
            .append_correlated_with_observed_scn_and_certificate_core_hash(
                &draft("SELECT 1 FROM dual", "SAFE"),
                "t0".to_owned(),
                true,
                None,
                Some(42_000_001),
                Some(&certificate_core_hash),
            )
            .expect("canonical certificate evidence must append");
        assert_eq!(
            record.verdict_certificate_core_hash.as_deref(),
            Some(certificate_core_hash.as_str())
        );
        assert!(record.hash_is_valid());
        assert_eq!(sink.flush_count(), 1, "certificate evidence is fsynced");

        assert!(matches!(
            auditor.append_correlated_with_observed_scn_and_certificate_core_hash(
                &draft("SELECT 2 FROM dual", "SAFE"),
                "t1".to_owned(),
                true,
                None,
                None,
                Some("not-a-canonical-sha256"),
            ),
            Err(AuditError::InvalidVerdictCertificateCoreHash)
        ));
        assert_eq!(
            sink.records().len(),
            1,
            "invalid certificate evidence must not append an unauditable read"
        );
    }

    #[test]
    fn certificate_audit_write_failure_refuses_and_poisoned_auditor_stays_closed() {
        let sink = Arc::new(FlushFailsOnceSink::default());
        let auditor = Auditor::new(Box::new(SharedFlakySink(sink.clone())), test_key());
        let certificate_core_hash = crate::sha256_hex(b"verdict certificate core");

        let first = auditor.append_correlated_with_observed_scn_and_certificate_core_hash(
            &draft("SELECT 1 FROM dual", "SAFE"),
            "t0".to_owned(),
            true,
            None,
            Some(42_000_001),
            Some(&certificate_core_hash),
        );
        assert!(
            matches!(first, Err(AuditError::Io(_))),
            "certificate-bearing audit write failure must refuse before a read can proceed: {first:?}"
        );
        assert_eq!(
            sink.records().len(),
            1,
            "the uncertain record is never retried"
        );

        let retry = auditor.append_correlated_with_observed_scn_and_certificate_core_hash(
            &draft("SELECT 2 FROM dual", "SAFE"),
            "t1".to_owned(),
            true,
            None,
            Some(42_000_002),
            Some(&certificate_core_hash),
        );
        assert!(
            matches!(retry, Err(AuditError::Poisoned)),
            "a certificate write failure must leave the auditor fail-closed: {retry:?}"
        );
    }

    #[test]
    fn read_append_is_not_fsynced_per_call() {
        let sink = Arc::new(MemoryAuditSink::new());
        let auditor = Auditor::new(Box::new(SharedSink(sink.clone())), test_key());
        auditor
            .append(&draft("SELECT 1 FROM dual", "SAFE"), "t0".to_owned(), false)
            .expect("append");
        assert_eq!(sink.records().len(), 1);
        assert_eq!(
            sink.flush_count(),
            0,
            "reads use group-commit, no per-call fsync"
        );
    }

    #[test]
    fn chain_links_and_increments_seq() {
        let sink = Arc::new(MemoryAuditSink::new());
        let auditor = Auditor::new(Box::new(SharedSink(sink.clone())), test_key());
        let r1 = auditor
            .append(&draft("SELECT 1 FROM dual", "SAFE"), "t0".to_owned(), false)
            .unwrap();
        let r2 = auditor
            .append(
                &draft("DELETE FROM t", "DESTRUCTIVE"),
                "t1".to_owned(),
                true,
            )
            .unwrap();
        assert_eq!(r1.seq, 1);
        assert_eq!(r2.seq, 2);
        assert_eq!(r1.prev_hash, GENESIS_HASH);
        assert_eq!(r2.prev_hash, r1.entry_hash, "chain links seq 2 to seq 1");
        assert!(r1.hash_is_valid() && r2.hash_is_valid());
    }

    #[test]
    fn file_sink_persists_and_chain_verifies() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            );
            auditor
                .append(&draft("SELECT 1 FROM dual", "SAFE"), "t0".to_owned(), true)
                .unwrap();
            auditor
                .append(&draft("DROP TABLE t", "DESTRUCTIVE"), "t1".to_owned(), true)
                .unwrap();
        }
        let content = std::fs::read_to_string(&path).expect("read");
        let lines: Vec<&str> = content.lines().collect();
        assert_eq!(lines.len(), 2);
        let mut prev = GENESIS_HASH.to_owned();
        for (i, line) in lines.iter().enumerate() {
            let rec: AuditRecord = serde_json::from_str(line).expect("parse");
            assert!(rec.hash_is_valid(), "record {i} hash valid");
            assert_eq!(rec.prev_hash, prev, "record {i} links to previous");
            assert_eq!(rec.seq, (i + 1) as u64);
            prev = rec.entry_hash;
        }
    }

    #[test]
    fn holder_pid_hint_reads_only_a_bounded_open_descriptor_prefix() {
        // Contention must reject promptly even if a sidecar has unexpectedly
        // large content. The PID is only an optional operator hint, so reading
        // past this small prefix would add no value while reopening the path
        // would reintroduce a validation/read TOCTOU.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl.lock");
        let mut file = OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(path)
            .expect("create lock sidecar");
        file.write_all(&vec![b'9'; MAX_LOCK_HOLDER_PID_BYTES as usize + 1])
            .expect("write oversized holder hint");
        file.seek(SeekFrom::Start(0)).expect("rewind sidecar");

        assert_eq!(
            read_holder_pid(&mut file),
            None,
            "an oversized malformed hint is omitted, never trusted"
        );
        assert_eq!(
            file.stream_position().expect("position after bounded read"),
            MAX_LOCK_HOLDER_PID_BYTES,
            "the hint reader must not consume an unbounded sidecar"
        );
    }

    #[cfg(unix)]
    #[test]
    fn oversized_locked_sidecar_still_returns_the_fail_closed_contention_error() {
        // Advisory Unix locks do not prevent another descriptor from writing
        // the sidecar. Even so, a contender must return `Locked` promptly
        // rather than allocating the full PID-hint file or opening its path a
        // second time.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let first = FileAuditSink::open(&path).expect("first writer opens");
        std::fs::write(
            lock_path_for(&path),
            vec![b'9'; MAX_LOCK_HOLDER_PID_BYTES as usize * 1024],
        )
        .expect("replace advisory PID hint with oversized content");

        assert!(
            matches!(
                FileAuditSink::open(&path),
                Err(AuditError::Locked {
                    holder_pid: None,
                    ..
                })
            ),
            "oversized PID hint must not prevent the second writer from failing closed"
        );
        drop(first);
    }

    #[test]
    fn writer_lock_probe_reports_absent_held_and_free_without_creating_anything() {
        // #51 doctor: the probe names a live holder and never takes the
        // writer role itself (no sidecar or log is created, a free lock is
        // left free).
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        assert_eq!(
            probe_audit_writer_lock(&path).expect("probe"),
            AuditLockProbe::Absent
        );
        assert!(
            !lock_path_for(&path).exists(),
            "the probe created no sidecar"
        );
        assert!(!path.exists(), "the probe created no log");

        let holder = FileAuditSink::open(&path).expect("holder opens");
        match probe_audit_writer_lock(&path).expect("probe") {
            AuditLockProbe::Held { holder_pid } => {
                #[cfg(unix)]
                assert_eq!(holder_pid, Some(std::process::id()));
                #[cfg(not(unix))]
                let _ = holder_pid;
            }
            other => panic!("expected Held, got {other:?}"),
        }
        drop(holder);

        assert_eq!(
            probe_audit_writer_lock(&path).expect("probe"),
            AuditLockProbe::Free
        );
        // The probe released its shared lock: a writer still opens.
        drop(FileAuditSink::open(&path).expect("writer reopens after the probe"));
    }

    #[cfg(unix)]
    #[test]
    fn writer_lock_probe_refuses_a_fifo_sidecar_instead_of_blocking() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        // rustix has no mkfifoat on Apple targets; the POSIX tool exists on every unix.
        let status = std::process::Command::new("mkfifo")
            .arg("-m")
            .arg("600")
            .arg(lock_path_for(&path))
            .status()
            .expect("run mkfifo");
        assert!(status.success(), "mkfifo failed: {status}");
        assert!(matches!(
            probe_audit_writer_lock(&path),
            Err(AuditError::Io(_))
        ));
    }

    #[test]
    fn second_writer_on_the_same_log_fails_closed_then_recovers_on_release() {
        // Bead oraclemcp-mbu1: two oraclemcp instances pointed at one audit log
        // must NOT both open a writable sink — each would resume from the same
        // tail and issue seq=N+1, forking the tamper-evident hash chain. The
        // exclusive advisory OS lock makes the SECOND open fail closed. Two
        // separate `File::open`s hold two distinct open file descriptions, so
        // `flock(LOCK_EX)` contends between them exactly as it does across two
        // processes — this in-process test drives the same OS primitive.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");

        // First writer holds the log.
        let first = FileAuditSink::open(&path).expect("first writer opens");

        // Second writer on the SAME path fails closed with the typed error,
        // naming the path and (best-effort) the holding pid.
        match FileAuditSink::open(&path) {
            Err(AuditError::Locked {
                path: p,
                holder_pid,
            }) => {
                assert!(
                    p.contains("audit.jsonl"),
                    "the fail-closed message names the log path, got {p}"
                );
                // The pid hint is a best-effort operator convenience. On Unix
                // `flock` is advisory, so the contender can read the holder's
                // recorded pid. On Windows `File::try_lock` is a MANDATORY
                // `LockFileEx` lock that blocks the contender's read of the
                // sidecar, so `read_holder_pid` legitimately yields `None` while
                // the lock is held — the important guarantee (fail-closed with
                // the typed `Locked` error naming the path) is unchanged.
                #[cfg(unix)]
                assert_eq!(
                    holder_pid,
                    Some(std::process::id()),
                    "the lock sidecar records the holder pid for the operator hint"
                );
                #[cfg(not(unix))]
                let _ = holder_pid;
            }
            Err(other) => panic!("expected AuditError::Locked, got {other:?}"),
            Ok(_) => panic!("a second writer on the same audit log must fail closed"),
        }

        // The sidecar lock file exists alongside the log.
        assert!(
            lock_path_for(&path).exists(),
            "the .lock sidecar guards the log"
        );

        // Release the first holder (server exits / clean shutdown → Drop).
        drop(first);

        // A THIRD open now succeeds — a clean restart after the holder is gone
        // re-acquires the lock. (Advisory flock also releases on process exit,
        // so a crashed holder does not permanently wedge a restart.)
        let third = FileAuditSink::open(&path).expect("open succeeds after the holder releases");
        // And it is a working writer: an appended record lands in the log.
        let auditor = Auditor::new(Box::new(third), test_key());
        auditor
            .append(&draft("SELECT 1 FROM dual", "SAFE"), "t0".to_owned(), true)
            .expect("append after re-acquire");
        assert_eq!(
            std::fs::read_to_string(&path).unwrap().lines().count(),
            1,
            "the re-acquired writer appends normally"
        );
    }

    #[test]
    fn writer_lock_message_is_actionable() {
        // The Display of the fail-closed error is the operator-facing message:
        // it must name the log and refuse-to-fork intent.
        let err = AuditError::Locked {
            path: "/var/lib/oraclemcp/audit.jsonl".to_owned(),
            holder_pid: Some(4242),
        };
        let msg = err.to_string();
        assert!(
            msg.contains("/var/lib/oraclemcp/audit.jsonl"),
            "names path: {msg}"
        );
        assert!(
            msg.contains("locked by another oraclemcp instance"),
            "{msg}"
        );
        assert!(msg.contains("(pid 4242)"), "names holder pid: {msg}");
        assert!(msg.contains("refusing to fork the hash-chain"), "{msg}");

        // With no discoverable pid the message stays clean (no dangling "pid").
        let err = AuditError::Locked {
            path: "/tmp/a.jsonl".to_owned(),
            holder_pid: None,
        };
        let msg = err.to_string();
        assert!(!msg.contains("pid"), "no pid clause when unknown: {msg}");
    }

    #[test]
    fn durable_flush_failure_poisons_auditor_and_never_forks_chain() {
        // Regression for oracle-ajm2.9: on a transient fsync failure the seq=N
        // line may already be in the byte stream but state was not advanced. A
        // naive implementation re-issues seq=N off the same prev_hash on the
        // next durable append, forking the tamper-evident chain. The auditor
        // must poison instead.
        let sink = Arc::new(FlushFailsOnceSink::default());
        let auditor = Auditor::new(Box::new(SharedFlakySink(sink.clone())), test_key());

        // First durable append: the record is written, then flush() fails.
        let first = auditor.append(
            &draft("DELETE FROM t WHERE id=1", "GUARDED"),
            "t0".to_owned(),
            true,
        );
        assert!(
            matches!(first, Err(AuditError::Io(_))),
            "durable flush failure propagates the I/O error, got {first:?}"
        );
        assert_eq!(sink.records().len(), 1, "seq=1 line is already in the file");

        // Second durable append: must fail closed (poisoned), NOT re-issue seq=1.
        let second = auditor.append(
            &draft("DELETE FROM t WHERE id=2", "GUARDED"),
            "t1".to_owned(),
            true,
        );
        assert!(
            matches!(second, Err(AuditError::Poisoned)),
            "auditor is poisoned after a durable flush failure, got {second:?}"
        );

        // A non-durable read append must also fail closed once poisoned.
        let third = auditor.append(&draft("SELECT 1 FROM dual", "SAFE"), "t2".to_owned(), false);
        assert!(
            matches!(third, Err(AuditError::Poisoned)),
            "poisoning fails closed for non-durable appends too, got {third:?}"
        );

        // The on-disk stream never gained a second record, so it can never hold
        // two records sharing a seq / forking off the same prev_hash.
        let records = sink.records();
        assert_eq!(
            records.len(),
            1,
            "no further record appended after poisoning"
        );
        let mut seqs: Vec<u64> = records.iter().map(|r| r.seq).collect();
        let before = seqs.len();
        seqs.sort_unstable();
        seqs.dedup();
        assert_eq!(seqs.len(), before, "no duplicate seq in the audit stream");
    }

    #[test]
    fn durable_appends_maintain_the_head_anchor() {
        // Bead oraclemcp-xb51: every durable append fsyncs the record FIRST and
        // then re-anchors the durable head, so the anchor tracks the chain and
        // is never ahead of it.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        let auditor = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .with_head_anchor(&anchor_path);

        let r1 = auditor
            .append(
                &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                "t0".to_owned(),
                true,
            )
            .expect("durable append 1");
        let anchor = crate::load_anchor(&anchor_path)
            .expect("load")
            .expect("present");
        assert_eq!(
            (anchor.seq, anchor.entry_hash.as_str()),
            (1, r1.entry_hash.as_str())
        );

        let r2 = auditor
            .append(
                &draft("DELETE FROM t WHERE id=2", "GUARDED"),
                "t1".to_owned(),
                true,
            )
            .expect("durable append 2");
        let anchor = crate::load_anchor(&anchor_path)
            .expect("load")
            .expect("present");
        assert_eq!(
            (anchor.seq, anchor.entry_hash.as_str()),
            (2, r2.entry_hash.as_str())
        );
        assert!(anchor.mac_is_valid(&test_key()));

        // The verified chain matches its anchor exactly.
        let records = crate::parse_jsonl(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            crate::verify_records(&records, &[test_key()]),
            crate::VerifyOutcome::Ok { records: 2 }
        );
        assert_eq!(
            crate::check_anchor(&records, &anchor, &[test_key()]),
            Ok(crate::AnchorStatus::Match)
        );
    }

    #[test]
    fn non_durable_appends_anchor_only_on_flush() {
        // Group-commit reads are not fsynced per call, so the anchor must NOT
        // run ahead of durability; it catches up at the explicit flush.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        let auditor = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .with_head_anchor(&anchor_path);

        auditor
            .append(&draft("SELECT 1 FROM dual", "SAFE"), "t0".to_owned(), false)
            .expect("read append");
        assert_eq!(
            crate::load_anchor(&anchor_path).expect("load"),
            None,
            "no anchor before the record is durable"
        );

        auditor.flush().expect("group-commit flush");
        let anchor = crate::load_anchor(&anchor_path)
            .expect("load")
            .expect("present");
        assert_eq!(anchor.seq, 1, "flush anchors the flushed head");
    }

    #[test]
    fn resume_on_absent_or_empty_log_starts_fresh_at_genesis() {
        // A first-ever run (FileAuditSink::open creates an empty file) resumes
        // to the fresh genesis state, so the first append is seq=1 off genesis.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let auditor = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .resume_from(&path)
        .expect("resume absent/empty log");
        let r1 = auditor
            .append(&draft("SELECT 1 FROM dual", "SAFE"), "t0".to_owned(), true)
            .expect("append");
        assert_eq!(r1.seq, 1);
        assert_eq!(r1.prev_hash, GENESIS_HASH);
    }

    #[test]
    fn resume_refuses_an_anchored_ledger_truncated_to_zero_records() {
        // An empty file is fresh genesis only before an anchor exists. Once a
        // durable head is attested, truncating every record must fail closed;
        // otherwise a public `Auditor::resume_from` caller can restart a
        // privileged audit chain at seq=1 and hide the entire prior prefix.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open seeded ledger")),
                test_key(),
            )
            .with_head_anchor(&anchor_path);
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                    "t1".to_owned(),
                    true,
                )
                .expect("write anchored record");
        }
        assert!(
            anchor_path.is_file(),
            "setup must create a durable head anchor"
        );
        std::fs::write(&path, "").expect("truncate every ledger record");

        let resumed = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open truncated ledger")),
            test_key(),
        )
        .with_head_anchor(&anchor_path)
        .resume_from(&path);
        match resumed {
            Err(AuditError::ResumeRefused(message)) => assert!(
                message.contains("tail truncation") && message.contains("ends at seq 0"),
                "the anchored zero-record truncation must be named: {message}"
            ),
            Err(error) => panic!("expected anchored truncation refusal, got {error}"),
            Ok(_) => panic!("an anchor must prevent zero-record genesis resume"),
        }
    }

    #[test]
    fn resume_refuses_a_missing_ledger_beneath_a_bound_anchored_parent() {
        // The missing-child form of the same attack: after a durable head is
        // anchored, removing the JSONL child must not make a public
        // `resume_from` caller mistake the still-held parent for a first run.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open seeded ledger")),
                test_key(),
            )
            .with_head_anchor(&anchor_path);
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                    "t1".to_owned(),
                    true,
                )
                .expect("write anchored record");
        }
        std::fs::remove_file(&path).expect("remove primary ledger only");
        assert!(
            anchor_path.is_file(),
            "the durable head anchor still exists"
        );

        let resumed = Auditor::new(Box::new(MemoryAuditSink::new()), test_key())
            .with_head_anchor(&anchor_path)
            .resume_from(&path);
        match resumed {
            Err(AuditError::ResumeRefused(message)) => assert!(
                message.contains("tail truncation") && message.contains("ends at seq 0"),
                "the anchored missing ledger must be named: {message}"
            ),
            Err(error) => panic!("expected anchored truncation refusal, got {error}"),
            Ok(_) => panic!("a surviving anchor must prevent missing-ledger genesis resume"),
        }
    }

    #[test]
    fn restart_resumes_one_verifiable_chain_and_advances_the_anchor() {
        // Bead oraclemcp-ow3v: a restart must continue ONE verifiable chain
        // (not re-issue seq=1/genesis after the previous run), and the head
        // anchor must advance across the restart rather than regress.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);

        // First run: two durable records, then the auditor drops (server exits).
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            )
            .with_head_anchor(&anchor_path)
            .resume_from(&path)
            .expect("resume empty log");
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                    "t0".to_owned(),
                    true,
                )
                .expect("run1 append 1");
            let r2 = auditor
                .append(
                    &draft("DELETE FROM t WHERE id=2", "GUARDED"),
                    "t1".to_owned(),
                    true,
                )
                .expect("run1 append 2");
            assert_eq!(r2.seq, 2);
        }
        let anchor_run1 = crate::load_anchor(&anchor_path)
            .expect("load")
            .expect("present");
        assert_eq!(anchor_run1.seq, 2);

        // Second run: reopen the SAME file (append mode) and resume.
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            )
            .with_head_anchor(&anchor_path)
            .resume_from(&path)
            .expect("resume non-empty log");
            let r3 = auditor
                .append(
                    &draft("DELETE FROM t WHERE id=3", "GUARDED"),
                    "t2".to_owned(),
                    true,
                )
                .expect("run2 append 1");
            let r4 = auditor
                .append(
                    &draft("DELETE FROM t WHERE id=4", "GUARDED"),
                    "t3".to_owned(),
                    true,
                )
                .expect("run2 append 2");
            assert_eq!(r3.seq, 3, "second run continues the sequence, not seq=1");
            assert_eq!(r4.seq, 4);
        }

        // The whole file is ONE verifiable chain across the restart boundary.
        let records = crate::parse_jsonl(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(records.len(), 4);
        assert_eq!(
            crate::verify_records(&records, &[test_key()]),
            crate::VerifyOutcome::Ok { records: 4 }
        );

        // The anchor advanced across the restart (never regressed below seq=2).
        let anchor_run2 = crate::load_anchor(&anchor_path)
            .expect("load")
            .expect("present");
        assert!(
            anchor_run2.seq >= anchor_run1.seq,
            "anchor must not regress across a restart"
        );
        assert_eq!(anchor_run2.seq, 4);
        assert_eq!(
            crate::check_anchor(&records, &anchor_run2, &[test_key()]),
            Ok(crate::AnchorStatus::Match)
        );
    }

    #[test]
    fn resume_refuses_a_malformed_tail_with_a_repair_message() {
        // A torn final append (partial JSON) must refuse startup fail-closed,
        // with an operator-repair message — never silently continue.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            )
            .with_head_anchor(&anchor_path);
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                    "t0".to_owned(),
                    true,
                )
                .expect("good record");
        }
        {
            let mut f = OpenOptions::new().append(true).open(&path).expect("reopen");
            f.write_all(b"{\"seq\":2,\"partial\":")
                .expect("write torn tail");
        }
        let refused = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .with_head_anchor(&anchor_path)
        .resume_from(&path);
        match refused {
            Err(AuditError::ResumeRefused(msg)) => {
                assert!(
                    msg.contains("malformed") && msg.contains("audit verify"),
                    "operator-repair message expected, got: {msg}"
                );
            }
            Err(other) => panic!("expected ResumeRefused, got {other:?}"),
            Ok(_) => panic!("malformed tail must refuse startup"),
        }
    }

    #[test]
    fn resume_refuses_when_the_tail_is_behind_the_head_anchor() {
        // Tail truncation vs. a surviving anchor: the anchor attests seq=3 but
        // the log was cut back to two records. Resume must fail closed.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            )
            .with_head_anchor(&anchor_path);
            for i in 1..=3 {
                auditor
                    .append(
                        &draft(&format!("DELETE FROM t WHERE id={i}"), "GUARDED"),
                        format!("t{i}"),
                        true,
                    )
                    .expect("append");
            }
        }
        // Cut the log back to two records; the anchor still attests seq=3.
        let body = std::fs::read_to_string(&path).unwrap();
        let two: String = body.lines().take(2).map(|l| format!("{l}\n")).collect();
        std::fs::write(&path, two).unwrap();

        let refused = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .with_head_anchor(&anchor_path)
        .resume_from(&path);
        match refused {
            Err(AuditError::ResumeRefused(msg)) => {
                assert!(
                    msg.contains("truncation"),
                    "expected truncation message, got: {msg}"
                );
            }
            Err(other) => panic!("expected ResumeRefused, got {other:?}"),
            Ok(_) => panic!("tail truncation vs the anchor must refuse startup"),
        }
    }

    #[test]
    fn resume_refuses_a_forged_anchor_masking_a_tail_truncation() {
        // The tail-truncation bypass (multi-pass 2026-07): a tamperer with file
        // write access but NO signing key deletes durable records, truncates the
        // log, and rewrites the anchor sidecar's *plaintext* (seq + entry_hash)
        // down to the truncated tail so the plaintext cross-check passes. Only the
        // keyed MAC binds the anchor to the real head — resume MUST verify it.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            )
            .with_head_anchor(&anchor_path);
            for i in 1..=5 {
                auditor
                    .append(
                        &draft(&format!("DELETE FROM t WHERE id={i}"), "GUARDED"),
                        format!("t{i}"),
                        true,
                    )
                    .expect("append");
            }
        }
        // Truncate the log to its first 3 records; capture record 3's entry_hash.
        let body = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        let three: String = lines.iter().take(3).map(|l| format!("{l}\n")).collect();
        std::fs::write(&path, &three).unwrap();
        let rec3: serde_json::Value = serde_json::from_str(lines[2]).unwrap();
        let entry_hash3 = rec3["entry_hash"].as_str().unwrap().to_owned();

        // Forge the sidecar: correct plaintext for the truncated head (seq 3),
        // correct active key_id, but a MAC the attacker could not compute.
        let forged = ChainAnchor {
            anchor_version: 1,
            seq: 3,
            entry_hash: entry_hash3,
            key_id: test_key().key_id().to_owned(),
            mac: "hmac-sha256:0000000000000000000000000000000000000000000000000000000000000000"
                .to_owned(),
        };
        let mut buf = serde_json::to_vec(&forged).unwrap();
        buf.push(b'\n');
        std::fs::write(&anchor_path, buf).unwrap();

        let refused = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .with_head_anchor(&anchor_path)
        .resume_from(&path);
        match refused {
            Err(AuditError::ResumeRefused(msg)) => assert!(
                msg.contains("MAC does not verify"),
                "expected anchor-MAC refusal, got: {msg}"
            ),
            Err(other) => panic!("expected ResumeRefused, got {other:?}"),
            Ok(_) => panic!("forged anchor masking truncation must refuse startup"),
        }
    }

    #[test]
    fn resume_refuses_an_anchor_under_an_unknown_key_id() {
        // A tamperer cannot dodge the MAC check by swapping the anchor's key_id to
        // an unknown value: an anchor the active key cannot authenticate is itself
        // a refusal (mirrors check_anchor's UnknownKeyId), never a silent resume.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            )
            .with_head_anchor(&anchor_path);
            for i in 1..=3 {
                auditor
                    .append(
                        &draft(&format!("DELETE FROM t WHERE id={i}"), "GUARDED"),
                        format!("t{i}"),
                        true,
                    )
                    .expect("append");
            }
        }
        // Rewrite the anchor's key_id to a value the active key does not match.
        let mut anchor = crate::load_anchor(&anchor_path).unwrap().unwrap();
        anchor.key_id = "attacker-swapped-key".to_owned();
        let mut buf = serde_json::to_vec(&anchor).unwrap();
        buf.push(b'\n');
        std::fs::write(&anchor_path, buf).unwrap();

        let refused = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .with_head_anchor(&anchor_path)
        .resume_from(&path);
        match refused {
            Err(AuditError::ResumeRefused(msg)) => assert!(
                msg.contains("key_id") && msg.contains("audit verify"),
                "expected unknown-key_id refusal, got: {msg}"
            ),
            Err(other) => panic!("expected ResumeRefused, got {other:?}"),
            Ok(_) => panic!("anchor under an unknown key_id must refuse startup"),
        }
    }

    #[test]
    fn resume_refuses_a_deleted_interior_even_with_a_matching_anchor() {
        // The head anchor attests only the HEAD seq/hash. A tamperer who deletes
        // an *interior* record but leaves the surviving tail (which still matches
        // the anchored head) would slip the anchor cross-check entirely: the
        // chain still ends at the anchored seq with the anchored entry_hash. The
        // keyless structural pre-check catches the forked interior (the surviving
        // tail's prev_hash no longer links to its new predecessor) and refuses.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            )
            .with_head_anchor(&anchor_path);
            for i in 1..=3 {
                auditor
                    .append(
                        &draft(&format!("DELETE FROM t WHERE id={i}"), "GUARDED"),
                        format!("t{i}"),
                        true,
                    )
                    .expect("append");
            }
        }
        // Anchor attests seq=3; drop the MIDDLE record but keep the head line.
        let body = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        assert_eq!(lines.len(), 3);
        let kept = format!("{}\n{}\n", lines[0], lines[2]); // seq 1 then seq 3
        std::fs::write(&path, kept).unwrap();
        let anchor = crate::load_anchor(&anchor_path)
            .expect("load")
            .expect("present");
        assert_eq!(
            anchor.seq, 3,
            "anchor still attests the (surviving) head seq"
        );

        let refused = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .with_head_anchor(&anchor_path)
        .resume_from(&path);
        match refused {
            Err(AuditError::ResumeRefused(msg)) => {
                assert!(
                    msg.contains("broken chain interior") && msg.contains("audit verify"),
                    "expected structural-break message, got: {msg}"
                );
            }
            Err(other) => panic!("expected ResumeRefused, got {other:?}"),
            Ok(_) => panic!("a deleted interior record must refuse startup even with an anchor"),
        }
    }

    #[test]
    fn resume_refuses_a_reordered_interior_without_an_anchor() {
        // No anchor at all (legacy log): a reordered interior — the pure-JSONL
        // parse still succeeds — must still fail closed at startup rather than
        // seed a continuing chain onto a forked prefix.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            );
            for i in 1..=3 {
                auditor
                    .append(
                        &draft(&format!("DELETE FROM t WHERE id={i}"), "GUARDED"),
                        format!("t{i}"),
                        true,
                    )
                    .expect("append");
            }
        }
        // Swap the last two records: every line is still valid JSON.
        let body = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = body.lines().collect();
        let reordered = format!("{}\n{}\n{}\n", lines[0], lines[2], lines[1]);
        std::fs::write(&path, reordered).unwrap();

        let refused = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .resume_from(&path);
        match refused {
            Err(AuditError::ResumeRefused(msg)) => {
                assert!(
                    msg.contains("broken chain interior"),
                    "expected structural-break message, got: {msg}"
                );
            }
            Err(other) => panic!("expected ResumeRefused, got {other:?}"),
            Ok(_) => panic!("a reordered interior must refuse startup"),
        }
    }

    #[test]
    fn resume_accepts_a_structurally_intact_multi_record_log() {
        // Guard against over-tightening: a clean, structurally intact chain must
        // still resume (the structural pre-check is a no-op on a good prefix).
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            );
            for i in 1..=3 {
                auditor
                    .append(
                        &draft(&format!("DELETE FROM t WHERE id={i}"), "GUARDED"),
                        format!("t{i}"),
                        true,
                    )
                    .expect("append");
            }
        }
        let auditor = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .resume_from(&path)
        .expect("intact log resumes");
        let next = auditor
            .append(
                &draft("DELETE FROM t WHERE id=4", "GUARDED"),
                "t4".to_owned(),
                true,
            )
            .expect("append after resume");
        assert_eq!(next.seq, 4, "resume continues the sequence");
    }

    #[test]
    fn concurrent_appends_keep_one_valid_chain() {
        let sink = Arc::new(MemoryAuditSink::new());
        let auditor = Arc::new(Auditor::new(Box::new(SharedSink(sink.clone())), test_key()));
        let threads = 8;
        let per_thread = 16;
        let mut handles = Vec::new();
        for thread_id in 0..threads {
            let auditor = Arc::clone(&auditor);
            handles.push(thread::spawn(move || {
                for i in 0..per_thread {
                    auditor
                        .append(
                            &draft(
                                &format!("DELETE FROM t WHERE thread_id={thread_id} AND n={i}"),
                                "GUARDED",
                            ),
                            format!("t{thread_id}-{i}"),
                            true,
                        )
                        .expect("concurrent append");
                }
            }));
        }
        for handle in handles {
            handle.join().expect("append thread joins");
        }
        let records = sink.records();
        assert_eq!(records.len(), threads * per_thread);
        assert_eq!(
            crate::verify_records(&records, &[test_key()]),
            crate::VerifyOutcome::Ok {
                records: threads * per_thread
            }
        );
    }

    #[test]
    fn append_panic_poisons_auditor_without_forking_chain() {
        let sink = Arc::new(PanicAfterAppendSink::default());
        let auditor = Auditor::new(Box::new(SharedPanicSink(sink.clone())), test_key());

        let first = auditor.append(
            &draft("DELETE FROM t WHERE id=1", "GUARDED"),
            "t0".to_owned(),
            true,
        );
        assert!(
            matches!(first, Err(AuditError::Poisoned)),
            "append panic is contained as poisoned, got {first:?}"
        );

        let second = auditor.append(
            &draft("DELETE FROM t WHERE id=2", "GUARDED"),
            "t1".to_owned(),
            true,
        );
        assert!(
            matches!(second, Err(AuditError::Poisoned)),
            "auditor stays poisoned after append panic, got {second:?}"
        );

        let records = sink.records();
        assert_eq!(records.len(), 1, "no duplicate seq after append panic");
        assert_eq!(
            crate::verify_records(&records, &[test_key()]),
            crate::VerifyOutcome::Ok { records: 1 }
        );
    }

    #[test]
    fn resume_refuses_a_forged_interior_with_valid_structure_but_bad_mac() {
        // Bead oraclemcp-g4xi: a tamperer who rewrites an INTERIOR record and
        // repairs the hash chain (recompute entry_hash, relink prev_hash) passes
        // the keyless structural walk — but cannot re-sign without the key. The
        // keyed body check must catch the bad MAC at resume when the key is
        // present, and name the offending seq. Modelled by signing records 2..3
        // under the ACTIVE key_id but the WRONG key bytes (a forger who knows the
        // key_id label but not the secret).
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let forger = SigningKey::new(
            test_key().key_id(),
            b"fedcba9876543210fedcba9876543210".to_vec(),
        )
        .expect("valid test key");
        let r1 = AuditRecord::chained_signed(
            &draft("DELETE FROM t WHERE id=1", "GUARDED"),
            1,
            GENESIS_HASH,
            "t1".to_owned(),
            &test_key(),
        );
        let r2 = AuditRecord::chained_signed(
            &draft("SELECT secret FROM dual", "GUARDED"),
            2,
            &r1.entry_hash,
            "t2".to_owned(),
            &forger,
        );
        let r3 = AuditRecord::chained_signed(
            &draft("DELETE FROM t WHERE id=3", "GUARDED"),
            3,
            &r2.entry_hash,
            "t3".to_owned(),
            &forger,
        );
        let body: String = [&r1, &r2, &r3]
            .iter()
            .map(|r| serde_json::to_string(r).expect("serialize") + "\n")
            .collect();
        tempfile::write_new_file(&path, body.as_bytes()).unwrap();

        // Sanity: the forged chain is structurally intact (hashes recompute and
        // link), so ONLY the keyed body check can catch it.
        let records = crate::parse_jsonl(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert!(
            structural_break(&records).is_none(),
            "forgery is structurally intact"
        );

        let refused = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .resume_from(&path);
        match refused {
            Err(AuditError::ResumeRefused(msg)) => {
                assert!(
                    msg.contains("keyed MAC that does not verify")
                        && msg.contains("seq 2")
                        && msg.contains("audit verify"),
                    "expected keyed-MAC refusal naming seq 2, got: {msg}"
                );
            }
            Err(other) => panic!("expected ResumeRefused, got {other:?}"),
            Ok(_) => {
                panic!("a forged interior with a bad MAC must refuse startup when key present")
            }
        }
    }

    #[test]
    fn resume_requires_the_historical_key_for_a_rotated_interior() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let old_key = SigningKey::new("old-key", b"abcdef0123456789abcdef0123456789".to_vec())
            .expect("valid test key");
        let r1 = AuditRecord::chained_signed(
            &draft("DELETE FROM t WHERE id=1", "GUARDED"),
            1,
            GENESIS_HASH,
            "t1".to_owned(),
            &old_key,
        );
        let r2 = AuditRecord::chained_signed(
            &draft("DELETE FROM t WHERE id=2", "GUARDED"),
            2,
            &r1.entry_hash,
            "t2".to_owned(),
            &test_key(),
        );
        let body: String = [&r1, &r2]
            .iter()
            .map(|r| serde_json::to_string(r).expect("serialize") + "\n")
            .collect();
        tempfile::write_new_file(&path, body.as_bytes()).unwrap();

        let refused = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .resume_from(&path);
        assert!(
            matches!(refused, Err(AuditError::ResumeRefused(ref message)) if message.contains("old-key") && message.contains("absent")),
            "missing historical key must fail closed"
        );

        let keyring = AuditKeyring::new(test_key(), [old_key]).expect("valid rotation keyring");
        let auditor = Auditor::new_with_keyring(
            Box::new(FileAuditSink::open(&path).expect("reopen")),
            keyring,
        )
        .resume_from(&path)
        .expect("authenticated historical key permits mixed-key resume");
        // The chain seeded from the tail (seq 2): the next append is seq 3.
        let r3 = auditor
            .append(
                &draft("DELETE FROM t WHERE id=3", "GUARDED"),
                "t3".to_owned(),
                true,
            )
            .expect("append after rotated-interior resume");
        assert_eq!(r3.seq, 3);
        assert_eq!(
            r3.prev_hash, r2.entry_hash,
            "resume chained onto the active-key tail"
        );
    }

    #[test]
    fn authenticated_rotation_advances_anchor_only_after_first_new_durable_record() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        let old_key = SigningKey::new("old", vec![0x11; 32]).expect("old key");
        let new_key = SigningKey::new("new", vec![0x22; 32]).expect("new key");

        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open old log")),
                old_key.clone(),
            )
            .with_head_anchor(&anchor_path);
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                    "t1".into(),
                    true,
                )
                .expect("old append");
        }
        let old_anchor = load_anchor(&anchor_path)
            .expect("load old anchor")
            .expect("old anchor");
        assert_eq!(old_anchor.key_id, "old");

        let rotation = AuditKeyring::new(new_key.clone(), [old_key.clone()])
            .expect("authenticated rotation keyring");
        {
            // Crash/stop before the first new-key record: resume authenticates
            // the old anchor but does not rewrite it merely by opening.
            let auditor = Auditor::new_with_keyring(
                Box::new(FileAuditSink::open(&path).expect("open rotation")),
                rotation.clone(),
            )
            .with_head_anchor(&anchor_path)
            .resume_from(&path)
            .expect("old anchor authenticated by historical key");
            auditor.flush().expect("flush old durable head");
            assert_eq!(
                load_anchor(&anchor_path).unwrap().unwrap(),
                old_anchor,
                "a flush without a new-key record must preserve the old anchor"
            );
        }
        assert_eq!(
            load_anchor(&anchor_path).unwrap().unwrap(),
            old_anchor,
            "rotation startup alone must not advance/re-sign the anchor"
        );

        {
            let auditor = Auditor::new_with_keyring(
                Box::new(FileAuditSink::open(&path).expect("open new signer")),
                rotation.clone(),
            )
            .with_head_anchor(&anchor_path)
            .resume_from(&path)
            .expect("resume for first new record");
            let record = auditor
                .append(
                    &draft("DELETE FROM t WHERE id=2", "GUARDED"),
                    "t2".into(),
                    true,
                )
                .expect("new-key durable append");
            assert_eq!(record.key_id.as_deref(), Some("new"));
        }
        let new_anchor = load_anchor(&anchor_path).unwrap().unwrap();
        assert_eq!(new_anchor.key_id, "new");
        assert!(new_anchor.mac_is_valid(&new_key));

        let records = parse_jsonl(&std::fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(
            verify_records(&records, rotation.verification_keys()),
            VerifyOutcome::Ok { records: 2 }
        );
        assert_eq!(
            crate::check_anchor(&records, &new_anchor, rotation.verification_keys()),
            Ok(crate::AnchorStatus::Match)
        );
    }

    #[test]
    fn crash_after_new_record_before_anchor_update_accepts_old_anchor_behind() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        let old_key = SigningKey::new("old", vec![0x31; 32]).expect("old key");
        let new_key = SigningKey::new("new", vec![0x32; 32]).expect("new key");
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("old sink")),
                old_key.clone(),
            )
            .with_head_anchor(&anchor_path);
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                    "t1".into(),
                    true,
                )
                .expect("old append");
        }
        // Model the precise crash window: the first new-key record reached the
        // durable log, but the process died before replacing the old anchor.
        let rotation = AuditKeyring::new(new_key.clone(), [old_key.clone()]).unwrap();
        {
            let auditor = Auditor::new_with_keyring(
                Box::new(FileAuditSink::open(&path).expect("rotation sink")),
                rotation.clone(),
            )
            .resume_from(&path)
            .expect("resume without anchor writer");
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=2", "GUARDED"),
                    "t2".into(),
                    true,
                )
                .expect("durable new record");
        }
        assert_eq!(load_anchor(&anchor_path).unwrap().unwrap().key_id, "old");
        let auditor = Auditor::new_with_keyring(
            Box::new(FileAuditSink::open(&path).expect("recovery sink")),
            rotation,
        )
        .with_head_anchor(&anchor_path)
        .resume_from(&path)
        .expect("old authenticated anchor behind new-key tail is recoverable");
        let next = auditor
            .append(
                &draft("DELETE FROM t WHERE id=3", "GUARDED"),
                "t3".into(),
                true,
            )
            .expect("recovery append");
        assert_eq!(next.seq, 3);
        assert_eq!(load_anchor(&anchor_path).unwrap().unwrap().key_id, "new");
    }

    #[test]
    fn open_fsyncs_parent_dir_on_create_only() {
        // Bead oraclemcp-g4xi (b): creating the audit log fsyncs its parent
        // directory so the new file survives a crash; reopening an already-present
        // log (and lock sidecar) creates nothing and needs no directory fsync. The
        // counter is thread-local, so a parallel test opening its own sink cannot
        // perturb this one.
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let before = PARENT_DIR_FSYNCS.with(std::cell::Cell::get);
        let sink = FileAuditSink::open(&path).expect("open new");
        let after_create = PARENT_DIR_FSYNCS.with(std::cell::Cell::get);
        assert_eq!(
            after_create,
            before + 1,
            "creating a new audit log fsyncs its parent directory exactly once"
        );
        drop(sink); // release the advisory writer lock before reopening

        let sink2 = FileAuditSink::open(&path).expect("reopen existing");
        let after_reopen = PARENT_DIR_FSYNCS.with(std::cell::Cell::get);
        assert_eq!(
            after_reopen, after_create,
            "reopening an existing log + lock sidecar creates nothing, so no dir fsync"
        );
        drop(sink2);
    }

    #[cfg(unix)]
    #[test]
    fn reopen_of_existing_ledger_refuses_a_parent_swapped_after_capability_open() {
        // Both children already exist, so this takes the reopen branch that
        // does not need a directory fsync. It must still authenticate the held
        // parent: otherwise the securely opened old files are accepted while
        // the configured path now names the replacement directory.
        let root = tempfile::tempdir().expect("tempdir");
        let parent = root.path().join("audit-parent");
        let replacement = root.path().join("replacement-parent");
        let parked = root.path().join("parked-parent");
        std::fs::create_dir(&parent).expect("create audit parent");
        std::fs::create_dir(&replacement).expect("create replacement parent");
        let path = parent.join("audit.jsonl");
        drop(FileAuditSink::open(&path).expect("seed existing ledger and lock"));

        let moved_parent = parent.clone();
        let moved_replacement = replacement.clone();
        let moved_parked = parked.clone();
        set_file_audit_parent_handle_hook(move || {
            std::fs::rename(&moved_parent, &moved_parked).expect("park held parent");
            std::fs::rename(&moved_replacement, &moved_parent).expect("replace configured parent");
        });

        let error = match FileAuditSink::open(&path) {
            Ok(_) => panic!("an existing ledger must not accept a swapped configured parent"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("changed identity"), "{error}");
        assert!(
            !path.exists(),
            "the replacement parent must not be accepted as the existing ledger location"
        );
        assert!(
            parked.join("audit.jsonl").is_file() && parked.join("audit.jsonl.lock").is_file(),
            "the old ledger and lock remain only in the parked, capability-held parent"
        );
    }

    #[cfg(unix)]
    #[test]
    fn authenticated_shipping_refuses_a_missing_anchor_parent_after_primary_open() {
        // Seed a real authenticated head anchor, then retain the primary
        // ledger's descriptor while removing only the configured parent. The
        // verifier must not reinterpret the hidden anchor as a legacy absence:
        // that would accept the parked ledger without its tail-truncation
        // proof.
        let root = tempfile::tempdir().expect("tempdir");
        let parent = root.path().join("audit-parent");
        let parked = root.path().join("parked-parent");
        std::fs::create_dir(&parent).expect("create audit parent");
        let path = parent.join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open seeded primary")),
                test_key(),
            )
            .with_head_anchor(&anchor_path);
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                    "t0".to_owned(),
                    true,
                )
                .expect("write durable anchored record");
        }

        let primary = FileAuditSink::open(&path).expect("retain exact primary ledger");
        std::fs::rename(&parent, &parked).expect("remove configured anchor parent");

        let error = primary
            .authenticate_existing_chain(&path, &anchor_path, &[test_key()])
            .expect_err("a missing anchor parent must not suppress an existing head anchor");
        assert!(
            error.to_string().contains("audit directory is missing"),
            "unexpected error: {error}"
        );
        assert!(
            parked.join("audit.jsonl.anchor").is_file(),
            "the test must hide an existing anchor, not merely exercise a legacy absent sidecar"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_fails_closed_when_parent_changes_before_durability_sync() {
        // A pathname-based fsync could silently sync `replacement` after the
        // ledger + sidecar had been created in `original`. The retained parent
        // capability detects that substitution before it reports a usable
        // sink, and therefore never claims the new configured path is durable.
        let root = tempfile::tempdir().expect("tempdir");
        let parent = root.path().join("audit-parent");
        let replacement = root.path().join("replacement-parent");
        let parked = root.path().join("original-parent-parked");
        std::fs::create_dir(&parent).expect("create audit parent");
        std::fs::create_dir(&replacement).expect("create replacement parent");
        let path = parent.join("audit.jsonl");
        let before = PARENT_DIR_FSYNCS.with(std::cell::Cell::get);

        let moved_parent = parent.clone();
        let moved_replacement = replacement.clone();
        let moved_parked = parked.clone();
        set_file_audit_parent_sync_hook(move || {
            std::fs::rename(&moved_parent, &moved_parked).expect("park original parent");
            std::fs::rename(&moved_replacement, &moved_parent)
                .expect("put replacement at configured path");
        });

        let error = match FileAuditSink::open(&path) {
            Ok(_) => panic!("a swapped audit parent must fail closed"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("changed identity"),
            "unexpected error: {error}"
        );
        assert_eq!(
            PARENT_DIR_FSYNCS.with(std::cell::Cell::get),
            before,
            "a parent replacement is refused before any directory fsync can target it"
        );
        assert!(
            !path.exists(),
            "the replacement parent must not gain an audit file from the old capability"
        );
        assert!(
            parked.join("audit.jsonl").is_file(),
            "the securely created file remains in the held original directory"
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn open_never_reopens_a_parent_replaced_with_a_fifo_after_the_nofollow_walk() {
        // `File::open(configured_parent)` would block indefinitely here: a FIFO
        // has no writer.  The sync descriptor must instead be derived from the
        // already-held directory capability, then the later path authentication
        // refuses the replacement without writing into it.
        use rustix::fs::{Mode, mkfifoat};

        let root = tempfile::tempdir().expect("tempdir");
        let parent = root.path().join("audit-parent");
        let parked = root.path().join("parked-parent");
        std::fs::create_dir(&parent).expect("create audit parent");
        let root_handle = File::open(root.path()).expect("open test root directory");
        let moved_parent = parent.clone();
        let moved_parked = parked.clone();
        set_file_audit_parent_handle_hook(move || {
            std::fs::rename(&moved_parent, &moved_parked).expect("park held parent");
            mkfifoat(&root_handle, "audit-parent", Mode::RUSR | Mode::WUSR)
                .expect("replace configured parent with a FIFO");
        });

        let error = match FileAuditSink::open(parent.join("audit.jsonl")) {
            Ok(_) => panic!("a FIFO replacement must be refused without blocking on it"),
            Err(error) => error,
        };
        assert!(
            error.to_string().contains("unsafe or unreadable component"),
            "unexpected error: {error}"
        );
        assert!(
            parked.join("audit.jsonl").is_file(),
            "only the held original parent may receive created children"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_refuses_a_symlinked_parent_without_creating_a_redirected_audit_log() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().expect("tempdir");
        let real_parent = root.path().join("real-parent");
        let configured_parent = root.path().join("configured-parent");
        std::fs::create_dir(&real_parent).expect("create real parent");
        symlink(&real_parent, &configured_parent).expect("plant parent symlink");
        let configured_log = configured_parent.join("audit.jsonl");

        assert!(
            FileAuditSink::open(&configured_log).is_err(),
            "the primary audit sink must refuse any symlinked parent component"
        );
        assert!(
            !real_parent.join("audit.jsonl").exists(),
            "refusing the configured parent must not create a redirected audit log"
        );
        assert!(
            !real_parent.join("audit.jsonl.lock").exists(),
            "refusing the configured parent must not create a redirected lock sidecar"
        );
    }

    #[cfg(unix)]
    #[test]
    fn fsync_parent_dir_fails_closed_when_parent_cannot_open() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing_parent = dir.path().join("missing").join("audit.jsonl");
        let err = fsync_parent_dir(&missing_parent).expect_err("missing parent must fail closed");
        let msg = err.to_string();
        assert!(msg.contains("cannot open audit directory"), "{msg}");
        assert!(msg.contains("missing"), "{msg}");
    }

    #[test]
    fn resume_from_missing_log_starts_at_genesis() {
        let dir = tempfile::tempdir().expect("tempdir");
        let missing = dir.path().join("audit.jsonl");
        let sink = Arc::new(MemoryAuditSink::new());
        let auditor = Auditor::new(Box::new(SharedSink(sink.clone())), test_key())
            .resume_from(&missing)
            .expect("missing log is first-run genesis state");
        let record = auditor
            .append(&draft("SELECT 1 FROM dual", "SAFE"), "t0".to_owned(), false)
            .expect("append after missing-log resume");
        assert_eq!(record.seq, 1);
        assert_eq!(record.prev_hash, GENESIS_HASH);
    }

    #[cfg(unix)]
    #[test]
    fn resume_from_refuses_a_parked_anchor_after_empty_parent_replacement() {
        // The exact historical gap: resume has already read a valid but
        // truncated primary from P when P is parked and replaced by an
        // ordinary empty directory. A pathname anchor lookup would report
        // None and accept the prefix; the bound ledger must instead load the
        // real parked sidecar and reject the truncation.
        let root = tempfile::tempdir().expect("tempdir");
        let parent = root.path().join("audit-parent");
        let parked = root.path().join("parked-audit-parent");
        std::fs::create_dir(&parent).expect("create audit parent");
        let path = parent.join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open seeded ledger")),
                test_key(),
            )
            .with_head_anchor(&anchor_path);
            for seq in 1..=3 {
                auditor
                    .append(
                        &draft(&format!("DELETE FROM t WHERE id={seq}"), "GUARDED"),
                        format!("t{seq}"),
                        true,
                    )
                    .expect("write anchored record");
            }
        }
        let body = std::fs::read_to_string(&path).expect("read seeded ledger");
        let truncated: String = body
            .lines()
            .take(2)
            .map(|line| format!("{line}\n"))
            .collect();
        std::fs::write(&path, truncated).expect("truncate primary below anchored head");

        let moved_parent = parent.clone();
        let moved_parked = parked.clone();
        set_audit_resume_anchor_hook(move || {
            std::fs::rename(&moved_parent, &moved_parked).expect("park original parent");
            std::fs::create_dir(&moved_parent).expect("install ordinary empty replacement parent");
        });

        let resumed = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open exact truncated primary")),
            test_key(),
        )
        .with_head_anchor(&anchor_path)
        .resume_from(&path);
        match resumed {
            Err(AuditError::ResumeRefused(message)) => assert!(
                message.contains("truncation"),
                "the bound parked anchor must name the truncation: {message}"
            ),
            Err(error) => panic!("expected anchored truncation refusal, got {error}"),
            Ok(_) => panic!("a replacement parent must not hide a parked head anchor"),
        }
        assert!(
            parked.join("audit.jsonl.anchor").is_file(),
            "the test must retain the real anchor only in the parked bound parent"
        );
        assert!(
            !parent.join("audit.jsonl.anchor").exists(),
            "the replacement parent is deliberately empty and cannot be accepted as legacy absence"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resume_from_accepts_an_anchor_absent_under_its_bound_parent() {
        // Retain the legacy behavior only for a genuinely absent sidecar in
        // the same parent that supplied the resumed ledger.
        let root = tempfile::tempdir().expect("tempdir");
        let parent = root.path().join("audit-parent");
        std::fs::create_dir(&parent).expect("create audit parent");
        let path = parent.join("audit.jsonl");
        let anchor_path = crate::anchor_path_for(&path);
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open unanchored ledger")),
                test_key(),
            );
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                    "t1".to_owned(),
                    true,
                )
                .expect("write unanchored record");
        }
        assert!(
            !anchor_path.exists(),
            "the setup must exercise a genuinely absent sidecar under the bound parent"
        );

        let auditor = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("reopen exact ledger")),
            test_key(),
        )
        .with_head_anchor(&anchor_path)
        .resume_from(&path)
        .expect("a genuinely absent bound sidecar remains a legacy-compatible absence");
        let next = auditor
            .append(
                &draft("DELETE FROM t WHERE id=2", "GUARDED"),
                "t2".to_owned(),
                true,
            )
            .expect("resume from exact unanchored ledger");
        assert_eq!(
            next.seq, 2,
            "the legacy absence must still resume the bound chain"
        );
    }

    #[cfg(unix)]
    #[test]
    fn resume_from_refuses_a_valid_anchor_outside_the_bound_parent() {
        // A capability-relative child open intentionally uses only the
        // ledger's parent. Without this explicit sibling check, a caller that
        // configured an anchor in `anchor_parent` would have its basename
        // looked up under `ledger_parent`, silently converting the real
        // external anchor into an apparent absence.
        let root = tempfile::tempdir().expect("tempdir");
        let ledger_parent = root.path().join("ledger-parent");
        let anchor_parent = root.path().join("anchor-parent");
        std::fs::create_dir(&ledger_parent).expect("create ledger parent");
        std::fs::create_dir(&anchor_parent).expect("create anchor parent");
        let path = ledger_parent.join("audit.jsonl");
        let external_anchor = anchor_parent.join("audit.jsonl.anchor");
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open primary ledger")),
                test_key(),
            )
            .with_head_anchor(&external_anchor);
            auditor
                .append(
                    &draft("DELETE FROM t WHERE id=1", "GUARDED"),
                    "t1".to_owned(),
                    true,
                )
                .expect("write externally anchored record");
        }
        assert!(
            external_anchor.is_file(),
            "the external anchor must be real"
        );
        assert!(
            !ledger_parent.join("audit.jsonl.anchor").exists(),
            "the bound ledger parent deliberately has no same-named sidecar"
        );

        let resumed = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("reopen primary ledger")),
            test_key(),
        )
        .with_head_anchor(&external_anchor)
        .resume_from(&path);
        match resumed {
            Err(AuditError::ResumeRefused(message)) => assert!(
                message.contains("not a sibling"),
                "cross-parent anchor refusal must name the unbound sidecar: {message}"
            ),
            Err(error) => panic!("expected cross-parent anchor refusal, got {error}"),
            Ok(_) => panic!("an external anchor cannot be treated as an absent sibling"),
        }
    }

    #[test]
    fn flush_after_a_failed_fsync_refuses_due_to_poisoned_state() {
        let sink = Arc::new(FlushFailsOnceSink::default());
        let anchor_path = tempfile::tempdir()
            .expect("tempdir")
            .path()
            .join("audit.anchor");
        let sink = SharedFlakySink(sink);
        let auditor = Auditor::new(Box::new(sink), test_key()).with_head_anchor(&anchor_path);

        let first = auditor.append(
            &draft("DELETE FROM t WHERE id=1", "GUARDED"),
            "t0".to_owned(),
            true,
        );
        assert!(
            matches!(first, Err(AuditError::Io(_))),
            "durable fsync failure must be observable"
        );
        assert_eq!(
            load_anchor(&anchor_path).expect("load"),
            None,
            "anchor must stay absent after a failed durable flush"
        );

        let second = auditor.flush();
        assert!(
            matches!(second, Err(AuditError::Poisoned)),
            "poisoned flush must fail closed, not clear a failed fsync window"
        );
    }

    #[test]
    fn find_entry_hash_at_seq_handles_present_and_missing_sequences() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let auditor = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open durable audit log")),
            test_key(),
        );
        let first = auditor
            .append(&draft("SELECT 1 FROM dual", "SAFE"), "t0".to_owned(), true)
            .expect("append one");
        let second = auditor
            .append(&draft("SELECT 2 FROM dual", "SAFE"), "t1".to_owned(), true)
            .expect("append two");
        let hash_at = |seq| {
            let file = File::open(&path).expect("open exact ledger for anchored lookup");
            find_entry_hash_at_seq_in_open_log(file, &path, seq)
        };
        assert_eq!(
            hash_at(1).expect("seq one"),
            Some(first.entry_hash),
            "the matching sequence hash should be returned"
        );
        assert_eq!(
            hash_at(2).expect("seq two"),
            Some(second.entry_hash),
            "the second sequence hash should be returned"
        );
        assert_eq!(
            hash_at(3).expect("missing seq"),
            None,
            "absent sequence must return None"
        );
    }

    #[test]
    fn find_entry_hash_at_seq_refuses_malformed_lines() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        std::fs::write(&path, "{bad json\n").expect("write malformed jsonl body");

        let file = File::open(&path).expect("open malformed ledger");
        let err = match find_entry_hash_at_seq_in_open_log(file, &path, 1) {
            Ok(_) => panic!("malformed JSONL must fail this lookup"),
            Err(err) => err,
        };
        let msg = err.to_string();
        assert!(
            msg.contains("cannot re-read audit log"),
            "malformed line must surface as a resume-style refusal: {msg}"
        );
        assert!(
            msg.contains("anchored") || msg.contains("malformed audit record"),
            "failure should describe malformed replay input: {msg}"
        );
    }

    #[test]
    fn flush_before_any_record_does_not_write_head_anchor() {
        let dir = tempfile::tempdir().expect("tempdir");
        let anchor_path = dir.path().join("audit.jsonl.anchor");
        let auditor = Auditor::new(Box::new(MemoryAuditSink::new()), test_key())
            .with_head_anchor(&anchor_path);
        auditor.flush().expect("empty flush succeeds");
        assert_eq!(
            crate::load_anchor(&anchor_path).expect("load"),
            None,
            "an empty chain must not create a seq=0 head anchor"
        );
    }

    // --- Symlink / mode hardening (bead oraclemcp-qa100 .15) ---

    #[cfg(unix)]
    #[test]
    fn open_fails_closed_on_a_symlinked_audit_log_and_leaves_the_target_intact() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("operator-writable");
        std::fs::write(&victim, b"operator-secret\n").expect("seed victim");
        let audit = dir.path().join("audit.jsonl");
        symlink(&victim, &audit).expect("preplant audit symlink");

        let err = FileAuditSink::open(&audit)
            .err()
            .expect("a symlinked audit path must fail closed");
        assert!(matches!(err, AuditError::Io(_)), "got {err:?}");
        assert_eq!(
            std::fs::read(&victim).expect("victim readable"),
            b"operator-secret\n",
            "the redirected target must be byte-unchanged"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_fails_closed_on_a_symlinked_lock_sidecar_and_leaves_the_target_intact() {
        use std::os::unix::fs::symlink;
        let dir = tempfile::tempdir().expect("tempdir");
        let victim = dir.path().join("operator-writable");
        std::fs::write(&victim, b"keepme\n").expect("seed victim");
        let audit = dir.path().join("audit.jsonl");
        symlink(&victim, lock_path_for(&audit)).expect("preplant lock symlink");

        let err = FileAuditSink::open(&audit)
            .err()
            .expect("a symlinked lock sidecar must fail closed");
        assert!(matches!(err, AuditError::Io(_)), "got {err:?}");
        assert_eq!(
            std::fs::read(&victim).expect("victim readable"),
            b"keepme\n",
            "the lock-redirected target must not be truncated/overwritten"
        );
    }

    #[cfg(unix)]
    #[test]
    fn open_rejects_directory_and_fifo_targets() {
        let dir = tempfile::tempdir().expect("tempdir");
        let as_dir = dir.path().join("audit-as-dir.jsonl");
        std::fs::create_dir(&as_dir).expect("create dir target");
        assert!(
            matches!(FileAuditSink::open(&as_dir), Err(AuditError::Io(_))),
            "a directory at the audit path must be rejected"
        );

        // FIFO rejection is best-effort: skip cleanly where mkfifo is absent.
        let fifo = dir.path().join("audit-fifo.jsonl");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .map(|status| status.success())
            .unwrap_or(false);
        if made {
            assert!(
                matches!(FileAuditSink::open(&fifo), Err(AuditError::Io(_))),
                "a FIFO at the audit path must be rejected"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn new_audit_files_are_0600_and_existing_broad_modes_are_hardened() {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: &Path| {
            std::fs::metadata(path)
                .expect("metadata")
                .permissions()
                .mode()
                & 0o777
        };
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        {
            let _sink = FileAuditSink::open(&path).expect("open new");
            assert_eq!(mode(&path), 0o600, "new audit log is owner-only");
            assert_eq!(
                mode(&lock_path_for(&path)),
                0o600,
                "new lock sidecar is owner-only"
            );
        }
        // Overly-broad pre-existing files are hardened down to 0600 on reopen.
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666))
            .expect("loosen log");
        std::fs::set_permissions(lock_path_for(&path), std::fs::Permissions::from_mode(0o644))
            .expect("loosen lock");
        {
            let _sink = FileAuditSink::open(&path).expect("reopen existing");
            assert_eq!(mode(&path), 0o600, "broad audit mode hardened to 0600");
            assert_eq!(
                mode(&lock_path_for(&path)),
                0o600,
                "broad lock mode hardened to 0600"
            );
        }
    }

    #[test]
    fn windows_private_dacl_policy_is_protected_and_owner_only() {
        let sid = "S-1-5-21-111-222-333-444";
        assert_eq!(
            windows_private_dacl_sddl(sid, false),
            "D:P(A;;FA;;;S-1-5-21-111-222-333-444)"
        );
        assert_eq!(
            windows_private_dacl_sddl(sid, true),
            "D:P(A;OICI;FA;;;S-1-5-21-111-222-333-444)"
        );
    }

    #[test]
    fn windows_existing_owner_policy_trusts_only_user_administrators_and_system() {
        let user = "S-1-5-21-111-222-333-444";
        for trusted in [user, "S-1-5-32-544", "S-1-5-18"] {
            assert!(
                is_trusted_existing_windows_owner(trusted, user),
                "{trusted}"
            );
        }
        // Another user, LocalService, NetworkService, Users, Everyone.
        for foreign in [
            "S-1-5-21-111-222-333-445",
            "S-1-5-19",
            "S-1-5-20",
            "S-1-5-32-545",
            "S-1-1-0",
        ] {
            assert!(
                !is_trusted_existing_windows_owner(foreign, user),
                "{foreign}"
            );
        }
    }

    #[test]
    fn windows_repair_refusal_names_the_path_and_the_exact_commands() {
        let text = |path: &str, directory| {
            windows_repair_refusal(Path::new(path), directory, "S-1-5-21-7", "because").to_string()
        };
        let directory = text(r"\\?\C:\Users\me\state dir", true);
        for part in [
            r"the directory C:\Users\me\state dir: because.",
            r#"`takeown /F "C:\Users\me\state dir" /A`, "#,
            r#"`icacls "C:\Users\me\state dir" /grant "*S-1-5-21-7:(OI)(CI)F"`, "#,
            r#"`takeown /F "C:\Users\me\state dir" /A /R /SKIPSL`"#,
        ] {
            assert!(directory.contains(part), "missing {part} in {directory}");
        }
        let file = text(r"\\?\UNC\host\share\a.jsonl", false);
        for part in [
            r#"`takeown /F "\\host\share\a.jsonl" /A`, "#,
            r#"`icacls "\\host\share\a.jsonl" /grant "*S-1-5-21-7:F" /L`"#,
        ] {
            assert!(file.contains(part), "missing {part} in {file}");
        }
    }

    #[test]
    fn windows_repair_refusal_prints_no_commands_for_a_path_a_shell_changes() {
        for path in [
            r"C:\pay$roll",
            r"C:\a`b",
            r"C:\%TEMP%\state",
            r"C:\state\",
            "C:\\a\u{201d}b",
        ] {
            let text =
                windows_repair_refusal(Path::new(path), true, "S-1-5-21-7", "because").to_string();
            assert!(!text.contains('`') || path.contains('`'), "{text}");
            assert!(
                !text.contains("icacls") && !text.contains("takeown"),
                "{text}"
            );
            assert!(text.contains(path) && text.contains("S-1-5-21-7"), "{text}");
        }
    }

    #[test]
    fn windows_shared_log_directory_is_recognised_and_refused_without_commands() {
        let logs = [Path::new("logs/Audit.jsonl"), Path::new("logs/worm.jsonl")];
        for name in [
            "audit.jsonl",
            "AUDIT.JSONL.lock",
            "Audit.jsonl.anchor",
            ".Audit.jsonl.anchor.tmp.7.1.2",
            "Audit.jsonl.shipping-spool",
            "audit.jsonl.1",
            "audit.jsonl.2026-12-01.gz",
            "worm.jsonl",
        ] {
            assert!(is_log_directory_entry(name, &logs), "{name}");
        }
        for name in ["Microsoft", "audit.jsonl-old", "my-audit.jsonl", "audit"] {
            assert!(!is_log_directory_entry(name, &logs), "{name}");
        }

        let text = windows_shared_directory_refusal(Path::new("shared"), "because").to_string();
        assert!(!text.contains("icacls"), "{text}");
        assert!(text.contains("dedicated folder"), "{text}");

        assert!(is_volume_root(Path::new("/")));
        assert!(!is_volume_root(Path::new("/logs")));
        assert!(!is_volume_root(Path::new("logs")));
    }

    #[test]
    fn windows_repair_is_offered_unless_another_account_may_use_the_directory() {
        let text = |inside, name| {
            windows_other_account_refusal(
                Path::new(r"C:\state"),
                true,
                inside,
                "S-1-5-21-7",
                "S-1-5-21-9",
                name,
            )
            .to_string()
        };
        let live = text(false, Some(r"PC\service"));
        assert!(live.contains(r"PC\service (S-1-5-21-9)"), "{live}");
        assert!(!live.contains("icacls"), "{live}");
        // What an earlier account left inside this account's own directory.
        let leftover = text(true, Some(r"PC\service"));
        assert!(leftover.contains(r"PC\service (S-1-5-21-9)"), "{leftover}");
        for repairable in [text(false, None), text(true, None), leftover] {
            assert!(repairable.contains("S-1-5-21-9"), "{repairable}");
            assert!(
                repairable.contains(r#"`icacls "C:\state" /grant "*S-1-5-21-7:(OI)(CI)F"`"#),
                "{repairable}"
            );
        }
    }

    #[test]
    fn windows_only_accounts_count_as_another_user_of_a_private_directory() {
        for account in [
            "S-1-5-18",
            "S-1-5-19",
            "S-1-5-21-1-2-3-1001",
            "S-1-5-80-1-2-3-4-5",
            "S-1-12-1-1-2-3-4",
        ] {
            assert!(is_windows_account_sid(account), "{account}");
        }
        for group in ["S-1-1-0", "S-1-5-11", "S-1-5-32-544", "S-1-5-32-545"] {
            assert!(!is_windows_account_sid(group), "{group}");
        }
    }

    #[test]
    fn windows_contents_are_visited_parent_first_and_links_are_not_followed() {
        let outside = tempfile::tempdir().expect("outside");
        std::fs::write(outside.path().join("victim"), b"").expect("outside file");
        let root = tempfile::tempdir().expect("root");
        std::fs::create_dir_all(root.path().join("a/b")).expect("nested directories");
        std::fs::create_dir(root.path().join("not-ours")).expect("excluded directory");
        std::fs::write(root.path().join("not-ours/file"), b"").expect("excluded file");
        let include = |path: &Path| !path.ends_with("not-ours");
        for file in ["clients.json", "a/one", "a/b/two"] {
            std::fs::write(root.path().join(file), b"").expect("nested file");
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(outside.path(), root.path().join("a/link"))
                .expect("directory link");
            std::os::unix::fs::symlink(
                outside.path().join("victim"),
                root.path().join("file-link"),
            )
            .expect("file link");
        }
        let mut seen = Vec::new();
        visit_private_contents(root.path(), include, |path, directory| {
            let name = path.strip_prefix(root.path()).expect("below the root");
            seen.push((name.to_string_lossy().replace('\\', "/"), directory));
            if name.ends_with("one") {
                return Err(std::io::ErrorKind::NotFound.into());
            }
            Ok(())
        })
        .expect("a vanished entry is not an error");
        let position = |name: &str| seen.iter().position(|(seen, _)| seen == name);
        assert!(position("a") < position("a/b") && position("a/b") < position("a/b/two"));
        seen.sort();
        assert_eq!(
            seen,
            [
                ("a".to_owned(), true),
                ("a/b".to_owned(), true),
                ("a/b/two".to_owned(), false),
                ("a/one".to_owned(), false),
                ("clients.json".to_owned(), false),
            ]
        );

        let error = visit_private_contents(root.path(), include, |path, _| {
            if path.ends_with("two") {
                return Err(std::io::Error::from_raw_os_error(
                    WINDOWS_ERROR_SHARING_VIOLATION,
                ));
            }
            Ok(())
        })
        .expect_err("any other error stops the start");
        assert!(error.to_string().contains("two"), "{error}");
        assert!(error.to_string().contains("os error 32"), "{error}");
    }

    #[test]
    fn windows_contended_open_is_retried_and_other_errors_are_not() {
        let sharing = || std::io::Error::from_raw_os_error(WINDOWS_ERROR_SHARING_VIOLATION);
        let mut calls = 0;
        let opened = retry_while_file_is_contended(|| {
            calls += 1;
            match calls {
                1 => Err(sharing()),
                2 => Err(std::io::ErrorKind::AlreadyExists.into()),
                _ => Ok(calls),
            }
        });
        assert_eq!(opened.expect("the third attempt succeeds"), 3);

        let mut calls = 0;
        let refused = retry_while_file_is_contended(|| -> std::io::Result<()> {
            calls += 1;
            Err(std::io::ErrorKind::PermissionDenied.into())
        });
        assert_eq!(
            refused.expect_err("not contention").kind(),
            std::io::ErrorKind::PermissionDenied
        );
        assert_eq!(calls, 1, "only contention is retried");

        // A holder that stays: bounded, and the OS error survives.
        let held = retry_while_file_is_contended(|| -> std::io::Result<()> { Err(sharing()) });
        assert_eq!(
            held.expect_err("still held").raw_os_error(),
            Some(WINDOWS_ERROR_SHARING_VIOLATION)
        );
    }

    #[cfg(windows)]
    fn assert_exact_windows_acl(path: &Path, directory: bool, owned_by_user: bool) {
        let current_sid = windows_permissions::utilities::current_process_sid()
            .expect("resolve current TokenUser SID");
        let handle = windows_security_handle(path, directory, false, false).expect("ACL handle");
        verify_windows_private_acl(&handle, path, directory, &current_sid, owned_by_user)
            .unwrap_or_else(|error| panic!("{} is not private: {error}", path.display()));
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_accepts_and_tightens_administrators_and_system_owned_objects() {
        for owner in ["*S-1-5-32-544", "*S-1-5-18"] {
            let root = tempfile::tempdir().expect("fresh test root");
            let parent = root.path().join("audit");
            std::fs::create_dir(&parent).expect("existing directory");
            let path = parent.join("audit.jsonl");
            std::fs::write(&path, b"").expect("existing file");
            let status = std::process::Command::new("icacls.exe")
                .arg(&parent)
                .args(["/setowner", owner, "/T"])
                .status()
                .expect("set trusted owner fixture with icacls");
            assert!(status.success(), "icacls must plant owner {owner}");

            create_windows_private_audit_directory(&parent)
                .unwrap_or_else(|error| panic!("{owner}: {error}"));
            drop(
                open_private_append_file(&path).unwrap_or_else(|error| panic!("{owner}: {error}")),
            );
            assert_exact_windows_acl(&parent, true, false);
            assert_exact_windows_acl(&path, false, false);
            let created = parent.join("new.jsonl");
            drop(open_private_append_file(&created).expect("create beneath the accepted parent"));
            assert_exact_windows_acl(&created, false, true);
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_log_directory_shared_with_others_is_refused_and_left_alone() {
        let root = tempfile::tempdir().expect("test root");
        let shared = root.path().join("shared");
        std::fs::create_dir(&shared).expect("shared directory");
        let status = std::process::Command::new("icacls.exe")
            .arg(&shared)
            .args(["/grant", "*S-1-1-0:(OI)(CI)R"])
            .status()
            .expect("grant Everyone with icacls");
        assert!(status.success(), "fixture must be shared");
        std::fs::write(shared.join("their-file.txt"), b"theirs").expect("their file");
        let log = shared.join("audit.jsonl");
        let before = redacted_windows_dacl_sddl(&shared);
        let error = create_windows_private_log_directory(&shared, &[&log])
            .expect_err("a shared directory is refused")
            .to_string();
        assert!(error.contains("their-file.txt"), "{error}");
        assert!(error.contains("dedicated folder"), "{error}");
        assert!(!error.contains("icacls"), "{error}");
        assert_eq!(redacted_windows_dacl_sddl(&shared), before);

        // The root of the system drive, as for `[audit].path = "C:\\audit.jsonl"`.
        let drive = PathBuf::from(format!(
            "{}\\",
            std::env::var("SystemDrive").expect("system drive")
        ));
        let before = redacted_windows_dacl_sddl(&drive);
        for error in [
            create_windows_private_log_directory(&drive, &[&drive.join("audit.jsonl")]),
            create_windows_private_audit_directory(&drive),
        ] {
            let error = error.expect_err("a drive root is refused").to_string();
            assert!(error.contains("root of a drive"), "{error}");
            assert!(!error.contains("icacls"), "{error}");
        }
        assert_eq!(redacted_windows_dacl_sddl(&drive), before);
    }

    #[cfg(windows)]
    #[test]
    fn windows_log_directory_is_finished_by_the_next_start_after_an_error() {
        let root = tempfile::tempdir().expect("test root");
        let parent = root.path().join("audit");
        std::fs::create_dir(&parent).expect("existing directory");
        let log = parent.join("audit.jsonl");
        let files =
            ["audit.jsonl", "audit.jsonl.anchor", "audit.jsonl.1"].map(|name| parent.join(name));
        for file in &files {
            std::fs::write(file, b"").expect("existing audit file");
            let status = std::process::Command::new("icacls.exe")
                .arg(file)
                .args(["/grant", "*S-1-1-0:R"])
                .status()
                .expect("grant Everyone with icacls");
            assert!(status.success(), "fixture must grant Everyone");
        }

        let holder = File::open(&files[2]).expect("another program reads a rotated log");
        let error = create_windows_private_log_directory(&parent, &[&log])
            .expect_err("a file in use cannot be made private")
            .to_string();
        assert!(error.contains("audit.jsonl.1"), "{error}");
        assert!(error.contains("os error 32"), "{error}");
        assert_exact_windows_acl(&parent, true, false);
        drop(holder);

        create_windows_private_log_directory(&parent, &[&log]).expect("the next start");
        for file in &files {
            assert_exact_windows_acl(file, false, false);
        }
    }

    #[cfg(windows)]
    #[test]
    fn windows_log_directory_private_by_inheritance_may_hold_other_files() {
        let root = tempfile::tempdir().expect("test root");
        let parent = root.path().join("private");
        create_windows_private_audit_directory(&parent).expect("private parent");
        let logs = parent.join("logs");
        std::fs::create_dir(&logs).expect("inherits the private list");
        let notes = logs.join("notes.txt");
        std::fs::write(&notes, b"").expect("the user's own file");
        let status = std::process::Command::new("icacls.exe")
            .arg(&notes)
            .args(["/grant", "*S-1-1-0:R"])
            .status()
            .expect("grant Everyone with icacls");
        assert!(status.success(), "the user shares this file on purpose");
        create_windows_private_log_directory(&logs, &[&logs.join("audit.jsonl")])
            .expect("nobody else can use it");
        assert_exact_windows_acl(&logs, true, false);
        assert!(
            redacted_windows_dacl_sddl(&notes).contains(";;;WD)"),
            "only audit files are changed"
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_fresh_directory_with_a_racing_entry_is_still_made_private() {
        let root = tempfile::tempdir().expect("fresh test root");
        let parent = root.path().join("audit");
        std::fs::create_dir(&parent).expect("this process creates the directory");
        std::fs::write(parent.join("other.lock"), b"").expect("another process was faster");
        harden_fresh_windows_private_directory(&parent).expect("the race is not an error");
        assert_exact_windows_acl(&parent, true, false);
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_open_waits_for_a_file_another_opener_is_still_creating() {
        let root = tempfile::tempdir().expect("fresh test root");
        let parent = root.path().join("audit");
        create_windows_private_audit_directory(&parent).expect("private parent");
        let path = parent.join("audit.jsonl");
        let mut create = windows_private_open_options(WindowsPrivateOpenMode::Append);
        let creator = create.create_new(true).open(&path).expect("create file");
        std::thread::scope(|scope| {
            let second = scope.spawn(|| {
                WindowsPrivateOpenMode::Append
                    .open(&path)
                    .map(|(_, created)| created)
            });
            std::thread::sleep(std::time::Duration::from_millis(200));
            harden_windows_private_acl(&creator, &path, false, true, false)
                .expect("the creator finishes");
            let created = second
                .join()
                .expect("second opener")
                .expect("the second opener waits for the creator");
            assert!(!created, "the file belongs to the first opener");
        });
        assert_exact_windows_acl(&path, false, true);
    }

    #[cfg(windows)]
    fn redacted_windows_dacl_sddl(path: &Path) -> String {
        use windows_permissions::constants::{SeObjectType, SecurityInformation};

        let descriptor = windows_permissions::wrappers::GetNamedSecurityInfo(
            path.as_os_str(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Dacl,
        )
        .expect("read observed Windows DACL");
        let rendered =
            windows_permissions::wrappers::ConvertSecurityDescriptorToStringSecurityDescriptor(
                &descriptor,
                SecurityInformation::Dacl,
            )
            .expect("render observed Windows DACL");
        let observed = rendered.to_string_lossy();
        let current_sid = windows_permissions::utilities::current_process_sid()
            .expect("resolve current TokenUser SID");
        observed.replace(&current_sid.to_string(), "TokenUser")
    }

    #[cfg(windows)]
    #[test]
    fn broad_windows_file_and_directory_dacls_are_tightened_and_read_back() {
        use windows_permissions::constants::{SeObjectType, SecurityInformation};
        use windows_permissions::{LocalBox, SecurityDescriptor};

        fn install_broad_dacl(path: &Path, directory: bool) {
            let current_sid = windows_permissions::utilities::current_process_sid()
                .expect("resolve current process SID");
            let inheritance = if directory { "OICI" } else { "" };
            let descriptor: LocalBox<SecurityDescriptor> = format!(
                "D:(A;{inheritance};FA;;;WD)(A;{inheritance};FA;;;{})",
                current_sid
            )
            .parse()
            .expect("parse broad test DACL");
            windows_permissions::wrappers::SetNamedSecurityInfo(
                path.as_os_str(),
                SeObjectType::SE_FILE_OBJECT,
                SecurityInformation::Dacl | SecurityInformation::UnprotectedDacl,
                None,
                None,
                descriptor.dacl(),
                None,
            )
            .expect("install broad test DACL");
            let broad = windows_permissions::wrappers::GetNamedSecurityInfo(
                path.as_os_str(),
                SeObjectType::SE_FILE_OBJECT,
                SecurityInformation::Dacl,
            )
            .expect("read broad test DACL");
            assert!(
                broad.dacl().expect("broad DACL exists").len() >= 2,
                "fixture must expose more than the private owner-only ACE"
            );
        }

        let root = tempfile::tempdir().expect("tempdir");
        harden_fresh_windows_private_directory(root.path())
            .expect("fresh test root has a private TokenUser owner");
        let file_path = root.path().join("audit.jsonl");
        drop(open_private_append_file(&file_path).expect("create private audit file"));
        install_broad_dacl(&file_path, false);
        let file = open_private_append_file(&file_path).expect("harden broad file DACL");
        let current_sid = windows_permissions::utilities::current_process_sid()
            .expect("resolve current process SID");
        let file_acl_handle =
            windows_security_handle(&file_path, false, false, false).expect("file ACL handle");
        verify_windows_private_acl(&file_acl_handle, &file_path, false, &current_sid, true)
            .expect("file DACL must be exact after hardening");
        drop(file);

        let directory_path = root.path().join("spool");
        create_windows_private_audit_directory(&directory_path)
            .expect("create private spool directory");
        install_broad_dacl(&directory_path, true);
        let refused_child = directory_path.join("refused-new.jsonl");
        let error = open_private_append_file(&refused_child)
            .expect_err("a broad parent DACL must fail before child creation");
        assert!(error.to_string().contains("owner-only parent DACL"));
        assert!(
            !refused_child.exists(),
            "fail-closed Windows creation must not leave a child behind"
        );
        harden_windows_private_directory(&directory_path).expect("harden broad directory DACL");
        let directory_acl_handle = windows_security_handle(&directory_path, true, false, false)
            .expect("directory ACL handle");
        verify_windows_private_acl(
            &directory_acl_handle,
            &directory_path,
            true,
            &current_sid,
            true,
        )
        .expect("directory DACL must be exact after hardening");

        let created_child = directory_path.join("created-private.jsonl");
        let child = open_private_append_file(&created_child)
            .expect("create beneath an authenticated private parent");
        let child_acl_handle =
            windows_security_handle(&created_child, false, false, false).expect("child ACL handle");
        verify_windows_private_acl(&child_acl_handle, &created_child, false, &current_sid, true)
            .expect("new child DACL must be exact after creation");
        drop(child);
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_fresh_parent_and_file_owner_is_token_user_with_exact_dacl() {
        let root = tempfile::tempdir().expect("fresh test root");
        let parent = root.path().join("private/audit");
        create_windows_private_audit_directory(&parent).expect("create private audit parent");
        let file_path = parent.join("audit.jsonl");
        let file = open_private_append_file(&file_path).expect("create private audit file");
        let current_sid = windows_permissions::utilities::current_process_sid()
            .expect("resolve current TokenUser SID");
        let parent_handle =
            windows_security_handle(&parent, true, false, false).expect("open created parent ACL");
        verify_windows_private_acl(&parent_handle, &parent, true, &current_sid, true)
            .expect("fresh parent owner and DACL are exact");
        let file_handle = windows_security_handle(&file_path, false, false, false)
            .expect("open created file ACL");
        verify_windows_private_acl(&file_handle, &file_path, false, &current_sid, true)
            .expect("fresh file owner and DACL are exact");
        drop(file);
        eprintln!(
            "{}",
            serde_json::json!({
                "case_id": "windows_audit_fresh_parent_and_file_owner_is_token_user_with_exact_dacl",
                "fixture": "fresh_create",
                "expected": "private",
                "actual": "private",
                "owner_sid_kind": "TokenUser",
                "dacl_sddl": [redacted_windows_dacl_sddl(&parent), redacted_windows_dacl_sddl(&file_path)]
            })
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_fresh_anchor_temporary_owner_is_token_user() {
        let root = tempfile::tempdir().expect("fresh test root");
        let parent = root.path().join("private");
        create_windows_private_audit_directory(&parent).expect("create private audit parent");
        let temporary = parent.join(".audit.jsonl.anchor.tmp.test");
        let file = create_new_private_file(&temporary).expect("create private anchor temporary");
        let current_sid = windows_permissions::utilities::current_process_sid()
            .expect("resolve current TokenUser SID");
        let handle = windows_security_handle(&temporary, false, false, false)
            .expect("open temporary ACL handle");
        verify_windows_private_acl(&handle, &temporary, false, &current_sid, true)
            .expect("fresh temporary owner and DACL are exact");
        drop(handle);
        drop(file);
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_refuses_preplanted_foreign_owned_file() {
        use windows_permissions::constants::{SeObjectType, SecurityInformation};
        use windows_permissions::{LocalBox, Sid};

        let root = tempfile::tempdir().expect("fresh test root");
        let foreign_owner: LocalBox<Sid> = "S-1-5-19".parse().expect("parse LocalService SID");
        let current_sid = windows_permissions::utilities::current_process_sid()
            .expect("resolve current TokenUser SID");
        assert_ne!(
            &*foreign_owner, &*current_sid,
            "fixture owner must differ from TokenUser"
        );

        let file_path = root.path().join("preplanted.jsonl");
        std::fs::write(&file_path, b"").expect("preplant file");
        let status = std::process::Command::new("icacls.exe")
            .arg(&file_path)
            .args(["/setowner", "*S-1-5-19"])
            .status()
            .expect("set LocalService owner fixture with icacls");
        assert!(
            status.success(),
            "icacls must create LocalService-owner fixture"
        );
        let observed = windows_permissions::wrappers::GetNamedSecurityInfo(
            file_path.as_os_str(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner,
        )
        .expect("read back LocalService file owner fixture");
        assert_eq!(observed.owner(), Some(&*foreign_owner));
        let file_error = open_private_append_file(&file_path)
            .expect_err("preplanted foreign-owned file must be refused");
        assert!(file_error.to_string().contains("not owned"), "{file_error}");
        assert!(file_error.to_string().contains("takeown"), "{file_error}");

        eprintln!(
            "{}",
            serde_json::json!({
                "case_id": "windows_audit_refuses_preplanted_foreign_owned_file",
                "fixture": "preplanted_file_with_foreign_owner",
                "expected": "refused",
                "actual": "refused",
                "owner_sid_kind": "LocalService",
                "dacl_sddl": redacted_windows_dacl_sddl(&file_path)
            })
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_refuses_preplanted_foreign_owned_directory() {
        use windows_permissions::constants::{SeObjectType, SecurityInformation};
        use windows_permissions::{LocalBox, Sid};

        let root = tempfile::tempdir().expect("fresh test root");
        let foreign_owner: LocalBox<Sid> = "S-1-5-19".parse().expect("parse LocalService SID");
        let current_sid = windows_permissions::utilities::current_process_sid()
            .expect("resolve current TokenUser SID");
        assert_ne!(&*foreign_owner, &*current_sid);
        let path = root.path().join("preplanted-dir");
        std::fs::create_dir(&path).expect("preplant directory");
        let status = std::process::Command::new("icacls.exe")
            .arg(&path)
            .args(["/setowner", "*S-1-5-19"])
            .status()
            .expect("set LocalService owner fixture with icacls");
        assert!(
            status.success(),
            "icacls must create LocalService-owner fixture"
        );
        let observed = windows_permissions::wrappers::GetNamedSecurityInfo(
            path.as_os_str(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Owner,
        )
        .expect("read back LocalService directory owner fixture");
        assert_eq!(observed.owner(), Some(&*foreign_owner));
        let error = create_windows_private_audit_directory(&path)
            .expect_err("preplanted foreign-owned directory must be refused");
        assert!(error.to_string().contains("not owned"), "{error}");
        assert!(error.to_string().contains("takeown"), "{error}");
        eprintln!(
            "{}",
            serde_json::json!({
                "case_id": "windows_audit_refuses_preplanted_foreign_owned_directory",
                "fixture": "preplanted_directory_with_foreign_owner",
                "expected": "refused",
                "actual": "refused",
                "owner_sid_kind": "LocalService",
                "dacl_sddl": redacted_windows_dacl_sddl(&path)
            })
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_refuses_broad_dacl_object_with_foreign_open_handle() {
        use windows_permissions::constants::{SeObjectType, SecurityInformation};
        use windows_permissions::{LocalBox, SecurityDescriptor};

        let root = tempfile::tempdir().expect("fresh test root");
        harden_fresh_windows_private_directory(root.path()).expect("private test root");
        let path = root.path().join("broad.jsonl");
        drop(open_private_append_file(&path).expect("create private file"));
        let current_sid = windows_permissions::utilities::current_process_sid()
            .expect("resolve current TokenUser SID");
        let broad: LocalBox<SecurityDescriptor> = format!("D:(A;;FA;;;WD)(A;;FA;;;{current_sid})")
            .parse()
            .expect("parse broad fixture DACL");
        windows_permissions::wrappers::SetNamedSecurityInfo(
            path.as_os_str(),
            SeObjectType::SE_FILE_OBJECT,
            SecurityInformation::Dacl | SecurityInformation::UnprotectedDacl,
            None,
            None,
            broad.dacl(),
            None,
        )
        .expect("install broad fixture DACL");
        let broad_dacl = redacted_windows_dacl_sddl(&path);

        // The holder reports "ready" on stdout once it holds the handle and
        // keeps it until its stdin closes: pipe barriers, not polling. The old
        // fixture gave PowerShell 10s to start and then released the handle on
        // its own 10s clock, and a loaded Windows runner missed the first
        // window (oraclemcp-sotic).
        let script = "$h=[System.IO.File]::Open($env:AUDIT_TEST_PATH,'Open','ReadWrite','ReadWrite'); [Console]::Out.WriteLine('ready'); [Console]::Out.Flush(); $null=[Console]::In.ReadToEnd(); $h.Dispose()";
        let mut child = std::process::Command::new("powershell.exe")
            .args(["-NoProfile", "-NonInteractive", "-Command", script])
            .env("AUDIT_TEST_PATH", &path)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .expect("launch foreign handle holder");
        let mut ready = String::new();
        std::io::BufRead::read_line(
            &mut std::io::BufReader::new(child.stdout.take().expect("holder stdout")),
            &mut ready,
        )
        .expect("read holder readiness");
        assert_eq!(
            ready.trim(),
            "ready",
            "foreign process must hold the file handle (holder exited: {:?})",
            child.try_wait()
        );
        let error = open_private_append_file(&path)
            .expect_err("broad pre-existing DACL with foreign handle must be refused");
        assert!(error.to_string().contains("os error 32"), "{error}");
        assert!(child.try_wait().expect("poll holder").is_none());
        drop(child.stdin.take());
        assert!(child.wait().expect("wait for holder").success());
        assert_eq!(
            redacted_windows_dacl_sddl(&path),
            broad_dacl,
            "refusal must leave the pre-existing broad DACL untouched"
        );
        eprintln!(
            "{}",
            serde_json::json!({
                "case_id": "windows_audit_refuses_broad_dacl_object_with_foreign_open_handle",
                "fixture": "broad_dacl_foreign_process_handle",
                "expected": "refused",
                "actual": "refused",
                "owner_sid_kind": "TokenUser",
                "dacl_sddl": redacted_windows_dacl_sddl(&path)
            })
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_refuses_junction_audit_directory() {
        let root = tempfile::tempdir().expect("test root");
        let target = root.path().join("target");
        std::fs::create_dir(&target).expect("create junction target");
        let junction = root.path().join("audit-junction");
        let status = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .status()
            .expect("create junction fixture");
        assert!(status.success(), "junction fixture must be real");
        let error = create_windows_private_audit_directory(&junction)
            .expect_err("junction audit directory must be refused");
        assert!(error.to_string().contains("reparse point"), "{error}");
        assert!(target.is_dir(), "junction target must remain untouched");
        eprintln!(
            "{}",
            serde_json::json!({
                "case_id": "windows_audit_refuses_junction_audit_directory",
                "fixture": "mklink /J final component",
                "expected": "refused",
                "actual": "refused",
                "owner_sid_kind": "irrelevant",
                "dacl_sddl": serde_json::Value::Null
            })
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_refuses_reparse_intermediate_component() {
        let root = tempfile::tempdir().expect("test root");
        let target = root.path().join("target");
        std::fs::create_dir(&target).expect("create junction target");
        let junction = root.path().join("junction-parent");
        let status = std::process::Command::new("cmd.exe")
            .args(["/C", "mklink", "/J"])
            .arg(&junction)
            .arg(&target)
            .status()
            .expect("create junction fixture");
        assert!(status.success(), "junction fixture must be real");
        let child = junction.join("audit");
        let error = create_windows_private_audit_directory(&child)
            .expect_err("reparse-point intermediate component must be refused");
        assert!(error.to_string().contains("reparse point"), "{error}");
        assert!(
            !target.join("audit").exists(),
            "target must remain untouched"
        );
        eprintln!(
            "{}",
            serde_json::json!({
                "case_id": "windows_audit_refuses_reparse_intermediate_component",
                "fixture": "mklink /J intermediate component",
                "expected": "refused",
                "actual": "refused",
                "owner_sid_kind": "irrelevant",
                "dacl_sddl": serde_json::Value::Null
            })
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_refuses_hard_linked_audit_file() {
        let root = tempfile::tempdir().expect("test root");
        harden_fresh_windows_private_directory(root.path()).expect("private test root");
        let path = root.path().join("audit.jsonl");
        drop(open_private_append_file(&path).expect("create private audit file"));
        let alias = root.path().join("alias.jsonl");
        std::fs::hard_link(&path, &alias).expect("create hard-link fixture");
        let error = open_private_append_file(&path)
            .expect_err("multiply-linked audit file must be refused");
        assert!(error.to_string().contains("hard links"), "{error}");
        assert!(alias.is_file(), "hard-link target must remain untouched");
        eprintln!(
            "{}",
            serde_json::json!({
                "case_id": "windows_audit_refuses_hard_linked_audit_file",
                "fixture": "std::fs::hard_link",
                "expected": "refused",
                "actual": "refused",
                "owner_sid_kind": "TokenUser",
                "dacl_sddl": redacted_windows_dacl_sddl(&path)
            })
        );
    }

    #[cfg(windows)]
    #[test]
    fn windows_audit_refuses_identity_swap_before_hardening() {
        let root = tempfile::tempdir().expect("test root");
        let configured = root.path().join("audit.jsonl");
        let replacement = root.path().join("replacement.jsonl");
        let parked = root.path().join("parked.jsonl");
        std::fs::write(&configured, b"original").expect("create original fixture");
        std::fs::write(&replacement, b"replacement").expect("create replacement fixture");
        let opened = windows_security_handle(&configured, false, false, false)
            .expect("hold original no-follow handle");
        std::fs::rename(&configured, &parked).expect("park original after opening");
        std::fs::rename(&replacement, &configured).expect("swap configured path");
        let error = harden_windows_private_acl(&opened, &configured, false, false, false)
            .expect_err("identity swap before second ACL open must be refused");
        assert!(error.to_string().contains("changed identity"), "{error}");
        assert_eq!(
            std::fs::read(&configured).expect("replacement bytes"),
            b"replacement"
        );
        assert_eq!(std::fs::read(&parked).expect("original bytes"), b"original");
        eprintln!(
            "{}",
            serde_json::json!({
                "case_id": "windows_audit_refuses_identity_swap_before_hardening",
                "fixture": "rename between two no-follow opens",
                "expected": "refused",
                "actual": "refused",
                "owner_sid_kind": "unread",
                "dacl_sddl": serde_json::Value::Null
            })
        );
    }

    // --- Bounded streaming resume (bead oraclemcp-qa100 .29) ---

    #[test]
    fn resume_streams_a_large_log_and_still_fails_closed_on_a_torn_tail() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            );
            for i in 0..6_000 {
                auditor
                    .append(
                        &draft(&format!("DELETE FROM t WHERE id={i}"), "GUARDED"),
                        format!("t{i}"),
                        false,
                    )
                    .expect("append");
            }
            auditor.flush().expect("group-commit flush");
        }
        assert!(
            std::fs::metadata(&path).expect("stat").len() > 1_000_000,
            "fixture must be a multi-block file so streaming actually matters"
        );

        // Bounded resume continues the ONE chain rather than loading every record.
        let auditor = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .resume_from(&path)
        .expect("resume large log with bounded memory");
        let next = auditor
            .append(
                &draft("DELETE FROM t WHERE id=next", "GUARDED"),
                "tn".to_owned(),
                true,
            )
            .expect("append after large resume");
        assert_eq!(next.seq, 6_001, "resume seeded from the streamed tail");
        drop(auditor);

        // A torn final line in the large log is still detected at resume.
        {
            let mut file = OpenOptions::new().append(true).open(&path).expect("reopen");
            file.write_all(b"{\"seq\":6002,\"partial\":")
                .expect("write torn tail");
        }
        let refused = Auditor::new(
            Box::new(FileAuditSink::open(&path).expect("open")),
            test_key(),
        )
        .resume_from(&path);
        match refused {
            Err(AuditError::ResumeRefused(message)) => assert!(
                message.contains("malformed"),
                "a torn tail in a large log must refuse with a repair message, got: {message}"
            ),
            Err(other) => panic!("expected ResumeRefused, got {other:?}"),
            Ok(_) => panic!("a torn tail in a large log must still refuse startup"),
        }
    }

    // A sink that forwards to a shared Arc<MemoryAuditSink> (so the test keeps a
    // handle while the Auditor owns its Box<dyn AuditSink>).
    struct SharedSink(Arc<MemoryAuditSink>);
    impl AuditSink for SharedSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }
        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }

    // A sink that records every appended record but fails its FIRST flush()
    // (modelling a transient EIO/ENOSPC fsync error), succeeding thereafter.
    #[derive(Default)]
    struct FlushFailsOnceSink {
        records: Mutex<Vec<AuditRecord>>,
        flush_calls: Mutex<usize>,
    }
    impl FlushFailsOnceSink {
        fn records(&self) -> Vec<AuditRecord> {
            self.records.lock().clone()
        }
    }
    impl AuditSink for FlushFailsOnceSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.records.lock().push(record.clone());
            Ok(())
        }
        fn flush(&self) -> Result<(), AuditError> {
            let mut calls = self.flush_calls.lock();
            *calls += 1;
            if *calls == 1 {
                Err(AuditError::Io("EIO: fsync failed".to_owned()))
            } else {
                Ok(())
            }
        }
    }

    struct SharedFlakySink(Arc<FlushFailsOnceSink>);
    impl AuditSink for SharedFlakySink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }
        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }

    #[derive(Default)]
    struct PanicAfterAppendSink {
        records: Mutex<Vec<AuditRecord>>,
    }
    impl PanicAfterAppendSink {
        fn records(&self) -> Vec<AuditRecord> {
            self.records.lock().clone()
        }
    }
    impl AuditSink for PanicAfterAppendSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.records.lock().push(record.clone());
            panic!("panic after writing audit record");
        }
        fn flush(&self) -> Result<(), AuditError> {
            Ok(())
        }
    }

    struct SharedPanicSink(Arc<PanicAfterAppendSink>);
    impl AuditSink for SharedPanicSink {
        fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
            self.0.append(record)
        }
        fn flush(&self) -> Result<(), AuditError> {
            self.0.flush()
        }
    }

    // === GATE-SEAL residue kills ===

    // Build a matching (signed record, bound verdict certificate) pair so the
    // certificate-persistence sinks can be exercised directly.
    fn record_with_bound_cert() -> (AuditRecord, BoundAuditVerdictCertificate) {
        let d = draft("SELECT 1 FROM dual", "GUARDED");
        let stmt_digest = crate::sha256_hex(d.sql.as_bytes());
        let step = crate::AuditVerdictDerivationStep::new(
            crate::AuditVerdictRuleId::R16,
            crate::AuditVerdictConstruct::FinalSafe,
        )
        .expect("registered derivation step");
        let cert = AuditVerdictCertificate::new(
            "audit-policy-v1".to_owned(),
            vec![step],
            Some(crate::AuditVerdictOperatingLevel::ReadOnly),
            None,
            stmt_digest,
            crate::AuditVerdict::Safe,
        )
        .expect("valid verdict certificate");
        let core_hash = cert.core_hash();
        let record =
            AuditRecord::chained_signed_correlated_with_observed_scn_and_certificate_core_hash(
                &d,
                1,
                GENESIS_HASH,
                "t0".to_owned(),
                &test_key(),
                None,
                None,
                Some(core_hash),
            );
        let bound = cert.bind_to_record(&record).expect("bind cert to record");
        (record, bound)
    }

    // L137: `is_canonical_sha256` must reject a `sha256:` value whose hex body is
    // not exactly 64 chars even when every char is lowercase hex (the `&&`
    // mutated to `||` would accept it).
    #[test]
    fn residue_verdict_core_hash_rejects_wrong_length_all_hex() {
        let auditor = Auditor::new(Box::new(MemoryAuditSink::new()), test_key());
        let bad = format!("sha256:{}", "a".repeat(63));
        let result = auditor.append_correlated_with_observed_scn_and_certificate_core_hash(
            &draft("SELECT 1", "GUARDED"),
            "t0".to_owned(),
            false,
            None,
            None,
            Some(bad.as_str()),
        );
        assert!(
            matches!(result, Err(AuditError::InvalidVerdictCertificateCoreHash)),
            "a 63-char all-hex body is not canonical sha256; got {result:?}"
        );
    }

    // L139: `is_canonical_sha256` must reject uppercase hex (the per-byte
    // `is_ascii_hexdigit() && !is_ascii_uppercase()` mutated to `||` would accept
    // uppercase, and would also accept non-hex chars).
    #[test]
    fn residue_verdict_core_hash_rejects_uppercase_hex() {
        let auditor = Auditor::new(Box::new(MemoryAuditSink::new()), test_key());
        let bad = format!("sha256:{}", "A".repeat(64));
        let result = auditor.append_correlated_with_observed_scn_and_certificate_core_hash(
            &draft("SELECT 1", "GUARDED"),
            "t0".to_owned(),
            false,
            None,
            None,
            Some(bad.as_str()),
        );
        assert!(
            matches!(result, Err(AuditError::InvalidVerdictCertificateCoreHash)),
            "uppercase hex is not canonical sha256; got {result:?}"
        );
    }

    // L156: the trait-default `append_with_verdict_certificate` must REFUSE
    // (persistence unsupported), never silently succeed. `SharedSink` inherits
    // the default.
    #[test]
    fn residue_default_verdict_persistence_is_refused() {
        let (record, bound) = record_with_bound_cert();
        let sink = SharedSink(Arc::new(MemoryAuditSink::new()));
        let result = sink.append_with_verdict_certificate(&record, &bound);
        assert!(
            matches!(
                result,
                Err(AuditError::VerdictCertificatePersistenceUnsupported)
            ),
            "a sink without certificate persistence must refuse; got {result:?}"
        );
    }

    // L270: `reject_unsafe_existing` must propagate a non-NotFound stat error
    // (the guard mutated to `true` would treat any error as "absent → ok").
    // Unix-only: the `file/child` probe below induces the non-NotFound error via
    // ENOTDIR; on Windows that same probe maps to `NotFound` (os error 3), so it
    // cannot exercise the non-NotFound branch there (matches the other
    // `#[cfg(unix)]` residue tests in this module).
    #[cfg(unix)]
    #[test]
    fn residue_reject_unsafe_existing_propagates_non_notfound() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").expect("seed regular file");
        let under_file = file.join("child"); // stat -> ENOTDIR (not NotFound)
        assert!(
            reject_unsafe_existing(&under_file).is_err(),
            "a non-NotFound inspection error must fail closed, not be treated as absent"
        );
    }

    // L381: `fsync_parent_dir` maps an empty parent to "." (a relative
    // single-component path has an empty-string parent); the guard mutated to
    // `true` would instead try to open the empty path and fail.
    #[cfg(unix)]
    #[test]
    fn residue_fsync_parent_dir_uses_dot_for_empty_parent() {
        assert!(
            fsync_parent_dir(Path::new("residue-single-component-name")).is_ok(),
            "an empty parent must resolve to \".\" and fsync successfully"
        );
    }

    // L447: `FileAuditSink::open` fsyncs the parent directory when EITHER the log
    // OR its lock sidecar is newly created (`||`). The `&&` mutant would skip the
    // fsync when only one of them is new.
    #[cfg(unix)]
    #[test]
    fn residue_open_fsyncs_parent_when_only_lock_is_new() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        // Pre-create the audit log (regular file) so `audit_pre_existing` is
        // true but the lock sidecar is still absent -> `false || true`.
        std::fs::write(&path, b"").expect("pre-create audit log");
        let before = PARENT_DIR_FSYNCS.with(std::cell::Cell::get);
        let _sink = FileAuditSink::open(&path).expect("open");
        let after = PARENT_DIR_FSYNCS.with(std::cell::Cell::get);
        assert_eq!(
            after - before,
            1,
            "creating only the lock sidecar must still fsync the parent directory"
        );
    }

    // L504: `FileAuditSink::append_with_verdict_certificate` must actually write
    // the cert-bearing record (the FnValue `Ok(())` mutant writes nothing).
    #[test]
    fn residue_file_sink_persists_verdict_certificate() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        let sink = FileAuditSink::open(&path).expect("open");
        let (record, bound) = record_with_bound_cert();
        sink.append_with_verdict_certificate(&record, &bound)
            .expect("append with cert");
        let contents = std::fs::read_to_string(&path).expect("read back");
        assert!(
            contents.contains("verdict_certificate"),
            "the certificate-bearing record must be durably written"
        );
    }

    // L539 + L561: `MemoryAuditSink::append_with_verdict_certificate` must record
    // the record AND its certificate, and `certificates()` must return them.
    #[test]
    fn residue_memory_sink_records_verdict_certificate() {
        let sink = MemoryAuditSink::new();
        let (record, bound) = record_with_bound_cert();
        sink.append_with_verdict_certificate(&record, &bound)
            .expect("append with cert");
        assert_eq!(sink.records().len(), 1, "the record must be recorded");
        assert_eq!(
            sink.certificates(),
            vec![Some(bound)],
            "the aligned certificate slot must hold the bound certificate"
        );
    }

    // A non-NotFound ledger-open error must refuse resume rather than be
    // swallowed as fresh genesis. Unix `file/child` induces ENOTDIR; Windows
    // maps it to NotFound, so the probe is Unix-only.
    #[cfg(unix)]
    #[test]
    fn bound_resume_ledger_propagates_non_notfound_parent_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let file = dir.path().join("not-a-dir");
        std::fs::write(&file, b"x").expect("seed regular file");
        let under_file = file.join("child");
        assert!(
            BoundAuditLedger::open(&under_file).is_err(),
            "a non-NotFound open error must refuse resume, not seed a fresh chain"
        );
    }

    // Multi-record resume regression: a valid 2-record chain resumes to its last
    // record. (Note: the `index += 1` at sink.rs L672 is only fed to
    // `ChainVerifier::observe` as the discarded `Broken.index` diagnostic — the
    // chain itself verifies via the verifier's internal prev_hash/prev_seq state,
    // so `index`'s value is not observable here; the `*= 1` mutant is equivalent.)
    #[test]
    fn residue_analyze_resume_log_verifies_multiple_records() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.jsonl");
        {
            let auditor = Auditor::new(
                Box::new(FileAuditSink::open(&path).expect("open")),
                test_key(),
            );
            auditor
                .append(&draft("SELECT 1", "GUARDED"), "t1".to_owned(), true)
                .expect("append 1");
            auditor
                .append(&draft("SELECT 2", "GUARDED"), "t2".to_owned(), true)
                .expect("append 2");
        }
        let file = File::open(&path).expect("open exact ledger");
        let tail = analyze_open_resume_log(file, &path, &[test_key()])
            .expect("a valid 2-record chain must resume")
            .expect("non-empty tail");
        assert_eq!(tail.seq, 2, "the resume tail must be the last record");
    }

    struct RejectingSubmitter;
    impl crate::RekorSubmitter for RejectingSubmitter {
        fn submit(
            &self,
            _head: &crate::AuditChainHead,
        ) -> Result<crate::RekorAnchorReceipt, crate::RekorSubmitError> {
            Err(crate::RekorSubmitError::Rejected)
        }
    }

    // L1183 (`> 0` -> `== 0` / `< 0`) and L1184 (drop `!`): a flush after at least
    // one record must enqueue the head to the Rekor anchor. A non-durable append
    // advances the seq without the durable-path enqueue, isolating the flush-path
    // enqueue.
    #[test]
    fn residue_flush_enqueues_rekor_head_after_a_record() {
        let anchor = crate::AsyncRekorAnchor::new(Box::new(RejectingSubmitter), 8).expect("anchor");
        let auditor = Auditor::new(Box::new(MemoryAuditSink::new()), test_key())
            .with_rekor_anchor(anchor.clone());
        auditor
            .append(&draft("SELECT 1", "GUARDED"), "t0".to_owned(), false)
            .expect("non-durable append");
        auditor.flush().expect("flush");
        assert_eq!(
            anchor.status().enqueued,
            1,
            "a flush after one record must enqueue exactly one Rekor head"
        );
    }

    // L1183 (`> 0` -> `>= 0`): a flush with NO records (seq == 0) must NOT enqueue
    // a Rekor head.
    #[test]
    fn residue_flush_before_any_record_does_not_enqueue_rekor() {
        let anchor = crate::AsyncRekorAnchor::new(Box::new(RejectingSubmitter), 8).expect("anchor");
        let auditor = Auditor::new(Box::new(MemoryAuditSink::new()), test_key())
            .with_rekor_anchor(anchor.clone());
        auditor.flush().expect("empty flush");
        assert_eq!(
            anchor.status().enqueued,
            0,
            "an empty chain (seq == 0) must not enqueue a Rekor head"
        );
    }
}
