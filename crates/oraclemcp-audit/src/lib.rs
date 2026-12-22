// Windows only, for `MetadataExt::number_of_links`/`volume_serial_number`
// (rust-lang/rust#63010), which the audit sink needs to prove file identity for
// the append-only log. It is the Windows counterpart of the stable
// `unix::fs::MetadataExt` used for the same purpose, and there is no stable std
// equivalent. Adds no nightly requirement: the line is already pinned to nightly
// for asupersync (see rust-toolchain.toml). `cfg_attr`-gated so nothing changes
// for non-Windows builds. Mirrors oraclemcp-core's declaration.
#![cfg_attr(windows, feature(windows_by_handle))]
#![forbid(unsafe_code)]

//! Out-of-band durable audit for the `oraclemcp` server (plan §5.13, §6.4; bead
//! P1-4). The workspace LEAF the core/db/guard/auth layers depend on.
//!
//! The [`Auditor`] writes a tamper-evident, hash-chained record to an
//! out-of-band [`AuditSink`] (an append-only file — never the Oracle session
//! that runs the audited statement). For `Guarded`/`Destructive`/escalation
//! calls the record is **fsynced before the statement executes** (at-least-once
//! log, at-most-once execute); the monotonic sequence number, not the wall
//! timestamp, is the chain's order key (§5.10). Current records carry exact and
//! normalized SQL hashes plus a fixed redaction marker, never SQL text, bind
//! values, or secrets. Historical schemas remain verifiable byte-for-byte.

mod anchor;
mod hmac;
mod keyring;
mod record;
mod rekor;
mod shipping;
mod shipping_spool;
mod sink;
mod unified;
mod verify;

pub use anchor::{
    ANCHOR_VERSION, AnchorFile, AnchorLoadError, AnchorReaderError, AnchorStatus, AnchorViolation,
    ChainAnchor, anchor_path_for, check_anchor, check_anchor_reader, load_anchor,
    load_anchor_from_open_audit_parent,
};
pub use hmac::{
    HmacSha256Key, HmacSha256KeyError, MIN_HMAC_SHA256_KEY_BYTES, ct_eq, hmac_sha256,
    hmac_sha256_hex,
};
pub use keyring::{AuditKeyring, AuditKeyringError};
pub use record::{
    AUDIT_SCHEMA_VERSION, AuditCancel, AuditCorrelation, AuditCustomTool, AuditDecision,
    AuditEntryDraft, AuditFailureCause, AuditFailureCauseError, AuditGrantRequest, AuditGrantUse,
    AuditImpactBinding, AuditOutcome, AuditRecord, AuditResultMaskingAction,
    AuditResultMaskingCertificate, AuditResultMaskingColumnDecision, AuditResultMaskingSource,
    AuditRevalidationStage, AuditSubject, AuditVerdict, AuditVerdictCertificate,
    AuditVerdictCertificateError, AuditVerdictConstruct, AuditVerdictDerivationStep,
    AuditVerdictOperatingLevel, AuditVerdictRuleId, AuditViewProof, BoundAuditVerdictCertificate,
    DbEvidence, GENESIS_HASH, REDACTED_SQL_PREVIEW, SigningKey, SigningKeyError,
    normalized_sql_sha256, sha256_hex,
};
pub use rekor::{
    AsyncRekorAnchor, AuditChainHead, DEFAULT_REKOR_QUEUE_CAPACITY, DEFAULT_REKOR_SHUTDOWN_TIMEOUT,
    MAX_REKOR_CHECKPOINT_BYTES, MAX_REKOR_ENTRY_BODY_BYTES, MAX_REKOR_PROOF_HASHES,
    RekorAnchorReceipt, RekorAnchorStatus, RekorCheckpointVerifier, RekorInclusionProof,
    RekorProofError, RekorShutdownOutcome, RekorSubmitError, RekorSubmitter,
};
pub use shipping::{
    ShippingAuditSink, ShippingError, ShippingForwarder, WormFileForwarder, cef_line, syslog_line,
};
pub use shipping_spool::{
    DEFAULT_SPOOL_DESTINATION_TIMEOUT, DEFAULT_SPOOL_MAX_RECORDS, DEFAULT_SPOOL_RETRY_INITIAL,
    DEFAULT_SPOOL_RETRY_MAX, DEFAULT_SPOOL_SHUTDOWN_TIMEOUT, DurableShippingForwarder,
    DurableShippingShutdownOutcome, DurableShippingStatus, DurableShippingStatusHandle,
    DurableSpoolConfig,
};
pub use sink::{
    AuditError, AuditLockProbe, AuditSink, Auditor, AuthenticatedAuditTail, FileAuditSink,
    MemoryAuditSink, probe_audit_writer_lock,
};
#[cfg(windows)]
pub use sink::{
    WindowsPrivateOpenMode, create_new_private_file as create_new_windows_private_file,
    create_windows_private_audit_directory, create_windows_private_log_directory,
    harden_windows_private_contents, harden_windows_private_directory,
};
pub use unified::{UnifiedAuditError, UnifiedAuditPolicy, is_simple_identifier};
pub use verify::{
    BrokenReason, JsonlError, MAX_AUDIT_LINE_LEN, ParseError, VerifyOutcome, parse_jsonl,
    verify_reader, verify_reader_with, verify_records,
};

/// Re-export the shared agent-facing error envelope.
pub use oraclemcp_error as error;

#[cfg(test)]
mod test_tempfile {
    use std::io::Write as _;

    /// Test-owned roots are fresh and empty, so Windows can normalize their
    /// owner before any audit fixture creates a child beneath them.
    pub(crate) fn tempdir() -> std::io::Result<::tempfile::TempDir> {
        let dir = ::tempfile::tempdir()?;
        #[cfg(windows)]
        crate::sink::harden_fresh_windows_private_directory(dir.path())
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        Ok(dir)
    }

    pub(crate) fn write_new_file(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
        let mut file = crate::sink::create_new_private_file(path)
            .map_err(|error| std::io::Error::other(error.to_string()))?;
        file.write_all(bytes)?;
        file.sync_all()
    }

    pub(crate) fn create_dir(path: &std::path::Path) -> std::io::Result<()> {
        #[cfg(windows)]
        {
            crate::sink::create_windows_private_audit_directory(path)
                .map_err(|error| std::io::Error::other(error.to_string()))
        }
        #[cfg(not(windows))]
        {
            std::fs::create_dir(path)
        }
    }
}
