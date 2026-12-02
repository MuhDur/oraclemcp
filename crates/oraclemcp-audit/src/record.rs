//! The durable audit record + tamper-evidence hash chain (plan §5.13, §6.4).
//!
//! The **monotonic sequence number is the authoritative order key** for the
//! hash chain — never the wall-clock timestamp (a clock jump must not reorder
//! or collide entries, §5.10). Current records store SQL hashes plus a fixed
//! redaction marker, never SQL text, bind values, or secrets. Historical
//! schemas may contain a truncated SQL preview and remain verifiable
//! byte-for-byte.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use thiserror::Error;

use crate::hmac::{HmacSha256Key, HmacSha256KeyError};
use oraclemcp_error::{ErrorClass, ReasonCategory};

const AUDIT_SCHEMA_V5: u16 = 5;
const AUDIT_SCHEMA_V6: u16 = 6;
const AUDIT_SCHEMA_V7: u16 = 7;
const AUDIT_SCHEMA_V8: u16 = 8;
const AUDIT_SCHEMA_V9: u16 = 9;
const AUDIT_SCHEMA_V10: u16 = 10;
const AUDIT_SCHEMA_V11: u16 = 11;
const AUDIT_SCHEMA_V12: u16 = 12;
const AUDIT_SCHEMA_V13: u16 = 13;
const AUDIT_SCHEMA_V14: u16 = 14;
const AUDIT_SCHEMA_V15: u16 = 15;
const AUDIT_SCHEMA_V16: u16 = 16;
const AUDIT_SCHEMA_V17: u16 = 17;

#[path = "impact.rs"]
mod impact;
pub use impact::{AuditImpactBinding, AuditRevalidationStage};

/// Application-domain label prefixing every v11+ entry-hash preimage.
///
/// The pre-v11 preimages already length-frame every field and lead with the
/// `u16` schema version, which separates one audit schema from another. What
/// they lacked — unlike the verdict-certificate core and the key-identity MAC,
/// which have carried labeled domains all along — was an explicit *application*
/// domain, so the audit entry hash was not self-describing and shared the bare
/// SHA-256 construction with any other producer that happened to start a
/// message with the same version+seq bytes. v11 prepends this label so an audit
/// entry preimage can never collide with, or be reinterpreted as, some other
/// SHA-256 domain. It is versioned into the tag itself (`:v11`) so the migration
/// is explicit: v1–v10 records keep verifying under their original,
/// label-free computation, and only newly written records adopt the labeled
/// form.
const AUDIT_ENTRY_HASH_DOMAIN: &[u8] = b"oraclemcp:audit-entry-hash:v11\n";
const AUDIT_ENTRY_HASH_DOMAIN_V12: &[u8] = b"oraclemcp:audit-entry-hash:v12\n";
const AUDIT_ENTRY_HASH_DOMAIN_V13: &[u8] = b"oraclemcp:audit-entry-hash:v13\n";

/// Stable, non-secret replacement for the historical raw-SQL preview field.
///
/// The serialized field remains present so old readers and mixed-version audit
/// chains keep working, but every newly constructed v6+ record stores only this
/// constant. A constant is deliberately used instead of a best-effort SQL
/// scrubber: malformed Oracle quoting, comments, or PL/SQL can never make source
/// text escape into the signed record.
/// Canonical marker for a report-safe SQL preview.
///
/// New records persist exactly this value. Consumers that render old signed
/// records must use this marker rather than the historical `sql_preview`
/// field, which can contain a truncated raw statement.
pub const REDACTED_SQL_PREVIEW: &str = "<sql text redacted; see sql_sha256>";

/// Current on-disk audit record schema.
pub const AUDIT_SCHEMA_VERSION: u16 = AUDIT_SCHEMA_V17;

/// Redaction-safe cause attached to a failed tool operation. The values are
/// constrained category names only; message text, SQL, binds, and identifiers
/// are never accepted here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditFailureCause {
    /// Stable wire error class, such as `INVALID_ARGUMENTS`.
    error_class: String,
    /// Numeric Oracle error code, when the failure came from Oracle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ora_code: Option<i32>,
    /// Stable structured reason category, when the envelope has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason_category: Option<String>,
}

impl AuditFailureCause {
    /// Construct a cause from category tokens, rejecting strings that could
    /// carry free-form error or SQL text into the signed record.
    pub fn new(
        error_class: impl Into<String>,
        ora_code: Option<i32>,
        reason_category: Option<&str>,
    ) -> Result<Self, AuditFailureCauseError> {
        let error_class = error_class.into();
        let reason_category = reason_category.map(str::to_owned);
        if !is_error_class_name(&error_class) {
            return Err(AuditFailureCauseError::InvalidCategory);
        }
        if reason_category
            .as_deref()
            .is_some_and(|category| !is_reason_category_name(category))
        {
            return Err(AuditFailureCauseError::InvalidCategory);
        }
        if ora_code.is_some_and(|code| !(1..=99_999).contains(&code)) {
            return Err(AuditFailureCauseError::InvalidOraCode);
        }
        Ok(Self {
            error_class,
            ora_code,
            reason_category,
        })
    }

    /// Stable wire error class.
    #[must_use]
    pub fn error_class(&self) -> &str {
        &self.error_class
    }

    /// Parsed numeric Oracle code, when present.
    #[must_use]
    pub const fn ora_code(&self) -> Option<i32> {
        self.ora_code
    }

    /// Structured reason category, when present.
    #[must_use]
    pub fn reason_category(&self) -> Option<&str> {
        self.reason_category.as_deref()
    }

    pub(crate) fn is_redaction_safe(&self) -> bool {
        is_error_class_name(&self.error_class)
            && self
                .reason_category
                .as_deref()
                .is_none_or(is_reason_category_name)
            && self
                .ora_code
                .is_none_or(|code| (1..=99_999).contains(&code))
    }
}

fn is_error_class_name(value: &str) -> bool {
    serde_json::from_value::<ErrorClass>(serde_json::Value::String(value.to_owned())).is_ok()
}

fn is_reason_category_name(value: &str) -> bool {
    serde_json::from_value::<ReasonCategory>(serde_json::Value::String(value.to_owned())).is_ok()
}

/// Invalid redaction-safe cause category or Oracle code.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum AuditFailureCauseError {
    /// Category fields must be uppercase enum-style tokens.
    #[error("audit failure cause category is not a safe token")]
    InvalidCategory,
    /// Oracle codes must be positive numeric ORA codes.
    #[error("audit failure cause ORA code is outside the valid range")]
    InvalidOraCode,
}

/// The guard decision being audited.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum AuditDecision {
    /// Allowed and run.
    Allowed,
    /// Required a step-up confirmation.
    StepUpRequired,
    /// Blocked by the guard / level gate.
    Blocked,
}

/// The outcome of an audited call (set in the post-execution record).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum AuditOutcome {
    /// The statement has been logged but not yet executed (pre-execution record).
    Pending,
    /// Executed successfully.
    Succeeded,
    /// Execution failed.
    Failed,
    /// Rolled back (lease expiry / cancel / savepoint preview).
    RolledBack,
    /// Executed and left **pending inside an open reversible workspace** (Arc I):
    /// uncommitted, undoable to a checkpoint, and — until the workspace is
    /// closed — unable to reach a commit. Neither `Succeeded` (nothing is
    /// durable) nor `RolledBack` (nothing has been undone yet) would be true.
    HeldUncommitted,
    /// The session was discarded while uncommitted work may have existed.
    DiscardedUncommitted,
    /// A commit was sent but the client could not prove whether Oracle accepted it.
    CommitInDoubt,
    /// The session state is unknown; it was discarded and must not be reused.
    UnknownDiscarded,
}

/// Compute `sha256:<hex>` of bytes.
#[must_use]
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for b in digest {
        push_hex_byte(&mut out, b);
    }
    out
}

fn is_canonical_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn push_hex_byte(out: &mut String, byte: u8) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    out.push(HEX[(byte >> 4) as usize] as char);
    out.push(HEX[(byte & 0x0f) as usize] as char);
}

/// Escape the Unicode line separators U+2028 (LS) and U+2029 (PS) in serialized
/// audit-record JSON so a field value carrying one cannot forge a line boundary
/// for a line-oriented downstream reader (a SIEM, `jq -R`, a browser log viewer,
/// a naive `split('\n')` that a JS runtime widened to Unicode newlines).
/// `serde_json` emits these code points raw — valid JSON, but a literal line
/// break to many consumers — and record fields such as `tool`, the subject ids,
/// and a cancel reason are client-controlled free text.
///
/// The replacement `\u2028` / `\u2029` is still valid JSON that decodes to the
/// identical string, so a re-read reproduces the exact record and the hash chain
/// still verifies byte-for-byte (the entry-hash preimage hashes the decoded,
/// length-framed field bytes, never this serialized form). UTF-8 is
/// self-synchronizing: the three-byte sequences `E2 80 A8` / `E2 80 A9` occur
/// only as those code points, and JSON structure is ASCII, so the byte-level
/// substitution is unambiguous and only ever rewrites string contents.
///
/// Applied identically by every durable JSONL writer (the primary sink and the
/// WORM mirror) so their outputs stay byte-identical.
#[must_use]
pub(crate) fn escape_json_line_separators(serialized: Vec<u8>) -> Vec<u8> {
    const LS: [u8; 3] = [0xE2, 0x80, 0xA8];
    const PS: [u8; 3] = [0xE2, 0x80, 0xA9];
    // Fast path: the overwhelmingly common case has neither separator.
    if !serialized.windows(3).any(|w| w == LS || w == PS) {
        return serialized;
    }
    let mut out = Vec::with_capacity(serialized.len());
    let mut i = 0;
    while i < serialized.len() {
        let rest = &serialized[i..];
        if rest.starts_with(&LS) {
            out.extend_from_slice(br"\u2028");
            i += 3;
        } else if rest.starts_with(&PS) {
            out.extend_from_slice(br"\u2029");
            i += 3;
        } else {
            out.push(serialized[i]);
            i += 1;
        }
    }
    out
}

fn legacy_schema_version() -> u16 {
    1
}

/// Compute `sha256:<hex>` of the SQL after a whitespace/case normalization
/// (trim, collapse internal runs of whitespace to a single space, lowercase).
///
/// This is a **hash-only** fingerprint (K5): unlike [`AuditRecord::sql_sha256`]
/// — which hashes the exact bytes — this collapses trivial whitespace/case
/// variants into one correlation bucket so repeated blocked attempts can be
/// grouped in a SIEM. This correlation-only fingerprint is deliberately
/// non-authoritative and may coalesce semantically distinct quoted identifiers
/// or literals. [`AuditRecord::sql_sha256`] preserves the exact statement
/// identity, and guard authorization never uses this normalized value. It has
/// no accompanying preview, so it adds no new literal-exposure surface beyond
/// the existing exact hash.
#[must_use]
pub fn normalized_sql_sha256(sql: &str) -> String {
    let normalized = sql
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ")
        .to_ascii_lowercase();
    sha256_hex(normalized.as_bytes())
}

/// Server-derived subject identity for an audited action.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditSubject {
    /// Subject namespace, e.g. `profile`, `lane`, `oauth`, `system`.
    pub kind: String,
    /// Stable, non-secret identifier within `kind`.
    pub stable_id: String,
    /// Authentication method that established this subject, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authn_method: Option<String>,
    /// OAuth/mTLS client id, when known and non-secret.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// mTLS leaf certificate fingerprint, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thumbprint: Option<String>,
}

impl AuditSubject {
    /// Build a subject from server-derived, non-secret values.
    #[must_use]
    pub fn new(kind: impl Into<String>, stable_id: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            stable_id: stable_id.into(),
            authn_method: None,
            client_id: None,
            thumbprint: None,
        }
    }

    /// Attach an authentication method.
    #[must_use]
    pub fn with_authn_method(mut self, authn_method: impl Into<String>) -> Self {
        self.authn_method = Some(authn_method.into());
        self
    }

    /// Attach a non-secret client id.
    #[must_use]
    pub fn with_client_id(mut self, client_id: impl Into<String>) -> Self {
        self.client_id = Some(client_id.into());
        self
    }

    /// Attach an mTLS leaf certificate fingerprint.
    #[must_use]
    pub fn with_thumbprint(mut self, thumbprint: impl Into<String>) -> Self {
        self.thumbprint = Some(thumbprint.into());
        self
    }

    /// Legacy string projection retained for older SIEM fields and v1 readers.
    #[must_use]
    pub fn legacy_agent_identity(&self) -> String {
        if self.kind.is_empty() {
            self.stable_id.clone()
        } else {
            format!("{}:{}", self.kind, self.stable_id)
        }
    }
}

impl Default for AuditSubject {
    fn default() -> Self {
        Self::new("unknown", "unknown")
    }
}

/// Signed custom package identity and the result of its dictionary recheck.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditCustomTool {
    /// Registered tool name from the verified definition.
    pub name: String,
    /// Exact signed closure fingerprint, without SQL or argument values.
    pub closure_sha256: String,
    /// Present on the transition that removes a tool from service.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quarantine: Option<oraclemcp_error::CustomToolQuarantine>,
}

/// Hashes and attempted row counts from a scoped-grant use.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditGrantUse {
    pub scope_digest: String,
    pub statement_digest: String,
    pub pre_count: Option<u64>,
    pub reserved_rows: Option<u64>,
    pub rows_affected: Option<u64>,
    pub outcome: oraclemcp_error::StatementOutcome,
    pub breach: bool,
}

/// Scoped grant management. Contains only the operation and keyed scope commitment.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditGrantRequest {
    pub action: String,
    pub approval_mode: String,
    pub scope_digest: String,
}

/// Optional database-observed evidence attached to an audit record.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DbEvidence {
    /// Grant approval lifecycle, authenticated by schema v17.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_request: Option<AuditGrantRequest>,
    /// Isolated scoped-grant attempt, authenticated by schema v16.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_use: Option<AuditGrantUse>,
    /// Per-run closure identity, authenticated by schema v15.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_tool: Option<AuditCustomTool>,
    /// Exact read-view proof commitments; authenticated by schema v13 onward.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub view_proofs: Vec<AuditViewProof>,
    /// `captured` when live evidence was available, or a stable
    /// `db_evidence_unavailable:*` marker when the server could not read it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub availability: Option<String>,
    /// Redacted database fingerprint: `V$DATABASE.DB_UNIQUE_NAME`, when visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_unique_name: Option<String>,
    /// Redacted service name for the current session, when visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    /// Redacted instance name for the current session, when visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instance_name: Option<String>,
    /// Oracle session user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub session_user: Option<String>,
    /// Oracle current user.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_user: Option<String>,
    /// Oracle proxy user (`SYS_CONTEXT('USERENV','PROXY_USER')`), when proxy
    /// authentication is in effect and visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_user: Option<String>,
    /// Oracle current schema.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_schema: Option<String>,
    /// Current Oracle session id (`V$SESSION.SID`), when visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Current Oracle session serial number (`V$SESSION.SERIAL#`), when visible.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial_number: Option<String>,
    /// Oracle `CLIENT_IDENTIFIER`, if set by the served session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_identifier: Option<String>,
    /// Oracle module, if set by the served session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    /// Oracle action, if set by the served session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub action: Option<String>,
    /// Database role from `V$DATABASE`, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub database_role: Option<String>,
    /// Database open mode from `V$DATABASE`, when available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_mode: Option<String>,
}

/// Hash commitments to one proven view definition and dependency closure.
/// Source text and raw object names are never stored in this audit field.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditViewProof {
    /// Domain-separated commitment to the exact owner/name/object/edition.
    pub identity_hash: String,
    /// SHA-256 of complete source, absent for dictionary evidence without text.
    pub source_hash: Option<String>,
    /// Commitment to the complete sorted dependency identities and proof bases.
    pub dependency_hash: String,
    /// Honest evidence basis, such as trusted source or Oracle-maintained object.
    pub basis: String,
}

impl DbEvidence {
    /// Build a stable marker for cases where DB evidence was attempted but not
    /// available. The reason must be operator-safe; never put driver messages or
    /// connection material here.
    #[must_use]
    pub fn unavailable(reason: impl Into<String>) -> Self {
        Self {
            availability: Some(format!("db_evidence_unavailable:{}", reason.into())),
            ..Self::default()
        }
    }
}

/// Optional structured cancellation/lifecycle reason attached to an audit
/// record.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCancel {
    /// Stable cancellation kind, e.g. `User`, `Timeout`, or `Shutdown`.
    pub kind: String,
    /// Stable reason within that kind, e.g. `session_delete`.
    pub reason: String,
}

impl AuditCancel {
    /// Build a structured cancel/lifecycle marker.
    #[must_use]
    pub fn new(kind: impl Into<String>, reason: impl Into<String>) -> Self {
        Self {
            kind: kind.into(),
            reason: reason.into(),
        }
    }
}

/// Correlation metadata linking a pre-execution attempt to its terminal record.
///
/// `request_sha256` is an opaque server-generated request identifier, not a
/// hash of the request body (which may contain confirmation tokens or other
/// low-entropy sensitive values). The terminal record names the durable
/// attempt's sequence in `parent_seq`; the attempt itself leaves it absent.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditCorrelation {
    /// Opaque, non-secret correlation identifier (`sha256:<hex>`).
    pub request_sha256: String,
    /// Sequence of the corresponding durable attempt record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parent_seq: Option<u64>,
}

impl AuditCorrelation {
    /// Create correlation metadata for a pre-execution attempt.
    #[must_use]
    pub fn attempt(request_sha256: impl Into<String>) -> Self {
        Self {
            request_sha256: request_sha256.into(),
            parent_seq: None,
        }
    }

    /// Create correlation metadata for a terminal record linked to `parent_seq`.
    #[must_use]
    pub fn terminal(request_sha256: impl Into<String>, parent_seq: u64) -> Self {
        Self {
            request_sha256: request_sha256.into(),
            parent_seq: Some(parent_seq),
        }
    }
}

/// Action recorded for a column in a result-masking audit certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuditResultMaskingAction {
    /// Column passed through unchanged.
    Pass,
    /// Column was masked with the fixed masking marker.
    Mask,
    /// Column was replaced with a deterministic token.
    Tokenize,
    /// Column was replaced with JSON null.
    Null,
}

/// Source of a result-masking decision.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum AuditResultMaskingSource {
    /// A masking rule matched the result column.
    Rule,
    /// `mask_unknown_default=true` masked an otherwise unmatched column.
    MaskUnknownDefault,
    /// No rule matched and the column passed through.
    Pass,
}

/// One column decision covered by a result-masking audit certificate.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditResultMaskingColumnDecision {
    /// Result-set column name.
    pub column: String,
    /// Oracle type observed for the column.
    pub oracle_type: String,
    /// Action applied by the result-masking policy.
    pub action: AuditResultMaskingAction,
    /// Source of the action.
    pub source: AuditResultMaskingSource,
    /// Zero-based rule index for rule-derived decisions.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_index: Option<usize>,
    /// Optional non-secret rule tag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rule_tag: Option<String>,
    /// Optional non-secret salt id used for tokenized columns.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt_id: Option<String>,
}

/// Per-result masking certificate stored in the audit chain. The response copy
/// may also carry the audit record's `entry_hash`; that self-reference is not
/// stored inside this hash-covered payload.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditResultMaskingCertificate {
    /// Certificate schema version.
    pub schema_version: u16,
    /// Profile whose masking policy produced the decisions, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile: Option<String>,
    /// Stable policy identity.
    pub policy_id: String,
    /// Column decisions in select-list order.
    pub decisions: Vec<AuditResultMaskingColumnDecision>,
}

/// Operating level carried by a persisted verdict-certificate core.
///
/// This closed vocabulary is intentionally separate from the guard crate so
/// the audit leaf never depends on the classifier. Its serialized spelling is
/// the public certificate grammar, not caller-provided diagnostic text.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditVerdictOperatingLevel {
    /// Statements provably safe to read.
    ReadOnly,
    /// Governed data mutation.
    ReadWrite,
    /// Schema definition.
    Ddl,
    /// Administrative operation.
    Admin,
}

/// Final classifier verdict carried by a persisted certificate core.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AuditVerdict {
    /// The classifier proved the statement safe at its required level.
    Safe,
    /// The statement requires a guarded level.
    Guarded,
    /// The statement is destructive.
    Destructive,
    /// The classifier refused the statement.
    Forbidden,
}

/// Immutable rule identifier allowed in a persisted verdict certificate.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditVerdictRuleId {
    /// Routine-purity consult.
    R15,
    /// Final classifier verdict.
    R16,
}

/// Redaction-safe construct labels from the immutable verdict-rule registry.
///
/// A certificate cannot carry an identifier, SQL fragment, bind value, or
/// parser rendering because this is a closed enum rather than a free-form
/// string.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AuditVerdictConstruct {
    /// No user-defined routine call was present.
    #[serde(rename = "routine_calls:absent")]
    RoutineCallsAbsent,
    /// Every consulted routine was proven read-only.
    #[serde(rename = "routine_purity:all_proven_read_only")]
    RoutinePurityAllProvenReadOnly,
    /// At least one consulted routine was not proven read-only.
    #[serde(rename = "routine_purity:unproven_present")]
    RoutinePurityUnprovenPresent,
    /// Final safe verdict.
    #[serde(rename = "final_verdict:SAFE")]
    FinalSafe,
    /// Final guarded verdict.
    #[serde(rename = "final_verdict:GUARDED")]
    FinalGuarded,
    /// Final destructive verdict.
    #[serde(rename = "final_verdict:DESTRUCTIVE")]
    FinalDestructive,
    /// Final forbidden verdict.
    #[serde(rename = "final_verdict:FORBIDDEN")]
    FinalForbidden,
}

/// One immutable, redacted classifier-rule application.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerdictDerivationStep {
    construct: AuditVerdictConstruct,
    rule_id: AuditVerdictRuleId,
}

impl AuditVerdictDerivationStep {
    /// Construct a registered rule/construct pair, rejecting invented pairs.
    pub fn new(
        rule_id: AuditVerdictRuleId,
        construct: AuditVerdictConstruct,
    ) -> Result<Self, AuditVerdictCertificateError> {
        let registered = matches!(
            (rule_id, construct),
            (
                AuditVerdictRuleId::R15,
                AuditVerdictConstruct::RoutineCallsAbsent
                    | AuditVerdictConstruct::RoutinePurityAllProvenReadOnly
                    | AuditVerdictConstruct::RoutinePurityUnprovenPresent
            ) | (
                AuditVerdictRuleId::R16,
                AuditVerdictConstruct::FinalSafe
                    | AuditVerdictConstruct::FinalGuarded
                    | AuditVerdictConstruct::FinalDestructive
                    | AuditVerdictConstruct::FinalForbidden
            )
        );
        if !registered {
            return Err(AuditVerdictCertificateError::UnregisteredDerivation);
        }
        Ok(Self { construct, rule_id })
    }
}

/// A redacted verdict-certificate core persisted beside its audit record.
///
/// The core never contains the response-only audit binding. Its
/// domain-separated digest is covered by the signed `AuditRecord`, avoiding a
/// hash cycle while still making later tampering detectable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditVerdictCertificate {
    classifier_version: String,
    derivation: Vec<AuditVerdictDerivationStep>,
    level: Option<AuditVerdictOperatingLevel>,
    observed_scn: Option<String>,
    stmt_digest: String,
    verdict: AuditVerdict,
}

/// A persisted certificate core with the response-side audit binding added.
///
/// The binding is derived only after the signed entry exists. It is never an
/// authorization input: consumers must verify it against that record before
/// treating this object as evidence.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoundAuditVerdictCertificate {
    #[serde(flatten)]
    certificate: AuditVerdictCertificate,
    bound_audit_hash: String,
}

/// Why a verdict certificate cannot become persisted audit evidence.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
pub enum AuditVerdictCertificateError {
    /// The digest is not canonical `sha256:<lowercase-hex>`.
    #[error("verdict certificate statement digest is not canonical sha256")]
    InvalidStatementDigest,
    /// No derivation was supplied.
    #[error("verdict certificate has no registered derivation steps")]
    EmptyDerivation,
    /// A rule id was paired with a construct outside the immutable registry.
    #[error("verdict certificate derivation is not in the immutable registry")]
    UnregisteredDerivation,
    /// A persisted certificate must have a nonempty classifier identity.
    #[error("verdict certificate classifier version is empty")]
    EmptyClassifierVersion,
    /// The optional SCN must be unsigned decimal text.
    #[error("verdict certificate observed SCN is not unsigned decimal text")]
    InvalidObservedScn,
    /// A forbidden result has no operating level; every other result does.
    #[error("verdict certificate level and verdict disagree")]
    InconsistentLevel,
    /// The audit record describes different exact statement bytes.
    #[error("verdict certificate statement digest does not match audit record")]
    AuditSqlDigestMismatch,
    /// The signed audit record does not cover this certificate core.
    #[error("audit record does not cover this verdict certificate core")]
    AuditCoreHashMismatch,
    /// The record cannot supply a canonical hash for response binding.
    #[error("audit record entry hash is not canonical sha256")]
    InvalidAuditEntryHash,
}

impl AuditVerdictCertificate {
    /// Build a redacted certificate core that can be persisted with an audit
    /// record. The closed derivation vocabulary prevents secret material from
    /// entering the eventual HTTP projection by construction.
    pub fn new(
        classifier_version: String,
        derivation: Vec<AuditVerdictDerivationStep>,
        level: Option<AuditVerdictOperatingLevel>,
        observed_scn: Option<String>,
        stmt_digest: String,
        verdict: AuditVerdict,
    ) -> Result<Self, AuditVerdictCertificateError> {
        if classifier_version.trim().is_empty() {
            return Err(AuditVerdictCertificateError::EmptyClassifierVersion);
        }
        if derivation.is_empty() {
            return Err(AuditVerdictCertificateError::EmptyDerivation);
        }
        if !is_canonical_sha256(&stmt_digest) {
            return Err(AuditVerdictCertificateError::InvalidStatementDigest);
        }
        if observed_scn
            .as_deref()
            .is_some_and(|scn| scn.is_empty() || !scn.bytes().all(|byte| byte.is_ascii_digit()))
        {
            return Err(AuditVerdictCertificateError::InvalidObservedScn);
        }
        if (verdict == AuditVerdict::Forbidden) != level.is_none() {
            return Err(AuditVerdictCertificateError::InconsistentLevel);
        }
        Ok(Self {
            classifier_version,
            derivation,
            level,
            observed_scn,
            stmt_digest,
            verdict,
        })
    }

    /// Domain-separated digest of the exact persisted certificate core.
    #[must_use]
    pub fn core_hash(&self) -> String {
        const DOMAIN: &str = "oraclemcp:verdict-certificate-core:v1\n";
        let canonical = serde_json::to_vec(self)
            .expect("verdict certificate core contains only infallibly serializable fields");
        let mut payload = Vec::with_capacity(DOMAIN.len() + canonical.len());
        payload.extend_from_slice(DOMAIN.as_bytes());
        payload.extend_from_slice(&canonical);
        sha256_hex(&payload)
    }

    /// Bind this core to an already-created signed record only when the record
    /// covers the same core hash and exact statement digest.
    pub fn bind_to_record(
        self,
        record: &AuditRecord,
    ) -> Result<BoundAuditVerdictCertificate, AuditVerdictCertificateError> {
        if self.stmt_digest != record.sql_sha256 {
            return Err(AuditVerdictCertificateError::AuditSqlDigestMismatch);
        }
        let core_hash = self.core_hash();
        if record.verdict_certificate_core_hash.as_deref() != Some(core_hash.as_str()) {
            return Err(AuditVerdictCertificateError::AuditCoreHashMismatch);
        }
        if !is_canonical_sha256(&record.entry_hash) {
            return Err(AuditVerdictCertificateError::InvalidAuditEntryHash);
        }
        Ok(BoundAuditVerdictCertificate {
            certificate: self,
            bound_audit_hash: record.entry_hash.clone(),
        })
    }
}

impl BoundAuditVerdictCertificate {
    /// Verify this response-side witness against the signed audit record before
    /// it crosses a host boundary.
    #[must_use]
    pub fn matches_record(&self, record: &AuditRecord) -> bool {
        self.bound_audit_hash == record.entry_hash
            && self.certificate.stmt_digest == record.sql_sha256
            && record.verdict_certificate_core_hash.as_deref()
                == Some(self.certificate.core_hash().as_str())
    }
}

/// One audit entry. `seq` + `prev_hash` + `entry_hash` form the tamper-evident
/// chain; `entry_hash` covers the seq and all content fields — including the
/// schema-versioned `sql_preview` field — so any edit or reorder breaks
/// verification.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditRecord {
    /// On-disk record schema version. Missing means v1 for pre-FN2 records.
    #[serde(default = "legacy_schema_version")]
    pub schema_version: u16,
    /// Monotonic sequence number — the authoritative order key.
    pub seq: u64,
    /// RFC-3339 wall timestamp (display/forensics only; NOT the order key).
    pub timestamp: String,
    /// Legacy string projection of the subject, retained for v1 compatibility.
    #[serde(default)]
    pub agent_identity: String,
    /// Structured server-derived subject identity.
    #[serde(default)]
    pub subject: AuditSubject,
    /// Optional database-observed evidence for correlating this record with
    /// Oracle session state. None for legacy/offline records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub db_evidence: Option<DbEvidence>,
    /// Optional structured cancellation/lifecycle reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cancel: Option<AuditCancel>,
    /// Optional attempt/terminal correlation metadata. Present on operator API
    /// records from schema v7 onward; absent on historical records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correlation: Option<AuditCorrelation>,
    /// Optional result-masking certificate for proof-carrying egress records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result_masking: Option<AuditResultMaskingCertificate>,
    /// System change number for the committed snapshot observed by an audited
    /// read. Absent for non-read records and historical records that predate
    /// forensic replay support.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_scn: Option<u64>,
    /// Domain-separated hash of the redacted verdict-certificate core. Present
    /// only when the audit append received a certificate; it is covered by the
    /// schema-v10 chain hash and HMAC, never by an untrusted response field.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verdict_certificate_core_hash: Option<String>,
    /// Exact statement approved by the caller, independent of audit markers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub statement_digest: Option<String>,
    /// Decisive approval facts, authenticated by the v14 chain and HMAC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub decisive_digest: Option<String>,
    /// Checkpoint at which these facts were revalidated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revalidated_at: Option<AuditRevalidationStage>,
    /// The tool invoked.
    pub tool: String,
    /// `sha256:<hex>` of the exact SQL bytes (never the bind values).
    pub sql_sha256: String,
    /// `sha256:<hex>` of the **normalized** SQL (whitespace-collapsed,
    /// lowercased) — a hash-only fingerprint (K5) that lets repeated attempts
    /// with trivial whitespace/case variance correlate/dedupe. Empty for legacy
    /// v1–v3 records that predate the field; covered by the v4 chain hash.
    #[serde(default)]
    pub sql_normalized_sha256: String,
    /// Historical SQL-preview field. New v6+ records always contain a fixed
    /// redaction marker; v1-v5 records may contain a truncated raw preview.
    pub sql_preview: String,
    /// The classifier danger tier (as a string, to avoid a guard dep).
    pub danger_level: String,
    /// The guard decision.
    pub decision: AuditDecision,
    /// Rows affected (post-execution), if known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rows_affected: Option<u64>,
    /// The outcome.
    pub outcome: AuditOutcome,
    /// Redaction-safe cause for a failed operation, covered by the v12 hash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure: Option<AuditFailureCause>,
    /// Hash of the previous entry (`"genesis"` for the first).
    pub prev_hash: String,
    /// Hash of this entry (covers seq + content + prev_hash).
    pub entry_hash: String,
    /// Identifier of the key that produced `signature` (rotation: an operator
    /// can roll the key while old records keep verifying under their own
    /// `key_id`). `None` only for legacy unsigned records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// `hmac-sha256:<hex>` keyed MAC over `entry_hash`. A bare SHA-256 chain is
    /// forgeable by recompute-from-genesis; this MAC binds the record to a key
    /// no forger holds. `None` only for legacy unsigned records.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<String>,
}

impl std::fmt::Debug for AuditRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditRecord")
            .field("schema_version", &self.schema_version)
            .field("seq", &self.seq)
            .field("timestamp", &self.timestamp)
            .field("agent_identity", &self.agent_identity)
            .field("subject", &self.subject)
            .field("db_evidence", &self.db_evidence)
            .field("cancel", &self.cancel)
            .field("correlation", &self.correlation)
            .field("result_masking", &self.result_masking)
            .field("observed_scn", &self.observed_scn)
            .field(
                "verdict_certificate_core_hash",
                &self.verdict_certificate_core_hash,
            )
            .field("tool", &self.tool)
            .field("statement_digest", &self.statement_digest)
            .field("decisive_digest", &self.decisive_digest)
            .field("revalidated_at", &self.revalidated_at)
            .field("sql_sha256", &self.sql_sha256)
            .field("sql_normalized_sha256", &self.sql_normalized_sha256)
            .field("sql_preview", &"***redacted***")
            .field("danger_level", &self.danger_level)
            .field("decision", &self.decision)
            .field("rows_affected", &self.rows_affected)
            .field("outcome", &self.outcome)
            .field("failure", &self.failure)
            .field("prev_hash", &self.prev_hash)
            .field("entry_hash", &self.entry_hash)
            .field("key_id", &self.key_id)
            .field("signature", &self.signature)
            .finish()
    }
}

/// A keyed signing identity for the audit chain: an opaque `key_id` (stored in
/// each record for rotation) plus the secret HMAC key bytes (never serialized).
#[derive(Clone)]
pub struct SigningKey {
    key_id: String,
    key: HmacSha256Key,
}

impl SigningKey {
    /// Validate raw secret bytes and build a signing key.
    ///
    /// # Errors
    ///
    /// Returns [`SigningKeyError`] when the identifier is unsafe/empty or the
    /// secret is shorter than the minimum accepted HMAC-SHA256 key size.
    pub fn new(
        key_id: impl Into<String>,
        key: impl Into<Vec<u8>>,
    ) -> Result<Self, SigningKeyError> {
        let key_id = key_id.into();
        if key_id.is_empty()
            || key_id.len() > 128
            || !key_id
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
        {
            return Err(SigningKeyError::InvalidKeyId);
        }
        Ok(SigningKey {
            key_id,
            key: HmacSha256Key::new(key).map_err(SigningKeyError::InvalidMaterial)?,
        })
    }

    /// The key identifier recorded alongside each signature.
    #[must_use]
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The `hmac-sha256:<hex>` signature over an `entry_hash`.
    #[must_use]
    pub fn sign(&self, entry_hash: &str) -> String {
        self.key.authenticate_hex(entry_hash.as_bytes())
    }

    /// Constant-time check of a stored `hmac-sha256:<hex>` signature over
    /// `message`. The exact inverse of [`Self::sign`], exposed so offline
    /// evidence verifiers (verdict certificates, test attestations) can check
    /// a keyed MAC using caller-supplied trusted secret material.
    #[must_use]
    pub fn verify(&self, message: &str, signature: &str) -> bool {
        self.key.verify_hex(message.as_bytes(), signature)
    }

    /// Compare secret material without exposing it. Used only to reject an
    /// ambiguous keyring that assigns the same key to multiple identifiers.
    #[must_use]
    pub(crate) fn same_material(&self, other: &Self) -> bool {
        const DOMAIN: &[u8] = b"oraclemcp:audit-key-identity:v1";
        crate::ct_eq(
            &self.key.authenticate(DOMAIN),
            &other.key.authenticate(DOMAIN),
        )
    }
}

/// Invalid signing-key identity or material. Secret bytes are never retained.
#[derive(Clone, Copy, Debug, Error, PartialEq, Eq)]
#[non_exhaustive]
pub enum SigningKeyError {
    /// The identifier is empty, too long, or outside the safe ASCII
    /// letters/digits/`.`/`_`/`-` alphabet.
    #[error("audit signing key id is empty or unsafe")]
    InvalidKeyId,
    /// The HMAC key material does not meet the security floor.
    #[error(transparent)]
    InvalidMaterial(HmacSha256KeyError),
}

impl std::fmt::Debug for SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SigningKey")
            .field("key_id", &self.key_id)
            .field("key", &"***redacted***")
            .finish()
    }
}

/// The fields of an audit entry before the chain hashes are attached.
#[derive(Clone)]
pub struct AuditEntryDraft {
    /// Server-derived subject identity.
    pub subject: AuditSubject,
    /// Optional database-observed evidence.
    pub db_evidence: Option<DbEvidence>,
    /// Optional structured cancellation/lifecycle reason.
    pub cancel: Option<AuditCancel>,
    /// Optional result-masking certificate.
    pub result_masking: Option<AuditResultMaskingCertificate>,
    /// Tool name.
    pub tool: String,
    /// The exact SQL, retained only long enough to compute audit hashes.
    pub sql: String,
    /// Danger tier string.
    pub danger_level: String,
    /// The decision.
    pub decision: AuditDecision,
    /// Rows affected, if known.
    pub rows_affected: Option<u64>,
    /// The outcome.
    pub outcome: AuditOutcome,
}

impl std::fmt::Debug for AuditEntryDraft {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuditEntryDraft")
            .field("subject", &self.subject)
            .field("db_evidence", &self.db_evidence)
            .field("cancel", &self.cancel)
            .field("result_masking", &self.result_masking)
            .field("tool", &self.tool)
            .field("sql_sha256", &sha256_hex(self.sql.as_bytes()))
            .field("sql_normalized_sha256", &normalized_sql_sha256(&self.sql))
            .field("sql", &"***redacted***")
            .field("danger_level", &self.danger_level)
            .field("decision", &self.decision)
            .field("rows_affected", &self.rows_affected)
            .field("outcome", &self.outcome)
            .finish()
    }
}

/// Max preview characters retained by historical v1-v5 records.
#[cfg(test)]
const PREVIEW_LEN: usize = 120;

impl AuditRecord {
    /// Build a chained, **signed** record from a draft, the assigned `seq`, the
    /// previous entry hash, and an RFC-3339 timestamp. The record's `entry_hash`
    /// is signed with `key`, and the `key_id` is recorded for rotation.
    #[must_use]
    pub fn chained_signed(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
        key: &SigningKey,
    ) -> Self {
        Self::chained_signed_correlated(draft, seq, prev_hash, timestamp, key, None)
    }

    /// Build a signed current-schema record with optional attempt/terminal
    /// correlation.
    #[must_use]
    pub fn chained_signed_correlated(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
        key: &SigningKey,
        correlation: Option<AuditCorrelation>,
    ) -> Self {
        Self::chained_signed_correlated_with_observed_scn(
            draft,
            seq,
            prev_hash,
            timestamp,
            key,
            correlation,
            None,
        )
    }

    /// Build a signed current-schema record with optional correlation and an
    /// observed read snapshot SCN. The SCN is hash-covered and signed, so a
    /// replay target cannot be changed without breaking chain verification.
    #[must_use]
    pub fn chained_signed_correlated_with_observed_scn(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
        key: &SigningKey,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
    ) -> Self {
        Self::chained_signed_correlated_with_observed_scn_and_certificate_core_hash(
            draft,
            seq,
            prev_hash,
            timestamp,
            key,
            correlation,
            observed_scn,
            None,
        )
    }

    /// Build a signed current-schema record with optional correlation, an
    /// observed read snapshot SCN, and a redacted certificate-core hash. The
    /// hash is an opaque correlation value; the certificate itself never enters
    /// the audit record or its debug projection.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn chained_signed_correlated_with_observed_scn_and_certificate_core_hash(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
        key: &SigningKey,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
        verdict_certificate_core_hash: Option<String>,
    ) -> Self {
        Self::chained_signed_correlated_with_observed_scn_and_certificate_core_hash_and_failure(
            draft,
            seq,
            prev_hash,
            timestamp,
            key,
            correlation,
            observed_scn,
            verdict_certificate_core_hash,
            None,
        )
    }

    /// Build and sign a current-schema record with a redaction-safe failure
    /// cause included in its canonical hash.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn chained_signed_correlated_with_observed_scn_and_certificate_core_hash_and_failure(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
        key: &SigningKey,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
        verdict_certificate_core_hash: Option<String>,
        failure: Option<AuditFailureCause>,
    ) -> Self {
        let mut record = Self::chained_unsigned_correlated_with_observed_scn_and_certificate_core_hash_and_failure(
            draft,
            seq,
            prev_hash,
            timestamp,
            correlation,
            observed_scn,
            verdict_certificate_core_hash,
            failure,
        );
        record.signature = Some(key.sign(&record.entry_hash));
        record.key_id = Some(key.key_id().to_owned());
        record
    }

    /// Build a chained record from a draft, the assigned `seq`, the previous
    /// entry hash, and an RFC-3339 timestamp, leaving the keyed MAC unset.
    #[must_use]
    pub fn chained_unsigned(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
    ) -> Self {
        Self::chained_unsigned_correlated(draft, seq, prev_hash, timestamp, None)
    }

    /// Build an unsigned current-schema record with optional attempt/terminal
    /// correlation.
    #[must_use]
    pub fn chained_unsigned_correlated(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
        correlation: Option<AuditCorrelation>,
    ) -> Self {
        Self::chained_unsigned_correlated_with_observed_scn(
            draft,
            seq,
            prev_hash,
            timestamp,
            correlation,
            None,
        )
    }

    /// Build an unsigned current-schema record with optional correlation and
    /// an observed read snapshot SCN.
    #[must_use]
    pub fn chained_unsigned_correlated_with_observed_scn(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
    ) -> Self {
        Self::chained_unsigned_correlated_with_observed_scn_and_certificate_core_hash(
            draft,
            seq,
            prev_hash,
            timestamp,
            correlation,
            observed_scn,
            None,
        )
    }

    /// Build an unsigned current-schema record with optional correlation, an
    /// observed read snapshot SCN, and a redacted certificate-core hash.
    #[must_use]
    pub fn chained_unsigned_correlated_with_observed_scn_and_certificate_core_hash(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
        verdict_certificate_core_hash: Option<String>,
    ) -> Self {
        Self::chained_unsigned_correlated_with_observed_scn_and_certificate_core_hash_and_failure(
            draft,
            seq,
            prev_hash,
            timestamp,
            correlation,
            observed_scn,
            verdict_certificate_core_hash,
            None,
        )
    }

    /// Build an unsigned current-schema record with an optional redaction-safe
    /// failure cause covered by the entry hash.
    #[must_use]
    #[allow(clippy::too_many_arguments)]
    pub fn chained_unsigned_correlated_with_observed_scn_and_certificate_core_hash_and_failure(
        draft: &AuditEntryDraft,
        seq: u64,
        prev_hash: &str,
        timestamp: String,
        correlation: Option<AuditCorrelation>,
        observed_scn: Option<u64>,
        verdict_certificate_core_hash: Option<String>,
        failure: Option<AuditFailureCause>,
    ) -> Self {
        let sql_sha256 = sha256_hex(draft.sql.as_bytes());
        let sql_normalized_sha256 = normalized_sql_sha256(&draft.sql);
        let sql_preview = REDACTED_SQL_PREVIEW.to_owned();
        let agent_identity = draft.subject.legacy_agent_identity();
        let content_hash = compute_entry_hash_v12(
            seq,
            &timestamp,
            &agent_identity,
            &draft.subject,
            draft.db_evidence.as_ref(),
            draft.cancel.as_ref(),
            correlation.as_ref(),
            draft.result_masking.as_ref(),
            observed_scn,
            verdict_certificate_core_hash.as_deref(),
            &draft.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            &sql_preview,
            &draft.danger_level,
            draft.decision,
            draft.rows_affected,
            draft.outcome,
            prev_hash,
            failure.as_ref(),
        );
        let content_hash = bind_view_proofs_v13(&content_hash, draft.db_evidence.as_ref());
        let entry_hash = impact::bind_impact_v14(&content_hash, None, None, None);
        let entry_hash = bind_custom_tool_v15(&entry_hash, draft.db_evidence.as_ref());
        let entry_hash = bind_grant_use_v16(&entry_hash, draft.db_evidence.as_ref());
        let entry_hash = bind_grant_request_v17(&entry_hash, draft.db_evidence.as_ref());
        AuditRecord {
            schema_version: AUDIT_SCHEMA_VERSION,
            seq,
            timestamp,
            agent_identity,
            subject: draft.subject.clone(),
            db_evidence: draft.db_evidence.clone(),
            cancel: draft.cancel.clone(),
            correlation,
            result_masking: draft.result_masking.clone(),
            observed_scn,
            verdict_certificate_core_hash,
            statement_digest: None,
            decisive_digest: None,
            revalidated_at: None,
            tool: draft.tool.clone(),
            sql_sha256,
            sql_normalized_sha256,
            sql_preview,
            danger_level: draft.danger_level.clone(),
            decision: draft.decision,
            rows_affected: draft.rows_affected,
            outcome: draft.outcome,
            failure,
            prev_hash: prev_hash.to_owned(),
            entry_hash,
            key_id: None,
            signature: None,
        }
    }

    /// Recompute this record's hash and check it matches `entry_hash` (used by
    /// chain verification). This is the **unkeyed** check: it proves the record
    /// has not been edited in place but NOT that it was not forged by a
    /// recompute-from-genesis. Pair it with [`Self::signature_is_valid`].
    #[must_use]
    pub fn hash_is_valid(&self) -> bool {
        if self.schema_version < AUDIT_SCHEMA_V17
            && self
                .db_evidence
                .as_ref()
                .is_some_and(|db| db.grant_request.is_some())
        {
            return false;
        }
        if self.schema_version < AUDIT_SCHEMA_V16
            && self
                .db_evidence
                .as_ref()
                .is_some_and(|db| db.grant_use.is_some())
        {
            return false;
        }
        if self.schema_version < AUDIT_SCHEMA_V15
            && self
                .db_evidence
                .as_ref()
                .is_some_and(|db| db.custom_tool.is_some())
        {
            return false;
        }
        if self.schema_version < AUDIT_SCHEMA_V14
            && (self.statement_digest.is_some()
                || self.decisive_digest.is_some()
                || self.revalidated_at.is_some())
        {
            return false;
        }
        if self.schema_version < AUDIT_SCHEMA_V13
            && self
                .db_evidence
                .as_ref()
                .is_some_and(|evidence| !evidence.view_proofs.is_empty())
        {
            return false;
        }
        let recomputed = if self.schema_version <= 1 {
            compute_entry_hash_v1(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.tool,
                &self.sql_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if self.schema_version == 2 {
            compute_entry_hash_v2(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if self.schema_version == 3 {
            compute_entry_hash_v3(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if self.schema_version == 4 {
            compute_entry_hash_v4(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_normalized_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if self.schema_version == AUDIT_SCHEMA_V5 {
            compute_entry_hash_v5(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_normalized_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if self.schema_version == AUDIT_SCHEMA_V6 {
            compute_entry_hash_v6(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_normalized_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if self.schema_version == AUDIT_SCHEMA_V7 {
            compute_entry_hash_v7(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                self.correlation.as_ref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_normalized_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if self.schema_version == AUDIT_SCHEMA_V8 {
            compute_entry_hash_v8(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                self.correlation.as_ref(),
                self.result_masking.as_ref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_normalized_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if self.schema_version == AUDIT_SCHEMA_V9 {
            compute_entry_hash_v9(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                self.correlation.as_ref(),
                self.result_masking.as_ref(),
                self.observed_scn,
                &self.tool,
                &self.sql_sha256,
                &self.sql_normalized_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if self.schema_version == AUDIT_SCHEMA_V10 {
            compute_entry_hash_v10(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                self.correlation.as_ref(),
                self.result_masking.as_ref(),
                self.observed_scn,
                self.verdict_certificate_core_hash.as_deref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_normalized_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else if matches!(
            self.schema_version,
            AUDIT_SCHEMA_V12
                | AUDIT_SCHEMA_V13
                | AUDIT_SCHEMA_V14
                | AUDIT_SCHEMA_V15
                | AUDIT_SCHEMA_V16
                | AUDIT_SCHEMA_V17
        ) {
            let content_hash = compute_entry_hash_v12(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                self.correlation.as_ref(),
                self.result_masking.as_ref(),
                self.observed_scn,
                self.verdict_certificate_core_hash.as_deref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_normalized_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
                self.failure.as_ref(),
            );
            if self.schema_version >= AUDIT_SCHEMA_V13 {
                let content_hash = bind_view_proofs_v13(&content_hash, self.db_evidence.as_ref());
                if self.schema_version >= AUDIT_SCHEMA_V14 {
                    let hash = impact::bind_impact_v14(
                        &content_hash,
                        self.statement_digest.as_deref(),
                        self.decisive_digest.as_deref(),
                        self.revalidated_at,
                    );
                    if self.schema_version >= AUDIT_SCHEMA_V15 {
                        let hash = bind_custom_tool_v15(&hash, self.db_evidence.as_ref());
                        if self.schema_version >= AUDIT_SCHEMA_V16 {
                            let hash = bind_grant_use_v16(&hash, self.db_evidence.as_ref());
                            if self.schema_version >= AUDIT_SCHEMA_V17 {
                                bind_grant_request_v17(&hash, self.db_evidence.as_ref())
                            } else {
                                hash
                            }
                        } else {
                            hash
                        }
                    } else {
                        hash
                    }
                } else {
                    content_hash
                }
            } else {
                content_hash
            }
        } else if self.schema_version == AUDIT_SCHEMA_V11 {
            compute_entry_hash_v11(
                self.seq,
                &self.timestamp,
                &self.agent_identity,
                &self.subject,
                self.db_evidence.as_ref(),
                self.cancel.as_ref(),
                self.correlation.as_ref(),
                self.result_masking.as_ref(),
                self.observed_scn,
                self.verdict_certificate_core_hash.as_deref(),
                &self.tool,
                &self.sql_sha256,
                &self.sql_normalized_sha256,
                &self.sql_preview,
                &self.danger_level,
                self.decision,
                self.rows_affected,
                self.outcome,
                &self.prev_hash,
            )
        } else {
            return false;
        };
        recomputed == self.entry_hash
    }

    /// Check this record's keyed MAC against `key`. A forger who recomputes the
    /// chain from genesis without the key cannot reproduce a valid signature,
    /// so this fails for any unsigned or wrong-key record.
    #[must_use]
    pub fn signature_is_valid(&self, key: &SigningKey) -> bool {
        let Some(signature) = self.signature.as_deref() else {
            return false;
        };
        key.verify(&self.entry_hash, signature)
    }
}

/// Deterministically hash a v1 entry's seq + content + prev_hash. The seq leads,
/// so ordering is bound into the hash independently of the wall timestamp.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_entry_hash_v1(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    tool: &str,
    sql_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(seq.to_be_bytes());
    for field in [
        timestamp,
        agent_identity,
        tool,
        sql_sha256,
        sql_preview,
        danger_level,
    ] {
        hasher.update((field.len() as u64).to_be_bytes());
        hasher.update(field.as_bytes());
    }
    hasher.update(format!("{decision:?}").as_bytes());
    hasher.update(rows_affected.unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(format!("{outcome:?}").as_bytes());
    hasher.update(prev_hash.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for b in digest {
        push_hex_byte(&mut out, b);
    }
    out
}

fn hash_str(hasher: &mut Sha256, field: &str) {
    hasher.update((field.len() as u64).to_be_bytes());
    hasher.update(field.as_bytes());
}

fn hash_opt_str(hasher: &mut Sha256, field: Option<&str>) {
    match field {
        Some(value) => {
            hasher.update([1]);
            hash_str(hasher, value);
        }
        None => hasher.update([0]),
    }
}

fn hash_subject(hasher: &mut Sha256, subject: &AuditSubject) {
    hash_str(hasher, &subject.kind);
    hash_str(hasher, &subject.stable_id);
    hash_opt_str(hasher, subject.authn_method.as_deref());
    hash_opt_str(hasher, subject.client_id.as_deref());
    hash_opt_str(hasher, subject.thumbprint.as_deref());
}

fn hash_db_evidence_v2(hasher: &mut Sha256, evidence: Option<&DbEvidence>) {
    let Some(evidence) = evidence else {
        hasher.update([0]);
        return;
    };
    hasher.update([1]);
    hash_opt_str(hasher, evidence.session_user.as_deref());
    hash_opt_str(hasher, evidence.current_user.as_deref());
    hash_opt_str(hasher, evidence.current_schema.as_deref());
    hash_opt_str(hasher, evidence.client_identifier.as_deref());
    hash_opt_str(hasher, evidence.module.as_deref());
    hash_opt_str(hasher, evidence.action.as_deref());
    hash_opt_str(hasher, evidence.database_role.as_deref());
    hash_opt_str(hasher, evidence.open_mode.as_deref());
}

fn hash_db_evidence_v3(hasher: &mut Sha256, evidence: Option<&DbEvidence>) {
    let Some(evidence) = evidence else {
        hasher.update([0]);
        return;
    };
    hasher.update([1]);
    hash_opt_str(hasher, evidence.availability.as_deref());
    hash_opt_str(hasher, evidence.db_unique_name.as_deref());
    hash_opt_str(hasher, evidence.service_name.as_deref());
    hash_opt_str(hasher, evidence.instance_name.as_deref());
    hash_opt_str(hasher, evidence.session_user.as_deref());
    hash_opt_str(hasher, evidence.current_user.as_deref());
    hash_opt_str(hasher, evidence.proxy_user.as_deref());
    hash_opt_str(hasher, evidence.current_schema.as_deref());
    hash_opt_str(hasher, evidence.sid.as_deref());
    hash_opt_str(hasher, evidence.serial_number.as_deref());
    hash_opt_str(hasher, evidence.client_identifier.as_deref());
    hash_opt_str(hasher, evidence.module.as_deref());
    hash_opt_str(hasher, evidence.action.as_deref());
    hash_opt_str(hasher, evidence.database_role.as_deref());
    hash_opt_str(hasher, evidence.open_mode.as_deref());
}

fn hash_cancel(hasher: &mut Sha256, cancel: Option<&AuditCancel>) {
    let Some(cancel) = cancel else {
        hasher.update([0]);
        return;
    };
    hasher.update([1]);
    hash_str(hasher, &cancel.kind);
    hash_str(hasher, &cancel.reason);
}

/// Deterministically hash a v2 entry's seq + content + prev_hash, including the
/// structured subject, database-evidence, and cancellation/lifecycle fields.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v2(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    tool: &str,
    sql_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(2_u16.to_be_bytes());
    hasher.update(seq.to_be_bytes());
    for field in [
        timestamp,
        agent_identity,
        tool,
        sql_sha256,
        sql_preview,
        danger_level,
    ] {
        hash_str(&mut hasher, field);
    }
    hash_subject(&mut hasher, subject);
    hash_db_evidence_v2(&mut hasher, db_evidence);
    hash_cancel(&mut hasher, cancel);
    hasher.update(format!("{decision:?}").as_bytes());
    hasher.update(rows_affected.unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(format!("{outcome:?}").as_bytes());
    hasher.update(prev_hash.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for b in digest {
        push_hex_byte(&mut out, b);
    }
    out
}

/// Deterministically hash a v3 entry's seq + content + prev_hash. Schema 3
/// extends v2 DB evidence; verification keeps v2 hashing intact for existing
/// logs.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v3(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    tool: &str,
    sql_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(3_u16.to_be_bytes());
    hasher.update(seq.to_be_bytes());
    for field in [
        timestamp,
        agent_identity,
        tool,
        sql_sha256,
        sql_preview,
        danger_level,
    ] {
        hash_str(&mut hasher, field);
    }
    hash_subject(&mut hasher, subject);
    hash_db_evidence_v3(&mut hasher, db_evidence);
    hash_cancel(&mut hasher, cancel);
    hasher.update(format!("{decision:?}").as_bytes());
    hasher.update(rows_affected.unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(format!("{outcome:?}").as_bytes());
    hasher.update(prev_hash.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for b in digest {
        push_hex_byte(&mut out, b);
    }
    out
}

/// Deterministically hash a v4 entry's seq + content + prev_hash. Schema 4
/// extends v3 with the hash-only normalized-SQL fingerprint (K5); verification
/// keeps v1–v3 hashing intact so existing logs still verify unchanged.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v4(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    let mut hasher = Sha256::new();
    hasher.update(4_u16.to_be_bytes());
    hasher.update(seq.to_be_bytes());
    for field in [
        timestamp,
        agent_identity,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
    ] {
        hash_str(&mut hasher, field);
    }
    hash_subject(&mut hasher, subject);
    hash_db_evidence_v3(&mut hasher, db_evidence);
    hash_cancel(&mut hasher, cancel);
    hasher.update(format!("{decision:?}").as_bytes());
    hasher.update(rows_affected.unwrap_or(u64::MAX).to_be_bytes());
    hasher.update(format!("{outcome:?}").as_bytes());
    hasher.update(prev_hash.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(7 + digest.len() * 2);
    out.push_str("sha256:");
    for b in digest {
        push_hex_byte(&mut out, b);
    }
    out
}

fn canonical_push_str(out: &mut Vec<u8>, field: &str) {
    let len = u64::try_from(field.len()).expect("audit string length fits u64");
    out.extend_from_slice(&len.to_be_bytes());
    out.extend_from_slice(field.as_bytes());
}

fn canonical_push_opt_str(out: &mut Vec<u8>, field: Option<&str>) {
    match field {
        Some(value) => {
            out.push(1);
            canonical_push_str(out, value);
        }
        None => out.push(0),
    }
}

fn canonical_push_subject(out: &mut Vec<u8>, subject: &AuditSubject) {
    canonical_push_str(out, &subject.kind);
    canonical_push_str(out, &subject.stable_id);
    canonical_push_opt_str(out, subject.authn_method.as_deref());
    canonical_push_opt_str(out, subject.client_id.as_deref());
    canonical_push_opt_str(out, subject.thumbprint.as_deref());
}

fn canonical_push_db_evidence(out: &mut Vec<u8>, evidence: Option<&DbEvidence>) {
    let Some(evidence) = evidence else {
        out.push(0);
        return;
    };
    out.push(1);
    for field in [
        evidence.availability.as_deref(),
        evidence.db_unique_name.as_deref(),
        evidence.service_name.as_deref(),
        evidence.instance_name.as_deref(),
        evidence.session_user.as_deref(),
        evidence.current_user.as_deref(),
        evidence.proxy_user.as_deref(),
        evidence.current_schema.as_deref(),
        evidence.sid.as_deref(),
        evidence.serial_number.as_deref(),
        evidence.client_identifier.as_deref(),
        evidence.module.as_deref(),
        evidence.action.as_deref(),
        evidence.database_role.as_deref(),
        evidence.open_mode.as_deref(),
    ] {
        canonical_push_opt_str(out, field);
    }
}

fn canonical_push_cancel(out: &mut Vec<u8>, cancel: Option<&AuditCancel>) {
    let Some(cancel) = cancel else {
        out.push(0);
        return;
    };
    out.push(1);
    canonical_push_str(out, &cancel.kind);
    canonical_push_str(out, &cancel.reason);
}

fn canonical_push_correlation(out: &mut Vec<u8>, correlation: Option<&AuditCorrelation>) {
    let Some(correlation) = correlation else {
        out.push(0);
        return;
    };
    out.push(1);
    canonical_push_str(out, &correlation.request_sha256);
    match correlation.parent_seq {
        Some(parent_seq) => {
            out.push(1);
            out.extend_from_slice(&parent_seq.to_be_bytes());
        }
        None => out.push(0),
    }
}

fn canonical_push_result_masking(
    out: &mut Vec<u8>,
    certificate: Option<&AuditResultMaskingCertificate>,
) {
    let Some(certificate) = certificate else {
        out.push(0);
        return;
    };
    out.push(1);
    out.extend_from_slice(&certificate.schema_version.to_be_bytes());
    match certificate.profile.as_deref() {
        Some(profile) => {
            out.push(1);
            canonical_push_str(out, profile);
        }
        None => out.push(0),
    }
    canonical_push_str(out, &certificate.policy_id);
    out.extend_from_slice(&(certificate.decisions.len() as u64).to_be_bytes());
    for decision in &certificate.decisions {
        canonical_push_str(out, &decision.column);
        canonical_push_str(out, &decision.oracle_type);
        out.push(canonical_result_masking_action_tag(decision.action));
        out.push(canonical_result_masking_source_tag(decision.source));
        match decision.rule_index {
            Some(rule_index) => {
                out.push(1);
                out.extend_from_slice(&(rule_index as u64).to_be_bytes());
            }
            None => out.push(0),
        }
        match decision.rule_tag.as_deref() {
            Some(rule_tag) => {
                out.push(1);
                canonical_push_str(out, rule_tag);
            }
            None => out.push(0),
        }
        match decision.salt_id.as_deref() {
            Some(salt_id) => {
                out.push(1);
                canonical_push_str(out, salt_id);
            }
            None => out.push(0),
        }
    }
}

fn canonical_push_rows_affected(out: &mut Vec<u8>, rows_affected: Option<u64>) {
    match rows_affected {
        Some(rows) => {
            out.push(1);
            out.extend_from_slice(&rows.to_be_bytes());
        }
        None => out.push(0),
    }
}

fn canonical_push_observed_scn(out: &mut Vec<u8>, observed_scn: Option<u64>) {
    match observed_scn {
        Some(scn) => {
            out.push(1);
            out.extend_from_slice(&scn.to_be_bytes());
        }
        None => out.push(0),
    }
}

fn canonical_push_verdict_certificate_core_hash(out: &mut Vec<u8>, core_hash: Option<&str>) {
    match core_hash {
        Some(hash) => {
            out.push(1);
            canonical_push_str(out, hash);
        }
        None => out.push(0),
    }
}

const fn canonical_result_masking_action_tag(action: AuditResultMaskingAction) -> u8 {
    match action {
        AuditResultMaskingAction::Pass => 0,
        AuditResultMaskingAction::Mask => 1,
        AuditResultMaskingAction::Tokenize => 2,
        AuditResultMaskingAction::Null => 3,
    }
}

const fn canonical_result_masking_source_tag(source: AuditResultMaskingSource) -> u8 {
    match source {
        AuditResultMaskingSource::Rule => 0,
        AuditResultMaskingSource::MaskUnknownDefault => 1,
        AuditResultMaskingSource::Pass => 2,
    }
}

const fn canonical_decision_tag(decision: AuditDecision) -> u8 {
    match decision {
        AuditDecision::Allowed => 0,
        AuditDecision::StepUpRequired => 1,
        AuditDecision::Blocked => 2,
    }
}

const fn canonical_outcome_tag(outcome: AuditOutcome) -> u8 {
    match outcome {
        AuditOutcome::Pending => 0,
        AuditOutcome::Succeeded => 1,
        AuditOutcome::Failed => 2,
        AuditOutcome::RolledBack => 3,
        AuditOutcome::DiscardedUncommitted => 4,
        AuditOutcome::CommitInDoubt => 5,
        AuditOutcome::UnknownDiscarded => 6,
        // Additive: a new tag never changes an existing one, so every record
        // hashed before Arc I still hashes identically and the chain verifies.
        AuditOutcome::HeldUncommitted => 7,
    }
}

/// Canonical v5+ preimage. Every variable-length field is length-framed, every
/// optional field carries an explicit presence tag, and enums use stable numeric
/// tags rather than Rust `Debug` output. Keeping this as bytes before hashing
/// makes injectivity directly testable.
#[allow(clippy::too_many_arguments)]
fn canonical_entry(
    schema_version: u16,
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&schema_version.to_be_bytes());
    out.extend_from_slice(&seq.to_be_bytes());
    for field in [
        timestamp,
        agent_identity,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
    ] {
        canonical_push_str(&mut out, field);
    }
    canonical_push_subject(&mut out, subject);
    canonical_push_db_evidence(&mut out, db_evidence);
    canonical_push_cancel(&mut out, cancel);
    out.push(canonical_decision_tag(decision));
    canonical_push_rows_affected(&mut out, rows_affected);
    out.push(canonical_outcome_tag(outcome));
    canonical_push_str(&mut out, prev_hash);
    out
}

#[allow(clippy::too_many_arguments)]
fn canonical_entry_v5(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> Vec<u8> {
    canonical_entry(
        AUDIT_SCHEMA_V5,
        seq,
        timestamp,
        agent_identity,
        subject,
        db_evidence,
        cancel,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
        decision,
        rows_affected,
        outcome,
        prev_hash,
    )
}

/// Deterministically hash a v5 entry using injective canonical framing.
/// Verification keeps the v1-v4 hash functions untouched so historical audit
/// evidence continues to verify byte-for-byte.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v5(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    sha256_hex(&canonical_entry_v5(
        seq,
        timestamp,
        agent_identity,
        subject,
        db_evidence,
        cancel,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
        decision,
        rows_affected,
        outcome,
        prev_hash,
    ))
}

/// Deterministically hash a v6 entry using the same injective canonical framing
/// as v5, with the v6 schema tag and fail-closed redacted SQL field.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v6(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    sha256_hex(&canonical_entry(
        AUDIT_SCHEMA_V6,
        seq,
        timestamp,
        agent_identity,
        subject,
        db_evidence,
        cancel,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
        decision,
        rows_affected,
        outcome,
        prev_hash,
    ))
}

/// Deterministically hash a v7 entry, extending the injective v5+ framing with
/// optional attempt/terminal correlation metadata.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v7(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    correlation: Option<&AuditCorrelation>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    let mut canonical = canonical_entry(
        AUDIT_SCHEMA_V7,
        seq,
        timestamp,
        agent_identity,
        subject,
        db_evidence,
        cancel,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
        decision,
        rows_affected,
        outcome,
        prev_hash,
    );
    canonical_push_correlation(&mut canonical, correlation);
    sha256_hex(&canonical)
}

/// Deterministically hash a v8 entry, extending v7 with an optional
/// result-masking certificate.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v8(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    correlation: Option<&AuditCorrelation>,
    result_masking: Option<&AuditResultMaskingCertificate>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    let mut canonical = canonical_entry(
        AUDIT_SCHEMA_V8,
        seq,
        timestamp,
        agent_identity,
        subject,
        db_evidence,
        cancel,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
        decision,
        rows_affected,
        outcome,
        prev_hash,
    );
    canonical_push_correlation(&mut canonical, correlation);
    canonical_push_result_masking(&mut canonical, result_masking);
    sha256_hex(&canonical)
}

/// Deterministically hash a v9 entry, extending v8 with the optional SCN of
/// the committed snapshot observed by an audited read.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v9(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    correlation: Option<&AuditCorrelation>,
    result_masking: Option<&AuditResultMaskingCertificate>,
    observed_scn: Option<u64>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    let mut canonical = canonical_entry(
        AUDIT_SCHEMA_V9,
        seq,
        timestamp,
        agent_identity,
        subject,
        db_evidence,
        cancel,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
        decision,
        rows_affected,
        outcome,
        prev_hash,
    );
    canonical_push_correlation(&mut canonical, correlation);
    canonical_push_result_masking(&mut canonical, result_masking);
    canonical_push_observed_scn(&mut canonical, observed_scn);
    sha256_hex(&canonical)
}

/// Deterministically hash a v10 entry, extending v9 with the optional
/// domain-separated verdict-certificate core hash.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v10(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    correlation: Option<&AuditCorrelation>,
    result_masking: Option<&AuditResultMaskingCertificate>,
    observed_scn: Option<u64>,
    verdict_certificate_core_hash: Option<&str>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    let mut canonical = canonical_entry(
        AUDIT_SCHEMA_V10,
        seq,
        timestamp,
        agent_identity,
        subject,
        db_evidence,
        cancel,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
        decision,
        rows_affected,
        outcome,
        prev_hash,
    );
    canonical_push_correlation(&mut canonical, correlation);
    canonical_push_result_masking(&mut canonical, result_masking);
    canonical_push_observed_scn(&mut canonical, observed_scn);
    canonical_push_verdict_certificate_core_hash(&mut canonical, verdict_certificate_core_hash);
    sha256_hex(&canonical)
}

/// Deterministically hash a v11 entry. Byte-for-byte the v10 preimage — same
/// length-framed fields, same optional presence tags, same numeric enum tags —
/// but prefixed with [`AUDIT_ENTRY_HASH_DOMAIN`], the explicit application-domain
/// label. The label changes the digest, which is exactly why it is a new schema
/// version: v1–v10 records still verify under their label-free computations
/// (dispatched by `schema_version` in [`AuditRecord::hash_is_valid`]), so no
/// existing chain is broken.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v11(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    correlation: Option<&AuditCorrelation>,
    result_masking: Option<&AuditResultMaskingCertificate>,
    observed_scn: Option<u64>,
    verdict_certificate_core_hash: Option<&str>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
) -> String {
    let mut canonical = Vec::with_capacity(AUDIT_ENTRY_HASH_DOMAIN.len());
    canonical.extend_from_slice(AUDIT_ENTRY_HASH_DOMAIN);
    canonical.extend_from_slice(&canonical_entry(
        AUDIT_SCHEMA_V11,
        seq,
        timestamp,
        agent_identity,
        subject,
        db_evidence,
        cancel,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
        decision,
        rows_affected,
        outcome,
        prev_hash,
    ));
    canonical_push_correlation(&mut canonical, correlation);
    canonical_push_result_masking(&mut canonical, result_masking);
    canonical_push_observed_scn(&mut canonical, observed_scn);
    canonical_push_verdict_certificate_core_hash(&mut canonical, verdict_certificate_core_hash);
    sha256_hex(&canonical)
}

/// Deterministically hash a v12 entry, extending v11 with the optional
/// redaction-safe failure cause while retaining all previous fields.
#[allow(clippy::too_many_arguments)]
fn compute_entry_hash_v12(
    seq: u64,
    timestamp: &str,
    agent_identity: &str,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    cancel: Option<&AuditCancel>,
    correlation: Option<&AuditCorrelation>,
    result_masking: Option<&AuditResultMaskingCertificate>,
    observed_scn: Option<u64>,
    verdict_certificate_core_hash: Option<&str>,
    tool: &str,
    sql_sha256: &str,
    sql_normalized_sha256: &str,
    sql_preview: &str,
    danger_level: &str,
    decision: AuditDecision,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    prev_hash: &str,
    failure: Option<&AuditFailureCause>,
) -> String {
    let mut canonical = Vec::with_capacity(AUDIT_ENTRY_HASH_DOMAIN_V12.len());
    canonical.extend_from_slice(AUDIT_ENTRY_HASH_DOMAIN_V12);
    canonical.extend_from_slice(&canonical_entry(
        AUDIT_SCHEMA_V12,
        seq,
        timestamp,
        agent_identity,
        subject,
        db_evidence,
        cancel,
        tool,
        sql_sha256,
        sql_normalized_sha256,
        sql_preview,
        danger_level,
        decision,
        rows_affected,
        outcome,
        prev_hash,
    ));
    canonical_push_correlation(&mut canonical, correlation);
    canonical_push_result_masking(&mut canonical, result_masking);
    canonical_push_observed_scn(&mut canonical, observed_scn);
    canonical_push_verdict_certificate_core_hash(&mut canonical, verdict_certificate_core_hash);
    canonical_push_failure(&mut canonical, failure);
    sha256_hex(&canonical)
}

fn bind_grant_request_v17(content_hash: &str, evidence: Option<&DbEvidence>) -> String {
    let mut payload = b"oraclemcp:audit-entry-hash:v17\n".to_vec();
    serde_json::to_writer(
        &mut payload,
        &(
            content_hash,
            evidence.and_then(|db| db.grant_request.as_ref()),
        ),
    )
    .expect("serializable grant request");
    sha256_hex(&payload)
}

fn bind_grant_use_v16(content_hash: &str, evidence: Option<&DbEvidence>) -> String {
    let mut payload = b"oraclemcp:audit-entry-hash:v16\n".to_vec();
    serde_json::to_writer(
        &mut payload,
        &(content_hash, evidence.and_then(|db| db.grant_use.as_ref())),
    )
    .expect("serializable grant-use commitment");
    sha256_hex(&payload)
}

fn bind_custom_tool_v15(content_hash: &str, evidence: Option<&DbEvidence>) -> String {
    let custom = evidence.and_then(|db| db.custom_tool.as_ref());
    let mut payload = b"oraclemcp:audit-entry-hash:v15\n".to_vec();
    serde_json::to_writer(&mut payload, &(content_hash, custom))
        .expect("serializable audit commitment");
    sha256_hex(&payload)
}

fn bind_view_proofs_v13(content_hash: &str, evidence: Option<&DbEvidence>) -> String {
    let mut hasher = Sha256::new();
    hasher.update(AUDIT_ENTRY_HASH_DOMAIN_V13);
    hash_str(&mut hasher, content_hash);
    let proofs = evidence.map_or(&[][..], |evidence| evidence.view_proofs.as_slice());
    hasher.update((proofs.len() as u64).to_be_bytes());
    for proof in proofs {
        hash_str(&mut hasher, &proof.identity_hash);
        hash_opt_str(&mut hasher, proof.source_hash.as_deref());
        hash_str(&mut hasher, &proof.dependency_hash);
        hash_str(&mut hasher, &proof.basis);
    }
    let mut out = String::from("sha256:");
    for byte in hasher.finalize() {
        push_hex_byte(&mut out, byte);
    }
    out
}

fn canonical_push_failure(out: &mut Vec<u8>, failure: Option<&AuditFailureCause>) {
    let Some(failure) = failure else {
        out.push(0);
        return;
    };
    out.push(1);
    canonical_push_str(out, &failure.error_class);
    match failure.ora_code {
        Some(code) => {
            out.push(1);
            out.extend_from_slice(&code.to_be_bytes());
        }
        None => out.push(0),
    }
    match failure.reason_category.as_deref() {
        Some(category) => {
            out.push(1);
            canonical_push_str(out, category);
        }
        None => out.push(0),
    }
}

/// The genesis prev-hash for the first entry.
pub const GENESIS_HASH: &str = "genesis";

#[cfg(kani)]
mod kani_proofs {
    use super::*;

    fn signed_record(seq: u64, prev_hash: &str, entry_hash: &str, signature: &str) -> AuditRecord {
        AuditRecord {
            schema_version: AUDIT_SCHEMA_VERSION,
            seq,
            timestamp: "2026-07-08T00:00:00Z".to_owned(),
            agent_identity: "kani:subject".to_owned(),
            subject: AuditSubject::new("kani", "subject"),
            db_evidence: None,
            cancel: None,
            correlation: None,
            result_masking: None,
            observed_scn: None,
            verdict_certificate_core_hash: None,
            statement_digest: None,
            decisive_digest: None,
            revalidated_at: None,
            tool: "oracle_execute".to_owned(),
            sql_sha256: "sha256:sql".to_owned(),
            sql_normalized_sha256: "sha256:sql".to_owned(),
            sql_preview: REDACTED_SQL_PREVIEW.to_owned(),
            danger_level: "GUARDED".to_owned(),
            decision: AuditDecision::Allowed,
            rows_affected: None,
            outcome: AuditOutcome::Pending,
            failure: None,
            prev_hash: prev_hash.to_owned(),
            entry_hash: entry_hash.to_owned(),
            key_id: Some("kani-key".to_owned()),
            signature: Some(signature.to_owned()),
        }
    }

    #[kani::proof]
    fn signed_chain_step_links_successor_to_predecessor_and_mac_verifies() {
        let key = SigningKey::new("kani-key", b"0123456789abcdef0123456789abcdef".to_vec())
            .expect("valid Kani key");
        // Fixed HMAC-SHA256 vectors over the entry hashes below. Full
        // chained_signed construction remains pinned by unit and mutation tests;
        // this BMC harness isolates the chain step and MAC verifier.
        let first = signed_record(
            1,
            GENESIS_HASH,
            "sha256:first",
            "hmac-sha256:f647748194ba8967e69c7b3c506d7d87c324368fd2105fbcaab8717348a9914b",
        );
        let second = signed_record(
            2,
            &first.entry_hash,
            "sha256:second",
            "hmac-sha256:c68ad5a61a3a4c8b21ac2b0ea486bf910766a95b5b5e2fb424d344edd5d43fce",
        );

        assert_eq!(first.seq, 1);
        assert_eq!(first.prev_hash, GENESIS_HASH);
        assert_eq!(first.key_id.as_deref(), Some(key.key_id()));
        assert!(first.signature_is_valid(&key));

        assert_eq!(second.seq, first.seq + 1);
        assert_eq!(second.prev_hash, first.entry_hash);
        assert_eq!(second.key_id.as_deref(), Some(key.key_id()));
        assert!(second.signature_is_valid(&key));
        assert_ne!(second.entry_hash, first.entry_hash);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    fn draft() -> AuditEntryDraft {
        AuditEntryDraft {
            subject: AuditSubject::new("agent", "agent-1"),
            db_evidence: None,
            cancel: None,
            result_masking: None,
            tool: "oracle_query".to_owned(),
            sql: "DELETE FROM orders WHERE id = 1".to_owned(),
            danger_level: "GUARDED".to_owned(),
            decision: AuditDecision::Allowed,
            rows_affected: None,
            outcome: AuditOutcome::Pending,
        }
    }

    fn key() -> SigningKey {
        SigningKey::new("k1", b"0123456789abcdef0123456789abcdef".to_vec()).expect("valid test key")
    }

    fn verdict_certificate(stmt_digest: &str) -> AuditVerdictCertificate {
        let derivation_step = AuditVerdictDerivationStep::new(
            AuditVerdictRuleId::R16,
            AuditVerdictConstruct::FinalSafe,
        )
        .expect("registered derivation step");
        AuditVerdictCertificate::new(
            "audit-policy-v1".to_owned(),
            vec![derivation_step],
            Some(AuditVerdictOperatingLevel::ReadOnly),
            None,
            stmt_digest.to_owned(),
            AuditVerdict::Safe,
        )
        .expect("valid verdict certificate")
    }

    fn v5_preimage_for(draft: &AuditEntryDraft, rows_affected: Option<u64>) -> Vec<u8> {
        let sql_sha256 = sha256_hex(draft.sql.as_bytes());
        let sql_normalized_sha256 = normalized_sql_sha256(&draft.sql);
        let sql_preview = draft.sql.chars().take(PREVIEW_LEN).collect::<String>();
        canonical_entry_v5(
            1,
            "t",
            &draft.subject.legacy_agent_identity(),
            &draft.subject,
            draft.db_evidence.as_ref(),
            draft.cancel.as_ref(),
            &draft.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            &sql_preview,
            &draft.danger_level,
            draft.decision,
            rows_affected,
            draft.outcome,
            GENESIS_HASH,
        )
    }

    fn signed_record_for_schema(
        schema_version: u16,
        seq: u64,
        prev_hash: &str,
        key: &SigningKey,
    ) -> AuditRecord {
        signed_record_for_schema_with_draft(&draft(), schema_version, seq, prev_hash, key)
    }

    fn signed_record_for_schema_with_draft(
        d: &AuditEntryDraft,
        schema_version: u16,
        seq: u64,
        prev_hash: &str,
        key: &SigningKey,
    ) -> AuditRecord {
        let timestamp = format!("t{seq}");
        let agent_identity = d.subject.legacy_agent_identity();
        let sql_sha256 = sha256_hex(d.sql.as_bytes());
        let sql_normalized_sha256 = normalized_sql_sha256(&d.sql);
        let sql_preview = if schema_version <= AUDIT_SCHEMA_V5 {
            d.sql.chars().take(PREVIEW_LEN).collect::<String>()
        } else {
            REDACTED_SQL_PREVIEW.to_owned()
        };
        let entry_hash = match schema_version {
            1 => compute_entry_hash_v1(
                seq,
                &timestamp,
                &agent_identity,
                &d.tool,
                &sql_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            2 => compute_entry_hash_v2(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                &d.tool,
                &sql_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            3 => compute_entry_hash_v3(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                &d.tool,
                &sql_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            4 => compute_entry_hash_v4(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                &d.tool,
                &sql_sha256,
                &sql_normalized_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            AUDIT_SCHEMA_V5 => compute_entry_hash_v5(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                &d.tool,
                &sql_sha256,
                &sql_normalized_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            AUDIT_SCHEMA_V6 => compute_entry_hash_v6(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                &d.tool,
                &sql_sha256,
                &sql_normalized_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            AUDIT_SCHEMA_V7 => compute_entry_hash_v7(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                None,
                &d.tool,
                &sql_sha256,
                &sql_normalized_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            AUDIT_SCHEMA_V8 => compute_entry_hash_v8(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                None,
                d.result_masking.as_ref(),
                &d.tool,
                &sql_sha256,
                &sql_normalized_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            AUDIT_SCHEMA_V9 => compute_entry_hash_v9(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                None,
                d.result_masking.as_ref(),
                None,
                &d.tool,
                &sql_sha256,
                &sql_normalized_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            AUDIT_SCHEMA_V10 => compute_entry_hash_v10(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                None,
                d.result_masking.as_ref(),
                None,
                None,
                &d.tool,
                &sql_sha256,
                &sql_normalized_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            AUDIT_SCHEMA_V11 => compute_entry_hash_v11(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                None,
                d.result_masking.as_ref(),
                None,
                None,
                &d.tool,
                &sql_sha256,
                &sql_normalized_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
            ),
            AUDIT_SCHEMA_V12 | AUDIT_SCHEMA_V13 | AUDIT_SCHEMA_V14 | AUDIT_SCHEMA_V15
            | AUDIT_SCHEMA_V16 | AUDIT_SCHEMA_V17 => compute_entry_hash_v12(
                seq,
                &timestamp,
                &agent_identity,
                &d.subject,
                d.db_evidence.as_ref(),
                d.cancel.as_ref(),
                None,
                d.result_masking.as_ref(),
                None,
                None,
                &d.tool,
                &sql_sha256,
                &sql_normalized_sha256,
                &sql_preview,
                &d.danger_level,
                d.decision,
                d.rows_affected,
                d.outcome,
                prev_hash,
                None,
            ),
            other => panic!("unsupported test schema {other}"),
        };
        let entry_hash = if schema_version >= AUDIT_SCHEMA_V13 {
            bind_view_proofs_v13(&entry_hash, d.db_evidence.as_ref())
        } else {
            entry_hash
        };
        let entry_hash = if schema_version >= AUDIT_SCHEMA_V14 {
            impact::bind_impact_v14(&entry_hash, None, None, None)
        } else {
            entry_hash
        };
        let entry_hash = if schema_version >= AUDIT_SCHEMA_V15 {
            bind_custom_tool_v15(&entry_hash, d.db_evidence.as_ref())
        } else {
            entry_hash
        };
        let entry_hash = if schema_version >= AUDIT_SCHEMA_V16 {
            let hash = bind_grant_use_v16(&entry_hash, d.db_evidence.as_ref());
            if schema_version >= AUDIT_SCHEMA_V17 {
                bind_grant_request_v17(&hash, d.db_evidence.as_ref())
            } else {
                hash
            }
        } else {
            entry_hash
        };
        AuditRecord {
            schema_version,
            seq,
            timestamp,
            agent_identity,
            subject: d.subject.clone(),
            db_evidence: d.db_evidence.clone(),
            cancel: d.cancel.clone(),
            correlation: None,
            result_masking: None,
            observed_scn: None,
            verdict_certificate_core_hash: None,
            statement_digest: None,
            decisive_digest: None,
            revalidated_at: None,
            tool: d.tool.clone(),
            sql_sha256,
            sql_normalized_sha256: if schema_version >= 4 {
                sql_normalized_sha256
            } else {
                String::new()
            },
            sql_preview,
            danger_level: d.danger_level.clone(),
            decision: d.decision,
            rows_affected: d.rows_affected,
            outcome: d.outcome,
            failure: None,
            prev_hash: prev_hash.to_owned(),
            signature: Some(key.sign(&entry_hash)),
            key_id: Some(key.key_id().to_owned()),
            entry_hash,
        }
    }

    fn assert_v5_mutation_breaks(
        base: &AuditRecord,
        label: &str,
        mutate: impl FnOnce(&mut AuditRecord),
    ) {
        let mut changed = base.clone();
        mutate(&mut changed);
        assert!(
            !changed.hash_is_valid(),
            "v5 mutation of {label} must invalidate the canonical hash"
        );
    }

    #[test]
    fn signing_key_enforces_31_32_byte_boundary() {
        for len in [0, 1, 31] {
            SigningKey::new("k1", vec![0x5a; len])
                .expect_err("undersized audit signing key must fail closed");
        }
        SigningKey::new("k1", vec![0x5a; 32]).expect("32-byte audit signing key is valid");
        SigningKey::new("k1", vec![0x5a; 33]).expect("longer audit signing key is valid");
    }

    /// The loose `.expect_err()` above only proved undersized key material
    /// fails *somehow* — it never named the variant or checked the wrapped
    /// [`HmacSha256KeyError`] payload. `SigningKeyError::InvalidMaterial` had
    /// zero discriminating coverage anywhere: a regression that swapped it
    /// for `InvalidKeyId` (a wrong-but-plausible variant, since both fail
    /// closed) would have passed every existing test.
    #[test]
    fn undersized_signing_key_is_invalid_material_not_invalid_key_id() {
        let error =
            SigningKey::new("k1", vec![0x5a; 16]).expect_err("16-byte key is below the floor");
        assert_eq!(
            error,
            SigningKeyError::InvalidMaterial(HmacSha256KeyError {
                actual: 16,
                minimum: crate::hmac::MIN_HMAC_SHA256_KEY_BYTES,
            })
        );
    }

    #[test]
    fn signing_key_rejects_ambiguous_or_log_injecting_ids() {
        for id in [
            "",
            " leading",
            "trailing ",
            "line\nbreak",
            "control\0byte",
            "../path",
            "unicode-é",
            "bidi-\u{202e}txt",
        ] {
            assert!(
                matches!(
                    SigningKey::new(id, vec![0x5a; 32]),
                    Err(SigningKeyError::InvalidKeyId)
                ),
                "unsafe id {id:?} must fail"
            );
        }
        assert!(matches!(
            SigningKey::new("x".repeat(129), vec![0x5a; 32]),
            Err(SigningKeyError::InvalidKeyId)
        ));
    }

    #[test]
    fn is_canonical_sha256_rejects_non_canonical_inputs() {
        assert!(is_canonical_sha256(&format!("sha256:{}", "a".repeat(64))));
        assert!(!is_canonical_sha256(""));
        assert!(!is_canonical_sha256("sha256"));
        assert!(!is_canonical_sha256("sha256:"));
        assert!(!is_canonical_sha256(&format!("sha256:{}", "f".repeat(63))));
        assert!(!is_canonical_sha256(&format!("sha256:{}", "A".repeat(64))));
        assert!(!is_canonical_sha256(&format!("SHA256:{}", "a".repeat(64))));
        assert!(!is_canonical_sha256(&format!("md5:{}", "a".repeat(64))));
    }

    #[test]
    fn is_canonical_sha256_rejects_non_hex_character() {
        assert!(!is_canonical_sha256(&format!("sha256:{}", "g".repeat(64))));
    }

    #[test]
    fn matches_record_rejects_core_hash_mismatch() {
        let mut record = AuditRecord::chained_unsigned(
            &draft(),
            3,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        let certificate = verdict_certificate(&record.sql_sha256);
        record.verdict_certificate_core_hash = Some(certificate.core_hash());
        let bound = certificate
            .clone()
            .bind_to_record(&record)
            .expect("binding ok");

        let mut bad_core_hash = record.clone();
        bad_core_hash.verdict_certificate_core_hash = Some(format!("sha256:{}", "f".repeat(64)));
        assert!(
            !bound.matches_record(&bad_core_hash),
            "core hash drift must break certificate binding"
        );
    }

    #[test]
    fn matches_record_rejects_entry_hash_mismatch() {
        let mut record = AuditRecord::chained_unsigned(
            &draft(),
            3,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        let certificate = verdict_certificate(&record.sql_sha256);
        record.verdict_certificate_core_hash = Some(certificate.core_hash());
        let bound = certificate
            .clone()
            .bind_to_record(&record)
            .expect("binding ok");

        let mut bad_entry_hash = record.clone();
        bad_entry_hash.entry_hash = format!("sha256:{}", "0".repeat(64));
        assert!(
            !bound.matches_record(&bad_entry_hash),
            "entry hash drift must break certificate binding"
        );
    }

    #[test]
    fn matches_record_rejects_statement_digest_mismatch() {
        let mut record = AuditRecord::chained_unsigned(
            &draft(),
            3,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        let certificate = verdict_certificate(&record.sql_sha256);
        record.verdict_certificate_core_hash = Some(certificate.core_hash());
        let bound = certificate
            .clone()
            .bind_to_record(&record)
            .expect("binding ok");

        let mut bad_stmt_hash = record.clone();
        bad_stmt_hash.sql_sha256 = format!("sha256:{}", "0".repeat(64));
        assert!(
            !bound.matches_record(&bad_stmt_hash),
            "statement hash drift must break certificate binding"
        );
    }

    #[test]
    fn schema_hashes_for_legacy_compatibility_include_optional_v7_v8_v9_fields() {
        let d = draft();
        let sql_sha256 = sha256_hex(d.sql.as_bytes());
        let sql_normalized_sha256 = normalized_sql_sha256(&d.sql);
        let agent_identity = d.subject.legacy_agent_identity();

        let no_correlation = compute_entry_hash_v7(
            1,
            "2026-07-01T00:00:00Z",
            &agent_identity,
            &d.subject,
            None,
            None,
            None,
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            REDACTED_SQL_PREVIEW,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        let with_correlation = compute_entry_hash_v7(
            1,
            "2026-07-01T00:00:00Z",
            &agent_identity,
            &d.subject,
            None,
            None,
            Some(&AuditCorrelation::attempt("sha256:1234")),
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            REDACTED_SQL_PREVIEW,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        assert_ne!(
            no_correlation, with_correlation,
            "correlation must alter the v7 canonical preimage"
        );
        assert!(with_correlation.starts_with("sha256:"));
        assert_eq!(with_correlation.len(), "sha256:".len() + 64);

        let result_masking = AuditResultMaskingCertificate {
            schema_version: 1,
            profile: None,
            policy_id: "sha256:policy".to_owned(),
            decisions: vec![AuditResultMaskingColumnDecision {
                column: "NAME".to_owned(),
                oracle_type: "VARCHAR2".to_owned(),
                action: AuditResultMaskingAction::Mask,
                source: AuditResultMaskingSource::Rule,
                rule_index: None,
                rule_tag: None,
                salt_id: None,
            }],
        };

        let no_result_masking = compute_entry_hash_v8(
            1,
            "2026-07-01T00:00:00Z",
            &agent_identity,
            &d.subject,
            None,
            None,
            None,
            None,
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            REDACTED_SQL_PREVIEW,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        let with_result_masking = compute_entry_hash_v8(
            1,
            "2026-07-01T00:00:00Z",
            &agent_identity,
            &d.subject,
            None,
            None,
            None,
            Some(&result_masking),
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            REDACTED_SQL_PREVIEW,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        assert_ne!(
            no_result_masking, with_result_masking,
            "result-masking must alter the v8 canonical preimage"
        );
        assert!(with_result_masking.starts_with("sha256:"));
        assert_eq!(with_result_masking.len(), "sha256:".len() + 64);

        let no_observed_scn = compute_entry_hash_v9(
            1,
            "2026-07-01T00:00:00Z",
            &agent_identity,
            &d.subject,
            None,
            None,
            None,
            None,
            None,
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            REDACTED_SQL_PREVIEW,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        let with_observed_scn = compute_entry_hash_v9(
            1,
            "2026-07-01T00:00:00Z",
            &agent_identity,
            &d.subject,
            None,
            None,
            None,
            None,
            Some(99),
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            REDACTED_SQL_PREVIEW,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        assert_ne!(
            no_observed_scn, with_observed_scn,
            "observed SCN must alter the v9 canonical preimage"
        );
        assert!(with_observed_scn.starts_with("sha256:"));
        assert_eq!(with_observed_scn.len(), "sha256:".len() + 64);
    }

    /// `AuditVerdictCertificate::new` guards six preconditions before a
    /// certificate can become persisted evidence beside a signed audit record.
    /// Before this test, three of its six checks (`AuditSqlDigestMismatch`,
    /// `AuditCoreHashMismatch`, `InvalidAuditEntryHash` — all in
    /// `bind_to_record`) were covered; the other three construction-time
    /// checks here (`EmptyClassifierVersion`, `EmptyDerivation`,
    /// `InvalidStatementDigest`, `InvalidObservedScn`, `InconsistentLevel`)
    /// had zero coverage anywhere in the workspace. A regression that let a
    /// malformed core through `new()` would silently widen what the audit
    /// chain treats as a bound, verifiable classifier proof.
    #[test]
    fn verdict_certificate_new_rejects_each_malformed_core() {
        let digest = format!("sha256:{}", "a".repeat(64));
        let step = AuditVerdictDerivationStep::new(
            AuditVerdictRuleId::R16,
            AuditVerdictConstruct::FinalSafe,
        )
        .expect("registered derivation step");

        assert_eq!(
            AuditVerdictCertificate::new(
                String::new(),
                vec![step],
                Some(AuditVerdictOperatingLevel::ReadOnly),
                None,
                digest.clone(),
                AuditVerdict::Safe,
            ),
            Err(AuditVerdictCertificateError::EmptyClassifierVersion)
        );
        assert_eq!(
            AuditVerdictCertificate::new(
                "   ".to_owned(),
                vec![step],
                Some(AuditVerdictOperatingLevel::ReadOnly),
                None,
                digest.clone(),
                AuditVerdict::Safe,
            ),
            Err(AuditVerdictCertificateError::EmptyClassifierVersion),
            "whitespace-only is not a real classifier version"
        );
        assert_eq!(
            AuditVerdictCertificate::new(
                "audit-policy-v1".to_owned(),
                Vec::new(),
                Some(AuditVerdictOperatingLevel::ReadOnly),
                None,
                digest.clone(),
                AuditVerdict::Safe,
            ),
            Err(AuditVerdictCertificateError::EmptyDerivation)
        );
        assert_eq!(
            AuditVerdictCertificate::new(
                "audit-policy-v1".to_owned(),
                vec![step],
                Some(AuditVerdictOperatingLevel::ReadOnly),
                None,
                "not-a-canonical-digest".to_owned(),
                AuditVerdict::Safe,
            ),
            Err(AuditVerdictCertificateError::InvalidStatementDigest)
        );
        assert_eq!(
            AuditVerdictCertificate::new(
                "audit-policy-v1".to_owned(),
                vec![step],
                Some(AuditVerdictOperatingLevel::ReadOnly),
                Some(String::new()),
                digest.clone(),
                AuditVerdict::Safe,
            ),
            Err(AuditVerdictCertificateError::InvalidObservedScn),
            "an empty observed_scn is distinct from an absent one and must be rejected"
        );
        assert_eq!(
            AuditVerdictCertificate::new(
                "audit-policy-v1".to_owned(),
                vec![step],
                Some(AuditVerdictOperatingLevel::ReadOnly),
                Some("12x45".to_owned()),
                digest.clone(),
                AuditVerdict::Safe,
            ),
            Err(AuditVerdictCertificateError::InvalidObservedScn),
            "a non-digit observed_scn must be rejected, not silently truncated"
        );
        assert_eq!(
            AuditVerdictCertificate::new(
                "audit-policy-v1".to_owned(),
                vec![step],
                None,
                None,
                digest.clone(),
                AuditVerdict::Safe,
            ),
            Err(AuditVerdictCertificateError::InconsistentLevel),
            "a non-Forbidden verdict must carry a level"
        );
        assert_eq!(
            AuditVerdictCertificate::new(
                "audit-policy-v1".to_owned(),
                vec![step],
                Some(AuditVerdictOperatingLevel::ReadOnly),
                None,
                digest.clone(),
                AuditVerdict::Forbidden,
            ),
            Err(AuditVerdictCertificateError::InconsistentLevel),
            "a Forbidden verdict must NOT carry a level — there is nothing it authorized"
        );

        // The one registered-derivation error lives on the sibling constructor,
        // `AuditVerdictDerivationStep::new` — also uncovered before this test,
        // and constructed twice in production (`oraclemcp-guard/src/classifier.rs`)
        // with no test anywhere pinning what it actually rejects.
        assert_eq!(
            AuditVerdictDerivationStep::new(
                AuditVerdictRuleId::R15,
                AuditVerdictConstruct::FinalSafe,
            ),
            Err(AuditVerdictCertificateError::UnregisteredDerivation),
            "R15 is the routine-purity rule; a final_verdict construct is not \
             in its registered pair set"
        );
        assert_eq!(
            AuditVerdictDerivationStep::new(
                AuditVerdictRuleId::R16,
                AuditVerdictConstruct::RoutineCallsAbsent,
            ),
            Err(AuditVerdictCertificateError::UnregisteredDerivation),
            "R16 is the final-verdict rule; a routine-purity construct is not \
             in its registered pair set"
        );

        // And the positive control: every documented-valid combination above
        // actually succeeds, so the negative cases above are proven against a
        // constructor that does accept well-formed input.
        assert!(
            AuditVerdictCertificate::new(
                "audit-policy-v1".to_owned(),
                vec![step],
                Some(AuditVerdictOperatingLevel::ReadOnly),
                Some("12345".to_owned()),
                digest,
                AuditVerdict::Safe,
            )
            .is_ok()
        );
    }

    #[test]
    fn verdict_certificate_core_hash_tracks_core_content() {
        let base = verdict_certificate(&format!("sha256:{}", "a".repeat(64)));
        let base_hash = base.core_hash();
        let mut changed = base.clone();
        changed.verdict = AuditVerdict::Guarded;
        let changed_hash = changed.core_hash();
        assert_ne!(base_hash, changed_hash);
        assert_eq!(base_hash.len(), 71);
        assert_eq!(base_hash.as_bytes().first(), Some(&b's'));
    }

    #[test]
    fn bind_to_record_rejects_record_drift_and_binds_matching_records_only() {
        let mut record = AuditRecord::chained_unsigned(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        let certificate = verdict_certificate(&record.sql_sha256);
        let core_hash = certificate.core_hash();
        record.verdict_certificate_core_hash = Some(core_hash.clone());
        let bound = certificate
            .clone()
            .bind_to_record(&record)
            .expect("certificate should bind to matching record");
        assert!(bound.matches_record(&record));
        assert_eq!(bound.bound_audit_hash, record.entry_hash);

        let mut wrong_digest_record = record.clone();
        wrong_digest_record.sql_sha256 = format!("sha256:{}", "b".repeat(64));
        assert_eq!(
            certificate.clone().bind_to_record(&wrong_digest_record),
            Err(AuditVerdictCertificateError::AuditSqlDigestMismatch)
        );

        let mut wrong_core_hash_record = record.clone();
        wrong_core_hash_record.verdict_certificate_core_hash =
            Some(format!("sha256:{}", "b".repeat(64)));
        assert_eq!(
            certificate.clone().bind_to_record(&wrong_core_hash_record),
            Err(AuditVerdictCertificateError::AuditCoreHashMismatch)
        );

        let mut non_canonical_entry_hash = record;
        non_canonical_entry_hash.entry_hash = format!("sha256:{}", "c".repeat(63));
        assert_eq!(
            certificate.bind_to_record(&non_canonical_entry_hash),
            Err(AuditVerdictCertificateError::InvalidAuditEntryHash)
        );
    }

    #[test]
    fn bound_certificate_does_not_match_different_record_or_binding() {
        let mut record = AuditRecord::chained_unsigned(
            &draft(),
            2,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        let certificate = verdict_certificate(&record.sql_sha256);
        record.verdict_certificate_core_hash = Some(certificate.core_hash());
        let bound = certificate
            .clone()
            .bind_to_record(&record)
            .expect("binding ok");

        let mut bad_record = record.clone();
        bad_record.sql_sha256 = format!("sha256:{}", "d".repeat(64));
        assert!(
            !bound.matches_record(&bad_record),
            "different statement digest must not match bound certificate"
        );

        let mut bad_bound = bound.clone();
        bad_bound.bound_audit_hash = format!("sha256:{}", "e".repeat(64));
        assert!(
            !bad_bound.matches_record(&record),
            "binding hash mutation must invalidate matches_record"
        );
    }

    #[test]
    fn v6_hashes_exact_sql_without_storing_sql_text() {
        let r = AuditRecord::chained_unsigned(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        assert_eq!(r.schema_version, AUDIT_SCHEMA_VERSION);
        assert_eq!(r.subject, AuditSubject::new("agent", "agent-1"));
        assert_eq!(r.agent_identity, "agent:agent-1");
        assert_eq!(r.sql_sha256, sha256_hex(draft().sql.as_bytes()));
        assert_eq!(r.sql_preview, REDACTED_SQL_PREVIEW);
        assert!(!serde_json::to_string(&r).unwrap().contains("orders"));
        assert!(r.hash_is_valid());
        assert_eq!(r.prev_hash, GENESIS_HASH);
    }

    #[test]
    fn db_evidence_is_hash_covered() {
        let mut d = draft();
        d.db_evidence = Some(DbEvidence {
            availability: Some("captured".to_owned()),
            db_unique_name: Some("ORCL23A".to_owned()),
            service_name: Some("freepdb1".to_owned()),
            instance_name: Some("free".to_owned()),
            session_user: Some("APP_USER".to_owned()),
            proxy_user: Some("MCP_PROXY".to_owned()),
            current_schema: Some("APP".to_owned()),
            sid: Some("123".to_owned()),
            serial_number: Some("456".to_owned()),
            client_identifier: Some("agent-a".to_owned()),
            ..DbEvidence::default()
        });
        let mut r = AuditRecord::chained_signed(
            &d,
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
            &key(),
        );
        assert!(r.hash_is_valid());
        r.db_evidence.as_mut().expect("db evidence").current_schema = Some("OTHER".to_owned());
        assert!(
            !r.hash_is_valid(),
            "tampered DB evidence must fail verification"
        );
    }

    #[test]
    fn schema2_db_evidence_hash_still_verifies() {
        let mut d = draft();
        d.db_evidence = Some(DbEvidence {
            session_user: Some("APP_USER".to_owned()),
            current_schema: Some("APP".to_owned()),
            client_identifier: Some("agent-a".to_owned()),
            ..DbEvidence::default()
        });
        let sql_sha256 = sha256_hex(d.sql.as_bytes());
        let sql_preview = d.sql.chars().take(PREVIEW_LEN).collect::<String>();
        let agent_identity = d.subject.legacy_agent_identity();
        let mut r = AuditRecord {
            schema_version: 2,
            seq: 1,
            timestamp: "2026-06-01T00:00:00Z".to_owned(),
            agent_identity,
            subject: d.subject.clone(),
            db_evidence: d.db_evidence.clone(),
            cancel: None,
            correlation: None,
            result_masking: None,
            observed_scn: None,
            verdict_certificate_core_hash: None,
            statement_digest: None,
            decisive_digest: None,
            revalidated_at: None,
            tool: d.tool.clone(),
            sql_sha256,
            sql_normalized_sha256: String::new(),
            sql_preview,
            danger_level: d.danger_level.clone(),
            decision: d.decision,
            rows_affected: d.rows_affected,
            outcome: d.outcome,
            failure: None,
            prev_hash: GENESIS_HASH.to_owned(),
            entry_hash: String::new(),
            key_id: None,
            signature: None,
        };
        r.entry_hash = compute_entry_hash_v2(
            r.seq,
            &r.timestamp,
            &r.agent_identity,
            &r.subject,
            r.db_evidence.as_ref(),
            r.cancel.as_ref(),
            &r.tool,
            &r.sql_sha256,
            &r.sql_preview,
            &r.danger_level,
            r.decision,
            r.rows_affected,
            r.outcome,
            &r.prev_hash,
        );
        assert!(
            r.hash_is_valid(),
            "schema-2 records must keep verifying after schema-3 evidence expansion"
        );
    }

    #[test]
    fn cancel_reason_is_hash_covered() {
        let mut d = draft();
        d.cancel = Some(AuditCancel::new("User", "session_delete"));
        let mut r = AuditRecord::chained_signed(
            &d,
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
            &key(),
        );
        assert!(r.hash_is_valid());
        r.cancel.as_mut().expect("cancel").reason = "server_shutdown".to_owned();
        assert!(
            !r.hash_is_valid(),
            "tampered cancel reason must fail verification"
        );
    }

    #[test]
    fn v8_attempt_terminal_correlation_is_hash_covered() {
        let correlation = AuditCorrelation::terminal("sha256:request", 41);
        let mut record = AuditRecord::chained_signed_correlated(
            &draft(),
            42,
            GENESIS_HASH,
            "2026-07-11T00:00:00Z".to_owned(),
            &key(),
            Some(correlation),
        );
        assert_eq!(record.schema_version, AUDIT_SCHEMA_VERSION);
        assert!(record.hash_is_valid());
        assert_eq!(record.correlation.as_ref().unwrap().parent_seq, Some(41));

        record.correlation.as_mut().unwrap().parent_seq = Some(40);
        assert!(
            !record.hash_is_valid(),
            "editing the attempt/terminal link must invalidate the chain hash"
        );
    }

    #[test]
    fn v8_result_masking_certificate_is_hash_covered() {
        let mut d = draft();
        d.result_masking = Some(AuditResultMaskingCertificate {
            schema_version: 1,
            profile: Some("prod".to_owned()),
            policy_id: "sha256:policy".to_owned(),
            // Exercise every source discriminant. Besides validating the
            // certificate payload, this ensures future canonical encoding
            // changes cannot silently alias two decision sources.
            decisions: vec![
                AuditResultMaskingColumnDecision {
                    column: "EMAIL".to_owned(),
                    oracle_type: "VARCHAR2".to_owned(),
                    action: AuditResultMaskingAction::Mask,
                    source: AuditResultMaskingSource::Rule,
                    rule_index: Some(0),
                    rule_tag: Some("pii.email".to_owned()),
                    salt_id: None,
                },
                AuditResultMaskingColumnDecision {
                    column: "NOTES".to_owned(),
                    oracle_type: "CLOB".to_owned(),
                    action: AuditResultMaskingAction::Mask,
                    source: AuditResultMaskingSource::MaskUnknownDefault,
                    rule_index: None,
                    rule_tag: None,
                    salt_id: None,
                },
                AuditResultMaskingColumnDecision {
                    column: "PUBLIC_ID".to_owned(),
                    oracle_type: "NUMBER".to_owned(),
                    action: AuditResultMaskingAction::Pass,
                    source: AuditResultMaskingSource::Pass,
                    rule_index: None,
                    rule_tag: None,
                    salt_id: None,
                },
            ],
        });
        let record = AuditRecord::chained_signed(
            &d,
            1,
            GENESIS_HASH,
            "2026-07-13T00:00:00Z".to_owned(),
            &key(),
        );

        assert_eq!(record.schema_version, AUDIT_SCHEMA_VERSION);
        assert!(record.hash_is_valid());
        let mut action_tampered = record.clone();
        action_tampered
            .result_masking
            .as_mut()
            .expect("certificate")
            .decisions[0]
            .action = AuditResultMaskingAction::Pass;
        assert!(
            !action_tampered.hash_is_valid(),
            "editing a mask decision must invalidate the audit entry hash"
        );

        let mut source_tampered = record;
        source_tampered
            .result_masking
            .as_mut()
            .expect("certificate")
            .decisions[0]
            .source = AuditResultMaskingSource::MaskUnknownDefault;
        assert!(
            !source_tampered.hash_is_valid(),
            "editing a decision source must invalidate the audit entry hash"
        );
    }

    #[test]
    fn observed_scn_is_serialized_and_hash_covered() {
        let mut record = AuditRecord::chained_signed_correlated_with_observed_scn(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-07-13T00:00:00Z".to_owned(),
            &key(),
            None,
            Some(42_000_001),
        );

        assert_eq!(record.schema_version, AUDIT_SCHEMA_VERSION);
        assert_eq!(record.observed_scn, Some(42_000_001));
        assert!(record.hash_is_valid());
        assert!(record.signature_is_valid(&key()));
        let encoded = serde_json::to_string(&record).expect("record serializes");
        assert!(encoded.contains("\"observed_scn\":42000001"));

        record.observed_scn = Some(42_000_002);
        assert!(
            !record.hash_is_valid(),
            "changing a replay target must break the tamper-evident chain"
        );
    }

    #[test]
    fn verdict_certificate_core_hash_is_serialized_and_hash_covered() {
        let certificate_core_hash = sha256_hex(b"verdict certificate core");
        let mut record =
            AuditRecord::chained_signed_correlated_with_observed_scn_and_certificate_core_hash(
                &draft(),
                1,
                GENESIS_HASH,
                "2026-07-13T00:00:00Z".to_owned(),
                &key(),
                None,
                Some(42_000_001),
                Some(certificate_core_hash.clone()),
            );

        assert_eq!(record.schema_version, AUDIT_SCHEMA_VERSION);
        assert_eq!(
            record.verdict_certificate_core_hash.as_deref(),
            Some(certificate_core_hash.as_str())
        );
        assert!(record.hash_is_valid());
        assert!(record.signature_is_valid(&key()));
        let encoded = serde_json::to_string(&record).expect("record serializes");
        assert!(encoded.contains("\"verdict_certificate_core_hash\""));

        record.verdict_certificate_core_hash = Some(sha256_hex(b"forged core"));
        assert!(
            !record.hash_is_valid(),
            "changing a certificate core hash must break the tamper-evident chain"
        );
    }

    #[test]
    fn tampering_breaks_the_hash() {
        let mut r = AuditRecord::chained_unsigned(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        assert!(r.hash_is_valid());
        r.danger_level = "SAFE".to_owned(); // someone downgrades the record
        assert!(!r.hash_is_valid(), "tampered record must fail verification");
    }

    #[test]
    fn unknown_schema_version_does_not_reuse_v3_hash() {
        let mut r = AuditRecord::chained_unsigned(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        assert!(r.hash_is_valid());
        r.schema_version = 99;
        assert!(
            !r.hash_is_valid(),
            "unknown schema versions must not verify as schema 3"
        );
    }

    #[test]
    fn tampering_with_sql_preview_breaks_the_hash() {
        // The fixed redaction marker is still hash-covered: an actor with write
        // access cannot replace it with a forged statement summary.
        let mut r = AuditRecord::chained_unsigned(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        assert!(r.hash_is_valid());
        assert_eq!(r.sql_preview, REDACTED_SQL_PREVIEW);
        r.sql_preview = "SELECT 1".to_owned();
        assert!(
            !r.hash_is_valid(),
            "tampered sql_preview must fail verification"
        );
    }

    #[test]
    fn long_sql_is_replaced_by_fixed_redaction_marker() {
        let mut d = draft();
        d.sql = "X".repeat(500);
        let r = AuditRecord::chained_unsigned(&d, 2, "sha256:prev", "t".to_owned());
        assert_eq!(r.sql_preview, REDACTED_SQL_PREVIEW);
        assert!(!serde_json::to_string(&r).unwrap().contains(&d.sql));
    }

    #[test]
    fn v6_redacts_oracle_literal_comment_identifier_and_malformed_sql_sentinels() {
        let cases = [
            (
                "UPDATE users SET password = 'QA31_ORDINARY_SECRET'",
                "QA31_ORDINARY_SECRET",
            ),
            (
                "UPDATE users SET password = N'QA31_NCHAR_SECRET'",
                "QA31_NCHAR_SECRET",
            ),
            (
                "UPDATE users SET password = q'[QA31_QQUOTE_SECRET]'",
                "QA31_QQUOTE_SECRET",
            ),
            (
                "SELECT \"QA31_QUOTED_IDENTIFIER\" FROM dual",
                "QA31_QUOTED_IDENTIFIER",
            ),
            (
                "DELETE FROM users WHERE customer_id = 3141592653589793",
                "3141592653589793",
            ),
            (
                "SELECT hextoraw('514133315F4845585F534543524554') FROM dual",
                "514133315F4845585F534543524554",
            ),
            (
                "UPDATE users SET active=0 -- QA31_LINE_COMMENT_SECRET",
                "QA31_LINE_COMMENT_SECRET",
            ),
            (
                "/* QA31_BLOCK_COMMENT_SECRET */ DELETE FROM users",
                "QA31_BLOCK_COMMENT_SECRET",
            ),
            (
                "BEGIN\n  SYS.DBMS_OUTPUT.PUT_LINE('QA31_PLSQL_SECRET');\nEND;",
                "QA31_PLSQL_SECRET",
            ),
            (
                "SELECT 'QA31_UNCLOSED_SECRET FROM dual",
                "QA31_UNCLOSED_SECRET",
            ),
            (
                "SELECT 1 /* QA31_UNCLOSED_COMMENT_SECRET",
                "QA31_UNCLOSED_COMMENT_SECRET",
            ),
        ];

        for (sql, sentinel) in cases {
            let mut d = draft();
            d.sql = sql.to_owned();
            let record = AuditRecord::chained_signed(&d, 1, GENESIS_HASH, "t".to_owned(), &key());
            assert_eq!(record.schema_version, AUDIT_SCHEMA_VERSION);
            assert_eq!(record.sql_preview, REDACTED_SQL_PREVIEW);
            assert_eq!(record.sql_sha256, sha256_hex(sql.as_bytes()));
            assert_eq!(record.sql_normalized_sha256, normalized_sql_sha256(sql));
            assert!(!serde_json::to_string(&record).unwrap().contains(sentinel));
            assert!(!format!("{record:?}").contains(sentinel));
            assert!(!format!("{d:?}").contains(sentinel));
            assert!(record.hash_is_valid());
            assert!(record.signature_is_valid(&key()));
        }
    }

    #[test]
    fn debug_redacts_historical_raw_preview_and_current_draft_sql() {
        let sentinel = "QA31_HISTORICAL_DEBUG_SECRET";
        let mut d = draft();
        d.sql = format!("UPDATE users SET password='{sentinel}'");
        let historical =
            signed_record_for_schema_with_draft(&d, AUDIT_SCHEMA_V5, 1, GENESIS_HASH, &key());
        assert!(historical.sql_preview.contains(sentinel));
        let record_debug = format!("{historical:?}");
        assert!(record_debug.contains("AuditRecord"), "{record_debug}");
        assert!(record_debug.contains("seq"), "{record_debug}");
        assert!(record_debug.contains("sql_sha256"), "{record_debug}");
        assert!(record_debug.contains("sql_preview"), "{record_debug}");
        assert!(record_debug.contains("***redacted***"), "{record_debug}");
        assert!(!record_debug.contains(sentinel));

        let draft_debug = format!("{d:?}");
        assert!(draft_debug.contains("AuditEntryDraft"), "{draft_debug}");
        assert!(draft_debug.contains("sql_sha256"), "{draft_debug}");
        assert!(
            draft_debug.contains("sql_normalized_sha256"),
            "{draft_debug}"
        );
        assert!(draft_debug.contains("***redacted***"), "{draft_debug}");
        assert!(!draft_debug.contains(sentinel));
    }

    // ---- K5: normalized-SQL fingerprint (introduced in schema v4) ----

    #[test]
    fn normalized_fingerprint_collapses_whitespace_and_case() {
        // Two trivial variants of the SAME statement must share the normalized
        // fingerprint even though their exact-byte hashes differ.
        let mut a = draft();
        a.sql = "SELECT   *\nFROM  Orders WHERE Id = :id".to_owned();
        let mut b = draft();
        b.sql = "select * from orders where id = :id".to_owned();
        let ra = AuditRecord::chained_unsigned(&a, 1, GENESIS_HASH, "t".to_owned());
        let rb = AuditRecord::chained_unsigned(&b, 1, GENESIS_HASH, "t".to_owned());
        assert_eq!(ra.schema_version, AUDIT_SCHEMA_VERSION);
        assert!(ra.sql_normalized_sha256.starts_with("sha256:"));
        assert_eq!(
            ra.sql_normalized_sha256, rb.sql_normalized_sha256,
            "whitespace/case variants must share the normalized fingerprint"
        );
        assert_ne!(
            ra.sql_sha256, rb.sql_sha256,
            "the exact-byte hash must still distinguish the variants"
        );
    }

    #[test]
    fn normalized_fingerprint_is_hash_covered() {
        // The current chain hash must cover the normalized fingerprint: forging it
        // (e.g. to hide that a blocked attempt matched a known-bad statement)
        // must break verification.
        let mut r = AuditRecord::chained_unsigned(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
        );
        assert!(r.hash_is_valid());
        r.sql_normalized_sha256 = sha256_hex(b"something else");
        assert!(
            !r.hash_is_valid(),
            "tampered normalized fingerprint must fail verification"
        );
    }

    #[test]
    fn v3_records_still_verify_against_the_chain() {
        // A schema-3 record (no normalized fingerprint) written before the v4
        // bump must keep verifying byte-for-byte after the field is added.
        let d = draft();
        let sql_sha256 = sha256_hex(d.sql.as_bytes());
        let sql_preview = d.sql.chars().take(PREVIEW_LEN).collect::<String>();
        let agent_identity = d.subject.legacy_agent_identity();
        let entry_hash = compute_entry_hash_v3(
            1,
            "2026-06-01T00:00:00Z",
            &agent_identity,
            &d.subject,
            None,
            None,
            &d.tool,
            &sql_sha256,
            &sql_preview,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        let r = AuditRecord {
            schema_version: 3,
            seq: 1,
            timestamp: "2026-06-01T00:00:00Z".to_owned(),
            agent_identity,
            subject: d.subject.clone(),
            db_evidence: None,
            cancel: None,
            correlation: None,
            result_masking: None,
            observed_scn: None,
            verdict_certificate_core_hash: None,
            statement_digest: None,
            decisive_digest: None,
            revalidated_at: None,
            tool: d.tool.clone(),
            sql_sha256,
            sql_normalized_sha256: String::new(),
            sql_preview,
            danger_level: d.danger_level.clone(),
            decision: d.decision,
            rows_affected: d.rows_affected,
            outcome: d.outcome,
            failure: None,
            prev_hash: GENESIS_HASH.to_owned(),
            entry_hash,
            key_id: None,
            signature: None,
        };
        assert!(
            r.hash_is_valid(),
            "schema-3 records must keep verifying after the v4 field is added"
        );
    }

    #[test]
    fn pre_v4_json_without_field_deserializes() {
        // Older JSONL lines have no `sql_normalized_sha256`; #[serde(default)]
        // must let them deserialize (empty) so historical logs still load.
        let json = r#"{
            "schema_version": 3,
            "seq": 7,
            "timestamp": "2026-06-01T00:00:00Z",
            "agent_identity": "agent:agent-1",
            "subject": {"kind": "agent", "stable_id": "agent-1"},
            "tool": "oracle_query",
            "sql_sha256": "sha256:deadbeef",
            "sql_preview": "SELECT 1",
            "danger_level": "SAFE",
            "decision": "ALLOWED",
            "outcome": "SUCCEEDED",
            "prev_hash": "genesis",
            "entry_hash": "sha256:abc"
        }"#;
        let r: AuditRecord = serde_json::from_str(json).expect("legacy record deserializes");
        assert_eq!(r.schema_version, 3);
        assert_eq!(r.sql_normalized_sha256, "");
    }

    #[test]
    fn missing_schema_version_defaults_to_legacy_v1() {
        let json = r#"{
            "seq": 1,
            "timestamp": "2026-06-01T00:00:00Z",
            "agent_identity": "agent",
            "subject": {"kind": "unknown", "stable_id": "unknown"},
            "tool": "oracle_query",
            "sql_sha256": "sha256:deadbeef",
            "sql_preview": "SELECT 1",
            "danger_level": "SAFE",
            "decision": "ALLOWED",
            "outcome": "SUCCEEDED",
            "prev_hash": "genesis",
            "entry_hash": "sha256:abc"
        }"#;
        let r: AuditRecord = serde_json::from_str(json).expect("legacy record deserializes");
        assert_eq!(
            r.schema_version, 1,
            "absent schema_version must deserialize as legacy v1"
        );
    }

    #[test]
    fn subject_builders_preserve_identity_and_optional_auth_fields() {
        let subject = AuditSubject::new("oauth", "sub-123")
            .with_authn_method("mtls")
            .with_client_id("client-a")
            .with_thumbprint("sha256:thumb");
        assert_eq!(subject.kind, "oauth");
        assert_eq!(subject.stable_id, "sub-123");
        assert_eq!(subject.authn_method.as_deref(), Some("mtls"));
        assert_eq!(subject.client_id.as_deref(), Some("client-a"));
        assert_eq!(subject.thumbprint.as_deref(), Some("sha256:thumb"));
        assert_eq!(subject.legacy_agent_identity(), "oauth:sub-123");
    }

    #[test]
    fn unavailable_db_evidence_sets_stable_marker() {
        let evidence = DbEvidence::unavailable("privilege_denied");
        assert_eq!(
            evidence.availability.as_deref(),
            Some("db_evidence_unavailable:privilege_denied")
        );
        assert_eq!(evidence.session_user, None);
    }

    #[test]
    fn signing_key_debug_redacts_secret_material() {
        let sentinel = "do-not-print-this-signing-key-123";
        let key = SigningKey::new("kid", sentinel.as_bytes().to_vec()).expect("valid test key");
        let dbg = format!("{key:?}");
        assert!(dbg.contains("kid"), "{dbg}");
        assert!(dbg.contains("***redacted***"), "{dbg}");
        assert!(!dbg.contains(sentinel), "{dbg}");
    }

    #[test]
    fn versioned_hashes_cover_subject_and_db_evidence() {
        let mut d = draft();
        d.subject = AuditSubject::new("profile", "p1")
            .with_authn_method("password")
            .with_client_id("client-a")
            .with_thumbprint("sha256:a");
        d.db_evidence = Some(DbEvidence {
            grant_use: None,
            grant_request: None,
            availability: Some("captured".to_owned()),
            db_unique_name: Some("ORCL".to_owned()),
            service_name: Some("svc".to_owned()),
            instance_name: Some("inst".to_owned()),
            session_user: Some("APP".to_owned()),
            current_user: Some("APP".to_owned()),
            proxy_user: Some("PROXY".to_owned()),
            current_schema: Some("APP".to_owned()),
            sid: Some("1".to_owned()),
            serial_number: Some("2".to_owned()),
            client_identifier: Some("cid".to_owned()),
            module: Some("oraclemcp".to_owned()),
            action: Some("execute".to_owned()),
            database_role: Some("PRIMARY".to_owned()),
            open_mode: Some("READ WRITE".to_owned()),
            view_proofs: Vec::new(),
            custom_tool: None,
        });
        let sql_sha256 = sha256_hex(d.sql.as_bytes());
        let sql_normalized_sha256 = normalized_sql_sha256(&d.sql);
        let sql_preview = d.sql.chars().take(PREVIEW_LEN).collect::<String>();
        let agent_identity = d.subject.legacy_agent_identity();

        let v1 = compute_entry_hash_v1(
            1,
            "t",
            &agent_identity,
            &d.tool,
            &sql_sha256,
            &sql_preview,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        let v2 = compute_entry_hash_v2(
            1,
            "t",
            &agent_identity,
            &d.subject,
            d.db_evidence.as_ref(),
            d.cancel.as_ref(),
            &d.tool,
            &sql_sha256,
            &sql_preview,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        let v3 = compute_entry_hash_v3(
            1,
            "t",
            &agent_identity,
            &d.subject,
            d.db_evidence.as_ref(),
            d.cancel.as_ref(),
            &d.tool,
            &sql_sha256,
            &sql_preview,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        let v4 = compute_entry_hash_v4(
            1,
            "t",
            &agent_identity,
            &d.subject,
            d.db_evidence.as_ref(),
            d.cancel.as_ref(),
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            &sql_preview,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        let v5 = compute_entry_hash_v5(
            1,
            "t",
            &agent_identity,
            &d.subject,
            d.db_evidence.as_ref(),
            d.cancel.as_ref(),
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            &sql_preview,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        let v6 = compute_entry_hash_v6(
            1,
            "t",
            &agent_identity,
            &d.subject,
            d.db_evidence.as_ref(),
            d.cancel.as_ref(),
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            REDACTED_SQL_PREVIEW,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        assert_eq!(
            v1,
            "sha256:f558f5ec49672e00a35ba625e6a59f96b7a4de9ca62bcd76ced8268fcb7b97a4"
        );
        assert_eq!(
            v2,
            "sha256:9579160d2f4634da3f4271ee80e5448bb43f8a073c84c6d2d8150dfe11492577"
        );
        assert_eq!(
            v3,
            "sha256:0b211dddb35d19774d3cf4f4e7da2d5277492362d080b0b4b085615cf84fcff1"
        );
        assert_eq!(
            v4,
            "sha256:94a62a27d6d7885f100df103b7c5d9102d77e49b584d6b19e60da15eab54da96"
        );
        assert_eq!(
            v5,
            "sha256:9325c4557119ddb4978d4b826c83aa63191c03b6ab906419590c7ce21c2251d1"
        );
        for hash in [&v1, &v2, &v3, &v4, &v5, &v6] {
            assert!(hash.starts_with("sha256:"), "{hash}");
            assert_eq!(hash.len(), "sha256:".len() + 64, "{hash}");
        }
        assert_ne!(v1, v2, "schema v2 must add subject/evidence coverage");
        assert_ne!(v2, v3, "schema v3 must add expanded DB evidence coverage");
        assert_ne!(v3, v4, "schema v4 must add normalized-SQL coverage");
        assert_ne!(v4, v5, "schema v5 must adopt canonical framing");
        assert_ne!(v5, v6, "schema v6 must bind the redacted representation");

        let mut changed_subject = d.subject.clone();
        changed_subject.client_id = Some("client-b".to_owned());
        let changed_v4 = compute_entry_hash_v4(
            1,
            "t",
            &changed_subject.legacy_agent_identity(),
            &changed_subject,
            d.db_evidence.as_ref(),
            d.cancel.as_ref(),
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            &sql_preview,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        assert_ne!(v4, changed_v4, "structured subject fields are hash-covered");

        let mut changed_evidence = d.db_evidence.clone().expect("evidence");
        changed_evidence.proxy_user = Some("OTHER_PROXY".to_owned());
        let changed_evidence_v4 = compute_entry_hash_v4(
            1,
            "t",
            &agent_identity,
            &d.subject,
            Some(&changed_evidence),
            d.cancel.as_ref(),
            &d.tool,
            &sql_sha256,
            &sql_normalized_sha256,
            &sql_preview,
            &d.danger_level,
            d.decision,
            d.rows_affected,
            d.outcome,
            GENESIS_HASH,
        );
        assert_ne!(
            v4, changed_evidence_v4,
            "expanded DB evidence fields are hash-covered"
        );
    }

    #[test]
    fn v5_rows_affected_presence_is_injective_and_roundtrips() {
        let cases = [None, Some(0), Some(42), Some(u64::MAX)];
        let mut hashes = Vec::new();
        for rows_affected in cases {
            let mut d = draft();
            d.rows_affected = rows_affected;
            let record =
                signed_record_for_schema_with_draft(&d, AUDIT_SCHEMA_V5, 1, GENESIS_HASH, &key());
            let json = serde_json::to_string(&record).expect("serialize v5 record");
            let roundtrip: AuditRecord =
                serde_json::from_str(&json).expect("deserialize v5 record");
            assert_eq!(roundtrip.rows_affected, rows_affected);
            assert!(roundtrip.hash_is_valid());
            assert!(roundtrip.signature_is_valid(&key()));
            hashes.push(record.entry_hash);
        }
        for left in 0..hashes.len() {
            for right in (left + 1)..hashes.len() {
                assert_ne!(
                    hashes[left], hashes[right],
                    "distinct rows_affected values must have distinct v5 hashes"
                );
            }
        }
    }

    #[test]
    fn v5_rows_affected_tamper_fails_hash_then_mac_after_recompute() {
        use crate::{BrokenReason, VerifyOutcome, verify_records};

        let signing_key = key();
        let record = signed_record_for_schema_with_draft(
            &draft(),
            AUDIT_SCHEMA_V5,
            1,
            GENESIS_HASH,
            &signing_key,
        );
        let mut edited = record.clone();
        edited.rows_affected = Some(u64::MAX);
        assert!(!edited.hash_is_valid());
        assert!(
            edited.signature_is_valid(&signing_key),
            "the old MAC still covers the stored old hash until the attacker recomputes it"
        );
        assert!(matches!(
            verify_records(&[edited.clone()], std::slice::from_ref(&signing_key)),
            VerifyOutcome::Broken {
                reason: BrokenReason::HashMismatch,
                ..
            }
        ));

        edited.entry_hash = compute_entry_hash_v5(
            edited.seq,
            &edited.timestamp,
            &edited.agent_identity,
            &edited.subject,
            edited.db_evidence.as_ref(),
            edited.cancel.as_ref(),
            &edited.tool,
            &edited.sql_sha256,
            &edited.sql_normalized_sha256,
            &edited.sql_preview,
            &edited.danger_level,
            edited.decision,
            edited.rows_affected,
            edited.outcome,
            &edited.prev_hash,
        );
        assert!(edited.hash_is_valid());
        assert!(!edited.signature_is_valid(&signing_key));
        assert!(matches!(
            verify_records(&[edited], std::slice::from_ref(&signing_key)),
            VerifyOutcome::Broken {
                reason: BrokenReason::SignatureMismatch,
                ..
            }
        ));
    }

    #[test]
    fn v5_canonical_hash_covers_every_serialized_semantic_field() {
        let mut d = draft();
        d.subject = AuditSubject::new("oauth", "subject")
            .with_authn_method("mtls")
            .with_client_id("client")
            .with_thumbprint("sha256:thumb");
        d.db_evidence = Some(DbEvidence {
            grant_use: None,
            grant_request: None,
            availability: Some("captured".to_owned()),
            db_unique_name: Some("ORCL".to_owned()),
            service_name: Some("svc".to_owned()),
            instance_name: Some("inst".to_owned()),
            session_user: Some("APP".to_owned()),
            current_user: Some("APP".to_owned()),
            proxy_user: Some("PROXY".to_owned()),
            current_schema: Some("APP".to_owned()),
            sid: Some("1".to_owned()),
            serial_number: Some("2".to_owned()),
            client_identifier: Some("cid".to_owned()),
            module: Some("oraclemcp".to_owned()),
            action: Some("execute".to_owned()),
            database_role: Some("PRIMARY".to_owned()),
            open_mode: Some("READ WRITE".to_owned()),
            view_proofs: Vec::new(),
            custom_tool: None,
        });
        d.cancel = Some(AuditCancel::new("User", "session_delete"));
        d.rows_affected = Some(7);
        let base =
            signed_record_for_schema_with_draft(&d, AUDIT_SCHEMA_V5, 1, GENESIS_HASH, &key());

        for index in 0..3 {
            assert_v5_mutation_breaks(&base, "subject optional", |record| match index {
                0 => record.subject.authn_method = None,
                1 => record.subject.client_id = None,
                2 => record.subject.thumbprint = None,
                _ => unreachable!(),
            });
        }
        assert_v5_mutation_breaks(&base, "schema_version", |record| record.schema_version = 4);
        assert_v5_mutation_breaks(&base, "seq", |record| record.seq += 1);
        assert_v5_mutation_breaks(&base, "timestamp", |record| record.timestamp.push('x'));
        assert_v5_mutation_breaks(&base, "agent_identity", |record| {
            record.agent_identity.push('x');
        });
        assert_v5_mutation_breaks(&base, "subject kind", |record| {
            record.subject.kind.push('x')
        });
        assert_v5_mutation_breaks(&base, "subject stable_id", |record| {
            record.subject.stable_id.push('x');
        });
        assert_v5_mutation_breaks(&base, "db_evidence", |record| record.db_evidence = None);
        for index in 0..15 {
            assert_v5_mutation_breaks(&base, "database evidence optional", |record| {
                let evidence = record.db_evidence.as_mut().expect("fixture evidence");
                match index {
                    0 => evidence.availability = None,
                    1 => evidence.db_unique_name = None,
                    2 => evidence.service_name = None,
                    3 => evidence.instance_name = None,
                    4 => evidence.session_user = None,
                    5 => evidence.current_user = None,
                    6 => evidence.proxy_user = None,
                    7 => evidence.current_schema = None,
                    8 => evidence.sid = None,
                    9 => evidence.serial_number = None,
                    10 => evidence.client_identifier = None,
                    11 => evidence.module = None,
                    12 => evidence.action = None,
                    13 => evidence.database_role = None,
                    14 => evidence.open_mode = None,
                    _ => unreachable!(),
                }
            });
        }
        assert_v5_mutation_breaks(&base, "cancel", |record| record.cancel = None);
        assert_v5_mutation_breaks(&base, "tool", |record| record.tool.push('x'));
        assert_v5_mutation_breaks(&base, "sql_sha256", |record| record.sql_sha256.push('x'));
        assert_v5_mutation_breaks(&base, "sql_normalized_sha256", |record| {
            record.sql_normalized_sha256.push('x');
        });
        assert_v5_mutation_breaks(&base, "sql_preview", |record| record.sql_preview.push('x'));
        assert_v5_mutation_breaks(&base, "danger_level", |record| {
            record.danger_level.push('x')
        });
        assert_v5_mutation_breaks(&base, "decision", |record| {
            record.decision = AuditDecision::Blocked;
        });
        assert_v5_mutation_breaks(&base, "rows_affected presence", |record| {
            record.rows_affected = None;
        });
        assert_v5_mutation_breaks(&base, "rows_affected value", |record| {
            record.rows_affected = Some(u64::MAX);
        });
        assert_v5_mutation_breaks(&base, "outcome", |record| {
            record.outcome = AuditOutcome::Failed;
        });
        assert_v5_mutation_breaks(&base, "prev_hash", |record| record.prev_hash.push('x'));

        // key_id and signature are the unchanged MAC envelope rather than
        // entry-hash content. The verifier still fails closed when either is
        // removed.
        let mut missing_key_id = base.clone();
        missing_key_id.key_id = None;
        assert!(matches!(
            crate::verify_records(&[missing_key_id], &[key()]),
            crate::VerifyOutcome::Broken {
                reason: crate::BrokenReason::Unsigned,
                ..
            }
        ));
        let mut missing_signature = base;
        missing_signature.signature = None;
        assert!(matches!(
            crate::verify_records(&[missing_signature], &[key()]),
            crate::VerifyOutcome::Broken {
                reason: crate::BrokenReason::SignatureMismatch,
                ..
            }
        ));
    }

    /// Every `AuditDecision`, exhaustively. The `match` is the point: it is in
    /// the defining crate, so `#[non_exhaustive]` does not apply and adding a
    /// variant fails to compile here until it is listed. A hand-written list
    /// silently skips new variants — which is exactly what happened to
    /// `HeldUncommitted` below (bead H12, plan §30.4 item 8).
    const fn all_decisions() -> [AuditDecision; 3] {
        let all = [
            AuditDecision::Allowed,
            AuditDecision::StepUpRequired,
            AuditDecision::Blocked,
        ];
        // Exhaustiveness guard: extend `all` when this stops compiling.
        const fn assert_exhaustive(decision: AuditDecision) -> u8 {
            match decision {
                AuditDecision::Allowed => 0,
                AuditDecision::StepUpRequired => 1,
                AuditDecision::Blocked => 2,
            }
        }
        let _ = assert_exhaustive(AuditDecision::Allowed);
        all
    }

    /// Every `AuditOutcome`, exhaustively. Same contract as `all_decisions`.
    const fn all_outcomes() -> [AuditOutcome; 8] {
        let all = [
            AuditOutcome::Pending,
            AuditOutcome::Succeeded,
            AuditOutcome::Failed,
            AuditOutcome::RolledBack,
            AuditOutcome::DiscardedUncommitted,
            AuditOutcome::CommitInDoubt,
            AuditOutcome::UnknownDiscarded,
            AuditOutcome::HeldUncommitted,
        ];
        // Exhaustiveness guard: extend `all` when this stops compiling.
        const fn assert_exhaustive(outcome: AuditOutcome) -> u8 {
            match outcome {
                AuditOutcome::Pending => 0,
                AuditOutcome::Succeeded => 1,
                AuditOutcome::Failed => 2,
                AuditOutcome::RolledBack => 3,
                AuditOutcome::DiscardedUncommitted => 4,
                AuditOutcome::CommitInDoubt => 5,
                AuditOutcome::UnknownDiscarded => 6,
                AuditOutcome::HeldUncommitted => 7,
            }
        }
        let _ = assert_exhaustive(AuditOutcome::Pending);
        all
    }

    #[test]
    fn v5_enum_tags_are_stable_and_unique() {
        assert_eq!(
            [
                canonical_decision_tag(AuditDecision::Allowed),
                canonical_decision_tag(AuditDecision::StepUpRequired),
                canonical_decision_tag(AuditDecision::Blocked),
            ],
            [0, 1, 2]
        );
        // Arc I added HeldUncommitted = 7 additively; the pinned list must name
        // it, or a tag change to the newest variant would go unnoticed.
        assert_eq!(
            [
                canonical_outcome_tag(AuditOutcome::Pending),
                canonical_outcome_tag(AuditOutcome::Succeeded),
                canonical_outcome_tag(AuditOutcome::Failed),
                canonical_outcome_tag(AuditOutcome::RolledBack),
                canonical_outcome_tag(AuditOutcome::DiscardedUncommitted),
                canonical_outcome_tag(AuditOutcome::CommitInDoubt),
                canonical_outcome_tag(AuditOutcome::UnknownDiscarded),
                canonical_outcome_tag(AuditOutcome::HeldUncommitted),
            ],
            [0, 1, 2, 3, 4, 5, 6, 7]
        );
    }

    /// Tags are what the canonical preimage actually hashes, so two variants
    /// sharing a tag would make two materially different audit records hash
    /// identically — a collision inside the tamper-evident chain.
    #[test]
    fn canonical_tags_are_injective_across_every_variant() {
        let decision_tags: Vec<u8> = all_decisions()
            .iter()
            .copied()
            .map(canonical_decision_tag)
            .collect();
        let mut unique = decision_tags.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            decision_tags.len(),
            "two AuditDecision variants share a canonical tag: {decision_tags:?}"
        );

        let outcome_tags: Vec<u8> = all_outcomes()
            .iter()
            .copied()
            .map(canonical_outcome_tag)
            .collect();
        let mut unique = outcome_tags.clone();
        unique.sort_unstable();
        unique.dedup();
        assert_eq!(
            unique.len(),
            outcome_tags.len(),
            "two AuditOutcome variants share a canonical tag: {outcome_tags:?}"
        );
    }

    /// Plan §30.4 item 8, second half. The v5+ preimage frames every
    /// variable-length field and hashes these enums as numeric tags, so a
    /// prefix relation cannot corrupt it — but the same variant names are
    /// rendered as text on unframed surfaces (serde output, structured logs,
    /// the refusal corpus, CEF export). A name that prefixes another is
    /// ambiguous the moment one of those surfaces concatenates without a
    /// delimiter, so keep the names mutually non-prefixing.
    #[test]
    fn no_variant_name_prefixes_another() {
        fn assert_no_prefix(names: &[String], enum_name: &str) {
            for (i, left) in names.iter().enumerate() {
                for (j, right) in names.iter().enumerate() {
                    if i == j {
                        continue;
                    }
                    assert!(
                        !right.starts_with(left.as_str()),
                        "{enum_name}: {left:?} is a prefix of {right:?}; \
                         these names are ambiguous on any unframed surface"
                    );
                }
            }
        }

        let debug_decisions: Vec<String> = all_decisions()
            .iter()
            .map(|value| format!("{value:?}"))
            .collect();
        assert_no_prefix(&debug_decisions, "AuditDecision Debug");
        let debug_outcomes: Vec<String> = all_outcomes()
            .iter()
            .map(|value| format!("{value:?}"))
            .collect();
        assert_no_prefix(&debug_outcomes, "AuditOutcome Debug");

        // The serialized (SCREAMING_SNAKE_CASE) names are the ones that reach
        // operators and SIEM pipelines; check them too, not just Debug.
        let serde_decisions: Vec<String> = all_decisions()
            .iter()
            .map(|value| serde_json::to_string(value).expect("decision serializes"))
            .collect();
        assert_no_prefix(&serde_decisions, "AuditDecision serde");
        let serde_outcomes: Vec<String> = all_outcomes()
            .iter()
            .map(|value| serde_json::to_string(value).expect("outcome serializes"))
            .collect();
        assert_no_prefix(&serde_outcomes, "AuditOutcome serde");
    }

    #[test]
    fn historical_record_rejects_uncommitted_custom_tool_evidence() {
        let d = AuditEntryDraft {
            db_evidence: Some(DbEvidence::default()),
            ..draft()
        };
        let key = key();
        let mut record =
            signed_record_for_schema_with_draft(&d, AUDIT_SCHEMA_V14, 1, GENESIS_HASH, &key);
        assert!(record.hash_is_valid() && record.signature_is_valid(&key));
        record.db_evidence.as_mut().unwrap().custom_tool = Some(AuditCustomTool {
            name: "app_increment".into(),
            closure_sha256: "a".repeat(64),
            quarantine: None,
        });
        assert!(!record.hash_is_valid());
    }

    #[test]
    fn mixed_v1_through_current_rotated_chain_verifies() {
        use crate::{VerifyOutcome, verify_records};

        let k1 = key();
        let k2 = SigningKey::new("k2", b"fedcba9876543210fedcba9876543210".to_vec())
            .expect("valid rotated key");
        let mut records = Vec::new();
        let mut prev_hash = GENESIS_HASH.to_owned();
        for schema_version in 1..=AUDIT_SCHEMA_VERSION {
            let signing_key = if schema_version <= 2 { &k1 } else { &k2 };
            let record = signed_record_for_schema(
                schema_version,
                u64::from(schema_version),
                &prev_hash,
                signing_key,
            );
            prev_hash.clone_from(&record.entry_hash);
            records.push(record);
        }
        assert_eq!(
            verify_records(&records, &[k1, k2]),
            VerifyOutcome::Ok {
                records: AUDIT_SCHEMA_VERSION as usize
            }
        );
    }

    #[test]
    fn failed_entry_records_error_class_and_ora_code_issue_45() {
        let mut failed = draft();
        failed.outcome = AuditOutcome::Failed;
        let failure = AuditFailureCause::new("SNAPSHOT_TOO_OLD", Some(1555), Some("OTHER"))
            .expect("category fields are safe tokens");
        let record = AuditRecord::chained_signed_correlated_with_observed_scn_and_certificate_core_hash_and_failure(
            &failed,
            1,
            GENESIS_HASH,
            "t1".to_owned(),
            &key(),
            None,
            None,
            None,
            Some(failure),
        );
        assert_eq!(
            record.failure.as_ref().map(AuditFailureCause::error_class),
            Some("SNAPSHOT_TOO_OLD")
        );
        assert_eq!(
            record
                .failure
                .as_ref()
                .and_then(AuditFailureCause::ora_code),
            Some(1555)
        );
        assert!(record.hash_is_valid());
        assert!(record.signature_is_valid(&key()));
    }

    #[test]
    fn tampered_failure_cause_breaks_chain() {
        let mut failed = draft();
        failed.outcome = AuditOutcome::Failed;
        let failure = AuditFailureCause::new("INVALID_ARGUMENTS", None, Some("OTHER"))
            .expect("category fields are safe tokens");
        let signing_key = key();
        let mut record = AuditRecord::chained_signed_correlated_with_observed_scn_and_certificate_core_hash_and_failure(
            &failed,
            1,
            GENESIS_HASH,
            "t1".to_owned(),
            &signing_key,
            None,
            None,
            None,
            Some(failure),
        );
        assert_eq!(
            crate::verify_records(&[record.clone()], std::slice::from_ref(&signing_key)),
            crate::VerifyOutcome::Ok { records: 1 }
        );
        record.failure.as_mut().expect("failure cause").error_class = "INTERNAL".to_owned();
        assert!(matches!(
            crate::verify_records(&[record], &[signing_key]),
            crate::VerifyOutcome::Broken {
                reason: crate::BrokenReason::HashMismatch,
                ..
            }
        ));
    }

    #[test]
    fn serialized_failure_cause_contains_only_typed_fields() {
        let mut failed = draft();
        failed.sql = "SELECT PRIVATE_COLUMN FROM SYNTHETIC_TABLE".to_owned();
        failed.outcome = AuditOutcome::Failed;
        let failure = AuditFailureCause::new("INVALID_ARGUMENTS", None, Some("OTHER"))
            .expect("category fields are safe tokens");
        let record = AuditRecord::chained_signed_correlated_with_observed_scn_and_certificate_core_hash_and_failure(
            &failed,
            1,
            GENESIS_HASH,
            "t1".to_owned(),
            &key(),
            None,
            None,
            None,
            Some(failure.clone()),
        );
        assert_eq!(record.failure, Some(failure));
        let serialized_cause = serde_json::to_value(record.failure.as_ref().unwrap())
            .expect("failure cause serializes");
        assert_eq!(
            serialized_cause,
            serde_json::json!({
                "error_class": "INVALID_ARGUMENTS",
                "reason_category": "OTHER"
            })
        );
    }

    #[test]
    fn failure_cause_rejects_free_text() {
        assert_eq!(
            AuditFailureCause::new("INVALID IDENTIFIER from SELECT secret_column", None, None),
            Err(AuditFailureCauseError::InvalidCategory)
        );
        assert_eq!(
            AuditFailureCause::new("INVALID_ARGUMENTS", None, Some("ORA-00904 secret_column")),
            Err(AuditFailureCauseError::InvalidCategory)
        );
        assert_eq!(
            AuditFailureCause::new("SELECT_PRIVATE_COLUMN_FROM_SECRET_TABLE", None, None),
            Err(AuditFailureCauseError::InvalidCategory)
        );
        assert_eq!(
            AuditFailureCause::new(
                "INVALID_ARGUMENTS",
                None,
                Some("SELECT_SECRET_COLUMN_FROM_SECRET_TABLE")
            ),
            Err(AuditFailureCauseError::InvalidCategory)
        );
    }

    #[test]
    fn grant_management_authenticates_action_mode_and_scope() {
        let k = key();
        let mut d = draft();
        d.db_evidence = Some(DbEvidence {
            grant_request: Some(AuditGrantRequest {
                action: "apply".into(),
                approval_mode: "self_confirmation".into(),
                scope_digest: "keyed-digest".into(),
            }),
            ..Default::default()
        });
        let record = AuditRecord::chained_signed(&d, 1, GENESIS_HASH, "t1".into(), &k);
        assert!(record.hash_is_valid() && record.signature_is_valid(&k));
        for change in 0..4 {
            let mut altered = record.clone();
            let req = altered
                .db_evidence
                .as_mut()
                .unwrap()
                .grant_request
                .as_mut()
                .unwrap();
            match change {
                0 => req.action = "preview".into(),
                1 => req.approval_mode = "human".into(),
                2 => req.scope_digest = "other".into(),
                _ => altered.schema_version = AUDIT_SCHEMA_V16,
            }
            assert!(!altered.hash_is_valid());
        }
    }

    #[test]
    fn grant_use_signs_each_count_digest_outcome_and_breach() {
        use oraclemcp_error::StatementOutcome;
        let k = key();
        let mut d = draft();
        let usage = AuditGrantUse {
            scope_digest: sha256_hex(b"scope"),
            statement_digest: sha256_hex(b"statement"),
            pre_count: Some(5),
            reserved_rows: Some(5),
            rows_affected: Some(6),
            outcome: StatementOutcome::RolledBack,
            breach: true,
        };
        d.db_evidence = Some(DbEvidence {
            grant_use: Some(usage.clone()),
            ..Default::default()
        });
        let record = AuditRecord::chained_signed(&d, 1, GENESIS_HASH, "t1".into(), &k);
        assert!(record.hash_is_valid() && record.signature_is_valid(&k));
        for field in 0..8 {
            let mut changed = record.clone();
            let evidence = changed.db_evidence.as_mut().unwrap();
            let usage = evidence.grant_use.as_mut().unwrap();
            match field {
                0 => usage.scope_digest = sha256_hex(b"other"),
                1 => usage.statement_digest = sha256_hex(b"other"),
                2 => usage.pre_count = None,
                3 => usage.reserved_rows = Some(6),
                4 => usage.rows_affected = Some(5),
                5 => usage.outcome = StatementOutcome::Committed,
                6 => usage.breach = false,
                _ => evidence.grant_use = None,
            }
            assert!(!changed.hash_is_valid(), "unsigned grant field {field}");
        }
        let mut old = signed_record_for_schema(15, 1, GENESIS_HASH, &k);
        assert!(old.hash_is_valid());
        old.db_evidence
            .get_or_insert_with(Default::default)
            .grant_use = Some(usage);
        assert!(!old.hash_is_valid());
    }

    #[test]
    fn view_proof_commitments_are_signed_and_cannot_be_injected_into_old_records() {
        let k = key();
        let mut d = draft();
        let proof = AuditViewProof {
            identity_hash: "sha256:identity".to_owned(),
            source_hash: Some("sha256:source".to_owned()),
            dependency_hash: "sha256:dependencies".to_owned(),
            basis: "trusted_source".to_owned(),
        };
        d.db_evidence = Some(DbEvidence {
            view_proofs: vec![proof.clone()],
            ..Default::default()
        });
        let record = AuditRecord::chained_signed(&d, 1, GENESIS_HASH, "t1".to_owned(), &k);
        assert!(record.hash_is_valid());
        assert!(record.signature_is_valid(&k));
        for field in 0..4 {
            let mut tampered = record.clone();
            let proof = &mut tampered.db_evidence.as_mut().unwrap().view_proofs[0];
            match field {
                0 => proof.identity_hash.push('x'),
                1 => proof.source_hash = None,
                2 => proof.dependency_hash.push('x'),
                _ => proof.basis = "owner_oracle_maintained".to_owned(),
            }
            assert!(!tampered.hash_is_valid(), "tampered proof field {field}");
        }
        d.db_evidence.as_mut().unwrap().view_proofs.clear();
        let mut old =
            signed_record_for_schema_with_draft(&d, AUDIT_SCHEMA_V12, 1, GENESIS_HASH, &k);
        assert!(old.hash_is_valid());
        assert!(old.signature_is_valid(&k));
        old.db_evidence.as_mut().unwrap().view_proofs.push(proof);
        assert!(!old.hash_is_valid(), "v12 did not sign the added proof");
    }

    #[test]
    fn previous_schema_version_still_verifies() {
        let signing_key = key();
        let record = signed_record_for_schema(AUDIT_SCHEMA_V11, 1, GENESIS_HASH, &signing_key);
        assert!(record.hash_is_valid());
        assert!(record.signature_is_valid(&signing_key));
        assert_eq!(
            crate::verify_records(&[record], &[signing_key]),
            crate::VerifyOutcome::Ok { records: 1 }
        );
    }

    #[test]
    fn v11_domain_label_changes_the_digest_and_old_chains_still_verify() {
        let d = draft();
        let k = key();
        // A v10 and a v11 entry over byte-identical content and position.
        let v10 = signed_record_for_schema_with_draft(&d, AUDIT_SCHEMA_V10, 7, GENESIS_HASH, &k);
        let v11 = signed_record_for_schema_with_draft(&d, AUDIT_SCHEMA_V11, 7, GENESIS_HASH, &k);

        // Each verifies under its own schema: the migration is real, the v10
        // (pre-domain-label) computation is preserved, so historical chains are
        // not silently broken.
        assert!(v10.hash_is_valid(), "pre-v11 records still verify");
        assert!(
            v11.hash_is_valid(),
            "v11 records verify under the labeled preimage"
        );

        // The explicit application-domain label makes the v11 preimage a
        // different message, so identical content hashes to a different entry
        // hash — that is domain separation being effective, not cosmetic.
        assert_ne!(
            v10.entry_hash, v11.entry_hash,
            "the v11 domain label must change the digest of identical content"
        );

        // The current constructor agrees with its versioned recomputation.
        let current = AuditRecord::chained_signed(&d, 7, GENESIS_HASH, "t7".to_owned(), &k);
        assert_eq!(current.schema_version, AUDIT_SCHEMA_VERSION);
        assert!(current.hash_is_valid());
        assert!(current.signature_is_valid(&k));
        assert_eq!(
            current.entry_hash,
            signed_record_for_schema_with_draft(&d, AUDIT_SCHEMA_VERSION, 7, GENESIS_HASH, &k)
                .entry_hash,
            "the constructor hash matches the versioned recomputation"
        );

        // A record tagged with an unknown future schema fails closed rather than
        // being accepted under some nearest computation.
        let mut future = current.clone();
        future.schema_version = AUDIT_SCHEMA_VERSION + 1;
        assert!(
            !future.hash_is_valid(),
            "an unknown schema version must fail closed"
        );
    }

    #[test]
    fn escape_json_line_separators_replaces_only_ls_ps_and_roundtrips() {
        // U+2028 / U+2029 embedded in a JSON string value are rewritten to their
        // ASCII escapes; everything else (including the structural JSON and other
        // multibyte UTF-8) is untouched, and the result decodes to the original.
        let raw = "{\"tool\":\"a\u{2028}b\u{2029}c\u{00e9}\u{2030}\"}";
        let escaped = escape_json_line_separators(raw.as_bytes().to_vec());
        let text = String::from_utf8(escaped).expect("escaped output is valid UTF-8");
        assert!(!text.contains('\u{2028}'), "raw LS must be gone: {text:?}");
        assert!(!text.contains('\u{2029}'), "raw PS must be gone: {text:?}");
        assert!(text.contains("\\u2028"), "LS replaced with ascii escape");
        assert!(text.contains("\\u2029"), "PS replaced with ascii escape");
        // U+2030 (PER MILLE) shares no bytes with the separators and stays raw;
        // U+00E9 is a two-byte char that must not be disturbed either.
        assert!(
            text.contains('\u{2030}'),
            "unrelated multibyte char preserved"
        );
        assert!(
            text.contains('\u{00e9}'),
            "unrelated multibyte char preserved"
        );
        // Still valid JSON that decodes to the identical value.
        let value: serde_json::Value = serde_json::from_str(&text).expect("valid JSON");
        assert_eq!(value["tool"], "a\u{2028}b\u{2029}c\u{00e9}\u{2030}");
        // A payload with no separators is returned unchanged (fast path).
        let plain = b"{\"tool\":\"ordinary\"}".to_vec();
        assert_eq!(escape_json_line_separators(plain.clone()), plain);
    }

    proptest! {
        #[test]
        fn v5_rows_affected_encoding_is_injective_before_hashing(
            left in any::<Option<u64>>(),
            right in any::<Option<u64>>(),
        ) {
            prop_assume!(left != right);
            let d = draft();
            prop_assert_ne!(v5_preimage_for(&d, left), v5_preimage_for(&d, right));
        }

        #[test]
        fn arbitrary_sql_is_replaced_by_fixed_v6_marker(sql in any::<String>()) {
            let mut d = draft();
            d.sql = sql.clone();
            let record = AuditRecord::chained_unsigned(&d, 1, GENESIS_HASH, "t".to_owned());
            prop_assert_eq!(record.schema_version, AUDIT_SCHEMA_VERSION);
            prop_assert_eq!(record.sql_preview.as_str(), REDACTED_SQL_PREVIEW);
            prop_assert_eq!(record.sql_sha256.as_str(), sha256_hex(sql.as_bytes()));
            prop_assert_eq!(
                record.sql_normalized_sha256.as_str(),
                normalized_sql_sha256(&sql)
            );
            prop_assert!(record.hash_is_valid());
        }
    }

    #[test]
    fn signed_record_verifies_under_its_key() {
        let r = AuditRecord::chained_signed(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
            &key(),
        );
        assert!(r.hash_is_valid());
        assert!(r.signature_is_valid(&key()));
        assert_eq!(r.key_id.as_deref(), Some("k1"));
        assert!(
            r.signature
                .as_deref()
                .is_some_and(|s| s.starts_with("hmac-sha256:"))
        );
    }

    #[test]
    fn wrong_key_fails_signature() {
        let r = AuditRecord::chained_signed(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
            &key(),
        );
        let attacker = SigningKey::new("k1", b"fedcba9876543210fedcba9876543210".to_vec())
            .expect("valid test key");
        assert!(
            !r.signature_is_valid(&attacker),
            "a record signed with one key must not verify under another"
        );
    }

    #[test]
    fn recompute_from_genesis_without_key_is_detected_by_mac() {
        // The forgery the bare hash chain cannot catch: an attacker edits a
        // record's content and recomputes entry_hash so hash_is_valid() passes.
        // Without the key they cannot produce a matching MAC.
        let mut forged = AuditRecord::chained_signed(
            &draft(),
            1,
            GENESIS_HASH,
            "2026-06-01T00:00:00Z".to_owned(),
            &key(),
        );
        // Forge the redacted field and recompute the (unkeyed) hash so the
        // bare-hash check would pass — but leave the old MAC in place. Recompute
        // under the record's current schema so the bare-hash check really
        // would pass; the MAC is what still catches the forgery.
        forged.sql_preview = "SELECT 1".to_owned();
        forged.entry_hash = compute_entry_hash_v12(
            forged.seq,
            &forged.timestamp,
            &forged.agent_identity,
            &forged.subject,
            forged.db_evidence.as_ref(),
            forged.cancel.as_ref(),
            forged.correlation.as_ref(),
            forged.result_masking.as_ref(),
            forged.observed_scn,
            forged.verdict_certificate_core_hash.as_deref(),
            &forged.tool,
            &forged.sql_sha256,
            &forged.sql_normalized_sha256,
            &forged.sql_preview,
            &forged.danger_level,
            forged.decision,
            forged.rows_affected,
            forged.outcome,
            &forged.prev_hash,
            forged.failure.as_ref(),
        );
        forged.entry_hash = bind_view_proofs_v13(&forged.entry_hash, forged.db_evidence.as_ref());
        forged.entry_hash = impact::bind_impact_v14(
            &forged.entry_hash,
            forged.statement_digest.as_deref(),
            forged.decisive_digest.as_deref(),
            forged.revalidated_at,
        );
        forged.entry_hash = bind_custom_tool_v15(&forged.entry_hash, forged.db_evidence.as_ref());
        forged.entry_hash = bind_grant_use_v16(&forged.entry_hash, forged.db_evidence.as_ref());
        forged.entry_hash = bind_grant_request_v17(&forged.entry_hash, forged.db_evidence.as_ref());
        assert!(
            forged.hash_is_valid(),
            "recompute-from-genesis defeats the bare hash chain"
        );
        assert!(
            !forged.signature_is_valid(&key()),
            "but the keyed MAC over the (now different) entry_hash must not verify"
        );
    }
}
