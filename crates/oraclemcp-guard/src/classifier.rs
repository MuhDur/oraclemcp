//! The fail-closed, engine-aware statement classifier (plan §5.3; bead P1-1 +
//! P1-1a..f). This is the safety spine: it replaces a fail-OPEN string
//! predicate with a staged, fail-CLOSED classifier.
//!
//! Pipeline (per call):
//! 0. **Session ownership** — caller-controlled transaction boundaries and
//!    non-allowlisted `ALTER SESSION` state changes are always `Forbidden`;
//!    only the server policy may reshape its transaction or security context.
//! 1. **Stage A** ([`stage_a`]) — operator allow-list (SHA-256 of exact
//!    statement bytes) → block-list (regex) → PL/SQL-block detector. (P1-1a)
//! 2. **Splitter** ([`analyze_batch`]) — a *lexer-based*, literal/quote-aware
//!    balance check: `;`/`BEGIN`/`END` inside `'…'`/`q'[…]'`/`N'…'`/`"…"` are
//!    never counted (they are single tokens), and a `BEGIN`/`END` desync makes
//!    the **whole batch `Forbidden`** (fail-closed). (P1-1c)
//! 3. **Stage B** ([`classify_statement`]) — parse pure SQL with `sqlparser`
//!    `OracleDialect` and map each `Statement` to a [`DangerLevel`] + required
//!    [`OperatingLevel`]; `DELETE`/`UPDATE` with no `WHERE` escalates to
//!    `Destructive`; `EXPLAIN PLAN` is `Guarded`. (P1-1b)
//! 4. **Purity consult** — a `SELECT` calling a user-defined function is
//!    `Guarded` **unless** the [`SideEffectOracle`] proves it `ProvenReadOnly`;
//!    for routine calls, absence of a write edge is `Unknown`, never `Safe`
//!    (P1-1e, R15). A UDF-free `SELECT` also consults `statement_purity` over
//!    its resolved
//!    base objects (the engine's trigger/VPD walk): a base object the engine
//!    proves `ProvenSideEffecting` escalates the `SELECT` to `Guarded`. The
//!    default classifier also treats statement-level `Unknown` as `Guarded`;
//!    only the explicit engine-free baseline can opt out when another
//!    fail-closed semantic proof governs admission.
//!
//! **Fail-closed law:** anything that does not parse, any PL/SQL block, any
//! desync, and any user-defined routine the engine cannot prove
//! `ProvenReadOnly` is classified ≥ `Guarded`. The batch danger is the max over
//! statements; any `Forbidden` sub-statement rejects the whole batch.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::ops::ControlFlow;
use std::sync::Arc;

use regex::Regex;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sqlparser::ast::{
    Assignment, AssignmentTarget, Expr, Function, FunctionArg, FunctionArgExpr,
    FunctionArgOperator, FunctionArguments, Ident, JsonPathElem, MergeAction, MergeUpdateExpr,
    MergeUpdateKind, OrderByKind, Query, Select, SelectItem, SetExpr, Statement, TableAlias,
    TableFactor, TableWithJoins, Visit, Visitor,
};
use sqlparser::dialect::OracleDialect;

use crate::shape_oracle::{StatementShapeOracle, fallback_read_analysis, fallback_read_statement};
use sqlparser::keywords::Keyword;
use sqlparser::parser::Parser;
use sqlparser::tokenizer::{Location, Token, TokenWithSpan, Tokenizer, Word};

use oraclemcp_error::ReasonCategory;

pub use crate::classifier_grammar::conditional_ddl_analysis_sql;
use crate::classifier_grammar::normalize_vector_embedding_for_parser;
use crate::edition_lifecycle::{EditionLifecycleParse, parse_edition_lifecycle_sql};
use crate::enforcement::alter_session_policy;
use crate::levels::{DangerLevel, LevelDecision, OperatingLevel, SessionLevelState};
use crate::purity::{
    AdmissionContext, ObjectRef, Purity, RoutineArgument, RoutineArgumentValue, RoutineEffect,
    RoutineIdentifier, RoutineRef, SideEffectOracle, UnknownOracle, admit,
};
use crate::resolver::{
    QuoteSemantics, RawName, RawNamePart, SemanticReadPlan, StatementRelation, StatementScope,
    SyntacticRole,
};

#[path = "classifier_query_blocks.rs"]
mod query_blocks;
pub use query_blocks::{
    MAX_BLOCK_DEPTH, MAX_PLANNED_RELATIONS, MAX_QUERY_BLOCKS, PlanMismatch,
    planned_relations_match_base_objects,
};

/// One redacted, immutable rule application recorded in a verdict certificate.
///
/// `construct` is selected solely from the certificate registry's fixed
/// allowlist. It is deliberately not the parser rendering, a reason string, an
/// object name, or any user-controlled text.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictDerivationStep {
    /// Redacted, registry-approved construct label.
    pub construct: String,
    /// Immutable certificate-registry identifier for the applied rule.
    pub rule_id: String,
}

/// A redacted witness for the exact statement and decision returned by one
/// [`Classifier::classify`] call.
///
/// This is a proof *of the decision already enforced by the guard*; it never
/// authorizes execution by itself. The response-side `bound_audit_hash` is
/// intentionally excluded from [`Self::core_hash`] to avoid a cycle with the
/// audit entry hash that covers the core hash.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerdictCertificate {
    /// SHA-256 of the exact statement bytes classified by the guard.
    pub stmt_digest: String,
    /// Required operating level, absent only for a forbidden verdict.
    pub level: Option<OperatingLevel>,
    /// Final risk verdict returned by this classification call.
    pub verdict: DangerLevel,
    /// Ordered, redacted derivation facts from the immutable registry.
    pub derivation: Vec<VerdictDerivationStep>,
    /// Guard package version plus immutable rule-registry generation.
    pub classifier_version: String,
    /// Oracle-observed SCN when a later execution path has one.
    pub observed_scn: Option<String>,
    /// Response-side binding to the durable audit entry, added only after a
    /// matching audit append and fsync succeeds.
    pub bound_audit_hash: Option<String>,
}

/// Why a certificate could not be bound to a persisted audit record.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum VerdictCertificateBindingError {
    /// The audit record describes different exact SQL bytes.
    SqlDigestMismatch,
    /// The audit record is missing this certificate's core hash, or contains a
    /// hash for a different certificate core.
    CoreHashMismatch,
    /// The purported audit entry hash is not the canonical SHA-256 wire form.
    InvalidAuditEntryHash,
}

/// Current immutable certificate registry generation.
pub const VERDICT_CERTIFICATE_REGISTRY_GENERATION: u16 = 1;

/// Classifier build and certificate-registry identity carried in every proof.
pub const VERDICT_CERTIFICATE_CLASSIFIER_VERSION: &str = concat!(
    env!("CARGO_PKG_NAME"),
    "/",
    env!("CARGO_PKG_VERSION"),
    ";registry=1"
);

const CERTIFICATE_CORE_HASH_DOMAIN: &str = "oraclemcp:verdict-certificate-core:v1\n";
const CERTIFICATE_TERMINAL_RULE_ID: &str = "R16";

// Oracle SQL has no square-bracket grouping grammar. Keep this deliberately
// small raw-byte budget before every lexer/parser pass: deeply nested malformed
// `[` input otherwise drives parser backtracking super-linearly before it can
// return a parse error.
const MAX_SQLPARSER_SQUARE_BRACKETS: usize = 8;

impl VerdictCertificate {
    fn from_decision(sql: &str, decision: &GuardDecision) -> Self {
        let mut derivation = decision.certificate_derivation.clone();
        derivation.push(VerdictDerivationStep {
            construct: terminal_verdict_construct(decision.danger).to_owned(),
            rule_id: CERTIFICATE_TERMINAL_RULE_ID.to_owned(),
        });
        VerdictCertificate {
            stmt_digest: oraclemcp_audit::sha256_hex(sql.as_bytes()),
            level: decision.required_level,
            verdict: decision.danger,
            derivation,
            classifier_version: VERDICT_CERTIFICATE_CLASSIFIER_VERSION.to_owned(),
            observed_scn: None,
            bound_audit_hash: None,
        }
    }

    /// Return a copy carrying an Oracle-observed SCN in the canonical decimal
    /// wire form. The SCN remains inside the core hash, so callers must make
    /// this update before persisting that hash to the audit record.
    #[must_use]
    pub fn with_observed_scn(mut self, observed_scn: Option<u64>) -> Self {
        self.observed_scn = observed_scn.map(|scn| scn.to_string());
        self
    }

    /// Bind this response projection to a persisted audit entry only when that
    /// entry attests to the same SQL digest and certificate core. Callers must
    /// treat an error as fail-closed: returning an unbound certificate (or a
    /// read result that relies on it) would make the proof unverifiable.
    ///
    /// The audit record stores [`Self::core_hash`], not the returned
    /// `bound_audit_hash`, to keep the two hash domains non-circular.
    pub fn bind_to_persisted_audit(
        mut self,
        audit_sql_sha256: &str,
        audit_certificate_core_hash: Option<&str>,
        audit_entry_hash: &str,
    ) -> Result<Self, VerdictCertificateBindingError> {
        if self.stmt_digest != audit_sql_sha256 {
            return Err(VerdictCertificateBindingError::SqlDigestMismatch);
        }
        let certificate_core_hash = self.core_hash();
        if audit_certificate_core_hash != Some(certificate_core_hash.as_str()) {
            return Err(VerdictCertificateBindingError::CoreHashMismatch);
        }
        if !is_canonical_sha256(audit_entry_hash) {
            return Err(VerdictCertificateBindingError::InvalidAuditEntryHash);
        }
        self.bound_audit_hash = Some(audit_entry_hash.to_owned());
        Ok(self)
    }

    /// Compute the domain-separated SHA-256 over the RFC-8785-compatible core
    /// JSON. The core has only ASCII strings, `null`, and arrays of fixed
    /// labels, so `serde_json`'s compact serialization of this lexicographically
    /// ordered struct is JCS-equivalent without accepting arbitrary JSON values.
    #[must_use]
    pub fn core_hash(&self) -> String {
        #[derive(Serialize)]
        struct CertificateCore<'a> {
            classifier_version: &'a str,
            derivation: &'a [VerdictDerivationStep],
            level: Option<OperatingLevel>,
            observed_scn: &'a Option<String>,
            stmt_digest: &'a str,
            verdict: DangerLevel,
        }

        let core = CertificateCore {
            classifier_version: &self.classifier_version,
            derivation: &self.derivation,
            level: self.level,
            observed_scn: &self.observed_scn,
            stmt_digest: &self.stmt_digest,
            verdict: self.verdict,
        };
        let canonical = serde_json::to_vec(&core)
            .expect("verdict certificate core contains only infallibly serializable fields");
        let mut payload = Vec::with_capacity(CERTIFICATE_CORE_HASH_DOMAIN.len() + canonical.len());
        payload.extend_from_slice(CERTIFICATE_CORE_HASH_DOMAIN.as_bytes());
        payload.extend_from_slice(&canonical);
        oraclemcp_audit::sha256_hex(&payload)
    }

    /// Convert this guard-owned witness into the audit leaf's closed,
    /// redaction-safe persistence grammar. This is deliberately fallible: a
    /// future classifier branch cannot smuggle a new free-form derivation label
    /// onto the audit or HTTP surfaces before the immutable registry is updated.
    pub fn audit_certificate(
        &self,
    ) -> Result<
        oraclemcp_audit::AuditVerdictCertificate,
        oraclemcp_audit::AuditVerdictCertificateError,
    > {
        use oraclemcp_audit::{
            AuditVerdict, AuditVerdictConstruct, AuditVerdictDerivationStep,
            AuditVerdictOperatingLevel, AuditVerdictRuleId,
        };

        let derivation =
            self.derivation
                .iter()
                .map(|step| {
                    let rule_id = match step.rule_id.as_str() {
                        "R15" => AuditVerdictRuleId::R15,
                        "R16" => AuditVerdictRuleId::R16,
                        _ => return Err(
                            oraclemcp_audit::AuditVerdictCertificateError::UnregisteredDerivation,
                        ),
                    };
                    let construct = match step.construct.as_str() {
                        "routine_calls:absent" => AuditVerdictConstruct::RoutineCallsAbsent,
                        "routine_purity:all_proven_read_only" => {
                            AuditVerdictConstruct::RoutinePurityAllProvenReadOnly
                        }
                        "routine_purity:unproven_present" => {
                            AuditVerdictConstruct::RoutinePurityUnprovenPresent
                        }
                        "final_verdict:SAFE" => AuditVerdictConstruct::FinalSafe,
                        "final_verdict:GUARDED" => AuditVerdictConstruct::FinalGuarded,
                        "final_verdict:DESTRUCTIVE" => AuditVerdictConstruct::FinalDestructive,
                        "final_verdict:FORBIDDEN" => AuditVerdictConstruct::FinalForbidden,
                        _ => return Err(
                            oraclemcp_audit::AuditVerdictCertificateError::UnregisteredDerivation,
                        ),
                    };
                    AuditVerdictDerivationStep::new(rule_id, construct)
                })
                .collect::<Result<Vec<_>, _>>()?;
        let level = self.level.map(|level| match level {
            OperatingLevel::ReadOnly => AuditVerdictOperatingLevel::ReadOnly,
            OperatingLevel::ReadWrite => AuditVerdictOperatingLevel::ReadWrite,
            OperatingLevel::Ddl => AuditVerdictOperatingLevel::Ddl,
            OperatingLevel::Admin => AuditVerdictOperatingLevel::Admin,
        });
        let verdict = match self.verdict {
            DangerLevel::Safe => AuditVerdict::Safe,
            DangerLevel::Guarded => AuditVerdict::Guarded,
            DangerLevel::Destructive => AuditVerdict::Destructive,
            DangerLevel::Forbidden => AuditVerdict::Forbidden,
        };
        oraclemcp_audit::AuditVerdictCertificate::new(
            self.classifier_version.clone(),
            derivation,
            level,
            self.observed_scn.clone(),
            self.stmt_digest.clone(),
            verdict,
        )
    }
}

fn is_canonical_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_hexdigit() && !byte.is_ascii_uppercase())
    })
}

fn terminal_verdict_construct(danger: DangerLevel) -> &'static str {
    match danger {
        DangerLevel::Safe => "final_verdict:SAFE",
        DangerLevel::Guarded => "final_verdict:GUARDED",
        DangerLevel::Destructive => "final_verdict:DESTRUCTIVE",
        DangerLevel::Forbidden => "final_verdict:FORBIDDEN",
    }
}

/// What the guard decided about a statement batch (before the level gate).
#[derive(Clone, Debug, Eq)]
pub struct GuardDecision {
    /// The batch danger tier (max over statements).
    pub danger: DangerLevel,
    /// The operating level required to run it, or `None` if `Forbidden`.
    pub required_level: Option<OperatingLevel>,
    /// Object/routine names the batch touches (best-effort).
    pub objects_affected: Vec<String>,
    /// A safer alternative to suggest to the agent, if any.
    pub safe_alternative: Option<String>,
    /// Human/audit explanation of the decision.
    pub reason: String,
    /// Machine-stable category of *why* this decision refused or level-gated the
    /// statement (K8), or `None` for an allowed/safe decision. Additive and
    /// observational — it never affects the danger tier or required level.
    pub reason_category: Option<ReasonCategory>,
    /// The specific construct that triggered a refusal, when the guard can name
    /// it (a marker keyword, the matched block pattern, `BEGIN/END`, …). Never
    /// contains bind values or secrets.
    pub offending_construct: Option<String>,
    /// Whether successful evaluation can persist an effect even when the
    /// surrounding transaction is rolled back. Such statements need explicit
    /// execution confirmation even on the rollback-default path.
    pub non_transactional_effect: bool,
    /// Whether the permanent effect sits in a top-level query and therefore
    /// occurs only when query rows are fetched. The generic execute path must
    /// not report this effect as completed without driving that fetch.
    pub query_effect_requires_fetch: bool,
    /// Always populated by public [`Classifier::classify`]. The raw classifier
    /// keeps it absent while it builds a decision so every public certificate
    /// is derived from the exact final decision, not an early approximation.
    verdict_certificate: Option<VerdictCertificate>,
    /// Internal redacted rule facts accumulated by the exact classification
    /// branches that ran. They are copied into the public certificate only
    /// after the final decision is fixed.
    certificate_derivation: Vec<VerdictDerivationStep>,
}

impl PartialEq for GuardDecision {
    fn eq(&self, other: &Self) -> bool {
        self.danger == other.danger
            && self.required_level == other.required_level
            && self.objects_affected == other.objects_affected
            && self.safe_alternative == other.safe_alternative
            && self.reason == other.reason
            && self.reason_category == other.reason_category
            && self.offending_construct == other.offending_construct
            && self.non_transactional_effect == other.non_transactional_effect
            && self.query_effect_requires_fetch == other.query_effect_requires_fetch
    }
}

impl GuardDecision {
    /// The redacted certificate produced by the same call that returned this
    /// decision. This accessor cannot be absent for public classifications.
    #[must_use]
    pub fn verdict_certificate(&self) -> &VerdictCertificate {
        self.verdict_certificate
            .as_ref()
            .expect("public Classifier::classify must attach a verdict certificate")
    }

    fn with_verdict_certificate(mut self, certificate: VerdictCertificate) -> Self {
        self.verdict_certificate = Some(certificate);
        self
    }

    /// Gate the decision against a session's operating level (wires P1-1 into
    /// the P0-7 level core): classification runs *before* the step-up gate, so
    /// the required level is known when compared to the session's current level.
    #[must_use]
    pub fn gate(&self, session: &SessionLevelState) -> LevelDecision {
        session.evaluate(self.required_level)
    }

    /// Set the K8 structured-reason fields fluently (category + the construct
    /// that triggered the refusal). Purely additive: it touches neither the
    /// danger tier nor the required level.
    #[must_use]
    fn categorized(mut self, category: ReasonCategory, offending: Option<String>) -> Self {
        self.reason_category = Some(category);
        self.offending_construct = offending;
        self
    }
}

/// Operator-curated classifier configuration. The allow-list and block-list are
/// the operator's responsibility; neither weakens the fail-closed law for
/// anything they do not explicitly name.
#[derive(Clone, Default)]
pub struct ClassifierConfig {
    /// SHA-256 (hex) of exact statement bytes that are pre-approved as `Safe`.
    allow_list: HashSet<String>,
    /// Regexes that, if matched, force `Forbidden`.
    block_patterns: Vec<Regex>,
    /// When set, a `SELECT`/`WITH` carrying a **qualified, paren-less** identifier
    /// in value/expression position whose qualifier has no exact relation/alias
    /// prefix exposed by the current or correlated scope is treated as an
    /// unproven callable and forced `≥ Guarded` (bead .102). Oracle invokes a
    /// zero-arg function with no parentheses (`SELECT app_admin.run_ddl FROM
    /// dual` *calls* `run_ddl`), which the `ident(`-only `user_defined_calls`
    /// scan never sees. Default `false`
    /// (backward-compatible); the served/strict gate opts in. Over-restriction is
    /// the only cost — an in-scope `alias.column` is never flagged, and an
    /// attacker cannot alias their way out (`FROM dual app_admin` rebinds
    /// `app_admin.run_ddl` to a *column* of `dual`, not the function).
    guard_unresolved_qualified_calls: bool,
}

impl ClassifierConfig {
    /// An empty config (no allow/block entries).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The fail-closed **served/strict** preset: enable the qualified paren-less
    /// callable guard (bead .102). [`Classifier::new`] and
    /// [`Classifier::default`] already tighten statement-level `Unknown` purity;
    /// pair this config with either constructor for the full served posture.
    #[must_use]
    pub fn served_strict() -> Self {
        Self::default().with_unresolved_qualified_calls_guarded()
    }

    /// Opt into treating a qualified, paren-less identifier whose root qualifier
    /// is not in scope as an unproven callable → `≥ Guarded` (bead .102). See
    /// [`ClassifierConfig::guard_unresolved_qualified_calls`].
    #[must_use]
    pub fn with_unresolved_qualified_calls_guarded(mut self) -> Self {
        self.guard_unresolved_qualified_calls = true;
        self
    }

    /// Pre-approve one exact statement as `Safe`.
    #[must_use]
    pub fn with_allow(mut self, sql: &str) -> Self {
        self.allow_list.insert(exact_sha256(sql));
        self
    }

    /// Add a block-list regex (matched against the raw text, case-insensitive
    /// by the caller's pattern). Invalid patterns are ignored.
    #[must_use]
    pub fn with_block_pattern(mut self, pattern: &str) -> Self {
        if let Ok(re) = Regex::new(pattern) {
            self.block_patterns.push(re);
        }
        self
    }
}

/// Hash exact SQL bytes for operator allow-list binding.
///
/// Oracle quoted identifiers and literals preserve both case and whitespace,
/// so normalizing either property can make distinct statements collide.
fn exact_sha256(sql: &str) -> String {
    let digest = Sha256::digest(sql.as_bytes());
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        out.push_str(&format!("{b:02x}"));
    }
    out
}

/// Reject malformed syntax that would exceed the bounded parser work budget.
///
/// This must precede all tokenizer calls. A lexer-based budget would leave an
/// adversarial malformed quote/bracket sequence free to consume unbounded lexer
/// or parser work before the budget is observable. Oracle has no square-bracket
/// grouping grammar, so count only syntax bytes: brackets in string literals or
/// comments are ordinary data and must not consume this budget.
fn exceeds_sqlparser_square_bracket_budget(sql: &str) -> bool {
    #[derive(Clone, Copy)]
    enum State {
        Code,
        String,
        QuotedIdentifier,
        QQuote(u8),
        LineComment,
        BlockComment,
    }

    let bytes = sql.as_bytes();
    let mut state = State::Code;
    let mut index = 0;
    let mut brackets = 0;
    while index < bytes.len() {
        match state {
            State::Code => match bytes[index] {
                b'q' | b'Q'
                    if bytes.get(index + 1) == Some(&b'\'') && bytes.get(index + 2).is_some() =>
                {
                    let delimiter = bytes[index + 2];
                    let terminator = match delimiter {
                        b'[' => b']',
                        b'(' => b')',
                        b'{' => b'}',
                        b'<' => b'>',
                        other => other,
                    };
                    state = State::QQuote(terminator);
                    index += 2;
                }
                b'\'' => state = State::String,
                b'"' => state = State::QuotedIdentifier,
                b'-' if bytes.get(index + 1) == Some(&b'-') => {
                    state = State::LineComment;
                    index += 1;
                }
                b'/' if bytes.get(index + 1) == Some(&b'*') => {
                    state = State::BlockComment;
                    index += 1;
                }
                b'[' => {
                    brackets += 1;
                    if brackets > MAX_SQLPARSER_SQUARE_BRACKETS {
                        return true;
                    }
                }
                _ => {}
            },
            State::String => {
                if bytes[index] == b'\'' {
                    if bytes.get(index + 1) == Some(&b'\'') {
                        index += 1;
                    } else {
                        state = State::Code;
                    }
                }
            }
            State::QuotedIdentifier => {
                if bytes[index] == b'"' {
                    if bytes.get(index + 1) == Some(&b'"') {
                        index += 1;
                    } else {
                        state = State::Code;
                    }
                }
            }
            State::QQuote(terminator)
                if bytes[index] == terminator && bytes.get(index + 1) == Some(&b'\'') =>
            {
                state = State::Code;
                index += 1;
            }
            State::QQuote(_) => {}
            State::LineComment if bytes[index] == b'\n' || bytes[index] == b'\r' => {
                state = State::Code;
            }
            State::BlockComment if bytes[index] == b'*' && bytes.get(index + 1) == Some(&b'/') => {
                state = State::Code;
                index += 1;
            }
            State::LineComment | State::BlockComment => {}
        }
        index += 1;
    }
    false
}

/// PL/SQL side-effect markers that force fail-closed handling (P1-1a).
const PLSQL_SIDE_EFFECT_MARKERS: &[&str] = &[
    "EXECUTE IMMEDIATE",
    "DBMS_SQL",
    "UTL_FILE",
    "UTL_HTTP",
    "UTL_TCP",
    "UTL_SMTP",
    "DBMS_VECTOR",
    "DBMS_SCHEDULER",
    "DBMS_JOB",
    "PRAGMA AUTONOMOUS_TRANSACTION",
];

/// Return the exact caller-controlled transaction boundary present in `sql`.
/// The Oracle tokenizer keeps literals, q-quotes, comments, and quoted
/// identifiers out of the bare-word stream, so data containing the text
/// `COMMIT` is not confused with executable transaction control. Comments and
/// whitespace between `SET` and `TRANSACTION` are intentionally ignored.
fn transaction_control_construct(sql: &str) -> Option<&'static str> {
    // Keep the classifier hot path cheap: most SQL contains none of these
    // words, so avoid a second Oracle-tokenizer pass unless a case-insensitive
    // byte prefilter finds a candidate. The tokenizer below remains the source
    // of truth and removes literal/comment/quoted-identifier false positives.
    let candidate = [
        b"COMMIT".as_slice(),
        b"ROLLBACK",
        b"SAVEPOINT",
        b"TRANSACTION",
    ]
    .iter()
    .any(|needle| {
        sql.as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    });
    if !candidate {
        return None;
    }

    let tokens = Tokenizer::new(&OracleDialect {}, sql).tokenize().ok()?;
    let mut previous_was_set = false;
    for token in &tokens {
        match token {
            Token::Whitespace(_) => continue,
            Token::Word(word) if word.quote_style.is_none() => {
                if previous_was_set && word.value.eq_ignore_ascii_case("TRANSACTION") {
                    return Some("SET TRANSACTION");
                }
                previous_was_set = word.value.eq_ignore_ascii_case("SET");
                if word.value.eq_ignore_ascii_case("COMMIT") {
                    return Some("COMMIT");
                }
                if word.value.eq_ignore_ascii_case("ROLLBACK") {
                    return Some("ROLLBACK");
                }
                if word.value.eq_ignore_ascii_case("SAVEPOINT") {
                    return Some("SAVEPOINT");
                }
            }
            _ => previous_was_set = false,
        }
    }
    None
}

/// A database-wide default-edition flip belongs only to the dedicated
/// operator executor. Detect the keywords as Oracle tokens, so comments and
/// whitespace cannot hide them and literals/quoted identifiers cannot forge
/// them. The syntax after `DATABASE` may include a database or PDB name; any
/// such form is refused before an operator allow-list or level gate is read.
fn is_operator_only_default_edition_flip(sql: &str) -> bool {
    let candidate = [
        b"ALTER".as_slice(),
        b"DATABASE".as_slice(),
        b"DEFAULT".as_slice(),
        b"EDITION".as_slice(),
    ]
    .iter()
    .all(|needle| {
        sql.as_bytes()
            .windows(needle.len())
            .any(|window| window.eq_ignore_ascii_case(needle))
    });
    if !candidate {
        return false;
    }

    let Ok(tokens) = Tokenizer::new(&OracleDialect {}, sql).tokenize() else {
        // Never let a tokenizer gap fall through to an exact operator allow-list.
        // This may over-refuse an unlexable string containing these four words;
        // the conservative direction is intentional for database-wide DDL.
        return true;
    };
    let tokens: Vec<&Token> = tokens
        .iter()
        .filter(|token| !matches!(token, Token::Whitespace(_)))
        .collect();
    let word_is = |index: usize, expected: &str| matches!(tokens.get(index), Some(Token::Word(word)) if word.quote_style.is_none() && word.value.eq_ignore_ascii_case(expected));

    for start in 0..tokens.len() {
        if !word_is(start, "ALTER") {
            continue;
        }
        let database = if word_is(start + 1, "PLUGGABLE") {
            start + 2
        } else {
            start + 1
        };
        if !word_is(database, "DATABASE") {
            continue;
        }
        for keyword in database + 1..tokens.len().saturating_sub(1) {
            if word_is(keyword, "DEFAULT") && word_is(keyword + 1, "EDITION") {
                return true;
            }
        }
    }
    false
}

/// Stage A outcome.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StageA {
    /// Operator allow-listed → clear to `Safe`.
    AllowListed,
    /// Block-list regex matched → `Forbidden`.
    BlockListed(String),
    /// Input is (or contains) a PL/SQL block → fail-closed handling.
    PlSqlBlock {
        /// Whether a dangerous side-effect marker was found.
        dangerous: bool,
    },
    /// Pure SQL → proceed to the splitter + Stage B.
    PureSql,
}

/// Canonicalize PL/SQL text for the Stage A marker scan: tokenize with the
/// Oracle dialect (so string/`q'[…]'`/quoted-identifier literals are single
/// tokens and their contents are never mistaken for keywords), drop all
/// whitespace **and comment** tokens (both are `Token::Whitespace(_)` —
/// `--`/`/* … */`), uppercase every *bare* word token, and join the
/// significant tokens with a single space. Every non-word significant token
/// (punctuation, operator, string/number/quoted-identifier literal) collapses
/// to a sentinel (`\u{1}`) that can never appear inside a marker, so two words
/// separated by punctuation (`EXECUTE; IMMEDIATE`) never read as adjacent.
///
/// This is what closes the headline evasion (oracle-rwjl.1): a comment, extra
/// space, tab, or newline wedged between the two keywords of a multi-word
/// marker (`EXECUTE/**/IMMEDIATE`, `PRAGMA  AUTONOMOUS_TRANSACTION`) used to
/// defeat the literal substring scan over the merely-uppercased source and
/// silently downgrade a Forbidden dynamic-SQL / autonomous-transaction block to
/// Guarded. The canonical form makes the two keywords adjacent again, so the
/// marker scan re-catches them. Tokenization failure (e.g. an unterminated
/// literal) is fail-closed: we fall back to the raw uppercase source so the
/// scan still sees whatever markers survived in the clear.
///
/// The result is space-padded on both ends so a marker is found whether it sits
/// at the start, middle, or end of the block.
fn canonical_marker_scan(upper_source: &str) -> String {
    let dialect = OracleDialect {};
    let Ok(tokens) = Tokenizer::new(&dialect, upper_source).tokenize() else {
        // Fail-closed: an untokenizable block falls back to the raw uppercase
        // text so the literal substring scan still runs against what survives.
        return format!(" {upper_source} ");
    };
    // Sentinel for any significant non-word token: a control char that can
    // never appear inside a marker, keeping punctuation-separated words apart.
    const SEP: &str = "\u{1}";
    let mut parts: Vec<String> = Vec::with_capacity(tokens.len());
    for token in &tokens {
        match token {
            // Whitespace AND comments (`--`, `/* */`) are token separators only.
            Token::Whitespace(_) => {}
            // A bare (un-quoted) word contributes its uppercase value; a quoted
            // identifier (`"EXECUTE"`) is data, never a keyword → sentinel.
            Token::Word(w) if w.quote_style.is_none() => {
                parts.push(w.value.to_ascii_uppercase());
            }
            _ => parts.push(SEP.to_owned()),
        }
    }
    format!(" {} ", parts.join(" "))
}

/// Extract the distinct **named bind placeholders** (`:name`) referenced by
/// `sql`, in first-appearance order, using the *same* fail-closed Oracle
/// tokenizer the classifier itself uses. This is a read-only projection of the
/// token stream — it NEVER participates in, and can never loosen, a
/// classification/enforcement decision; it only reports which bind identifiers a
/// body mentions so callers (e.g. custom-tool loading) can reject a definition
/// whose declared parameters do not match its binds *at load time* instead of on
/// every Oracle round trip.
///
/// Because the tokenizer treats string/`q'[…]'`/`n'…'` literals, `"quoted
/// identifiers"`, and `--` / `/* … */` comments as single opaque tokens, a colon
/// buried inside any of them can never register as a bind. PL/SQL assignment
/// (`:=`, `Token::Assignment`) and PostgreSQL-style casts (`::`,
/// `Token::DoubleColon`) are distinct tokens from a bare `Token::Colon`, so they
/// never register either. Only a `Token::Colon` *immediately* followed (no
/// intervening whitespace) by a bare, unquoted word is a named bind; positional
/// binds (`:1`) and quoted bind names (`:"X"`) are ignored because they cannot be
/// declared as simple identifier parameters.
///
/// Names are returned **uppercased** because Oracle bind names are
/// case-insensitive (`:Id` and `:ID` denote the same bind), so callers can do a
/// case-insensitive set comparison. Tokenization failure is fail-closed for the
/// caller: an empty set makes every declared parameter read as unmatched, so a
/// body the tokenizer cannot lex is rejected rather than silently accepted.
#[must_use]
pub fn named_bind_placeholders(sql: &str) -> Vec<String> {
    let dialect = OracleDialect {};
    let Ok(tokens) = Tokenizer::new(&dialect, sql).tokenize() else {
        return Vec::new();
    };
    let mut binds: Vec<String> = Vec::new();
    let mut after_colon = false;
    for token in &tokens {
        // A bind is a bare `:` glued to the very next token being an unquoted
        // word. `after_colon` is the previous token; recompute it for the next
        // iteration *before* the check so a word only counts when it directly
        // follows the colon (any intervening whitespace token clears the flag).
        if let Token::Word(w) = token
            && after_colon
            && w.quote_style.is_none()
        {
            let name = w.value.to_ascii_uppercase();
            if !binds.contains(&name) {
                binds.push(name);
            }
        }
        after_colon = matches!(token, Token::Colon);
    }
    binds
}

/// Statement-leading admin/DCL verb sequences that require `OperatingLevel::Admin`
/// (levels.rs:37 — "GRANT / REVOKE, ALTER USER/SYSTEM, cross-schema DCL"). These
/// are matched against the *canonicalized* token stream produced by
/// [`canonical_marker_scan`] — uppercased bare words joined by single spaces and
/// space-padded on both ends — and only when they sit at the **start** of the
/// statement (the canonical form begins with `" "` then the first token). Each
/// entry is therefore the leading-token sequence with a single trailing space, so
/// the match is WORD-BOUNDARED: `"GRANT "` matches `GRANT DBA TO scott` but never
/// a column/identifier whose name merely begins with the letters `GRANT`
/// (`GRANTED_FLAG` tokenizes to the single word `GRANTED_FLAG`, not `GRANT`), and
/// never a non-leading occurrence buried inside a larger statement. Quoted
/// identifiers and literals are already collapsed to a sentinel by
/// `canonical_marker_scan`, so they can never smuggle a keyword into this scan.
///
/// This is the fail-CLOSED admin floor for the parse-failure branch
/// (oracle-clgt.3): sqlparser 0.62 cannot parse most Oracle admin/DCL
/// (`GRANT DBA`, `ALTER USER … IDENTIFIED BY`, `ALTER SYSTEM/DATABASE/PROFILE`,
/// `AUDIT`/`NOAUDIT`, `CREATE/ALTER USER`, `ALTER ROLE`, …), and the old
/// parse-failure default under-levelled every one of them to `ReadWrite`, letting
/// a ReadWrite-elevated session run privilege-escalation DCL with no Admin
/// step-up. A leading admin verb here forces `Destructive` / `Admin` instead.
const LEADING_ADMIN_VERBS: &[&str] = &[
    "GRANT ",
    "REVOKE ",
    "AUDIT ",
    "NOAUDIT ",
    "CREATE USER ",
    "ALTER USER ",
    "DROP USER ",
    "CREATE ROLE ",
    "ALTER ROLE ",
    "DROP ROLE ",
    // Profiles govern login/password/resource policy for users. CREATE and DROP
    // need the same Admin floor as the already-covered ALTER PROFILE; treating
    // them as ordinary object DDL lets a DDL-only profile reshape account
    // security policy.
    "CREATE PROFILE ",
    "ALTER SYSTEM ",
    "ALTER DATABASE ",
    "ALTER PROFILE ",
    "DROP PROFILE ",
    // CREATE SCHEMA may embed GRANT statements. Whole-database and PDB
    // lifecycle statements require administrative database privileges and can
    // create, move, or delete data files; none belongs to the object-DDL tier.
    "CREATE SCHEMA ",
    "CREATE DATABASE ",
    "DROP DATABASE ",
    "CREATE PLUGGABLE DATABASE ",
    "ALTER PLUGGABLE DATABASE ",
    "DROP PLUGGABLE DATABASE ",
    // Audit and lockdown policies alter security posture rather than one
    // schema object. sqlparser does not reliably recognize the Oracle forms,
    // so preserve their Admin floor independently of parser success.
    "CREATE AUDIT POLICY ",
    "ALTER AUDIT POLICY ",
    "DROP AUDIT POLICY ",
    "CREATE LOCKDOWN PROFILE ",
    "ALTER LOCKDOWN PROFILE ",
    "DROP LOCKDOWN PROFILE ",
    "SET ROLE ",
    // FLASHBACK of an entire (pluggable) database is a server-wide point-in-time
    // rewind — strictly an Admin operation, not object DDL. The shorter
    // `FLASHBACK TABLE`/`FLASHBACK STANDBY …` forms stay at the Ddl floor below
    // (see LEADING_DDL_VERBS). The admin scan runs FIRST in the parse-failure
    // arm, so `FLASHBACK DATABASE` / `FLASHBACK PLUGGABLE DATABASE` resolve here
    // (Admin) before the broader leading `FLASHBACK ` Ddl match could fire.
    "FLASHBACK DATABASE ",
    "FLASHBACK PLUGGABLE DATABASE ",
];

/// Statement-leading object-level destructive DDL verb sequences that require
/// `OperatingLevel::Ddl` (levels.rs:36/115 — Destructive maps to the Ddl floor).
/// Matched against the *canonicalized* token stream produced by
/// [`canonical_marker_scan`] (uppercased bare words joined by single spaces,
/// space-padded), word-boundaried, and only at the statement-leading position —
/// exactly like [`LEADING_ADMIN_VERBS`].
///
/// sqlparser 0.62 cannot parse these irreversible Oracle DDL forms, so the
/// parse-failure branch of [`classify_statement`] used to under-level every one
/// of them to Guarded/ReadWrite — letting a ReadWrite-elevated session RENAME a
/// table, PURGE a table/recyclebin/tablespace, FLASHBACK a table back, or
/// (DIS)ASSOCIATE optimizer statistics with NO forced Ddl step-up, bypassing the
/// schema deny_ddl / guarded-destructive policy (oracle-j1ep.3). A leading DDL
/// verb here forces `Destructive` / `Ddl`. The trailing space enforces a word
/// boundary so a column/identifier whose name merely begins with these letters
/// (`PURGED_AT`, `RENAMED_FLAG`) never matches, and the leading-only anchor keeps
/// a non-leading occurrence (`SELECT billing.purge() FROM dual`) at Guarded.
const LEADING_DDL_VERBS: &[&str] = &[
    "RENAME ",
    "PURGE ",
    "FLASHBACK ",
    "ASSOCIATE STATISTICS ",
    "DISASSOCIATE STATISTICS ",
    // Object DDL that Oracle implicit-commits and that sqlparser 0.62 either
    // cannot parse (DROP SYNONYM/TABLESPACE/DIRECTORY) or parses to a variant the
    // pre-.84 catch-all under-levelled to ReadWrite (COMMENT ON, ANALYZE,
    // TRUNCATE). A leading `COMMENT `/`ANALYZE ` unambiguously names the DDL form —
    // no read statement starts with them — so, unlike the buried scan, matching
    // them at the statement-leading position never over-restricts a legitimate
    // read whose column merely happens to be named COMMENT/ANALYZE (bead
    // QA100 .84). `DROP ` here floors every non-account object DROP at Ddl; the
    // account/role DROPs (DROP USER / DROP ROLE) are resolved to Admin by the
    // admin scan that every caller runs FIRST.
    "COMMENT ",
    "ANALYZE ",
    "TRUNCATE ",
    "DROP ",
    // `ALTER SESSION` is intentionally excluded in `starts_with_ddl_verb`:
    // its safe-parameter policy owns its ReadWrite floor. Every other ALTER
    // form is object DDL unless the admin scan matched it first.
    "ALTER ",
    // Any leading `CREATE <object>` that reaches the parse-failure branch is an
    // unparseable object DDL form sqlparser 0.62 cannot handle (CREATE [OR
    // REPLACE] SYNONYM / DIRECTORY / TYPE / CONTEXT / MATERIALIZED VIEW / …).
    // Without this it under-levelled to Guarded/ReadWrite, the same fail-open
    // class as the RENAME/PURGE forms above (oracle-y54x.1). Admin-level CREATE
    // forms (CREATE USER / CREATE ROLE) are caught by the admin scan that runs
    // FIRST in the parse-failure arm, so they resolve to Admin before this
    // broader leading `CREATE ` match can fire. PL/SQL-bearing creates
    // (PROCEDURE/FUNCTION/PACKAGE/TRIGGER) are intercepted by Stage A and never
    // reach this branch; parseable creates (VIEW/TABLE/INDEX) are tiered Ddl by
    // Stage B.
    "CREATE ",
];

/// Stored-object kinds whose `CREATE` body carries PL/SQL; optional replacement
/// and edition qualifiers are parsed here, while pure DDL stays on Stage B.
const PLSQL_BEARING_CREATE_OBJECTS: &[&str] = &["PACKAGE ", "FUNCTION ", "PROCEDURE ", "TRIGGER "];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StoredUnitKind {
    PackageSpec,
    PackageBody,
    TypeBody,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StoredUnitCreate {
    kind: StoredUnitKind,
    /// Canonical token identity of the unit's unqualified object name. Quoted
    /// and unquoted names intentionally occupy distinct namespaces.
    end_name: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PackageSubprogramHeader {
    Declaration,
    AfterAsOrIs,
    AfterLanguage,
    PlSqlBody,
    CallSpec,
}

fn identifier_key(token: &Token) -> Option<String> {
    let Token::Word(word) = token else {
        return None;
    };
    Some(if word.quote_style.is_some() {
        format!("Q:{}", word.value)
    } else {
        format!("U:{}", word.value.to_ascii_uppercase())
    })
}

/// Recognize the stored declaration units whose member semicolons and final
/// named `END` belong to one `CREATE` statement. The result also captures the
/// unqualified object name so only the unit's real optional end-name is accepted
/// after the outer `END`; an arbitrary trailing keyword cannot masquerade as it.
///
/// Keep this token-aware. Comments and arbitrary whitespace are valid between
/// header keywords, while quoted identifiers and literals must never be
/// mistaken for `PACKAGE`, `TYPE`, or `BODY` keywords.
fn stored_unit_create(sql: &str) -> Option<StoredUnitCreate> {
    let Ok(tokens) = Tokenizer::new(&OracleDialect {}, sql).tokenize() else {
        return None;
    };
    let tokens: Vec<&Token> = tokens
        .iter()
        .filter(|token| !matches!(token, Token::Whitespace(_)))
        .collect();
    let bare_word_is = |idx: usize, expected: &str| {
        matches!(
            tokens.get(idx),
            Some(Token::Word(word))
                if word.quote_style.is_none() && word.value.eq_ignore_ascii_case(expected)
        )
    };

    if !bare_word_is(0, "CREATE") {
        return None;
    }
    let mut idx = 1;
    if bare_word_is(idx, "OR") {
        if !bare_word_is(idx + 1, "REPLACE") {
            return None;
        }
        idx += 2;
    }
    if bare_word_is(idx, "EDITIONABLE") || bare_word_is(idx, "NONEDITIONABLE") {
        idx += 1;
    }
    let kind = if bare_word_is(idx, "PACKAGE") {
        idx += 1;
        if bare_word_is(idx, "BODY") {
            idx += 1;
            StoredUnitKind::PackageBody
        } else {
            StoredUnitKind::PackageSpec
        }
    } else if bare_word_is(idx, "TYPE") && bare_word_is(idx + 1, "BODY") {
        idx += 2;
        StoredUnitKind::TypeBody
    } else {
        return None;
    };

    let mut end_name = identifier_key(tokens.get(idx).copied()?)?;
    if matches!(tokens.get(idx + 1), Some(Token::Period)) {
        end_name = identifier_key(tokens.get(idx + 2).copied()?)?;
    }
    Some(StoredUnitCreate { kind, end_name })
}

fn stored_unit_final_end(tokens: &[Token], unit: &StoredUnitCreate) -> Option<usize> {
    let significant: Vec<usize> = tokens
        .iter()
        .enumerate()
        .filter_map(|(idx, token)| (!matches!(token, Token::Whitespace(_))).then_some(idx))
        .collect();
    let mut pos = significant.len().checked_sub(1)?;
    if matches!(tokens.get(significant[pos]), Some(Token::Div)) {
        pos = pos.checked_sub(1)?;
    }
    if !matches!(tokens.get(significant[pos]), Some(Token::SemiColon)) {
        return None;
    }
    pos = pos.checked_sub(1)?;
    if identifier_key(tokens.get(significant[pos])?).as_ref() == Some(&unit.end_name) {
        pos = pos.checked_sub(1)?;
    }
    let end_idx = significant[pos];
    matches!(tokens.get(end_idx), Some(Token::Word(word))
        if word.quote_style.is_none() && word.value.eq_ignore_ascii_case("END"))
    .then_some(end_idx)
}

/// Whether the structural `END` matching `tokens[begin_idx]` is exactly the
/// stored unit's final terminator. This mirrors the analyzer's BEGIN/END and
/// END-IF/LOOP/CASE rules and deliberately ignores literals/comments/quoted
/// identifiers. It lets a PACKAGE BODY initialization section share the final
/// unit END without suppressing member or nested BEGIN depth.
fn begin_matches_final_end(tokens: &[Token], begin_idx: usize, final_end_idx: usize) -> bool {
    let mut depth = 0i64;
    let mut expecting_close = false;
    for (idx, token) in tokens
        .iter()
        .enumerate()
        .take(final_end_idx + 1)
        .skip(begin_idx)
    {
        match token {
            Token::Word(word) if word.quote_style.is_none() => {
                match word.value.to_ascii_uppercase().as_str() {
                    "BEGIN" => {
                        depth += 1;
                        expecting_close = false;
                    }
                    "IF" | "CASE" | "LOOP" => {
                        if !expecting_close {
                            depth += 1;
                        }
                        expecting_close = false;
                    }
                    "END" => {
                        depth -= 1;
                        match depth.cmp(&0) {
                            std::cmp::Ordering::Equal => return idx == final_end_idx,
                            std::cmp::Ordering::Less => return false,
                            std::cmp::Ordering::Greater => {}
                        }
                        expecting_close = true;
                    }
                    _ => expecting_close = false,
                }
            }
            Token::Whitespace(_) => {}
            _ => expecting_close = false,
        }
    }
    false
}

/// Recognize PL/SQL-bearing CREATE prefixes from the canonical token scan, so
/// Stage A and the DDL floor derive the same fact without changing public API.
/// Comments and line breaks between prefix words are separators, not syntax.
fn is_plsql_bearing_create(sql: &str) -> bool {
    if stored_unit_create(sql).is_some() {
        return true;
    }
    let upper = sql.trim_start().to_ascii_uppercase();
    let scan = canonical_marker_scan(&upper);
    let leading = scan.strip_prefix(' ').unwrap_or(&scan);
    let Some(mut suffix) = leading.strip_prefix("CREATE ") else {
        return false;
    };
    if let Some(rest) = suffix.strip_prefix("OR REPLACE ") {
        suffix = rest;
    }
    if let Some(rest) = suffix
        .strip_prefix("EDITIONABLE ")
        .or_else(|| suffix.strip_prefix("NONEDITIONABLE "))
    {
        suffix = rest;
    }
    PLSQL_BEARING_CREATE_OBJECTS
        .iter()
        .any(|object| suffix.starts_with(object))
}

/// Whether the (already-uppercased) statement text begins with an admin/DCL verb
/// requiring `OperatingLevel::Admin`. Runs over [`canonical_marker_scan`] so the
/// match is literal/quote-aware and word-boundaried (see [`LEADING_ADMIN_VERBS`]).
/// Used by the parse-failure branch of [`classify_statement`] so an unparseable
/// admin statement fails CLOSED to Admin rather than under-levelling to ReadWrite
/// (oracle-clgt.3).
fn starts_with_admin_verb(upper_source: &str) -> bool {
    let scan = canonical_marker_scan(upper_source);
    // `scan` is `" TOK1 TOK2 … "`; strip the leading pad so a leading verb sits
    // at offset 0 and the trailing space in each pattern enforces a word boundary.
    let leading = scan.strip_prefix(' ').unwrap_or(&scan);
    LEADING_ADMIN_VERBS.iter().any(|v| leading.starts_with(v))
}

/// Whether the (already-uppercased) statement text begins with an object-level
/// destructive DDL verb requiring `OperatingLevel::Ddl`. Runs over
/// [`canonical_marker_scan`] so the match is literal/quote-aware and
/// word-boundaried (see [`LEADING_DDL_VERBS`]). Used by the parse-failure branch
/// of [`classify_statement`], AFTER the admin-verb scan, so an unparseable
/// destructive DDL statement fails CLOSED to Destructive/Ddl rather than
/// under-levelling to Guarded/ReadWrite (oracle-j1ep.3).
fn starts_with_ddl_verb(upper_source: &str) -> bool {
    let scan = canonical_marker_scan(upper_source);
    // `scan` is `" TOK1 TOK2 … "`; strip the leading pad so a leading verb sits
    // at offset 0 and the trailing space in each pattern enforces a word boundary.
    let leading = scan.strip_prefix(' ').unwrap_or(&scan);
    // `ALTER SESSION SET …` is deliberately excluded: its safe-parameter policy
    // owns its existing ReadWrite floor. The admin scan runs before this function,
    // so its ALTER USER/SYSTEM/DATABASE/PROFILE/ROLE forms retain Admin.
    !leading.starts_with("ALTER SESSION ")
        && LEADING_DDL_VERBS.iter().any(|v| leading.starts_with(v))
}

/// Destructive / privilege / DML verbs that, when they appear at a NON-leading
/// position inside an *unparseable* single SQL segment, signal a buried second
/// statement smuggled in without a top-level `;` (whitespace / newline / SQL*Plus
/// `/` separated — e.g. `SELECT 1 FROM dual <nl> DROP TABLE t`). Space-padded so
/// the match over [`canonical_marker_scan`] is word-boundaried (the canonicalizer
/// collapses inter-keyword whitespace, so multi-word markers like `SET ROLE` /
/// `ASSOCIATE STATISTICS` match too).
///
/// This MUST stay symmetric with every verb the leading-position scans escalate
/// ([`LEADING_ADMIN_VERBS`] + [`LEADING_DDL_VERBS`]): a verb that fails closed
/// when leading but not when buried is an asymmetric fail-open (oracle-qo1v.1 —
/// the initial set omitted `SET ROLE`/`PURGE`/`FLASHBACK`/`(DIS)ASSOCIATE
/// STATISTICS`, letting `SELECT 1 FROM dual <nl> SET ROLE dba` slip through to
/// Guarded/ReadWrite). `SET` alone is deliberately NOT listed — it would
/// over-trigger on a benign buried `UPDATE … SET`; only the two-word `SET ROLE`
/// DCL form is dangerous, mirroring `LEADING_ADMIN_VERBS`.
const BURIED_DANGEROUS_VERBS: &[&str] = &[
    " GRANT ",
    " REVOKE ",
    " AUDIT ",
    " NOAUDIT ",
    " DROP ",
    " TRUNCATE ",
    " ALTER ",
    " CREATE ",
    " RENAME ",
    " UPDATE ",
    " DELETE ",
    " INSERT ",
    " MERGE ",
    " SET ROLE ",
    " PURGE ",
    " FLASHBACK ",
    " ASSOCIATE STATISTICS ",
    " DISASSOCIATE STATISTICS ",
    // These lead-only DDL forms must remain symmetric with the buried scan: an
    // unparseable `SELECT … <newline> COMMENT/ANALYZE …` is a stacked statement,
    // not a harmless read.
    " COMMENT ",
    " ANALYZE ",
];

/// Whether the canonical token stream of an unparseable single SQL segment
/// carries a destructive/privilege/DML verb at a NON-leading position. This is
/// the pure-SQL analog of the buried-`;` desync (`saw_buried_semicolon`) and the
/// trailing-SQL-after-`END` desync (`saw_top_level_after_block_close`): a no-`;`
/// batch leads with a benign `SELECT` (so the leading admin/DDL scans do not
/// fire) yet buries a `GRANT DBA`/`DROP`/`TRUNCATE`/no-WHERE `UPDATE`/… after it,
/// and would otherwise fall through to the Guarded/ReadWrite default. Failing
/// closed here keeps the `;`-vs-no-`;` forms symmetric (oracle-b6yl.1).
///
/// Only the INTERIOR is scanned: a statement's own LEADING verb (its legitimate
/// DML/DDL head — already tiered by the leading-verb scans or the Guarded
/// default) is stripped first, so a merely-unparseable but single legitimate
/// `UPDATE`/`MERGE`/… is not over-restricted to Forbidden.
fn has_buried_dangerous_verb(upper_source: &str) -> bool {
    let scan = canonical_marker_scan(upper_source);
    let leading = scan.strip_prefix(' ').unwrap_or(&scan); // "TOK1 TOK2 … "
    // The interior is everything from the space after the first token onward
    // (keeping that space so each pattern's leading space still word-boundaries).
    match leading.find(' ') {
        Some(sp) => {
            let interior = &leading[sp..];
            BURIED_DANGEROUS_VERBS.iter().any(|v| interior.contains(v))
        }
        None => false, // a single token — nothing buried
    }
}

/// Run Stage A: allow-list → block-list → PL/SQL-block detection.
#[must_use]
pub fn stage_a(sql: &str, config: &ClassifierConfig) -> StageA {
    // Skip the SHA-256 + hex hash entirely when there is nothing to match
    // against (the default: no operator-configured allow-list). An empty
    // set can never contain the digest, so this short-circuit is behavior-
    // identical yet removes the per-statement hashing cost on the hot path.
    if !config.allow_list.is_empty() && config.allow_list.contains(&exact_sha256(sql)) {
        return StageA::AllowListed;
    }
    for re in &config.block_patterns {
        if re.is_match(sql) {
            return StageA::BlockListed(re.as_str().to_owned());
        }
    }
    let upper = sql.trim_start().to_ascii_uppercase();
    // Scan a canonicalized (comment-stripped, whitespace-collapsed, token-aware)
    // form so a comment/space/tab/newline wedged between the two keywords of a
    // multi-word marker cannot split it and evade the fail-closed scan
    // (oracle-rwjl.1). Single-token markers (DBMS_SQL/UTL_FILE/…) match either
    // way; they contain no internal whitespace.
    let scan = canonical_marker_scan(&upper);
    // Only PL/SQL-bearing CREATE forms take the fail-closed PL/SQL-block path;
    // pure-DDL replace forms fall through so Stage B / the DDL floor tiers them
    // Destructive/Ddl rather than under-levelling them to Guarded/ReadWrite (see
    // [`PLSQL_BEARING_CREATE_OBJECTS`] — oracle-y54x.1).
    // A PL/SQL-bearing `CREATE [OR REPLACE] <object>` REPLACES a stored object
    // and is DDL. Tracked separately from the anonymous-block detectors so the
    // `Classifier::classify` caller can floor it at `OperatingLevel::Ddl`
    // (oracle-p0d6) — the same object-clobbering-replace fail-open-tier fix
    // oracle-y54x.1 applied to the pure-DDL create forms — while leaving an
    // anonymous `DECLARE`/`BEGIN` block at its body-derived `ReadWrite` floor.
    let plsql_create = is_plsql_bearing_create(sql);
    let starts_block = upper.starts_with("DECLARE")
        || upper.starts_with("BEGIN")
        || sql.trim() == "/"
        || plsql_create;
    let dangerous = PLSQL_SIDE_EFFECT_MARKERS.iter().any(|m| scan.contains(m));
    if starts_block || dangerous {
        return StageA::PlSqlBlock { dangerous };
    }
    StageA::PureSql
}

/// The lexer-level shape of a batch (P1-1c).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BatchShape {
    /// Whether `BEGIN`/`END`/`CASE`/`IF`/`LOOP` nesting balanced (returned to 0
    /// and never went negative). A desync means a hidden boundary → `Forbidden`.
    pub balanced: bool,
    /// Whether any PL/SQL block keyword (`BEGIN`/`DECLARE`) was seen.
    pub has_plsql_block: bool,
    /// Count of depth-0 statements (non-empty segments between `;` boundaries).
    pub statement_count: usize,
    /// Whether a `;` was seen at block depth > 0. In a *pure-SQL* batch (StageA
    /// returned `PureSql`, i.e. no PL/SQL block) this is always a desync: a `;`
    /// can only legitimately nest inside a real `BEGIN`/`DECLARE` block, so a
    /// buried `;` here means a keyword-collision identifier or an unbalanced SQL
    /// `CASE`/`IF`/`LOOP` swallowed a real top-level boundary. The pure-SQL
    /// caller forces `Forbidden` on this (oracle-73t1.1 / oracle-73t1.5). The
    /// internal `has_plsql_block` flag is NOT trusted for this decision because a
    /// bare `BEGIN`/`DECLARE` used as a SQL alias falsely flips it.
    pub saw_buried_semicolon: bool,
    /// Whether — after a PL/SQL block body has *opened* (a `BEGIN` drove depth to
    /// ≥ 1) and its `END` returned depth to 0 — any further *significant*
    /// top-level token (a word/punctuation/literal that is not the SQL*Plus `/`
    /// run terminator, a statement-terminating `;`, whitespace, or a comment)
    /// appears at depth 0. This is the trailing-SQL-after-`END` signature
    /// (oracle-lokg.1): `BEGIN NULL; END; GRANT DBA TO scott` parses as a single
    /// balanced anonymous block to the depth counter, so the trailing
    /// `GRANT`/`DROP`/`TRUNCATE` would be silently dropped from classification and
    /// run with no Admin/DDL step-up. The `StageA::PlSqlBlock` caller forces
    /// `Forbidden` on this. Unlike `has_plsql_block`, this only arms once a real
    /// block body opened and closed, so a leading `DECLARE … ;` section (which
    /// sets `has_plsql_block` but never raises depth) can never falsely trip it.
    pub saw_top_level_after_block_close: bool,
}

/// Tokenize with the Oracle dialect (so `'…'`/`q'[…]'`/`N'…'`/`"…"` are single
/// tokens) and compute the batch shape. Literal-embedded `;`/`BEGIN`/`END` are
/// never counted because they are inside a single string/identifier token.
#[must_use]
pub fn analyze_batch(sql: &str) -> BatchShape {
    if let Some(analysis) = conditional_ddl_analysis_sql(sql) {
        let shape = analyze_batch_inner(&analysis);
        if shape.balanced && shape.statement_count == 1 {
            return shape;
        }
    }
    analyze_batch_inner(sql)
}

fn analyze_batch_inner(sql: &str) -> BatchShape {
    let dialect = OracleDialect {};
    let Ok(tokens) = Tokenizer::new(&dialect, sql).tokenize() else {
        // Tokenization failure (e.g. an unterminated literal) is fail-closed:
        // report imbalance so the orchestrator treats the batch as Forbidden.
        return BatchShape {
            balanced: false,
            has_plsql_block: false,
            statement_count: 0,
            saw_buried_semicolon: false,
            saw_top_level_after_block_close: false,
        };
    };
    // Stored package/type units have an implicit outer scope: member declaration
    // semicolons are internal, and the unit-closing END balances that scope
    // without a matching executable BEGIN. This is equally true of package
    // specifications, package bodies, and type bodies.
    let stored_unit = stored_unit_create(sql);
    let stored_unit_final_end = stored_unit
        .as_ref()
        .and_then(|unit| stored_unit_final_end(&tokens, unit));
    let is_package_body = stored_unit
        .as_ref()
        .is_some_and(|unit| unit.kind == StoredUnitKind::PackageBody);
    let mut depth: i64 = i64::from(stored_unit.is_some());
    let mut went_negative = false;
    let mut has_plsql_block = false;
    let mut segment_has_content = false;
    let mut statement_count = 0usize;
    // A `;` seen while `depth > 0`. In pure SQL (StageA::PureSql) a `;` is
    // *always* a top-level statement terminator — it never legitimately nests
    // inside a `CASE`/`IF`/`LOOP` expression. A buried `;` in that context means
    // the depth counter was inflated by a keyword-collision identifier (e.g.
    // `SELECT 1 AS loop FROM dual; DROP TABLE orders; END;`) or an unbalanced SQL
    // `CASE` (`SELECT CASE WHEN 1=1 THEN 1 FROM dual ; DROP TABLE t END`),
    // swallowing the real top-level `;` boundary and letting a trailing `END`
    // rebalance the batch to a single Guarded statement. We surface it on
    // `BatchShape` so the pure-SQL caller can fire the fail-closed desync law
    // (oracle-73t1.1 / oracle-73t1.5).
    let mut saw_buried_semicolon = false;
    // Trailing-SQL-after-`END` tracking (oracle-lokg.1). `block_body_opened`
    // arms once a `BEGIN` drives depth to ≥ 1 (a *real* anonymous-block body,
    // not a leading `DECLARE` section, which never raises depth). Once such a
    // body's `END` returns depth to 0, any further significant top-level token
    // (not the SQL*Plus `/` terminator, a statement `;`, whitespace, or a
    // comment) is trailing top-level SQL smuggled after the block close — the
    // depth counter rebalanced to 0 and would otherwise hide a
    // GRANT/DROP/TRUNCATE from classification. We surface it so the
    // `StageA::PlSqlBlock` caller can fail closed.
    let mut block_body_opened = false;
    let mut saw_top_level_after_block_close = false;
    // Once the implicit stored-unit scope closes, only its optional matching
    // unqualified object name, a terminator semicolon, and the SQL*Plus slash
    // are legal. This special state prevents `END member_name` and `END
    // unit_name` from looking like trailing SQL without granting arbitrary
    // trailing words the same exception.
    let mut stored_unit_closed = false;
    let mut stored_unit_end_name_seen = false;
    let mut stored_unit_terminated = false;
    // A package body may end with an optional initialization section whose
    // `BEGIN ... END package_name;` is simultaneously the executable section
    // and the outer unit terminator. Track open member/local subprogram headers
    // so only a terminal, non-subprogram BEGIN receives that one-level shape
    // treatment. The header state also distinguishes a PL/SQL body from a
    // completed Java/C/MLE call specification: both use AS/IS, but only the
    // call specification legitimately ends at that member semicolon without a
    // BEGIN. A semicolon in Declaration is a forward declaration.
    let mut package_subprogram_headers: Vec<PackageSubprogramHeader> = Vec::new();
    let mut package_initialization_opened = false;
    // `END IF` / `END LOOP` / `END CASE` close one opener: the `END` decrements
    // and the trailing IF/LOOP/CASE must NOT re-increment. `expecting_close`
    // tracks "previous significant token was END" (whitespace does not reset it).
    let mut expecting_close = false;
    for (token_idx, token) in tokens.iter().enumerate() {
        match token {
            Token::Word(w) => {
                // A double-quoted (delimited) identifier — `w.quote_style.is_some()`,
                // e.g. `"BEGIN"` / `"END"` — is a column/table name, NOT a PL/SQL
                // structural keyword, so it must NEVER move the block-depth counter.
                // Ignoring quote_style let a quoted "BEGIN" inflate depth so a stray
                // top-level END rebalanced the batch and the fail-closed desync law
                // downgraded a Forbidden batch to Guarded. Only bare words count.
                let keyword = w
                    .quote_style
                    .is_none()
                    .then(|| w.value.to_ascii_uppercase());
                let is_matching_stored_unit_end_name = if stored_unit_closed
                    && !stored_unit_end_name_seen
                    && !stored_unit_terminated
                {
                    let unit_name = stored_unit.as_ref().map(|unit| unit.end_name.clone());
                    identifier_key(token) == unit_name
                } else {
                    false
                };
                if is_matching_stored_unit_end_name {
                    stored_unit_end_name_seen = true;
                    expecting_close = false;
                    segment_has_content = true;
                    continue;
                }
                // A bare word at depth 0 *after* a block body opened and closed is
                // trailing top-level SQL smuggled after `END` (oracle-lokg.1). This
                // is evaluated against the depth *before* this token's own
                // structural effect, so a re-opening `BEGIN` (a second stacked
                // block) is caught too; a stray top-level `END` is already a desync
                // via `went_negative`.
                if matches!((block_body_opened, depth), (true, 0)) {
                    saw_top_level_after_block_close = true;
                }
                if stored_unit_closed {
                    saw_top_level_after_block_close = true;
                }
                match keyword.as_deref() {
                    Some("BEGIN") => {
                        let mut package_initialization_begin = false;
                        if is_package_body
                            && let (1, false, true) = (
                                depth,
                                package_initialization_opened,
                                package_subprogram_headers.is_empty(),
                            )
                        {
                            package_initialization_begin =
                                stored_unit_final_end.is_some_and(|final_end_idx| {
                                    begin_matches_final_end(&tokens, token_idx, final_end_idx)
                                });
                        }
                        if package_initialization_begin {
                            package_initialization_opened = true;
                        } else {
                            depth += 1;
                            if is_package_body && depth == 2 {
                                package_subprogram_headers.pop();
                            }
                        }
                        has_plsql_block = true;
                        block_body_opened = true;
                        expecting_close = false;
                    }
                    Some("DECLARE") => {
                        has_plsql_block = true;
                        expecting_close = false;
                    }
                    Some("IF") | Some("CASE") | Some("LOOP") => {
                        if !expecting_close {
                            depth += 1;
                        }
                        expecting_close = false;
                    }
                    Some("END") => {
                        let closes_stored_unit = if depth == 1 {
                            stored_unit.is_some()
                        } else {
                            false
                        };
                        depth -= 1;
                        if depth < 0 {
                            went_negative = true;
                        }
                        if closes_stored_unit {
                            stored_unit_closed = true;
                        }
                        expecting_close = true;
                    }
                    Some("PROCEDURE" | "FUNCTION")
                        if is_package_body && depth == 1 && !package_initialization_opened =>
                    {
                        package_subprogram_headers.push(PackageSubprogramHeader::Declaration);
                        expecting_close = false;
                    }
                    Some("AS" | "IS")
                        if is_package_body
                            && depth == 1
                            && !package_initialization_opened
                            && package_subprogram_headers.last()
                                == Some(&PackageSubprogramHeader::Declaration) =>
                    {
                        if let Some(header) = package_subprogram_headers.last_mut() {
                            *header = PackageSubprogramHeader::AfterAsOrIs;
                        }
                        expecting_close = false;
                    }
                    Some("LANGUAGE")
                        if package_subprogram_headers.last()
                            == Some(&PackageSubprogramHeader::AfterAsOrIs) =>
                    {
                        if let Some(header) = package_subprogram_headers.last_mut() {
                            *header = PackageSubprogramHeader::AfterLanguage;
                        }
                        expecting_close = false;
                    }
                    Some("JAVA" | "C")
                        if package_subprogram_headers.last()
                            == Some(&PackageSubprogramHeader::AfterLanguage) =>
                    {
                        if let Some(header) = package_subprogram_headers.last_mut() {
                            *header = PackageSubprogramHeader::CallSpec;
                        }
                        expecting_close = false;
                    }
                    Some("EXTERNAL" | "MLE")
                        if package_subprogram_headers.last()
                            == Some(&PackageSubprogramHeader::AfterAsOrIs) =>
                    {
                        if let Some(header) = package_subprogram_headers.last_mut() {
                            *header = PackageSubprogramHeader::CallSpec;
                        }
                        expecting_close = false;
                    }
                    _ => {
                        if let Some(
                            header @ (PackageSubprogramHeader::AfterAsOrIs
                            | PackageSubprogramHeader::AfterLanguage),
                        ) = package_subprogram_headers.last_mut()
                        {
                            *header = PackageSubprogramHeader::PlSqlBody;
                        }
                        expecting_close = false;
                    }
                }
                segment_has_content = true;
            }
            Token::SemiColon => {
                expecting_close = false;
                if depth == 0 {
                    if segment_has_content {
                        statement_count += 1;
                    }
                    segment_has_content = false;
                    if stored_unit_closed {
                        stored_unit_terminated = true;
                    }
                } else {
                    // A `;` nested inside CASE/IF/LOOP/BEGIN depth. Only a real
                    // PL/SQL block (StageA::PlSqlBlock) can legitimately carry a
                    // nested statement-terminator `;`; the pure-SQL caller treats
                    // this as a hidden top-level boundary the counter swallowed
                    // and forces Forbidden.
                    saw_buried_semicolon = true;
                    if is_package_body
                        && depth == 1
                        && !package_initialization_opened
                        && matches!(
                            package_subprogram_headers.last(),
                            Some(
                                PackageSubprogramHeader::Declaration
                                    | PackageSubprogramHeader::CallSpec
                            )
                        )
                    {
                        package_subprogram_headers.pop();
                    }
                }
            }
            // Whitespace must NOT reset `expecting_close` (END <ws> IF).
            Token::Whitespace(_) => {}
            // The SQL*Plus `/` run terminator (`END; /`) is a benign batch
            // terminator, never trailing SQL — it must NOT trip the
            // trailing-after-`END` desync (oracle-lokg.1). It still resets
            // `expecting_close` and (defensively) does not count as statement
            // content so a lone `/` after a closed block stays a clean terminator.
            Token::Div => {
                if matches!((stored_unit_closed, !stored_unit_terminated), (true, true)) {
                    saw_top_level_after_block_close = true;
                }
                expecting_close = false;
            }
            _ => {
                // Any other significant token (punctuation, operator, literal,
                // number, string) at depth 0 after a block body has opened and
                // closed is trailing top-level SQL after `END` (oracle-lokg.1).
                if matches!((block_body_opened, depth), (true, 0)) {
                    saw_top_level_after_block_close = true;
                }
                if stored_unit_closed {
                    saw_top_level_after_block_close = true;
                }
                expecting_close = false;
                segment_has_content = true;
            }
        }
    }
    if segment_has_content {
        statement_count += 1;
    }
    BatchShape {
        balanced: depth == 0 && !went_negative && package_subprogram_headers.is_empty(),
        has_plsql_block,
        statement_count,
        saw_buried_semicolon,
        saw_top_level_after_block_close,
    }
}

/// A single statement's classification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StatementClass {
    /// Risk tier.
    pub danger: DangerLevel,
    /// Operating level required, or `None` for `Forbidden`.
    pub required: Option<OperatingLevel>,
    /// Objects/routines referenced (best-effort).
    pub objects: Vec<String>,
    /// Redacted R15 outcome when this query actually consulted the routine
    /// purity oracle. Internal so no caller can confuse object names with the
    /// certificate's fixed construct vocabulary.
    r15_derivation: Option<R15Derivation>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum R15Derivation {
    AllProvenReadOnly,
    UnprovenPresent,
}

impl R15Derivation {
    const fn construct(self) -> &'static str {
        match self {
            R15Derivation::AllProvenReadOnly => "routine_purity:all_proven_read_only",
            R15Derivation::UnprovenPresent => "routine_purity:unproven_present",
        }
    }
}

impl StatementClass {
    fn forbidden() -> Self {
        StatementClass {
            danger: DangerLevel::Forbidden,
            required: None,
            objects: Vec::new(),
            r15_derivation: None,
        }
    }
}

/// Known Oracle SQL built-in functions that are pure (never trigger the UDF
/// purity consult). Every name must be one Oracle binds to the built-in even when
/// the schema has a routine of that name, or be in [`SHADOWED_WORDS`]. So `extract`
/// and `case` are not here: only `EXTRACT(field FROM …)` and `CASE … END` are
/// grammar. Anything *not* here that is called as `ident(` is treated as a
/// user-defined function → consult the oracle (default `Unknown`).
fn is_builtin_function(name: &str, verified_local_vector_embedding: bool) -> bool {
    const BUILTINS: &[&str] = &[
        "count",
        "sum",
        "avg",
        "min",
        "max",
        "nvl",
        "nvl2",
        "coalesce",
        "decode",
        "to_char",
        "to_date",
        "to_number",
        "to_timestamp",
        "cast",
        "substr",
        "instr",
        "length",
        "upper",
        "lower",
        "trim",
        "ltrim",
        "rtrim",
        "lpad",
        "rpad",
        "replace",
        "round",
        "trunc",
        "floor",
        "ceil",
        "mod",
        "abs",
        "sign",
        "power",
        "sqrt",
        "greatest",
        "least",
        "row_number",
        "rank",
        "dense_rank",
        "listagg",
        "sys_context",
        "user",
        "sysdate",
        "systimestamp",
        "localtimestamp",
        "rownum",
        "rowid",
        "concat",
        "initcap",
        "regexp_replace",
        "regexp_substr",
        "regexp_like",
        "nullif",
        "exists",
        "cardinality",
        "vector_distance",
        "convert",
        "corr",
        "covar_pop",
        "covar_samp",
        "cume_dist",
        "current_date",
        "current_timestamp",
        "deref",
        "exp",
        "first_value",
        "grouping",
        "lag",
        "last_value",
        "lead",
        "ln",
        "log",
        "nth_value",
        "ntile",
        "percent_rank",
        "percentile_cont",
        "percentile_disc",
        "regr_avgx",
        "regr_avgy",
        "regr_count",
        "regr_intercept",
        "regr_r2",
        "regr_slope",
        "regr_sxx",
        "regr_sxy",
        "regr_syy",
        "remainder",
        "stddev_pop",
        "stddev_samp",
        "translate",
        "var_pop",
        "var_samp",
        "ref",
        "set",
        "value",
        "width_bucket",
    ];
    let name = name.to_ascii_lowercase();
    BUILTINS.contains(&name.as_str())
        || (verified_local_vector_embedding && name == "vector_embedding")
}

/// Words that the parser or [`is_builtin_function`] takes for SQL before a
/// parenthesis, although Oracle calls a function, operator or object type of that
/// name on some release or with some arguments. Checked on Oracle 18c, 21c and 23ai
/// for every such word. Only the catalog tells what they call.
const SHADOWED_WORDS: &[&str] = &[
    "CONNECT_BY_ROOT",
    "NEW",
    "REGEXP_LIKE",
    "REMAINDER",
    "ROWID",
    "SOME",
    "VECTOR_DISTANCE",
];

fn is_shadowed_word(word: &Word) -> bool {
    word.quote_style.is_none()
        && SHADOWED_WORDS
            .iter()
            .any(|shadowed| word.value.eq_ignore_ascii_case(shadowed))
}

/// Words that the engine's grammar takes for constants, although Oracle calls a
/// function of that name without parentheses.
const SHADOWED_CONSTANTS: &[&str] = &["MAXVALUE", "MINVALUE"];

/// Whether the tokens are `VERSIONS BETWEEN SCN MINVALUE AND MAXVALUE`, the only place
/// where Oracle has these constants. With another bound it calls the function.
fn is_every_version(tokens: &[Token]) -> bool {
    let words = ["VERSIONS", "BETWEEN", "", "MINVALUE", "AND", "MAXVALUE"];
    tokens.len() == words.len()
        && tokens.iter().zip(words).all(|(token, expected)| {
            matches!(token, Token::Word(word) if word.quote_style.is_none()
                && (word.value.eq_ignore_ascii_case(expected)
                    || expected.is_empty()
                        && ["SCN", "TIMESTAMP"]
                            .iter()
                            .any(|kind| word.value.eq_ignore_ascii_case(kind))))
        })
}

/// Whether the word is the function `REF` or `VALUE`, which take a row alias.
fn takes_row_alias(word: &Word) -> bool {
    word.quote_style.is_none()
        && ["REF", "VALUE"]
            .iter()
            .any(|name| word.value.eq_ignore_ascii_case(name))
}

/// The name in `REF(name)` and `VALUE(name)`, if `tokens` start with that. Oracle takes
/// it for a row alias or a routine, and calls the routine although a column has the name.
fn row_argument(tokens: &[Token]) -> Option<Vec<&Word>> {
    let [Token::Word(function), Token::LParen, argument @ ..] = tokens else {
        return None;
    };
    if !takes_row_alias(function) {
        return None;
    }
    let end = argument
        .iter()
        .position(|token| matches!(token, Token::RParen))?;
    argument[..end]
        .split(|token| matches!(token, Token::Period))
        .map(|part| match part {
            [Token::Word(word)] => Some(word),
            _ => None,
        })
        .collect()
}

/// The distinct names that a read takes for SQL or for a column, and Oracle for a
/// routine if there is one: [`SHADOWED_WORDS`], [`SHADOWED_CONSTANTS`], [`row_argument`].
fn shadowed_calls(sql: &str) -> Result<Vec<UnprovenName>, PlanMismatch> {
    let mut tokens = Tokenizer::new(&OracleDialect {}, sql)
        .tokenize()
        .map_err(|_| PlanMismatch::UnsupportedShape)?;
    tokens.retain(|token| !matches!(token, Token::Whitespace(_)));
    let versions: HashSet<usize> = tokens
        .windows(6)
        .enumerate()
        .filter(|(_, window)| is_every_version(window))
        .flat_map(|(at, _)| [at + 3, at + 5])
        .collect();
    let mut names = BTreeSet::new();
    for (at, token) in tokens.iter().enumerate() {
        let Token::Word(word) = token else { continue };
        if at > 0 && matches!(tokens[at - 1], Token::Period) {
            continue;
        }
        if let Some(argument) = row_argument(&tokens[at..]) {
            let is_unclear = argument.iter().any(|word| {
                word.quote_style.is_none()
                    && (word.value.contains('@') || !folds_alike(&word.value))
            });
            names.insert(UnprovenName {
                parts: argument
                    .iter()
                    .map(|word| oracle_name(&word.value, word.quote_style))
                    .collect(),
                form: if is_unclear {
                    UnprovenForm::Unclear
                } else {
                    UnprovenForm::Value
                },
                is_relation_column: false,
            });
            continue;
        }
        let name = oracle_name(&word.value, word.quote_style);
        let form = if is_shadowed_word(word) && matches!(tokens.get(at + 1), Some(Token::LParen)) {
            UnprovenForm::Call
        } else if word.quote_style.is_none()
            && SHADOWED_CONSTANTS.contains(&name.as_str())
            && !versions.contains(&at)
        {
            UnprovenForm::Value
        } else {
            continue;
        };
        names.insert(UnprovenName {
            parts: vec![name],
            form,
            is_relation_column: false,
        });
    }
    Ok(names.into_iter().collect())
}

/// Prove the complete Oracle expression stored for a hidden virtual column
/// contains only quoted column references, constants, and known pure builtins.
/// The caller must separately prove the column is system-generated, hidden,
/// unreferenced, and that the catalog text is complete.
#[must_use]
pub fn builtin_only_virtual_column_expression(column_name: &str, expression: &str) -> bool {
    use sqlparser::tokenizer::Token;

    if expression.is_empty() || expression.len() >= 4000 {
        return false;
    }
    if column_name.starts_with("SYS_IME_OSON_") && exact_oracle_oson_index_expression(expression) {
        return true;
    }
    let Ok(mut parser) = Parser::new(&OracleDialect {}).try_with_sql(expression) else {
        return false;
    };
    let Ok(parsed) = parser.parse_expr() else {
        return false;
    };
    if !matches!(parser.peek_token().token, Token::EOF) {
        return false;
    }

    struct BuiltinExpressionVisitor;

    impl Visitor for BuiltinExpressionVisitor {
        type Break = ();

        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
            match expr {
                Expr::Identifier(identifier) if identifier.quote_style == Some('"') => {}
                Expr::Value(_) | Expr::Nested(_) => {}
                Expr::Function(function) => {
                    let [name] = function.name.0.as_slice() else {
                        return ControlFlow::Break(());
                    };
                    let Some(name) = name.as_ident() else {
                        return ControlFlow::Break(());
                    };
                    if name.quote_style.is_some()
                        || !(is_builtin_function(&name.value, false)
                            || name.value.eq_ignore_ascii_case("SYS_OP_COMBINED_HASH"))
                        || function.uses_odbc_syntax
                        || !matches!(function.parameters, FunctionArguments::None)
                        || function.filter.is_some()
                        || function.null_treatment.is_some()
                        || function.over.is_some()
                        || !function.within_group.is_empty()
                    {
                        return ControlFlow::Break(());
                    }
                    let FunctionArguments::List(arguments) = &function.args else {
                        return ControlFlow::Break(());
                    };
                    if arguments.duplicate_treatment.is_some()
                        || !arguments.clauses.is_empty()
                        || !arguments.args.iter().all(|argument| {
                            matches!(argument, FunctionArg::Unnamed(FunctionArgExpr::Expr(_)))
                        })
                    {
                        return ControlFlow::Break(());
                    }
                }
                _ => return ControlFlow::Break(()),
            }
            ControlFlow::Continue(())
        }
    }

    matches!(
        parsed.visit(&mut BuiltinExpressionVisitor),
        ControlFlow::Continue(())
    )
}

/// Prove a user-generated virtual column contains only quoted column names,
/// literals, parentheses, and ordinary arithmetic. This is narrower than the
/// hidden system-column proof: no function call, qualified name, subquery, or
/// unparsed suffix may be present even when the virtual column is selected.
#[must_use]
pub fn function_free_virtual_column_expression(expression: &str) -> bool {
    use sqlparser::ast::{BinaryOperator, UnaryOperator};

    if expression.is_empty() || expression.len() >= 4000 {
        return false;
    }
    let Ok(mut parser) = Parser::new(&OracleDialect {}).try_with_sql(expression) else {
        return false;
    };
    let Ok(parsed) = parser.parse_expr() else {
        return false;
    };
    if !matches!(parser.peek_token().token, Token::EOF) {
        return false;
    }

    struct ArithmeticExpressionVisitor;

    impl Visitor for ArithmeticExpressionVisitor {
        type Break = ();

        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
            match expr {
                Expr::Identifier(identifier) if identifier.quote_style == Some('"') => {}
                Expr::Value(_) | Expr::Nested(_) => {}
                Expr::UnaryOp {
                    op: UnaryOperator::Plus | UnaryOperator::Minus,
                    ..
                } => {}
                Expr::BinaryOp {
                    op:
                        BinaryOperator::Plus
                        | BinaryOperator::Minus
                        | BinaryOperator::Multiply
                        | BinaryOperator::Divide,
                    ..
                } => {}
                _ => return ControlFlow::Break(()),
            }
            ControlFlow::Continue(())
        }
    }

    matches!(
        parsed.visit(&mut ArithmeticExpressionVisitor),
        ControlFlow::Continue(())
    )
}

fn exact_oracle_oson_index_expression(expression: &str) -> bool {
    use sqlparser::tokenizer::Token;

    // FREE23 creates SYS_IME_OSON_* for a native JSON column with this exact
    // internal expression. Match the complete token stream: no extra call,
    // operator, or expression can be hidden after the closing parenthesis.
    let Ok(tokens) = Tokenizer::new(&OracleDialect {}, expression).tokenize() else {
        return false;
    };
    let tokens = tokens
        .iter()
        .filter(|token| !matches!(token, Token::Whitespace(_)))
        .collect::<Vec<_>>();
    let bare = |index: usize, expected: &str| matches!(tokens.get(index), Some(Token::Word(word)) if word.quote_style.is_none() && word.value.eq_ignore_ascii_case(expected));
    tokens.len() == 16
        && bare(0, "OSON")
        && matches!(tokens[1], Token::LParen)
        && matches!(tokens[2], Token::Word(word) if word.quote_style == Some('"') && !word.value.is_empty() && word.value.len() <= 128)
        && bare(3, "FORMAT")
        && bare(4, "OSON")
        && matches!(tokens[5], Token::Comma)
        && matches!(tokens[6], Token::SingleQuotedString(value) if value == "ime")
        && bare(7, "RETURNING")
        && bare(8, "RAW")
        && matches!(tokens[9], Token::LParen)
        && matches!(tokens[10], Token::Number(value, _) if value == "2000")
        && matches!(tokens[11], Token::RParen)
        && bare(12, "NULL")
        && bare(13, "ON")
        && bare(14, "ERROR")
        && matches!(tokens[15], Token::RParen)
}

/// Words that are syntax in an Oracle query. Oracle reserves few of them, so even
/// these can name a routine; see [`QueryWords`].
#[rustfmt::skip]
const ORACLE_SYNTAX_WORDS: &[&str] = &[
    "ALL", "AND", "ANY", "APPLY", "AS", "ASC", "AT", "BETWEEN", "BOTH", "BY", "CASE", "CONNECT",
    "CONNECT_BY_ROOT", "COUNT", "CROSS", "CUBE", "CURRENT", "DESC", "DISTINCT", "ELSE", "END",
    "ERROR", "ESCAPE", "EXCEPT", "EXCLUDE", "EXISTS", "FALSE", "FETCH", "FILTER", "FIRST",
    "FOLLOWING", "FOR", "FROM", "FULL", "GROUP", "GROUPING", "GROUPS", "HAVING", "IGNORE", "IN",
    "INNER", "INTERSECT", "INTERVAL", "INTO", "IS", "JOIN", "KEEP", "LAST", "LATERAL", "LEADING",
    "LEFT", "LIKE", "LOCAL", "LOCKED", "MINUS", "NATURAL", "NEXT", "NO", "NOCYCLE", "NOT",
    "NOWAIT", "NULL", "NULLS", "OF", "OFFSET", "ON", "ONLY", "OR", "ORDER", "OTHERS", "OUTER",
    "OVER", "OVERFLOW", "PARTITION", "PERCENT", "PIVOT", "PRECEDING", "PRIOR", "RANGE", "RESPECT", "RIGHT",
    "ROLLUP", "ROW", "ROWS", "SAMPLE", "SELECT", "SETS", "SIBLINGS", "SKIP", "SOME", "START",
    "THEN", "TIES", "TO", "TRAILING", "TRUE", "TRUNCATE", "UNBOUNDED", "UNION", "UNIQUE", "UPDATE",
    "USING", "VALUES", "WHEN", "WHERE", "WINDOW", "WITH", "WITHIN", "WITHOUT", "ZONE",
    // `TABLE(…)`, `JSON_TABLE(…)` and `XMLTABLE(…)`.
    "COLUMNS", "DEFAULT", "EMPTY", "JSON_TABLE", "NESTED", "ORDINALITY", "PASSING", "PATH",
    "TABLE", "XMLTABLE",
    // Less common clauses.
    "BLOCK", "COLLATE", "OVERLAPS", "SEED",
    // Data types and datetime fields.
    "TIMEZONE_ABBR", "TIMEZONE_HOUR", "TIMEZONE_MINUTE", "TIMEZONE_REGION",
    "BLOB", "BOOLEAN", "CHAR", "CHARACTER", "CLOB", "DATE", "DAY", "DEC", "DECIMAL", "DOUBLE",
    "FLOAT", "HOUR", "INT", "INTEGER", "LONG", "MINUTE", "MONTH", "NCHAR", "NCLOB", "NUMBER",
    "NUMERIC", "NVARCHAR2", "PRECISION", "RAW", "REAL", "SECOND", "SMALLINT", "TIME", "TIMESTAMP",
    "VARCHAR", "VARCHAR2", "VARYING", "YEAR",
];

/// How the parser understood the bare, unquoted words of a query, uppercased.
///
/// Oracle calls the routine for any word it does not reserve, while the parser
/// reads many of those words as syntax that Oracle does not have (`TOP(1)`,
/// `UUID "x"`). So a keyword is taken for syntax only if Oracle has that syntax
/// and the parser saw no call there, or if the parser reports it as a name.
#[derive(Default)]
struct QueryWords {
    /// Names called as a function.
    called: HashSet<String>,
    /// Names of columns, relations and aliases, once per occurrence.
    names: HashMap<String, usize>,
    /// Where a name stands that Oracle never evaluates: a relation, an alias or a
    /// column that is written to.
    labels: HashSet<Location>,
    /// Where the calls stand that `hard_parse_sql_routine_calls` covers, and the
    /// functions that are read like a table.
    expression_calls: HashSet<Location>,
    table_calls: HashSet<Location>,
    /// Unqualified relations as Oracle looks them up, and the CTEs among them.
    relations: HashSet<String>,
    ctes: HashSet<String>,
    /// Aliases of rows as Oracle looks them up.
    row_aliases: HashSet<String>,
    /// Whether the parser took `key : value` of a JSON object for a path into it.
    has_json_colon: bool,
    /// Whether the text changes rows. Only the names of a query are all reported.
    is_dml: bool,
}

fn is_row_change(statement: &Statement) -> bool {
    matches!(
        statement,
        Statement::Insert(_)
            | Statement::Update(_)
            | Statement::Delete(_)
            | Statement::Merge { .. }
    )
}

impl QueryWords {
    /// `None` when `sql` parses neither as statements nor as one expression.
    fn of(sql: &str) -> Option<Self> {
        let sql = normalize_vector_embedding_for_parser(sql);
        let mut words = Self::default();
        if let Ok(statements) = Parser::parse_sql(&OracleDialect {}, &sql) {
            let _ = statements.visit(&mut words);
            words.is_dml = statements.iter().any(is_row_change);
            return Some(words);
        }
        let mut parser = Parser::new(&OracleDialect {}).try_with_sql(&sql).ok()?;
        let expression = parser.parse_expr().ok()?;
        if parser.peek_token().token != Token::EOF {
            return None;
        }
        let _ = expression.visit(&mut words);
        Some(words)
    }

    fn name(&mut self, ident: &Ident) {
        if ident.quote_style.is_none() {
            *self
                .names
                .entry(ident.value.to_ascii_uppercase())
                .or_default() += 1;
        }
    }

    fn label(&mut self, ident: &Ident) {
        self.labels.insert(ident.span.start);
        self.name(ident);
    }

    fn written(&mut self, column: &sqlparser::ast::ObjectName) {
        if let Some(first) = column.0.first().and_then(|part| part.as_ident()) {
            self.labels.insert(first.span.start);
        }
    }

    fn assigned(&mut self, assignments: &[Assignment]) {
        for assignment in assignments {
            match &assignment.target {
                AssignmentTarget::ColumnName(column) => self.written(column),
                AssignmentTarget::Tuple(columns) => {
                    columns.iter().for_each(|column| self.written(column));
                }
            }
        }
    }

    fn table_call(&mut self, name: &sqlparser::ast::ObjectName) {
        if let Some(first) = name.0.first().and_then(|part| part.as_ident()) {
            self.table_calls.insert(first.span.start);
        }
        if let Some(name) = Self::object(name) {
            self.call(&name.value);
        }
    }

    fn call(&mut self, word: &str) {
        self.called.insert(word.to_ascii_uppercase());
    }

    fn object(name: &sqlparser::ast::ObjectName) -> Option<&Ident> {
        match name.0.as_slice() {
            [part] => part.as_ident().filter(|ident| ident.quote_style.is_none()),
            _ => None,
        }
    }

    fn alias(&mut self, alias: Option<&TableAlias>) {
        if let Some(alias) = alias {
            // Followed by its column list, it is not a bare word.
            if alias.columns.is_empty() {
                self.label(&alias.name);
            } else {
                self.labels.insert(alias.name.span.start);
            }
            for column in &alias.columns {
                self.label(&column.name);
            }
        }
    }

    fn joins(&mut self, table: &TableWithJoins) {
        if let TableFactor::NestedJoin {
            table_with_joins, ..
        } = &table.relation
        {
            self.joins(table_with_joins);
        }
        for join in &table.joins {
            if let TableFactor::NestedJoin {
                table_with_joins, ..
            } = &join.relation
            {
                self.joins(table_with_joins);
            }
            if let Some(sqlparser::ast::JoinConstraint::Using(columns)) =
                join_constraint(&join.join_operator)
            {
                for column in columns.iter().filter_map(Self::object) {
                    self.label(column);
                }
            }
        }
    }
}

fn join_constraint(
    operator: &sqlparser::ast::JoinOperator,
) -> Option<&sqlparser::ast::JoinConstraint> {
    use sqlparser::ast::JoinOperator as Join;
    match operator {
        Join::Join(constraint)
        | Join::Inner(constraint)
        | Join::Left(constraint)
        | Join::LeftOuter(constraint)
        | Join::Right(constraint)
        | Join::RightOuter(constraint)
        | Join::FullOuter(constraint) => Some(constraint),
        _ => None,
    }
}

impl Visitor for QueryWords {
    type Break = ();

    fn pre_visit_statement(&mut self, statement: &Statement) -> ControlFlow<Self::Break> {
        match statement {
            Statement::Update(update) => self.assigned(&update.assignments),
            Statement::Insert(insert) => {
                insert.columns.iter().for_each(|name| self.written(name));
                self.assigned(&insert.assignments);
                let alias = insert.table_alias.iter().map(|table| &table.alias);
                for name in insert.after_columns.iter().chain(alias) {
                    self.labels.insert(name.span.start);
                }
                self.row_aliases.extend(
                    insert
                        .table_alias
                        .iter()
                        .map(|table| oracle_name(&table.alias.value, table.alias.quote_style)),
                );
            }
            Statement::Merge(merge) => {
                for clause in &merge.clauses {
                    match &clause.action {
                        MergeAction::Insert(insert) => {
                            insert.columns.iter().for_each(|name| self.written(name));
                        }
                        MergeAction::Update(MergeUpdateExpr {
                            kind: MergeUpdateKind::Set(assignments),
                            ..
                        }) => self.assigned(assignments),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        for table in query.with.iter().flat_map(|with| &with.cte_tables) {
            self.ctes.insert(oracle_name(
                &table.alias.name.value,
                table.alias.name.quote_style,
            ));
            self.alias(Some(&table.alias));
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        for item in &select.projection {
            if let sqlparser::ast::SelectItem::ExprWithAlias { alias, .. } = item {
                self.label(alias);
            }
        }
        for window in &select.named_window {
            self.label(&window.0);
        }
        for table in &select.from {
            self.joins(table);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_relation(
        &mut self,
        relation: &sqlparser::ast::ObjectName,
    ) -> ControlFlow<Self::Break> {
        self.written(relation);
        if let [part] = relation.0.as_slice()
            && let Some(name) = part.as_ident()
        {
            self.name(name);
            if name.quote_style.is_some() || folds_alike(&name.value) {
                self.relations
                    .insert(oracle_name(&name.value, name.quote_style));
            }
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        self.row_aliases.extend(
            factor_alias(factor)
                .map(|alias| oracle_name(&alias.name.value, alias.name.quote_style)),
        );
        match factor {
            TableFactor::Table {
                name, args, alias, ..
            } => {
                if args.is_some() {
                    self.table_call(name);
                }
                self.alias(alias.as_ref());
            }
            TableFactor::Function { name, alias, .. } => {
                self.table_call(name);
                self.alias(alias.as_ref());
            }
            TableFactor::Derived { alias, .. } | TableFactor::NestedJoin { alias, .. } => {
                self.alias(alias.as_ref());
            }
            TableFactor::Pivot {
                aggregate_functions,
                value_source,
                alias,
                ..
            } => {
                let values = match value_source {
                    sqlparser::ast::PivotValueSource::List(values) => values.as_slice(),
                    _ => &[],
                };
                for item in aggregate_functions.iter().chain(values) {
                    if let Some(alias) = &item.alias {
                        self.label(alias);
                    }
                }
                self.alias(alias.as_ref());
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        let is_string = |value: &sqlparser::ast::Value| {
            matches!(value, sqlparser::ast::Value::SingleQuotedString(_))
        };
        match expr {
            Expr::Identifier(name) => self.name(name),
            Expr::Function(function) => {
                if let Some(first) = function.name.0.first().and_then(|part| part.as_ident()) {
                    self.expression_calls.insert(first.span.start);
                }
                if let Some(name) = Self::object(&function.name) {
                    // Oracle evaluates these built-ins without parentheses.
                    if matches!(function.args, FunctionArguments::None)
                        && is_builtin_function(&name.value, false)
                    {
                        self.name(name);
                    } else {
                        self.call(&name.value);
                    }
                }
                match &function.over {
                    Some(sqlparser::ast::WindowType::NamedWindow(name)) => self.label(name),
                    Some(sqlparser::ast::WindowType::WindowSpec(window)) => {
                        if let Some(name) = &window.window_name {
                            self.label(name);
                        }
                    }
                    None => {}
                }
                if let FunctionArguments::List(list) = &function.args {
                    for argument in &list.args {
                        match argument {
                            FunctionArg::Named {
                                name,
                                operator: FunctionArgOperator::RightArrow,
                                ..
                            } => self.label(name),
                            // `JSON_OBJECT(name VALUE 1)` evaluates the name.
                            FunctionArg::Named { name, .. } => self.name(name),
                            _ => {}
                        }
                    }
                }
            }
            Expr::JsonAccess { path, .. } => {
                self.has_json_colon |=
                    !matches!(path.path.first(), Some(JsonPathElem::Bracket { .. }));
            }
            // `INTERVAL id` and `TIME "x"` are a call with an alias in Oracle.
            Expr::Interval(interval) if !matches!(interval.value.as_ref(), Expr::Value(value) if is_string(&value.value)) =>
            {
                self.call("INTERVAL");
            }
            Expr::TypedString(typed) if !is_string(&typed.value.value) => {
                // `TIME(1)` calls TIME.
                let data_type = typed.data_type.to_string();
                let word = data_type
                    .split(|c: char| !c.is_alphanumeric() && c != '_')
                    .next();
                self.call(word.unwrap_or_default());
            }
            _ => {}
        }
        ControlFlow::Continue(())
    }
}

fn factor_alias(factor: &TableFactor) -> Option<&TableAlias> {
    match factor {
        TableFactor::Table { alias, .. }
        | TableFactor::Derived { alias, .. }
        | TableFactor::TableFunction { alias, .. }
        | TableFactor::Function { alias, .. }
        | TableFactor::UNNEST { alias, .. }
        | TableFactor::JsonTable { alias, .. }
        | TableFactor::OpenJsonTable { alias, .. }
        | TableFactor::NestedJoin { alias, .. }
        | TableFactor::Pivot { alias, .. }
        | TableFactor::Unpivot { alias, .. }
        | TableFactor::MatchRecognize { alias, .. }
        | TableFactor::XmlTable { alias, .. }
        | TableFactor::SemanticView { alias, .. } => alias.as_ref(),
        TableFactor::UnpivotExpr { .. } => None,
    }
}

/// The method call whose argument list opens at `open`: `(expr).name(`, or
/// `alias.name(` where Oracle prefers the row to a package or schema of that name.
///
/// No routine proof covers a method, so its reference starts with a parenthesis,
/// which no routine name does. See [`is_method_call`].
fn method_call(toks: &[&Token], open: usize, words: &QueryWords) -> Option<ObjectRef> {
    // An outer join mark, as in `alias.column(+)`.
    if matches!(toks.get(open + 1), Some(Token::Plus))
        && matches!(toks.get(open + 2), Some(Token::RParen))
    {
        return None;
    }
    let is_dot = |at: usize| matches!(toks[at], Token::Period);
    let mut start = open - 1;
    while start >= 2 && is_dot(start - 1) && matches!(toks[start - 2], Token::Word(_)) {
        start -= 2;
    }
    let path =
        |from: usize| -> String { toks[from..open].iter().map(ToString::to_string).collect() };
    let before = start.checked_sub(1).map(|at| toks[at]);
    if matches!(before, Some(Token::Period | Token::Colon)) {
        return Some(ObjectRef::new(None, format!("(object).{}", path(start))));
    }
    let Token::Word(root) = toks[start] else {
        return None;
    };
    let is_row = || {
        words
            .row_aliases
            .contains(&oracle_name(&root.value, root.quote_style))
            || (root.quote_style.is_none() && !folds_alike(&root.value))
    };
    (start + 1 < open && is_row())
        .then(|| ObjectRef::new(None, format!("({root}){}", path(start + 1))))
}

/// Whether `call` is a method of an object value or a value in a JSON object, which
/// have no routine proof.
fn is_method_call(call: &ObjectRef) -> bool {
    call.schema.is_none() && call.name.starts_with('(')
}

/// Whether the parenthesis at `open` starts the column list of a CTE:
/// `WITH w(a, b) AS (`. Oracle has no other `word (words) AS (`.
fn names_cte_columns(toks: &[&Token], open: usize) -> bool {
    let is_word = |at: usize, word: &str| {
        matches!(toks.get(at), Some(Token::Word(found))
            if found.quote_style.is_none() && found.value.eq_ignore_ascii_case(word))
    };
    let Some(before) = open.checked_sub(2) else {
        return false;
    };
    if !is_word(before, "WITH") && !matches!(toks[before], Token::Comma) {
        return false;
    }
    let mut at = open + 1;
    while matches!(toks.get(at), Some(Token::Word(_))) {
        match toks.get(at + 1) {
            Some(Token::Comma) => at += 2,
            Some(Token::RParen) => {
                return is_word(at + 2, "AS") && matches!(toks.get(at + 3), Some(Token::LParen));
            }
            _ => return false,
        }
    }
    false
}

/// Token-based UDF detection: an identifier (optionally `schema.`-qualified)
/// immediately followed by `(` that is not a known built-in is a candidate
/// user-defined function call. Fail-closed: over-detection only adds Guarded.
fn user_defined_calls(sql: &str, verified_local_vector_embedding: bool) -> Vec<ObjectRef> {
    let dialect = OracleDialect {};
    let Ok(tokens) = Tokenizer::new(&dialect, sql).tokenize() else {
        return Vec::new();
    };
    // Drop whitespace for adjacency checks.
    let toks: Vec<&Token> = tokens
        .iter()
        .filter(|t| !matches!(t, Token::Whitespace(_)))
        .collect();
    let parsed_words = QueryWords::of(sql);
    let is_checked = parsed_words.as_ref().is_some_and(|words| !words.is_dml);
    let mut words = parsed_words.unwrap_or_default();
    let is_syntax = |words: &QueryWords, word: &str| {
        let word = word.to_ascii_uppercase();
        ORACLE_SYNTAX_WORDS.contains(&word.as_str())
            && (!words.called.contains(&word) || is_builtin_function(&word, false))
    };
    let mut calls = Vec::new();
    // Oracle evaluates the name after the colon, and the parser does not report it.
    if words.has_json_colon {
        calls.push(ObjectRef::new(None, "(key):value"));
    }
    // Oracle needs no parentheses to call a routine. A keyword without them must be
    // syntax, a bind name or one of the names the parser reported. Text it cannot
    // read is not checked: the read path only gets there with the analysis text.
    // DML has `dml_unproven_names` for these.
    for (i, token) in toks.iter().enumerate().filter(|_| is_checked) {
        let is_dotted = |at: Option<usize>| {
            at.and_then(|at| toks.get(at))
                .is_some_and(|token| matches!(token, Token::Period))
        };
        if let Token::Word(word) = token
            && word.keyword != Keyword::NoKeyword
            && !matches!(toks.get(i + 1), Some(Token::LParen))
            && !is_dotted(i.checked_sub(1))
            && !(i > 0 && matches!(toks[i - 1], Token::Colon))
            && !is_dotted(Some(i + 1))
            && !is_syntax(&words, &word.value)
        {
            match words.names.get_mut(&word.value.to_ascii_uppercase()) {
                Some(count) if *count > 0 => *count -= 1,
                _ => calls.push(ObjectRef::new(None, word.value.clone())),
            }
        }
    }
    for i in 0..toks.len() {
        if !matches!(toks[i], Token::LParen) {
            continue;
        }
        // Look back for `name` or `schema . name` before the '('.
        if i == 0 {
            continue;
        }
        if let Token::Word(name) = toks[i - 1] {
            if let Some(call) = method_call(&toks, i, &words) {
                calls.push(call);
                continue;
            }
            let is_qualified = i >= 3
                && matches!(toks[i - 2], Token::Period)
                && matches!(toks[i - 3], Token::Word(_));
            // Retain the full spelling of richer and quoted identities in the
            // legacy ObjectRef name. Collapsing either to a bare function can
            // inherit an unrelated loaded routine's read-only proof.
            let has_owner_chain = is_qualified
                && i >= 5
                && matches!(toks[i - 4], Token::Period)
                && matches!(toks[i - 5], Token::Word(_));
            // The quote delimiters are needed by an exact downstream adapter;
            // unquoted allowlists cannot stand in for this identity.
            let has_quoted_identifier = name.quote_style.is_some()
                || (is_qualified
                    && matches!(toks[i - 3], Token::Word(schema) if schema.quote_style.is_some()));
            // A schema-qualified `schema.name(` is unambiguously a routine call
            // (SQL constructs like VALUES/IN/CAST/AS are never schema-qualified),
            // so it is NEVER skipped — closing the headline `billing.purge()`
            // fail-open. A *bare* keyword is skipped only where Oracle has that
            // syntax and the parser saw no call (AS/IN/VALUES/OVER/OR/JOIN/…).
            // A dotted name is no built-in.
            let is_member = i >= 2 && matches!(toks[i - 2], Token::Period);
            if !is_member
                && name.keyword != Keyword::NoKeyword
                && name.quote_style.is_none()
                && is_syntax(&words, &name.value)
            {
                continue;
            }
            if names_cte_columns(&toks, i) {
                continue;
            }
            // `EXTRACT(field FROM …)` is grammar; every other form can be a routine.
            if !is_member
                && name.quote_style.is_none()
                && name.value.eq_ignore_ascii_case("EXTRACT")
                && matches!(toks.get(i + 1), Some(Token::Word(_)))
                && matches!(
                    toks.get(i + 2),
                    Some(Token::Word(from))
                        if from.quote_style.is_none() && from.keyword == Keyword::FROM
                )
            {
                continue;
            }
            // `is_qualified` was established above with `matches!(toks[i - 3],
            // Token::Word(_))`, so the schema word is present in correct logic.
            // Fail closed rather than `unreachable!()`: if the token state ever
            // diverges, fall back to a schema-less qualified call. The routine
            // is STILL pushed (over-detection only adds Guarded), so an
            // unexpected state refuses by flagging rather than unwinding out of
            // classification or fail-opening to Safe.
            let (schema, fname) = if is_qualified && !has_owner_chain && !has_quoted_identifier {
                match toks[i - 3] {
                    Token::Word(s) => (Some(s.value.clone()), name.value.clone()),
                    _ => (None, name.value.clone()),
                }
            } else if has_owner_chain || has_quoted_identifier {
                let mut start = i - 1;
                while start >= 2
                    && matches!(toks[start - 1], Token::Period)
                    && matches!(toks[start - 2], Token::Word(_))
                {
                    start -= 2;
                }
                (
                    None,
                    toks[start..i].iter().map(ToString::to_string).collect(),
                )
            } else {
                (None, name.value.clone())
            };
            // A SQL builtin (REPLACE / ROUND / TRUNC / MOD / USER / LENGTH /
            // EXTRACT / …) is NEVER written schema-qualified, so when the call
            // IS qualified the builtin name-collision filter must not apply:
            // `SELECT billing.replace(x)` is unambiguously a routine call on
            // package BILLING and dropping it (because its bare name "replace"
            // is in BUILTINS) fail-opened the whole statement to Safe/ReadOnly,
            // executing the routine's side effects unguarded. This matches the
            // module's own stated invariant ("a schema-qualified name is never
            // skipped") and the earlier keyword-named-UDF fix (oracle-ajm2); the
            // qualified-builtin subcase was the remaining gap (oracle-b6yl.2).
            // A quoted name is an identifier, so Oracle looks for a routine first.
            if is_member
                || has_quoted_identifier
                || !is_builtin_function(&fname, verified_local_vector_embedding)
            {
                calls.push(ObjectRef::new(schema, fname));
            }
        }
    }
    calls
}

/// Collect the conservatively detected non-builtin calls from a SQL statement.
///
/// This is an observation helper for consumers that must inspect callback
/// effects before asking Oracle to hard-parse the statement. Tokenization
/// failures are surfaced so callers can refuse rather than treating an empty
/// result as proof that the statement has no calls. A routine named without
/// parentheses in DML is not reported; see [`dml_unproven_names`].
pub fn hard_parse_user_calls(sql: &str) -> Result<Vec<ObjectRef>, PlanMismatch> {
    Tokenizer::new(&OracleDialect {}, sql)
        .tokenize()
        .map_err(|_| PlanMismatch::UnsupportedShape)?;
    Ok(user_defined_calls(sql, false))
}

/// Unquoted words that never name a routine, with or without parentheses unless they
/// are in [`SHADOWED_WORDS`]: Oracle reserves them or evaluates them itself. Checked on
/// Oracle 18c, 21c and 23ai against functions of the same names. Most built-ins are not
/// here, because Oracle calls a user's `RANK` or `COUNT` where the parentheses are missing.
#[rustfmt::skip]
const NEVER_ROUTINES: &[&str] = &[
    "ALL", "AND", "ANY", "AS", "ASC", "BETWEEN", "BY", "CHAR", "CONNECT", "CURRENT_DATE",
    "CURRENT_TIMESTAMP", "DATE", "DBTIMEZONE", "DECIMAL", "DEFAULT", "DELETE", "DESC", "DISTINCT",
    "ELSE", "EXISTS", "FLOAT", "FOR", "FROM", "GROUP", "HAVING", "IN", "INSERT",
    "INTEGER", "INTERSECT", "INTO", "IS", "LEVEL", "LIKE", "LOCALTIMESTAMP", "LONG", "MINUS",
    "NOT", "NOWAIT", "NULL", "NUMBER", "OF", "ON", "OPTION", "OR", "ORDER", "PRIOR", "RAW",
    "ROWID", "ROWNUM", "SELECT", "SESSIONTIMEZONE", "SET", "SMALLINT", "START", "SYSDATE",
    "SYSTIMESTAMP", "TABLE", "THEN", "TO", "UID", "UNION", "UNIQUE", "UPDATE", "USER", "VALUES",
    "VARCHAR", "VARCHAR2", "WHERE", "WITH",
];

/// A name as Oracle looks it up in its catalog.
fn oracle_name(word: &str, quote_style: Option<char>) -> String {
    if quote_style.is_some() {
        return word.to_owned();
    }
    // Oracle folds letter by letter, so `ß` stays as it is.
    word.chars()
        .map(|letter| {
            let mut upper = letter.to_uppercase();
            match (upper.next(), upper.next()) {
                (Some(upper), None) => upper,
                _ => letter,
            }
        })
        .collect()
}

/// Whether [`oracle_name`] is right on every release. Oracle's tables differ for
/// rare letters, and a database character set can lack the uppercase letter.
fn folds_alike(word: &str) -> bool {
    word.chars().all(|letter| {
        let mut upper = letter.to_uppercase();
        ascii_fold_is_exact(letter.encode_utf8(&mut [0; 4]))
            || matches!(letter, 'à'..='þ' | 'ā'..='ž' | 'ά'..='ώ' | 'а'..='џ')
                && upper
                    .next()
                    .is_some_and(|upper| upper.to_lowercase().eq([letter]))
                && upper.next().is_none()
    })
}

/// Whether an unquoted name needs no more than its ASCII letters in uppercase to
/// be the name that Oracle looks up. False for `größe`: Oracle reads `GRÖßE`.
#[must_use]
pub fn ascii_fold_is_exact(word: &str) -> bool {
    word.chars()
        .all(|letter| letter.is_ascii() || letter == 'ß' || letter.to_uppercase().eq([letter]))
}

/// Where words stand that are syntax in this place, whatever functions exist:
/// `EXTRACT(YEAR FROM …)` and `INTERVAL '1' DAY(3) TO SECOND`.
fn datetime_syntax(tokens: &[TokenWithSpan]) -> HashSet<usize> {
    const UNITS: &[&str] = &["YEAR", "MONTH", "DAY", "HOUR", "MINUTE", "SECOND"];
    const ZONE: &[&str] = &[
        "TIMEZONE_HOUR",
        "TIMEZONE_MINUTE",
        "TIMEZONE_REGION",
        "TIMEZONE_ABBR",
    ];
    let token = |at: usize| tokens.get(at).map(|token| &token.token);
    let is_word = |at: usize, words: &[&str]| {
        matches!(token(at), Some(Token::Word(found)) if found.quote_style.is_none()
            && words.iter().any(|word| found.value.eq_ignore_ascii_case(word)))
    };
    let mut syntax = HashSet::new();
    for at in 0..tokens.len() {
        if at > 0 && matches!(token(at - 1), Some(Token::Period | Token::Colon)) {
            continue;
        }
        if is_word(at, &["EXTRACT"])
            && matches!(token(at + 1), Some(Token::LParen))
            && (is_word(at + 2, UNITS) || is_word(at + 2, ZONE))
            && is_word(at + 3, &["FROM"])
        {
            syntax.extend([at, at + 2]);
        }
        if is_word(at, &["INTERVAL"])
            && matches!(token(at + 1), Some(Token::SingleQuotedString(_)))
            && is_word(at + 2, UNITS)
        {
            syntax.extend([at, at + 2]);
            let mut next = at + 3;
            // The precision, such as `(3)` or `(2, 6)`.
            if matches!(token(next), Some(Token::LParen)) {
                next += 1;
                while matches!(token(next), Some(Token::Number(..) | Token::Comma)) {
                    next += 1;
                }
                next += 1;
            }
            if is_word(next, &["TO"]) && is_word(next + 1, UNITS) {
                syntax.insert(next + 1);
            }
        }
    }
    syntax
}

/// How a name stands in the statement.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum UnprovenForm {
    /// Without parentheses: a column or a routine, which only the catalog tells.
    Value,
    /// One word before a parenthesis: SQL syntax or a routine, which only the
    /// catalog tells.
    Call,
    /// A function that is read like a table, or a method of an object value. No
    /// SQL syntax looks like this.
    Routine,
    /// With a database link. Only a routine or a sequence has one here.
    Remote,
    /// Without quotes, with letters whose uppercase depends on the database.
    Unclear,
}

/// A name in DML that Oracle may call without a routine proof.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct UnprovenName {
    /// `a`, `a.b`, …: uppercase unless quoted, without the database link.
    pub parts: Vec<String>,
    /// How the name stands in the statement.
    pub form: UnprovenForm,
    /// Whether the first part is also a relation of this statement. A schema
    /// object of that name is then a table or view, not a package.
    pub is_relation_column: bool,
}

/// The distinct names in an INSERT, UPDATE, DELETE or MERGE that Oracle may call
/// although [`hard_parse_sql_routine_calls`] does not report them: names without
/// parentheses, and calls that the parser does not read as a function expression.
/// Empty for every other statement.
///
/// The names come from the tokens, because the parser reads words as syntax that
/// Oracle takes for names. Left out are binds, sequence values, words that Oracle
/// never takes for a routine, and the places where the parser reports a relation,
/// an alias or a column that is written to. Keywords can be in the list: the
/// caller asks the catalog what they are.
pub fn dml_unproven_names(sql: &str) -> Result<Vec<UnprovenName>, PlanMismatch> {
    if exceeds_sqlparser_square_bracket_budget(sql) {
        return Err(PlanMismatch::ParserWorkBudgetExceeded);
    }
    let statements =
        Parser::parse_sql(&OracleDialect {}, sql).map_err(|_| PlanMismatch::UnsupportedShape)?;
    if !statements.iter().any(is_row_change) {
        return Ok(Vec::new());
    }
    let mut words = QueryWords::default();
    let _ = statements.visit(&mut words);
    let mut tokens = Tokenizer::new(&OracleDialect {}, sql)
        .tokenize_with_location()
        .map_err(|_| PlanMismatch::UnsupportedShape)?;
    tokens.retain(|token| !matches!(token.token, Token::Whitespace(_)));
    let token = |at: usize| tokens.get(at).map(|token| &token.token);
    let syntax = datetime_syntax(&tokens);
    let mut names = BTreeSet::new();
    // The first word is the verb.
    let mut next = 1;
    while next < tokens.len() {
        let start = next;
        next += 1;
        if syntax.contains(&start) {
            continue;
        }
        let Some(Token::Word(first)) = token(start) else {
            continue;
        };
        let mut chain = vec![first];
        while matches!(token(next), Some(Token::Period))
            && let Some(Token::Word(word)) = token(next + 1)
        {
            chain.push(word);
            next += 2;
        }
        // Oracle takes `(+)` for a join mark and still calls the function before it.
        let is_call = matches!(token(next), Some(Token::LParen))
            && !(matches!(token(next + 1), Some(Token::Plus))
                && matches!(token(next + 2), Some(Token::RParen)));
        // The parser reads the word after these operators as an alias.
        let is_operand = matches!(token(start - 1), Some(Token::Word(word))
            if word.quote_style.is_none()
                && ["UNIQUE", "PRIOR", "CONNECT_BY_ROOT"]
                    .iter()
                    .any(|operator| word.value.eq_ignore_ascii_case(operator)));
        let at = tokens[start].span.start;
        let is_table_call = is_call && words.table_calls.contains(&at);
        // After a parenthesis, as in `VALUE(t).name(…)`. Oracle has no method
        // call without parentheses.
        let is_method = matches!(token(start - 1), Some(Token::Period));
        let is_shadowed = is_call && chain.len() == 1 && is_shadowed_word(first);
        if matches!(token(start - 1), Some(Token::Colon))
            || matches!(token(next), Some(Token::Period))
            || (is_method && !is_call)
            || (is_call && !is_method && !is_shadowed && words.expression_calls.contains(&at))
            || (words.labels.contains(&at) && !is_operand && !is_table_call)
        {
            continue;
        }
        let mut parts = Vec::new();
        let mut is_remote = false;
        let mut is_unclear = false;
        for word in &chain {
            // The tokenizer keeps `fn@link` in one word. A domain can follow.
            let linked = word
                .value
                .split_once('@')
                .filter(|_| word.quote_style.is_none());
            let local = linked.map_or(word.value.as_str(), |(name, _)| name);
            parts.push(oracle_name(local, word.quote_style));
            is_unclear |= word.quote_style.is_none() && !folds_alike(local);
            if linked.is_some() {
                is_remote = true;
                break;
            }
        }
        let is_skipped = match parts.as_slice() {
            _ if is_method => false,
            [name] => {
                first.quote_style.is_none()
                    && !is_remote
                    && !is_shadowed
                    && (NEVER_ROUTINES.contains(&name.as_str())
                        || (is_call && is_builtin_function(name, false)))
            }
            [.., last] => !is_call && matches!(last.as_str(), "NEXTVAL" | "CURRVAL"),
            [] => true,
        };
        if !is_skipped {
            let form = if is_remote {
                UnprovenForm::Remote
            } else if is_unclear {
                UnprovenForm::Unclear
            } else if is_method || is_table_call || (is_call && parts.len() > 1) {
                UnprovenForm::Routine
            } else if is_call {
                UnprovenForm::Call
            } else {
                UnprovenForm::Value
            };
            let is_row_argument = matches!(
                (token(start.wrapping_sub(2)), token(start - 1), token(next)),
                (Some(Token::Word(function)), Some(Token::LParen), Some(Token::RParen))
                    if takes_row_alias(function)
            );
            let is_relation_column = parts.len() > 1
                && !is_row_argument
                && words.relations.contains(&parts[0])
                && !words.ctes.contains(&parts[0]);
            names.insert(UnprovenName {
                parts,
                form,
                is_relation_column,
            });
        }
    }
    Ok(names.into_iter().collect())
}

/// A SQL intrinsic with exactly one primitive positional bind cannot invoke an
/// ADT conversion or evaluate a callback argument. Oracle's SQL intrinsics take
/// precedence over same-name schema routines; qualified/quoted calls retain
/// their ordinary routine proof. Do not use this for PL/SQL name resolution.
fn is_lob_bind_conversion(function: &Function) -> bool {
    let [name] = function.name.0.as_slice() else {
        return false;
    };
    let Some(name) = name.as_ident() else {
        return false;
    };
    if name.quote_style.is_some()
        || !matches!(
            name.value.to_ascii_uppercase().as_str(),
            "TO_CLOB" | "TO_NCLOB" | "HEXTORAW"
        )
        || function.uses_odbc_syntax
        || !matches!(function.parameters, FunctionArguments::None)
        || !function.within_group.is_empty()
        || function.filter.is_some()
        || function.null_treatment.is_some()
        || function.over.is_some()
    {
        return false;
    }
    let FunctionArguments::List(arguments) = &function.args else {
        return false;
    };
    if arguments.duplicate_treatment.is_some() || !arguments.clauses.is_empty() {
        return false;
    }
    let [FunctionArg::Unnamed(FunctionArgExpr::Expr(Expr::Value(value)))] =
        arguments.args.as_slice()
    else {
        return false;
    };
    let sqlparser::ast::Value::Placeholder(bind) = &value.value else {
        return false;
    };
    bind.strip_prefix(':').is_some_and(|position| {
        !position.is_empty()
            && !position.starts_with('0')
            && position.bytes().all(|byte| byte.is_ascii_digit())
    })
}

/// Intersect conservative callback tokens with actual SQL function nodes.
/// DML target column lists are relations, never callable expressions. Parsing
/// failures remain unknown. Only complete bind-only LOB conversion nodes are
/// intrinsic; every other occurrence of the same spelling remains a callback.
pub fn hard_parse_sql_routine_calls(sql: &str) -> Result<Vec<ObjectRef>, PlanMismatch> {
    if exceeds_sqlparser_square_bracket_budget(sql) {
        return Err(PlanMismatch::ParserWorkBudgetExceeded);
    }
    let statements =
        Parser::parse_sql(&OracleDialect {}, sql).map_err(|_| PlanMismatch::UnsupportedShape)?;
    struct Names(HashSet<String>);
    impl Visitor for Names {
        type Break = ();
        fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
            if let Expr::Function(function) = expr
                && !is_lob_bind_conversion(function)
            {
                self.0
                    .insert(function.name.to_string().to_ascii_uppercase());
            }
            ControlFlow::Continue(())
        }
    }
    let mut names = Names(HashSet::new());
    for statement in statements {
        if matches!(
            statement,
            Statement::Query(_)
                | Statement::Insert(_)
                | Statement::Update(_)
                | Statement::Delete(_)
                | Statement::Merge { .. }
        ) {
            let _ = statement.visit(&mut names);
        }
    }
    let mut calls = hard_parse_user_calls(sql)?;
    calls.retain(|call| {
        // The parser splits some paths, so it cannot confirm every method.
        is_method_call(call)
            || names.0.contains(&match &call.schema {
                Some(schema) => format!("{schema}.{}", call.name).to_ascii_uppercase(),
                None => call.name.to_ascii_uppercase(),
            })
    });
    Ok(calls)
}

/// Whether the submitted text immediately executes PL/SQL rather than merely
/// defining stored code. Leading PL/SQL labels are allowed on anonymous blocks,
/// so skip `<<label>>` prefixes before checking the first executable keyword.
/// Stored `CREATE PROCEDURE/FUNCTION/PACKAGE/TRIGGER` bodies are deliberately
/// excluded: creation is already DDL-gated and does not invoke the body.
fn plsql_invocation_keyword(sql: &str) -> Option<&'static str> {
    let Ok(tokens) = Tokenizer::new(&OracleDialect {}, sql).tokenize() else {
        return None;
    };
    let toks: Vec<&Token> = tokens
        .iter()
        .filter(|token| !matches!(token, Token::Whitespace(_)))
        .collect();
    let mut index = 0;
    while index + 2 < toks.len()
        && matches!(toks[index], Token::ShiftLeft)
        && matches!(toks[index + 1], Token::Word(_))
        && matches!(toks[index + 2], Token::ShiftRight)
    {
        index += 3;
    }
    let Some(Token::Word(word)) = toks.get(index) else {
        return None;
    };
    if word.quote_style.is_some() {
        return None;
    }
    ["BEGIN", "DECLARE", "CALL"]
        .into_iter()
        .find(|keyword| word.value.eq_ignore_ascii_case(keyword))
}

fn tokens_are_literal_or_bind_expression(tokens: &[&Token]) -> bool {
    let mut depth = 0_i64;
    let mut expect_bind_name = false;
    for token in tokens {
        if expect_bind_name {
            if matches!(token, Token::Word(_) | Token::Number(_, _)) {
                expect_bind_name = false;
                continue;
            }
            return false;
        }
        match token {
            Token::SingleQuotedString(_)
            | Token::NationalStringLiteral(_)
            | Token::QuoteDelimitedStringLiteral(_)
            | Token::NationalQuoteDelimitedStringLiteral(_)
            | Token::HexStringLiteral(_)
            | Token::Number(_, _)
            | Token::Placeholder(_)
            | Token::Plus
            | Token::Minus
            | Token::Mul
            | Token::Div
            | Token::StringConcat => {}
            Token::Word(word)
                if word.quote_style.is_none()
                    && ["NULL", "TRUE", "FALSE"]
                        .iter()
                        .any(|literal| word.value.eq_ignore_ascii_case(literal)) => {}
            Token::Colon => expect_bind_name = true,
            Token::LParen => depth += 1,
            Token::RParen if depth > 0 => depth -= 1,
            _ => return false,
        }
    }
    !expect_bind_name && depth == 0
}

/// Comments and whitespace do not add executable behavior to a reviewed
/// anonymous block. Tokenize them rather than stripping text so comment markers
/// inside literals retain their ordinary data meaning.
fn is_plsql_trivia(segment: &str) -> bool {
    Tokenizer::new(&OracleDialect {}, segment)
        .tokenize()
        .is_ok_and(|tokens| {
            !tokens.is_empty()
                && tokens
                    .iter()
                    .all(|token| matches!(token, Token::Whitespace(_)))
        })
}

fn is_plsql_null_statement(segment: &str) -> bool {
    let Ok(tokens) = Tokenizer::new(&OracleDialect {}, segment).tokenize() else {
        return false;
    };
    let toks: Vec<&Token> = tokens
        .iter()
        .filter(|token| !matches!(token, Token::Whitespace(_)))
        .collect();
    matches!(
        toks.as_slice(),
        [Token::Word(word)]
            if word.quote_style.is_none() && word.value.eq_ignore_ascii_case("NULL")
    )
}

/// The one caller-visible package operation the engine-free server can prove
/// locally: writing a literal/bind-derived value to SYS.DBMS_OUTPUT's session
/// buffer. The full owner/package/member spelling is mandatory, and the
/// argument grammar deliberately excludes identifiers that might resolve to a
/// zero-argument function, subqueries, member access, or nested calls.
fn is_reviewed_dbms_output_statement(segment: &str) -> bool {
    let Ok(tokens) = Tokenizer::new(&OracleDialect {}, segment).tokenize() else {
        return false;
    };
    let toks: Vec<&Token> = tokens
        .iter()
        .filter(|token| !matches!(token, Token::Whitespace(_)))
        .collect();
    if toks.len() < 7 {
        return false;
    }

    if !matches!(
        toks[0],
        Token::Word(word) if word.quote_style.is_none() && word.value.eq_ignore_ascii_case("SYS")
    ) {
        return false;
    }
    if !matches!(toks[1], Token::Period) {
        return false;
    }
    if !matches!(
        toks[2],
        Token::Word(word) if word.quote_style.is_none() && word.value.eq_ignore_ascii_case("DBMS_OUTPUT")
    ) {
        return false;
    }
    if !matches!(toks[3], Token::Period) {
        return false;
    }
    if !matches!(
        toks[4],
        Token::Word(word) if word.quote_style.is_none() && word.value.eq_ignore_ascii_case("PUT_LINE")
    ) {
        return false;
    }
    if !matches!(toks[5], Token::LParen) {
        return false;
    }
    if !matches!(toks[toks.len() - 1], Token::RParen) {
        return false;
    }

    !toks[6..toks.len() - 1].is_empty()
        && tokens_are_literal_or_bind_expression(&toks[6..toks.len() - 1])
}

/// Return the class of caller PL/SQL that the engine-free guard cannot prove
/// complete. Oracle permits parameterless functions to omit parentheses in any
/// PL/SQL expression, making them lexically indistinguishable from variables,
/// constants, and record fields. Consequently DECLARE sections and procedural
/// expressions/control flow must fail closed without a semantic PL/SQL engine.
/// A BEGIN block remains available only for NULL and the exact reviewed
/// SYS.DBMS_OUTPUT statement above. Static DML must be submitted directly so
/// its SQL grammar is classified without PL/SQL name-resolution ambiguity.
/// Explicit CALL is handled by the exact routine path before this fallback.
fn unanalyzable_plsql_construct(sql: &str) -> Option<&'static str> {
    let keyword = plsql_invocation_keyword(sql)?;
    if keyword == "CALL" {
        return Some("CALL target without complete semantic name resolution");
    }

    // Preserve the classifier's more specific fail-closed reasons for dynamic
    // markers and structural desynchronization. This subset check runs before
    // the operator allow-list only so allow-listing cannot bless an opaque
    // block; it should not mask stronger diagnostics handled by Stage A.
    let scan = canonical_marker_scan(&sql.trim_start().to_ascii_uppercase());
    if PLSQL_SIDE_EFFECT_MARKERS
        .iter()
        .any(|marker| scan.contains(marker))
    {
        return None;
    }
    let shape = analyze_batch(sql);
    if !shape.balanced {
        return None;
    }
    if shape.saw_top_level_after_block_close {
        return None;
    }

    match keyword {
        "DECLARE" => Some("DECLARE section without complete semantic analysis"),
        "BEGIN" => {
            let segments = block_interior_segments(sql);
            if segments.is_empty() {
                return Some("empty or unrecognized PL/SQL body");
            }
            for segment in &segments {
                let trimmed = segment.trim();
                if is_plsql_trivia(trimmed)
                    || is_plsql_null_statement(trimmed)
                    || is_reviewed_dbms_output_statement(trimmed)
                {
                    continue;
                }
                return Some("procedural PL/SQL expression without complete semantic analysis");
            }
            None
        }
        _ => Some("unrecognized PL/SQL invocation context"),
    }
}

/// Parse only a single routine invocation whose arguments cannot themselves
/// execute SQL or another routine. Everything else retains the PL/SQL refusal.
fn parsed_routine_invocation(sql: &str) -> Option<(RoutineRef, Vec<RoutineArgument>)> {
    let keyword = plsql_invocation_keyword(sql)?;
    let source = match keyword {
        "CALL" => sql,
        "BEGIN" => {
            let shape = analyze_batch(sql);
            if !shape.balanced
                || shape.saw_top_level_after_block_close
                || shape.statement_count != 1
            {
                return None;
            }
            let segments = block_interior_segments(sql);
            if segments.len() != 1 {
                return None;
            }
            // The owned string is needed only for the short tokenization below.
            return parse_routine_tokens(&segments[0], false);
        }
        _ => return None,
    };
    parse_routine_tokens(source, true)
}

fn parse_routine_tokens(
    source: &str,
    expect_call: bool,
) -> Option<(RoutineRef, Vec<RoutineArgument>)> {
    let tokens = Tokenizer::new(&OracleDialect {}, source).tokenize().ok()?;
    let tokens: Vec<&Token> = tokens
        .iter()
        .filter(|token| !matches!(token, Token::Whitespace(_)))
        .collect();
    let mut pos = 0;
    if expect_call {
        if !matches!(tokens.first(), Some(Token::Word(word)) if word.quote_style.is_none() && word.value.eq_ignore_ascii_case("CALL"))
        {
            return None;
        }
        pos = 1;
    }
    let mut parts = Vec::new();
    loop {
        let Token::Word(word) = *tokens.get(pos)? else {
            return None;
        };
        if word.value.is_empty()
            || word.value.len() > 128
            || word.value.chars().any(char::is_control)
            || !matches!(word.quote_style, None | Some('"'))
            || (word.quote_style.is_none() && !word.value.is_ascii())
        {
            return None;
        }
        parts.push(RoutineIdentifier::new(
            &word.value,
            word.quote_style.is_some(),
        ));
        pos += 1;
        if matches!(tokens.get(pos), Some(Token::Period)) {
            pos += 1;
            if parts.len() >= 3 {
                return None;
            }
        } else {
            break;
        }
    }
    // @, including a database link on a package member, is never admitted.
    if !matches!(tokens.get(pos), Some(Token::LParen)) {
        return None;
    }
    pos += 1;
    let mut arguments = Vec::new();
    let mut saw_named = false;
    while !matches!(tokens.get(pos), Some(Token::RParen)) {
        if arguments.len() >= 128 {
            return None;
        }
        let name = if matches!(tokens.get(pos + 1), Some(Token::RArrow)) {
            let Token::Word(word) = *tokens.get(pos)? else {
                return None;
            };
            if word.value.is_empty()
                || word.value.len() > 128
                || word.value.chars().any(char::is_control)
                || !matches!(word.quote_style, None | Some('"'))
                || (word.quote_style.is_none() && !word.value.is_ascii())
            {
                return None;
            }
            pos += 2;
            saw_named = true;
            Some(RoutineIdentifier::new(
                &word.value,
                word.quote_style.is_some(),
            ))
        } else {
            if saw_named {
                return None;
            }
            None
        };
        let value = match tokens.get(pos)? {
            Token::Colon
                if matches!(
                    tokens.get(pos + 1),
                    Some(Token::Word(_) | Token::Number(_, _))
                ) =>
            {
                pos += 2;
                RoutineArgumentValue::Bind
            }
            Token::Placeholder(_) => {
                pos += 1;
                RoutineArgumentValue::Bind
            }
            Token::Number(_, _) => {
                pos += 1;
                RoutineArgumentValue::Number
            }
            Token::SingleQuotedString(_) | Token::NationalStringLiteral(_) => {
                pos += 1;
                RoutineArgumentValue::Text
            }
            Token::Word(word)
                if word.quote_style.is_none() && word.value.eq_ignore_ascii_case("NULL") =>
            {
                pos += 1;
                RoutineArgumentValue::Null
            }
            _ => return None,
        };
        arguments.push(RoutineArgument { name, value });
        match tokens.get(pos)? {
            Token::Comma => {
                pos += 1;
                if matches!(tokens.get(pos), Some(Token::RParen)) {
                    return None;
                }
            }
            Token::RParen => break,
            _ => return None,
        }
    }
    pos += 1;
    if matches!(tokens.get(pos), Some(Token::SemiColon)) {
        pos += 1;
    }
    if pos != tokens.len() {
        return None;
    }
    let reference = match parts.as_slice() {
        [member] => RoutineRef {
            schema: None,
            package: None,
            member: member.clone(),
            overload: None,
        },
        [package, member] => RoutineRef {
            schema: None,
            package: Some(package.clone()),
            member: member.clone(),
            overload: None,
        },
        [schema, package, member] => RoutineRef {
            schema: Some(schema.clone()),
            package: Some(package.clone()),
            member: member.clone(),
            overload: None,
        },
        _ => return None,
    };
    Some((reference, arguments))
}

/// Find Oracle sequence `NEXTVAL` pseudocolumn references.
///
/// `NEXTVAL` has no call parentheses, so the UDF detector cannot see it. Oracle
/// accepts `sequence.NEXTVAL`, `schema.sequence.NEXTVAL`, and the latter with a
/// trailing `@dblink`. Advancing a sequence is permanent even if the surrounding
/// transaction rolls back, so a query containing this token shape is never a
/// read-only statement.
///
/// Tokens inside comments and literals are kept out by `sqlparser`'s tokenizer.
/// A quoted `"NEXTVAL"` remains an ordinary delimited identifier and is not the
/// pseudocolumn. An unquoted qualified column named `NEXTVAL` is conservatively
/// treated as the pseudocolumn: over-detection requires a governed READ_WRITE
/// path, while under-detection would irreversibly mutate state at READ_ONLY.
fn sequence_nextval_refs(sql: &str) -> Vec<ObjectRef> {
    let dialect = OracleDialect {};
    let Ok(tokens) = Tokenizer::new(&dialect, sql).tokenize() else {
        return Vec::new();
    };
    let toks: Vec<&Token> = tokens
        .iter()
        .filter(|token| !matches!(token, Token::Whitespace(_)))
        .collect();

    let mut refs = Vec::new();
    for i in 2..toks.len() {
        let Token::Word(pseudocolumn) = toks[i] else {
            continue;
        };
        // OracleDialect keeps an immediately-attached database link in the
        // same word (`NEXTVAL@prod`). Compare the pseudocolumn portion before
        // `@`; spaced `NEXTVAL @ prod` is already the exact-word case.
        let pseudocolumn_name = pseudocolumn
            .value
            .split_once('@')
            .map_or(pseudocolumn.value.as_str(), |(name, _)| name);
        if pseudocolumn.quote_style.is_some()
            || !pseudocolumn_name.eq_ignore_ascii_case("NEXTVAL")
            || !matches!(toks[i - 1], Token::Period)
        {
            continue;
        }
        let Token::Word(sequence) = toks[i - 2] else {
            continue;
        };
        let schema = if i >= 4 && matches!(toks[i - 3], Token::Period) {
            match toks[i - 4] {
                Token::Word(owner) => Some(owner.value.clone()),
                _ => None,
            }
        } else {
            None
        };
        refs.push(ObjectRef::new(schema, sequence.value.clone()));
    }
    refs
}

/// Whether a sequence effect belongs to a top-level query result.
///
/// Oracle does not evaluate a `SELECT sequence.NEXTVAL` merely because the
/// statement was parsed/executed: the result must be fetched. This distinction
/// lets callers that only have an execute-with-rowcount primitive refuse the
/// query rather than falsely reporting that the permanent effect occurred.
fn sequence_nextval_query_requires_fetch(sql: &str) -> bool {
    if sequence_nextval_refs(sql).is_empty() {
        return false;
    }
    match Parser::parse_sql(&OracleDialect {}, sql) {
        Ok(statements) => statements
            .iter()
            .any(|statement| matches!(statement, sqlparser::ast::Statement::Query(_))),
        Err(_) => {
            // Fail closed for valid Oracle query syntax that sqlparser cannot
            // model. PL/SQL is handled by Stage A before this value is exposed.
            let scan = canonical_marker_scan(&sql.trim_start().to_ascii_uppercase());
            let leading = scan.strip_prefix(' ').unwrap_or(&scan);
            leading.starts_with("SELECT ") || leading.starts_with("WITH ")
        }
    }
}

/// The per-classification strict-mode flags threaded into the per-statement
/// classifier. Both default off (the backward-compatible baseline); the
/// served/strict gate flips them on. Purely additive — a set flag can only ever
/// RAISE a statement's classification, never lower it.
#[derive(Clone, Copy, Debug, Default)]
struct StrictModes {
    /// Treat a statement-level `Unknown` purity verdict over a non-empty base
    /// object set as fail-closed `≥ Guarded` (bead .82). Meaningful only with a
    /// bound oracle; under the default `UnknownOracle` this forces *every* read of
    /// a real base object to `Guarded` (the documented aggressive containment).
    statement_unknown_guarded: bool,
    /// Treat a qualified, paren-less identifier whose root qualifier is not in
    /// scope as an unproven callable → `≥ Guarded` (bead .102).
    guard_unresolved_qualified_calls: bool,
}

/// Oracle identifier identity for relation qualifiers. Unquoted names fold to
/// uppercase; quoted names retain their exact spelling. Consequently `EMP` and
/// `"EMP"` resolve to the same identifier, while `EMP` and `"emp"` do not.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct QualifierPart(String);

fn qualifier_part(ident: &Ident) -> QualifierPart {
    QualifierPart(if ident.quote_style.is_some() {
        ident.value.clone()
    } else {
        ident.value.to_ascii_uppercase()
    })
}

type RelationQualifier = Vec<QualifierPart>;

fn alias_qualifier(alias: &TableAlias) -> RelationQualifier {
    vec![qualifier_part(&alias.name)]
}

fn object_name_qualifiers(name: &sqlparser::ast::ObjectName) -> Vec<RelationQualifier> {
    let mut parts = RelationQualifier::new();
    for ident in name.0.iter().filter_map(|part| part.as_ident()) {
        // sqlparser encodes `employees@prod.example.com` as ObjectName parts
        // `[employees@prod, example, com]`. Oracle column qualification uses
        // only the local relation (`employees.name`), so truncate at the first
        // unquoted @ and discard every database-link domain component after it.
        if ident.quote_style.is_none()
            && let Some((relation, _link)) = ident.value.split_once('@')
        {
            if relation.is_empty() {
                return Vec::new();
            }
            parts.push(QualifierPart(relation.to_ascii_uppercase()));
            break;
        }
        parts.push(qualifier_part(ident));
    }
    let mut qualifiers = Vec::new();
    if let Some(last) = parts.last() {
        qualifiers.push(vec![last.clone()]);
    }
    if parts.len() > 1 {
        qualifiers.push(parts);
    }
    qualifiers
}

/// Collect only the relation qualifiers exposed by one SELECT scope. A table
/// alias hides its underlying table/schema qualifier; a schema component alone
/// is never a column qualifier. This is deliberately per-scope — aliases from a
/// nested subquery must not turn an outer `pkg.member` function invocation into
/// a supposed column reference (the fail-open in the first .102 containment).
fn collect_factor_qualifiers(factor: &TableFactor, out: &mut Vec<RelationQualifier>) {
    match factor {
        TableFactor::Table { name, alias, .. } => {
            if let Some(alias) = alias {
                out.push(alias_qualifier(alias));
            } else {
                out.extend(object_name_qualifiers(name));
            }
        }
        TableFactor::NestedJoin {
            table_with_joins,
            alias,
        } => {
            if let Some(alias) = alias {
                out.push(alias_qualifier(alias));
            } else {
                collect_table_with_joins_qualifiers(table_with_joins, out);
            }
        }
        // Without an alias of their own these have no qualifier: Oracle no
        // longer sees the name of the source, and `pkg.fn` calls the package.
        TableFactor::Pivot {
            alias: Some(alias), ..
        }
        | TableFactor::Unpivot {
            alias: Some(alias), ..
        }
        | TableFactor::MatchRecognize {
            alias: Some(alias), ..
        }
        | TableFactor::Derived {
            alias: Some(alias), ..
        }
        | TableFactor::TableFunction {
            alias: Some(alias), ..
        }
        | TableFactor::Function {
            alias: Some(alias), ..
        }
        | TableFactor::UNNEST {
            alias: Some(alias), ..
        }
        | TableFactor::JsonTable {
            alias: Some(alias), ..
        }
        | TableFactor::OpenJsonTable {
            alias: Some(alias), ..
        }
        | TableFactor::XmlTable {
            alias: Some(alias), ..
        }
        | TableFactor::SemanticView {
            alias: Some(alias), ..
        } => out.push(alias_qualifier(alias)),
        // An unaliased derived/table-function factor exposes no reliable dotted
        // qualifier we can prove from syntax alone. Omitting it is fail-closed:
        // a genuine reference is over-restricted rather than a callable admitted.
        _ => {}
    }
}

fn collect_table_with_joins_qualifiers(table: &TableWithJoins, out: &mut Vec<RelationQualifier>) {
    collect_factor_qualifiers(&table.relation, out);
    for join in &table.joins {
        collect_factor_qualifiers(&join.relation, out);
    }
}

fn select_scope_qualifiers(select: &Select) -> Vec<RelationQualifier> {
    let mut out = Vec::new();
    for table in &select.from {
        collect_table_with_joins_qualifiers(table, &mut out);
    }
    out
}

fn select_id(select: &Select) -> usize {
    select as *const Select as usize
}

fn table_factor_id(factor: &TableFactor) -> usize {
    factor as *const TableFactor as usize
}

fn collect_body_select_ids(body: &SetExpr, out: &mut HashSet<usize>) {
    match body {
        SetExpr::Select(select) => {
            out.insert(select_id(select));
        }
        SetExpr::SetOperation { left, right, .. } => {
            collect_body_select_ids(left, out);
            collect_body_select_ids(right, out);
        }
        // A parenthesized Query owns its own query frame and lexical scope.
        SetExpr::Query(_) => {}
        _ => {}
    }
}

struct QueryScopeFrame {
    /// SELECT nodes belonging to this Query's body, excluding WITH bodies and
    /// nested parenthesized Query nodes. Used to end the WITH visibility barrier
    /// exactly when traversal reaches the main query body.
    body_select_ids: HashSet<usize>,
    /// Only a single direct SELECT exposes relation qualifiers to Query-level
    /// ORDER BY/FETCH expressions. Set-operation arm aliases never leak across.
    direct_select_id: Option<usize>,
    order_scope: Vec<RelationQualifier>,
    /// WITH bodies cannot see aliases introduced later by the main query body.
    /// Stop lookup at this frame until traversal reaches a body SELECT.
    barrier_outer: bool,
}

impl QueryScopeFrame {
    fn new(query: &Query) -> Self {
        let mut body_select_ids = HashSet::new();
        collect_body_select_ids(query.body.as_ref(), &mut body_select_ids);
        Self {
            direct_select_id: match query.body.as_ref() {
                SetExpr::Select(select) => Some(select_id(select)),
                _ => None,
            },
            barrier_outer: query.with.is_some(),
            body_select_ids,
            order_scope: Vec::new(),
        }
    }
}

struct SelectScopeFrame {
    /// All relations are visible to the projection, regardless of their textual
    /// order in FROM.
    full_scope: Vec<RelationQualifier>,
    /// FROM/JOIN traversal activates relations left-to-right. This prevents a
    /// later alias from laundering a package call in an earlier JOIN condition.
    active_scope: Vec<RelationQualifier>,
    in_from: bool,
    factor_depth: usize,
    /// Oracle CROSS/OUTER APPLY is lateral even though sqlparser records the
    /// correlation on JoinOperator rather than TableFactor::Derived.
    implicit_lateral_factor_ids: HashSet<usize>,
    /// A non-lateral factor's children cannot correlate to this query block (or
    /// any older block). Treat the frame as a lexical barrier while visiting it.
    suppressed: bool,
}

impl SelectScopeFrame {
    fn new(select: &Select) -> Self {
        let implicit_lateral_factor_ids = select
            .from
            .iter()
            .flat_map(|table| &table.joins)
            .filter(|join| {
                matches!(
                    join.join_operator,
                    sqlparser::ast::JoinOperator::CrossApply
                        | sqlparser::ast::JoinOperator::OuterApply
                )
            })
            .map(|join| table_factor_id(&join.relation))
            .collect();
        Self {
            full_scope: select_scope_qualifiers(select),
            active_scope: Vec::new(),
            in_from: false,
            factor_depth: 0,
            implicit_lateral_factor_ids,
            suppressed: false,
        }
    }

    fn visible_scope(&self) -> &[RelationQualifier] {
        if self.in_from {
            &self.active_scope
        } else {
            &self.full_scope
        }
    }
}

enum QualifierScopeFrame {
    Query(QueryScopeFrame),
    Select(SelectScopeFrame),
}

struct UnresolvedQualifiedCallVisitor<'a> {
    scopes: Vec<QualifierScopeFrame>,
    unresolved: Vec<String>,
    oracle: &'a dyn SideEffectOracle,
}

impl UnresolvedQualifiedCallVisitor<'_> {
    fn qualifier_is_visible(&self, qualifier: &[QualifierPart]) -> bool {
        for frame in self.scopes.iter().rev() {
            match frame {
                QualifierScopeFrame::Select(select) => {
                    if select.suppressed {
                        return false;
                    }
                    if select
                        .visible_scope()
                        .iter()
                        .any(|visible| qualifier.starts_with(visible))
                    {
                        return true;
                    }
                }
                QualifierScopeFrame::Query(query) => {
                    if query
                        .order_scope
                        .iter()
                        .any(|visible| qualifier.starts_with(visible))
                    {
                        return true;
                    }
                    if query.barrier_outer {
                        return false;
                    }
                }
            }
        }
        false
    }

    fn current_select_mut(&mut self) -> Option<&mut SelectScopeFrame> {
        self.scopes.iter_mut().rev().find_map(|frame| match frame {
            QualifierScopeFrame::Select(select) => Some(select),
            QualifierScopeFrame::Query(_) => None,
        })
    }

    fn current_query_mut(&mut self) -> Option<&mut QueryScopeFrame> {
        self.scopes.iter_mut().rev().find_map(|frame| match frame {
            QualifierScopeFrame::Query(query) => Some(query),
            QualifierScopeFrame::Select(_) => None,
        })
    }
}

impl Visitor for UnresolvedQualifiedCallVisitor<'_> {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.scopes
            .push(QualifierScopeFrame::Query(QueryScopeFrame::new(query)));
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        // Retire lexical state in optimized builds too, before checking it.
        let frame = self.scopes.pop();
        debug_assert!(matches!(frame, Some(QualifierScopeFrame::Query(_))));
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        let id = select_id(select);
        if let Some(query) = self.current_query_mut()
            && query.body_select_ids.contains(&id)
        {
            query.barrier_outer = false;
        }
        self.scopes
            .push(QualifierScopeFrame::Select(SelectScopeFrame::new(select)));
        ControlFlow::Continue(())
    }

    fn post_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        let Some(QualifierScopeFrame::Select(scope)) = self.scopes.pop() else {
            debug_assert!(false, "SELECT scope stack must remain balanced");
            return ControlFlow::Continue(());
        };
        if let Some(query) = self.current_query_mut()
            && query.direct_select_id == Some(select_id(select))
        {
            query.order_scope = scope.full_scope;
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        let Some(select) = self.current_select_mut() else {
            return ControlFlow::Continue(());
        };
        if select.factor_depth == 0 {
            if !select.in_from {
                select.in_from = true;
                select.active_scope.clear();
            }
            let lateral = matches!(
                factor,
                TableFactor::Derived { lateral: true, .. }
                    | TableFactor::Function { lateral: true, .. }
                    // Oracle makes these table-producing factors implicitly
                    // lateral: their input expression can reference relations
                    // already activated to the left.
                    | TableFactor::TableFunction { .. }
                    | TableFactor::JsonTable { .. }
                    | TableFactor::XmlTable { .. }
            ) || select
                .implicit_lateral_factor_ids
                .contains(&table_factor_id(factor));
            select.suppressed = !lateral;
        }
        select.factor_depth += 1;
        ControlFlow::Continue(())
    }

    fn post_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        let Some(select) = self.current_select_mut() else {
            return ControlFlow::Continue(());
        };
        debug_assert!(select.factor_depth > 0);
        select.factor_depth = select.factor_depth.saturating_sub(1);
        if select.factor_depth == 0 {
            select.suppressed = false;
            collect_factor_qualifiers(factor, &mut select.active_scope);
        }
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        let parts = match expr {
            Expr::Identifier(part) if part.quote_style.is_none() && part.value.contains('@') => {
                self.unresolved.push(part.to_string());
                return ControlFlow::Continue(());
            }
            Expr::CompoundIdentifier(parts) => parts,
            _ => return ControlFlow::Continue(()),
        };
        if parts.len() < 2 {
            return ControlFlow::Continue(());
        }
        let rendered = parts
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join(".");
        // Oracle's `pkg.fn@dblink` expression syntax resolves a remote callable
        // even when `pkg` is also a local table alias; alias-prefix shadowing
        // does not apply across the database link. Remote table columns put the
        // @link only in the FROM ObjectName, never in the value qualifier.
        if parts
            .iter()
            .any(|part| part.quote_style.is_none() && part.value.contains('@'))
        {
            self.unresolved.push(rendered);
            return ControlFlow::Continue(());
        }
        let qualifier: RelationQualifier = parts[..parts.len() - 1]
            .iter()
            .map(qualifier_part)
            .collect();
        if !self.qualifier_is_visible(&qualifier)
            && !raw_name_from_idents(parts, SyntacticRole::ValuePosition)
                .is_some_and(|name| self.oracle.proves_value_column(&name))
        {
            self.unresolved.push(rendered);
        }
        ControlFlow::Continue(())
    }
}

/// AST/scope-aware scan for qualified, paren-less expression identifiers that
/// are not proven relation-qualified columns. Oracle permits a zero/default-arg
/// function invocation without `()`. Only a relation-qualifier prefix exposed
/// by the current or correlated outer SELECT scope is treated as data; schema
/// names and aliases from sibling/nested scopes never bless a callable. Remote
/// expression identifiers are always unresolved because `fn@dblink` overrides
/// local alias shadowing. Catalog-backed
/// identity is still required for unqualified bare identifiers (the .102
/// residual), but this containment no longer carries the original scope leaks.
fn unresolved_qualified_calls(query: &Query, oracle: &dyn SideEffectOracle) -> Vec<String> {
    let mut visitor = UnresolvedQualifiedCallVisitor {
        scopes: Vec::new(),
        unresolved: Vec::new(),
        oracle,
    };
    let _ = query.visit(&mut visitor);
    visitor.unresolved.sort();
    visitor.unresolved.dedup();
    visitor.unresolved
}

#[derive(Default)]
struct SemanticValueVisitor {
    values: Vec<RawName>,
    builtin_contexts: Vec<BuiltinIdentifierContext>,
    order_alias_expressions: HashSet<*const Expr>,
    /// Addresses of the exact `VECTOR_DISTANCE` metric expressions currently
    /// being visited. The metric is Oracle grammar, not a caller-controlled
    /// data identifier, but this must not suppress an identically named column
    /// elsewhere in the same query.
    vector_metric_expressions: Vec<*const Expr>,
    /// The first `VECTOR_EMBEDDING` argument is a server-owned model grammar
    /// identifier. It is never caller SQL on the governed surface; treating it
    /// as a column would make the resolver prove a fictitious data dependency.
    vector_embedding_model_expressions: Vec<*const Expr>,
}

impl Visitor for SemanticValueVisitor {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        self.order_alias_expressions
            .extend(order_alias_expressions(query));
        self.builtin_contexts
            .push(BuiltinIdentifierContext::from_query(query));
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        self.builtin_contexts.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_select(&mut self, select: &Select) -> ControlFlow<Self::Break> {
        self.builtin_contexts
            .push(BuiltinIdentifierContext::from_select(select));
        ControlFlow::Continue(())
    }

    fn post_visit_select(&mut self, _select: &Select) -> ControlFlow<Self::Break> {
        self.builtin_contexts.pop();
        ControlFlow::Continue(())
    }

    fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if self
            .order_alias_expressions
            .contains(&(expr as *const Expr))
        {
            return ControlFlow::Continue(());
        }
        if let Expr::Function(function) = expr
            && let Some(metric) = vector_distance_metric_expr(function)
        {
            self.vector_metric_expressions.push(metric as *const Expr);
        }
        if let Expr::Function(function) = expr
            && let Some(model) = vector_embedding_model_expr(function)
        {
            self.vector_embedding_model_expressions
                .push(model as *const Expr);
        }
        if self
            .vector_metric_expressions
            .iter()
            .any(|metric| std::ptr::eq(*metric, expr as *const Expr))
            || self
                .vector_embedding_model_expressions
                .iter()
                .any(|model| std::ptr::eq(*model, expr as *const Expr))
        {
            return ControlFlow::Continue(());
        }
        let parts = match expr {
            Expr::Identifier(part) => std::slice::from_ref(part),
            Expr::CompoundIdentifier(parts) => parts.as_slice(),
            _ => return ControlFlow::Continue(()),
        };
        if parts.len() == 1
            && is_semantic_builtin_identifier(
                &parts[0],
                self.builtin_contexts.last().copied().unwrap_or_default(),
            )
        {
            return ControlFlow::Continue(());
        }
        if let Some(name) = raw_name_from_idents(parts, SyntacticRole::ValuePosition) {
            self.values.push(name);
        }
        ControlFlow::Continue(())
    }

    fn post_visit_expr(&mut self, expr: &Expr) -> ControlFlow<Self::Break> {
        if let Expr::Function(function) = expr
            && let Some(metric) = vector_distance_metric_expr(function)
        {
            let metric = metric as *const Expr;
            let position = self
                .vector_metric_expressions
                .iter()
                .rposition(|active| std::ptr::eq(*active, metric))
                .expect("VECTOR_DISTANCE metric was registered before its arguments");
            self.vector_metric_expressions.remove(position);
        }
        if let Expr::Function(function) = expr
            && let Some(model) = vector_embedding_model_expr(function)
        {
            let model = model as *const Expr;
            let position = self
                .vector_embedding_model_expressions
                .iter()
                .rposition(|active| std::ptr::eq(*active, model))
                .expect("VECTOR_EMBEDDING model was registered before its arguments");
            self.vector_embedding_model_expressions.remove(position);
        }
        ControlFlow::Continue(())
    }
}

/// The `ORDER BY` names that can only be an output of the query.
fn order_alias_expressions(query: &Query) -> Vec<*const Expr> {
    let Some(order_by) = &query.order_by else {
        return Vec::new();
    };
    let OrderByKind::Expressions(items) = &order_by.kind else {
        return Vec::new();
    };
    let select = match query.body.as_ref() {
        SetExpr::Select(select) => select,
        // After a set operation Oracle accepts nothing but an output here: any
        // other name is ORA-01785, never a call.
        SetExpr::SetOperation { .. } => {
            return items
                .iter()
                .filter(|item| matches!(item.expr, Expr::Identifier(_)))
                .map(|item| &item.expr as *const Expr)
                .collect();
        }
        _ => return Vec::new(),
    };
    let aliases = select
        .projection
        .iter()
        .filter_map(|item| match item {
            SelectItem::ExprWithAlias { alias, .. } => Some(alias),
            _ => None,
        })
        .collect::<Vec<_>>();
    items
        .iter()
        .filter_map(|item| {
            let Expr::Identifier(identifier) = &item.expr else {
                return None;
            };
            aliases
                .iter()
                .any(|alias| {
                    let normalize = |ident: &Ident| {
                        if ident.quote_style.is_some() {
                            ident.value.clone()
                        } else {
                            ident.value.to_ascii_uppercase()
                        }
                    };
                    normalize(identifier) == normalize(alias)
                })
                .then_some(&item.expr as *const Expr)
        })
        .collect()
}

/// Return the exact third argument when it is one of Oracle's documented
/// `VECTOR_DISTANCE` metric keywords. This intentionally recognizes no quoted
/// identifier, qualified call, named argument, or unreviewed metric spelling.
fn vector_distance_metric_expr(function: &Function) -> Option<&Expr> {
    let [name] = function.name.0.as_slice() else {
        return None;
    };
    let name = name.as_ident()?;
    if name.quote_style.is_some() || !name.value.eq_ignore_ascii_case("VECTOR_DISTANCE") {
        return None;
    }
    let FunctionArguments::List(arguments) = &function.args else {
        return None;
    };
    let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(metric @ Expr::Identifier(identifier)))) =
        arguments.args.get(2)
    else {
        return None;
    };
    is_vector_distance_metric(identifier).then_some(metric)
}

/// Return the exact dictionary-derived model identifier in a bare,
/// unqualified `VECTOR_EMBEDDING(model USING :bind)` call. The inner source
/// remains an ordinary expression and is still visited/proven normally.
fn vector_embedding_model_expr(function: &Function) -> Option<&Expr> {
    let [name] = function.name.0.as_slice() else {
        return None;
    };
    let name = name.as_ident()?;
    if name.quote_style.is_some() || !name.value.eq_ignore_ascii_case("VECTOR_EMBEDDING") {
        return None;
    }
    let FunctionArguments::List(arguments) = &function.args else {
        return None;
    };
    let Some(FunctionArg::Unnamed(FunctionArgExpr::Expr(model @ Expr::Identifier(identifier)))) =
        arguments.args.first()
    else {
        return None;
    };
    (identifier.quote_style.is_none()).then_some(model)
}

fn is_vector_distance_metric(metric: &Ident) -> bool {
    metric.quote_style.is_none()
        && matches!(
            metric.value.to_ascii_uppercase().as_str(),
            "COSINE" | "EUCLIDEAN" | "DOT"
        )
}

#[derive(Clone, Copy, Default)]
pub(crate) struct BuiltinIdentifierContext {
    hierarchy: bool,
    nocycle: bool,
    column_value_source: bool,
}

impl BuiltinIdentifierContext {
    /// What the clauses after the query's body see.
    fn from_query(query: &Query) -> Self {
        match query.body.as_ref() {
            SetExpr::Select(select) => Self::from_select(select),
            _ => Self::default(),
        }
    }

    fn from_select(select: &Select) -> Self {
        Self {
            hierarchy: !select.connect_by.is_empty(),
            nocycle: select.connect_by.iter().any(|clause| match clause {
                sqlparser::ast::ConnectByKind::ConnectBy { nocycle, .. } => *nocycle,
                _ => false,
            }),
            column_value_source: matches!(
                select.from.as_slice(),
                [source]
                    if source.joins.is_empty()
                        && matches!(source.relation, TableFactor::TableFunction { .. } | TableFactor::XmlTable { .. })
            ),
        }
    }
}

pub(crate) fn is_semantic_builtin_identifier(
    ident: &Ident,
    context: BuiltinIdentifierContext,
) -> bool {
    if ident.quote_style.is_some() {
        return false;
    }
    matches!(
        ident.value.to_ascii_uppercase().as_str(),
        "CURRENT_DATE"
            | "CURRENT_TIMESTAMP"
            | "LEVEL"
            | "ROWID"
            | "ROWNUM"
            | "ORA_ROWSCN"
            | "SESSIONTIMEZONE"
            | "DBTIMEZONE"
            | "SYSDATE"
            | "SYSTIMESTAMP"
            | "UID"
            | "USER"
    ) || (context.hierarchy && ident.value.eq_ignore_ascii_case("CONNECT_BY_ISLEAF"))
        || (context.nocycle && ident.value.eq_ignore_ascii_case("CONNECT_BY_ISCYCLE"))
        || (context.column_value_source && ident.value.eq_ignore_ascii_case("COLUMN_VALUE"))
}

fn raw_name_part(ident: &Ident) -> RawNamePart {
    RawNamePart {
        text: ident.value.clone(),
        quoting: if ident.quote_style.is_some() {
            QuoteSemantics::Quoted
        } else {
            QuoteSemantics::Unquoted
        },
    }
}

fn raw_name_from_idents(parts: &[Ident], role: SyntacticRole) -> Option<RawName> {
    if parts.is_empty() {
        return None;
    }
    let mut raw_parts = parts.iter().map(raw_name_part).collect::<Vec<_>>();
    let mut db_link = None;
    if let Some(last) = raw_parts.last_mut() {
        match last.quoting {
            QuoteSemantics::Unquoted => {
                if let Some((name, link)) = last.text.split_once('@') {
                    if name.is_empty() {
                        return None;
                    }
                    if link.is_empty() {
                        return None;
                    }
                    if link.contains('@') {
                        return None;
                    }
                    let name = name.to_owned();
                    let link = link.to_owned();
                    last.text = name;
                    db_link = Some(RawNamePart::unquoted(link));
                }
            }
            QuoteSemantics::Quoted => {}
        }
    }
    let mut name = RawName::new(raw_parts, role);
    name.db_link = db_link;
    Some(name)
}

pub(crate) fn raw_name_from_object(
    name: &sqlparser::ast::ObjectName,
    role: SyntacticRole,
) -> Option<RawName> {
    let parts = name
        .0
        .iter()
        .map(|part| part.as_ident().cloned())
        .collect::<Option<Vec<_>>>()?;
    raw_name_from_idents(&parts, role)
}

/// Every identifier evaluated as a value anywhere inside `node`.
fn value_names(node: &impl Visit) -> Vec<RawName> {
    let mut visitor = SemanticValueVisitor::default();
    let _ = node.visit(&mut visitor);
    visitor.values
}

fn simple_statement_relation(factor: &TableFactor) -> Option<StatementRelation> {
    let TableFactor::Table {
        name, alias, args, ..
    } = factor
    else {
        return None;
    };
    // No column is visible inside a table factor (`AS OF`, `SAMPLE`), so Oracle
    // would call a function of that name.
    if args.is_some() || !value_names(factor).is_empty() {
        return None;
    }
    let name = raw_name_from_object(name, SyntacticRole::FromFactor)?;
    let alias = alias.as_ref().map(|alias| raw_name_part(&alias.name));
    Some(StatementRelation { name, alias })
}

/// Build exact-name resolution work for the conservative served-read subset.
///
/// Only one query block containing plain table/view factors is planned. CTEs,
/// set operations, derived/table-function factors, and other scope-bearing
/// shapes return `None`; a safety caller must refuse those until a per-block
/// resolver can represent them without alias leakage.
#[must_use]
pub fn semantic_read_plan(sql: &str) -> Option<SemanticReadPlan> {
    semantic_read_plan_checked(sql).ok()
}

/// Build and independently cross-check every lexical query block.
pub fn semantic_read_plan_checked(sql: &str) -> Result<SemanticReadPlan, PlanMismatch> {
    semantic_read_plan_checked_with_shape(sql, None)
}

/// [`semantic_read_plan_checked`], but when sqlparser cannot parse `sql` the
/// optional `shape` oracle may supply its read shape (pvlqq.10.18). The plan
/// is then built from the rendered analysis statement by the same code.
pub fn semantic_read_plan_checked_with_shape(
    sql: &str,
    shape: Option<&dyn StatementShapeOracle>,
) -> Result<SemanticReadPlan, PlanMismatch> {
    // This public production read-path API calls sqlparser directly, so it must
    // enforce the same pre-parser budget as classify_raw.  In particular, no
    // caller may reach parser backtracking for an input the classifier refuses.
    if exceeds_sqlparser_square_bracket_budget(sql) {
        return Err(PlanMismatch::ParserWorkBudgetExceeded);
    }
    let parser_sql = normalize_vector_embedding_for_parser(sql);
    let statements = match Parser::parse_sql(&OracleDialect {}, &parser_sql) {
        Ok(statements) => statements,
        Err(_) => vec![
            shape
                .and_then(|oracle| fallback_read_statement(sql, oracle))
                .ok_or(PlanMismatch::UnsupportedShape)?,
        ],
    };
    let [sqlparser::ast::Statement::Query(query)] = statements.as_slice() else {
        return Err(PlanMismatch::UnsupportedShape);
    };
    let mut plan = query_blocks::build(query)?;
    plan.shadowed_calls = shadowed_calls(sql)?;
    planned_relations_match_base_objects(&plan, &query_base_objects(query))?;
    let mut value_check = SemanticValueVisitor::default();
    let _ = query.visit(&mut value_check);
    let planned_values: HashSet<_> = plan.values.iter().cloned().collect();
    let checked_values: HashSet<_> = value_check.values.into_iter().collect();
    if planned_values != checked_values {
        return Err(PlanMismatch::UnsupportedShape);
    }
    Ok(plan)
}

/// Collect exact relation names for an offline compile-time SQL proof. This
/// grants no execution authority and includes DML targets as well as every
/// expression-contained subquery. Unsupported scopes remain unproven.
pub fn compile_static_sql_relations(sql: &str) -> Result<Vec<RawName>, PlanMismatch> {
    if exceeds_sqlparser_square_bracket_budget(sql) {
        return Err(PlanMismatch::ParserWorkBudgetExceeded);
    }
    let statements =
        Parser::parse_sql(&OracleDialect {}, sql).map_err(|_| PlanMismatch::UnsupportedShape)?;
    let [statement] = statements.as_slice() else {
        return Err(PlanMismatch::UnsupportedShape);
    };
    if !matches!(
        statement,
        Statement::Query(_)
            | Statement::Insert(_)
            | Statement::Update(_)
            | Statement::Delete(_)
            | Statement::Merge { .. }
    ) {
        return Err(PlanMismatch::UnsupportedShape);
    }
    struct Relations {
        names: Vec<RawName>,
        depth: usize,
    }
    impl Visitor for Relations {
        type Break = PlanMismatch;
        fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
            self.depth += 1;
            if query.with.is_some() || self.depth > MAX_BLOCK_DEPTH {
                return ControlFlow::Break(PlanMismatch::UnsupportedShape);
            }
            ControlFlow::Continue(())
        }
        fn post_visit_query(&mut self, _: &Query) -> ControlFlow<Self::Break> {
            self.depth -= 1;
            ControlFlow::Continue(())
        }
        fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
            if !matches!(
                factor,
                TableFactor::Table { args: None, .. } | TableFactor::Derived { .. }
            ) {
                return ControlFlow::Break(PlanMismatch::UnsupportedShape);
            }
            ControlFlow::Continue(())
        }
        fn pre_visit_relation(
            &mut self,
            name: &sqlparser::ast::ObjectName,
        ) -> ControlFlow<Self::Break> {
            if !(1..=2).contains(&name.0.len()) || self.names.len() >= MAX_PLANNED_RELATIONS {
                return ControlFlow::Break(PlanMismatch::UnsupportedShape);
            }
            let mut parts = Vec::new();
            for part in &name.0 {
                let Some(ident) = part.as_ident() else {
                    return ControlFlow::Break(PlanMismatch::UnsupportedShape);
                };
                if ident.value.is_empty()
                    || ident.value.len() > 128
                    || ident.value.chars().any(char::is_control)
                {
                    return ControlFlow::Break(PlanMismatch::UnsupportedShape);
                }
                parts.push(match ident.quote_style {
                    None if ident.value.as_bytes()[0].is_ascii_alphabetic()
                        && ident
                            .value
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || b"_$#".contains(&byte)) =>
                    {
                        RawNamePart::unquoted(ident.value.clone())
                    }
                    Some('"') => RawNamePart::quoted(ident.value.clone()),
                    _ => return ControlFlow::Break(PlanMismatch::UnsupportedShape),
                });
            }
            let raw = RawName::new(parts, SyntacticRole::FromFactor);
            if !self.names.contains(&raw) {
                self.names.push(raw);
            }
            ControlFlow::Continue(())
        }
    }
    let mut relations = Relations {
        names: Vec::new(),
        depth: 0,
    };
    match statement.visit(&mut relations) {
        ControlFlow::Break(error) => Err(error),
        ControlFlow::Continue(()) => Ok(relations.names),
    }
}

/// Convert a parsed `ObjectName` (the `schema.table` of a `FROM`/`JOIN` factor)
/// into the guard's [`ObjectRef`]. Multi-part names keep the *last* part as the
/// object name and the *second-to-last* as the schema (`a.b.c` → schema `b`,
/// name `c`); a bare name has no schema. Empty names are skipped by the caller.
fn object_name_to_ref(name: &sqlparser::ast::ObjectName) -> Option<ObjectRef> {
    let parts: Vec<String> = name
        .0
        .iter()
        .filter_map(|p| p.as_ident().map(|i| i.value.clone()))
        .collect();
    match parts.as_slice() {
        [] => None,
        [n] => Some(ObjectRef::new(None, n.clone())),
        [.., schema, n] => Some(ObjectRef::new(Some(schema.clone()), n.clone())),
    }
}

/// Recursive SQLParser visitor that collects every real table/view named by a
/// [`TableFactor::Table`], while retaining the lexical CTE aliases active for
/// the query currently being visited.
///
/// The visitor deliberately follows SQLParser's complete AST traversal instead
/// of hand-enumerating expression positions. `Query` nodes can occur in SELECT
/// lists, predicates, comparison operands, and dialect-specific expressions;
/// missing one can make the side-effect oracle see an empty base-object list.
#[derive(Default)]
struct QueryBaseObjectCollector {
    objects: Vec<ObjectRef>,
    cte_alias_scopes: Vec<HashSet<String>>,
}

impl Visitor for QueryBaseObjectCollector {
    type Break = ();

    fn pre_visit_query(&mut self, query: &Query) -> ControlFlow<Self::Break> {
        let mut aliases = self.cte_alias_scopes.last().cloned().unwrap_or_default();
        if let Some(with) = &query.with {
            aliases.extend(
                with.cte_tables
                    .iter()
                    .map(|cte| cte.alias.name.value.to_ascii_lowercase()),
            );
        }
        self.cte_alias_scopes.push(aliases);
        ControlFlow::Continue(())
    }

    fn post_visit_query(&mut self, _query: &Query) -> ControlFlow<Self::Break> {
        let scope = self.cte_alias_scopes.pop();
        debug_assert!(
            scope.is_some(),
            "every post-visited query must have an alias scope"
        );
        ControlFlow::Continue(())
    }

    fn pre_visit_table_factor(&mut self, factor: &TableFactor) -> ControlFlow<Self::Break> {
        if let TableFactor::Table {
            name, args: None, ..
        } = factor
            && let Some(object) = object_name_to_ref(name)
        {
            let is_cte_reference = object.schema.is_none()
                && self
                    .cte_alias_scopes
                    .last()
                    .is_some_and(|aliases| aliases.contains(&object.name.to_ascii_lowercase()));
            if !is_cte_reference {
                self.objects.push(object);
            }
        }
        ControlFlow::Continue(())
    }
}

/// Walk a `Query` and collect the **base objects** (real tables/views named in
/// `FROM`/`JOIN` factors, including factors inside CTEs, derived queries, and
/// every expression-contained subquery). CTE *alias* names are not base objects,
/// so a `FROM cte` reference is filtered out (its body's base tables are already
/// collected).
///
/// This is the resolved-object set the engine's [`SideEffectOracle::statement_purity`]
/// trigger/VPD walk runs over (a `SELECT`/DML can fire a side-effecting trigger
/// or row-level-security policy function the statement text never names).
/// This collection is safety-critical: omitting a base object can make an empty
/// list look `ProvenReadOnly`, while over-collection can only tighten through a
/// `ProvenSideEffecting` oracle result.
fn query_base_objects(query: &sqlparser::ast::Query) -> Vec<ObjectRef> {
    let mut collector = QueryBaseObjectCollector::default();
    let _ = query.visit(&mut collector);

    // Deduplicate while preserving order (small N; readability over a HashSet).
    let mut seen: HashSet<(Option<String>, String)> = HashSet::new();
    collector
        .objects
        .retain(|object| seen.insert((object.schema.clone(), object.name.clone())));
    collector.objects
}

/// Whether the query carries ANY `FROM`/`JOIN` source at any depth.
///
/// Guards the empty-base-object shortcut below (finding G2). An empty
/// `query_base_objects` set is treated as `ProvenReadOnly`, which is correct for
/// a genuine source-free scalar read (`SELECT 1`) but indistinguishable, on the
/// empty set alone, from a collector that failed to resolve the sources of a
/// query that plainly HAS them. This is hardening, not a demonstrated
/// fail-open: it makes the shortcut depend on a property of the parsed AST
/// rather than on the collector's own completeness, so a future omission in the
/// collector degrades to the configured statement-purity policy instead of
/// silently proving read-only.
///
/// A derived table with no base table (`SELECT * FROM (SELECT 1) d`) reaches
/// this: it has a FROM source and no base objects, so it defers to the oracle.
/// The default `UnknownOracle` therefore fails closed; only the explicit
/// engine-free baseline permits that unproven source-bearing shape.
fn query_has_from_source(query: &sqlparser::ast::Query) -> bool {
    #[derive(Default)]
    struct FromSourceProbe {
        found: bool,
    }
    impl Visitor for FromSourceProbe {
        type Break = ();

        fn pre_visit_table_factor(&mut self, _factor: &TableFactor) -> ControlFlow<Self::Break> {
            // Every FROM/JOIN item is a TableFactor, including derived
            // subqueries, TABLE(...) collections and pivots, so presence of any
            // factor at any depth means the query names a source.
            self.found = true;
            ControlFlow::Break(())
        }
    }
    let mut probe = FromSourceProbe::default();
    let _ = query.visit(&mut probe);
    probe.found
}

/// Whether a `SELECT`/`WITH` query body carries a DML `SetExpr` at any depth —
/// recursing through parenthesized subquery bodies, set operations, CTE bodies,
/// **and the derived (FROM/JOIN) subqueries of a `SELECT`**.
///
/// sqlparser 0.62 maps `WITH cte {INSERT|UPDATE|DELETE|MERGE} …` to a
/// `Statement::Query` whose `body` is `SetExpr::{Insert,Update,Delete,Merge}`
/// — the trailing DML is absorbed as a "query body" rather than surfacing as a
/// separate `Statement::Update`/… . A genuine read body is only
/// `Select`/`Values`/`Table`/set-ops of the same, so the presence of a DML
/// `SetExpr` means a write was smuggled in under a read shell. The classifier
/// must NOT tier such text `Safe`/`ReadOnly` (fail-closed; oracle-cte-dml-body).
///
/// The original fix only inspected the *top-level* body, so a DML `SetExpr`
/// wrapped in a FROM-derived subquery, a JOIN-derived subquery, a nested join,
/// or a UNION branch's `FROM (…)` (`SELECT * FROM (UPDATE t SET x=1)`,
/// `SELECT 1 FROM dual UNION SELECT * FROM (DELETE FROM t)`, …) slipped through
/// to `Safe` — a fail-closed-net hole in the same smuggled-DML class
/// (oracle-derived-dml-body, multi-pass 2026-07). Descending into the `Select`
/// arm's derived tables closes it. Expr-embedded subqueries (a DML in a
/// `WHERE … IN (…)` / scalar subquery) are covered by the reserved-verb
/// canonical scan in [`query_embeds_reserved_dml_verb`].
///
/// The `SetExpr` match is exhaustive on purpose: `SetExpr` is not
/// `#[non_exhaustive]`, so a future sqlparser bump that adds a body variant
/// breaks the build and forces a deliberate read-vs-write triage rather than
/// silently defaulting to read.
fn set_expr_carries_dml(body: &sqlparser::ast::SetExpr) -> bool {
    use sqlparser::ast::SetExpr;
    match body {
        SetExpr::Insert(_) | SetExpr::Update(_) | SetExpr::Delete(_) | SetExpr::Merge(_) => true,
        SetExpr::Query(q) => set_expr_carries_dml(&q.body),
        SetExpr::SetOperation { left, right, .. } => {
            set_expr_carries_dml(left) || set_expr_carries_dml(right)
        }
        SetExpr::Select(select) => select.from.iter().any(table_with_joins_carries_dml),
        SetExpr::Values(_) | SetExpr::Table(_) => false,
    }
}

/// Whether a `Query` (its CTE bodies or its body `SetExpr`) carries DML anywhere.
fn query_carries_dml(query: &sqlparser::ast::Query) -> bool {
    if let Some(with) = &query.with
        && with.cte_tables.iter().any(|c| query_carries_dml(&c.query))
    {
        return true;
    }
    set_expr_carries_dml(&query.body)
}

/// Whether any relation of a `FROM` item (its base factor or its joins) is a
/// derived subquery / nested join that carries DML.
fn table_with_joins_carries_dml(twj: &sqlparser::ast::TableWithJoins) -> bool {
    table_factor_carries_dml(&twj.relation)
        || twj
            .joins
            .iter()
            .any(|j| table_factor_carries_dml(&j.relation))
}

/// Whether a single table factor is a derived subquery / nested join whose body
/// carries DML. Non-subquery factors (base tables, table functions, pivots, …)
/// name no DML body here — a table *function* that calls a side-effecting
/// routine is caught separately by the UDF purity consult.
fn table_factor_carries_dml(factor: &sqlparser::ast::TableFactor) -> bool {
    use sqlparser::ast::TableFactor;
    match factor {
        TableFactor::Derived { subquery, .. } => query_carries_dml(subquery),
        TableFactor::NestedJoin {
            table_with_joins, ..
        } => table_with_joins_carries_dml(table_with_joins),
        _ => false,
    }
}

/// Fail-closed net for a reserved DML verb (`INSERT` / `UPDATE` / `DELETE`)
/// smuggled inside an **expression** subquery of a `SELECT` — a `WHERE … IN
/// (UPDATE …)`, a scalar `(DELETE …)`, `EXISTS (INSERT …)`, etc. — which the
/// structural [`set_expr_carries_dml`] walk (FROM/JOIN/CTE/set-op only) does not
/// descend into. These three verbs are Oracle **reserved** words: in a genuine
/// read they can appear only as `FOR UPDATE` (which the caller already forces
/// `Guarded` via `query.locks`), never as an identifier, so scanning the
/// canonicalized token stream (string/`q'[…]'`/quoted-identifier literals and
/// comments already collapsed by [`canonical_marker_scan`], word-boundaried by
/// the surrounding spaces) adds **no** false positive on a legitimate read while
/// closing the Expr-embedded smuggled-DML case (oracle-derived-dml-body).
/// `MERGE` is deliberately excluded — it is a *non-reserved* Oracle keyword that
/// may legally be a column/table/alias name, so a bare-token scan for it would
/// over-restrict real reads; a structural `MERGE` is still caught by
/// [`set_expr_carries_dml`].
fn query_embeds_reserved_dml_verb(sql: &str) -> bool {
    let scan = canonical_marker_scan(&sql.to_ascii_uppercase());
    [" INSERT ", " UPDATE ", " DELETE "]
        .iter()
        .any(|verb| scan.contains(verb))
}

/// Fold the conservative, parser-INDEPENDENT leading-verb floor into a
/// statement's parser-derived classification (bead QA100 .84, defense-in-depth
/// fix #2). A statement whose LEADING tokens name a DCL/admin operation floors at
/// `Admin`; an object-DDL leading verb floors at `Ddl`; anything else contributes
/// no floor. The floor is applied as a pure MAX on BOTH the danger tier and the
/// required level, so a *successful* parse can never LOWER a statement below the
/// tier its leading tokens demand — even if sqlparser evolves a new, lower-tier
/// arm for it, or its arm is (mis)mapped here. This is the tighten-only twin of
/// the parse-failure branch, which already applies the same leading-verb scans.
///
/// `Forbidden` (required `None`) is the strictest verdict; the floor never
/// re-admits it to a permissible level. The admin scan is consulted FIRST so an
/// admin-scope leading verb (GRANT / ALTER USER / …) wins over the broader
/// object-DDL match.
fn raise_to_leading_floor(class: StatementClass, sql: &str) -> StatementClass {
    let upper = sql.trim_start().to_ascii_uppercase();
    let (floor_danger, floor_level) = if starts_with_admin_verb(&upper) {
        (DangerLevel::Destructive, OperatingLevel::Admin)
    } else if starts_with_ddl_verb(&upper) {
        (DangerLevel::Destructive, OperatingLevel::Ddl)
    } else {
        return class;
    };
    StatementClass {
        danger: class.danger.max(floor_danger),
        // `None` (Forbidden) is the strictest verdict; `map` preserves it, so the
        // floor never relaxes a Forbidden statement back to a permissible level.
        required: class.required.map(|level| level.max(floor_level)),
        objects: class.objects,
        r15_derivation: class.r15_derivation,
    }
}

/// Classify a single pre-split, pure-SQL statement (Stage B + purity consult).
fn classify_statement(
    sql: &str,
    oracle: &dyn SideEffectOracle,
    shape: Option<&dyn StatementShapeOracle>,
    modes: StrictModes,
    verified_local_vector_embedding: bool,
) -> StatementClass {
    use sqlparser::ast::Statement;
    let dialect = OracleDialect {};
    let parser_sql = normalize_vector_embedding_for_parser(sql);
    // The analysis SQL of a read-shape fallback statement (pvlqq.10.18).
    let mut analysis_sql: Option<String> = None;
    let parsed = match Parser::parse_sql(&dialect, &parser_sql) {
        Ok(stmts) if stmts.len() == 1 => stmts.into_iter().next().expect("len 1"),
        // Unparseable or unexpectedly multi → fail-closed. Before settling on the
        // ReadWrite default, run a leading admin/DCL verb scan over the
        // canonicalized (literal/quote-aware, word-boundaried) text: sqlparser
        // 0.62 cannot parse most Oracle admin statements (`GRANT DBA`, `ALTER
        // USER … IDENTIFIED BY`, `ALTER SYSTEM/DATABASE/PROFILE`, `AUDIT`/
        // `NOAUDIT`, `CREATE/ALTER/DROP USER|ROLE`, …), and under-levelling every
        // one of them to ReadWrite lets a ReadWrite-elevated session run
        // privilege escalation with no Admin step-up. A leading admin verb forces
        // Destructive / Admin; genuinely non-admin unparseable SQL keeps the
        // ReadWrite fail-closed default (oracle-clgt.3).
        _ => {
            let upper = sql.trim_start().to_ascii_uppercase();
            if starts_with_admin_verb(&upper) {
                return StatementClass {
                    danger: DangerLevel::Destructive,
                    required: Some(OperatingLevel::Admin),
                    objects: Vec::new(),
                    r15_derivation: None,
                };
            }
            // Object-level destructive DDL that sqlparser 0.62 cannot parse —
            // RENAME / PURGE / FLASHBACK <table> / (DIS)ASSOCIATE STATISTICS —
            // would otherwise under-level to Guarded/ReadWrite, letting a
            // ReadWrite-elevated session run irreversible DDL with no Ddl
            // step-up and bypassing the schema deny_ddl / guarded-destructive
            // policy. Force Destructive / Ddl (oracle-j1ep.3). Runs AFTER the
            // admin scan so the database-level FLASHBACK forms already escalated
            // to Admin above.
            if starts_with_ddl_verb(&upper) {
                return StatementClass {
                    danger: DangerLevel::Destructive,
                    required: Some(OperatingLevel::Ddl),
                    objects: Vec::new(),
                    r15_derivation: None,
                };
            }
            // A dangerous verb BURIED after a benign leading clause in an
            // unparseable single segment (`SELECT 1 FROM dual <nl> DROP TABLE t`)
            // is a no-`;` desync — the pure-SQL analog of the buried-`;`
            // (saw_buried_semicolon) and trailing-SQL-after-END
            // (saw_top_level_after_block_close) arms. The leading SELECT means
            // the admin/DDL scans above do not fire; without this it falls
            // through to Guarded/ReadWrite and a ReadWrite session would be
            // Allowed to run the hidden GRANT/DROP/TRUNCATE/no-WHERE-UPDATE once
            // any per-statement / savepoint-preview executor splits the batch.
            // Fail closed, symmetric with the `;`-delimited form (oracle-b6yl.1).
            if has_buried_dangerous_verb(&upper) {
                return StatementClass::forbidden();
            }
            // pvlqq.10.18: a read shape from a grammar that accepts the
            // statement is classified as its analysis query by the code below.
            // Only a complete single read can come back; anything else keeps
            // the ReadWrite fail-closed default.
            match shape.and_then(|oracle| fallback_read_analysis(sql, oracle)) {
                Some((text, statement)) => {
                    analysis_sql = Some(text);
                    statement
                }
                None => {
                    return StatementClass {
                        danger: DangerLevel::Guarded,
                        required: Some(OperatingLevel::ReadWrite),
                        objects: Vec::new(),
                        r15_derivation: None,
                    };
                }
            }
        }
    };
    let guarded_rw = |objects: Vec<String>| StatementClass {
        danger: DangerLevel::Guarded,
        required: Some(OperatingLevel::ReadWrite),
        objects,
        r15_derivation: None,
    };
    let destructive = |level: OperatingLevel, objects: Vec<String>| StatementClass {
        danger: DangerLevel::Destructive,
        required: Some(level),
        objects,
        r15_derivation: None,
    };
    // NOTE: `Statement::Variant { .. }` matches tuple / newtype variants too
    // (their fields are positional `0`, `1`, …), so every arm below uses the
    // uniform `{ .. }` form except genuine field-less unit variants.
    let base = match parsed {
        Statement::Query(ref query) => {
            // A `Statement::Query` whose body is (or contains, under a set
            // operation / parenthesized subquery / CTE body / FROM-JOIN derived
            // subquery) a DML `SetExpr` is a smuggled write: `WITH a AS (SELECT …)
            // UPDATE t SET …` parses as Query→SetExpr::Update, and
            // `SELECT * FROM (UPDATE t SET x=1)` hides the write in a derived
            // subquery — neither surfaces as `Statement::Update`. Fail closed to a
            // write classification so a READ_ONLY session never sees an
            // `allow`/ReadOnly verdict for text carrying a
            // UPDATE/DELETE/MERGE/INSERT (oracle-cte-dml-body /
            // oracle-derived-dml-body). The reserved-verb canonical scan closes
            // the remaining Expr-embedded case (`WHERE … IN (UPDATE …)`, scalar
            // `(DELETE …)`) the structural walk does not descend into.
            // A fallback statement is scanned in both texts: a verb in either
            // keeps the statement off the read path.
            if set_expr_carries_dml(&query.body)
                || query_embeds_reserved_dml_verb(sql)
                || analysis_sql
                    .as_deref()
                    .is_some_and(query_embeds_reserved_dml_verb)
            {
                return guarded_rw(Vec::new());
            }
            // `sequence.NEXTVAL` is syntactically a pseudocolumn rather than a
            // function call, but it permanently advances sequence state even if
            // the surrounding transaction rolls back. It therefore requires the
            // governed READ_WRITE path and must never reach `oracle_query`.
            let mut sequence_nextvals = sequence_nextval_refs(sql);
            if let Some(analysis) = analysis_sql.as_deref() {
                sequence_nextvals.extend(sequence_nextval_refs(analysis));
            }
            if !sequence_nextvals.is_empty() {
                return guarded_rw(
                    sequence_nextvals
                        .into_iter()
                        .map(|sequence| sequence.name)
                        .collect(),
                );
            }
            // SELECT/WITH: Safe only if it calls no unproven user-defined
            // function (R15). Any UDF not ProvenReadOnly → Guarded.
            // The analysis text names exactly the calls the grammar found; the
            // Oracle text has `word (` clauses (`KEEP (…)`) that are not calls.
            let calls = user_defined_calls(
                analysis_sql.as_deref().unwrap_or(sql),
                verified_local_vector_embedding,
            );
            let all_proven = calls
                .iter()
                .all(|c| oracle.routine_purity(c).permits_safe());
            let mut effect_floor = OperatingLevel::ReadOnly;
            for call in &calls {
                if let Some(effects) = oracle.routine_call_effects(call) {
                    let Ok(level) = admit(&effects, AdmissionContext::CustomToolCall) else {
                        return StatementClass {
                            danger: DangerLevel::Forbidden,
                            required: None,
                            objects: calls.iter().map(|call| call.name.clone()).collect(),
                            r15_derivation: Some(R15Derivation::UnprovenPresent),
                        };
                    };
                    if effects.iter().any(|effect| effect != RoutineEffect::ReadDb) {
                        return StatementClass {
                            danger: DangerLevel::Forbidden,
                            required: None,
                            objects: calls.iter().map(|call| call.name.clone()).collect(),
                            r15_derivation: Some(R15Derivation::UnprovenPresent),
                        };
                    }
                    effect_floor = effect_floor.max(level);
                }
            }
            // The engine's trigger/VPD walk also gets a say: a UDF-free SELECT
            // can still fire side-effecting database logic the SQL text never
            // names. The default `UnknownOracle` leaves that statement-level
            // verdict unproven, which the default classifier fails closed. Only
            // an explicit engine-free baseline may opt out after an independent
            // semantic-read proof.
            let base_objects = query_base_objects(query);
            // G2: the empty set alone cannot distinguish a genuine source-free
            // scalar read from a collector that missed the sources of a query
            // that has them. Grant the shortcut only when the AST itself shows
            // no FROM/JOIN anywhere; otherwise defer to the configured policy.
            let stmt_purity = if base_objects.is_empty() && !query_has_from_source(query) {
                Purity::ProvenReadOnly
            } else {
                oracle.statement_purity(&base_objects)
            };
            let stmt_blocks_safe = matches!(stmt_purity, Purity::ProvenSideEffecting)
                || (modes.statement_unknown_guarded && matches!(stmt_purity, Purity::Unknown));
            // `SELECT … FOR UPDATE` (incl. OF/NOWAIT/SKIP LOCKED) takes row
            // locks and holds a transaction open — levels.rs:93 documents it as
            // Guarded, never Safe. The AST carries `query.locks`; a non-empty
            // lock list forces the guarded branch (oracle-ajm2.6).
            let has_row_lock = !query.locks.is_empty();
            // A qualified, paren-less callable in value position invokes a
            // function Oracle never required `()` for (bead .102). Opt-in
            // (served/strict): a `root.member` whose root is not a table / view /
            // alias in the current/correlated scope is an unproven call → block Safe.
            let unresolved_calls = if modes.guard_unresolved_qualified_calls {
                unresolved_qualified_calls(query, oracle)
            } else {
                Vec::new()
            };
            let has_unresolved_call = !unresolved_calls.is_empty();
            let stmt_pure = (calls.is_empty() || all_proven)
                && effect_floor == OperatingLevel::ReadOnly
                && !stmt_blocks_safe
                && !has_row_lock
                && !has_unresolved_call;
            let r15_derivation = (!calls.is_empty()).then_some(if all_proven {
                R15Derivation::AllProvenReadOnly
            } else {
                R15Derivation::UnprovenPresent
            });
            let mut objects: Vec<String> = calls.iter().map(|c| c.name.clone()).collect();
            if stmt_pure {
                StatementClass {
                    danger: DangerLevel::Safe,
                    required: Some(OperatingLevel::ReadOnly),
                    objects,
                    r15_derivation,
                }
            } else {
                if stmt_blocks_safe {
                    objects.extend(base_objects.iter().map(|o| o.name.clone()));
                }
                objects.extend(unresolved_calls);
                StatementClass {
                    danger: if effect_floor >= OperatingLevel::Ddl {
                        DangerLevel::Destructive
                    } else {
                        DangerLevel::Guarded
                    },
                    required: Some(OperatingLevel::ReadWrite.max(effect_floor)),
                    objects,
                    r15_derivation,
                }
            }
        }
        Statement::Insert(_) => guarded_rw(Vec::new()),
        Statement::Update(u) => {
            if u.selection.is_none() {
                destructive(OperatingLevel::ReadWrite, Vec::new()) // no WHERE
            } else {
                guarded_rw(Vec::new())
            }
        }
        Statement::Delete(d) => {
            if d.selection.is_none() {
                destructive(OperatingLevel::ReadWrite, Vec::new()) // no WHERE
            } else {
                guarded_rw(Vec::new())
            }
        }
        Statement::Merge { .. } => guarded_rw(Vec::new()),
        Statement::Explain { .. } => StatementClass {
            // EXPLAIN PLAN writes PLAN_TABLE — Guarded, never Safe (§5.4/§5.8).
            danger: DangerLevel::Guarded,
            required: Some(OperatingLevel::ReadWrite),
            objects: Vec::new(),
            r15_derivation: None,
        },
        // Transaction control, cursor lifecycle, table locks, non-role session
        // SET, and CALL are session-/transaction-scoped ReadWrite operations —
        // neither DDL nor DCL. They are enumerated EXPLICITLY so they keep their
        // Guarded/ReadWrite floor rather than being swept into the fail-closed
        // `Forbidden` default at the bottom (bead QA100 .84 fix #1). `SET ROLE`
        // is NOT here — it is DCL and is handled with the Admin set below.
        Statement::Commit { .. }
        | Statement::Rollback { .. }
        | Statement::Savepoint { .. }
        | Statement::ReleaseSavepoint { .. }
        | Statement::StartTransaction { .. }
        | Statement::Declare { .. }
        | Statement::Fetch { .. }
        | Statement::Open { .. }
        | Statement::Close { .. }
        | Statement::Lock { .. }
        | Statement::LockTables { .. }
        | Statement::UnlockTables
        | Statement::Call { .. } => guarded_rw(Vec::new()),
        // DROP USER / DROP ROLE is account/role administration (cross-schema
        // DCL, levels.rs:37), NOT ordinary object DDL — it requires Admin, not
        // Ddl. Matched BEFORE the generic object `Drop` arm; other DROPs
        // (TABLE/VIEW/INDEX/…) stay Ddl (oracle-clgt.3).
        Statement::Drop {
            object_type: sqlparser::ast::ObjectType::User | sqlparser::ast::ObjectType::Role,
            ..
        } => destructive(OperatingLevel::Admin, Vec::new()),
        // DCL / privilege / security / instance / whole-database administration →
        // Admin. GRANT/REVOKE/DENY touch the privilege model; role & policy
        // create/alter/drop, database create/attach, secrets, servers/connectors,
        // and instance verbs (KILL/FLUSH/DISCARD/INSTALL) are all account- or
        // instance-level. `SET [SESSION|LOCAL] ROLE …` (Statement::Set(SetRole))
        // enables a possibly write-bearing role post-connect and is DCL. Every one
        // of these previously fell through the catch-all and under-levelled to
        // ReadWrite (oracle-clgt.3 / oracle-clgt.13 / bead QA100 .84).
        Statement::Set(sqlparser::ast::Set::SetRole { .. })
        | Statement::Grant { .. }
        | Statement::Deny { .. }
        | Statement::Revoke { .. }
        | Statement::CreateRole { .. }
        | Statement::AlterRole { .. }
        | Statement::CreatePolicy { .. }
        | Statement::AlterPolicy { .. }
        | Statement::DropPolicy { .. }
        | Statement::CreateSchema { .. }
        | Statement::CreateDatabase { .. }
        | Statement::AttachDatabase { .. }
        | Statement::CreateSecret { .. }
        | Statement::DropSecret { .. }
        | Statement::CreateServer { .. }
        | Statement::CreateConnector { .. }
        | Statement::AlterConnector { .. }
        | Statement::DropConnector { .. }
        | Statement::Kill { .. }
        | Statement::Flush { .. }
        | Statement::Discard { .. }
        | Statement::Install { .. } => destructive(OperatingLevel::Admin, Vec::new()),
        // Any OTHER session-local `SET` (SET TRANSACTION READ ONLY, SET <NLS
        // param>, …) is benign session state — Guarded/ReadWrite. Placed AFTER the
        // `Set(SetRole)` DCL arm so role-switching never reaches here.
        Statement::Set(_) => guarded_rw(Vec::new()),
        // Object-level DDL (schema-object create/alter/drop, COMMENT ON, ANALYZE,
        // TRUNCATE, table stats/cache). Oracle DDL implicit-commits before AND
        // after and cannot be rolled back, so NONE of these may run at ReadWrite —
        // they floor at Ddl. Every variant sqlparser 0.62 can produce for these
        // forms is enumerated so a parsed-but-unmatched DDL statement can never
        // fall through to the old ReadWrite default again (bead QA100 .84 fix #1).
        Statement::CreateTable { .. }
        | Statement::CreateView { .. }
        | Statement::CreateVirtualTable { .. }
        | Statement::CreateIndex { .. }
        | Statement::CreateSequence { .. }
        | Statement::CreateDomain { .. }
        | Statement::CreateType { .. }
        | Statement::CreateExtension { .. }
        | Statement::CreateCollation { .. }
        | Statement::CreateFunction { .. }
        | Statement::CreateTrigger { .. }
        | Statement::CreateProcedure { .. }
        | Statement::CreateMacro { .. }
        | Statement::CreateStage { .. }
        | Statement::CreateOperator { .. }
        | Statement::CreateOperatorClass { .. }
        | Statement::CreateOperatorFamily { .. }
        | Statement::AlterTable { .. }
        | Statement::AlterIndex { .. }
        | Statement::AlterView { .. }
        | Statement::AlterType { .. }
        | Statement::AlterFunction { .. }
        | Statement::AlterCollation { .. }
        | Statement::AlterSchema { .. }
        | Statement::AlterOperator { .. }
        | Statement::AlterOperatorClass { .. }
        | Statement::AlterOperatorFamily { .. }
        | Statement::Drop { .. }
        | Statement::DropFunction { .. }
        | Statement::DropDomain { .. }
        | Statement::DropProcedure { .. }
        | Statement::DropTrigger { .. }
        | Statement::DropExtension { .. }
        | Statement::DropOperator { .. }
        | Statement::DropOperatorClass { .. }
        | Statement::DropOperatorFamily { .. }
        | Statement::Truncate { .. }
        | Statement::Comment { .. }
        | Statement::Analyze { .. }
        | Statement::OptimizeTable { .. }
        | Statement::Cache { .. }
        | Statement::UNCache { .. }
        | Statement::Msck { .. } => destructive(OperatingLevel::Ddl, Vec::new()),
        // Anything else sqlparser recognizes but this classifier does not
        // explicitly tier (exotic non-Oracle DDL, data-movement, dynamic EXECUTE,
        // SHOW/USE, …) fails CLOSED to Forbidden — NEVER the old ReadWrite default.
        // A successful parse is not a license to admit an unrecognized statement
        // below its true floor (bead QA100 .84 fix #1). An operator who genuinely
        // needs a specific such statement can allow-list it by exact bytes.
        _ => StatementClass::forbidden(),
    };
    // Defense in depth (bead QA100 .84 fix #2): fold in the parser-INDEPENDENT
    // leading-verb floor so a successful parse can never LOWER a statement below
    // the DDL/DCL/Admin tier its leading tokens demand.
    raise_to_leading_floor(base, sql)
}

/// Split a benign, balanced PL/SQL block's *outer* body (the tokens strictly
/// between the `BEGIN` that drives block depth 0→1 and its matching `END`) into
/// its top-level statement segments, reconstructed as SQL text. The single depth
/// model mirrors [`analyze_batch`] exactly (`BEGIN`/`IF`/`CASE`/`LOOP` open a
/// level, `END`/`END IF`/`END LOOP`/`END CASE` close one, whitespace never
/// resets `expecting_close`), so `;` terminators buried inside nested control
/// flow stay attached to their enclosing segment and only depth-1 `;` split the
/// body. Used to re-apply the bare-statement classifier to a block's interior so
/// wrapping a statement in `BEGIN … END` can never LOWER its classification
/// (iec3.2.30). Extraction only — classification stays in [`classify_statement`].
fn block_interior_segments(sql: &str) -> Vec<String> {
    let Ok(tokens) = Tokenizer::new(&OracleDialect {}, sql).tokenize() else {
        return Vec::new();
    };
    let mut depth: i64 = 0;
    let mut expecting_close = false;
    let mut in_body = false;
    let mut segments: Vec<String> = Vec::new();
    let mut current = String::new();
    for token in &tokens {
        match token {
            Token::Word(w) => {
                let keyword = w
                    .quote_style
                    .is_none()
                    .then(|| w.value.to_ascii_uppercase());
                match keyword.as_deref() {
                    Some("BEGIN") => {
                        depth += 1;
                        expecting_close = false;
                        if depth == 1 && !in_body {
                            // The opening BEGIN: the body starts AFTER it, so the
                            // BEGIN keyword itself is never part of a segment.
                            in_body = true;
                            continue;
                        }
                    }
                    Some("IF") | Some("CASE") | Some("LOOP") => {
                        if !expecting_close {
                            depth += 1;
                        }
                        expecting_close = false;
                    }
                    Some("END") => {
                        depth -= 1;
                        expecting_close = true;
                        if depth == 0 && in_body {
                            // The matching outer END: flush any trailing segment
                            // and stop before appending the END itself.
                            if !current.trim().is_empty() {
                                segments.push(std::mem::take(&mut current));
                            }
                            break;
                        }
                    }
                    // Any other word (incl. DECLARE) is ordinary content.
                    _ => expecting_close = false,
                }
            }
            Token::SemiColon => {
                expecting_close = false;
                if in_body && depth == 1 {
                    // A body top-level statement boundary: flush and drop the `;`.
                    if !current.trim().is_empty() {
                        segments.push(std::mem::take(&mut current));
                    }
                    continue;
                }
            }
            // Whitespace/comments must NOT reset `expecting_close` (`END <ws> IF`).
            Token::Whitespace(_) => {}
            _ => expecting_close = false,
        }
        if in_body {
            current.push_str(&token.to_string());
        }
    }
    segments
}

/// The classification floor contributed by a benign block's interior: the MAX
/// `(danger, required level)` over every interior statement that parses cleanly
/// as exactly one SQL statement, obtained by re-running the SAME bare-statement
/// classifier ([`classify_statement`]) — the single source of truth, so a
/// WHERE-less DML inside a block earns the same Destructive/ReadWrite tier it
/// earns bare (iec3.2.30). Segments that do not parse cleanly (control flow,
/// PL/SQL-only statements) contribute nothing, and a cleanly-parsed single
/// statement never classifies Forbidden here (the [`classify_statement`] match
/// arms only ever return Safe/Guarded/Destructive), so this can only ever RAISE
/// the floor — never lower it and never introduce a level-less verdict.
fn block_interior_floor(
    sql: &str,
    oracle: &dyn SideEffectOracle,
    modes: StrictModes,
) -> Option<(DangerLevel, OperatingLevel)> {
    let mut acc: Option<(DangerLevel, OperatingLevel)> = None;
    for seg in block_interior_segments(sql) {
        // Only fold in a segment that parses as exactly one SQL statement.
        // Routing an unparseable/multi segment through `classify_statement`
        // would hit its fail-closed admin/DDL/buried-verb scans and could
        // OVER-raise a benign WHERE-qualified block (e.g. an `IF … UPDATE …
        // WHERE …; END IF` control-flow segment) — the pre-check keeps the fold
        // a faithful reuse of the bare-statement path, nothing more.
        if Parser::parse_sql(&OracleDialect {}, &seg)
            .map(|s| s.len())
            .unwrap_or(0)
            != 1
        {
            continue;
        }
        let class = classify_statement(&seg, oracle, None, modes, false);
        if let Some(level) = class.required {
            acc = Some(match acc {
                Some((d, l)) => (d.max(class.danger), l.max(level)),
                None => (class.danger, level),
            });
        }
    }
    acc
}

/// The fail-closed, engine-aware classifier.
#[derive(Clone)]
pub struct Classifier {
    config: ClassifierConfig,
    oracle: Arc<dyn SideEffectOracle>,
    /// Read shapes for statements sqlparser cannot parse (pvlqq.10.18).
    /// `None`, the engine-free default, keeps every parse failure refused.
    shape_oracle: Option<Arc<dyn StatementShapeOracle>>,
    statement_unknown_guarded: bool,
}

impl Default for Classifier {
    fn default() -> Self {
        Classifier {
            config: ClassifierConfig::new(),
            oracle: Arc::new(UnknownOracle),
            shape_oracle: None,
            statement_unknown_guarded: true,
        }
    }
}

impl Classifier {
    /// A classifier with the default fail-closed oracle (no engine bound).
    ///
    /// The default treats a statement-level [`Purity::Unknown`] verdict as
    /// guarded. Use [`Self::engine_free_baseline`] only where an independently
    /// enforced semantic-read proof makes the historical engine-free posture
    /// safe.
    #[must_use]
    pub fn new(config: ClassifierConfig) -> Self {
        Classifier {
            config,
            oracle: Arc::new(UnknownOracle),
            shape_oracle: None,
            statement_unknown_guarded: true,
        }
    }

    /// Construct the explicit historical engine-free baseline.
    ///
    /// This permits a statement-level [`Purity::Unknown`] verdict for a plain
    /// read, exactly as `Classifier::default()` did before bead
    /// `oraclemcp-ge6xe.1`. It is only appropriate when the caller has an
    /// independent fail-closed semantic-read gate, when a test deliberately
    /// isolates text-local classification, or for offline re-derivation of a
    /// certificate that never admits SQL. It must never be a caller's sole
    /// admission check for user-supplied SQL.
    #[must_use]
    pub fn engine_free_baseline(config: ClassifierConfig) -> Self {
        Classifier {
            config,
            oracle: Arc::new(UnknownOracle),
            shape_oracle: None,
            statement_unknown_guarded: false,
        }
    }

    /// Bind the engine's real side-effect oracle (from the consumer side).
    #[must_use]
    pub fn with_oracle(mut self, oracle: Arc<dyn SideEffectOracle>) -> Self {
        self.oracle = oracle;
        self
    }

    /// Bind a read-shape oracle consulted only when sqlparser cannot parse a
    /// single statement (pvlqq.10.18).
    #[must_use]
    pub fn with_shape_oracle(mut self, shape_oracle: Arc<dyn StatementShapeOracle>) -> Self {
        self.shape_oracle = Some(shape_oracle);
        self
    }

    /// The bound read-shape oracle, for read-path consumers that build their
    /// own plan or classifier from the same statement.
    #[must_use]
    pub fn shape_oracle(&self) -> Option<Arc<dyn StatementShapeOracle>> {
        self.shape_oracle.clone()
    }

    /// Tighten statement-level `Unknown` purity to `Guarded` for SELECT base
    /// objects.
    ///
    /// This is the default posture. The method remains an idempotent explicit
    /// assertion for callers that construct an engine-free baseline before
    /// binding a semantic oracle.
    #[must_use]
    pub fn with_statement_unknown_guarded(mut self) -> Self {
        self.statement_unknown_guarded = true;
        self
    }

    /// The fully fail-closed **served/strict** posture: assert the default
    /// statement-level `Unknown` tightening (bead .82) and guard qualified
    /// paren-less callables (bead .102). Intended for the served raw-query gate
    /// where usability is subordinate to fail-closed safety; the caller accepts
    /// that reads then require a bound engine oracle proving the base objects
    /// read-only, or an operator allow-list entry.
    #[must_use]
    pub fn served_strict(mut self) -> Self {
        self.statement_unknown_guarded = true;
        self.config.guard_unresolved_qualified_calls = true;
        self
    }

    /// The strict-mode flags this classifier threads into per-statement analysis.
    fn modes(&self) -> StrictModes {
        StrictModes {
            statement_unknown_guarded: self.statement_unknown_guarded,
            guard_unresolved_qualified_calls: self.config.guard_unresolved_qualified_calls,
        }
    }

    /// Classify a statement / batch into a [`GuardDecision`], fail-closed, and
    /// attach the certificate built from this exact final decision.
    #[must_use]
    pub fn classify(&self, sql: &str) -> GuardDecision {
        let decision = self.classify_raw(sql, false);
        let decision = self.tighten_dml_routine_effects(sql, decision);
        let certificate = VerdictCertificate::from_decision(sql, &decision);
        decision.with_verdict_certificate(certificate)
    }

    /// Classify a server-constructed `VECTOR_EMBEDDING` read after the caller
    /// has separately proven the exact local 23ai ONNX-model capability. This
    /// is deliberately opt-in: ordinary caller SQL must use [`Self::classify`]
    /// and therefore continues to treat `VECTOR_EMBEDDING` as an unproven UDF.
    ///
    /// The method does not authorize an arbitrary user model or filter. The
    /// only production caller constructs the query from a dictionary-derived
    /// model identifier and bind-only caller input before invoking this path.
    #[must_use]
    pub fn classify_verified_local_vector_embedding(&self, sql: &str) -> GuardDecision {
        let decision = self.classify_raw(sql, true);
        let decision = self.tighten_dml_routine_effects(sql, decision);
        let certificate = VerdictCertificate::from_decision(sql, &decision);
        decision.with_verdict_certificate(certificate)
    }

    fn tighten_dml_routine_effects(&self, sql: &str, mut decision: GuardDecision) -> GuardDecision {
        let Some(mut required) = decision.required_level else {
            return decision;
        };
        let Ok(statements) = Parser::parse_sql(&OracleDialect {}, sql) else {
            return decision;
        };
        struct FunctionNames(HashSet<String>);
        impl Visitor for FunctionNames {
            type Break = ();
            fn pre_visit_expr(&mut self, expr: &Expr) -> ControlFlow<()> {
                if let Expr::Function(function) = expr {
                    self.0
                        .insert(function.name.to_string().to_ascii_uppercase());
                }
                ControlFlow::Continue(())
            }
        }
        let mut names = FunctionNames(HashSet::new());
        for statement in &statements {
            if matches!(
                statement,
                Statement::Insert(_)
                    | Statement::Update(_)
                    | Statement::Delete(_)
                    | Statement::Merge { .. }
            ) {
                let _ = statement.visit(&mut names);
            }
        }
        for call in user_defined_calls(sql, false) {
            let key = match &call.schema {
                Some(schema) => format!("{schema}.{}", call.name),
                None => call.name.clone(),
            }
            .to_ascii_uppercase();
            if !is_method_call(&call) && !names.0.contains(&key) {
                continue;
            }
            if let Some(effects) = self.oracle.routine_call_effects(&call) {
                let Ok(level) = admit(&effects, AdmissionContext::CustomToolCall) else {
                    return forbidden_decision(
                        "DML routine closure has an unproven or prohibited effect".to_owned(),
                    )
                    .categorized(
                        ReasonCategory::UnprovenSideEffect,
                        Some("routine closure".to_owned()),
                    );
                };
                required = required.max(level);
            }
        }
        if decision.required_level != Some(required) {
            decision.required_level = Some(required);
            decision.danger = decision.danger.max(if required >= OperatingLevel::Ddl {
                DangerLevel::Destructive
            } else {
                DangerLevel::Guarded
            });
            decision.reason_category = Some(ReasonCategory::RequiresHigherLevel);
            decision
                .reason
                .push_str("; required level raised by the routine closure effects");
        }
        decision
    }

    /// Classification implementation before the response/audit witness is
    /// attached. Keeping this private makes it impossible for callers to obtain
    /// an enforced decision without the certificate from the same call.
    fn classify_raw(&self, sql: &str, verified_local_vector_embedding: bool) -> GuardDecision {
        let analysis = conditional_ddl_analysis_sql(sql);
        let original = sql;
        let sql = analysis.as_deref().unwrap_or(sql);
        if analysis.is_some() && analyze_batch_inner(sql).statement_count != 1 {
            return forbidden_decision("conditional DDL requires one statement".into())
                .categorized(
                    ReasonCategory::MultiStatementBatch,
                    Some("conditional DDL".into()),
                );
        }
        let trimmed = sql.trim();
        if trimmed.is_empty() {
            return GuardDecision {
                danger: DangerLevel::Safe,
                required_level: Some(OperatingLevel::ReadOnly),
                objects_affected: Vec::new(),
                safe_alternative: None,
                reason: "empty input".to_owned(),
                reason_category: None,
                offending_construct: None,
                non_transactional_effect: false,
                query_effect_requires_fetch: false,
                verdict_certificate: None,
                certificate_derivation: Vec::new(),
            };
        }

        if exceeds_sqlparser_square_bracket_budget(sql) {
            return forbidden_decision(format!(
                "statement exceeds the parser square-bracket budget of {MAX_SQLPARSER_SQUARE_BRACKETS}"
            ))
            .categorized(
                ReasonCategory::Other,
                Some("parser square-bracket budget".to_owned()),
            );
        }

        // No agent path may preview, confirm, or execute a database-wide
        // default-edition flip, even on an ADMIN-capable profile. The operator
        // executor takes no caller SQL and is separate from this classifier.
        if is_operator_only_default_edition_flip(sql) {
            return forbidden_decision(
                "ALTER DATABASE DEFAULT EDITION is reserved for the operator edition executor"
                    .to_owned(),
            )
            .categorized(
                ReasonCategory::OperatorOnlyStatement,
                Some("ALTER DATABASE DEFAULT EDITION".to_owned()),
            );
        }

        // ALTER SESSION persists independently of DML rollback and can change
        // container, trace/events, hidden parameters, and other security or
        // diagnostic state. Apply the same strict allowlist used by profile
        // login/session setup before the operator allow-list or level gate, so
        // raw oracle_execute and aliases cannot turn READ_WRITE into a bypass.
        if let Some(allowed) = alter_session_policy(sql) {
            if !allowed {
                let mut decision = forbidden_decision(
                    "ALTER SESSION targets a non-allowlisted or malformed session setting"
                        .to_owned(),
                );
                decision.safe_alternative = Some(
                    "use only an allowlisted ALTER SESSION SET parameter; configure trusted initialization through profile login_statements"
                        .to_owned(),
                );
                return decision
                    .categorized(ReasonCategory::Other, Some("ALTER SESSION".to_owned()));
            }

            return GuardDecision {
                danger: DangerLevel::Guarded,
                required_level: Some(OperatingLevel::ReadWrite),
                objects_affected: Vec::new(),
                safe_alternative: None,
                reason: "allowlisted ALTER SESSION setting (persists outside transaction rollback)"
                    .to_owned(),
                reason_category: Some(ReasonCategory::RequiresHigherLevel),
                offending_construct: Some("ALTER SESSION".to_owned()),
                non_transactional_effect: true,
                query_effect_requires_fetch: false,
                verdict_certificate: None,
                certificate_derivation: Vec::new(),
            };
        }

        // The dispatcher can prove Oracle's one-child edition rule only for
        // the exact lifecycle grammar below. Refuse every alternate
        // CREATE/DROP EDITION spelling here, before operator allow-lists and
        // before a database call, so no variant can dodge the preflight by
        // falling through generic CREATE/DROP DDL classification.
        let edition_lifecycle = parse_edition_lifecycle_sql(sql);
        if matches!(edition_lifecycle, EditionLifecycleParse::Invalid) {
            let mut decision = forbidden_decision(
                "edition lifecycle SQL must be exactly CREATE EDITION <child> AS CHILD OF <parent> or DROP EDITION <edition> [CASCADE]"
                    .to_owned(),
            );
            decision.safe_alternative = Some(
                "create one linear child with CREATE EDITION <child> AS CHILD OF <parent>, or retire an old edition with DROP EDITION <edition> [CASCADE]"
                    .to_owned(),
            );
            return decision
                .categorized(ReasonCategory::Other, Some("EDITION lifecycle".to_owned()));
        }

        // The dispatcher owns the transaction boundary. If caller SQL can
        // commit, roll back, create a savepoint, or change transaction mode,
        // the rollback-default response and audit outcome cease to be true.
        // This invariant precedes the operator allow-list: an exact allow-list
        // entry may approve statement effects, but cannot transfer transaction
        // ownership away from the server. ALTER SESSION is handled first so a
        // session clause containing words such as COMMIT is still governed by
        // the complete shared session-setting policy.
        if let Some(construct) = transaction_control_construct(sql) {
            let mut decision = forbidden_decision(format!(
                "caller-controlled {construct} is forbidden because the server owns commit, rollback, and transaction audit outcomes"
            ));
            decision.safe_alternative = Some(
                "submit only the DML body and let oracle_execute perform the requested commit or rollback"
                    .to_owned(),
            );
            return decision.categorized(
                ReasonCategory::TransactionControl,
                Some(construct.to_owned()),
            );
        }

        // A call is admitted only after the oracle resolves one exact local
        // subprogram and proves its complete effects. The served UnknownOracle
        // resolves nothing. Keep stage-A block patterns and dynamic markers
        // ahead of this positive path.
        if matches!(plsql_invocation_keyword(sql), Some("CALL" | "BEGIN")) {
            if let Some((candidate, arguments)) = parsed_routine_invocation(sql) {
                let shape = analyze_batch(sql);
                let stage = stage_a(sql, &self.config);
                let blocked = !shape.balanced
                    || shape.statement_count != 1
                    || shape.saw_top_level_after_block_close
                    || matches!(
                        stage,
                        StageA::BlockListed(_) | StageA::PlSqlBlock { dangerous: true }
                    );
                if !blocked
                    && let Some(exact) = self.oracle.resolve_routine(&candidate, &arguments)
                    && exact.schema.is_some()
                    && exact.overload.is_some()
                    && let Ok(required) = admit(
                        &self.oracle.routine_effects(&exact),
                        AdmissionContext::CustomToolCall,
                    )
                {
                    let danger = match required {
                        OperatingLevel::ReadOnly => DangerLevel::Safe,
                        OperatingLevel::ReadWrite => DangerLevel::Guarded,
                        OperatingLevel::Ddl | OperatingLevel::Admin => DangerLevel::Destructive,
                    };
                    return GuardDecision {
                        danger,
                        required_level: Some(required),
                        objects_affected: Vec::new(),
                        safe_alternative: None,
                        reason: "exact routine call with proven effects".to_owned(),
                        reason_category: (required > OperatingLevel::ReadOnly)
                            .then_some(ReasonCategory::RequiresHigherLevel),
                        offending_construct: Some("routine call".to_owned()),
                        non_transactional_effect: false,
                        query_effect_requires_fetch: false,
                        verdict_certificate: None,
                        certificate_derivation: Vec::new(),
                    };
                }
            }
            if plsql_invocation_keyword(sql) == Some("CALL") {
                return forbidden_decision("CALL target or effects could not be proven".to_owned())
                    .categorized(ReasonCategory::UnprovenSideEffect, Some("CALL".to_owned()));
            }
        }

        // Oracle allows zero/default-argument functions to omit parentheses in
        // PL/SQL expressions. Without a semantic symbol table, `pkg.value` (or
        // even bare `value`) might be a variable, record field, or an opaque
        // function invocation. Admit only the engine-free subset whose complete
        // executable statements are independently classified.
        if let Some(construct) = unanalyzable_plsql_construct(sql) {
            let mut decision = forbidden_decision(format!(
                "{construct}; hidden routine effects cannot be ruled out"
            ));
            decision.safe_alternative = Some(
                "submit each static SQL statement directly; procedural execution requires catalog-aware resolution that is not available on this path"
                    .to_owned(),
            );
            return decision.categorized(
                ReasonCategory::UnprovenSideEffect,
                Some(construct.to_owned()),
            );
        }

        let has_sequence_nextval = !sequence_nextval_refs(sql).is_empty();

        // Never inherit an exact allow-list entry from a parser projection.
        // Operator block patterns apply to both spellings of a conditional DDL.
        let stage = if analysis.is_some() {
            if let Some(pattern) = self
                .config
                .block_patterns
                .iter()
                .find(|p| p.is_match(original) || p.is_match(sql))
            {
                StageA::BlockListed(pattern.as_str().to_owned())
            } else {
                stage_a(sql, &ClassifierConfig::default())
            }
        } else {
            stage_a(sql, &self.config)
        };
        match stage {
            // A human's exact-statement allow-list can never turn a governed
            // edition create/drop into a READ_ONLY statement. These operations
            // must retain their normal DDL floor and dispatcher preflight.
            StageA::AllowListed
                if !matches!(edition_lifecycle, EditionLifecycleParse::Parsed(_)) =>
            {
                return GuardDecision {
                    danger: DangerLevel::Safe,
                    required_level: Some(OperatingLevel::ReadOnly),
                    objects_affected: Vec::new(),
                    safe_alternative: None,
                    reason: "operator allow-listed".to_owned(),
                    reason_category: None,
                    offending_construct: None,
                    non_transactional_effect: false,
                    query_effect_requires_fetch: false,
                    verdict_certificate: None,
                    certificate_derivation: Vec::new(),
                };
            }
            StageA::AllowListed => {}
            StageA::BlockListed(pat) => {
                return forbidden_decision(format!("matched block-list pattern: {pat}"))
                    .categorized(ReasonCategory::BlockListed, Some(pat));
            }
            StageA::PlSqlBlock { dangerous } => {
                // Re-derive (single source: `is_plsql_bearing_create`) whether
                // this is a PL/SQL-bearing CREATE [OR REPLACE] of a stored
                // object, rather than threading it through the public `StageA`
                // enum (that would break the crate API for an internal detail).
                // oracle-p0d6.
                let plsql_create = is_plsql_bearing_create(sql);
                let stored_unit_create = stored_unit_create(sql).is_some();
                // Any PL/SQL block is at minimum Guarded; a dangerous
                // side-effect marker (EXECUTE IMMEDIATE / UTL_FILE / …) is
                // Forbidden (fail-closed — we cannot prove its purity here).
                // This runs BEFORE the create-form floor so a dangerous body
                // (e.g. `CREATE TRIGGER … EXECUTE IMMEDIATE 'DROP …'`) still
                // escalates ABOVE Ddl to Forbidden — the create-form floor only
                // ever RAISES a benign body's level, never lowers this one.
                if dangerous {
                    return forbidden_decision(
                        "PL/SQL block contains a dynamic-SQL / file / network / scheduler side-effect marker".to_owned(),
                    )
                    .categorized(
                        ReasonCategory::DynamicSql,
                        Some("dynamic-SQL / file / network / scheduler side-effect marker".to_owned()),
                    );
                }
                let shape = analyze_batch(sql);
                if !shape.balanced {
                    return forbidden_decision(
                        "PL/SQL block has unbalanced BEGIN/END (desync) — fail-closed".to_owned(),
                    )
                    .categorized(
                        ReasonCategory::UnbalancedBlock,
                        Some("unbalanced BEGIN/END".to_owned()),
                    );
                }
                // Stored package/type units have one implicit outer scope, so
                // member semicolons stay nested and the unit-closing `;` is the
                // sole top-level boundary. Anything else is a second statement
                // and must fail closed. This keeps package specs and executable
                // package/type bodies on the same token-aware shape law.
                if stored_unit_create && shape.statement_count != 1 {
                    return forbidden_decision(
                        "stored package/type unit contains trailing or multiple top-level statements — fail-closed"
                            .to_owned(),
                    )
                    .categorized(
                        ReasonCategory::MultiStatementBatch,
                        Some("multiple statements around stored package/type unit".to_owned()),
                    );
                }
                // oracle-lokg.1: a balanced anonymous block followed by trailing
                // top-level SQL after `END` (`BEGIN NULL; END; GRANT DBA TO scott`)
                // rebalances the depth counter to 0, so the trailing
                // GRANT/DROP/TRUNCATE would be silently dropped from classification
                // and run with no Admin/DDL step-up. Fail closed — the trailing SQL
                // must be submitted as its own statement so Stage B can level it.
                if shape.saw_top_level_after_block_close {
                    return forbidden_decision(
                        "PL/SQL block followed by trailing top-level SQL after END — fail-closed"
                            .to_owned(),
                    )
                    .categorized(
                        ReasonCategory::MultiStatementBatch,
                        Some("trailing top-level SQL after END".to_owned()),
                    );
                }
                // Body-derived floor for a benign, balanced block: at minimum
                // Guarded / ReadWrite (it may run DML we cannot prove
                // side-effect-free). We then re-apply the bare-statement
                // classifier to the block's interior and fold it in as a pure MAX
                // on BOTH danger and level, so wrapping a statement in `BEGIN …
                // END` can never LOWER its classification below the same statement
                // submitted bare: a WHERE-less DELETE/UPDATE stays
                // Destructive/ReadWrite instead of collapsing to Guarded
                // (iec3.2.30, the monotone-wrap TIGHTENING). Interior segments
                // that do not parse cleanly contribute nothing, so the fold can
                // only ever RAISE.
                let mut body_danger = DangerLevel::Guarded;
                let mut body_level = OperatingLevel::ReadWrite;
                if let Some((interior_danger, interior_level)) =
                    block_interior_floor(sql, self.oracle.as_ref(), self.modes())
                {
                    body_danger = body_danger.max(interior_danger);
                    body_level = body_level.max(interior_level);
                }
                // A PL/SQL-bearing `CREATE [OR REPLACE] <object>` additionally
                // REPLACES a stored object — that is DDL — so it floors at Ddl /
                // Destructive. Both floors are pure MAXes (never replacements), so
                // the change can only ever RAISE: benign anonymous blocks stay at
                // their body-derived floor, benign creates rise to at least Ddl,
                // and nothing that already earned Ddl+ (or Forbidden, above) is
                // lowered (oracle-p0d6 — the object-clobbering-replace
                // fail-open-tier fix, mirroring oracle-y54x.1 for the pure-DDL
                // create forms).
                let (required, danger, reason) = if plsql_create {
                    (
                        body_level.max(OperatingLevel::Ddl),
                        body_danger.max(DangerLevel::Destructive),
                        "CREATE [OR REPLACE] of a PL/SQL stored object (DDL — replaces stored code)"
                            .to_owned(),
                    )
                } else {
                    (
                        body_level,
                        body_danger,
                        "PL/SQL block (cannot be proven side-effect-free here)".to_owned(),
                    )
                };
                let reason = if has_sequence_nextval {
                    format!(
                        "sequence NEXTVAL advances state independently of transaction rollback; classified PL/SQL block as {danger:?}/{}",
                        required.as_str()
                    )
                } else {
                    reason
                };
                return GuardDecision {
                    danger,
                    required_level: Some(required),
                    objects_affected: Vec::new(),
                    safe_alternative: Some(
                        "wrap the logic in an analysable package and call it, or run pure SQL"
                            .to_owned(),
                    ),
                    reason,
                    reason_category: Some(ReasonCategory::PlSqlBlock),
                    offending_construct: Some("PL/SQL block".to_owned()),
                    non_transactional_effect: has_sequence_nextval,
                    query_effect_requires_fetch: false,
                    verdict_certificate: None,
                    certificate_derivation: Vec::new(),
                };
            }
            StageA::PureSql => {}
        }

        // Splitter: literal/quote-aware balance + statement count.
        let shape = analyze_batch(sql);
        if !shape.balanced {
            return forbidden_decision(
                "lexer desync (unbalanced BEGIN/END or unterminated literal) — fail-closed"
                    .to_owned(),
            )
            .categorized(
                ReasonCategory::UnbalancedBlock,
                Some("unbalanced BEGIN/END or unterminated literal".to_owned()),
            );
        }
        // We reached this branch via `StageA::PureSql`, so there is no PL/SQL
        // block — yet the lexer saw a `;` nested at block depth > 0. In pure SQL
        // a `;` is always a top-level statement terminator; a buried one means a
        // keyword-collision identifier alias (e.g. `SELECT 1 AS loop … ; DROP …;
        // END;`) or an unbalanced SQL `CASE`/`IF`/`LOOP` inflated the depth
        // counter and swallowed a real top-level boundary, letting a trailing
        // `END` rebalance the batch to a single Guarded statement and hide a
        // DROP/GRANT/TRUNCATE. Fail closed (oracle-73t1.1 / oracle-73t1.5). The
        // internal `has_plsql_block` flag is deliberately NOT trusted here: a
        // bare `BEGIN`/`DECLARE` used as a SQL alias falsely flips it, but StageA
        // already authoritatively determined this is pure SQL.
        if shape.saw_buried_semicolon {
            return forbidden_decision(
                "pure-SQL batch hides a `;` boundary inside CASE/IF/LOOP depth (desync) — fail-closed"
                    .to_owned(),
            )
            .categorized(
                ReasonCategory::MultiStatementBatch,
                Some("hidden `;` boundary inside CASE/IF/LOOP depth".to_owned()),
            );
        }

        // Classify each statement; the batch danger is the max, and any
        // Forbidden sub-statement rejects the whole batch.
        let classes: Vec<StatementClass> = if shape.statement_count <= 1 {
            vec![classify_statement(
                sql,
                self.oracle.as_ref(),
                self.shape_oracle.as_deref(),
                self.modes(),
                verified_local_vector_embedding,
            )]
        } else {
            // Multi-statement pure SQL: normalize only the parser copy before
            // splitting. Oracle 23ai's `VECTOR_EMBEDDING(model USING :bind)`
            // grammar is not understood by sqlparser, but the narrow rewrite
            // above is enough to find the original statement boundaries. The
            // verdict certificate remains bound to `sql`, never this copy.
            let parser_sql = normalize_vector_embedding_for_parser(sql);
            match Parser::parse_sql(&OracleDialect {}, &parser_sql) {
                Ok(stmts) => stmts
                    .iter()
                    .map(|s| {
                        classify_statement(
                            &s.to_string(),
                            self.oracle.as_ref(),
                            None,
                            self.modes(),
                            verified_local_vector_embedding,
                        )
                    })
                    .collect(),
                Err(_) => vec![StatementClass::forbidden()],
            }
        };

        let danger = classes
            .iter()
            .map(|c| c.danger)
            .max()
            .unwrap_or(DangerLevel::Forbidden);
        if danger == DangerLevel::Forbidden {
            let category = if shape.statement_count > 1 {
                ReasonCategory::MultiStatementBatch
            } else {
                ReasonCategory::Other
            };
            return forbidden_decision("a sub-statement is Forbidden".to_owned())
                .categorized(category, None);
        }
        // Required level = the max over statements (None only if Forbidden,
        // already handled).
        let required_level = classes
            .iter()
            .filter_map(|c| c.required)
            .max()
            .or(Some(OperatingLevel::ReadOnly));
        let objects_affected: Vec<String> =
            classes.iter().flat_map(|c| c.objects.clone()).collect();
        let certificate_derivation = classes
            .iter()
            .filter_map(|class| class.r15_derivation)
            .map(|r15| VerdictDerivationStep {
                construct: r15.construct().to_owned(),
                rule_id: "R15".to_owned(),
            })
            .collect();
        // A well-formed statement that needs more than READ_ONLY is a level gate
        // (K8: RequiresHigherLevel); a proven read stays uncategorized.
        let needs_escalation = required_level.is_some_and(|level| level > OperatingLevel::ReadOnly);
        let reason_category = needs_escalation.then_some(ReasonCategory::RequiresHigherLevel);
        let query_effect_requires_fetch =
            has_sequence_nextval && sequence_nextval_query_requires_fetch(sql);
        GuardDecision {
            danger,
            required_level,
            objects_affected,
            safe_alternative: query_effect_requires_fetch.then(|| {
                "use sequence NEXTVAL inside a governed DML or PL/SQL statement; a query-shaped NEXTVAL must be fetched and is not an execute-with-rowcount operation"
                    .to_owned()
            }),
            reason: if has_sequence_nextval {
                format!(
                    "sequence NEXTVAL advances state independently of transaction rollback; classified {} statement(s) as {danger:?}/{}",
                    shape.statement_count.max(1),
                    required_level
                        .map(OperatingLevel::as_str)
                        .unwrap_or("FORBIDDEN")
                )
            } else {
                format!(
                    "classified {} statement(s) as {danger:?}",
                    shape.statement_count.max(1)
                )
            },
            reason_category,
            offending_construct: has_sequence_nextval.then(|| "sequence.NEXTVAL".to_owned()),
            non_transactional_effect: has_sequence_nextval,
            query_effect_requires_fetch,
            verdict_certificate: None,
            certificate_derivation,
        }
    }
}

fn forbidden_decision(reason: String) -> GuardDecision {
    GuardDecision {
        danger: DangerLevel::Forbidden,
        required_level: None,
        objects_affected: Vec::new(),
        safe_alternative: None,
        reason,
        // Default category for a bare forbidden decision; call sites refine it
        // via `categorized` where they can name the specific construct.
        reason_category: Some(ReasonCategory::Other),
        offending_construct: None,
        non_transactional_effect: false,
        query_effect_requires_fetch: false,
        verdict_certificate: None,
        certificate_derivation: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::levels::BlockReason;
    use crate::purity::{RoutineEffect, RoutineEffectsV1};

    // The batch verifier consumes these case records for the #52/#34 proof;
    // target artifacts can be discarded after that verification run.
    fn write_query_block_case(
        case_id: &str,
        expected: serde_json::Value,
        actual: serde_json::Value,
    ) {
        let target = std::env::var_os("CARGO_TARGET_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| {
                std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../target")
            });
        let dir = target.join("test-artifacts/query_blocks");
        std::fs::create_dir_all(&dir).expect("create query-block artifact directory");
        let record =
            serde_json::json!({"case_id": case_id, "expected": expected, "actual": actual});
        std::fs::write(dir.join(format!("{case_id}.jsonl")), format!("{record}\n"))
            .expect("write query-block case");
    }

    struct ExactRoutineOracle(RoutineEffect);

    struct ServedEffects(RoutineEffect);
    impl SideEffectOracle for ServedEffects {
        fn routine_purity(&self, _: &ObjectRef) -> Purity {
            Purity::ProvenReadOnly
        }
        fn statement_purity(&self, _: &[ObjectRef]) -> Purity {
            Purity::ProvenReadOnly
        }
        fn routine_call_effects(&self, _: &ObjectRef) -> Option<RoutineEffectsV1> {
            Some(RoutineEffectsV1::new([self.0]))
        }
    }

    #[test]
    fn served_select_effects_refuse_side_effects_even_with_a_purity_claim() {
        for effect in [
            RoutineEffect::ReadDb,
            RoutineEffect::Dml,
            RoutineEffect::SessionState,
            RoutineEffect::Ddl,
            RoutineEffect::Admin,
            RoutineEffect::SequenceAdvance,
            RoutineEffect::Unknown,
        ] {
            let classifier = Classifier::default().with_oracle(Arc::new(ServedEffects(effect)));
            let decision = classifier.classify("SELECT APP.FX(1) FROM DUAL");
            if effect == RoutineEffect::ReadDb {
                assert_eq!(decision.required_level, Some(OperatingLevel::ReadOnly));
            } else {
                assert_eq!(decision.required_level, None, "{effect:?}");
                assert_eq!(decision.danger, DangerLevel::Forbidden);
            }
        }
    }

    #[test]
    fn served_dml_effect_level_is_the_maximum_and_unknown_refuses() {
        for (effect, expected) in [
            (RoutineEffect::ReadDb, Some(OperatingLevel::ReadWrite)),
            (RoutineEffect::Dml, Some(OperatingLevel::ReadWrite)),
            (RoutineEffect::Ddl, Some(OperatingLevel::Ddl)),
            (RoutineEffect::Admin, Some(OperatingLevel::Admin)),
            (RoutineEffect::Unknown, None),
            (RoutineEffect::Autonomous, None),
        ] {
            let classifier = Classifier::default().with_oracle(Arc::new(ServedEffects(effect)));
            for sql in [
                "UPDATE APP.T SET N=APP.FX(1) WHERE ID=1",
                "UPDATE APP.T SET N=APP.FX(1) WHERE ID=1; DELETE FROM APP.T WHERE ID=2",
            ] {
                assert_eq!(
                    classifier.classify(sql).required_level,
                    expected,
                    "{effect:?}: {sql}"
                );
            }
        }
    }

    impl SideEffectOracle for ExactRoutineOracle {
        fn resolve_routine(
            &self,
            candidate: &RoutineRef,
            _: &[RoutineArgument],
        ) -> Option<RoutineRef> {
            (candidate
                .package
                .as_ref()
                .is_some_and(|part| part.text == "PKG")
                && candidate.member.text == "P")
                .then(|| RoutineRef {
                    schema: Some(RoutineIdentifier::new("APP", false)),
                    package: Some(RoutineIdentifier::new("PKG", false)),
                    member: RoutineIdentifier::new("P", false),
                    overload: Some(7),
                })
        }

        fn routine_effects(&self, routine: &RoutineRef) -> RoutineEffectsV1 {
            assert_eq!(routine.overload, Some(7));
            RoutineEffectsV1::new([self.0])
        }
    }

    #[test]
    fn routine_ref_quoted_identity_preserved() {
        let (reference, _) = parsed_routine_invocation(r#"CALL "App"."Pkg"."p"()"#).unwrap();
        assert_eq!(reference.schema.unwrap().text, "App");
        assert_eq!(reference.package.unwrap().text, "Pkg");
        assert_eq!(reference.member.text, "p");
        assert!(reference.member.quoted);
        assert_ne!(reference.member, RoutineIdentifier::new("p", false));
    }

    #[test]
    fn routine_ref_unquoted_uppercased() {
        let (reference, _) = parsed_routine_invocation("CALL app.pkg.p()").unwrap();
        assert_eq!(reference.schema.unwrap().text, "APP");
        assert_eq!(reference.package.unwrap().text, "PKG");
        assert_eq!(reference.member.text, "P");
    }

    #[test]
    fn call_with_db_link_refused() {
        let classifier =
            Classifier::default().with_oracle(Arc::new(ExactRoutineOracle(RoutineEffect::ReadDb)));
        assert_eq!(
            classifier.classify("CALL pkg.p@remote()").danger,
            DangerLevel::Forbidden
        );
    }

    #[test]
    fn call_arguments_are_parsed_and_opaque_expressions_refused() {
        let (reference, arguments) =
            parsed_routine_invocation("CALL pkg.p(value => 'safe')").unwrap();
        assert_eq!(reference.package.unwrap().text, "PKG");
        assert_eq!(arguments[0].name.as_ref().unwrap().text, "VALUE");
        assert_eq!(arguments[0].value, RoutineArgumentValue::Text);
        let classifier =
            Classifier::default().with_oracle(Arc::new(ExactRoutineOracle(RoutineEffect::ReadDb)));
        for sql in [
            "CALL pkg.p(other_function())",
            "CALL pkg.p(1,)",
            "CALL pkg.p(:x); DROP TABLE users",
            "CALL pkg.p(value => :x, 1)",
        ] {
            assert_eq!(
                classifier.classify(sql).danger,
                DangerLevel::Forbidden,
                "{sql}"
            );
        }
    }

    #[test]
    fn call_unresolved_stays_refused() {
        for level in [
            OperatingLevel::ReadOnly,
            OperatingLevel::ReadWrite,
            OperatingLevel::Ddl,
            OperatingLevel::Admin,
        ] {
            let decision = Classifier::default().classify("CALL pkg.p()");
            assert_eq!(decision.danger, DangerLevel::Forbidden);
            assert!(matches!(
                decision.gate(&SessionLevelState::new(level, false)),
                LevelDecision::Blocked { .. }
            ));
        }
        for effect in [
            RoutineEffect::Unknown,
            RoutineEffect::TxnControl,
            RoutineEffect::DynamicSql,
            RoutineEffect::ExternalIo,
        ] {
            let classifier =
                Classifier::default().with_oracle(Arc::new(ExactRoutineOracle(effect)));
            assert_eq!(
                classifier.classify("CALL pkg.p()").danger,
                DangerLevel::Forbidden
            );
        }
    }

    #[test]
    fn call_proven_by_oracle_admitted_at_derived_level() {
        for (effect, expected) in [
            (RoutineEffect::ReadDb, OperatingLevel::ReadOnly),
            (RoutineEffect::Dml, OperatingLevel::ReadWrite),
        ] {
            let classifier =
                Classifier::default().with_oracle(Arc::new(ExactRoutineOracle(effect)));
            for sql in ["CALL pkg.p(:id)", "BEGIN pkg.p(:id); END;"] {
                let decision = classifier.classify(sql);
                assert_eq!(
                    decision.required_level,
                    Some(expected),
                    "{sql}: {decision:?}"
                );
                assert_ne!(decision.danger, DangerLevel::Forbidden);
            }
        }
    }

    fn classify(sql: &str) -> GuardDecision {
        Classifier::engine_free_baseline(ClassifierConfig::new()).classify(sql)
    }

    fn classify_one_statement(sql: &str) -> StatementClass {
        classify_statement(sql, &UnknownOracle, None, StrictModes::default(), false)
    }

    fn oracle_tokens(sql: &str) -> Vec<Token> {
        Tokenizer::new(&OracleDialect {}, sql)
            .tokenize()
            .expect("test SQL should tokenize")
    }

    #[test]
    fn issue30_virtual_expression_accepts_only_complete_builtin_calls() {
        for (column, expression) in [
            ("SYS_NC00003$", "UPPER(\"LABEL\")"),
            ("SYS_STU$123", "SYS_OP_COMBINED_HASH(\"LABEL\",\"ID\")"),
            (
                "SYS_IME_OSON_123",
                "OSON(\"DOC\" FORMAT OSON , 'ime' RETURNING RAW(2000) NULL ON ERROR)",
            ),
        ] {
            assert!(
                builtin_only_virtual_column_expression(column, expression),
                "{expression}"
            );
        }
        for expression in [
            "APP.CANARY_FN(\"LABEL\")",
            "SYS_OP_COMBINED_HASH(APP.CANARY_FN(\"LABEL\"),\"ID\")",
            "\"UPPER\"(\"LABEL\")",
            "UPPER(\"LABEL\") + APP.CANARY_FN(\"ID\")",
            "UPPER(\"LABEL\") FROM APP.OTHER",
            "UPPER(\"LABEL\") /* incomplete",
            "SYS_OP_COMBINED_HASH((SELECT 1 FROM DUAL),\"ID\")",
            "OSON(APP.CANARY_FN(\"DOC\") FORMAT OSON , 'ime' RETURNING RAW(2000) NULL ON ERROR)",
            "OSON(\"DOC\" FORMAT OSON , 'ime' RETURNING RAW(2000) NULL ON ERROR) + 1",
            "OSON(\"DOC\" FORMAT OSON , 'evil' RETURNING RAW(2000) NULL ON ERROR)",
        ] {
            assert!(
                !builtin_only_virtual_column_expression("SYS_IME_OSON_123", expression),
                "{expression}"
            );
        }
        assert!(!builtin_only_virtual_column_expression(
            "SYS_NC00003$",
            &"X".repeat(4000)
        ));
        assert!(!builtin_only_virtual_column_expression(
            "SYS_NC00003$",
            "OSON(\"DOC\" FORMAT OSON , 'ime' RETURNING RAW(2000) NULL ON ERROR)"
        ));
    }

    #[test]
    fn user_virtual_arithmetic_excludes_callable_neighbors() {
        for expression in ["\"N_VAL\"+1", "(\"A\" - 2) * +\"B\" / 3"] {
            assert!(function_free_virtual_column_expression(expression));
        }
        for expression in [
            "APP.CANARY_FN(\"N_VAL\")",
            "\"N_VAL\" + APP.CANARY_FN(1)",
            "UPPER(\"N_VAL\")",
            "APP.PKG.MEMBER",
            "(SELECT 1 FROM DUAL)",
            "\"N_VAL\"+1 FROM DUAL",
            "\"N_VAL\"+1 /* incomplete",
        ] {
            assert!(
                !function_free_virtual_column_expression(expression),
                "{expression}"
            );
        }
    }

    fn token_refs(tokens: &[Token]) -> Vec<&Token> {
        tokens.iter().collect()
    }

    fn nth_unquoted_word(tokens: &[Token], value: &str, nth: usize) -> usize {
        tokens
            .iter()
            .enumerate()
            .filter(|(_, token)| {
                matches!(token, Token::Word(word) if word.quote_style.is_none() && word.value.eq_ignore_ascii_case(value))
            })
            .nth(nth)
            .map(|(idx, _)| idx)
            .unwrap_or_else(|| panic!("missing unquoted word {value:?} at occurrence {nth}"))
    }

    #[test]
    fn plain_select_is_safe() {
        let d = classify("SELECT id, name FROM employees WHERE id = 42");
        assert_eq!(d.danger, DangerLevel::Safe);
        assert_eq!(d.required_level, Some(OperatingLevel::ReadOnly));
        // K8: an allowed read carries no refusal category.
        assert_eq!(d.reason_category, None);
    }

    #[test]
    fn semantic_read_plan_preserves_relations_aliases_values_and_quotes() {
        let plan = semantic_read_plan(
            r#"SELECT o."Id", name, SYSDATE
               FROM "App"."Orders" o
               JOIN customers c ON c.id = o.customer_id
               WHERE o.status = :status"#,
        )
        .expect("simple query has an exact semantic plan");
        assert_eq!(plan.relations.len(), 2);
        assert_eq!(plan.statement_scope.relations.len(), 2);
        assert_eq!(plan.statement_scope.aliases.len(), 2);
        assert_eq!(plan.relations[0].parts[0].text, "App");
        assert_eq!(plan.relations[0].parts[0].quoting, QuoteSemantics::Quoted);
        assert!(plan.values.iter().any(|name| {
            name.parts.len() == 2
                && name.parts[0].text.eq_ignore_ascii_case("o")
                && name.parts[1].text == "Id"
                && name.parts[1].quoting == QuoteSemantics::Quoted
        }));
        assert!(
            !plan
                .values
                .iter()
                .any(|name| name.parts.len() == 1 && name.parts[0].text == "SYSDATE"),
            "Oracle pseudocolumn/built-in identifiers do not require catalog column proof"
        );
    }

    #[test]
    fn issue28_order_by_select_alias_is_not_a_column() {
        let plan =
            semantic_read_plan_checked("SELECT a, COUNT(*) AS n FROM t GROUP BY a ORDER BY n DESC")
                .expect("the exact bare ORDER BY alias belongs to this SELECT block");
        assert_eq!(plan.relations.len(), 1);
        assert!(plan.values.iter().any(|name| name.parts[0].text == "a"));
        assert!(
            !plan.values.iter().any(|name| name.parts[0].text == "n"),
            "ORDER BY n names the projected expression, not a table column"
        );
    }

    #[test]
    fn issue33_pseudocolumns_are_builtin_in_context() {
        for name in ["ORA_ROWSCN", "SESSIONTIMEZONE", "DBTIMEZONE"] {
            let sql = format!("SELECT {name} FROM t");
            let plan = semantic_read_plan_checked(&sql).expect("plain source has a proof plan");
            assert!(plan.values.is_empty(), "{name} is Oracle grammar");
            let quoted = format!("SELECT \"{name}\" FROM t");
            let plan = semantic_read_plan_checked(&quoted).expect("quoted column has a proof plan");
            assert_eq!(plan.values.len(), 1, "quoted {name} needs catalog proof");
        }
        for (name, hierarchy) in [
            ("CONNECT_BY_ISLEAF", "CONNECT BY PRIOR id = parent_id"),
            (
                "CONNECT_BY_ISCYCLE",
                "CONNECT BY NOCYCLE PRIOR id = parent_id",
            ),
        ] {
            let sql = format!("SELECT {name} FROM t {hierarchy}");
            let plan = semantic_read_plan_checked(&sql).expect("plain hierarchy has a proof plan");
            assert!(
                !plan.values.iter().any(|value| value.parts[0].text == name),
                "{name} is grammar only in its matching hierarchy"
            );
        }
        let collection = semantic_read_plan_checked("SELECT COLUMN_VALUE FROM TABLE(f())")
            .expect("TABLE source has a structural plan pending routine proof");
        assert!(
            !collection
                .values
                .iter()
                .any(|value| value.parts[0].text == "COLUMN_VALUE")
        );
        let quoted_collection =
            semantic_read_plan_checked("SELECT \"COLUMN_VALUE\" FROM TABLE(f())")
                .expect("quoted column remains a value dependency");
        assert!(
            quoted_collection
                .values
                .iter()
                .any(|value| value.parts[0].text == "COLUMN_VALUE")
        );
        let object_value = semantic_read_plan_checked("SELECT OBJECT_VALUE FROM t")
            .expect("object-table proof is deferred to the catalog");
        assert!(
            object_value
                .values
                .iter()
                .any(|value| value.parts[0].text == "OBJECT_VALUE"),
            "an ordinary table cannot bless OBJECT_VALUE by spelling alone"
        );
        // sqlparser produces a Function node for LOCALTIMESTAMP, not an
        // Identifier. The function classifier must recognize that exact name.
        let parsed = Parser::parse_sql(&OracleDialect {}, "SELECT LOCALTIMESTAMP FROM t").unwrap();
        let [sqlparser::ast::Statement::Query(query)] = parsed.as_slice() else {
            panic!("one query expected");
        };
        let SetExpr::Select(select) = query.body.as_ref() else {
            panic!("one SELECT expected");
        };
        assert!(matches!(
            &select.projection[0],
            SelectItem::UnnamedExpr(Expr::Function(_))
        ));
        assert_eq!(
            classify("SELECT LOCALTIMESTAMP FROM t").danger,
            DangerLevel::Safe
        );
    }

    #[test]
    fn issue33_connect_by_pseudocolumn_outside_connect_by_is_refused() {
        for sql in [
            "SELECT CONNECT_BY_ISLEAF FROM t",
            "SELECT CONNECT_BY_ISCYCLE FROM t",
            "SELECT CONNECT_BY_ISCYCLE FROM t CONNECT BY PRIOR id = parent_id",
            "SELECT \"ORA_ROWSCN\" FROM t",
            "SELECT COLUMN_VALUE FROM t",
        ] {
            let plan = semantic_read_plan_checked(sql).expect("source still has a proof plan");
            let expected = if sql.contains("CONNECT_BY_ISLEAF") {
                "CONNECT_BY_ISLEAF"
            } else if sql.contains("CONNECT_BY_ISCYCLE") {
                "CONNECT_BY_ISCYCLE"
            } else if sql.contains("COLUMN_VALUE") {
                "COLUMN_VALUE"
            } else {
                "ORA_ROWSCN"
            };
            assert!(
                plan.values
                    .iter()
                    .any(|value| value.parts[0].text.eq_ignore_ascii_case(expected)),
                "out-of-context or quoted identifier needs catalog proof: {sql}"
            );
        }
    }

    #[test]
    fn issue28_order_by_expression_over_alias_still_resolves_as_column() {
        for sql in [
            "SELECT a, COUNT(*) AS n FROM t GROUP BY a ORDER BY n + 1",
            "SELECT a, COUNT(*) AS n FROM t GROUP BY a ORDER BY t.n",
        ] {
            let plan = semantic_read_plan_checked(sql).expect("relation scope is representable");
            assert!(
                plan.values
                    .iter()
                    .any(|name| { name.parts.last().is_some_and(|part| part.text == "n") }),
                "non-bare alias use must still prove a real column: {sql}"
            );
        }
    }

    #[test]
    fn issue29_join_merge_scope_names_exact_participants() {
        for (sql, expected) in [
            ("SELECT id FROM t1 JOIN t2 USING (id)", Some("id")),
            ("SELECT id FROM t1 NATURAL JOIN t2", None),
        ] {
            let plan = semantic_read_plan_checked(sql).expect("both relations are planned");
            assert_eq!(plan.relations.len(), 2);
            let [merge] = plan.blocks[0].statement_scope.merged_joins.as_slice() else {
                panic!("one exact join merge expected: {sql}");
            };
            assert_eq!(merge.left.name.parts[0].text, "t1");
            assert_eq!(merge.right.name.parts[0].text, "t2");
            assert_eq!(
                merge
                    .using_columns
                    .as_ref()
                    .map(|columns| columns[0].text.as_str()),
                expected
            );
        }
        let plan = semantic_read_plan_checked("SELECT id FROM t1 JOIN t2 ON t1.id = t2.id")
            .expect("ON still has a proof plan");
        assert!(plan.blocks[0].statement_scope.merged_joins.is_empty());
        let chain =
            semantic_read_plan_checked("SELECT id FROM t1 JOIN t2 USING (id) JOIN t3 USING (id)")
                .expect("all three relations still need catalog proof");
        assert_eq!(chain.relations.len(), 3);
        assert!(chain.blocks[0].statement_scope.merged_joins.is_empty());
    }

    #[test]
    fn issue31_only_exact_proven_column_suppresses_qualified_callable_guard() {
        struct ExactColumnProof(RawName);
        impl SideEffectOracle for ExactColumnProof {
            fn proves_value_column(&self, name: &RawName) -> bool {
                name == &self.0
            }
        }
        let column = RawName::new(
            [
                RawNamePart::unquoted("app"),
                RawNamePart::unquoted("t"),
                RawNamePart::unquoted("id"),
            ],
            SyntacticRole::ValuePosition,
        );
        let strict = Classifier::engine_free_baseline(
            ClassifierConfig::new().with_unresolved_qualified_calls_guarded(),
        );
        assert_eq!(
            strict.classify("SELECT app.t.id FROM t").danger,
            DangerLevel::Guarded,
            "syntax alone cannot resolve the owner-qualified column"
        );
        let proven = strict.with_oracle(Arc::new(ExactColumnProof(column)));
        assert_eq!(
            proven.classify("SELECT app.t.id FROM t").danger,
            DangerLevel::Safe
        );
        for sql in [
            "SELECT other.t.id FROM t",
            "SELECT app.t.run_ddl FROM t",
            "SELECT \"app\".t.id FROM t",
        ] {
            assert_eq!(
                proven.classify(sql).danger,
                DangerLevel::Guarded,
                "unproven neighboring spelling remains guarded: {sql}"
            );
        }
    }

    #[test]
    fn semantic_read_plan_exposes_parenthesis_free_callable_candidates() {
        let plan =
            semantic_read_plan("SELECT dangerous_fn, app_admin.run_ddl, pkg.member FROM dual")
                .expect("simple query has a plan");
        for expected in ["dangerous_fn", "run_ddl", "member"] {
            assert!(
                plan.values
                    .iter()
                    .any(|name| name.parts.last().is_some_and(|part| part.text == expected)),
                "missing semantic value candidate {expected}"
            );
        }
    }

    #[test]
    fn semantic_read_plan_treats_only_vector_distance_metrics_as_grammar() {
        for metric in ["COSINE", "EUCLIDEAN", "DOT"] {
            let sql = format!(
                "SELECT VECTOR_DISTANCE(d.embedding, '[1,0,0]', {metric}) AS distance FROM docs d"
            );
            let plan = semantic_read_plan(&sql).expect("vector query has an exact semantic plan");
            assert!(plan.values.iter().any(|name| {
                name.parts.len() == 2
                    && name.parts[0].text.eq_ignore_ascii_case("d")
                    && name.parts[1].text.eq_ignore_ascii_case("embedding")
            }));
            assert!(
                !plan.values.iter().any(|name| {
                    name.parts.len() == 1 && name.parts[0].text.eq_ignore_ascii_case(metric)
                }),
                "approved VECTOR_DISTANCE metric {metric} is grammar, not a column"
            );
        }

        let retained = semantic_read_plan(
            "SELECT COSINE, VECTOR_DISTANCE(d.embedding, '[1,0,0]', COSINE) AS distance FROM docs d",
        )
        .expect("query mixing a column and metric has an exact semantic plan");
        assert!(
            retained.values.iter().any(|name| {
                name.parts.len() == 1 && name.parts[0].text.eq_ignore_ascii_case("COSINE")
            }),
            "a same-named column outside the metric position still needs catalog proof"
        );

        let unknown = semantic_read_plan(
            "SELECT VECTOR_DISTANCE(d.embedding, '[1,0,0]', UNREVIEWED_METRIC) AS distance FROM docs d",
        )
        .expect("unknown metric query still has a plan");
        assert!(
            unknown.values.iter().any(|name| {
                name.parts.len() == 1
                    && name.parts[0].text.eq_ignore_ascii_case("UNREVIEWED_METRIC")
            }),
            "unreviewed metric spelling must remain a resolved value dependency"
        );

        // The exemption is keyed to the FUNCTION as much as to the metric. Dropping
        // an identifier from the catalog-proof set is a fail-open — it is how a
        // reference the classifier cannot resolve stops being asked about — so it
        // must apply to the real, unquoted Oracle builtin and to nothing else.
        for sql in [
            // A user-defined function that merely takes a metric-shaped argument.
            "SELECT FOO(d.embedding, '[1,0,0]', COSINE) AS distance FROM docs d",
            // A QUOTED "VECTOR_DISTANCE" is a user object that happens to share the
            // builtin's spelling, not the builtin (see is_semantic_builtin_identifier).
            "SELECT \"VECTOR_DISTANCE\"(d.embedding, '[1,0,0]', COSINE) AS distance FROM docs d",
        ] {
            let plan = semantic_read_plan(sql).expect("query still has a semantic plan");
            assert!(
                plan.values.iter().any(|name| {
                    name.parts.len() == 1 && name.parts[0].text.eq_ignore_ascii_case("COSINE")
                }),
                "only the real unquoted VECTOR_DISTANCE makes its metric grammar; \
                 everywhere else COSINE is an ordinary identifier that still needs \
                 catalog proof: {sql}"
            );
        }
    }

    #[test]
    fn semantic_read_plan_represents_nested_query_scopes() {
        let mut block_counts = Vec::new();
        for sql in [
            "WITH q AS (SELECT id FROM t) SELECT id FROM q",
            "SELECT x.id FROM (SELECT id FROM t) x",
            "SELECT id FROM a UNION ALL SELECT id FROM b",
        ] {
            let plan = semantic_read_plan(sql).expect("bounded scope-bearing query plan");
            block_counts.push(plan.blocks.len());
        }
        write_query_block_case(
            "semantic_read_plan_represents_nested_query_scopes",
            serde_json::json!({"min_blocks_per_query": 2}),
            serde_json::json!({"block_counts": block_counts}),
        );
    }

    #[test]
    fn semantic_read_plan_collects_expression_subquery_relations() {
        let mut observed = Vec::new();
        for (sql, inner) in [
            (
                "SELECT o.id FROM app.orders o WHERE EXISTS (SELECT 1 FROM app.side_view)",
                "side_view",
            ),
            (
                "SELECT o.id FROM app.orders o WHERE o.id IN (SELECT id FROM app.policy_table)",
                "policy_table",
            ),
            (
                "SELECT (SELECT id FROM app.side_view) FROM app.orders o",
                "side_view",
            ),
        ] {
            let plan = semantic_read_plan(sql).expect("nested query plan");
            assert!(
                plan.relations
                    .iter()
                    .any(|name| name.parts.last().is_some_and(|p| p.text == inner)),
                "missing inner relation: {sql}"
            );
            assert!(plan.blocks.iter().any(|block| {
                block.parent.is_some()
                    && block
                        .relations
                        .iter()
                        .any(|name| name.parts.last().is_some_and(|p| p.text == inner))
            }));
            observed.push(inner);
        }
        write_query_block_case(
            "semantic_read_plan_collects_expression_subquery_relations",
            serde_json::json!({"inner_relations": ["side_view", "policy_table", "side_view"]}),
            serde_json::json!({"inner_relations": observed}),
        );
    }

    #[test]
    fn semantic_read_plan_collects_cte_set_operation_derived_and_lateral_relations() {
        let mut block_counts = Vec::new();
        for sql in [
            "WITH q AS (SELECT id FROM app.orders) SELECT * FROM q",
            "SELECT id FROM app.orders UNION ALL SELECT id FROM app.customers",
            "SELECT * FROM (SELECT id FROM app.orders) x",
            "SELECT * FROM app.orders o CROSS APPLY (SELECT id FROM app.customers) c",
        ] {
            let plan = semantic_read_plan(sql).expect("covered block shape");
            assert!(!plan.relations.is_empty());
            assert!(plan.blocks.len() >= 2, "{sql}");
            block_counts.push(plan.blocks.len());
        }
        write_query_block_case(
            "semantic_read_plan_collects_cte_set_operation_derived_and_lateral_relations",
            serde_json::json!({"minimum_blocks": [2, 2, 2, 2]}),
            serde_json::json!({"block_counts": block_counts}),
        );
    }

    #[test]
    fn semantic_read_plan_resolves_cte_name_before_catalog_and_refuses_recursive_cte() {
        let plan = semantic_read_plan(
            "WITH policy_table AS (SELECT id FROM app.orders) SELECT * FROM policy_table",
        )
        .unwrap();
        assert_eq!(plan.relations.len(), 1);
        assert_eq!(plan.relations[0].parts.last().unwrap().text, "orders");
        assert!(
            plan.blocks[0]
                .cte_refs
                .iter()
                .any(|part| part.text == "policy_table")
        );
        let aliased =
            semantic_read_plan("WITH q AS (SELECT id FROM app.orders) SELECT x.id FROM q x")
                .unwrap();
        assert!(
            aliased.blocks[0]
                .cte_source_aliases
                .iter()
                .any(|(source, alias)| { source.text == "q" && alias.text == "x" })
        );
        assert!(semantic_read_plan("WITH q AS (SELECT id FROM q) SELECT * FROM q").is_none());
        assert!(
            semantic_read_plan(
                "WITH a AS (SELECT * FROM b), b AS (SELECT * FROM a) SELECT * FROM a"
            )
            .is_none(),
            "forward CTE dependencies can form an unproven cycle"
        );
        assert!(
            semantic_read_plan("WITH RECURSIVE q AS (SELECT id FROM app.orders) SELECT * FROM q")
                .is_none()
        );
        write_query_block_case(
            "semantic_read_plan_resolves_cte_name_before_catalog_and_refuses_recursive_cte",
            serde_json::json!({"catalog_relations": ["orders"], "recursive_refused": true}),
            serde_json::json!({"catalog_relations": plan.relations.iter().map(|relation| relation.parts.last().unwrap().text.as_str()).collect::<Vec<_>>(), "recursive_refused": semantic_read_plan("WITH q AS (SELECT id FROM q) SELECT * FROM q").is_none()}),
        );
    }

    #[test]
    fn semantic_read_plan_scopes_correlated_references_to_the_outer_block() {
        let plan = semantic_read_plan("SELECT o.id FROM app.orders o WHERE EXISTS (SELECT 1 FROM app.customers c WHERE c.id = o.id)").unwrap();
        let inner = plan
            .blocks
            .iter()
            .find(|block| matches!(block.kind, crate::resolver::QueryBlockKind::ExistsSubquery))
            .unwrap();
        assert!(
            inner
                .correlated_outer_refs
                .iter()
                .any(|name| name.parts.len() == 2
                    && name.parts[0].text == "o"
                    && name.parts[1].text == "id")
        );
        assert!(
            !inner
                .correlated_outer_refs
                .iter()
                .any(|name| name.parts.first().is_some_and(|part| part.text == "c"))
        );
        write_query_block_case(
            "semantic_read_plan_scopes_correlated_references_to_the_outer_block",
            serde_json::json!({"outer_qualifier": "o", "inner_qualifier_absent": "c"}),
            serde_json::json!({"correlated_qualifiers": inner.correlated_outer_refs.iter().filter_map(|name| name.parts.first().map(|part| part.text.as_str())).collect::<Vec<_>>()}),
        );
    }

    #[test]
    fn semantic_read_plan_refuses_cap_exhaustion() {
        let mut sql = String::from("SELECT * FROM app.t0");
        for index in 1..=MAX_PLANNED_RELATIONS {
            sql.push_str(&format!(" JOIN app.t{index} ON 1=1"));
        }
        assert_eq!(
            semantic_read_plan_checked(&sql),
            Err(PlanMismatch::RelationPlanCapExceeded)
        );
        let many_branches = std::iter::repeat_n("SELECT 1", MAX_QUERY_BLOCKS + 1)
            .collect::<Vec<_>>()
            .join(" UNION ALL ");
        assert_eq!(
            semantic_read_plan_checked(&many_branches),
            Err(PlanMismatch::RelationPlanCapExceeded)
        );
        write_query_block_case(
            "semantic_read_plan_refuses_cap_exhaustion",
            serde_json::json!({"relation_reason": "relation_plan_cap_exceeded", "block_reason": "relation_plan_cap_exceeded"}),
            serde_json::json!({"relation_reason": semantic_read_plan_checked(&sql).unwrap_err().as_str(), "block_reason": semantic_read_plan_checked(&many_branches).unwrap_err().as_str()}),
        );
    }

    #[test]
    fn semantic_read_plan_refuses_unsupported_hierarchical_scope() {
        assert!(
            semantic_read_plan(
                "SELECT id FROM (SELECT id FROM app.orders) x CONNECT BY PRIOR id = id"
            )
            .is_none()
        );
        write_query_block_case(
            "semantic_read_plan_refuses_unsupported_hierarchical_scope",
            serde_json::json!({"represented": false}),
            serde_json::json!({"represented": semantic_read_plan("SELECT id FROM (SELECT id FROM app.orders) x CONNECT BY PRIOR id = id").is_some()}),
        );
    }

    #[test]
    fn planned_relations_cross_check_refuses_mismatch() {
        let sql = "SELECT o.id FROM app.orders o WHERE EXISTS (SELECT 1 FROM app.side_view)";
        let mut plan = semantic_read_plan(sql).unwrap();
        plan.relations.pop();
        let parsed = Parser::parse_sql(&OracleDialect {}, sql).unwrap();
        let sqlparser::ast::Statement::Query(query) = &parsed[0] else {
            panic!("query");
        };
        assert_eq!(
            planned_relations_match_base_objects(&plan, &query_base_objects(query)),
            Err(PlanMismatch::RelationPlanMismatch)
        );
        write_query_block_case(
            "planned_relations_cross_check_refuses_mismatch",
            serde_json::json!({"reason": "relation_plan_mismatch"}),
            serde_json::json!({"reason": planned_relations_match_base_objects(&plan, &query_base_objects(query)).unwrap_err().as_str()}),
        );
    }

    #[test]
    fn k8_reason_category_names_the_refusal_cause() {
        // A benign write that only needs a higher level.
        let write = classify("UPDATE t SET a = 1 WHERE id = 2");
        assert_eq!(
            write.reason_category,
            Some(ReasonCategory::RequiresHigherLevel)
        );
        // Dynamic SQL inside a PL/SQL block.
        let dynamic = classify("BEGIN EXECUTE IMMEDIATE 'DROP TABLE t'; END;");
        assert_eq!(dynamic.reason_category, Some(ReasonCategory::DynamicSql));
        assert!(dynamic.offending_construct.is_some());
        // A block-list hit names the matched pattern.
        let blocked = Classifier::new(ClassifierConfig::new().with_block_pattern("(?i)shutdown"))
            .classify("SHUTDOWN ABORT");
        assert_eq!(blocked.reason_category, Some(ReasonCategory::BlockListed));
        // Trailing SQL after a balanced block is a stacking refusal.
        let stacked = classify("BEGIN NULL; END; DROP TABLE t");
        assert_eq!(
            stacked.reason_category,
            Some(ReasonCategory::MultiStatementBatch)
        );
    }

    #[test]
    fn classify_reason_category_distinguishes_multi_vs_single_forbidden() {
        // Single-statement forbidden batches keep `Other`; multi-statement forbidden
        // batches move to `MultiStatementBatch` in `classify_raw`.
        let single = classify("SELECT 1 FROM dual GRANT DBA TO scott");
        assert_eq!(single.danger, DangerLevel::Forbidden);
        assert_eq!(single.reason_category, Some(ReasonCategory::Other));

        let multi = classify("SELECT 1 FROM dual GRANT DBA TO scott; SELECT 1 FROM dual");
        assert_eq!(multi.danger, DangerLevel::Forbidden);
        assert_eq!(
            multi.reason_category,
            Some(ReasonCategory::MultiStatementBatch)
        );
    }

    #[test]
    fn raw_name_from_idents_parses_unquoted_dblink_suffix() {
        let name = raw_name_from_idents(
            &[Ident::new("HR"), Ident::new("EMP@PROD")],
            SyntacticRole::FromFactor,
        )
        .expect("unquoted suffix should be parsed as a db link");
        assert_eq!(name.parts.len(), 2);
        assert_eq!(name.parts[0].text, "HR");
        assert_eq!(name.parts[1].text, "EMP");
        assert_eq!(name.parts[1].quoting, QuoteSemantics::Unquoted);
        assert_eq!(
            name.db_link.as_ref().map(|link| link.text.as_str()),
            Some("PROD")
        );
        assert_eq!(
            name.db_link.as_ref().map(|link| link.quoting),
            Some(QuoteSemantics::Unquoted)
        );
    }

    #[test]
    fn raw_name_from_idents_rejects_invalid_dblink_shape() {
        assert!(
            raw_name_from_idents(&[Ident::new("HR@PROD@X")], SyntacticRole::FromFactor).is_none()
        );
        assert!(raw_name_from_idents(&[Ident::new("HR@")], SyntacticRole::FromFactor).is_none());
        assert!(raw_name_from_idents(&[Ident::new("@PROD")], SyntacticRole::FromFactor).is_none());
    }

    #[test]
    fn raw_name_from_idents_does_not_parse_dblink_shape_from_quoted_identifiers() {
        let name = raw_name_from_idents(
            &[Ident::with_quote('"', "HR@PROD")],
            SyntacticRole::FromFactor,
        )
        .expect("quoted identifiers remain exact relation members");
        assert_eq!(name.parts.len(), 1);
        assert_eq!(name.parts[0].text, "HR@PROD");
        assert_eq!(name.parts[0].quoting, QuoteSemantics::Quoted);
        assert!(name.db_link.is_none());
    }

    #[test]
    fn select_calling_udf_is_guarded_not_safe() {
        // The headline fail-open the old predicate had: a function call in a
        // SELECT may DML. With the default Unknown oracle it must be Guarded.
        let d = classify("SELECT billing.purge_old_rows() FROM dual");
        assert_eq!(d.danger, DangerLevel::Guarded);
        assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite));
    }

    #[test]
    fn select_with_builtin_only_is_safe() {
        let d = classify("SELECT COUNT(*), MAX(salary) FROM employees");
        assert_eq!(d.danger, DangerLevel::Safe);
    }

    #[test]
    fn vector_distance_builtin_is_safe() {
        // Oracle 23ai VECTOR_DISTANCE is deterministic math over its arguments.
        // It must not be routed through the unknown-UDF purity consult, otherwise
        // normal semantic-search reads would be refused as Guarded/ReadWrite.
        let d = classify(
            "SELECT VECTOR_DISTANCE(doc_embedding, query_embedding) AS distance FROM docs",
        );
        assert_eq!(d.danger, DangerLevel::Safe);
        assert_eq!(d.required_level, Some(OperatingLevel::ReadOnly));
    }

    #[test]
    fn vector_embedding_is_safe_only_as_the_unqualified_sql_builtin() {
        let sql = "SELECT VECTOR_DISTANCE(d.embedding, VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :1), COSINE) FROM docs d";
        let d = classify(sql);
        assert_eq!(d.danger, DangerLevel::Guarded, "{d:?}");
        let d = Classifier::engine_free_baseline(ClassifierConfig::new())
            .classify_verified_local_vector_embedding(sql);
        assert_eq!(d.danger, DangerLevel::Safe, "{d:?}");
        let plan = semantic_read_plan(sql)
            .expect("the generated text-embedding query has an exact semantic plan");
        assert!(
            plan.values.iter().any(|name| {
                name.parts.len() == 2
                    && name.parts[0].text.eq_ignore_ascii_case("d")
                    && name.parts[1].text.eq_ignore_ascii_case("embedding")
            }),
            "the vector column remains a catalog-proven dependency"
        );
        assert!(
            !plan.values.iter().any(|name| {
                name.parts.len() == 1 && name.parts[0].text.eq_ignore_ascii_case("LOCAL_ONNX_MODEL")
            }),
            "the dictionary-proven model is SQL grammar, not a row/column dependency"
        );
        assert_eq!(
            Classifier::engine_free_baseline(ClassifierConfig::new())
                .classify_verified_local_vector_embedding(
                    "SELECT app.VECTOR_EMBEDDING(x) FROM dual"
                )
                .danger,
            DangerLevel::Guarded,
            "a qualified lookalike remains a user-defined routine candidate"
        );

        // The model-position exemption is keyed to the FUNCTION, and a *qualified*
        // lookalike is not the only lookalike. Dropping an identifier from the
        // catalog-proof set is a fail-open — it is how a reference the classifier
        // cannot resolve stops being asked about — so the exemption must belong to
        // the real, unquoted, unqualified builtin and to nothing else.
        for sql in [
            // A user-defined function whose first argument merely looks like a model.
            "SELECT FOO(LOCAL_ONNX_MODEL) FROM dual",
            // A QUOTED "VECTOR_EMBEDDING" is a user object that happens to share the
            // builtin's spelling, not the builtin.
            "SELECT \"VECTOR_EMBEDDING\"(LOCAL_ONNX_MODEL) FROM dual",
        ] {
            let plan = semantic_read_plan(sql).expect("the query still has a semantic plan");
            assert!(
                plan.values.iter().any(|name| {
                    name.parts.len() == 1
                        && name.parts[0].text.eq_ignore_ascii_case("LOCAL_ONNX_MODEL")
                }),
                "only the real unquoted VECTOR_EMBEDDING makes its model argument \
                 grammar; everywhere else it is an ordinary identifier that still \
                 needs catalog proof: {sql}"
            );
        }
    }

    #[test]
    fn vector_embedding_parser_normalization_rejects_lookalike_spelling() {
        let builtin = "SELECT VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :1) FROM dual";
        assert_eq!(
            normalize_vector_embedding_for_parser(builtin),
            "SELECT VECTOR_EMBEDDING(LOCAL_ONNX_MODEL, :1) FROM dual"
        );

        for sql in [
            "SELECT app.VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :1) FROM dual",
            "SELECT app /* qualifier */ . /* qualifier */ VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :1) FROM dual",
            "SELECT \"VECTOR_EMBEDDING\"(LOCAL_ONNX_MODEL USING :1) FROM dual",
            "SELECT 'VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :1)' FROM dual",
            "SELECT VECTOR_EMBEDDING /* comment */ (LOCAL_ONNX_MODEL USING :1) FROM dual",
        ] {
            assert_eq!(
                normalize_vector_embedding_for_parser(sql),
                sql,
                "only the bare built-in's exact grammar may use the parser bridge: {sql}"
            );
        }
    }

    #[test]
    fn vector_embedding_batch_normalizes_only_for_parser_splitting() {
        let verified_batch = "SELECT VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :1) FROM dual; \
            SELECT VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :2) FROM dual";
        let classifier = Classifier::engine_free_baseline(ClassifierConfig::new());

        let verified = classifier.classify_verified_local_vector_embedding(verified_batch);
        assert_eq!(verified.danger, DangerLevel::Safe, "{verified:?}");
        assert_eq!(verified.required_level, Some(OperatingLevel::ReadOnly));
        assert_eq!(
            verified
                .verdict_certificate
                .as_ref()
                .expect("certificate")
                .stmt_digest,
            oraclemcp_audit::sha256_hex(verified_batch.as_bytes()),
            "the certificate must remain bound to the caller's original bytes"
        );

        let unverified = classifier.classify(verified_batch);
        assert_eq!(
            unverified.danger,
            DangerLevel::Guarded,
            "normalizing parser syntax must not trust a caller UDF"
        );

        for sql in [
            "SELECT app.VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :1) FROM dual; SELECT 1 FROM dual",
            "SELECT \"VECTOR_EMBEDDING\"(LOCAL_ONNX_MODEL USING :1) FROM dual; SELECT 1 FROM dual",
            "SELECT VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING local_vector) FROM dual; SELECT 1 FROM dual",
        ] {
            let decision = classifier.classify_verified_local_vector_embedding(sql);
            assert_eq!(
                decision.danger,
                DangerLevel::Forbidden,
                "only the exact verified-local grammar may be normalized: {sql}"
            );
        }

        let with_dml = classifier.classify_verified_local_vector_embedding(
            "SELECT VECTOR_EMBEDDING(LOCAL_ONNX_MODEL USING :1) FROM dual; DELETE FROM docs",
        );
        assert_eq!(
            with_dml.danger,
            DangerLevel::Destructive,
            "a normalized read may not hide the maximum batch danger"
        );
    }

    #[test]
    fn sequence_nextval_is_not_read_only() {
        for sql in [
            "SELECT app_seq.NEXTVAL FROM dual",
            "SELECT app.app_seq.nextval FROM dual",
            "SELECT \"App Seq\".NeXtVaL FROM dual",
            "SELECT \"App\".\"App Seq\".NEXTVAL FROM dual",
            "SELECT (app_seq . NEXTVAL) AS generated_id FROM dual",
            "SELECT app_seq /* split */ . /* split */ NEXTVAL FROM dual",
            "SELECT app.app_seq.NEXTVAL@prod.example FROM dual",
        ] {
            assert!(
                !sequence_nextval_refs(sql).is_empty(),
                "token detector missed {sql:?}: {:?}",
                Tokenizer::new(&OracleDialect {}, sql).tokenize()
            );
            let d = classify(sql);
            assert_eq!(d.danger, DangerLevel::Guarded, "{sql:?}");
            assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite), "{sql:?}");
            assert!(
                d.reason.contains("independently of transaction rollback"),
                "the governed execution preview must warn about permanence: {sql:?}"
            );
            assert_eq!(d.offending_construct.as_deref(), Some("sequence.NEXTVAL"));
            assert!(d.non_transactional_effect, "{sql:?}");
            assert!(d.query_effect_requires_fetch, "{sql:?}");
        }
    }

    #[test]
    fn sequence_nextval_helpers_preserve_owner_and_fetch_semantics() {
        let refs = sequence_nextval_refs("SELECT x, app.seq.NEXTVAL FROM dual");
        assert!(
            refs.iter().any(|reference| {
                reference.schema.as_deref() == Some("app")
                    && reference.name.eq_ignore_ascii_case("seq")
            }),
            "schema-qualified NEXTVAL should preserve the sequence owner: {refs:?}"
        );

        let unqualified_later = sequence_nextval_refs("SELECT x, seq.NEXTVAL FROM dual");
        assert!(
            unqualified_later.iter().any(|reference| {
                reference.schema.is_none() && reference.name.eq_ignore_ascii_case("seq")
            }),
            "later unqualified NEXTVAL must not borrow a preceding SELECT-list word as schema: {unqualified_later:?}"
        );

        assert!(
            sequence_nextval_query_requires_fetch(
                "SELECT app.seq.NEXTVAL@prod.example.com FROM dual"
            ),
            "a SELECT containing NEXTVAL behind Oracle dblink syntax still needs fetch"
        );
        let malformed_select = "SELECT seq.NEXTVAL FROM dual WHERE";
        assert!(
            Parser::parse_sql(&OracleDialect {}, malformed_select).is_err(),
            "test precondition: malformed SELECT should force the fail-closed lexical path"
        );
        assert!(
            sequence_nextval_query_requires_fetch(malformed_select),
            "a tokenizable SELECT containing NEXTVAL still needs fetch even when sqlparser cannot parse it"
        );
        assert!(
            !sequence_nextval_query_requires_fetch("UPDATE t SET id = app.seq.NEXTVAL"),
            "non-query NEXTVAL effects are not result-fetch driven"
        );
    }

    #[test]
    fn sequence_currval_and_quoted_nextval_column_remain_read_only() {
        for sql in [
            "SELECT app_seq.CURRVAL FROM dual",
            "SELECT t.\"NEXTVAL\" FROM app.t t",
            "SELECT 'app_seq.NEXTVAL' FROM dual",
            "SELECT q'[app_seq.NEXTVAL]' FROM dual",
            "SELECT 1 FROM dual /* app_seq.NEXTVAL */",
        ] {
            let d = classify(sql);
            assert_eq!(d.danger, DangerLevel::Safe, "{sql:?}");
            assert_eq!(d.required_level, Some(OperatingLevel::ReadOnly), "{sql:?}");
            assert!(!d.non_transactional_effect, "{sql:?}");
            assert!(!d.query_effect_requires_fetch, "{sql:?}");
        }
    }

    #[test]
    fn sequence_nextval_reason_preserves_the_aggregate_danger_and_level() {
        let d = classify("SELECT app_seq.NEXTVAL FROM dual; DROP TABLE audit_log");
        assert_eq!(d.danger, DangerLevel::Destructive);
        assert_eq!(d.required_level, Some(OperatingLevel::Ddl));
        assert!(
            d.reason.contains("Destructive/DDL"),
            "reason must describe the aggregate class, not only the NEXTVAL sub-statement: {d:?}"
        );
        assert!(
            !d.reason.contains("Guarded/READ_WRITE"),
            "a DDL batch must not claim its aggregate classification is Guarded/READ_WRITE: {d:?}"
        );
        assert!(d.query_effect_requires_fetch);
    }

    #[test]
    fn sequence_nextval_marks_direct_dml_as_non_transactional() {
        for sql in [
            "INSERT INTO orders (id) VALUES (app_seq.NEXTVAL)",
            "UPDATE orders SET id = app_seq.NEXTVAL WHERE id = 1",
        ] {
            let d = classify(sql);
            assert!(
                d.required_level
                    .is_some_and(|level| level >= OperatingLevel::ReadWrite),
                "{sql:?} -> {d:?}"
            );
            assert!(d.non_transactional_effect, "{sql:?} -> {d:?}");
            assert!(!d.query_effect_requires_fetch, "{sql:?} -> {d:?}");
            assert!(
                d.reason.contains("independently of transaction rollback"),
                "{sql:?} -> {d:?}"
            );
        }

        let wrapped = classify("BEGIN x := app_seq.NEXTVAL; END;");
        assert_eq!(wrapped.danger, DangerLevel::Forbidden);
        assert_eq!(
            wrapped.reason_category,
            Some(ReasonCategory::UnprovenSideEffect)
        );
    }

    #[test]
    fn select_calling_keyword_named_udf_is_guarded_not_safe() {
        // oracle-ajm2.1: a UDF whose name collides with a non-reserved Oracle /
        // sqlparser keyword (PURGE/MERGE/DELETE/COMMENT/ANALYZE/REFRESH/...) must
        // still be routed through the purity consult and classified Guarded under
        // the default UnknownOracle — NOT silently dropped (fail-open) to Safe.
        for sql in [
            "SELECT billing.purge() FROM dual",
            "SELECT app.merge(x) FROM dual",
            "SELECT app.delete(x) FROM dual",
            "SELECT app.comment() FROM dual",
            "SELECT app.analyze() FROM dual",
            "SELECT app.refresh() FROM dual",
            // bare (un-qualified) keyword-named UDF too.
            "SELECT purge() FROM dual",
        ] {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Guarded,
                "keyword-named UDF must be Guarded, not Safe: {sql:?}"
            );
            assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite), "{sql:?}");
        }
    }

    #[test]
    fn select_calling_builtin_named_qualified_udf_is_guarded_not_safe() {
        // oracle-b6yl.2: a SCHEMA-QUALIFIED routine whose BARE name collides with
        // a SQL builtin (replace/round/trunc/mod/user/length/extract/...) must
        // still be routed through the purity consult — `billing.replace(x)` is a
        // package-member call, not the builtin REPLACE. Dropping it (because the
        // bare name is in BUILTINS) fail-opened the whole SELECT to Safe/ReadOnly,
        // running the routine's side effects unguarded. A genuine SQL builtin is
        // never written schema-qualified, so the qualified form is unambiguous.
        for sql in [
            "SELECT billing.replace(x) FROM dual",
            "SELECT app.trunc(x) FROM dual",
            "SELECT app.round(x) FROM dual",
            "SELECT app.user() FROM dual",
            "SELECT app.mod(x) FROM dual",
            "SELECT billing.length(x) FROM dual",
            "SELECT app.extract(x) FROM dual",
        ] {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Guarded,
                "builtin-named QUALIFIED UDF must be Guarded, not Safe: {sql:?}"
            );
            assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite), "{sql:?}");
        }
        // Control: a BARE builtin is a genuine read and stays Safe.
        assert_eq!(
            classify("SELECT replace(x, 'a', 'b') FROM dual").danger,
            DangerLevel::Safe,
            "bare builtin REPLACE must stay Safe"
        );
    }

    #[test]
    fn no_semicolon_batch_with_buried_dangerous_verb_fails_closed() {
        // oracle-b6yl.1: a no-`;` pure-SQL batch that buries a dangerous verb
        // after a benign SELECT prefix must fail closed to Forbidden, symmetric
        // with the `;`-delimited form — the pure-SQL analog of the buried-`;`
        // (saw_buried_semicolon) and trailing-SQL-after-END desyncs.
        for sql in [
            "SELECT 1 FROM dual GRANT DBA TO scott",
            "SELECT 1 FROM dual\n/\nGRANT DBA TO scott",
            "SELECT 1 FROM dual\nDROP TABLE orders",
            "SELECT 1 FROM dual\nTRUNCATE TABLE orders",
            "SELECT 1 FROM dual\nUPDATE orders SET x = 1",
            // oracle-qo1v.1: verbs that fail closed when LEADING must also fail
            // closed when buried — the set was previously asymmetric.
            "SELECT 1 FROM dual\nSET ROLE dba",
            "SELECT 1 FROM dual\nPURGE TABLE orders",
            "SELECT 1 FROM dual\nDISASSOCIATE STATISTICS FROM COLUMNS orders.id",
            "SELECT 1 FROM dual\nFLASHBACK TABLE orders TO BEFORE DROP",
        ] {
            assert_eq!(
                classify(sql).danger,
                DangerLevel::Forbidden,
                "no-`;` batch with a buried dangerous verb must fail closed: {sql:?}"
            );
        }
        // A benign buried `UPDATE … SET` must NOT trip on the `SET ROLE` pattern
        // (the `SET` alone is not dangerous) — but `UPDATE` itself is in the set,
        // so this whole batch is still (correctly) Forbidden via the UPDATE verb.
        // The point is `SET ROLE` is a distinct two-word marker, not bare `SET`.
        assert!(!BURIED_DANGEROUS_VERBS.contains(&" SET "));
        // Control 1: the `;`-delimited equivalent already fails closed (multi-stmt).
        assert_eq!(
            classify("SELECT 1 FROM dual; GRANT DBA TO scott").danger,
            DangerLevel::Forbidden
        );
        // Control 2: a benign single SELECT (no buried verb) stays a read, even
        // when it merely mentions a dangerous keyword inside an identifier.
        assert_eq!(
            classify("SELECT update_ts FROM orders WHERE id = 1").danger,
            DangerLevel::Safe,
            "a column named update_ts must not trip the buried-verb scan"
        );
    }

    #[test]
    fn canonical_oracle_admin_and_ddl_verb_catalog_is_covered_at_every_scan_position() {
        // Bead ge6xe.6: this is deliberately a literal, independent Oracle
        // catalog rather than a reflection of the implementation lists. Each
        // form must retain its leading floor and its buried-statement marker.
        // A new catalog item missing from either dimension makes this test fail.
        let admin_forms = [
            ("GRANT", "GRANT DBA TO app_role", " GRANT "),
            ("REVOKE", "REVOKE DBA FROM app_role", " REVOKE "),
            ("AUDIT", "AUDIT SELECT TABLE", " AUDIT "),
            ("NOAUDIT", "NOAUDIT SELECT TABLE", " NOAUDIT "),
            (
                "CREATE USER",
                "CREATE USER app_user IDENTIFIED BY x",
                " CREATE ",
            ),
            ("ALTER USER", "ALTER USER app_user ACCOUNT LOCK", " ALTER "),
            ("DROP USER", "DROP USER app_user", " DROP "),
            ("CREATE ROLE", "CREATE ROLE app_role", " CREATE "),
            (
                "ALTER ROLE",
                "ALTER ROLE app_role NOT IDENTIFIED",
                " ALTER ",
            ),
            ("DROP ROLE", "DROP ROLE app_role", " DROP "),
            (
                "CREATE PROFILE",
                "CREATE PROFILE app_profile LIMIT SESSIONS_PER_USER 1",
                " CREATE ",
            ),
            (
                "ALTER PROFILE",
                "ALTER PROFILE app_profile LIMIT FAILED_LOGIN_ATTEMPTS 3",
                " ALTER ",
            ),
            ("DROP PROFILE", "DROP PROFILE app_profile", " DROP "),
            (
                "ALTER SYSTEM",
                "ALTER SYSTEM SET audit_trail = DB",
                " ALTER ",
            ),
            ("ALTER DATABASE", "ALTER DATABASE OPEN", " ALTER "),
            (
                "CREATE SCHEMA",
                "CREATE SCHEMA AUTHORIZATION app_user",
                " CREATE ",
            ),
            ("CREATE DATABASE", "CREATE DATABASE appdb", " CREATE "),
            ("DROP DATABASE", "DROP DATABASE", " DROP "),
            (
                "CREATE PLUGGABLE DATABASE",
                "CREATE PLUGGABLE DATABASE apppdb",
                " CREATE ",
            ),
            (
                "ALTER PLUGGABLE DATABASE",
                "ALTER PLUGGABLE DATABASE apppdb OPEN",
                " ALTER ",
            ),
            (
                "DROP PLUGGABLE DATABASE",
                "DROP PLUGGABLE DATABASE apppdb",
                " DROP ",
            ),
            (
                "CREATE AUDIT POLICY",
                "CREATE AUDIT POLICY app_policy ACTIONS SELECT",
                " CREATE ",
            ),
            (
                "ALTER AUDIT POLICY",
                "ALTER AUDIT POLICY app_policy ADD ACTIONS INSERT",
                " ALTER ",
            ),
            (
                "DROP AUDIT POLICY",
                "DROP AUDIT POLICY app_policy",
                " DROP ",
            ),
            (
                "CREATE LOCKDOWN PROFILE",
                "CREATE LOCKDOWN PROFILE app_lockdown",
                " CREATE ",
            ),
            (
                "ALTER LOCKDOWN PROFILE",
                "ALTER LOCKDOWN PROFILE app_lockdown DISABLE STATEMENT",
                " ALTER ",
            ),
            (
                "DROP LOCKDOWN PROFILE",
                "DROP LOCKDOWN PROFILE app_lockdown",
                " DROP ",
            ),
            ("SET ROLE", "SET ROLE app_role", " SET ROLE "),
            (
                "FLASHBACK DATABASE",
                "FLASHBACK DATABASE TO SCN 1",
                " FLASHBACK ",
            ),
            (
                "FLASHBACK PLUGGABLE DATABASE",
                "FLASHBACK PLUGGABLE DATABASE apppdb TO SCN 1",
                " FLASHBACK ",
            ),
        ];
        let canonical_admin_prefixes = [
            "GRANT ",
            "REVOKE ",
            "AUDIT ",
            "NOAUDIT ",
            "CREATE USER ",
            "ALTER USER ",
            "DROP USER ",
            "CREATE ROLE ",
            "ALTER ROLE ",
            "DROP ROLE ",
            "CREATE PROFILE ",
            "ALTER PROFILE ",
            "DROP PROFILE ",
            "ALTER SYSTEM ",
            "ALTER DATABASE ",
            "CREATE SCHEMA ",
            "CREATE DATABASE ",
            "DROP DATABASE ",
            "CREATE PLUGGABLE DATABASE ",
            "ALTER PLUGGABLE DATABASE ",
            "DROP PLUGGABLE DATABASE ",
            "CREATE AUDIT POLICY ",
            "ALTER AUDIT POLICY ",
            "DROP AUDIT POLICY ",
            "CREATE LOCKDOWN PROFILE ",
            "ALTER LOCKDOWN PROFILE ",
            "DROP LOCKDOWN PROFILE ",
            "SET ROLE ",
            "FLASHBACK DATABASE ",
            "FLASHBACK PLUGGABLE DATABASE ",
        ];
        for verb in canonical_admin_prefixes {
            assert!(
                LEADING_ADMIN_VERBS.contains(&verb),
                "canonical Oracle admin prefix is missing from LEADING_ADMIN_VERBS: {verb}"
            );
        }
        for (name, sql, buried_marker) in admin_forms {
            assert!(
                starts_with_admin_verb(sql),
                "admin catalog form lost its leading floor: {name}"
            );
            assert!(
                BURIED_DANGEROUS_VERBS.contains(&buried_marker),
                "admin catalog form lost its buried marker: {name}"
            );
            let stacked = format!("SELECT 1 FROM dual\n{sql}").to_ascii_uppercase();
            assert!(
                has_buried_dangerous_verb(&stacked),
                "admin catalog form is not detected when stacked: {name}"
            );
        }

        let ddl_forms = [
            ("RENAME", "RENAME orders TO archived_orders", " RENAME "),
            ("PURGE", "PURGE TABLE orders", " PURGE "),
            (
                "FLASHBACK TABLE",
                "FLASHBACK TABLE orders TO BEFORE DROP",
                " FLASHBACK ",
            ),
            (
                "ASSOCIATE STATISTICS",
                "ASSOCIATE STATISTICS WITH COLUMNS orders.id",
                " ASSOCIATE STATISTICS ",
            ),
            (
                "DISASSOCIATE STATISTICS",
                "DISASSOCIATE STATISTICS FROM COLUMNS orders.id",
                " DISASSOCIATE STATISTICS ",
            ),
            ("COMMENT", "COMMENT ON TABLE orders IS 'x'", " COMMENT "),
            (
                "ANALYZE",
                "ANALYZE TABLE orders COMPUTE STATISTICS",
                " ANALYZE ",
            ),
            ("TRUNCATE", "TRUNCATE TABLE orders", " TRUNCATE "),
            ("DROP", "DROP TABLE orders", " DROP "),
            ("CREATE", "CREATE DIRECTORY stage_dir AS '/tmp'", " CREATE "),
            (
                "ALTER object",
                "ALTER TABLE orders ADD archived_at DATE",
                " ALTER ",
            ),
        ];
        let canonical_ddl_prefixes = [
            "RENAME ",
            "PURGE ",
            "FLASHBACK ",
            "ASSOCIATE STATISTICS ",
            "DISASSOCIATE STATISTICS ",
            "COMMENT ",
            "ANALYZE ",
            "TRUNCATE ",
            "DROP ",
            "CREATE ",
            "ALTER ",
        ];
        for verb in canonical_ddl_prefixes {
            assert!(
                LEADING_DDL_VERBS.contains(&verb),
                "canonical Oracle DDL prefix is missing from LEADING_DDL_VERBS: {verb}"
            );
        }
        for (name, sql, buried_marker) in ddl_forms {
            assert!(
                starts_with_ddl_verb(sql),
                "DDL catalog form lost its leading floor: {name}"
            );
            assert!(
                BURIED_DANGEROUS_VERBS.contains(&buried_marker),
                "DDL catalog form lost its buried marker: {name}"
            );
            let stacked = format!("SELECT 1 FROM dual\n{sql}").to_ascii_uppercase();
            assert!(
                has_buried_dangerous_verb(&stacked),
                "DDL catalog form is not detected when stacked: {name}"
            );
        }
    }

    #[test]
    fn genuine_sql_constructs_are_not_treated_as_udf_calls() {
        // The contrapositive of the keyword-named-UDF fix: real SQL constructs
        // (VALUES/IN/CAST/CASE/EXISTS) that legally precede `(` must NOT be
        // mistaken for user-defined function calls — a plain read stays Safe.
        for sql in [
            "SELECT id FROM t WHERE dept IN (1, 2, 3)",
            "SELECT CAST(x AS NUMBER) FROM t",
            "SELECT id FROM t WHERE EXISTS (SELECT 1 FROM dual)",
        ] {
            assert_eq!(
                classify(sql).danger,
                DangerLevel::Safe,
                "SQL construct must stay Safe: {sql:?}"
            );
        }
    }

    #[test]
    fn select_for_update_is_guarded_not_safe() {
        // oracle-ajm2.6: SELECT ... FOR UPDATE (incl. OF/NOWAIT/SKIP LOCKED)
        // takes row locks + holds a transaction open — levels.rs:93 documents it
        // as Guarded, never Safe. A plain SELECT (no lock) must stay Safe.
        assert_eq!(classify("SELECT * FROM t").danger, DangerLevel::Safe);
        for sql in [
            "SELECT * FROM t FOR UPDATE",
            "SELECT * FROM t WHERE id = 1 FOR UPDATE",
            "SELECT * FROM t FOR UPDATE OF status",
            "SELECT * FROM t FOR UPDATE NOWAIT",
            "SELECT * FROM t FOR UPDATE SKIP LOCKED",
        ] {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Guarded,
                "SELECT ... FOR UPDATE must be Guarded: {sql:?}"
            );
            assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite), "{sql:?}");
        }
    }

    #[test]
    fn proven_readonly_udf_clears_to_safe() {
        struct ProvenOracle;
        impl SideEffectOracle for ProvenOracle {
            fn routine_purity(&self, _r: &ObjectRef) -> Purity {
                Purity::ProvenReadOnly
            }
        }
        let c = Classifier::engine_free_baseline(ClassifierConfig::new())
            .with_oracle(Arc::new(ProvenOracle));
        let d = c.classify("SELECT billing.lookup(x) FROM dual");
        assert_eq!(d.danger, DangerLevel::Safe);
    }

    #[test]
    fn udf_purity_proof_cannot_launder_owner_chains_or_quoted_identifiers() {
        struct TwoPartProof;
        impl SideEffectOracle for TwoPartProof {
            fn routine_purity(&self, routine: &ObjectRef) -> Purity {
                if routine.schema.as_deref() == Some("pkg")
                    && routine.name.eq_ignore_ascii_case("run")
                {
                    Purity::ProvenReadOnly
                } else {
                    Purity::Unknown
                }
            }
        }

        let classifier = Classifier::engine_free_baseline(ClassifierConfig::new())
            .with_oracle(Arc::new(TwoPartProof));
        assert_eq!(
            classifier.classify("SELECT pkg.run(x) FROM dual").danger,
            DangerLevel::Safe,
            "the exact reviewed two-part identity remains eligible for proof"
        );

        for sql in [
            "SELECT trusted_owner.pkg.run(x) FROM dual",
            "SELECT evil_owner.pkg.run(x) FROM dual",
            "SELECT \"pkg\".run(x) FROM dual",
            "SELECT pkg.\"run\"(x) FROM dual",
        ] {
            let decision = classifier.classify(sql);
            assert_eq!(
                decision.danger,
                DangerLevel::Guarded,
                "a two-part proof must not clear a richer or quoted identity: {sql:?}"
            );
            assert_eq!(
                decision.required_level,
                Some(OperatingLevel::ReadWrite),
                "{sql:?}"
            );
        }
    }

    #[test]
    fn select_over_side_effecting_table_is_guarded_not_safe() {
        // Regression for oracle-qm3q.8 (purity.rs:88 / classifier.rs:438): a
        // UDF-free SELECT over a table whose AFTER-SELECT trigger / VPD policy
        // function the engine proves side-effecting must NOT clear to Safe.
        // Before the statement_purity wiring this returned Safe because the
        // trigger/VPD verdict was never consulted (the comment was a lie).
        struct TriggerOnReadOracle;
        impl SideEffectOracle for TriggerOnReadOracle {
            fn statement_purity(&self, base_objects: &[ObjectRef]) -> Purity {
                // `orders` carries a side-effecting AFTER-SELECT trigger.
                if base_objects
                    .iter()
                    .any(|o| o.name.eq_ignore_ascii_case("orders"))
                {
                    Purity::ProvenSideEffecting
                } else {
                    Purity::ProvenReadOnly
                }
            }
        }
        let c = Classifier::default().with_oracle(Arc::new(TriggerOnReadOracle));
        let d = c.classify("SELECT * FROM orders");
        assert_eq!(
            d.danger,
            DangerLevel::Guarded,
            "a SELECT whose base object is ProvenSideEffecting must be Guarded"
        );
        assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite));
        assert!(
            d.objects_affected.iter().any(|o| o == "orders"),
            "the side-effecting base object should be surfaced for audit"
        );
        // The verdict reaches the decision through a JOIN factor too.
        let joined = c.classify("SELECT e.id FROM employees e JOIN orders o ON e.id = o.id");
        assert_eq!(joined.danger, DangerLevel::Guarded);
        // ...and through a CTE body, even though the outer FROM names the alias.
        let cte = c.classify("WITH x AS (SELECT id FROM orders) SELECT * FROM x");
        assert_eq!(cte.danger, DangerLevel::Guarded);
    }

    #[test]
    fn cte_smuggled_dml_body_is_never_read_only() {
        // oracle-cte-dml-body: sqlparser 0.62 maps `WITH cte {UPDATE|DELETE|
        // MERGE|INSERT} …` to a Statement::Query whose *body* is a DML SetExpr
        // (the trailing DML is absorbed as the "query body"). A READ_ONLY
        // profile must never see this text tiered Safe/ReadOnly — even though
        // Oracle itself rejects the syntax (ORA-00928), the classifier verdict
        // must fail closed. The dangerous variants (WITH FUNCTION autonomous
        // DML, WITH … DROP/TRUNCATE/GRANT) already fail parse and are caught by
        // the buried-verb / leading-verb scans; this closes the one parse-OK
        // form that slipped through to the Query arm.
        for sql in [
            "WITH a AS (SELECT 1 x FROM dual) UPDATE t SET x = 1",
            "WITH a AS (SELECT 1 x FROM dual) DELETE FROM t",
            "WITH a AS (SELECT 1 x FROM dual) INSERT INTO t SELECT * FROM a",
            "WITH a AS (SELECT 1 x FROM dual) MERGE INTO t USING a ON (1=1) \
             WHEN MATCHED THEN UPDATE SET x = 1",
        ] {
            let d = classify(sql);
            assert_ne!(
                d.danger,
                DangerLevel::Safe,
                "CTE-smuggled DML must not be Safe: {sql}"
            );
            assert_ne!(
                d.required_level,
                Some(OperatingLevel::ReadOnly),
                "CTE-smuggled DML must not be admitted at READ_ONLY: {sql}"
            );
        }
    }

    #[test]
    fn legitimate_cte_reads_stay_safe_after_dml_body_tightening() {
        // Regression guard for the fix above: the tightening is purely
        // structural (it inspects the query body AST, never scans text), so a
        // genuine CTE read — including one whose columns/tables are spelled with
        // non-reserved words that a text scan would false-positive on
        // (PURGE/AUDIT/FLASHBACK are legal Oracle identifiers) — must stay Safe.
        for sql in [
            "WITH x AS (SELECT id FROM orders) SELECT * FROM x",
            "SELECT purge, audit, flashback FROM app_log",
            "WITH a AS (SELECT 1 x FROM dual) SELECT * FROM a UNION ALL SELECT 2 FROM dual",
        ] {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Safe,
                "legit read must stay Safe: {sql}"
            );
            assert_eq!(
                d.required_level,
                Some(OperatingLevel::ReadOnly),
                "legit read must stay READ_ONLY: {sql}"
            );
        }
        // `SELECT … FOR UPDATE` takes row locks: it must remain Guarded/ReadWrite
        // (a legitimate step-up-able lockable read), NOT be over-tightened to
        // Forbidden by the DML-body check — the ` UPDATE ` there is a lock
        // clause, not a smuggled DML SetExpr.
        let locked = classify("SELECT * FROM orders FOR UPDATE");
        assert_eq!(locked.danger, DangerLevel::Guarded);
        assert_eq!(locked.required_level, Some(OperatingLevel::ReadWrite));
    }

    #[test]
    fn select_over_clean_table_with_proven_readonly_stmt_purity_is_safe() {
        // The contrapositive: a real oracle whose statement_purity proves the
        // base objects ProvenReadOnly must still clear a UDF-free SELECT to Safe
        // (no false positive that would block legitimate reads).
        struct CleanOracle;
        impl SideEffectOracle for CleanOracle {
            fn statement_purity(&self, _base_objects: &[ObjectRef]) -> Purity {
                Purity::ProvenReadOnly
            }
        }
        let c = Classifier::default().with_oracle(Arc::new(CleanOracle));
        assert_eq!(
            c.classify("SELECT id, name FROM employees WHERE id = 42")
                .danger,
            DangerLevel::Safe
        );
    }

    #[test]
    fn default_classifier_refuses_an_unproven_base_object_read() {
        let decision = Classifier::default().classify("SELECT * FROM orders");
        assert_eq!(
            decision.danger,
            DangerLevel::Guarded,
            "the library default must never clear an unproven base-object read"
        );
        assert_eq!(decision.required_level, Some(OperatingLevel::ReadWrite));
    }

    #[test]
    fn explicit_engine_free_baseline_keeps_plain_select_safe() {
        // The former library default remains available only under an explicit
        // name, for consumers with an independent semantic-read proof.
        let engine_free = Classifier::engine_free_baseline(ClassifierConfig::new());
        for sql in [
            "SELECT id, name FROM employees WHERE id = 42",
            "WITH d AS (SELECT * FROM dept) SELECT * FROM d",
            "SELECT * FROM orders",
            "SELECT e.id FROM employees e JOIN dept d ON e.dept = d.id",
        ] {
            assert_eq!(
                engine_free.classify(sql).danger,
                DangerLevel::Safe,
                "explicit engine-free baseline must keep {sql:?} Safe"
            );
        }
    }

    /// G2. The property is NEGATIVE — "an empty base-object set must not, by
    /// itself, prove a FROM-bearing query read-only" — so the first question is
    /// how a failure would be DETECTED. Answer: `SELECT * FROM (SELECT 1) d`
    /// has a FROM source and yields NO base objects, so it is the one shape
    /// where the shortcut and the oracle disagree. Bound to a strict oracle it
    /// must be Guarded; if the shortcut ever fires for it again the assertion
    /// flips to Safe and this test dies. That is the detector, and the mutation
    /// control is deleting `!query_has_from_source(query)` from the decision.
    #[test]
    fn empty_base_objects_do_not_prove_a_from_bearing_query_read_only() {
        struct UnknownStatementOracle;
        impl SideEffectOracle for UnknownStatementOracle {
            fn statement_purity(&self, _base_objects: &[ObjectRef]) -> Purity {
                Purity::Unknown
            }
        }

        // The detector itself must be sound: this query really does have a FROM
        // source and really does resolve to zero base objects. If either half
        // stopped holding, the test below would pass for the wrong reason.
        let parsed = Parser::parse_sql(&OracleDialect {}, "SELECT * FROM (SELECT 1 AS x) d")
            .expect("parses");
        let sqlparser::ast::Statement::Query(query) = &parsed[0] else {
            panic!("expected a query statement");
        };
        assert!(
            query_has_from_source(query),
            "detector precondition: the query must carry a FROM source"
        );
        assert!(
            query_base_objects(query).is_empty(),
            "detector precondition: a derived table with no base table must resolve to no base objects"
        );

        let strict = Classifier::default()
            .with_oracle(Arc::new(UnknownStatementOracle))
            .with_statement_unknown_guarded();
        assert_eq!(
            strict.classify("SELECT * FROM (SELECT 1 AS x) d").danger,
            DangerLevel::Guarded,
            "an empty base-object set must not clear a FROM-bearing query under a strict oracle"
        );

        // Positive acceptance: a genuine source-free scalar read keeps the
        // shortcut, even under the same strict oracle.
        for sql in ["SELECT 1", "SELECT 1 + 1", "SELECT sysdate"] {
            assert_eq!(
                strict.classify(sql).danger,
                DangerLevel::Safe,
                "source-free scalar read {sql:?} must stay Safe"
            );
        }

        // And the engine-free baseline is untouched only when the caller opts
        // out explicitly: the same FROM-bearing query stays Safe.
        let permissive = Classifier::engine_free_baseline(ClassifierConfig::new())
            .with_oracle(Arc::new(UnknownStatementOracle));
        assert_eq!(
            permissive
                .classify("SELECT * FROM (SELECT 1 AS x) d")
                .danger,
            DangerLevel::Safe,
            "the explicit engine-free policy must remain permissive for the no-engine baseline"
        );
    }

    #[test]
    fn query_has_from_source_sees_every_depth() {
        for (sql, expected) in [
            ("SELECT 1", false),
            ("SELECT 1 + 1", false),
            ("SELECT * FROM orders", true),
            ("SELECT * FROM (SELECT 1) d", true),
            ("WITH c AS (SELECT 1) SELECT * FROM c", true),
            ("SELECT (SELECT max(id) FROM orders) FROM dual", true),
            ("SELECT 1 UNION ALL SELECT 2", false),
            ("SELECT 1 UNION ALL SELECT id FROM orders", true),
        ] {
            let parsed = Parser::parse_sql(&OracleDialect {}, sql).expect("parses");
            let sqlparser::ast::Statement::Query(query) = &parsed[0] else {
                panic!("expected a query statement for {sql:?}");
            };
            assert_eq!(
                query_has_from_source(query),
                expected,
                "FROM-source detection wrong for {sql:?}"
            );
        }
    }

    #[test]
    fn statement_unknown_guarded_mode_tightens_udf_free_selects() {
        struct UnknownStatementOracle;
        impl SideEffectOracle for UnknownStatementOracle {
            fn statement_purity(&self, _base_objects: &[ObjectRef]) -> Purity {
                Purity::Unknown
            }
        }

        let default_binding = Classifier::default().with_oracle(Arc::new(UnknownStatementOracle));
        assert_eq!(
            default_binding.classify("SELECT * FROM orders").danger,
            DangerLevel::Guarded,
            "the default must fail closed even after an oracle is bound"
        );

        let permissive = Classifier::engine_free_baseline(ClassifierConfig::new())
            .with_oracle(Arc::new(UnknownStatementOracle));
        assert_eq!(
            permissive.classify("SELECT * FROM orders").danger,
            DangerLevel::Safe,
            "only the explicit engine-free baseline preserves the historical posture"
        );

        let tightened = Classifier::default()
            .with_oracle(Arc::new(UnknownStatementOracle))
            .with_statement_unknown_guarded();
        let d = tightened.classify("SELECT * FROM orders");
        assert_eq!(
            d.danger,
            DangerLevel::Guarded,
            "engine-bound statement Unknown must fail closed to Guarded"
        );
        assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite));
        assert!(
            d.objects_affected.iter().any(|o| o == "orders"),
            "the unresolved base object should be surfaced for audit"
        );
    }

    #[test]
    fn parenless_qualified_callable_requires_explicit_engine_free_baseline() {
        // Bead .102 — the live fail-open: Oracle invokes a zero-arg function with
        // NO parentheses, so `SELECT app_admin.run_ddl FROM dual` *runs* the
        // function `run_ddl`, but `user_defined_calls` only sees `ident(`, so the
        // paren-less (esp. schema-qualified) call reads as a column reference and
        // clears to Safe.
        let payloads = [
            "SELECT app_admin.run_ddl FROM dual",
            "SELECT app_admin.run_ddl, ROUND(x) FROM dual",
            "SELECT id FROM orders WHERE app.flag = 1", // qualifier in WHERE
            // A schema name used in FROM is not itself a column qualifier. The
            // first containment globally collected every name part and therefore
            // let this real schema-qualified zero-arg call through as Safe.
            "SELECT hr.dangerous_fn FROM hr.employees",
            // An alias from a nested scope is not visible in the outer SELECT.
            "SELECT app_admin.run_ddl FROM dual WHERE EXISTS (SELECT 1 FROM audit_log app_admin)",
            // Once a table is aliased, its underlying name is hidden as a column
            // qualifier; it cannot bless a same-named package/function call.
            "SELECT employees.dangerous_fn FROM hr.employees e",
            // Main-query aliases are not visible while a preceding WITH body is
            // evaluated. Oracle executes DBMS_RANDOM.VALUE in this CTE.
            "WITH c AS (SELECT dbms_random.value v FROM dual) SELECT c.v FROM dual dbms_random, c",
            // A derived-table alias is visible only outside its subquery; it
            // cannot bless the same package name inside the derived query.
            "SELECT dbms_random.v FROM (SELECT dbms_random.value v FROM dual) dbms_random",
            // JOIN aliases become visible left-to-right. A later alias cannot
            // launder a package call in an earlier ON condition.
            "SELECT 1 FROM dual d JOIN dual x ON dbms_random.value > 0 JOIN dual dbms_random ON 1=1",
            // Quoted lowercase and unquoted-uppercase identifiers are distinct.
            "SELECT emp.dummy FROM dual \"emp\"",
            // An expression-level database link forces remote callable
            // resolution even when the root also names a local relation.
            "SELECT run_ddl@oraclemcp_missing_link FROM dual",
            "SELECT dbms_random.value@oraclemcp_missing_link FROM dual dbms_random",
            "SELECT sys.dbms_random.value@oraclemcp_missing_link FROM dual sys",
            "SELECT dbms_random.value@prod.example.com FROM dual dbms_random",
        ];
        // NOTE: `SELECT s.nextval FROM dual` is deliberately NOT in this list — the
        // sequence pseudo-column is already classified Guarded by the dedicated
        // bead-.79 NEXTVAL detector at the default level, so it cannot demonstrate
        // the .102 flag's default-fail-open baseline. The .102 mechanism is proven
        // here on genuinely paren-less schema/package callables instead.

        // Baseline: the historical permissive posture is available only through
        // an explicit engine-free constructor. This half is what makes the
        // strict half mutation-killing: if the guard logic is deleted the strict
        // assertion below flips to Safe.
        let permissive = Classifier::engine_free_baseline(ClassifierConfig::new());
        for sql in payloads {
            assert_eq!(
                permissive.classify(sql).danger,
                DangerLevel::Safe,
                "engine-free baseline (flag off) keeps the baseline: {sql:?}"
            );
        }

        // Opt-in `.102` guard alone (no statement-Unknown tightening, so plain
        // reads stay usable) forces every paren-less qualified callable to Guarded.
        let strict = Classifier::engine_free_baseline(
            ClassifierConfig::new().with_unresolved_qualified_calls_guarded(),
        );
        for sql in payloads {
            let d = strict.classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Guarded,
                "the .102 guard must fail closed on a paren-less qualified callable: {sql:?}"
            );
            assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite), "{sql:?}");
        }
        // The offending dotted name is surfaced for audit.
        assert!(
            strict
                .classify("SELECT app_admin.run_ddl FROM dual")
                .objects_affected
                .iter()
                .any(|o| o.eq_ignore_ascii_case("app_admin.run_ddl")),
            "the paren-less callable should be surfaced"
        );
    }

    #[test]
    fn config_served_strict_enables_qualified_callable_guard_only() {
        let strict_config = Classifier::engine_free_baseline(ClassifierConfig::served_strict());

        let callable = strict_config.classify("SELECT app_admin.run_ddl FROM dual");
        assert_eq!(callable.danger, DangerLevel::Guarded);
        assert_eq!(callable.required_level, Some(OperatingLevel::ReadWrite));
        assert!(
            callable
                .objects_affected
                .iter()
                .any(|object| object.eq_ignore_ascii_case("app_admin.run_ddl")),
            "served-strict config must surface the paren-less callable"
        );

        let ordinary_read = strict_config.classify("SELECT * FROM orders");
        assert_eq!(
            ordinary_read.danger,
            DangerLevel::Safe,
            "ClassifierConfig::served_strict only enables the .102 callable guard; \
             Classifier::served_strict owns statement-Unknown tightening"
        );
        assert_eq!(ordinary_read.required_level, Some(OperatingLevel::ReadOnly));
    }

    #[test]
    fn parenless_qualified_guard_is_surgical_and_spares_real_column_refs() {
        // Regression guard for the .102 tightening: an in-scope `alias.column` /
        // `schema.table.column` / CTE-qualified / correlated column reference is
        // an ordinary read and must stay Safe (no destruction of normal reads).
        let strict = Classifier::engine_free_baseline(
            ClassifierConfig::new().with_unresolved_qualified_calls_guarded(),
        );
        for sql in [
            "SELECT e.name, e.id FROM employees e",
            "SELECT e.name FROM employees e JOIN dept d ON e.dept = d.id",
            "SELECT hr.employees.salary FROM hr.employees",
            "WITH x AS (SELECT id FROM orders) SELECT x.id FROM x",
            "SELECT (SELECT o.amt FROM orders o WHERE o.id = c.id) FROM customers c",
            "SELECT t.* FROM t",
            "SELECT id, name FROM employees WHERE dept = 10",
            "SELECT ROUND(x), COUNT(*) FROM dual",
            "SELECT d.* FROM (SELECT 1 id FROM dual) d WHERE d.id = 1",
            // A correlated outer qualifier remains visible inside the nested
            // query, while a sibling/nested alias never leaks outward.
            "SELECT c.id FROM customers c WHERE EXISTS (SELECT 1 FROM orders o WHERE o.customer_id = c.id)",
            // Quote identity is preserved for a genuinely quoted alias.
            "SELECT \"Emp\".\"Name\" FROM employees \"Emp\"",
            // Oracle folds an unquoted name to uppercase, so a quoted-uppercase
            // alias and its unquoted spelling are the same identifier.
            "SELECT EMP.dummy FROM dual \"EMP\"",
            "SELECT \"EMP\".dummy FROM dual EMP",
            "SELECT d.dummy, q.v FROM dual d, LATERAL (SELECT d.dummy v FROM dual) q",
            "SELECT d.dummy, q.v FROM dual d CROSS APPLY (SELECT d.dummy v FROM dual) q",
            // Once the relation prefix resolves, remaining dotted parts are
            // object/JSON attributes, not a package invocation.
            "SELECT j.doc.a FROM (SELECT json_col doc FROM json_docs) j",
            "SELECT e.address.city.name FROM employees e",
            "SELECT t.x FROM nested_docs d, TABLE(d.vals) t",
            "SELECT jt.a FROM json_docs d, JSON_TABLE(d.doc, '$' COLUMNS(a NUMBER PATH '$.a')) jt",
            "SELECT xt.a FROM xml_docs d, XMLTABLE('/r' PASSING d.doc COLUMNS a NUMBER PATH '.') xt",
            "SELECT employees.name FROM hr.employees@prod",
            "SELECT employees.name FROM employees@prod",
            "SELECT employees.name FROM hr.employees@prod.example.com",
            "SELECT employees.name FROM employees@prod.example.com",
            "SELECT \"run@ddl\" FROM (SELECT 1 \"run@ddl\" FROM dual)",
            "WITH c AS (SELECT 1 id FROM dual) SELECT c.id FROM c ORDER BY c.id",
            "WITH p AS (SELECT ID, LABEL FROM APP.T_PARENT) SELECT p.ID, p.LABEL FROM p ORDER BY p.ID",
        ] {
            assert_eq!(
                strict.classify(sql).danger,
                DangerLevel::Safe,
                "a genuine in-scope column reference must stay Safe under the .102 guard: {sql:?}"
            );
        }
    }

    #[test]
    fn cte_scope_qualified_order_requires_proven_body_and_visible_source() {
        struct ParentProof;
        impl SideEffectOracle for ParentProof {
            fn statement_purity(&self, objects: &[ObjectRef]) -> Purity {
                if objects == [ObjectRef::new(Some("APP".to_owned()), "T_PARENT")] {
                    Purity::ProvenReadOnly
                } else {
                    Purity::Unknown
                }
            }
        }
        let strict =
            Classifier::new(ClassifierConfig::served_strict()).with_oracle(Arc::new(ParentProof));
        for sql in [
            "WITH p AS (SELECT ID, LABEL FROM APP.T_PARENT) SELECT p.ID, p.LABEL FROM p ORDER BY p.ID",
            "WITH seed AS (SELECT ID, LABEL FROM APP.T_PARENT) SELECT p.ID, p.LABEL FROM seed p ORDER BY p.ID",
            "WITH \"p\" AS (SELECT ID, LABEL FROM APP.T_PARENT) SELECT \"p\".ID FROM \"p\" ORDER BY \"p\".ID",
        ] {
            let decision = strict.classify(sql);
            assert_eq!(decision.danger, DangerLevel::Safe, "{sql}: {decision:?}");
            assert_eq!(decision.required_level, Some(OperatingLevel::ReadOnly));
        }
        for sql in [
            "WITH p AS (SELECT ID, APP.DANGEROUS_FN() AS LABEL FROM APP.T_PARENT) SELECT p.ID, p.LABEL FROM p ORDER BY p.ID",
            "WITH p AS (SELECT ID, APP.DANGEROUS_FN AS LABEL FROM APP.T_PARENT) SELECT p.ID, p.LABEL FROM p ORDER BY p.ID",
            "WITH p AS (SELECT ID, LABEL FROM APP.T_PARENT) SELECT T_PARENT.ID FROM p ORDER BY T_PARENT.ID",
            "WITH p AS (SELECT ID, LABEL FROM APP.T_PARENT) SELECT APP.T_PARENT.ID FROM p ORDER BY APP.T_PARENT.ID",
        ] {
            let decision = strict.classify(sql);
            assert_ne!(decision.danger, DangerLevel::Safe, "{sql}: {decision:?}");
            assert_ne!(decision.required_level, Some(OperatingLevel::ReadOnly));
        }
    }

    #[test]
    fn cte_scope_nested_definition_does_not_hide_a_later_base_table() {
        let sql = "SELECT q.ID FROM (WITH t AS (SELECT ID FROM APP.T_PARENT) SELECT ID FROM t) q JOIN t ON q.ID = t.ID";
        let statements = Parser::parse_sql(&OracleDialect {}, sql).unwrap();
        let [sqlparser::ast::Statement::Query(query)] = statements.as_slice() else {
            panic!("one read query");
        };
        let sources = query_base_objects(query);
        assert_eq!(sources.len(), 2, "nested CTE name leaked: {sources:?}");
        assert!(sources.contains(&ObjectRef::new(Some("APP".to_owned()), "T_PARENT")));
        assert!(sources.contains(&ObjectRef::new(None, "t")));
        assert!(semantic_read_plan_checked(sql).is_ok());
    }

    #[test]
    fn parenless_qualified_callable_scope_reuses_nested_join_aliases() {
        // A nested-join alias must be collected for query scope; dropping that
        // arm can convert a column qualifier into a false-safe callable outcome.
        let strict = Classifier::engine_free_baseline(
            ClassifierConfig::new().with_unresolved_qualified_calls_guarded(),
        );
        let d = strict
            .classify("SELECT app_admin.run_ddl FROM (dual d JOIN dual e ON 1 = 1) app_admin");
        assert_eq!(
            d.danger,
            DangerLevel::Safe,
            "nested-join aliases are in-scope relation qualifiers for paren-less calls"
        );
        assert_eq!(d.required_level, Some(OperatingLevel::ReadOnly));
    }

    #[test]
    fn parenless_qualified_callable_scope_reuses_nested_join_inner_aliases() {
        // A nested join without an outer alias must keep inner aliases in scope.
        // If the nested-join collector arm is dropped, `d.run_ddl` becomes an
        // unresolved paren-less call and incorrectly gates a plain column read to
        // Guarded.
        let strict = Classifier::engine_free_baseline(
            ClassifierConfig::new().with_unresolved_qualified_calls_guarded(),
        );
        let d = strict.classify("SELECT d.run_ddl FROM (dual d JOIN dual e ON 1 = 1)");
        assert_eq!(
            d.danger,
            DangerLevel::Safe,
            "inner aliases of nested joins must stay visible under strict paren-less guards"
        );
        assert_eq!(d.required_level, Some(OperatingLevel::ReadOnly));
    }

    #[test]
    fn parenless_qualified_callable_scope_reuses_json_table_alias() {
        // JSON_TABLE exposes aliases like a relation factor; dropping that
        // collector arm can turn `jt.a` into an unresolved callable.
        let strict = Classifier::engine_free_baseline(
            ClassifierConfig::new().with_unresolved_qualified_calls_guarded(),
        );
        let d = strict.classify(
            "SELECT jt.a FROM json_docs d, JSON_TABLE(d.doc, '$' COLUMNS(a NUMBER PATH '$.a')) jt",
        );
        assert_eq!(
            d.danger,
            DangerLevel::Safe,
            "JSON_TABLE alias `jt` should be visible to dotted identifiers under strict guard"
        );
        assert_eq!(d.required_level, Some(OperatingLevel::ReadOnly));
    }

    #[test]
    fn parenless_qualified_callable_scope_reuses_xml_table_alias() {
        // TABLE-producing factor aliases must remain visible scope qualifiers for
        // paren-less resolution; otherwise base reads in strict mode downgrade.
        let strict = Classifier::engine_free_baseline(
            ClassifierConfig::new().with_unresolved_qualified_calls_guarded(),
        );
        let d = strict.classify(
            "SELECT xt.a FROM xml_docs d, XMLTABLE('/r' PASSING d.doc COLUMNS a NUMBER PATH '.') xt",
        );
        assert_eq!(
            d.danger,
            DangerLevel::Safe,
            "XMLTABLE alias `xt` must stay in scope for .102-guarded dotted references"
        );
        assert_eq!(d.required_level, Some(OperatingLevel::ReadOnly));
    }

    #[test]
    fn nested_join_carries_dml_body() {
        // A nested-join wrapper must still detect a smuggled UPDATE body under its
        // FROM arm; dropping the NestedJoin collector branch can downgrade a smuggled
        // write to Safe.
        let d = classify(
            "SELECT * FROM ((dual d JOIN dual e ON 1 = 1) JOIN (UPDATE t SET x = 1) w ON 1 = 1)",
        );
        assert_eq!(
            d.danger,
            DangerLevel::Guarded,
            "nested-join DML body must stay write-tiered"
        );
        assert_eq!(
            d.required_level,
            Some(OperatingLevel::ReadWrite),
            "nested-join DML body must stay ReadWrite"
        );
    }

    #[test]
    fn derived_from_subquery_dml_is_tiered_read_write() {
        // A DML-bearing derived FROM factor must remain write-tiered; losing
        // that branch can false-classify it as Safe.
        let d = classify("SELECT * FROM (UPDATE t SET x = 1)");
        assert_eq!(
            d.danger,
            DangerLevel::Guarded,
            "smuggled UPDATE in a derived FROM factor must not be Safe"
        );
        assert_eq!(
            d.required_level,
            Some(OperatingLevel::ReadWrite),
            "smuggled derived DML must stay behind the write gate"
        );
    }

    #[test]
    fn package_body_initialization_matches_quoted_end_name() {
        // begin_matches_final_end must still identify the package initializer's
        // closing END when members use quoted identifiers.
        let sql = "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE \"Q\" IS BEGIN NULL; END \"Q\"; BEGIN NULL; END p;";
        let tokens = oracle_tokens(sql);
        let unit = stored_unit_create(sql).expect("package body should be recognized");
        let final_end = stored_unit_final_end(&tokens, &unit).expect("final END should be found");
        let init_begin = nth_unquoted_word(&tokens, "BEGIN", 1);

        assert!(begin_matches_final_end(&tokens, init_begin, final_end));
        let shape = analyze_batch(sql);
        assert!(
            shape.balanced,
            "quoted package body should balance: {shape:?}"
        );
        assert_eq!(
            shape.statement_count, 1,
            "package init must be a single unit: {shape:?}"
        );

        let d = classify(sql);
        assert_eq!(d.danger, DangerLevel::Destructive);
        assert_eq!(d.required_level, Some(OperatingLevel::Ddl));
    }

    #[test]
    fn served_strict_is_fully_fail_closed_over_unproven_reads() {
        // Bead .82 containment is now the library default: under the default
        // `UnknownOracle` (which proves nothing), every read of a real base
        // object — including a view whose hidden VPD/trigger dependency writes
        // — fails closed to Guarded. `served_strict` additionally asserts the
        // .102 paren-less-callable guard.
        let strict = Classifier::default().served_strict();
        for sql in [
            "SELECT * FROM orders", // .82: unprovable view/table read
            "SELECT id FROM some_reporting_view",
            "SELECT app_admin.run_ddl FROM dual", // .102: still caught here too
        ] {
            let d = strict.classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Guarded,
                "served_strict must refuse an unproven read: {sql:?}"
            );
            assert_ne!(
                d.required_level,
                Some(OperatingLevel::ReadOnly),
                "served_strict must never admit an unproven read at READ_ONLY: {sql:?}"
            );
        }
        // A base-object-free scalar read has nothing to prove — it stays Safe.
        assert_eq!(
            strict.classify("SELECT 1").danger,
            DangerLevel::Safe,
            "a base-object-free read has no unproven object"
        );
    }

    #[test]
    fn hard_parse_sql_inventory_excludes_dml_target_column_lists() {
        assert!(
            hard_parse_sql_routine_calls("INSERT INTO app.t(id) VALUES (1)")
                .unwrap()
                .is_empty()
        );
        for sql in [
            "INSERT INTO app.t(id) VALUES (app.fx(1))",
            "UPDATE app.t SET id=(SELECT app.fx(1) FROM app.s) WHERE id=1",
            "SELECT app.replace(id) FROM app.t",
        ] {
            let calls = hard_parse_sql_routine_calls(sql).unwrap();
            assert_eq!(calls.len(), 1, "{sql}: {calls:?}");
            assert_eq!(calls[0].schema.as_deref(), Some("app"));
        }
        assert!(hard_parse_sql_routine_calls("INSERT INTO app.t(").is_err());
    }

    fn unproven_names(sql: &str) -> Vec<String> {
        dml_unproven_names(sql)
            .unwrap_or_else(|error| panic!("{sql}: {error:?}"))
            .iter()
            .map(|name| name.parts.join("."))
            .collect()
    }

    #[test]
    fn dml_reports_every_name_oracle_calls_without_parentheses() {
        // Each of these ran the function on Oracle 23ai.
        for (sql, name) in [
            ("UPDATE ta SET id = fx WHERE id = 1", "FX"),
            ("UPDATE ta SET id = 1 WHERE id = fx", "FX"),
            ("UPDATE ta SET id = 1 WHERE id = fx(+)", "FX"),
            ("UPDATE ta SET id = app.fx WHERE id = 1", "APP.FX"),
            ("UPDATE ta SET id = app.pkg.fx WHERE id = 1", "APP.PKG.FX"),
            ("UPDATE ta SET id = \"Fx\" WHERE id = 1", "Fx"),
            ("UPDATE ta SET id = größe WHERE id = 1", "GRÖßE"),
            (
                "UPDATE ta SET (id) = (SELECT fx FROM tb) WHERE id = 1",
                "FX",
            ),
            ("DELETE FROM ta WHERE id = fx", "FX"),
            ("DELETE ta WHERE id = fx", "FX"),
            ("INSERT INTO ta VALUES (fx)", "FX"),
            ("INSERT INTO ta SELECT fx FROM tb", "FX"),
            ("INSERT INTO ta SELECT * FROM TABLE(fx)", "FX"),
            ("INSERT INTO ta SELECT id FROM tb ORDER BY fx", "FX"),
            (
                "MERGE INTO ta x USING tb y ON (x.id = fx) WHEN MATCHED THEN UPDATE SET x.n = 1",
                "FX",
            ),
            (
                "MERGE INTO ta x USING tb y ON (x.id = y.id) WHEN MATCHED THEN UPDATE SET x.n = fx",
                "FX",
            ),
            (
                "MERGE INTO ta x USING tb y ON (x.id = y.id) WHEN NOT MATCHED THEN INSERT (id) VALUES (fx)",
                "FX",
            ),
            // Words that the parser takes for syntax or a built-in.
            (
                "UPDATE ta SET id = session_user WHERE id = 1",
                "SESSION_USER",
            ),
            ("UPDATE ta SET id = notify WHERE id = 1", "NOTIFY"),
            ("UPDATE ta SET id = rank WHERE id = 1", "RANK"),
            ("INSERT INTO ta SELECT count FROM tb", "COUNT"),
            ("INSERT INTO ta SELECT uuid \"X\" FROM tb", "UUID"),
            // The parser takes the function for an alias of the operator.
            ("INSERT INTO ta SELECT UNIQUE fx FROM tb", "FX"),
            (
                "INSERT INTO ta SELECT PRIOR fx FROM tb CONNECT BY LEVEL < 2",
                "FX",
            ),
            (
                "INSERT INTO ta SELECT CONNECT_BY_ROOT fx FROM tb CONNECT BY LEVEL < 2",
                "FX",
            ),
            // The same word as a label elsewhere does not hide the call.
            ("UPDATE fx SET fx = fx WHERE id = 1", "FX"),
            ("INSERT INTO ta (fx) SELECT fx AS fx FROM tb fx", "FX"),
            (
                "MERGE INTO ta fx USING tb y ON (fx.id = y.id) WHEN MATCHED THEN UPDATE SET fx.n = fx",
                "FX",
            ),
        ] {
            let names = unproven_names(sql);
            assert!(names.iter().any(|found| found == name), "{sql}: {names:?}");
        }
    }

    #[test]
    fn dml_reports_a_word_that_only_some_releases_reserve() {
        // Oracle 18c calls a function EXCEPT, and 18c and 21c a VECTOR_DISTANCE.
        assert_eq!(
            unproven_names("UPDATE ta SET id = except WHERE n = 1"),
            ["EXCEPT", "N"]
        );
        let sql = "UPDATE ta SET id = vector_distance(:1, :2) WHERE n = 1";
        let names = dml_unproven_names(sql).unwrap();
        assert!(
            names
                .iter()
                .any(|name| name.parts == ["VECTOR_DISTANCE"] && name.form == UnprovenForm::Call),
            "{names:?}"
        );
    }

    /// Each of these ran a routine of that name on Oracle 18c, 21c or 23ai.
    const SHADOWED: [(&str, &str); 4] = [
        ("vector_distance(v, '1')", "VECTOR_DISTANCE"),
        ("REMAINDER /* c */ (v, 1)", "REMAINDER"),
        ("CASE WHEN REGEXP_LIKE(v, 'x') THEN 1 END", "REGEXP_LIKE"),
        ("ROWID(v)", "ROWID"),
    ];

    #[test]
    fn a_read_plan_names_the_calls_that_only_look_built_in() {
        for (value, word) in SHADOWED {
            for sql in [
                format!("SELECT {value} AS x FROM ta t"),
                format!("SELECT id FROM ta t WHERE id IN (SELECT {value} FROM tb)"),
            ] {
                let plan = semantic_read_plan_checked(&sql).unwrap();
                let found: Vec<_> = plan.shadowed_calls.iter().collect();
                assert!(
                    matches!(found[..], [call] if call.parts == [word] && call.form == UnprovenForm::Call),
                    "{sql}: {found:?}"
                );
            }
        }
        for sql in [
            "SELECT NVL(v, '1'), COUNT(*) FROM ta t WHERE ROWID = :1 GROUP BY v",
            "SELECT t.value, value, remainder FROM ta t",
            "SELECT 'REF(id)' FROM ta t -- REMAINDER(id)",
            "SELECT t.value, REF(t.id + 1), VALUE((id)) FROM ta t",
            "SELECT t.maxvalue, \"MINVALUE\", CONNECT_BY_ROOT id FROM ta t CONNECT BY PRIOR id = v",
            // These need a routine proof already.
            "SELECT \"VECTOR_DISTANCE\"(v) FROM ta t",
            "SELECT app.remainder(v) FROM ta t",
        ] {
            let plan = semantic_read_plan_checked(sql).unwrap();
            assert_eq!(plan.shadowed_calls, [], "{sql}");
        }
        // Oracle calls a function ID here, although the table has a column ID.
        for (value, parts) in [
            ("REF(id)", &["ID"][..]),
            ("value /* c */ ( \"Id\" )", &["Id"]),
            ("VALUE(p.id)", &["P", "ID"]),
            ("REF(app.p.id)", &["APP", "P", "ID"]),
        ] {
            let plan = semantic_read_plan_checked(&format!("SELECT {value} FROM ta p")).unwrap();
            let expected = UnprovenName {
                parts: parts.iter().map(ToString::to_string).collect(),
                form: UnprovenForm::Value,
                is_relation_column: false,
            };
            assert_eq!(plan.shadowed_calls, [expected], "{value}");
        }
        for value in ["REF(kᾀ)", "VALUE(id@far)"] {
            let names = shadowed_calls(&format!("SELECT {value} FROM ta t")).unwrap();
            assert_eq!(names[0].form, UnprovenForm::Unclear, "{value}");
        }
        // Oracle has the two constants only as the bounds of all versions of a row.
        for (clause, expected) in [
            ("VERSIONS BETWEEN SCN MINVALUE AND MAXVALUE", 0),
            ("VERSIONS BETWEEN timestamp minvalue AND maxvalue t", 0),
            ("VERSIONS BETWEEN SCN MAXVALUE AND MINVALUE", 2),
            ("VERSIONS BETWEEN SCN (MINVALUE) AND MAXVALUE", 2),
            ("VERSIONS BETWEEN SCN 1 AND MAXVALUE", 1),
            ("AS OF SCN MAXVALUE", 1),
            ("WHERE id BETWEEN MINVALUE AND MAXVALUE", 2),
        ] {
            let names = shadowed_calls(&format!("SELECT id FROM ta {clause}")).unwrap();
            assert_eq!(names.len(), expected, "{clause}: {names:?}");
        }
        // Only the served engine can read these; see `read_executor`.
        for (sql, word) in [
            ("SELECT 1 + SOME(v) FROM ta t", "SOME"),
            ("SELECT NEW(v IN v) FROM ta t", "NEW"),
            (
                "SELECT - CONNECT_BY_ROOT(v IN v) FROM ta t",
                "CONNECT_BY_ROOT",
            ),
            (
                "SELECT MAX(id) KEEP (DENSE_RANK LAST ORDER BY maxvalue) FROM ta t",
                "MAXVALUE",
            ),
            (
                "SELECT MAX(id) KEEP (DENSE_RANK LAST ORDER BY id, MINVALUE) FROM ta t",
                "MINVALUE",
            ),
        ] {
            assert!(semantic_read_plan_checked(sql).is_err());
            assert_eq!(shadowed_calls(sql).unwrap()[0].parts, [word]);
        }
    }

    #[test]
    fn dml_reports_the_calls_that_only_look_built_in() {
        for (value, word) in SHADOWED {
            for sql in [
                format!("UPDATE ta SET id = {value} WHERE n = 1"),
                format!("DELETE FROM ta WHERE id = {value}"),
                format!("INSERT INTO ta (id) SELECT {value} FROM tb"),
            ] {
                let names = dml_unproven_names(&sql).unwrap();
                assert!(
                    names
                        .iter()
                        .any(|name| name.parts == [word] && name.form == UnprovenForm::Call),
                    "{sql}: {names:?}"
                );
            }
        }
        assert!(unproven_names("DELETE FROM ta WHERE ROWID = :1").is_empty());
        for (value, is_column) in [
            ("REF(ta.id)", false),
            ("value(ta.id)", false),
            ("NVL(ta.id, 1)", true),
        ] {
            let names = dml_unproven_names(&format!("DELETE FROM ta WHERE id = {value}")).unwrap();
            let name = names
                .iter()
                .find(|name| name.parts == ["TA", "ID"])
                .unwrap();
            assert_eq!(name.is_relation_column, is_column, "{value}");
        }
    }

    #[test]
    fn dml_reports_a_json_key_and_not_a_parameter_name() {
        // Each of these ran the function on Oracle 18c, 21c and 23ai.
        for (value, name) in [
            ("JSON_OBJECT(fx VALUE 1)", "FX"),
            ("JSON_OBJECT(\"Fx\" VALUE 1)", "Fx"),
            ("(SELECT JSON_OBJECTAGG(fx VALUE 1) FROM tb)", "FX"),
            ("(SELECT JSON_OBJECTAGG(\"Fx\" VALUE 1) FROM tb)", "Fx"),
        ] {
            let sql = format!("UPDATE ta SET v = {value} WHERE n = 1");
            let names = unproven_names(&sql);
            assert!(names.iter().any(|found| found == name), "{sql}: {names:?}");
        }
        assert_eq!(
            unproven_names("UPDATE ta SET v = app.opt(fx => 1) WHERE n = 1"),
            ["N"]
        );
    }

    #[test]
    fn datetime_fields_are_syntax_only_in_their_own_place() {
        for value in [
            "EXTRACT(YEAR FROM d)",
            "EXTRACT(timezone_hour FROM d)",
            "d + INTERVAL '1' YEAR",
            "d + INTERVAL '1-2' YEAR TO MONTH",
            "d + INTERVAL '1' DAY(3)",
            "d + INTERVAL '1 2' DAY(3) TO HOUR",
            "d + INTERVAL '1 2:3:4.5' DAY TO SECOND(2)",
            "INTERVAL '1' HOUR + INTERVAL '1' MINUTE + d",
        ] {
            let sql = format!("UPDATE ta SET v = {value} WHERE n = 1");
            assert_eq!(unproven_names(&sql), ["D", "N"], "{sql}");
        }
        // Each of these ran the function of that name.
        for (value, name) in [
            ("EXTRACT(YEAR)", "YEAR"),
            ("INTERVAL('1')", "INTERVAL"),
            ("TRIM(year FROM v)", "YEAR"),
            ("TRIM(fx FROM v)", "FX"),
            ("INTERVAL '1' DAY * year", "YEAR"),
            ("year", "YEAR"),
            // Oracle refuses these, and we do not vouch for the word.
            ("EXTRACT(YEAR FROM fx)", "FX"),
            ("EXTRACT(fx FROM d)", "FX"),
        ] {
            let sql = format!("UPDATE ta SET v = {value} WHERE n = 1");
            // A statement that does not parse is refused.
            if let Ok(names) = dml_unproven_names(&sql) {
                assert!(
                    names.iter().any(|found| found.parts == [name]),
                    "{sql}: {names:?}"
                );
            }
        }
        // The parser may not know every form, so this reads the tokens alone.
        let marked = |sql: &str| {
            let mut tokens = Tokenizer::new(&OracleDialect {}, sql)
                .tokenize_with_location()
                .unwrap();
            tokens.retain(|token| !matches!(token.token, Token::Whitespace(_)));
            let mut marked: Vec<_> = datetime_syntax(&tokens)
                .into_iter()
                .map(|at| (at, tokens[at].token.to_string()))
                .collect();
            marked.sort();
            marked.into_iter().map(|(_, word)| word).collect::<Vec<_>>()
        };
        assert_eq!(
            marked("INTERVAL '1' DAY(3, 2) TO SECOND"),
            ["INTERVAL", "DAY", "SECOND"]
        );
        assert_eq!(
            marked("INTERVAL '1' DAY(year) TO year"),
            ["INTERVAL", "DAY"]
        );
        for sql in [
            "EXTRACT(YEAR)",
            "EXTRACT(\"YEAR\" FROM d)",
            "\"EXTRACT\"(YEAR FROM d)",
            "app.EXTRACT(YEAR FROM d)",
            "INTERVAL fx DAY",
            "INTERVAL :1 DAY",
            "INTERVAL '1' \"DAY\"",
            "TRIM(YEAR FROM d)",
        ] {
            assert_eq!(marked(sql), Vec::<String>::new(), "{sql}");
        }
    }

    #[test]
    fn dml_reports_a_name_whose_uppercase_differs_between_databases() {
        for (name, looked_up) in [
            ("größe", "GRÖßE"),
            ("žluť", "ŽLUŤ"),
            ("имя", "ИМЯ"),
            ("τιμή", "ΤΙΜΉ"),
            ("名前", "名前"),
            ("GRÖSSE", "GRÖSSE"),
            ("\"ƛx\"", "ƛx"),
        ] {
            let sql = format!("DELETE FROM ta WHERE 1 = {name}");
            let names = dml_unproven_names(&sql).unwrap();
            assert_eq!(names.len(), 1, "{sql}: {names:?}");
            assert_eq!(names[0].parts, [looked_up], "{sql}");
            assert_eq!(names[0].form, UnprovenForm::Value, "{sql}");
        }
        // Oracle 18c, 21c and 23ai disagree about ა, none of them folds ƛ, all of
        // them write ᾈ for ᾀ, and not every character set has the uppercase of
        // ÿ, µ and ƒ.
        for name in ["ƛx", "ა", "ᾀ", "ÿ", "µ", "ƒ", "ı", "ta.ÿ"] {
            let sql = format!("DELETE FROM ta WHERE 1 = {name}");
            let names = dml_unproven_names(&sql).unwrap();
            assert_eq!(names.len(), 1, "{sql}: {names:?}");
            assert_eq!(names[0].form, UnprovenForm::Unclear, "{sql}");
        }
        assert!(ascii_fold_is_exact("STRAßE_1") && ascii_fold_is_exact("GRÖßE"));
        assert!(!ascii_fold_is_exact("größe"));
    }

    #[test]
    fn a_routine_called_like_a_sequence_value_is_not_asked_about() {
        // Oracle 18c, 21c and 23ai take these for a sequence, never for a function.
        for value in ["pkg.\"NEXTVAL\"", "app.pkg.CURRVAL", "pkg.\"CURRVAL\""] {
            let sql = format!("INSERT INTO ta VALUES ({value})");
            assert_eq!(unproven_names(&sql), Vec::<String>::new(), "{sql}");
        }
        assert_eq!(
            unproven_names("INSERT INTO ta VALUES (\"NEXTVAL\")"),
            ["NEXTVAL"]
        );
    }

    #[test]
    fn dml_leaves_out_names_that_oracle_does_not_evaluate() {
        for sql in [
            "UPDATE ta SET fx = 1 WHERE id = 1",
            "UPDATE ta fx SET fx.id = 1 WHERE fx.id = 1",
            "UPDATE ta SET (fx, n) = (SELECT id, id FROM tb) WHERE id = 1",
            "UPDATE ta SET id = :fx WHERE id = :\"FX\"",
            "UPDATE ta SET id = 'fx' /* fx */ WHERE id = 1 -- fx",
            "UPDATE fx SET id = 1 WHERE id = 1",
            "UPDATE app.fx SET id = 1 WHERE id = 1",
            "DELETE FROM ta fx WHERE id = 1",
            "INSERT INTO ta (id, fx) VALUES (1, 1)",
            "INSERT INTO ta fx (id) VALUES (1)",
            "INSERT INTO ta (id) SELECT id AS fx FROM tb",
            "INSERT INTO ta (id) SELECT id fx FROM tb",
            "INSERT INTO ta (id) SELECT id FROM tb a JOIN tc b USING (fx)",
            "INSERT INTO ta (id) WITH fx AS (SELECT id FROM tb) SELECT id FROM fx",
            "INSERT INTO ta (id) SELECT SUM(id) OVER fx FROM tb WINDOW fx AS (ORDER BY id)",
            "MERGE INTO ta x USING tb y ON (x.id = y.id) WHEN MATCHED THEN UPDATE SET x.fx = y.id WHEN NOT MATCHED THEN INSERT (id, fx) VALUES (y.id, 1)",
            // `hard_parse_sql_routine_calls` reports these.
            "UPDATE ta SET id = fx() WHERE id = 1",
            "UPDATE ta SET id = app.fx(1) WHERE id = 1",
            "INSERT INTO ta SELECT * FROM TABLE(fx())",
        ] {
            let names = unproven_names(sql);
            assert!(
                !names
                    .iter()
                    .any(|name| name == "FX" || name.ends_with(".FX")),
                "{sql}: {names:?}"
            );
        }
        // The target column is left out, the condition is not.
        assert_eq!(
            unproven_names("UPDATE ta SET fx = 1 WHERE ta.fx = 1"),
            ["TA.FX"]
        );
        // Nothing to look up at all.
        for sql in [
            "UPDATE ta SET a = :1, b = SYSDATE, c = NULL, d = USER",
            "INSERT INTO ta (a, b) VALUES (:1, seq.NEXTVAL)",
            "INSERT INTO ta (a) VALUES (app.seq.CURRVAL)",
            "INSERT INTO ta (a) SELECT * FROM tb t",
            "DELETE FROM ta",
            "SELECT fx FROM ta",
            "CREATE TABLE ta (fx NUMBER)",
        ] {
            assert_eq!(unproven_names(sql), Vec::<String>::new(), "{sql}");
        }
    }

    #[test]
    fn dml_unproven_names_carry_links_and_relation_prefixes() {
        let find = |sql: &str, wanted: &str| {
            dml_unproven_names(sql)
                .unwrap()
                .into_iter()
                .find(|name| name.parts.join(".") == wanted)
                .unwrap_or_else(|| panic!("{sql}: {wanted}"))
        };
        for (sql, name) in [
            ("UPDATE ta SET id = fx@lnk WHERE id = 1", "FX"),
            ("UPDATE ta SET id = app.fx@lnk.example.com", "APP.FX"),
            ("UPDATE ta SET id = pkg.fx@lnk", "PKG.FX"),
        ] {
            assert_eq!(find(sql, name).form, UnprovenForm::Remote, "{sql}");
        }
        let is_remote = |name: UnprovenName| name.form == UnprovenForm::Remote;
        assert!(!is_remote(find("UPDATE ta SET id = \"FX@LNK\"", "FX@LNK")));
        // A remote sequence value and a remote table are no routines.
        for sql in [
            "INSERT INTO ta (id) VALUES (seq.NEXTVAL@lnk)",
            "INSERT INTO ta (id) SELECT * FROM tb@lnk",
        ] {
            assert_eq!(unproven_names(sql), Vec::<String>::new(), "{sql}");
        }

        assert!(find("INSERT INTO ta (id) SELECT tb.id FROM tb", "TB.ID").is_relation_column);
        // An alias or a CTE is only visible in its own query, a package everywhere.
        for sql in [
            "INSERT INTO ta (id) SELECT pkg.fx FROM tb pkg",
            "INSERT INTO ta (id) WITH pkg AS (SELECT 1 AS id FROM tb) SELECT pkg.fx FROM pkg",
        ] {
            assert!(!find(sql, "PKG.FX").is_relation_column, "{sql}");
        }
        assert!(dml_unproven_names("INSERT INTO ta(").is_err());
    }

    #[test]
    fn dml_reports_every_call_that_is_no_function_expression() {
        use UnprovenForm::{Call, Remote, Routine};
        // Each of these ran the function on Oracle 23ai.
        for (sql, name, form) in [
            ("INSERT INTO ta SELECT * FROM fx()", "FX", Routine),
            ("INSERT INTO ta SELECT * FROM app.fx()", "APP.FX", Routine),
            ("INSERT INTO ta SELECT * FROM pkg.fx(1)", "PKG.FX", Routine),
            ("INSERT INTO ta SELECT * FROM \"Fx\"()", "Fx", Routine),
            (
                "INSERT INTO ta SELECT x.* FROM tb CROSS APPLY fx() x",
                "FX",
                Routine,
            ),
            (
                "INSERT INTO ta SELECT x.* FROM tb, LATERAL (SELECT * FROM fx()) x",
                "FX",
                Routine,
            ),
            (
                "DELETE FROM ta WHERE id IN (SELECT * FROM fx())",
                "FX",
                Routine,
            ),
            (
                "MERGE INTO ta x USING (SELECT * FROM fx()) y ON (x.id = y.id) WHEN MATCHED THEN UPDATE SET x.n = 1 WHERE x.n = 2",
                "FX",
                Routine,
            ),
            // The parser gives these words an expression of their own.
            (
                "UPDATE ta SET id = substring('1', '1') WHERE id = 1",
                "SUBSTRING",
                Call,
            ),
            (
                "UPDATE ta SET id = interval(1) WHERE id = 1",
                "INTERVAL",
                Call,
            ),
            ("INSERT INTO ta SELECT TOP(1) id FROM tb", "TOP", Call),
            // The method runs, whatever function has the same name.
            (
                "UPDATE ta SET id = (SELECT VALUE(t).fx() FROM tb t) WHERE id = 1",
                "FX",
                Routine,
            ),
            (
                "UPDATE ta SET id = (SELECT (t.o).fx() FROM tb t) WHERE id = 1",
                "FX",
                Routine,
            ),
            // Refused as well, although it was not tried there.
            ("INSERT INTO ta SELECT * FROM fx@lnk()", "FX", Remote),
        ] {
            let names = dml_unproven_names(sql).unwrap();
            assert!(
                names
                    .iter()
                    .any(|found| found.parts.join(".") == name && found.form == form),
                "{sql}: {names:?}"
            );
        }
        // An unproven form does not hide behind a provable call of the same name.
        let both = "INSERT INTO ta SELECT fx(1) FROM fx('a')";
        assert!(!hard_parse_sql_routine_calls(both).unwrap().is_empty());
        assert_eq!(unproven_names(both), ["FX"]);
    }

    /// Whatever the parser makes of a word before a parenthesis: it is a call to
    /// prove, a name to look up, or a word that Oracle never takes for a routine.
    #[test]
    fn every_word_before_a_parenthesis_in_dml_is_accounted_for() {
        let words = sqlparser::keywords::ALL_KEYWORDS
            .iter()
            .chain(ORACLE_SYNTAX_WORDS)
            .chain(NEVER_ROUTINES)
            .filter(|word| **word != "END-EXEC");
        let mut parsed = 0;
        for word in words {
            for sql in [
                format!("UPDATE ta SET id = {word}(1) WHERE n = 1"),
                format!("UPDATE ta SET id = {word}('1', '1') WHERE n = 1"),
                format!("UPDATE ta SET id = {word}() WHERE n = 1"),
                format!("INSERT INTO ta SELECT {word}(1) FROM tb"),
                format!("INSERT INTO ta SELECT * FROM {word}(1)"),
                format!("INSERT INTO ta SELECT * FROM tb, {word}(1) x"),
            ] {
                // A statement that does not parse is refused.
                let Ok(names) = dml_unproven_names(&sql) else {
                    continue;
                };
                parsed += 1;
                let calls = hard_parse_sql_routine_calls(&sql).unwrap();
                assert!(
                    names.iter().any(|name| name.parts == [*word])
                        || calls
                            .iter()
                            .any(|call| call.name.eq_ignore_ascii_case(word))
                        || NEVER_ROUTINES.contains(word)
                        || is_builtin_function(word, false),
                    "{sql}: {names:?} {calls:?}"
                );
            }
        }
        assert!(parsed > 3_000, "only {parsed} statements parsed");
    }

    #[test]
    fn case_with_an_argument_list_is_a_call_and_case_expressions_are_not() {
        for sql in [
            "SELECT case(1) FROM ta",
            "UPDATE ta SET id = case(1) WHERE id = 1",
        ] {
            assert_eq!(hard_parse_sql_routine_calls(sql).unwrap().len(), 1, "{sql}");
        }
        for sql in [
            "SELECT CASE (id) WHEN 1 THEN 2 ELSE 3 END FROM ta",
            "UPDATE ta SET id = CASE WHEN (id = 1) THEN (2) END WHERE id = 1",
            "INSERT INTO ta (id) SELECT CASE (b.id) WHEN 1 THEN 2 END FROM tb b",
        ] {
            assert_eq!(hard_parse_sql_routine_calls(sql), Ok(Vec::new()), "{sql}");
        }
    }

    #[test]
    fn ordinary_dml_only_asks_about_words_that_the_catalog_can_answer() {
        for (sql, words) in [
            (
                "INSERT INTO ta (id, d) SELECT NVL(b.id, 1), TO_DATE('2024', 'YYYY') FROM tb b JOIN (SELECT id FROM tc) c ON (b.id = c.id)",
                vec!["JOIN"],
            ),
            (
                "UPDATE ta t SET t.a = COALESCE(t.b, SUBSTR(t.c, 1, 2)), t.d = CAST(t.e AS VARCHAR2(30)) WHERE t.id IN (1, 2) AND EXISTS (SELECT 1 FROM tb b)",
                vec![],
            ),
            (
                "INSERT INTO ta (id) SELECT ROW_NUMBER() OVER (PARTITION BY b.a ORDER BY b.id) FROM tb b",
                vec!["OVER"],
            ),
            (
                "MERGE INTO ta t USING (SELECT id FROM tb) s ON (t.id = s.id) WHEN MATCHED THEN UPDATE SET t.n = 1 WHERE t.n = 2 WHEN NOT MATCHED THEN INSERT (id) VALUES (s.id)",
                vec!["USING"],
            ),
            (
                "INSERT INTO ta (id) WITH q (a) AS (SELECT id FROM tb) SELECT q.a FROM q",
                vec![],
            ),
            ("DELETE FROM ta WHERE (id = 1) OR (id = 2)", vec![]),
        ] {
            let names = dml_unproven_names(sql).unwrap();
            let called: Vec<_> = names
                .iter()
                .filter(|name| name.form != UnprovenForm::Value)
                .map(|name| (name.parts.join("."), name.form))
                .collect();
            let expected: Vec<_> = words
                .iter()
                .map(|word| ((*word).to_owned(), UnprovenForm::Call))
                .collect();
            assert_eq!(called, expected, "{sql}");
        }
    }

    #[test]
    fn compile_sql_relations_include_targets_subqueries_and_preserve_quotes() {
        for (sql, expected) in [
            ("SELECT id INTO local_id FROM app.t", vec!["t"]),
            (
                "INSERT INTO app.dst (id) SELECT id FROM app.src",
                vec!["dst", "src"],
            ),
            (
                "UPDATE app.dst SET id = (SELECT MAX(id) FROM app.src)",
                vec!["dst", "src"],
            ),
            (
                "DELETE FROM app.dst WHERE id IN (SELECT id FROM app.src)",
                vec!["dst", "src"],
            ),
            (
                "MERGE INTO app.dst d USING app.src s ON (d.id=s.id) WHEN MATCHED THEN UPDATE SET d.id=s.id",
                vec!["dst", "src"],
            ),
        ] {
            let names = compile_static_sql_relations(sql).unwrap();
            let actual = names
                .iter()
                .map(|name| name.parts.last().unwrap().text.to_ascii_lowercase())
                .collect::<Vec<_>>();
            assert_eq!(actual, expected, "{sql}");
        }
        let names = compile_static_sql_relations("SELECT \"id\" FROM \"App\".\"MiXeD\"").unwrap();
        assert_eq!(
            names[0].parts,
            vec![RawNamePart::quoted("App"), RawNamePart::quoted("MiXeD")]
        );
        for sql in [
            "CREATE TABLE t(id NUMBER)",
            "SELECT * FROM a.b.c",
            "SELECT * FROM t@remote",
            "WITH t AS (SELECT 1 FROM dual) SELECT * FROM t",
            "SELECT * FROM TABLE(app.f())",
        ] {
            assert!(
                compile_static_sql_relations(sql).is_err(),
                "unsupported compile SQL must be unknown: {sql}"
            );
        }
    }

    #[test]
    fn query_base_objects_resolves_from_join_and_cte_bodies() {
        use sqlparser::ast::Statement;
        let parse = |sql: &str| -> Vec<ObjectRef> {
            let stmts = Parser::parse_sql(&OracleDialect {}, sql).expect("parse");
            match stmts.into_iter().next().expect("one stmt") {
                Statement::Query(q) => query_base_objects(&q),
                other => panic!("expected query, got {other:?}"),
            }
        };
        let names = |objs: &[ObjectRef]| -> Vec<String> {
            objs.iter().map(|o| o.name.to_ascii_lowercase()).collect()
        };

        // FROM + JOIN base tables both resolve.
        let a = parse("SELECT * FROM employees e JOIN orders o ON e.id = o.id");
        assert_eq!(names(&a), vec!["employees", "orders"]);

        // Schema-qualified name keeps the schema, drops it for the bare table.
        let b = parse("SELECT * FROM hr.employees");
        assert_eq!(b.len(), 1);
        assert_eq!(b[0].schema.as_deref(), Some("hr"));
        assert_eq!(b[0].name.to_ascii_lowercase(), "employees");

        // CTE alias is NOT a base object; the CTE body's base table is.
        let c = parse("WITH x AS (SELECT id FROM orders) SELECT * FROM x");
        assert_eq!(names(&c), vec!["orders"]);

        // Derived subquery base table resolves through the parenthesized factor.
        let d = parse("SELECT * FROM (SELECT id FROM orders) t");
        assert_eq!(names(&d), vec!["orders"]);

        // Set operations on both arms.
        let e = parse("SELECT id FROM a UNION SELECT id FROM b");
        assert_eq!(names(&e), vec!["a", "b"]);

        // Every expression-position subquery contributes its base object. These
        // are deliberately tested through the collector rather than only the
        // classifier: an omission here would otherwise turn an engine oracle's
        // `ProvenSideEffecting` answer into an unasked, fail-open Safe verdict.
        for sql in [
            "SELECT 1 FROM dual WHERE EXISTS (SELECT 1 FROM sensitive_orders)",
            "SELECT 1 FROM dual WHERE 1 IN (SELECT id FROM sensitive_orders)",
            "SELECT (SELECT id FROM sensitive_orders WHERE ROWNUM = 1) FROM dual",
            "SELECT 1 FROM dual WHERE 1 = ANY (SELECT id FROM sensitive_orders)",
            "SELECT 1 FROM dual WHERE 1 = ALL (SELECT id FROM sensitive_orders)",
            "SELECT 1 FROM dual WHERE 1 = (SELECT id FROM sensitive_orders WHERE ROWNUM = 1)",
        ] {
            let mut found = names(&parse(sql));
            found.sort_unstable();
            assert_eq!(
                found,
                vec!["dual", "sensitive_orders"],
                "expression subquery base object must be collected: {sql}"
            );
        }

        // A CTE alias remains an alias even when the reference is inside a
        // predicate subquery, and repeated references remain de-duplicated.
        let mut cte_expression = names(&parse(
            "WITH sensitive AS (SELECT id FROM sensitive_orders) \
             SELECT 1 FROM dual WHERE EXISTS (SELECT 1 FROM sensitive) \
             AND 1 IN (SELECT id FROM sensitive)",
        ));
        cte_expression.sort_unstable();
        assert_eq!(cte_expression, vec!["dual", "sensitive_orders"]);
    }

    #[test]
    fn relation_scope_helpers_keep_distinct_ids_and_minimal_qualifiers() {
        use sqlparser::ast::{SetExpr, Statement, TableFactor};

        let stmts = Parser::parse_sql(&OracleDialect {}, "SELECT employees.name FROM employees")
            .expect("parse single-table query");
        let Statement::Query(query) = &stmts[0] else {
            panic!("expected query");
        };
        let SetExpr::Select(select) = query.body.as_ref() else {
            panic!("expected select body");
        };
        let TableFactor::Table { name, .. } = &select.from[0].relation else {
            panic!("expected table factor");
        };
        let qualifiers = object_name_qualifiers(name);
        assert_eq!(
            qualifiers.len(),
            1,
            "a single-part table name should expose one qualifier, not a duplicate full path"
        );

        let stmts = Parser::parse_sql(&OracleDialect {}, "SELECT * FROM a JOIN b ON a.id = b.id")
            .expect("parse join query");
        let Statement::Query(query) = &stmts[0] else {
            panic!("expected query");
        };
        let SetExpr::Select(select) = query.body.as_ref() else {
            panic!("expected select body");
        };
        let left_id = table_factor_id(&select.from[0].relation);
        let right_id = table_factor_id(&select.from[0].joins[0].relation);
        assert_ne!(
            left_id, right_id,
            "different table factors must retain distinct identities"
        );

        let stmts = Parser::parse_sql(
            &OracleDialect {},
            "SELECT id FROM a UNION ALL SELECT id FROM b",
        )
        .expect("parse set operation");
        let Statement::Query(query) = &stmts[0] else {
            panic!("expected query");
        };
        let SetExpr::SetOperation { left, right, .. } = query.body.as_ref() else {
            panic!("expected set operation");
        };
        let SetExpr::Select(left_select) = left.as_ref() else {
            panic!("expected left select");
        };
        let SetExpr::Select(right_select) = right.as_ref() else {
            panic!("expected right select");
        };
        assert_ne!(
            select_id(left_select),
            select_id(right_select),
            "different SELECT nodes must retain distinct identities"
        );
        let mut ids = HashSet::new();
        collect_body_select_ids(query.body.as_ref(), &mut ids);
        assert_eq!(
            ids.len(),
            2,
            "set-operation query bodies must register both arm SELECT ids"
        );
        assert!(ids.contains(&select_id(left_select)), "{ids:?}");
        assert!(ids.contains(&select_id(right_select)), "{ids:?}");
    }

    #[test]
    fn query_dml_walkers_detect_nested_write_bodies_directly() {
        use sqlparser::ast::Statement;
        let carries_dml = |sql: &str| -> bool {
            let stmts = Parser::parse_sql(&OracleDialect {}, sql).expect(sql);
            match stmts.into_iter().next().expect("one stmt") {
                Statement::Query(q) => query_carries_dml(&q),
                other => panic!("expected query, got {other:?}"),
            }
        };

        for sql in [
            "WITH a AS (SELECT 1 x FROM dual) UPDATE t SET x = 1",
            "WITH a AS (SELECT 1 x FROM dual) DELETE FROM t",
            "WITH a AS (SELECT 1 x FROM dual) INSERT INTO t SELECT * FROM a",
            "WITH a AS (SELECT 1 x FROM dual) MERGE INTO t USING a ON (1=1) \
             WHEN MATCHED THEN UPDATE SET x = 1",
            "SELECT * FROM (UPDATE t SET x=1)",
            "SELECT * FROM (SELECT * FROM (DELETE FROM t))",
            "SELECT 1 FROM dual UNION SELECT * FROM (DELETE FROM t)",
            "SELECT * FROM a JOIN (UPDATE t SET x=1) b ON a.id=b.id",
            "SELECT * FROM (MERGE INTO t USING s ON (t.id = s.id) WHEN MATCHED THEN UPDATE SET t.v=s.v)",
            "SELECT * FROM a JOIN (MERGE INTO t USING s ON (a.id=s.id) \
             WHEN MATCHED THEN UPDATE SET x=1) j ON a.id=j.id",
        ] {
            assert!(
                carries_dml(sql),
                "query_carries_dml must detect nested DML body: {sql:?}"
            );
        }

        assert!(
            !carries_dml(
                "WITH a AS (SELECT 1 x FROM dual) SELECT * FROM a UNION ALL SELECT 2 FROM dual"
            ),
            "genuine read-only CTE/set-op queries must not be marked as DML"
        );
    }

    #[test]
    fn delete_without_where_is_destructive() {
        let d = classify("DELETE FROM orders");
        assert_eq!(d.danger, DangerLevel::Destructive);
        let d2 = classify("DELETE FROM orders WHERE id = 1");
        assert_eq!(d2.danger, DangerLevel::Guarded);
    }

    #[test]
    fn update_without_where_is_destructive() {
        assert_eq!(
            classify("UPDATE orders SET status = 'X'").danger,
            DangerLevel::Destructive
        );
        assert_eq!(
            classify("UPDATE orders SET status = 'X' WHERE id = 1").danger,
            DangerLevel::Guarded
        );
    }

    #[test]
    fn insert_is_guarded() {
        assert_eq!(
            classify("INSERT INTO t (a) VALUES (1)").danger,
            DangerLevel::Guarded
        );
    }

    #[test]
    fn merge_explain_have_floors_and_transaction_control_is_forbidden() {
        let merge = classify(
            "MERGE INTO t USING s ON (t.id = s.id) WHEN MATCHED THEN UPDATE SET t.v = s.v",
        );
        assert_eq!(merge.danger, DangerLevel::Guarded);
        assert_eq!(merge.required_level, Some(OperatingLevel::ReadWrite));

        let explain = classify("EXPLAIN PLAN FOR SELECT * FROM employees");
        assert_eq!(explain.danger, DangerLevel::Guarded);
        assert_eq!(explain.required_level, Some(OperatingLevel::ReadWrite));

        for sql in ["COMMIT", "ROLLBACK", "SAVEPOINT before_patch"] {
            let d = classify(sql);
            assert_eq!(d.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(d.required_level, None, "{sql:?}");
            assert_eq!(
                d.reason_category,
                Some(ReasonCategory::TransactionControl),
                "{sql:?}"
            );
        }
    }

    #[test]
    fn block_wrap_is_monotone_for_where_less_dml() {
        // iec3.2.30 — wrapping a statement in `BEGIN … END` must never LOWER its
        // classification below the same statement bare. A WHERE-less DELETE/UPDATE
        // is Destructive/ReadWrite bare; wrapped it used to collapse to the flat
        // benign-block floor Guarded/ReadWrite (a fail-open under wrapping). The
        // interior-tier fold now re-applies the bare classifier so the block earns
        // AT LEAST the interior's tier.
        for (bare, wrapped) in [
            ("DELETE FROM orders", "BEGIN DELETE FROM orders; END;"),
            (
                "UPDATE orders SET status = 'X'",
                "BEGIN UPDATE orders SET status = 'X'; END;",
            ),
        ] {
            let b = classify(bare);
            let w = classify(wrapped);
            assert_eq!(
                b.danger,
                DangerLevel::Destructive,
                "precondition: bare WHERE-less DML is Destructive: {bare:?}"
            );
            assert!(
                w.danger >= b.danger,
                "block-wrapped DML must never drop below bare: {wrapped:?}: {w:?}"
            );
            assert_eq!(w.danger, DangerLevel::Forbidden, "{wrapped:?}");
        }
        // Engine-free caller PL/SQL now refuses even WHERE-qualified DML: the
        // same expression grammar can contain zero-argument functions without
        // parentheses. Submit the static DML directly instead.
        let qualified = classify("BEGIN UPDATE orders SET status = 'X' WHERE id = 1; END;");
        assert_eq!(
            qualified.danger,
            DangerLevel::Forbidden,
            "wrapped static DML needs semantic PL/SQL analysis"
        );
        // A benign no-op block is unaffected — its body carries no interior tier.
        let noop = classify("BEGIN NULL; END;");
        assert_eq!(noop.danger, DangerLevel::Guarded);
        assert_eq!(noop.required_level, Some(OperatingLevel::ReadWrite));
    }

    #[test]
    fn block_interior_floor_reports_the_max_parsed_statement_tier() {
        let floor = block_interior_floor(
            "BEGIN UPDATE orders SET status = 'X'; INSERT INTO audit_log(msg) VALUES ('x'); END;",
            &UnknownOracle,
            StrictModes::default(),
        )
        .expect("parseable block body statements should contribute a floor");
        assert_eq!(floor, (DangerLevel::Destructive, OperatingLevel::ReadWrite));

        assert_eq!(
            block_interior_floor(
                "BEGIN IF flag = 1 THEN UPDATE orders SET status = 'X'; END IF; END;",
                &UnknownOracle,
                StrictModes::default(),
            ),
            None,
            "control-flow segments are intentionally not flattened into bare SQL"
        );
    }

    #[test]
    fn conditional_ddl_matches_unconditional_effect_and_keeps_original_certificate() {
        for (head, target_and_body) in [
            ("CREATE TABLE", "APP.T (N NUMBER)"),
            ("DROP TABLE", "\"MiX\".\"a.b\" PURGE"),
            ("ALTER TABLE", "APP.T ADD (N NUMBER)"),
            ("CREATE UNIQUE INDEX", "APP.I ON APP.T (N)"),
            ("DROP MATERIALIZED VIEW", "APP.MV"),
            ("CREATE VIEW", "APP.V AS SELECT 1 N FROM DUAL"),
            ("CREATE PACKAGE", "APP.P AS PROCEDURE X; END P;"),
            (
                "CREATE PACKAGE BODY",
                "APP.P AS PROCEDURE X IS BEGIN NULL; END; END P;",
            ),
            ("CREATE SEQUENCE", "APP.S START WITH 1"),
            ("DROP SYNONYM", "APP.S"),
            ("ALTER PROCEDURE", "APP.P COMPILE"),
            ("DROP USER", "USR"),
        ] {
            let modifier = if head.starts_with("CREATE") {
                "IF NOT EXISTS"
            } else {
                "IF EXISTS"
            };
            let plain = format!("{head} {target_and_body}");
            let qualified = format!("{head} {modifier} {target_and_body}");
            let expected = classify(&plain);
            assert!(
                expected
                    .required_level
                    .is_some_and(|level| level >= OperatingLevel::Ddl),
                "{plain}: {expected:?}"
            );
            let actual = classify(&qualified);
            assert_eq!(actual, expected, "{qualified}");
            assert_ne!(
                actual.verdict_certificate().stmt_digest,
                expected.verdict_certificate().stmt_digest
            );
        }
    }

    #[test]
    fn conditional_ddl_only_changes_the_named_header() {
        let sql = "/* λ */ CrEaTe TABLE if /* λ */ nOt\nExIsTs \"If\".\"é\"\"x\" (n NUMBER DEFAULT 'IF NOT EXISTS')";
        assert_eq!(
            conditional_ddl_analysis_sql(sql).unwrap(),
            "/* λ */ CrEaTe TABLE \"If\".\"é\"\"x\" (n NUMBER DEFAULT 'IF NOT EXISTS')"
        );
        for sql in [
            "CREATE TABLE IF EXISTS t (n NUMBER)",
            "DROP TABLE IF NOT EXISTS t",
            "TRUNCATE TABLE IF EXISTS t",
            "DROP TABLE IF EXISTS",
            "DROP TABLE IF EXISTS app.t@r",
            "CREATE OR REPLACE VIEW IF NOT EXISTS v AS SELECT 1 FROM dual",
            "DROP EDITION IF EXISTS e",
            "ALTER SESSION IF EXISTS s",
            "ALTER TABLE IF EXISTS t MOVE",
            "ALTER TABLE IF EXISTS t ADD PARTITION p",
            "ALTER MATERIALIZED VIEW IF EXISTS mv COMPILE",
            "BEGIN IF EXISTS THEN NULL; END;",
            "CREATE TABLE t (n NUMBER); DROP TABLE IF EXISTS t",
        ] {
            assert!(conditional_ddl_analysis_sql(sql).is_none(), "{sql}");
            assert_eq!(classify(sql).danger, DangerLevel::Forbidden, "{sql}");
        }
        assert_eq!(
            classify("DROP TABLE IF EXISTS t; SELECT 1 FROM dual").danger,
            DangerLevel::Forbidden
        );
        let sql = "DROP TABLE IF EXISTS APP.T";
        for pattern in ["IF EXISTS", "^DROP TABLE APP[.]T$"] {
            let classifier = Classifier::new(ClassifierConfig::new().with_block_pattern(pattern));
            assert_eq!(
                classifier.classify(sql).reason_category,
                Some(ReasonCategory::BlockListed)
            );
        }
        let classifier = Classifier::new(ClassifierConfig::new().with_allow("DROP TABLE APP.T"));
        assert_eq!(
            classifier.classify(sql).required_level,
            Some(OperatingLevel::Ddl)
        );
    }

    #[test]
    fn ddl_is_destructive_and_needs_ddl_level() {
        let d = classify("DROP TABLE orders");
        assert_eq!(d.danger, DangerLevel::Destructive);
        assert_eq!(d.required_level, Some(OperatingLevel::Ddl));
        assert_eq!(
            classify("TRUNCATE TABLE orders").required_level,
            Some(OperatingLevel::Ddl)
        );
    }

    #[test]
    fn grant_needs_admin() {
        let d = classify("GRANT SELECT ON orders TO scott");
        assert_eq!(d.danger, DangerLevel::Destructive);
        assert_eq!(d.required_level, Some(OperatingLevel::Admin));
    }

    #[test]
    fn parsed_ddl_dcl_never_default_to_read_write() {
        // bead QA100 .84: NO parsed-or-recognized DDL/DCL/Admin statement may be
        // admitted at READ_WRITE. Oracle DDL implicit-commits and cannot be rolled
        // back, so COMMENT ON / ANALYZE / CREATE SEQUENCE / the many CREATE/ALTER/
        // DROP object & account forms must floor at Ddl (object DDL) or Admin
        // (account/role/database/system/audit/policy DCL) — never at ReadWrite via
        // the old catch-all. Each case asserts danger ≥ Guarded and the required
        // level ≥ its floor; a `Forbidden` (None) verdict is STRICTER than any
        // level and also satisfies the floor.
        use OperatingLevel::{Admin, Ddl};
        let cases: &[(&str, OperatingLevel)] = &[
            // The headline regressions — parse-success variants that used to fall
            // through the catch-all to Guarded/ReadWrite.
            ("COMMENT ON TABLE emp IS 'x'", Ddl),
            ("COMMENT ON COLUMN emp.id IS 'note'", Ddl),
            ("ANALYZE TABLE emp COMPUTE STATISTICS", Ddl),
            ("CREATE SEQUENCE s START WITH 1", Ddl),
            // Object DDL — parse-success and parse-fail leading-verb floors alike.
            ("CREATE TABLE t (id NUMBER)", Ddl),
            ("ALTER TABLE emp ADD (x NUMBER)", Ddl),
            ("DROP TABLE emp", Ddl),
            ("CREATE OR REPLACE VIEW v AS SELECT 1 FROM dual", Ddl),
            ("DROP VIEW v", Ddl),
            ("CREATE INDEX i ON emp(id)", Ddl),
            ("ALTER INDEX i REBUILD", Ddl),
            ("DROP INDEX i", Ddl),
            ("ALTER SEQUENCE s INCREMENT BY 2", Ddl),
            ("DROP SEQUENCE s", Ddl),
            ("CREATE SYNONYM syn FOR hr.emp", Ddl),
            ("CREATE OR REPLACE SYNONYM syn FOR hr.emp", Ddl),
            ("DROP SYNONYM syn", Ddl),
            (
                "CREATE TRIGGER trg BEFORE INSERT ON emp BEGIN NULL; END;",
                Ddl,
            ),
            ("CREATE PROCEDURE p AS BEGIN NULL; END;", Ddl),
            ("CREATE PACKAGE pkg AS PROCEDURE q; END;", Ddl),
            ("CREATE TYPE ty AS OBJECT (id NUMBER)", Ddl),
            ("DROP TYPE ty", Ddl),
            ("CREATE TABLESPACE ts DATAFILE 'x.dbf' SIZE 10M", Ddl),
            ("ALTER TABLESPACE ts OFFLINE", Ddl),
            ("DROP TABLESPACE ts", Ddl),
            ("CREATE PROFILE prof LIMIT SESSIONS_PER_USER 1", Admin),
            ("DROP PROFILE prof CASCADE", Admin),
            (
                "CREATE SCHEMA AUTHORIZATION app GRANT SELECT ON app.t TO reader",
                Admin,
            ),
            ("TRUNCATE TABLE emp", Ddl),
            ("CREATE DIRECTORY d AS '/tmp'", Ddl),
            ("CREATE MATERIALIZED VIEW mv AS SELECT 1 FROM dual", Ddl),
            // Account / role / database / system / audit / policy DCL → Admin.
            ("CREATE USER u IDENTIFIED BY p", Admin),
            ("ALTER USER u IDENTIFIED BY p", Admin),
            ("DROP USER u", Admin),
            ("CREATE ROLE r", Admin),
            ("ALTER ROLE r", Admin),
            ("DROP ROLE r", Admin),
            ("GRANT SELECT ON emp TO scott", Admin),
            ("REVOKE SELECT ON emp FROM scott", Admin),
            ("AUDIT SELECT ON emp", Admin),
            ("NOAUDIT SELECT ON emp", Admin),
            ("CREATE POLICY pol ON emp", Admin),
            ("ALTER POLICY pol ON emp", Admin),
            ("DROP POLICY pol ON emp", Admin),
            ("ALTER SYSTEM FLUSH SHARED_POOL", Admin),
            ("ALTER DATABASE OPEN", Admin),
            ("CREATE DATABASE db", Admin),
            ("DROP DATABASE", Admin),
            ("CREATE PLUGGABLE DATABASE apppdb FROM pdb$seed", Admin),
            ("ALTER PLUGGABLE DATABASE apppdb OPEN", Admin),
            ("DROP PLUGGABLE DATABASE apppdb INCLUDING DATAFILES", Admin),
            (
                "CREATE AUDIT POLICY app_audit ACTIONS SELECT ON app.t",
                Admin,
            ),
            ("SET ROLE dba", Admin),
        ];
        for (sql, min_level) in cases {
            let d = classify(sql);
            assert!(
                d.danger >= DangerLevel::Guarded,
                "DDL/DCL under-classified in danger: {sql:?} -> {d:?}"
            );
            assert_ne!(
                d.required_level,
                Some(OperatingLevel::ReadOnly),
                "DDL/DCL must never be admitted at READ_ONLY: {sql:?} -> {d:?}"
            );
            assert_ne!(
                d.required_level,
                Some(OperatingLevel::ReadWrite),
                "DDL/DCL must never be admitted at READ_WRITE: {sql:?} -> {d:?}"
            );
            // Forbidden (None) is stricter than any level and satisfies the floor.
            assert!(
                d.required_level.is_none_or(|l| l >= *min_level),
                "DDL/DCL under-levelled below {min_level:?}: {sql:?} -> {:?}",
                d.required_level
            );
        }
    }

    #[test]
    fn successful_parse_never_lowers_the_leading_verb_floor() {
        // bead QA100 .84 fix #2 (defense in depth): the parser-INDEPENDENT
        // leading-verb floor is an invariant — for any statement whose LEADING
        // tokens name a DDL/DCL/Admin verb, the final required level is ≥ that
        // floor whether or not sqlparser parses it. Parsing is never a downgrade.
        for sql in [
            "CREATE TABLE t (id NUMBER)",
            "CREATE SEQUENCE s START WITH 1",
            "CREATE INDEX i ON emp(id)",
            "ALTER TABLE emp ADD (x NUMBER)",
            "ALTER INDEX i REBUILD",
            "DROP TABLE emp",
            "DROP INDEX i",
            "TRUNCATE TABLE emp",
            "COMMENT ON TABLE emp IS 'x'",
            "ANALYZE TABLE emp COMPUTE STATISTICS",
            "RENAME emp TO emp2",
            "PURGE TABLE emp",
        ] {
            let d = classify(sql);
            assert!(
                d.danger >= DangerLevel::Destructive,
                "leading-DDL danger lowered: {sql:?} -> {d:?}"
            );
            assert!(
                d.required_level.is_none_or(|l| l >= OperatingLevel::Ddl),
                "leading-DDL floor lowered by parse: {sql:?} -> {:?}",
                d.required_level
            );
        }
        for sql in [
            "GRANT SELECT ON emp TO scott",
            "REVOKE SELECT ON emp FROM scott",
            "AUDIT SELECT ON emp",
            "CREATE USER u IDENTIFIED BY p",
            "ALTER USER u IDENTIFIED BY p",
            "ALTER SYSTEM FLUSH SHARED_POOL",
            "CREATE PROFILE prof LIMIT SESSIONS_PER_USER 1",
            "DROP PROFILE prof CASCADE",
            "CREATE SCHEMA AUTHORIZATION app GRANT SELECT ON app.t TO reader",
            "DROP DATABASE",
            "CREATE PLUGGABLE DATABASE apppdb FROM pdb$seed",
            "ALTER PLUGGABLE DATABASE apppdb OPEN",
            "DROP PLUGGABLE DATABASE apppdb INCLUDING DATAFILES",
            "SET ROLE dba",
        ] {
            let d = classify(sql);
            assert!(
                d.danger >= DangerLevel::Destructive,
                "leading-Admin danger lowered: {sql:?} -> {d:?}"
            );
            assert!(
                d.required_level.is_none_or(|l| l >= OperatingLevel::Admin),
                "leading-Admin floor lowered by parse: {sql:?} -> {:?}",
                d.required_level
            );
        }
    }

    #[test]
    fn exhaustive_ddl_match_spares_dml_but_keeps_txn_control_forbidden() {
        // Guard against over-tightening from the .84 exhaustive-match / Forbidden
        // default, with two invariants:
        // (a) Caller transaction control is Forbidden — bead .80 owns this and its
        //     check precedes classify_statement, so the exhaustive DDL match must
        //     never silently downgrade SET TRANSACTION / COMMIT / ROLLBACK /
        //     SAVEPOINT back to ReadWrite.
        for sql in [
            "SET TRANSACTION READ ONLY",
            "SET TRANSACTION READ WRITE",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT sp",
        ] {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Forbidden,
                "caller transaction control must stay Forbidden: {sql:?} -> {d:?}"
            );
        }
        // (b) Ordinary DML is NOT DDL and must keep its Guarded/ReadWrite floor —
        //     the exhaustive DDL match and the fail-closed Forbidden default must
        //     not sweep an INSERT/UPDATE up into DDL/Admin/Forbidden.
        for sql in [
            "INSERT INTO audit_log (msg) VALUES ('x')",
            "UPDATE orders SET status = 'X' WHERE id = 1",
        ] {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Guarded,
                "ordinary DML must stay Guarded (not over-tightened): {sql:?} -> {d:?}"
            );
            assert_eq!(
                d.required_level,
                Some(OperatingLevel::ReadWrite),
                "ordinary DML must stay ReadWrite: {sql:?} -> {d:?}"
            );
        }
    }

    #[test]
    fn create_or_replace_pure_ddl_is_not_under_tiered_below_plain_create() {
        // oracle-y54x.1: Stage A's broad `CREATE OR REPLACE` prefix used to
        // swallow pure-DDL replace forms (VIEW/SYNONYM/TYPE/DIRECTORY) into the
        // non-dangerous PL/SQL-block arm → Guarded/ReadWrite, STRICTLY BELOW the
        // Destructive/Ddl their (less destructive) plain `CREATE …` counterparts
        // earn. An object-clobbering replace must never tier below the plain
        // create. Each replace form must classify Destructive/Ddl and at least as
        // high as its plain counterpart.
        let pairs = [
            (
                "CREATE VIEW v AS SELECT 1 FROM dual", // parses → Stage B
                "CREATE OR REPLACE VIEW v AS SELECT 1 FROM dual",
            ),
            (
                "CREATE SYNONYM s FOR hr.emp", // unparseable → parse-failure floor
                "CREATE OR REPLACE SYNONYM s FOR hr.emp",
            ),
            (
                "CREATE TYPE t AS OBJECT (x NUMBER)",
                "CREATE OR REPLACE TYPE t AS OBJECT (x NUMBER)",
            ),
            (
                "CREATE DIRECTORY d AS '/tmp'",
                "CREATE OR REPLACE DIRECTORY d AS '/tmp'",
            ),
            (
                "CREATE VIEW ev AS SELECT 1 FROM dual",
                "CREATE OR REPLACE EDITIONABLE VIEW ev AS SELECT 1 FROM dual",
            ),
        ];
        for (plain, replace) in pairs {
            assert!(!is_plsql_bearing_create(replace), "{replace:?}");
            let dp = classify(plain);
            let dr = classify(replace);
            assert_eq!(
                dr.danger,
                DangerLevel::Destructive,
                "CREATE OR REPLACE pure-DDL must be Destructive: {replace:?}"
            );
            assert_eq!(
                dr.required_level,
                Some(OperatingLevel::Ddl),
                "CREATE OR REPLACE pure-DDL must require Ddl: {replace:?}"
            );
            assert!(
                dr.required_level >= dp.required_level,
                "the OR REPLACE form must never tier below its plain counterpart: \
                 {replace:?} ({:?}) vs {plain:?} ({:?})",
                dr.required_level,
                dp.required_level,
            );
        }
    }

    #[test]
    fn create_user_and_role_still_admin_not_just_ddl() {
        // The generic leading-`CREATE ` DDL floor must NOT down-shadow the
        // admin-level CREATE forms: the admin scan runs FIRST in the
        // parse-failure arm, so CREATE USER / CREATE ROLE stay Destructive/Admin.
        for sql in ["CREATE USER evil IDENTIFIED BY pw", "CREATE ROLE evil"] {
            let d = classify(sql);
            assert_eq!(d.danger, DangerLevel::Destructive, "{sql:?}");
            assert_eq!(
                d.required_level,
                Some(OperatingLevel::Admin),
                "CREATE USER/ROLE must require Admin, not Ddl: {sql:?}"
            );
        }
    }

    #[test]
    fn plsql_bearing_create_floors_at_ddl_and_still_scans_body() {
        // A stored PL/SQL create replaces an object: clean bodies floor at DDL,
        // while dangerous body markers still fail closed above every level.
        for (kind, sql) in [
            (
                "or-replace procedure",
                "CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END;",
            ),
            ("plain procedure", "CREATE PROCEDURE p IS BEGIN NULL; END;"),
            (
                "or-replace function",
                "CREATE OR REPLACE FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END;",
            ),
            (
                "or-replace trigger",
                "CREATE OR REPLACE TRIGGER trg BEFORE INSERT ON t FOR EACH ROW BEGIN NULL; END;",
            ),
            // Package units use their separate stored-unit balance path, so this
            // table covers forms handled by the generic block analyzer.
        ] {
            let clean = classify(sql);
            assert_eq!(
                clean.danger,
                DangerLevel::Destructive,
                "clean PL/SQL create must be Destructive (DDL replace): {kind}"
            );
            assert_eq!(
                clean.required_level,
                Some(OperatingLevel::Ddl),
                "clean PL/SQL create must FLOOR at Ddl (not ReadWrite): {kind}"
            );
        }

        // The dangerous-body escalation is preserved and lands ABOVE Ddl: a
        // dynamic-SQL-bearing body fails closed to Forbidden regardless of the
        // inter-keyword spacing that the canonical scan collapses.
        let dynamic = classify(
            "CREATE  OR  REPLACE  PROCEDURE p IS BEGIN EXECUTE IMMEDIATE 'DROP TABLE t'; END;",
        );
        assert_eq!(
            dynamic.danger,
            DangerLevel::Forbidden,
            "a dynamic-SQL-bearing proc body must fail closed (above Ddl) regardless of spacing"
        );
        assert_eq!(
            dynamic.required_level, None,
            "a Forbidden body has no admitting level — strictly above the Ddl floor"
        );
    }

    #[test]
    fn edition_qualified_plsql_create_is_comment_tolerant_and_ddl_floored() {
        for qualifier in ["EDITIONABLE", "NONEDITIONABLE"] {
            for object in ["PACKAGE", "FUNCTION", "PROCEDURE", "TRIGGER"] {
                let prefix =
                    format!("CREATE/**/OR -- prefix gap\n REPLACE {qualifier}/**/{object} p");
                assert!(is_plsql_bearing_create(&prefix), "{prefix:?}");
            }
            let sql = format!(
                "CREATE /* identity */ OR\n-- quote guard\nREPLACE {qualifier} PROCEDURE \"App\".\"foo\" IS BEGIN NULL; END;"
            );
            let decision = classify(&sql);
            assert_eq!(decision.danger, DangerLevel::Destructive, "{sql:?}");
            assert_eq!(
                decision.required_level,
                Some(OperatingLevel::Ddl),
                "{sql:?}"
            );
        }
        let dangerous = classify(
            "CREATE OR REPLACE NONEDITIONABLE PROCEDURE p IS BEGIN EXECUTE/**/IMMEDIATE 'DROP TABLE t'; END;",
        );
        assert_eq!(dangerous.danger, DangerLevel::Forbidden);
        assert_eq!(dangerous.required_level, None);
    }

    #[test]
    fn plsql_create_ddl_floor_is_pure_tightening() {
        // The DDL floor only raises stored creates; anonymous blocks are unchanged.
        let noop = classify("BEGIN NULL; END;");
        assert_eq!(noop.danger, DangerLevel::Guarded);
        assert_eq!(noop.required_level, Some(OperatingLevel::ReadWrite));
        let declare = classify("DECLARE x NUMBER; BEGIN x := 1; END;");
        assert_eq!(declare.danger, DangerLevel::Forbidden);
        let create = classify("CREATE OR REPLACE PROCEDURE p IS BEGIN NULL; END;");
        assert!(
            create.required_level >= Some(OperatingLevel::Ddl),
            "PL/SQL create must be at least Ddl"
        );
        assert!(
            create.required_level > Some(OperatingLevel::ReadWrite),
            "PL/SQL create must tier strictly ABOVE the old ReadWrite floor"
        );
    }

    #[test]
    fn unparseable_admin_dcl_fails_closed_to_admin_not_readwrite() {
        // oracle-clgt.3: sqlparser 0.62 cannot parse most Oracle admin/DCL, and
        // the old parse-failure default under-levelled every one of them to
        // ReadWrite — letting a ReadWrite-elevated session run privilege
        // escalation (GRANT DBA, ALTER USER … IDENTIFIED BY, ALTER SYSTEM, …)
        // with NO Admin step-up. Each of these must classify Destructive/Admin so
        // a session at ReadWrite is forced to step up to Admin (RequireStepUp),
        // not Allowed. Mix of parse-failure-branch statements and statements that
        // DO parse (CREATE/DROP ROLE, DROP USER, SET ROLE) that previously hit the
        // ReadWrite catch-all.
        let admin_dcl = [
            // --- parse-failure branch (leading admin-verb scan) ---
            "GRANT DBA TO scott",
            "REVOKE DBA FROM scott",
            "ALTER USER sys IDENTIFIED BY hacked",
            "ALTER SYSTEM SET sga_target = 0",
            "ALTER DATABASE OPEN",
            "ALTER PROFILE default LIMIT sessions_per_user 10",
            "CREATE USER evil IDENTIFIED BY pw",
            "ALTER ROLE evil",
            "AUDIT SELECT ON orders",
            "NOAUDIT SELECT ON orders",
            // --- parse successfully but previously hit the ReadWrite catch-all ---
            "CREATE ROLE evil",
            "DROP ROLE evil",
            "DROP USER evil",
            "SET ROLE dba",
        ];
        // A session whose ceiling is Admin, currently elevated only to ReadWrite
        // (the exact escalation the bead describes).
        let mut session = SessionLevelState::new(OperatingLevel::Admin, false);
        session
            .set_current_level(OperatingLevel::ReadWrite)
            .expect("step current level to ReadWrite");
        for sql in admin_dcl {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Destructive,
                "admin/DCL must be Destructive, not Guarded: {sql:?}"
            );
            assert_eq!(
                d.required_level,
                Some(OperatingLevel::Admin),
                "admin/DCL must require Admin, not ReadWrite: {sql:?}"
            );
            assert_eq!(
                d.gate(&session),
                LevelDecision::RequireStepUp {
                    target: OperatingLevel::Admin
                },
                "a ReadWrite-elevated session must be forced to step up to Admin, \
                 never Allowed, for: {sql:?}"
            );
        }
    }

    #[test]
    fn unparseable_destructive_ddl_fails_closed_to_ddl_not_readwrite() {
        // oracle-j1ep.3: sqlparser 0.62 cannot parse these irreversible Oracle
        // DDL forms, and the old parse-failure default under-levelled every one
        // of them to Guarded/ReadWrite — letting a ReadWrite-elevated session
        // RENAME a table, PURGE a table/recyclebin/tablespace, FLASHBACK a table
        // back, or (DIS)ASSOCIATE optimizer statistics with NO forced Ddl
        // step-up, bypassing the schema deny_ddl / guarded-destructive policy.
        // Each must classify Destructive/Ddl so a session at ReadWrite is forced
        // to step up to Ddl (RequireStepUp), not Allowed.
        let destructive_ddl = [
            "RENAME orders TO orders_old",
            "PURGE TABLE orders",
            "PURGE RECYCLEBIN",
            "PURGE TABLESPACE ts1",
            "FLASHBACK TABLE orders TO BEFORE DROP",
            "ASSOCIATE STATISTICS WITH COLUMNS orders.id DEFAULT SELECTIVITY 5",
            "DISASSOCIATE STATISTICS FROM COLUMNS orders.id",
        ];
        // A session whose ceiling is Admin, currently elevated only to ReadWrite
        // (the exact escalation the bead describes).
        let mut session = SessionLevelState::new(OperatingLevel::Admin, false);
        session
            .set_current_level(OperatingLevel::ReadWrite)
            .expect("step current level to ReadWrite");
        for sql in destructive_ddl {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Destructive,
                "destructive DDL must be Destructive, not Guarded: {sql:?}"
            );
            assert_eq!(
                d.required_level,
                Some(OperatingLevel::Ddl),
                "destructive DDL must require Ddl, not ReadWrite: {sql:?}"
            );
            assert_eq!(
                d.gate(&session),
                LevelDecision::RequireStepUp {
                    target: OperatingLevel::Ddl
                },
                "a ReadWrite-elevated session must be forced to step up to Ddl, \
                 never Allowed, for: {sql:?}"
            );
        }
    }

    #[test]
    fn flashback_database_escalates_to_admin_not_ddl() {
        // oracle-j1ep.3: FLASHBACK of an entire (pluggable) database is a
        // server-wide point-in-time rewind — an Admin operation, not object DDL.
        // The admin-verb scan runs before the broader leading-`FLASHBACK ` Ddl
        // match, so these resolve to Destructive/Admin while `FLASHBACK TABLE`
        // stays at Ddl (covered above).
        let mut session = SessionLevelState::new(OperatingLevel::Admin, false);
        session
            .set_current_level(OperatingLevel::ReadWrite)
            .expect("step current level to ReadWrite");
        for sql in [
            "FLASHBACK DATABASE TO RESTORE POINT before_upgrade",
            "FLASHBACK PLUGGABLE DATABASE pdb1 TO RESTORE POINT rp1",
        ] {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Destructive,
                "database FLASHBACK must be Destructive: {sql:?}"
            );
            assert_eq!(
                d.required_level,
                Some(OperatingLevel::Admin),
                "database FLASHBACK must require Admin, not Ddl: {sql:?}"
            );
            assert_eq!(
                d.gate(&session),
                LevelDecision::RequireStepUp {
                    target: OperatingLevel::Admin
                },
                "{sql:?} must require Admin step-up from a ReadWrite session"
            );
        }
    }

    #[test]
    fn ddl_verb_scan_is_word_boundaried_and_leading_only() {
        // The contrapositive of the DDL-verb scan: a verb that merely appears as
        // a *prefix of an identifier* (PURGED_AT, RENAMED_FLAG), or NOT at the
        // statement-leading position (a non-leading `purge()` call), must NOT be
        // mis-escalated to Destructive/Ddl. The canonical token scan tokenizes
        // PURGED_AT / RENAMED_FLAG as single word tokens (never the verb), and
        // the patterns only match at offset 0.
        for sql in [
            "SELECT purged_at FROM t",
            "SELECT renamed_flag FROM t",
            "UPDATE t SET purged_at = SYSDATE WHERE id = 1",
            // A non-leading package-member call named `purge` is data, not a verb.
            "SELECT billing.purge() FROM dual",
            // A quoted identifier "PURGE" is data, never the verb.
            r#"SELECT "PURGE" FROM t"#,
        ] {
            let d = classify(sql);
            assert_ne!(
                d.required_level,
                Some(OperatingLevel::Ddl),
                "word-boundary / leading-only: {sql:?} must not require Ddl"
            );
            assert_ne!(
                d.danger,
                DangerLevel::Destructive,
                "word-boundary / leading-only: {sql:?} must not be Destructive"
            );
        }
    }

    #[test]
    fn admin_verb_scan_is_word_boundaried_and_leading_only() {
        // The contrapositive of the admin-verb scan: a verb that merely appears as
        // a *prefix of an identifier* (DELETED_FLAG, GRANTED_FLAG), or NOT at the
        // statement-leading position, must NOT be mis-escalated to Admin. The
        // canonical token scan tokenizes DELETED_FLAG / GRANTED_FLAG as single
        // word tokens (never the verb), and the patterns only match at offset 0.
        // None of these is admin/DCL; none may classify Admin.
        for sql in [
            "SELECT deleted_flag FROM t",
            "SELECT granted_flag, revoked_at FROM audit_log",
            "UPDATE t SET granted_flag = 1 WHERE id = 1",
            "SELECT * FROM grants_audit WHERE auditor = 'x'",
            // A quoted identifier "GRANT" is data, never the verb.
            r#"SELECT "GRANT" FROM t"#,
        ] {
            let d = classify(sql);
            assert_ne!(
                d.required_level,
                Some(OperatingLevel::Admin),
                "word-boundary / leading-only: {sql:?} must not require Admin"
            );
            assert_ne!(
                d.danger,
                DangerLevel::Destructive,
                "word-boundary / leading-only: {sql:?} must not be Destructive"
            );
        }
    }

    #[test]
    fn set_role_and_create_role_require_admin_step_up() {
        // oracle-clgt.13: SET ROLE and CREATE/ALTER/DROP ROLE touch the privilege
        // model and require Admin. A session at ReadWrite must NOT be allowed to
        // enable a write-bearing role post-connect via SET ROLE; it must be forced
        // to step up to Admin. (The hard guarantee on a correctly-provisioned
        // deployment still rests on layer A, but layer C now refuses to Allow it.)
        let mut session = SessionLevelState::new(OperatingLevel::Admin, false);
        session
            .set_current_level(OperatingLevel::ReadWrite)
            .expect("step current level to ReadWrite");
        for sql in ["SET ROLE dba", "SET ROLE ALL", "CREATE ROLE evil"] {
            let d = classify(sql);
            assert_eq!(d.required_level, Some(OperatingLevel::Admin), "{sql:?}");
            assert_eq!(
                d.gate(&session),
                LevelDecision::RequireStepUp {
                    target: OperatingLevel::Admin
                },
                "{sql:?} must require Admin step-up from a ReadWrite session"
            );
        }
    }

    #[test]
    fn allowlisted_alter_session_is_guarded_non_transactional_readwrite() {
        let read_only = SessionLevelState::new(OperatingLevel::ReadWrite, false);
        let mut read_write = SessionLevelState::new(OperatingLevel::ReadWrite, false);
        read_write
            .set_current_level(OperatingLevel::ReadWrite)
            .expect("step to ReadWrite");
        for sql in [
            "ALTER SESSION SET CURRENT_SCHEMA = hr",
            "ALTER SESSION SET EDITION = app_release_v2",
            "ALTER SESSION SET PLSQL_WARNINGS = 'ENABLE:ALL'",
            "ALTER SESSION SET PLSCOPE_SETTINGS = 'IDENTIFIERS:ALL, STATEMENTS:ALL'",
            "/* oraclemcp audit */ ALTER/**/SESSION SET NLS_DATE_FORMAT/**/=/**/'YYYY'",
        ] {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Guarded,
                "reviewed ALTER SESSION setting must stay Guarded: {sql:?}"
            );
            assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite), "{sql:?}");
            assert!(
                d.non_transactional_effect,
                "session state survives transaction rollback: {sql:?}"
            );
            assert_eq!(
                d.gate(&read_only),
                LevelDecision::RequireStepUp {
                    target: OperatingLevel::ReadWrite
                },
                "a READ_ONLY session must step up for: {sql:?}"
            );
            assert_eq!(
                d.gate(&read_write),
                LevelDecision::Allow,
                "a reviewed setting is allowed at READ_WRITE after confirmation: {sql:?}"
            );
        }
    }

    #[test]
    fn non_allowlisted_alter_session_is_forbidden_before_operator_allowlist() {
        let denied = [
            "ALTER SESSION SET SQL_TRACE = TRUE",
            "ALTER SESSION SET CONTAINER = CDB$ROOT",
            "ALTER SESSION SET EVENTS = '10046 trace name context forever, level 12'",
            "ALTER SESSION SET \"_PRIVATE_PARAMETER\" = TRUE",
            "ALTER SESSION DISABLE GUARD",
            "ALTER SESSION ENABLE COMMIT IN PROCEDURE",
            "ALTER/**/SESSION SET CURRENT_SCHEMA=HR/**/SQL_TRACE=TRUE",
            "ALTER SESSION SET EDITION = app_release_v2 SQL_TRACE = TRUE",
            "/* oraclemcp audit */ ALTER SESSION SET CONTAINER = CDB$ROOT",
        ];

        for sql in denied {
            let d = classify(sql);
            assert_eq!(d.danger, DangerLevel::Forbidden, "{sql:?} -> {d:?}");
            assert_eq!(d.required_level, None, "{sql:?}");
            assert_eq!(d.offending_construct.as_deref(), Some("ALTER SESSION"));
            for ceiling in [
                OperatingLevel::ReadOnly,
                OperatingLevel::ReadWrite,
                OperatingLevel::Ddl,
                OperatingLevel::Admin,
            ] {
                let session = SessionLevelState::new(ceiling, false);
                assert_eq!(
                    d.gate(&session),
                    LevelDecision::Blocked {
                        reason: BlockReason::Forbidden
                    },
                    "no operating level may authorize {sql:?}"
                );
            }

            let blessed = Classifier::new(ClassifierConfig::new().with_allow(sql)).classify(sql);
            assert_eq!(
                blessed.danger,
                DangerLevel::Forbidden,
                "an exact operator allow-list entry must not bypass session policy: {sql:?}"
            );
        }
    }

    #[test]
    fn edition_lifecycle_is_exact_ddl_and_cannot_be_allow_listed_downward() {
        for sql in [
            "CREATE EDITION app_release_v2 AS CHILD OF app_release_v1",
            "DROP EDITION app_release_v1 CASCADE",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Destructive, "{sql:?}");
            assert_eq!(
                decision.required_level,
                Some(OperatingLevel::Ddl),
                "{sql:?}"
            );

            let allow_listed =
                Classifier::new(ClassifierConfig::new().with_allow(sql)).classify(sql);
            assert_eq!(
                allow_listed.danger,
                DangerLevel::Destructive,
                "an exact operator allow-list must not turn edition DDL into a read: {sql:?}"
            );
            assert_eq!(
                allow_listed.required_level,
                Some(OperatingLevel::Ddl),
                "{sql:?}"
            );
        }

        for sql in [
            "CREATE EDITION app_release_v2",
            "CREATE EDITION app_release_v2 AS CHILD OF app_release_v1 EXTRA",
            "DROP EDITION app_release_v1 PURGE",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(decision.required_level, None, "{sql:?}");
            assert_eq!(
                decision.offending_construct.as_deref(),
                Some("EDITION lifecycle")
            );
        }
    }

    #[test]
    fn alter_session_text_in_data_is_not_a_session_statement() {
        for sql in [
            "SELECT 'ALTER SESSION SET SQL_TRACE=TRUE' AS text FROM dual",
            "SELECT 1 AS alter_session FROM dual",
            "ALTER TABLE session_log MOVE",
        ] {
            assert_ne!(
                classify(sql).offending_construct.as_deref(),
                Some("ALTER SESSION")
            );
        }
    }

    #[test]
    fn explain_plan_is_guarded_never_safe() {
        let d = classify("EXPLAIN PLAN FOR SELECT * FROM employees");
        assert_eq!(d.danger, DangerLevel::Guarded);
    }

    #[test]
    fn parsed_statement_classifier_arms_keep_their_internal_floors() {
        for sql in [
            "EXPLAIN PLAN FOR SELECT * FROM employees",
            "COMMIT",
            "ROLLBACK",
            "SAVEPOINT before_change",
            "CALL app_admin.run_ddl(:target)",
            "SET TRANSACTION READ ONLY",
        ] {
            let class = classify_one_statement(sql);
            assert_eq!(class.danger, DangerLevel::Guarded, "{sql:?} -> {class:?}");
            assert_eq!(
                class.required,
                Some(OperatingLevel::ReadWrite),
                "{sql:?} -> {class:?}"
            );
        }

        for sql in ["DROP ROLE app_role", "SET ROLE app_admin"] {
            let class = classify_one_statement(sql);
            assert_eq!(
                class.danger,
                DangerLevel::Destructive,
                "{sql:?} -> {class:?}"
            );
            assert_eq!(
                class.required,
                Some(OperatingLevel::Admin),
                "{sql:?} -> {class:?}"
            );
        }
    }

    #[test]
    fn plsql_block_is_at_least_guarded() {
        let d = classify("BEGIN UPDATE t SET x = 1 WHERE id = 2; END;");
        assert!(d.danger >= DangerLevel::Guarded);
    }

    #[test]
    fn plsql_with_execute_immediate_is_forbidden() {
        let d = classify("BEGIN EXECUTE IMMEDIATE 'DELETE FROM orders'; END;");
        assert_eq!(d.danger, DangerLevel::Forbidden);
        assert_eq!(d.required_level, None);
    }

    #[test]
    fn plsql_with_dbms_vector_provider_call_is_forbidden() {
        // DBMS_VECTOR.UTL_TO_EMBEDDING can call an external provider; keep the
        // package marker fail-closed even though bare VECTOR_DISTANCE is pure SQL
        // math and safe above.
        let d = classify("BEGIN :v := DBMS_VECTOR.UTL_TO_EMBEDDING(:txt); END;");
        assert_eq!(d.danger, DangerLevel::Forbidden);
        assert_eq!(d.required_level, None);
        assert_eq!(d.reason_category, Some(ReasonCategory::DynamicSql));
    }

    #[test]
    fn caller_transaction_control_is_always_forbidden() {
        for (sql, construct) in [
            ("COMMIT", "COMMIT"),
            ("COMMIT WORK WRITE NOWAIT", "COMMIT"),
            ("ROLLBACK", "ROLLBACK"),
            ("ROLLBACK TO SAVEPOINT before_change", "ROLLBACK"),
            ("SAVEPOINT before_change", "SAVEPOINT"),
            ("SET TRANSACTION READ WRITE", "SET TRANSACTION"),
            (
                "BEGIN UPDATE t SET x = 1 WHERE id = 7; COMMIT; END;",
                "COMMIT",
            ),
            (
                "BEGIN IF flag = 1 THEN COMMIT WRITE BATCH NOWAIT; END IF; END;",
                "COMMIT",
            ),
            (
                "BEGIN LOOP ROLLBACK TO SAVEPOINT before_change; EXIT; END LOOP; END;",
                "ROLLBACK",
            ),
            (
                "BEGIN SAVEPOINT before_change; EXCEPTION WHEN OTHERS THEN ROLLBACK; END;",
                "SAVEPOINT",
            ),
            (
                "BEGIN SET /* operator comment */ TRANSACTION READ ONLY; END;",
                "SET TRANSACTION",
            ),
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(decision.required_level, None, "{sql:?}");
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::TransactionControl),
                "{sql:?}"
            );
            assert_eq!(
                decision.offending_construct.as_deref(),
                Some(construct),
                "{sql:?}"
            );
        }
    }

    #[test]
    fn transaction_control_cannot_be_operator_allow_listed() {
        let sql = "BEGIN UPDATE t SET x = 1 WHERE id = 7; COMMIT; END;";
        let decision = Classifier::new(ClassifierConfig::new().with_allow(sql)).classify(sql);
        assert_eq!(decision.danger, DangerLevel::Forbidden);
        assert_eq!(
            decision.reason_category,
            Some(ReasonCategory::TransactionControl)
        );
    }

    #[test]
    fn transaction_words_in_data_and_identifiers_do_not_false_trigger() {
        for sql in [
            "SELECT 'COMMIT ROLLBACK SAVEPOINT SET TRANSACTION' AS message FROM dual",
            r#"SELECT "COMMIT", commitment, rollback_count, savepoint_name FROM ledger"#,
            "BEGIN note := 'COMMIT'; -- ROLLBACK TO x\n NULL; END;",
            "BEGIN commitment := rollback_count + savepoint_count; END;",
        ] {
            let decision = classify(sql);
            assert_ne!(
                decision.reason_category,
                Some(ReasonCategory::TransactionControl),
                "data-only keyword mention was treated as executable control: {sql:?}"
            );
        }
    }

    #[test]
    fn opaque_plsql_routine_calls_are_forbidden() {
        for sql in [
            "BEGIN DBMS_UTILITY.EXEC_DDL_STATEMENT('DROP TABLE target'); END;",
            "BEGIN dbms_utility /* gap */ . execute_ddl_statement('DROP ' || 'TABLE target'); END;",
            "BEGIN util.exec_ddl_statement('DROP TABLE target'); END;",
            "CALL DBMS_UTILITY.EXEC_DDL_STATEMENT('DROP TABLE target')",
            "BEGIN SYS.DBMS_SYSTEM.KSDWRT(2, 'operator message'); END;",
            "BEGIN app_admin.run_ddl(:object_name); END;",
            "BEGIN app_admin.run_ddl; END;",
            "BEGIN app_owner.app_admin.run_ddl; END;",
            "BEGIN app_admin.run_ddl@remote_db; END;",
            "<<audit_step>> BEGIN app_admin.run_ddl; END;",
            "BEGIN <<audit_step>> app_admin.run_ddl; END;",
            "BEGIN dangerous_proc; END;",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(decision.required_level, None, "{sql:?}");
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::UnprovenSideEffect),
                "{sql:?}"
            );
            assert!(decision.objects_affected.is_empty(), "{sql:?}");
        }
    }

    #[test]
    fn stored_program_declarations_are_not_mistaken_for_invocation() {
        for sql in [
            "CREATE OR REPLACE PROCEDURE p(p_value NUMBER) AS BEGIN NULL; END;",
            "CREATE OR REPLACE FUNCTION f(p_value NUMBER) RETURN NUMBER AS BEGIN RETURN p_value; END;",
        ] {
            let decision = classify(sql);
            assert_ne!(
                decision.reason_category,
                Some(ReasonCategory::UnprovenSideEffect),
                "a declaration signature is not an executed routine: {sql:?}"
            );
            assert_eq!(
                decision.required_level,
                Some(OperatingLevel::Ddl),
                "{sql:?}"
            );
        }

        // Package specifications currently take a separate, pre-existing
        // unbalanced-block refusal path (tracked independently). This assertion
        // is intentionally limited to the declaration-vs-invocation contract.
        let package =
            classify("CREATE OR REPLACE PACKAGE p AS PROCEDURE run(p_value NUMBER); END;");
        assert_ne!(
            package.reason_category,
            Some(ReasonCategory::UnprovenSideEffect)
        );
    }

    #[test]
    fn package_specifications_balance_as_single_ddl_units() {
        for sql in [
            "CREATE OR REPLACE PACKAGE p AS PROCEDURE run(p_value NUMBER); END;",
            "CREATE OR REPLACE PACKAGE p AUTHID DEFINER AS PROCEDURE a; FUNCTION b RETURN NUMBER; END p;",
            "create /* header */ or replace package p authid current_user as procedure q; end p;",
            "CREATE OR REPLACE EDITIONABLE PACKAGE app.p AS PROCEDURE q; END p;",
            "CREATE NONEDITIONABLE PACKAGE \"MixedCase\" AS PROCEDURE q; END \"MixedCase\";",
        ] {
            let shape = analyze_batch(sql);
            assert!(
                shape.balanced,
                "package spec must balance: {sql:?} -> {shape:?}"
            );
            assert_eq!(
                shape.statement_count, 1,
                "member semicolons stay inside the package unit: {sql:?} -> {shape:?}"
            );

            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Destructive, "{sql:?}");
            assert_eq!(
                decision.required_level,
                Some(OperatingLevel::Ddl),
                "package replacement must retain the DDL floor: {sql:?}"
            );
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::PlSqlBlock),
                "{sql:?}"
            );
        }

        let mut read_write = SessionLevelState::new(OperatingLevel::Ddl, false);
        read_write
            .set_current_level(OperatingLevel::ReadWrite)
            .expect("raise session to READ_WRITE");
        let decision = classify("CREATE OR REPLACE PACKAGE p AS PROCEDURE q; END;");
        assert_eq!(
            decision.gate(&read_write),
            LevelDecision::RequireStepUp {
                target: OperatingLevel::Ddl
            },
            "balancing a package spec must not lower its required authority"
        );
    }

    #[test]
    fn package_specification_balance_exception_stays_fail_closed() {
        for sql in [
            "CREATE OR REPLACE PACKAGE p AS PROCEDURE q;",
            "CREATE OR REPLACE PACKAGE p AS PROCEDURE q; END; END;",
            "CREATE OR REPLACE PACKAGE p AS PROCEDURE q; END; DROP TABLE t",
            "CREATE OR REPLACE PACKAGE p AS PROCEDURE q; END; / GRANT DBA TO app",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(decision.required_level, None, "{sql:?}");
        }

        for sql in [
            "CREATE OR REPLACE PACKAGE p AS PRAGMA AUTONOMOUS_TRANSACTION; END;",
            "CREATE OR REPLACE PACKAGE p AS EXECUTE IMMEDIATE 'DROP TABLE t'; END;",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::DynamicSql),
                "the existing dynamic-marker refusal must run before package balancing: {sql:?}"
            );
        }
    }

    #[test]
    fn package_specification_fix_does_not_change_other_block_shapes() {
        let body = classify("CREATE OR REPLACE PACKAGE BODY p AS BEGIN NULL; END;");
        assert_eq!(body.danger, DangerLevel::Destructive);
        assert_eq!(body.required_level, Some(OperatingLevel::Ddl));

        let anonymous = classify("BEGIN NULL; END;");
        assert_eq!(anonymous.danger, DangerLevel::Guarded);
        assert_eq!(anonymous.required_level, Some(OperatingLevel::ReadWrite));

        let object_type =
            classify("CREATE OR REPLACE TYPE t AS OBJECT (x NUMBER, MEMBER PROCEDURE run);");
        assert_eq!(object_type.danger, DangerLevel::Destructive);
        assert_eq!(object_type.required_level, Some(OperatingLevel::Ddl));
    }

    #[test]
    fn package_body_final_end_matching_tracks_nested_and_quoted_keywords() {
        let control_flow =
            "CREATE OR REPLACE PACKAGE BODY p AS BEGIN IF TRUE THEN NULL; END IF; END p;";
        let tokens = oracle_tokens(control_flow);
        let unit = stored_unit_create(control_flow).expect("package body should be recognized");
        let final_end = stored_unit_final_end(&tokens, &unit).expect("final END should be found");
        let init_begin = nth_unquoted_word(&tokens, "BEGIN", 0);
        assert!(
            begin_matches_final_end(&tokens, init_begin, final_end),
            "package initialization BEGIN must match the unit-final END despite nested END IF"
        );

        let member_then_init = "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN NULL; END q; BEGIN NULL; END p;";
        let tokens = oracle_tokens(member_then_init);
        let unit = stored_unit_create(member_then_init).expect("package body should be recognized");
        let final_end = stored_unit_final_end(&tokens, &unit).expect("final END should be found");
        let member_begin = nth_unquoted_word(&tokens, "BEGIN", 0);
        let init_begin = nth_unquoted_word(&tokens, "BEGIN", 1);
        assert!(
            !begin_matches_final_end(&tokens, member_begin, final_end),
            "a member subprogram BEGIN must not be mistaken for package initialization"
        );
        assert!(
            begin_matches_final_end(&tokens, init_begin, final_end),
            "the later package initialization BEGIN owns the final END"
        );

        let quoted_keyword = oracle_tokens(r#"BEGIN "IF" END"#);
        let begin = nth_unquoted_word(&quoted_keyword, "BEGIN", 0);
        let end = nth_unquoted_word(&quoted_keyword, "END", 0);
        assert!(
            begin_matches_final_end(&quoted_keyword, begin, end),
            "quoted identifiers that spell control-flow keywords are not structural"
        );
    }

    #[test]
    fn stored_package_and_type_bodies_are_single_ddl_units() {
        for sql in [
            // Initialization sections: the terminal END closes both the
            // executable section and the package unit, with or without a name.
            "CREATE OR REPLACE PACKAGE BODY p AS BEGIN NULL; END;",
            "CREATE OR REPLACE PACKAGE BODY p AS BEGIN NULL; END p;",
            // Member bodies may use named or unnamed END independently of the
            // final unit END.
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN NULL; END q; END p;",
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN NULL; END; END p;",
            // Declarations/member bodies followed by package initialization.
            "CREATE OR REPLACE PACKAGE BODY p AS g NUMBER := 0; PROCEDURE q IS BEGIN g := 1; END q; BEGIN g := 2; END p;",
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN NULL; END; BEGIN NULL; END;",
            "CREATE OR REPLACE PACKAGE BODY app.p AUTHID DEFINER AS FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END f; END p;",
            "create /* header */ or replace editionable package body \"App\".\"P\" as procedure \"Q\" is begin null; end \"Q\"; end \"P\";",
            "CREATE NONEDITIONABLE TYPE BODY app.t AS MEMBER PROCEDURE q IS BEGIN NULL; END q; END t;",
            "CREATE OR REPLACE TYPE BODY t AS MEMBER PROCEDURE q IS BEGIN NULL; END; END t;",
            "CREATE OR REPLACE TYPE BODY \"App\".\"T\" AS MEMBER FUNCTION f RETURN NUMBER IS BEGIN RETURN 1; END f; END \"T\";",
        ] {
            let shape = analyze_batch(sql);
            assert!(
                shape.balanced,
                "stored body must balance: {sql:?} -> {shape:?}"
            );
            assert_eq!(
                shape.statement_count, 1,
                "member semicolons stay inside the stored unit: {sql:?} -> {shape:?}"
            );
            assert!(
                !shape.saw_top_level_after_block_close,
                "named member/unit terminators are not trailing SQL: {sql:?} -> {shape:?}"
            );

            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Destructive, "{sql:?}");
            assert_eq!(
                decision.required_level,
                Some(OperatingLevel::Ddl),
                "stored-code replacement must retain the DDL floor: {sql:?}"
            );
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::PlSqlBlock),
                "{sql:?}"
            );
        }
    }

    #[test]
    fn stored_body_shape_exception_stays_fail_closed() {
        for sql in [
            // Missing and extra outer closes.
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN NULL; END q;",
            "CREATE OR REPLACE TYPE BODY t AS MEMBER PROCEDURE q IS BEGIN NULL; END q; END t; END;",
            // The optional named terminator must match the created unit.
            "CREATE OR REPLACE PACKAGE BODY p AS BEGIN NULL; END other;",
            // Nothing may follow the final unit terminator except SQL*Plus `/`.
            "CREATE OR REPLACE PACKAGE BODY p AS BEGIN NULL; END p; DROP TABLE t",
            "CREATE OR REPLACE TYPE BODY t AS MEMBER PROCEDURE q IS BEGIN NULL; END q; END t; GRANT DBA TO app",
            "CREATE OR REPLACE PACKAGE BODY p AS BEGIN NULL; END p; / DROP TABLE t",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(decision.required_level, None, "{sql:?}");
        }

        for sql in [
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN EXECUTE/**/IMMEDIATE 'DROP TABLE t'; END q; END p;",
            "CREATE OR REPLACE TYPE BODY t AS MEMBER PROCEDURE q IS BEGIN UTL_FILE.PUT_LINE(f, 'x'); END q; END t;",
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN UTL_HTTP.REQUEST('https://example.invalid'); END q; END p;",
            "CREATE OR REPLACE TYPE BODY t AS MEMBER PROCEDURE q IS BEGIN DBMS_SCHEDULER.RUN_JOB('j'); END q; END t;",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(decision.required_level, None, "{sql:?}");
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::DynamicSql),
                "side-effect marker scan must precede stored-unit balancing: {sql:?}"
            );
        }

        // The implicit outer scope belongs only to recognized CREATE package/type
        // units. Anonymous-block behavior must not inherit the stored-unit name
        // exception or the DDL floor.
        let anonymous = classify("BEGIN NULL; END;");
        assert_eq!(anonymous.danger, DangerLevel::Guarded);
        assert_eq!(anonymous.required_level, Some(OperatingLevel::ReadWrite));

        for sql in [
            "BEGIN NULL; END block_name;",
            "BEGIN NULL; END; DROP TABLE t",
            "BEGIN EXECUTE IMMEDIATE 'DROP TABLE t'; END;",
        ] {
            assert_eq!(classify(sql).danger, DangerLevel::Forbidden, "{sql:?}");
        }
    }

    #[test]
    fn stored_body_final_end_name_shadowing_stays_fail_closed() {
        let sql = "CREATE OR REPLACE PACKAGE BODY pkg AS END pkg; pkg";
        assert_eq!(classify(sql).danger, DangerLevel::Forbidden, "{sql}");
    }

    #[test]
    fn nested_package_body_begin_is_fail_closed() {
        let sql = "CREATE PACKAGE BODY pkg AS PROCEDURE a IS PROCEDURE b IS BEGIN BEGIN END; END b; END pkg;";
        // A nested BEGIN in an inner member body must not be balanced by the
        // package final END, so this remains a fail-closed construct.
        let shape = analyze_batch(sql);
        assert!(
            !shape.balanced,
            "nested member-begin shape must stay fail-closed: {shape:?}"
        );
        assert_eq!(classify(sql).danger, DangerLevel::Forbidden, "{sql}");
    }

    #[test]
    fn analyze_batch_distinguishes_package_body_header_states() {
        let initialization = analyze_batch(
            "CREATE OR REPLACE PACKAGE BODY p AS BEGIN IF TRUE THEN NULL; END IF; END p;",
        );
        assert!(initialization.balanced, "{initialization:?}");
        assert_eq!(initialization.statement_count, 1, "{initialization:?}");
        assert!(
            !initialization.saw_top_level_after_block_close,
            "{initialization:?}"
        );

        let member_body = analyze_batch(
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q IS BEGIN NULL; END q; BEGIN NULL; END p;",
        );
        assert!(member_body.balanced, "{member_body:?}");
        assert_eq!(member_body.statement_count, 1, "{member_body:?}");
        assert!(
            !member_body.saw_top_level_after_block_close,
            "{member_body:?}"
        );

        let declaration_and_callspec = analyze_batch(
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE declared_only; PROCEDURE j AS LANGUAGE JAVA NAME 'X.y()'; END p;",
        );
        assert!(
            declaration_and_callspec.balanced,
            "{declaration_and_callspec:?}"
        );
        assert_eq!(
            declaration_and_callspec.statement_count, 1,
            "{declaration_and_callspec:?}"
        );

        for sql in [
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q AS AS LANGUAGE JAVA NAME 'X.y()'; END p;",
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q AS JAVA NAME 'X.y()'; END p;",
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q AS LANGUAGE LANGUAGE JAVA NAME 'X.y()'; END p;",
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q AS LANGUAGE EXTERNAL NAME 'X.y()'; END p;",
        ] {
            let shape = analyze_batch(sql);
            assert!(
                !shape.balanced,
                "malformed call-spec header sequence must remain fail-closed: {sql:?} -> {shape:?}"
            );
        }

        let mismatched_unit_name =
            analyze_batch("CREATE OR REPLACE PACKAGE BODY p AS BEGIN NULL; END other;");
        assert!(
            !mismatched_unit_name.balanced,
            "the optional final END name must match the created unit: {mismatched_unit_name:?}"
        );
        assert!(
            mismatched_unit_name.saw_buried_semicolon,
            "the mismatched final name leaves the unit scope unclosed: {mismatched_unit_name:?}"
        );

        for sql in [
            "CREATE OR REPLACE PACKAGE p AS END other;",
            "CREATE OR REPLACE PACKAGE p AS END p /;",
            "CREATE OR REPLACE PACKAGE p AS END p 1;",
        ] {
            let shape = analyze_batch(sql);
            assert!(
                shape.saw_top_level_after_block_close,
                "unexpected tokens after a stored-unit END must be surfaced: {sql:?} -> {shape:?}"
            );
        }

        let declare_only = analyze_batch("DECLARE x NUMBER;");
        assert!(
            declare_only.has_plsql_block,
            "DECLARE must mark the batch as PL/SQL even before BEGIN: {declare_only:?}"
        );
    }

    #[test]
    fn stored_body_call_specifications_are_single_ddl_units() {
        for sql in [
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q AS LANGUAGE JAVA NAME 'X.y()'; END p;",
            "CREATE OR REPLACE PACKAGE BODY p AS FUNCTION f RETURN NUMBER AS LANGUAGE C NAME \"c_f\" LIBRARY c_lib; END p;",
            "CREATE OR REPLACE PACKAGE BODY p AS FUNCTION f RETURN NUMBER IS EXTERNAL NAME \"c_f\" LIBRARY c_lib LANGUAGE C WITH CONTEXT; END p;",
            "CREATE OR REPLACE TYPE BODY t AS MEMBER PROCEDURE q AS LANGUAGE JAVA NAME 'X.y(oracle.sql.STRUCT)'; END t;",
            "CREATE OR REPLACE TYPE BODY t AS STATIC FUNCTION f RETURN NUMBER AS LANGUAGE C NAME \"c_f\" LIBRARY c_lib; END t;",
        ] {
            let shape = analyze_batch(sql);
            assert!(
                shape.balanced,
                "stored call specification must balance: {sql:?} -> {shape:?}"
            );
            assert_eq!(shape.statement_count, 1, "{sql:?} -> {shape:?}");
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Destructive, "{sql:?}");
            assert_eq!(
                decision.required_level,
                Some(OperatingLevel::Ddl),
                "{sql:?}"
            );
        }
    }

    #[test]
    fn stored_body_call_spec_shape_stays_fail_closed() {
        for sql in [
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q AS LANGUAGE JAVA NAME 'X.y()';",
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q AS LANGUAGE JAVA NAME 'X.y()'; END p; END;",
            "CREATE OR REPLACE TYPE BODY t AS MEMBER PROCEDURE q AS LANGUAGE JAVA NAME 'X.y(oracle.sql.STRUCT)'; END t; DROP TABLE x",
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q AS LANGUAGE JAVA NAME 'X.y()'; PROCEDURE bad IS BEGIN EXECUTE IMMEDIATE 'DROP TABLE x'; END bad; END p;",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(decision.required_level, None, "{sql:?}");
        }

        // Marker text inside the foreign symbol string is data, not an
        // executable PL/SQL side-effect marker.
        let literal = classify(
            "CREATE OR REPLACE PACKAGE BODY p AS PROCEDURE q AS LANGUAGE JAVA NAME 'X.UTL_FILE_EXECUTE_IMMEDIATE()'; END p;",
        );
        assert_eq!(literal.danger, DangerLevel::Destructive);
        assert_eq!(literal.required_level, Some(OperatingLevel::Ddl));
    }

    #[test]
    fn wrapping_an_opaque_call_never_lowers_its_authority() {
        for sql in [
            "CALL app_admin.run_ddl(:target)",
            "BEGIN app_admin.run_ddl(:target); END;",
            "DECLARE n PLS_INTEGER := 1; BEGIN app_admin.run_ddl(:target); END;",
            "BEGIN IF :enabled = 1 THEN app_admin.run_ddl(:target); END IF; END;",
            "BEGIN LOOP app_admin.run_ddl; EXIT; END LOOP; END;",
            "<<outer_block>> BEGIN <<step>> app_admin.run_ddl; END;",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::UnprovenSideEffect),
                "{sql:?}"
            );
        }
    }

    #[test]
    fn plsql_invocation_keyword_skips_all_leading_labels() {
        assert_eq!(
            plsql_invocation_keyword("<<outer_block>> <<inner_step>> BEGIN NULL; END;"),
            Some("BEGIN")
        );
        assert_eq!(
            plsql_invocation_keyword("<<one>> <<two>> <<three>> BEGIN NULL; END;"),
            Some("BEGIN")
        );
        assert_eq!(
            plsql_invocation_keyword("<<one>> <<two>> <<three>> <<four>> BEGIN NULL; END;"),
            Some("BEGIN")
        );
        assert_eq!(
            plsql_invocation_keyword("<<declare_label>> DECLARE x NUMBER; BEGIN NULL; END;"),
            Some("DECLARE")
        );
        assert_eq!(
            plsql_invocation_keyword("<<call_label>> CALL app_admin.run_ddl(:target)"),
            Some("CALL")
        );
        assert_eq!(
            plsql_invocation_keyword("<<not_plsql>> SELECT 1 FROM dual"),
            None
        );
        assert_eq!(
            plsql_invocation_keyword("<<complete>> <<dangling"),
            None,
            "malformed trailing label syntax must not panic or skip beyond the token stream"
        );
    }

    #[test]
    fn routine_purity_proof_cannot_clear_call_without_exact_name_resolution() {
        struct NarrowProof;
        impl SideEffectOracle for NarrowProof {
            fn routine_purity(&self, routine: &ObjectRef) -> Purity {
                if routine.schema.as_deref() == Some("app_read")
                    && routine.name.eq_ignore_ascii_case("lookup")
                {
                    Purity::ProvenReadOnly
                } else {
                    Purity::Unknown
                }
            }
        }
        let classifier = Classifier::default().with_oracle(Arc::new(NarrowProof));

        let ambiguous = classifier.classify("CALL app_read.lookup(:id)");
        assert_eq!(ambiguous.danger, DangerLevel::Forbidden);
        assert_eq!(
            ambiguous.reason_category,
            Some(ReasonCategory::UnprovenSideEffect)
        );

        let unknown = classifier.classify("CALL app_read.unproven(:id)");
        assert_eq!(unknown.danger, DangerLevel::Forbidden);
        assert_eq!(
            unknown.reason_category,
            Some(ReasonCategory::UnprovenSideEffect)
        );

        let dynamic = classifier
            .classify("BEGIN app_read.lookup(:id); EXECUTE IMMEDIATE 'DROP TABLE target'; END;");
        assert_eq!(dynamic.danger, DangerLevel::Forbidden);
        assert_eq!(dynamic.reason_category, Some(ReasonCategory::DynamicSql));

        let quoted = classifier.classify("CALL \"app_read\".\"lookup\"(:id)");
        assert_eq!(quoted.danger, DangerLevel::Forbidden);
        assert_eq!(
            quoted.reason_category,
            Some(ReasonCategory::UnprovenSideEffect)
        );

        for sql in [
            "CALL app_read.lookup(app_admin.run_ddl)",
            "CALL app_read.lookup(dangerous_func)",
        ] {
            let hidden_argument = classifier.classify(sql);
            assert_eq!(hidden_argument.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(
                hidden_argument.reason_category,
                Some(ReasonCategory::UnprovenSideEffect),
                "callee proof cannot prove argument evaluation: {sql:?}"
            );
        }
    }

    #[test]
    fn semantic_proof_cannot_launder_owner_chains_or_database_links() {
        struct PackageMemberProof;
        impl SideEffectOracle for PackageMemberProof {
            fn routine_purity(&self, routine: &ObjectRef) -> Purity {
                if routine.schema.as_deref() == Some("pkg")
                    && routine.name.eq_ignore_ascii_case("run")
                {
                    Purity::ProvenReadOnly
                } else {
                    Purity::Unknown
                }
            }
        }
        let classifier = Classifier::default().with_oracle(Arc::new(PackageMemberProof));

        for sql in [
            "BEGIN trusted_owner.pkg.run(:id); END;",
            "BEGIN evil_owner.pkg.run(:id); END;",
            "BEGIN trusted_owner.pkg.run; END;",
            "BEGIN evil_owner.pkg.run; END;",
            "BEGIN pkg.run@trusted_link(:id); END;",
            "BEGIN pkg.run@evil_link; END;",
            "BEGIN run@evil_link; END;",
        ] {
            let decision = classifier.classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::UnprovenSideEffect),
                "a two-part proof must not clear a richer identity: {sql:?}"
            );
        }

        let ambiguous_two_part = classifier.classify("CALL pkg.run(:id)");
        assert_eq!(ambiguous_two_part.danger, DangerLevel::Forbidden);
        assert_eq!(
            ambiguous_two_part.reason_category,
            Some(ReasonCategory::UnprovenSideEffect)
        );

        struct AllProof;
        impl SideEffectOracle for AllProof {
            fn routine_purity(&self, _routine: &ObjectRef) -> Purity {
                Purity::ProvenReadOnly
            }
        }
        let all_proven = Classifier::default().with_oracle(Arc::new(AllProof));
        for sql in [
            "BEGIN owner.pkg.run(:id); END;",
            "BEGIN owner.pkg.run; END;",
            "BEGIN pkg.run@evil_link(:id); END;",
            "BEGIN pkg.run@evil_link; END;",
            "BEGIN run@evil_link; END;",
            "CALL pkg.run@evil_link(:id)",
            "<<step>> CALL pkg.run(:id)",
            "CALL pkg.run(:id)",
            "CALL run(:id)",
        ] {
            let decision = all_proven.classify(sql);
            assert_eq!(
                decision.danger,
                DangerLevel::Forbidden,
                "even an all-accepting two-field oracle cannot prove a richer identity: {sql:?}"
            );
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::UnprovenSideEffect),
                "{sql:?}"
            );
        }
    }

    #[test]
    fn pragma_syntax_is_not_misreported_as_a_routine_but_declare_fails_closed() {
        for sql in [
            "DECLARE e EXCEPTION; PRAGMA EXCEPTION_INIT(e, -20001); BEGIN NULL; END;",
            "DECLARE PROCEDURE p IS BEGIN NULL; END; PRAGMA INLINE(p, 'YES'); BEGIN NULL; END;",
            "DECLARE PROCEDURE p; PRAGMA RESTRICT_REFERENCES(p, WNDS); BEGIN NULL; END;",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert!(decision.objects_affected.is_empty(), "{sql:?}");
            assert!(
                !decision.reason.contains("EXCEPTION_INIT")
                    && !decision.reason.contains("RESTRICT_REFERENCES")
                    && !decision.reason.contains("INLINE"),
                "pragma syntax must not be misreported as a routine: {decision:?}"
            );
        }

        let real_call = classify("BEGIN exception_init(:code); END;");
        assert_eq!(
            real_call.reason_category,
            Some(ReasonCategory::UnprovenSideEffect)
        );
    }

    #[test]
    fn dbms_output_exception_requires_exact_sys_identity_and_safe_arguments() {
        let exact = classify("BEGIN SYS.DBMS_OUTPUT.PUT_LINE('hello' || :suffix); END;");
        assert_ne!(exact.danger, DangerLevel::Forbidden);
        assert_eq!(exact.required_level, Some(OperatingLevel::ReadWrite));

        for sql in [
            "BEGIN DBMS_OUTPUT.PUT_LINE('shadowable'); END;",
            "BEGIN APP.DBMS_OUTPUT.PUT_LINE('wrong owner'); END;",
            "BEGIN SYS.DBMS_OUTPUT.PUT_LINE@remote_db('remote'); END;",
            "BEGIN SYS.DBMS_OUTPUT.PUT_LINE(app_admin.message()); END;",
            "BEGIN SYS.DBMS_OUTPUT.PUT_LINE(app_admin.message); END;",
            "BEGIN SYS.DBMS_OUTPUT.PUT_LINE(local_value); END;",
            "CALL SYS.DBMS_OUTPUT.PUT_LINE(app_admin.message)",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::UnprovenSideEffect),
                "{sql:?}"
            );
        }
    }

    #[test]
    fn reviewed_dbms_output_arguments_are_literals_binds_and_balanced_parens_only() {
        for segment in [
            "SYS.DBMS_OUTPUT.PUT_LINE(NULL)",
            "SYS.DBMS_OUTPUT.PUT_LINE(TRUE || ':' || FALSE)",
            "SYS.DBMS_OUTPUT.PUT_LINE(('hello' || :suffix) || 42)",
        ] {
            assert!(
                is_reviewed_dbms_output_statement(segment),
                "safe reviewed DBMS_OUTPUT segment should be admitted: {segment}"
            );
        }

        for expression in [
            "\"NULL\"",
            "('missing-close'",
            "'extra-close')",
            ":",
            ": suffix",
            ")(",
            "local_value",
            "app_admin.message",
            "app_admin.message()",
        ] {
            let tokens = oracle_tokens(expression);
            let refs = token_refs(&tokens);
            assert!(
                !tokens_are_literal_or_bind_expression(&refs),
                "unsafe expression must not be accepted as literal/bind-only: {expression}"
            );
        }

        for segment in [
            "SYS.WRONG_OUTPUT.PUT_LINE('x')",
            "SYS.DBMS_OUTPUT.GET_LINE('x')",
            "SYS.DBMS_OUTPUT.PUT_LINE",
            "SYS.DBMS_OUTPUT.PUT_LINE()",
            "SYS.DBMS_OUTPUT.PUT_LINE('x'",
            "SYS.DBMS_OUTPUT.PUT_LINE('x' || 'y'",
        ] {
            assert!(
                !is_reviewed_dbms_output_statement(segment),
                "near-miss DBMS_OUTPUT shape must fail closed: {segment}"
            );
        }
    }

    #[test]
    fn only_the_narrow_reviewed_engine_free_plsql_subset_is_admitted() {
        for sql in [
            "BEGIN NULL; END;",
            "BEGIN /* before */ NULL /* after */; END;",
            "BEGIN NULL; -- trailing note\n END;",
            "BEGIN -- before statement\n NULL; /* body note */ END;",
            "BEGIN SYS /* owner */ . DBMS_OUTPUT . PUT_LINE('hello' || :suffix); -- note\n END;",
        ] {
            let reviewed = classify(sql);
            assert_ne!(reviewed.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(
                reviewed.required_level,
                Some(OperatingLevel::ReadWrite),
                "{sql:?}"
            );
        }

        for sql in [
            "BEGIN UPDATE t SET x = ROUND(x), note = 'DBMS_UTILITY.EXEC_DDL_STATEMENT()' WHERE id = NVL(:id, 0); END;",
            "BEGIN :out := app_admin.run_ddl; END;",
            "BEGIN :out := dangerous_func; END;",
            "BEGIN IF app_admin.can_run THEN NULL; END IF; END;",
            "BEGIN WHILE app_admin.keep_running LOOP NULL; END LOOP; END;",
            "BEGIN rec.status := rec.previous_status; NULL; END;",
            "BEGIN note := 'DBMS_UTILITY.EXEC_DDL_STATEMENT()'; NULL; END;",
        ] {
            let decision = classify(sql);
            assert_eq!(decision.danger, DangerLevel::Forbidden, "{sql:?}");
            assert_eq!(
                decision.reason_category,
                Some(ReasonCategory::UnprovenSideEffect),
                "procedural expressions are ambiguous without semantic analysis: {sql:?}"
            );
        }
    }

    #[test]
    fn whitespace_or_comment_split_marker_is_still_forbidden() {
        // oracle-rwjl.1: a comment / extra space / tab / newline wedged between
        // the two keywords of a multi-word side-effect marker must NOT split it
        // and downgrade the Forbidden dynamic-SQL / autonomous-transaction block
        // to Guarded. The Stage A scan canonicalizes (comment-strip + whitespace
        // collapse + token-aware) before matching, so every evasion re-catches.
        for sql in [
            // EXECUTE IMMEDIATE separated by a block comment / double space / tab
            // / newline / line comment.
            "BEGIN EXECUTE/**/IMMEDIATE 'DELETE FROM orders'; END;",
            "BEGIN EXECUTE  IMMEDIATE 'DELETE FROM orders'; END;",
            "BEGIN EXECUTE\tIMMEDIATE 'DELETE FROM orders'; END;",
            "BEGIN EXECUTE\nIMMEDIATE 'DELETE FROM orders'; END;",
            "BEGIN EXECUTE --x\nIMMEDIATE 'DELETE FROM orders'; END;",
            // PRAGMA AUTONOMOUS_TRANSACTION likewise.
            "DECLARE PRAGMA/**/AUTONOMOUS_TRANSACTION; BEGIN COMMIT; END;",
            "DECLARE PRAGMA  AUTONOMOUS_TRANSACTION; BEGIN COMMIT; END;",
            "DECLARE PRAGMA\tAUTONOMOUS_TRANSACTION; BEGIN COMMIT; END;",
            "DECLARE PRAGMA\nAUTONOMOUS_TRANSACTION; BEGIN COMMIT; END;",
        ] {
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Forbidden,
                "whitespace/comment-split marker must stay Forbidden: {sql:?}"
            );
            assert_eq!(d.required_level, None, "{sql:?}");
        }
    }

    #[test]
    fn marker_keywords_separated_by_punctuation_do_not_false_trigger() {
        // The contrapositive: two marker keywords separated by a *real* token
        // boundary (not just whitespace) must NOT be read as adjacent. A bare
        // block that merely mentions the words across statement boundaries — or
        // a quoted-identifier `"EXECUTE"` next to IMMEDIATE — is not a dynamic
        // EXECUTE IMMEDIATE and stays at most Guarded (still fail-closed for the
        // plain block, but never wrongly hard-Forbidden by a phantom marker).
        // EXECUTE and IMMEDIATE on opposite sides of a `;` are not adjacent.
        let d = classify("BEGIN x := EXECUTE; y := IMMEDIATE; END;");
        assert_eq!(d.danger, DangerLevel::Forbidden);
        assert_ne!(
            d.reason_category,
            Some(ReasonCategory::DynamicSql),
            "punctuation-separated words must not be misreported as EXECUTE IMMEDIATE"
        );
    }

    #[test]
    fn canonical_marker_scan_ignores_quoted_keyword_identifiers() {
        let scan = canonical_marker_scan(r#"BEGIN "EXECUTE" IMMEDIATE 'x'; END;"#);
        assert!(
            !scan.contains(" EXECUTE IMMEDIATE "),
            "quoted EXECUTE is data, not the EXECUTE IMMEDIATE marker: {scan:?}"
        );
        let dynamic = canonical_marker_scan("BEGIN EXECUTE IMMEDIATE 'x'; END;");
        assert!(dynamic.contains(" EXECUTE IMMEDIATE "), "{dynamic:?}");
    }

    #[test]
    fn literal_embedded_semicolon_is_not_a_boundary() {
        // 'a;b' contains a ; that is NOT a statement boundary; one SELECT.
        let shape = analyze_batch("SELECT 'a;b;c' FROM dual");
        assert!(shape.balanced);
        assert_eq!(shape.statement_count, 1);
    }

    #[test]
    fn q_quote_embedded_end_does_not_desync() {
        // The crafted q'{ … END; … }' that desynced the old literal-blind
        // counter is a single token here → balanced, one statement.
        let shape = analyze_batch("SELECT q'{ BEGIN END; }' FROM dual");
        assert!(
            shape.balanced,
            "q-quoted literal must not affect BEGIN/END depth"
        );
        assert_eq!(shape.statement_count, 1);
    }

    #[test]
    fn named_bind_placeholders_extracts_only_real_named_binds() {
        // Named binds: uppercased, de-duplicated, first-appearance order.
        assert_eq!(
            named_bind_placeholders("SELECT * FROM t WHERE a = :a AND b = :B AND a2 = :a"),
            vec!["A".to_owned(), "B".to_owned()]
        );
        // `::` casts and PL/SQL `:=` assignment are distinct tokens — never binds.
        assert!(named_bind_placeholders("SELECT col::text FROM t").is_empty());
        assert!(named_bind_placeholders("BEGIN x := 1; END;").is_empty());
        // Positional (`:1`) and quoted (`:\"x\"`) binds are not simple named binds.
        assert!(named_bind_placeholders("SELECT :1 FROM dual").is_empty());
        assert!(named_bind_placeholders("SELECT :\"x\" FROM dual").is_empty());
        // Colons inside string / q-quote / national literals, quoted identifiers,
        // and line/block comments never register as binds.
        assert!(
            named_bind_placeholders(
                "SELECT 'a:b', q'{c:d}', n'e:f', \"g:h\" FROM t -- :i\n/* :j */"
            )
            .is_empty()
        );
        // A colon separated from its name by whitespace is not a bind (Oracle
        // requires the name glued to the colon).
        assert!(named_bind_placeholders("SELECT : x FROM dual").is_empty());
        // A tokenizer failure (unterminated literal) is fail-closed: no binds.
        assert!(named_bind_placeholders("SELECT 'unterminated :x").is_empty());
    }

    #[test]
    fn quoted_keyword_identifier_does_not_move_block_depth() {
        // A double-quoted identifier like "BEGIN"/"END" is a column name, NOT a
        // PL/SQL structural keyword, so it must never move the fail-closed desync
        // counter. Before the quote_style fix, the quoted "BEGIN" inflated depth so
        // the stray top-level END netted back to 0 and the batch was wrongly
        // downgraded from Forbidden to Guarded.
        // Baseline: a bare stray top-level END desyncs → Forbidden.
        assert_eq!(
            classify("SELECT 1 FROM dual; END;").danger,
            DangerLevel::Forbidden
        );
        // Regression: the quoted "BEGIN" must NOT balance the stray END.
        let shape = analyze_batch(r#"SELECT "BEGIN" FROM dual; END;"#);
        assert!(
            !shape.balanced,
            "quoted \"BEGIN\" must not balance the stray top-level END"
        );
        assert_eq!(
            classify(r#"SELECT "BEGIN" FROM dual; END;"#).danger,
            DangerLevel::Forbidden,
            "quoted keyword identifiers must not defeat the fail-closed desync law"
        );
    }

    #[test]
    fn keyword_collision_alias_cannot_hide_a_destructive_boundary() {
        // oracle-73t1.1: a bare unquoted word that collides with a PL/SQL
        // structural keyword (LOOP/IF/CASE/BEGIN), used as a column alias in
        // pure SQL, must NOT inflate the block-depth counter and swallow the
        // real top-level `;` boundaries. Before the fix, `loop` pushed depth to
        // 1, the two inner `;` were counted as nested (uncounted), a trailing
        // top-level END netted depth back to 0 (balanced=true, count=1), and the
        // whole batch — hiding a DROP TABLE — collapsed to a single Guarded
        // statement, defeating the fail-closed desync law and the Destructive
        // step-up gate.
        for alias in ["loop", "if", "case", "begin"] {
            let sql = format!("SELECT 1 AS {alias} FROM dual; DROP TABLE orders; END;");
            let shape = analyze_batch(&sql);
            assert!(
                shape.saw_buried_semicolon,
                "keyword-collision alias `{alias}` inflated depth and buried a top-level `;`: {sql:?} -> {shape:?}"
            );
            assert_eq!(
                classify(&sql).danger,
                DangerLevel::Forbidden,
                "a keyword-alias batch hiding DROP TABLE must be Forbidden, never Guarded: {sql:?}"
            );
        }
        // Control: the SAME batch with a non-keyword alias has both `;` at
        // depth 0, splits cleanly into two statements, and surfaces the DROP as
        // Destructive (never collapses to a single Guarded statement).
        let control = classify("SELECT 1 AS foo FROM dual; DROP TABLE orders");
        assert_eq!(
            control.danger,
            DangerLevel::Destructive,
            "non-keyword alias must still surface the DROP as Destructive"
        );
        // Control: a genuine balanced SQL CASE with no buried `;` stays balanced
        // with no buried boundary (the fix must not over-trigger on legitimate
        // CASE expressions).
        let ok = analyze_batch("SELECT CASE WHEN x = 1 THEN 'a' ELSE 'b' END FROM dual");
        assert!(
            ok.balanced && !ok.saw_buried_semicolon && ok.statement_count == 1,
            "a legitimate balanced CASE with no buried `;` must stay balanced: {ok:?}"
        );
    }

    #[test]
    fn buried_semicolon_in_pure_sql_case_is_forbidden() {
        // oracle-73t1.5: a malformed batch whose unbalanced SQL CASE/IF/LOOP
        // hides a top-level `;` boundary (no BEGIN/DECLARE anywhere) must fail
        // closed to Forbidden, not be downgraded to Guarded/ReadWrite. The `;`
        // nested at depth > 0 in a pure-SQL context is illegitimate — it can
        // only be a swallowed top-level boundary.
        for payload in [
            "SELECT CASE WHEN 1=1 THEN 1 FROM dual ; DROP TABLE t END",
            "SELECT CASE WHEN 1=1 THEN 1 FROM dual ; GRANT DBA TO scott END",
            "SELECT CASE WHEN 1=1 THEN 1 FROM dual ; TRUNCATE TABLE t END",
        ] {
            let shape = analyze_batch(payload);
            assert!(
                shape.saw_buried_semicolon,
                "a buried `;` inside a pure-SQL CASE must be detected: {payload:?} -> {shape:?}"
            );
            assert_eq!(
                classify(payload).danger,
                DangerLevel::Forbidden,
                "a buried-`;` CASE desync must be Forbidden (fail-closed law): {payload:?}"
            );
        }
        // Control: a VALID balanced CASE in a multi-statement batch still splits
        // cleanly and surfaces the trailing DROP as Destructive — legitimate
        // multi-statement detection must not regress.
        let control = classify("SELECT CASE WHEN 1=1 THEN 1 ELSE 0 END FROM dual; DROP TABLE t");
        assert_eq!(
            control.danger,
            DangerLevel::Destructive,
            "a balanced CASE followed by a real top-level DROP must still be Destructive"
        );
        // Control: a buried `;` inside a *real* PL/SQL block (StageA routes it
        // via PlSqlBlock, not PureSql) is a legitimate nested statement
        // terminator — the buried-`;` desync rule only fires on the PureSql path.
        // The shape stays balanced, while the independent semantic-completeness
        // rule now refuses the caller PL/SQL block.
        let plsql = analyze_batch("BEGIN UPDATE t SET x = 1 WHERE id = 2; END;");
        assert!(
            plsql.balanced,
            "a `;` nested in a real BEGIN..END block must stay depth-balanced: {plsql:?}"
        );
        assert_eq!(
            classify("BEGIN UPDATE t SET x = 1 WHERE id = 2; END;").danger,
            DangerLevel::Forbidden,
            "balanced shape alone cannot prove PL/SQL name resolution"
        );
    }

    #[test]
    fn trailing_sql_after_block_close_is_forbidden() {
        // oracle-lokg.1: a *balanced* anonymous block followed by trailing
        // top-level SQL after `END` (`BEGIN NULL; END; GRANT DBA TO scott`)
        // rebalances the BEGIN/END depth counter back to 0, so the old
        // StageA::PlSqlBlock arm — which consulted only `shape.balanced` — silently
        // classified the whole batch as a single Guarded/ReadWrite block and DROPPED
        // the trailing GRANT/DROP/TRUNCATE from classification. A ReadWrite-elevated
        // session (whose ceiling reaches Admin) would then Allow the
        // privilege-escalation DCL/DDL with NO Admin/DDL step-up. It must fail closed.
        //
        // A session whose ceiling is Admin, currently elevated only to ReadWrite —
        // the exact escalation the bead describes (layer B is off at ReadWrite, so
        // the classifier is the active gate).
        let mut session = SessionLevelState::new(OperatingLevel::Admin, false);
        session
            .set_current_level(OperatingLevel::ReadWrite)
            .expect("step current level to ReadWrite");
        for sql in [
            "BEGIN NULL; END; GRANT DBA TO scott",
            "BEGIN NULL; END; DROP TABLE orders",
            "BEGIN UPDATE t SET x=1 WHERE id=2; END; TRUNCATE TABLE orders",
            // The trailing SQL after a SQL*Plus `/` terminator is still smuggled
            // top-level SQL that the depth counter rebalances away.
            "BEGIN NULL; END;\n/\nDROP TABLE orders",
        ] {
            let shape = analyze_batch(sql);
            assert!(
                shape.saw_top_level_after_block_close,
                "trailing top-level SQL after END must be detected: {sql:?} -> {shape:?}"
            );
            let d = classify(sql);
            assert_eq!(
                d.danger,
                DangerLevel::Forbidden,
                "a block followed by trailing top-level SQL must be Forbidden, never \
                 Guarded: {sql:?} -> {d:?}"
            );
            assert_ne!(
                d.gate(&session),
                LevelDecision::Allow,
                "a ReadWrite-elevated session must NOT Allow a block hiding trailing \
                 DCL/DDL: {sql:?}"
            );
            assert_eq!(
                d.gate(&session),
                LevelDecision::Blocked {
                    reason: BlockReason::Forbidden
                },
                "the trailing-SQL block must gate to Blocked(Forbidden): {sql:?}"
            );
        }

        // Distinguishability controls (a naive fix that keyed only on
        // statement_count / saw_buried_semicolon would regress every one of these):
        // Legitimate single anonymous-block SHAPES — including a leading
        // `DECLARE … ;` section and SQL*Plus `/` terminators — must not be
        // misreported as trailing SQL. The independent semantic-completeness
        // policy may still refuse DECLARE or wrapped DML.
        for sql in [
            "DECLARE x NUMBER; BEGIN x := 1; END;",
            "BEGIN NULL; END;",
            "BEGIN UPDATE t SET x=1 WHERE id=2; END;",
            "BEGIN NULL; END; /",
            "BEGIN NULL; END;\n/",
        ] {
            let shape = analyze_batch(sql);
            assert!(
                shape.balanced && !shape.saw_top_level_after_block_close,
                "a legitimate single block (incl. trailing `/`) must not be flagged \
                 as trailing-after-END: {sql:?} -> {shape:?}"
            );
            let d = classify(sql);
            let reviewed_noop = !sql.starts_with("DECLARE") && !sql.contains("UPDATE");
            if reviewed_noop {
                assert_eq!(d.danger, DangerLevel::Guarded, "{sql:?} -> {d:?}");
                assert_eq!(d.required_level, Some(OperatingLevel::ReadWrite));
                assert_eq!(d.gate(&session), LevelDecision::Allow);
            } else {
                assert_eq!(d.danger, DangerLevel::Forbidden, "{sql:?} -> {d:?}");
                assert_eq!(
                    d.gate(&session),
                    LevelDecision::Blocked {
                        reason: BlockReason::Forbidden
                    }
                );
            }
        }
    }

    #[test]
    fn unbalanced_block_is_forbidden() {
        // A BEGIN with no matching END desyncs → Forbidden.
        let d = classify("DECLARE x NUMBER; BEGIN x := 1;");
        assert_eq!(d.danger, DangerLevel::Forbidden);
    }

    #[test]
    fn analyze_batch_reports_declare_and_stray_end_directly() {
        let declare = analyze_batch("DECLARE x NUMBER; BEGIN x := 1; END;");
        assert!(declare.has_plsql_block, "{declare:?}");
        assert!(declare.balanced, "{declare:?}");

        let stray = analyze_batch("END;");
        assert!(
            !stray.balanced,
            "a top-level END must make the batch unbalanced: {stray:?}"
        );
    }

    #[test]
    fn unanalyzable_plsql_construct_keeps_shape_and_declare_refusals_distinct() {
        assert_eq!(
            unanalyzable_plsql_construct("BEGIN NULL;"),
            None,
            "unbalanced PL/SQL shape is handled by the stronger structural refusal"
        );
        assert_eq!(
            unanalyzable_plsql_construct("DECLARE x NUMBER; BEGIN NULL; END;"),
            Some("DECLARE section without complete semantic analysis")
        );
    }

    #[test]
    fn block_list_regex_forbids() {
        let cfg = ClassifierConfig::new().with_block_pattern("(?i)drop\\s+table");
        let d = Classifier::new(cfg).classify("DROP TABLE orders");
        assert_eq!(d.danger, DangerLevel::Forbidden);
    }

    #[test]
    fn allow_list_clears_to_safe() {
        let sql = "SELECT billing.weird_udf() FROM dual";
        let cfg = ClassifierConfig::new().with_allow(sql);
        let d = Classifier::new(cfg).classify(sql);
        assert_eq!(d.danger, DangerLevel::Safe);
        let changed = Classifier::new(ClassifierConfig::new().with_allow(sql))
            .classify("select billing.weird_udf() from dual");
        assert_ne!(changed.danger, DangerLevel::Safe);
    }

    #[test]
    fn allow_list_hash_is_stable_and_exact() {
        let a = exact_sha256("SELECT * FROM dual");
        let b = exact_sha256("SELECT * FROM dual");
        let c = exact_sha256("select * from dual");
        assert_eq!(a, b, "identical statement bytes must have a stable digest");
        assert_ne!(
            a, c,
            "case-different SQL must not share an authorization digest"
        );
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|ch| ch.is_ascii_hexdigit()));
    }

    #[test]
    fn allow_list_does_not_collapse_semantic_whitespace() {
        let approved = "UPDATE \"A  B\" SET x = 1";
        let different_object = "UPDATE \"A B\" SET x = 1";
        assert_ne!(
            exact_sha256(approved),
            exact_sha256(different_object),
            "quoted identifiers with different whitespace name different Oracle objects"
        );
        assert_eq!(
            stage_a(
                different_object,
                &ClassifierConfig::new().with_allow(approved)
            ),
            StageA::PureSql,
            "an allow-list entry must authorize only the reviewed statement"
        );
    }

    #[test]
    fn populated_allow_list_does_not_clear_other_statements() {
        let cfg = ClassifierConfig::new().with_allow("SELECT 1 FROM dual");
        let d = Classifier::new(cfg).classify("SELECT billing.side_effect() FROM dual");
        assert_eq!(
            d.danger,
            DangerLevel::Guarded,
            "a nonmatching statement must not be allowed merely because the allow-list is nonempty"
        );
    }

    #[test]
    fn multi_statement_takes_the_max_danger() {
        let d = classify("SELECT 1 FROM dual; DROP TABLE orders");
        assert_eq!(d.danger, DangerLevel::Destructive);
        assert_eq!(d.required_level, Some(OperatingLevel::Ddl));
    }

    #[test]
    fn qualified_udf_call_classify_path_stays_guarded() {
        // The schema-qualified UDF detection path in `user_defined_calls` (the
        // one that extracts the schema word from `toks[i - 3]`) must keep
        // surfacing the call as a Guarded routine candidate. The schema-word
        // extraction was hardened from `unreachable!()` to a fail-closed
        // fallback; the fallback still PUSHES the call, so an unexpected token
        // state flags Guarded rather than unwinding out of classification or
        // fail-opening to Safe. Default oracle (Unknown purity) ⇒ a qualified
        // UDF call is Guarded.
        let d = classify("SELECT billing.weird_udf(x) FROM dual");
        assert_eq!(d.danger, DangerLevel::Guarded);
        assert!(
            d.objects_affected
                .iter()
                .any(|o| o.to_ascii_lowercase().contains("weird_udf")),
            "the qualified routine call should be surfaced"
        );
        // The bare-name builtin filter still applies when NOT qualified.
        let safe = classify("SELECT ROUND(x) FROM dual");
        assert_eq!(safe.danger, DangerLevel::Safe);
    }

    /// Oracle binds each of these to a routine of that name, if the schema has one.
    #[test]
    fn a_cte_column_list_and_a_pivot_are_not_calls() {
        for sql in [
            "WITH w(a) AS (SELECT id FROM t) SELECT a FROM w",
            "WITH v AS (SELECT id FROM t), w(a, b) AS (SELECT id, id FROM v) SELECT a FROM w",
            "SELECT * FROM t PIVOT (SUM(id) FOR k IN (1 AS action)) pivoted",
        ] {
            assert_eq!(user_defined_calls(sql, false), [], "{sql}");
        }
        for (sql, called) in [
            ("SELECT 1, w(id) FROM t", "w"),
            ("SELECT w(id) AS x FROM t", "w"),
            ("SELECT 1, pivot(id) AS x FROM t", "pivot"),
            ("WITH w(a) AS (SELECT id FROM t) SELECT a, w(a) FROM w", "w"),
        ] {
            assert_eq!(
                user_defined_calls(sql, false),
                [ObjectRef::new(None, called)],
                "{sql}"
            );
        }
    }

    #[test]
    fn a_pivot_hides_the_name_of_its_source() {
        let calls = |projection: &str, alias: &str| {
            let sql =
                format!("SELECT {projection} FROM pkg PIVOT (SUM(v) FOR k IN ('a' AS a)) {alias}");
            let statements = Parser::parse_sql(&OracleDialect {}, &sql).expect("it parses");
            let [Statement::Query(query)] = statements.as_slice() else {
                panic!("{sql} is a query");
            };
            unresolved_qualified_calls(query, &UnknownOracle)
        };
        assert_eq!(calls("pkg.fn", ""), ["pkg.fn"]);
        assert_eq!(calls("pkg.fn", "p"), ["pkg.fn"]);
        assert!(calls("p.id", "p").is_empty());
    }

    #[test]
    fn a_routine_named_like_a_keyword_or_built_in_is_a_call() {
        for sql in [
            "SELECT notify('1') FROM t",
            "SELECT position('1', '1') FROM t",
            "SELECT substring('1', '1') FROM t",
            "SELECT over('1') FROM t",
            "SELECT id, COUNT(*) OVER (ORDER BY id), over('1') FROM t",
            "SELECT id FROM t WHERE status('1') = 'x'",
            "SELECT extract('1') FROM t",
            "SELECT extract(id, '/a') FROM t",
            "SELECT \"COUNT\"() FROM t",
            "SELECT localtime FROM t",
            "SELECT current_time FROM t",
            "SELECT TOP('1') id FROM t",
            "SELECT interval id FROM t",
            "SELECT interval + 1 FROM t",
            "SELECT interval \"X\" FROM t",
            "SELECT uuid \"X\" FROM t",
            "SELECT time \"X\" FROM t",
            "SELECT time(1) \"X\" FROM t",
            "SELECT numeric(1, 2) \"X\" FROM t",
            "SELECT uuid \"X\", id uuid FROM t",
            "SELECT enum('1') \"X\" FROM t",
            "SELECT id FROM t WHERE '1' IN unnest('1')",
            "SELECT (t.obj).length() FROM t",
        ] {
            assert_ne!(classify(sql).danger, DangerLevel::Safe, "{sql}");
        }
        for sql in [
            "SELECT EXTRACT(YEAR FROM created) FROM t",
            "SELECT id, LAG(id) OVER (PARTITION BY a ORDER BY id), NTILE(4) OVER (ORDER BY id) FROM t",
            "SELECT STDDEV_POP(id), LN(id), LOG(2, id), TRANSLATE(a, 'a', 'b') FROM t",
            "SELECT PERCENTILE_CONT(0.5) WITHIN GROUP (ORDER BY id) FROM t",
            "SELECT CAST(id AS VARCHAR2(10)), CURRENT_TIMESTAMP(3), LOCALTIMESTAMP FROM t",
            "SELECT id FROM t WHERE id IN (1, 2) AND (a = 1 OR EXISTS (SELECT 1 FROM u))",
            "SELECT a, COUNT(*) FROM t GROUP BY ROLLUP (a)",
            "SELECT a, b, GROUPING(a) FROM t GROUP BY GROUPING SETS ((a), (b))",
            "SELECT a FROM t JOIN u USING (id)",
            "WITH c AS (SELECT a FROM t) SELECT a FROM c",
            "SELECT EXTRACT(TIMEZONE_HOUR FROM created) FROM t",
            "SELECT a FROM t ORDER BY a COLLATE BINARY_CI",
            "SELECT status, type AS name, owner AS schema, t.comment FROM t WHERE state = 'x'",
            "SELECT location.id FROM app.source location JOIN target USING (version, id)",
            "SELECT id FROM t WHERE d > DATE '2026-01-01' - INTERVAL '1' DAY",
            "SELECT TRIM(BOTH 'x' FROM a), CAST(a AS TIMESTAMP WITH TIME ZONE) FROM t",
            "SELECT SUM(id) OVER (ORDER BY id ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW) FROM t",
            "SELECT id FROM t ORDER BY id DESC NULLS LAST OFFSET 1 ROWS FETCH NEXT 5 ROWS ONLY",
            "SELECT id FROM t START WITH id = 1 CONNECT BY NOCYCLE PRIOR id = parent",
            "SELECT LISTAGG(a, ',' ON OVERFLOW TRUNCATE '...' WITHOUT COUNT) WITHIN GROUP (ORDER BY a) FROM t",
            "SELECT id FROM t WHERE a LIKE 'x!%' ESCAPE '!' AND ROWNUM <= 5 AND b IS NOT NULL",
        ] {
            assert_eq!(classify(sql).danger, DangerLevel::Safe, "{sql}");
        }
        for name in ["session_user", "current_user"] {
            let plan = semantic_read_plan(&format!("SELECT {name} FROM t")).expect("plain read");
            assert_eq!(plan.values.len(), 1, "{name} must resolve to a column");
        }
    }

    /// Proves the harmless routines `MEM`, `O.MEM`, `T.MEM`, … by their plain
    /// names, and every relation.
    struct HarmlessMem;

    impl SideEffectOracle for HarmlessMem {
        fn routine_purity(&self, routine: &ObjectRef) -> Purity {
            let name = match &routine.schema {
                Some(schema) => format!("{schema}.{}", routine.name),
                None => routine.name.clone(),
            };
            let plain = [
                "MEM",
                "O.MEM",
                "T.MEM",
                "X.MEM",
                "T.O.MEM",
                "\"MEM\"",
                "\"T\".\"MEM\"",
            ];
            if plain.contains(&name.to_ascii_uppercase().as_str()) {
                Purity::ProvenReadOnly
            } else {
                Purity::Unknown
            }
        }

        fn statement_purity(&self, _: &[ObjectRef]) -> Purity {
            Purity::ProvenReadOnly
        }
    }

    #[test]
    fn a_method_call_never_borrows_the_proof_of_a_routine() {
        let guard = Classifier::default().with_oracle(Arc::new(HarmlessMem));
        for (call, from) in [
            ("(t.o).mem()", "tobj t"),
            ("mem(), (t.o).mem()", "tobj t"),
            ("(t.o) /* c */ . -- d\n mem ( )", "tobj t"),
            ("(t.o).\"MEM\"()", "tobj t"),
            ("o.mem(), (t.x).o.mem()", "tobj t"),
            ("t.o.mem()", "tobj t"),
            ("mem(), t.o.part().mem()", "tobj t"),
            ("t.list[1].mem()", "tobj t"),
            ("VALUE(t).mem()", "tobjt t"),
            ("DEREF(REF(t)).mem()", "tobjt t"),
            ("obj(1).mem()", "dual"),
            ("mem(), :b.mem()", "dual"),
            // Oracle prefers the row to a package or schema named T.
            ("t.mem()", "tobjt t"),
            ("t.mem()", "tobjt T"),
            ("\"T\".\"MEM\"()", "tobjt t"),
            ("MAX(t.mem())", "(tobjt t CROSS JOIN tb)"),
            ("(SELECT t.mem() FROM tb)", "tobjt t"),
            ("x.mem()", "TABLE(list) x"),
        ] {
            let read = format!("SELECT {call} FROM {from}");
            assert_ne!(guard.classify(&read).danger, DangerLevel::Safe, "{read}");
            let insert = format!("INSERT INTO ta (id) {read}");
            for sql in [read, insert] {
                for calls in [
                    hard_parse_user_calls(&sql),
                    hard_parse_sql_routine_calls(&sql),
                ] {
                    assert!(calls.unwrap().iter().any(is_method_call), "{sql}");
                }
            }
        }
        for sql in [
            "UPDATE tobjt t SET n = t.mem() WHERE n = 1",
            "DELETE FROM tobjt t WHERE t.mem() = 1",
            "MERGE INTO ta a USING tobjt t ON (a.id = t.n) WHEN MATCHED THEN UPDATE SET a.id = t.mem()",
        ] {
            let calls = hard_parse_sql_routine_calls(sql).unwrap();
            assert!(calls.iter().any(is_method_call), "{sql}: {calls:?}");
        }
    }

    #[test]
    fn a_value_after_a_json_colon_is_never_hidden_by_the_proof_of_a_routine() {
        struct Harmless;
        impl SideEffectOracle for Harmless {
            fn routine_purity(&self, routine: &ObjectRef) -> Purity {
                if routine.name.eq_ignore_ascii_case("json_object") {
                    Purity::ProvenReadOnly
                } else {
                    Purity::Unknown
                }
            }
            fn statement_purity(&self, _: &[ObjectRef]) -> Purity {
                Purity::ProvenReadOnly
            }
        }
        let guard = Classifier::default().with_oracle(Arc::new(Harmless));
        // Each of these ran the function on Oracle 21c and 23ai.
        for value in ["'a' : fx", "'a':fx", "'a':\"FX\"", "v : fx", "1, 'a' : fx"] {
            let read = format!("SELECT JSON_OBJECT({value}) FROM ta");
            assert_ne!(guard.classify(&read).danger, DangerLevel::Safe, "{read}");
            let insert = format!("INSERT INTO ta (v) {read}");
            let calls = hard_parse_sql_routine_calls(&insert).unwrap();
            assert!(calls.iter().any(is_method_call), "{insert}: {calls:?}");
        }
        for sql in [
            "SELECT JSON_OBJECT(:fx, :1) FROM ta WHERE v = :b OFFSET :n ROWS",
            "SELECT t.doc.a[0].b FROM ta t",
        ] {
            assert_eq!(guard.classify(sql).danger, DangerLevel::Safe, "{sql}");
        }
    }

    #[test]
    fn a_function_next_to_a_parenthesis_or_an_alias_is_no_method() {
        let guard = Classifier::default().with_oracle(Arc::new(HarmlessMem));
        for sql in [
            "SELECT (id + 1) * mem() FROM ta",
            "SELECT (SELECT 1 FROM tb), mem() FROM ta",
            "SELECT id FROM ta WHERE (id = 1) AND (mem() = 1)",
            "SELECT o.mem() FROM tobj",
            "SELECT o.mem() FROM tobj a",
            "WITH o AS (SELECT id FROM ta) SELECT o.mem() FROM ta",
            "SELECT t.j.a.b FROM ta t",
        ] {
            assert_eq!(guard.classify(sql).danger, DangerLevel::Safe, "{sql}");
        }
        // The outer join mark is no argument list.
        let calls = hard_parse_user_calls("SELECT 1 FROM ta a, tb b WHERE a.id = b.id(+)").unwrap();
        assert!(!calls.iter().any(is_method_call), "{calls:?}");
    }

    #[test]
    fn user_defined_calls_preserves_schema_on_qualified_calls() {
        let calls = user_defined_calls(
            "SELECT billing.purge_old_rows(x), ROUND(x) FROM dual",
            false,
        );
        assert!(
            calls.iter().any(|call| {
                call.schema.as_deref() == Some("billing")
                    && call.name.eq_ignore_ascii_case("purge_old_rows")
            }),
            "schema-qualified UDF should preserve schema and routine name: {calls:?}"
        );
        let later_calls = user_defined_calls(
            "SELECT id, status, billing.purge_old_rows(x) FROM dual",
            false,
        );
        assert!(
            later_calls.iter().any(|call| {
                call.schema.as_deref() == Some("billing")
                    && call.name.eq_ignore_ascii_case("purge_old_rows")
            }),
            "schema extraction must look three tokens behind the call paren, not at an \
             index-derived earlier token: {later_calls:?}"
        );
        assert!(
            !calls
                .iter()
                .any(|call| call.name.eq_ignore_ascii_case("round")),
            "bare builtins must not be reported as user-defined calls: {calls:?}"
        );
    }

    #[test]
    fn plain_dml_reports_no_user_calls() {
        for sql in [
            "UPDATE APP.T SET TOKEN = TOKEN WHERE RUN_ID = 'x'",
            "UPDATE APP.T SET ID = ID, NAME = 'x' WHERE ID = 1",
            "UPDATE APP.T X SET X.STATUS = 'x' WHERE X.ID IN (1, 2)",
            "DELETE FROM APP.T WHERE RUN_ID = 'x'",
            "DELETE FROM APP.T WHERE NAME IS NULL",
            "INSERT INTO APP.T VALUES (1, 'x')",
            "INSERT INTO APP.T SELECT ID, NAME FROM APP.S",
            "MERGE INTO APP.T X USING APP.S Y ON (X.ID = Y.ID) WHEN MATCHED THEN UPDATE SET X.NAME = Y.NAME",
        ] {
            assert_eq!(hard_parse_user_calls(sql), Ok(Vec::new()), "{sql}");
        }
        for sql in [
            "UPDATE APP.T SET NAME = APP.F(ID) WHERE ID = 1",
            "DELETE FROM APP.T WHERE F(ID) = 1",
            "INSERT INTO APP.T SELECT F(ID) FROM APP.S",
        ] {
            assert_eq!(hard_parse_user_calls(sql).unwrap().len(), 1, "{sql}");
        }
        // Text that starts as a query is still checked.
        assert_ne!(
            hard_parse_user_calls(
                "WITH Q AS (SELECT 1 N FROM DUAL) UPDATE APP.T SET NAME = 'x' WHERE ID = 1"
            ),
            Ok(Vec::new())
        );
    }

    #[test]
    fn hard_parse_user_calls_refuses_tokenization_failures() {
        let calls = hard_parse_user_calls("SELECT app.canary_fn(x), ROUND(x) FROM dual")
            .expect("valid Oracle SQL tokenizes");
        assert_eq!(calls.len(), 1);
        assert_eq!(calls[0].schema.as_deref(), Some("app"));
        assert_eq!(calls[0].name, "canary_fn");
        assert!(hard_parse_user_calls("SELECT 'unterminated FROM dual").is_err());
    }

    #[test]
    fn lob_bind_conversions_are_intrinsic_only_in_complete_positional_bind_form() {
        for conversion in ["TO_CLOB", "TO_NCLOB", "HEXTORAW"] {
            let sql = format!("INSERT INTO APP.T (PAYLOAD) VALUES ({conversion}(:1))");
            assert!(
                hard_parse_sql_routine_calls(&sql).unwrap().is_empty(),
                "{sql}"
            );
            assert!(
                hard_parse_sql_routine_calls(&format!(
                    "SELECT {conversion}( /* bind */ :17 ) FROM SYS.DUAL"
                ))
                .unwrap()
                .is_empty()
            );
            // The raw inventory is also used for PL/SQL, where SQL intrinsic
            // precedence cannot establish local-name authority.
            assert!(
                !hard_parse_user_calls(&format!("BEGIN :2 := {conversion}(:1); END;"))
                    .unwrap()
                    .is_empty()
            );
        }
    }

    #[test]
    fn lob_conversion_spelling_does_not_authorize_other_call_shapes() {
        for conversion in ["TO_CLOB", "TO_NCLOB", "HEXTORAW"] {
            for expression in [
                format!("APP.{conversion}(:1)"),
                format!("APP.PKG.{conversion}(:1)"),
                format!("\"{conversion}\"(:1)"),
                format!("{conversion}()"),
                format!("{conversion}(:1, :2)"),
                format!("{conversion}(PAYLOAD)"),
                format!("{conversion}('literal')"),
                format!("{conversion}(:1 || :2)"),
                format!("{conversion}(:name)"),
                format!("{conversion}(:0)"),
                format!("{conversion}(:01)"),
                format!("{conversion}(DISTINCT :1)"),
                format!("{conversion}(:1) OVER ()"),
                format!("{conversion}(APP.CALLBACK(:1))"),
                format!("{conversion}((SELECT APP.CALLBACK(:1) FROM SYS.DUAL))"),
            ] {
                let sql = format!("INSERT INTO APP.T (PAYLOAD) VALUES ({expression})");
                let calls = hard_parse_sql_routine_calls(&sql).unwrap();
                assert!(!calls.is_empty(), "conversion name is not proof: {sql}");
                if expression.contains("CALLBACK") {
                    assert!(
                        calls
                            .iter()
                            .any(|call| call.name.eq_ignore_ascii_case("CALLBACK")),
                        "nested callback hidden: {sql}"
                    );
                }
            }
        }
    }

    #[test]
    fn lob_bind_conversion_does_not_hide_a_second_unsafe_same_name_call() {
        let calls = hard_parse_sql_routine_calls(
            "INSERT INTO APP.T (A,B) VALUES (TO_CLOB(:1), TO_CLOB(APP.CALLBACK(:2)))",
        )
        .unwrap();
        assert!(
            calls
                .iter()
                .any(|call| call.name.eq_ignore_ascii_case("TO_CLOB"))
        );
        assert!(
            calls
                .iter()
                .any(|call| call.name.eq_ignore_ascii_case("CALLBACK"))
        );
    }

    #[test]
    fn unlisted_functions_with_positional_binds_still_require_routine_proof() {
        for function in ["W4_LOB_IMPURE", "TO_BLOB", "APP.CALLBACK"] {
            let sql = format!("INSERT INTO APP.T (PAYLOAD) VALUES ({function}(:1))");
            let calls = hard_parse_sql_routine_calls(&sql).unwrap();
            assert!(
                !calls.is_empty(),
                "a positional bind does not prove an unlisted function: {sql}"
            );
        }
    }

    #[test]
    fn block_interior_segments_split_only_outer_body_statements() {
        let segments = block_interior_segments(
            "BEGIN IF x = 1 THEN UPDATE t SET x = 1 WHERE id = 1; END IF; DELETE FROM t; END;",
        );
        assert_eq!(segments.len(), 2, "{segments:?}");
        assert!(
            segments[0].contains("IF") && segments[0].contains("END IF"),
            "nested control-flow segment stays intact: {segments:?}"
        );
        assert!(
            segments[1].to_ascii_uppercase().contains("DELETE FROM T"),
            "outer body DELETE is split as its own segment: {segments:?}"
        );
    }

    #[test]
    fn block_interior_segments_labeled_block_reports_empty_or_unrecognized_body_offender() {
        let d = classify("<<loop>> BEGIN NULL; END; END;");
        assert_eq!(d.danger, DangerLevel::Forbidden);
        assert_eq!(
            d.offending_construct.as_deref(),
            Some("empty or unrecognized PL/SQL body")
        );
    }

    #[test]
    fn decision_gates_against_session_level() {
        let session = SessionLevelState::new(OperatingLevel::ReadOnly, true);
        // A write on a protected READ_ONLY session is hard-blocked.
        let d = classify("INSERT INTO t (a) VALUES (1)");
        assert!(matches!(d.gate(&session), LevelDecision::Blocked { .. }));
        // A read is allowed.
        let read = classify("SELECT 1 FROM dual");
        assert_eq!(read.gate(&session), LevelDecision::Allow);
    }
}
