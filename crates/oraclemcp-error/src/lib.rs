#![forbid(unsafe_code)]

//! Structured, agent-facing error envelope for the `oraclemcp` Oracle MCP
//! server (plan §8.2, bead P0-1).
//!
//! The contract: agent-facing failures are returned as an MCP tool result
//! with `isError: true` and an actionable [`ErrorEnvelope`] — **never** as an
//! opaque JSON-RPC numeric error code. Every envelope names a machine-stable
//! [`ErrorClass`], a human/LLM-readable `message`, and a concrete next step
//! (`suggested_tool`, `fuzzy_matches`, or `next_steps`). For example, an
//! Oracle `ORA-00942` becomes
//! `{ "isError": true, "error_class": "OBJECT_NOT_FOUND",
//!    "suggested_tool": "oracle_schema_inspect", "fuzzy_matches": [...] }`.
//!
//! This crate is a leaf of the `oraclemcp-*` core (it imports no other
//! workspace crate) so every layer can produce the same envelope shape
//! without a dependency cycle.

use serde::{Deserialize, Serialize};
use thiserror::Error;

pub mod fuzzy;
pub use fuzzy::{enrich_oracle_error, fuzzy_suggest, levenshtein};

/// What happened to one statement, as far as the server can prove.
///
/// Clients are never told a stronger outcome than the server can prove: an
/// uncertain commit is [`StatementOutcome::CommitUnknown`], never `Committed`
/// or `RolledBack`. The DB retry policy consumes this same type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum StatementOutcome {
    /// The requested statement was not sent to Oracle (refused, or failed
    /// during preflight). Metadata checks may have run before the refusal.
    NotStarted,
    /// A read finished and its result was delivered.
    CompletedRead,
    /// The statement's transactional work was rolled back.
    RolledBack,
    /// The work was committed and the commit was acknowledged.
    Committed,
    /// A commit was sent but its acknowledgement never arrived.
    CommitUnknown,
    /// DDL was sent but its completion was not observed.
    DdlOutcomeUnknown,
    /// The wire protocol lost synchronisation mid-statement.
    ProtocolUnsynchronized,
}

/// What the server can prove about a client-requested cancellation.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[non_exhaustive]
pub enum CancelOutcome {
    /// The transport accepted the notification, but the statement had already
    /// reached a terminal result.
    CancelRequested,
    /// Oracle acknowledged the break and the operation's cancellation was
    /// confirmed after drain/rollback finalization.
    CancelConfirmed,
    /// Cancellation finalization could not prove the statement's terminal fate.
    OutcomeUnknown,
}

/// Machine-stable classification of an agent-facing error.
///
/// Serialized as `SCREAMING_SNAKE_CASE` so the wire value is a stable string
/// an agent can branch on (`"OBJECT_NOT_FOUND"`, `"CHALLENGE_REQUIRED"`, …).
/// `#[non_exhaustive]` so new classes are additive, never breaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ErrorClass {
    /// Referenced schema object does not exist / is not visible (ORA-00942,
    /// ORA-04043). The agent should introspect, not retry verbatim.
    ObjectNotFound,
    /// The connected user lacks the required Oracle privilege (ORA-01031,
    /// ORA-01017, ORA-00942 on a privileged dictionary view).
    InsufficientPrivilege,
    /// The statement failed to parse / is not valid SQL or PL/SQL.
    SyntaxError,
    /// The server could not connect to / lost its connection to Oracle.
    ConnectionFailed,
    /// A tool was dispatched but requires runtime state that is absent — most
    /// often a live Oracle connection (the offline `RuntimeStateRequired`
    /// degradation contract).
    RuntimeStateRequired,
    /// The operation requires a human step-up confirmation that has not yet
    /// been granted; the agent should poll the issued task (§7.2).
    ChallengeRequired,
    /// An activated custom package lost its catalog proof.
    CustomToolQuarantined,
    /// The previewed action envelope differs from the action now requested.
    /// Preview the exact SQL, binds, and execution modes again.
    RepreviewRequired,
    /// A required impact fact is missing or could not be proved.
    ImpactDecisiveUnavailable,
    /// A required impact fact exceeded its completeness bounds.
    ImpactDecisiveTruncated,
    /// An opted-in profile requires an advisory producer that is unavailable.
    ImpactAdvisoryUnavailable,
    /// This lane exhausted its preview bucket before database work began.
    RateLimited,
    /// A stateful operation (transaction, savepoint, DBMS_OUTPUT) was attempted
    /// without an active session lease (§5.1).
    LeaseRequired,
    /// The fail-closed classifier refused the statement outright (§5.3) — e.g.
    /// dynamic SQL via string concat, an unbalanced multi-statement batch.
    ForbiddenStatement,
    /// The required operating level exceeds the session's current level and the
    /// profile's gate has not been satisfied (§6.6).
    OperatingLevelTooLow,
    /// Admission control rejected the call before it touched the pool (§5.6).
    Busy,
    /// A stateful pinned session could not begin the call before its caller
    /// deadline. The request never reached the Oracle driver.
    SessionBusy,
    /// Capacity admission refused a new lane/connection before touching Oracle.
    AtCapacity,
    /// The request arguments were malformed or failed validation.
    InvalidArguments,
    /// A configured per-schema / `protected`-profile policy denied the call
    /// (§6.2).
    PolicyDenied,
    /// The call exceeded its deadline (call timeout / cancellation).
    Timeout,
    /// The client cancelled an in-flight MCP request and the server confirmed
    /// the resulting statement fate.
    RequestCancelled,
    /// A transient, retryable driver-classified Oracle condition (for example,
    /// a lost session or an idempotent-read-safe package-state reset).
    Transient,
    /// A flashback/AS-OF read targeted an SCN or timestamp outside the
    /// available undo/flashback retention window.
    FlashbackRetentionExceeded,
    /// A flashback/AS-OF read crossed a table/index definition change, so
    /// Oracle cannot reconstruct the requested snapshot with the current
    /// dictionary definition.
    FlashbackDefinitionChanged,
    /// A flashback/AS-OF read referenced an object or route that Oracle cannot
    /// serve through flashback query (for example a remote table through a
    /// database link).
    FlashbackNotFlashbackable,
    /// The connected Oracle database does not expose the required
    /// `DBMS_FLASHBACK` capability for a time-travel/SCN-diff request. This is
    /// terminal for the selected profile and version; the server must never
    /// silently substitute a current read.
    FlashbackCapabilityUnavailable,
    /// Oracle could not reconstruct the requested read because its undo
    /// snapshot aged out (ORA-01555). Retrying with a narrower read may help.
    SnapshotTooOld,
    /// An unexpected internal error; the agent cannot fix it by changing input.
    Internal,
}

impl ErrorClass {
    /// Every currently defined wire error class, in deterministic wire order.
    pub const ALL: [Self; 29] = [
        Self::AtCapacity,
        Self::Busy,
        Self::ChallengeRequired,
        Self::ConnectionFailed,
        Self::CustomToolQuarantined,
        Self::FlashbackCapabilityUnavailable,
        Self::FlashbackDefinitionChanged,
        Self::FlashbackNotFlashbackable,
        Self::FlashbackRetentionExceeded,
        Self::ForbiddenStatement,
        Self::ImpactAdvisoryUnavailable,
        Self::ImpactDecisiveTruncated,
        Self::ImpactDecisiveUnavailable,
        Self::InsufficientPrivilege,
        Self::Internal,
        Self::InvalidArguments,
        Self::LeaseRequired,
        Self::ObjectNotFound,
        Self::OperatingLevelTooLow,
        Self::PolicyDenied,
        Self::RateLimited,
        Self::RepreviewRequired,
        Self::RequestCancelled,
        Self::RuntimeStateRequired,
        Self::SessionBusy,
        Self::SnapshotTooOld,
        Self::Transient,
        Self::SyntaxError,
        Self::Timeout,
    ];

    /// Short operator-facing meaning for this stable refusal family.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::ObjectNotFound => "referenced object is absent or invisible",
            Self::InsufficientPrivilege => "connected account lacks a required privilege",
            Self::SyntaxError => "statement is not valid SQL or PL/SQL",
            Self::ConnectionFailed => "Oracle connection could not be established or was lost",
            Self::RuntimeStateRequired => "operation needs unavailable live runtime state",
            Self::ChallengeRequired => "operator confirmation has not completed",
            Self::CustomToolQuarantined => "custom package tool is quarantined",
            Self::RepreviewRequired => "requested action differs from its approved preview",
            Self::ImpactDecisiveUnavailable => "a required impact fact is unavailable",
            Self::ImpactDecisiveTruncated => "a required impact fact is incomplete",
            Self::ImpactAdvisoryUnavailable => "a required advisory impact producer is unavailable",
            Self::RateLimited => "this lane's preview rate is exhausted",
            Self::LeaseRequired => "operation needs an active stateful session lease",
            Self::ForbiddenStatement => "fail-closed guard refused the statement",
            Self::OperatingLevelTooLow => "session operating level is too low",
            Self::Busy => "admission control is temporarily busy",
            Self::SessionBusy => {
                "the pinned session could not serve this request before its deadline"
            }
            Self::AtCapacity => "service lane or connection capacity is exhausted",
            Self::InvalidArguments => "tool arguments failed validation",
            Self::PolicyDenied => "active profile policy denied the request",
            Self::Timeout => "call exceeded its allowed deadline",
            Self::RequestCancelled => "client cancelled an in-flight request",
            Self::Transient => "driver classified an Oracle condition as transient",
            Self::FlashbackRetentionExceeded => "requested flashback point is outside retention",
            Self::FlashbackDefinitionChanged => "flashback crossed a definition change",
            Self::FlashbackNotFlashbackable => "object or route cannot serve flashback query",
            Self::FlashbackCapabilityUnavailable => {
                "database lacks required DBMS_FLASHBACK capability"
            }
            Self::SnapshotTooOld => "Oracle undo snapshot aged out",
            Self::Internal => "unexpected sanitized server failure",
        }
    }

    /// Typical safe diagnostic cause for this refusal family.
    #[must_use]
    pub const fn typical_cause(self) -> &'static str {
        match self {
            Self::ObjectNotFound => "misspelled, dropped, or privilege-hidden object",
            Self::InsufficientPrivilege => "missing least-privilege Oracle grant",
            Self::SyntaxError => "invalid grammar or unsupported statement form",
            Self::ConnectionFailed => "network, credentials, or unavailable database",
            Self::RuntimeStateRequired => "offline invocation or disconnected profile",
            Self::ChallengeRequired => "required step-up task is pending",
            Self::CustomToolQuarantined => {
                "the activated catalog proof changed or became unavailable"
            }
            Self::RepreviewRequired => "SQL, binds, or execution modes changed after preview",
            Self::ImpactDecisiveUnavailable => {
                "required bounded fact collection did not produce a complete proof"
            }
            Self::ImpactDecisiveTruncated => {
                "required impact collection exceeded a completeness bound"
            }
            Self::ImpactAdvisoryUnavailable => {
                "an opted-in profile requires available advisory impact"
            }
            Self::RateLimited => "the lane exhausted its bounded preview token bucket",
            Self::LeaseRequired => "stateful tool invoked outside a leased session",
            Self::ForbiddenStatement => "unprovable side effect or disallowed SQL construct",
            Self::OperatingLevelTooLow => "read-only or lower-level session cap",
            Self::Busy | Self::AtCapacity => "bounded service admission limit",
            Self::SessionBusy => "pinned-session queue wait exhausted the request's start budget",
            Self::InvalidArguments => "request does not match the documented schema",
            Self::PolicyDenied => "protected profile or schema policy restriction",
            Self::Timeout => "query or operation exceeded configured time budget",
            Self::RequestCancelled => "caller cancelled before terminal completion",
            Self::Transient => "recoverable connection or package-state condition",
            Self::FlashbackRetentionExceeded | Self::SnapshotTooOld => {
                "requested history is older than retained undo"
            }
            Self::FlashbackDefinitionChanged => "object definition changed after requested point",
            Self::FlashbackNotFlashbackable => "remote or unsupported flashback object",
            Self::FlashbackCapabilityUnavailable => {
                "selected database/version lacks DBMS_FLASHBACK"
            }
            Self::Internal => "sanitized unexpected server condition",
        }
    }

    /// The canonical safe action for this refusal family.
    #[must_use]
    pub const fn next_action(self) -> &'static str {
        match self {
            Self::ObjectNotFound => {
                "inspect the visible schema, then use an exact visible object name"
            }
            Self::InsufficientPrivilege => {
                "ask the database administrator for the least-privilege grant named by the refusal"
            }
            Self::SyntaxError => "submit one syntactically valid static SQL statement",
            Self::ConnectionFailed | Self::RuntimeStateRequired => {
                "connect a configured profile, then retry the read once"
            }
            Self::ChallengeRequired => {
                "complete the required operator confirmation before retrying"
            }
            Self::CustomToolQuarantined => {
                "Restore the catalog proof and reload the signed tool definition."
            }
            Self::RepreviewRequired => {
                "preview the exact SQL, binds, and modes again before confirmation"
            }
            Self::ImpactDecisiveUnavailable | Self::ImpactDecisiveTruncated => {
                "resolve the named impact field's cause and obtain complete bounded facts before requesting a fresh confirmation"
            }
            Self::ImpactAdvisoryUnavailable => {
                "grant the catalog privilege behind the named impact field, or have the operator set require_impact = false, then preview again"
            }
            Self::RateLimited => {
                "wait retry_after_ms, then request a fresh preview on the same lane"
            }
            Self::LeaseRequired => "start or resume a stateful session before using this operation",
            Self::ForbiddenStatement => {
                "submit a provably read-only static statement or use a reviewed guarded tool"
            }
            Self::OperatingLevelTooLow => {
                "request the required operating level with oracle_set_session_level; operator confirmation is required"
            }
            Self::Busy | Self::AtCapacity | Self::SessionBusy => {
                "wait for the advertised retry interval, then retry the idempotent request"
            }
            Self::InvalidArguments => "correct the request arguments to the documented tool schema",
            Self::PolicyDenied => {
                "use an object and statement allowed by the active profile policy"
            }
            Self::Timeout => {
                "narrow the request or increase an authorized timeout, then retry only if idempotent"
            }
            Self::RequestCancelled => {
                "inspect the reported statement outcome before deciding whether a new request is safe"
            }
            Self::Transient => "retry this idempotent request once on a fresh connection",
            Self::FlashbackRetentionExceeded | Self::SnapshotTooOld => {
                "choose a newer SCN or timestamp, or narrow the requested history"
            }
            Self::FlashbackDefinitionChanged => {
                "use a snapshot before the definition change or query the current definition"
            }
            Self::FlashbackNotFlashbackable => {
                "query a local flashback-capable object without a database link"
            }
            Self::FlashbackCapabilityUnavailable => {
                "use a profile/database with DBMS_FLASHBACK support; do not substitute a current read"
            }
            Self::Internal => {
                "stop and report the sanitized error to the operator; do not retry a write automatically"
            }
        }
    }

    /// The default built-in tool an agent should reach for to recover from
    /// this class, if any.
    #[must_use]
    pub fn default_suggested_tool(self) -> Option<&'static str> {
        match self {
            ErrorClass::ObjectNotFound => Some("oracle_schema_inspect"),
            ErrorClass::OperatingLevelTooLow | ErrorClass::ChallengeRequired => {
                Some("oracle_set_session_level")
            }
            ErrorClass::InvalidArguments => None,
            ErrorClass::RuntimeStateRequired | ErrorClass::ConnectionFailed => {
                Some("oracle_connect")
            }
            _ => None,
        }
    }

    /// Whether a caller may safely retry the *same* request later. Note this is
    /// about the error condition only; DML is never auto-retried regardless
    /// (§5.7) — that decision lives at the dispatch layer.
    #[must_use]
    pub fn is_retryable(self) -> bool {
        matches!(
            self,
            ErrorClass::Busy
                | ErrorClass::RateLimited
                | ErrorClass::AtCapacity
                | ErrorClass::SessionBusy
                | ErrorClass::Transient
                | ErrorClass::Timeout
                | ErrorClass::SnapshotTooOld
        )
    }
}

/// A machine-stable category for *why* the fail-closed guard refused (or
/// step-up-gated) a statement (K8). Distinct from [`ErrorClass`], which names
/// the error family: this names the specific refused construct, so an agent can
/// branch on the cause and apply the minimal safe rewrite carried alongside it.
///
/// Serialized as `SCREAMING_SNAKE_CASE`; `#[non_exhaustive]` so new categories
/// are additive, never breaking.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
#[non_exhaustive]
pub enum ReasonCategory {
    /// The active profile has not opted into edition change requests.
    EditionCrNotEnabled,
    /// The profile is protected and cannot change editions.
    EditionCrProtected,
    /// The authorized operating level does not permit edition DDL.
    EditionCrLevel,
    /// Oracle's one-child rule or the service's one-request-per-PDB rule applies.
    EditionCrConflict,
    /// The observed database default differs from the requested parent.
    DefaultNotBase,
    /// An object or target namespace is explicitly noneditionable.
    NoneditionableRefused,
    /// A crossedition trigger can affect parent-edition transactions.
    CrosseditionRefused,
    /// The trigger would fire across a schema or database.
    DbSchemaTriggerRefused,
    /// The proposed statement changes shared data.
    DataChangeRefused,
    /// The object kind is outside the staged code allowlist.
    UnsupportedEditionObjectKind,
    /// An observed object is no longer independently editioned.
    BecameNoneditioned,
    /// An enabled schema/database DDL trigger has effects beyond the W12 limit.
    DdlTriggerEffectful,
    /// Complete source-bound DDL-trigger safety could not be established.
    DdlTriggerUnknown,
    /// A stacked/multi-statement batch, a buried `;`, or trailing top-level SQL
    /// after a PL/SQL block — each statement must be submitted on its own.
    MultiStatementBatch,
    /// Dynamic SQL or a side-effecting marker (EXECUTE IMMEDIATE, DBMS_SQL,
    /// UTL_FILE/HTTP/TCP/SMTP, a scheduler/job) the guard cannot prove safe.
    DynamicSql,
    /// Caller-controlled COMMIT, ROLLBACK, SAVEPOINT, or SET TRANSACTION would
    /// escape the server-owned transaction and audit boundary.
    TransactionControl,
    /// A PL/SQL `BEGIN`/`END` desync or an unterminated literal — the batch does
    /// not lex cleanly, so it is refused fail-closed.
    UnbalancedBlock,
    /// A benign but unanalysable PL/SQL block — wrap the logic in a package and
    /// call it, or run pure SQL.
    PlSqlBlock,
    /// The statement is well-formed but needs a higher operating level than the
    /// session currently permits (a write, DDL, or DCL under a lower cap).
    RequiresHigherLevel,
    /// The optimizer estimated a read above the configured cost ceiling before
    /// the statement was executed.
    CostBudgetExceeded,
    /// The statement matched an operator-curated block-list pattern.
    BlockListed,
    /// A `SELECT` (or a base object it reads) the engine could not prove
    /// side-effect-free.
    UnprovenSideEffect,
    /// A database-wide default-edition flip reserved for the authenticated
    /// operator executor, never an agent SQL or MCP action at any level.
    OperatorOnlyStatement,
    /// A profile's Arc N SQL policy denied the statement (ADR 0009). The policy
    /// can only ever restrict: this is never the reason a statement was allowed.
    PolicyDenied,
    /// Oracle Edition-Based Redefinition permits at most one child per parent.
    /// The server detected an existing or in-flight child before issuing a
    /// second `CREATE EDITION … AS CHILD OF …`, the condition Oracle reports as
    /// ORA-38807. The wire value is `ONE_CHILD_EDITION`.
    OneChildEdition,
    /// An edition workflow was asked to stage a table or data change. Editions
    /// isolate only editionable objects; table and data state remain shared
    /// across every edition. The wire value is `NOT_EDITIONABLE`.
    NotEditionable,
    /// Edition-Based Redefinition could not be proven enabled for the exact
    /// schema and object type. The server never enables it on the caller's
    /// behalf. The wire value is `EDITIONS_NOT_ENABLED`.
    EditionsNotEnabled,
    /// A separate authenticated staging connection could not be proven usable.
    StagingLaneUnavailable,
    /// Opted-in profiles must change editionable code through a change request.
    UseChangeRequest,
    /// An Oracle Label Security policy applies to a relation being read.
    ProtectedByOls,
    /// A Real Application Security policy applies to a relation being read.
    ProtectedByRas,
    /// An Oracle Data Redaction policy applies to a relation being read.
    ProtectedByRedaction,
    /// Required OLS, RAS, or Data Redaction catalog evidence was unavailable.
    SecurityFeatureVisibilityUnknown,
    /// Candidate compilation could invoke a callback whose effects are unproven.
    ParseCallbackUnproven,
    /// A refusal that does not fit the categories above.
    Other,
}

impl ReasonCategory {
    /// Every currently defined structured refusal category, in deterministic wire order.
    pub const ALL: [Self; 35] = [
        Self::BlockListed,
        Self::CostBudgetExceeded,
        Self::DdlTriggerEffectful,
        Self::DdlTriggerUnknown,
        Self::DefaultNotBase,
        Self::NoneditionableRefused,
        Self::CrosseditionRefused,
        Self::DbSchemaTriggerRefused,
        Self::DataChangeRefused,
        Self::UnsupportedEditionObjectKind,
        Self::BecameNoneditioned,
        Self::DynamicSql,
        Self::EditionCrConflict,
        Self::EditionCrLevel,
        Self::EditionCrNotEnabled,
        Self::EditionCrProtected,
        Self::EditionsNotEnabled,
        Self::MultiStatementBatch,
        Self::NotEditionable,
        Self::OneChildEdition,
        Self::OperatorOnlyStatement,
        Self::Other,
        Self::ParseCallbackUnproven,
        Self::PlSqlBlock,
        Self::PolicyDenied,
        Self::ProtectedByOls,
        Self::ProtectedByRas,
        Self::ProtectedByRedaction,
        Self::RequiresHigherLevel,
        Self::SecurityFeatureVisibilityUnknown,
        Self::StagingLaneUnavailable,
        Self::TransactionControl,
        Self::UnbalancedBlock,
        Self::UnprovenSideEffect,
        Self::UseChangeRequest,
    ];

    /// Short operator-facing meaning for this structured refusal cause.
    #[must_use]
    pub const fn meaning(self) -> &'static str {
        match self {
            Self::EditionCrNotEnabled => "edition change requests are disabled on this profile",
            Self::EditionCrProtected => "a protected profile cannot execute edition DDL",
            Self::EditionCrLevel => "the authorized operating level is below DDL",
            Self::EditionCrConflict => {
                "an edition child or an active PDB change request already exists"
            }
            Self::DefaultNotBase => "the database default edition differs from the requested base",
            Self::NoneditionableRefused => "the stage targets a noneditionable object",
            Self::CrosseditionRefused => "the stage would create a crossedition trigger",
            Self::DbSchemaTriggerRefused => "the stage would install a database or schema trigger",
            Self::DataChangeRefused => "the stage would change shared data",
            Self::UnsupportedEditionObjectKind => {
                "the object kind cannot be staged in a change request"
            }
            Self::BecameNoneditioned => {
                "the target cannot be independently actualized in the child edition"
            }
            Self::DdlTriggerEffectful => "a DDL trigger has effects disallowed for change requests",
            Self::DdlTriggerUnknown => "the complete DDL-trigger effect closure is unproven",
            Self::MultiStatementBatch => "more than one top-level statement was supplied",
            Self::DynamicSql => "dynamic SQL or side-effecting API was detected",
            Self::TransactionControl => "caller attempted server-owned transaction control",
            Self::UnbalancedBlock => "block delimiters or literals do not lex cleanly",
            Self::PlSqlBlock => "inline PL/SQL cannot be safely analysed",
            Self::RequiresHigherLevel => "statement needs a higher operating level",
            Self::CostBudgetExceeded => "estimated read cost exceeds configured budget",
            Self::BlockListed => "statement matches an operator block-list rule",
            Self::UnprovenSideEffect => "read-only closure could not be proven",
            Self::OperatorOnlyStatement => "operation belongs to authenticated operator workflow",
            Self::PolicyDenied => "active SQL policy denied the statement",
            Self::OneChildEdition => "edition parent already has a child",
            Self::NotEditionable => "edition workflow targets shared table or data state",
            Self::EditionsNotEnabled => "edition support is not proven for object/schema",
            Self::StagingLaneUnavailable => "a separate child-edition lane is unavailable",
            Self::UseChangeRequest => "editionable code must use a change request",
            Self::ProtectedByOls => "Oracle Label Security policy protects the relation",
            Self::ProtectedByRas => "Real Application Security policy protects the relation",
            Self::ProtectedByRedaction => "Data Redaction policy protects the relation",
            Self::SecurityFeatureVisibilityUnknown => {
                "required security catalog evidence is unavailable"
            }
            Self::ParseCallbackUnproven => "candidate compile-time callback closure is unproven",
            Self::Other => "structured cause has no narrower category",
        }
    }

    /// Typical safe diagnostic cause for this structured refusal.
    #[must_use]
    pub const fn typical_cause(self) -> &'static str {
        match self {
            Self::EditionCrNotEnabled => {
                "the current profile configuration has no edition change-request opt-in"
            }
            Self::EditionCrProtected => "the selected profile is protected",
            Self::EditionCrLevel => {
                "the profile ceiling, current elevation or OAuth scope excludes DDL"
            }
            Self::EditionCrConflict => {
                "the requested parent already has a child or the PDB already has an open request"
            }
            Self::DefaultNotBase => {
                "the database default changed or the request named a different edition"
            }
            Self::NoneditionableRefused => "the declaration is explicitly noneditionable or public",
            Self::CrosseditionRefused => "the trigger can fire across an edition boundary",
            Self::DbSchemaTriggerRefused => "the trigger event applies beyond one editioned object",
            Self::DataChangeRefused => "edition staging isolates code definitions only",
            Self::UnsupportedEditionObjectKind => {
                "the submitted target is outside the supported editionable object kinds"
            }
            Self::BecameNoneditioned => {
                "the catalog identified a shared target or table dependency"
            }
            Self::DdlTriggerEffectful => {
                "an enabled DDL trigger writes, locks rows, or performs autonomous or transaction-control work"
            }
            Self::DdlTriggerUnknown => {
                "DDL-trigger catalog visibility, valid source, predicates or whole-call effects are unavailable"
            }
            Self::MultiStatementBatch => "semicolon-separated or trailing top-level SQL",
            Self::DynamicSql => "EXECUTE IMMEDIATE, DBMS_SQL, UTL, scheduler, or string-built SQL",
            Self::TransactionControl => "COMMIT, ROLLBACK, SAVEPOINT, or SET TRANSACTION",
            Self::UnbalancedBlock => "unterminated literal or BEGIN/END desynchronization",
            Self::PlSqlBlock => "benign-looking inline procedural block remains unprovable",
            Self::RequiresHigherLevel => "write, DDL, or DCL exceeds current session cap",
            Self::CostBudgetExceeded => "optimizer estimate exceeds profile cost ceiling",
            Self::BlockListed => "operator-curated forbidden pattern matched",
            Self::UnprovenSideEffect => "function, view, or base object proof is incomplete",
            Self::OperatorOnlyStatement => "database-wide default-edition action",
            Self::PolicyDenied => "Arc N profile SQL restriction",
            Self::OneChildEdition => "existing or in-flight child would cause ORA-38807",
            Self::NotEditionable => "table or data change was proposed for an edition",
            Self::EditionsNotEnabled => "schema/object EBR capability was not established",
            Self::StagingLaneUnavailable => {
                "capacity, authentication or the current-edition assertion failed"
            }
            Self::UseChangeRequest => {
                "ordinary tools attempted edition selection or editionable DDL on an opted-in profile"
            }
            Self::ProtectedByOls | Self::ProtectedByRas | Self::ProtectedByRedaction => {
                "protected-relation access lacks an approved policy path"
            }
            Self::SecurityFeatureVisibilityUnknown => {
                "least-privilege catalog read could not prove policy status"
            }
            Self::ParseCallbackUnproven => {
                "static SQL parsing, callback effects or required catalog visibility is unknown"
            }
            Self::Other => "no more specific structured cause was supplied",
        }
    }

    /// The canonical safe action for this exact refusal cause.
    #[must_use]
    pub const fn next_action(self) -> &'static str {
        match self {
            Self::EditionCrNotEnabled | Self::EditionCrProtected => {
                "select an operator-approved development profile with edition change requests enabled"
            }
            Self::EditionCrLevel => "use a profile and session authorized for DDL",
            Self::EditionCrConflict => "inspect the existing request and its parent edition",
            Self::DefaultNotBase => {
                "inspect the database default and preview the intended branch again"
            }
            Self::NoneditionableRefused | Self::UnsupportedEditionObjectKind => {
                "select a supported editioned code object"
            }
            Self::CrosseditionRefused | Self::DbSchemaTriggerRefused => {
                "stage a trigger scoped to an editioned object or ask the operator to plan the broader migration"
            }
            Self::DataChangeRefused => "use the separately governed DML workflow",
            Self::BecameNoneditioned => {
                "inspect editionability and noneditioned dependents before staging again"
            }
            Self::DdlTriggerEffectful => {
                "ask the operator to review the enabled DDL triggers, then obtain a fresh preview"
            }
            Self::DdlTriggerUnknown => {
                "restore the required DDL-trigger catalog and source proof, then obtain a fresh preview"
            }
            Self::MultiStatementBatch => {
                "submit each statement separately through the guarded tool"
            }
            Self::DynamicSql => {
                "submit static SQL; put required logic in an operator-reviewed package tool"
            }
            Self::TransactionControl => {
                "let the server own transaction control; remove COMMIT, ROLLBACK, SAVEPOINT, and SET TRANSACTION"
            }
            Self::UnbalancedBlock => {
                "correct the block delimiters and literals, then submit one static statement"
            }
            Self::PlSqlBlock => {
                "use pure static SQL or an operator-reviewed package tool instead of an inline PL/SQL block"
            }
            Self::RequiresHigherLevel => {
                "request the required operating level with oracle_set_session_level"
            }
            Self::CostBudgetExceeded => {
                "add a selective predicate or lower the requested row/page limit"
            }
            Self::BlockListed => {
                "choose a statement that does not use the operator-blocked construct"
            }
            Self::UnprovenSideEffect => {
                "use only relations and functions whose read-only closure can be proven"
            }
            Self::OperatorOnlyStatement => {
                "use the authenticated operator workflow; never submit this as agent SQL"
            }
            Self::PolicyDenied => {
                "use an object and statement allowed by the active profile policy"
            }
            Self::OneChildEdition => {
                "retire or merge the existing child before proposing the next linear edition"
            }
            Self::NotEditionable => {
                "stage only editionable views or PL/SQL units; plan table and data changes separately"
            }
            Self::EditionsNotEnabled => {
                "ask the database administrator to enable editions for the exact schema and object type"
            }
            Self::StagingLaneUnavailable => {
                "resolve staging connection or capacity availability, then retry oracle_change_request"
            }
            Self::UseChangeRequest => {
                "use oracle_change_request to stage and verify code in a dedicated child-edition lane"
            }
            Self::ProtectedByOls | Self::ProtectedByRas | Self::ProtectedByRedaction => {
                "use a profile authorized for the protected relation or ask the policy owner for a safe access path"
            }
            Self::SecurityFeatureVisibilityUnknown => {
                "ask the administrator to grant the minimum security-catalog visibility needed for proof"
            }
            Self::ParseCallbackUnproven => {
                "use fully parsed source and obtain a complete effect-free parse-callback proof before compiling"
            }
            Self::Other => {
                "inspect the structured refusal reason and choose a documented guarded tool"
            }
        }
    }
}

/// A sanitized optimizer-plan row attached to a query cost refusal. It carries
/// only metadata from `PLAN_TABLE` plus redacted predicate text; no bind values
/// or SQL literals should be exposed here.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OptimizerPlanRow {
    /// The `PLAN_TABLE.ID` plan-line number (`0` is the plan root).
    pub id: i64,
    /// Plan operation (`SELECT STATEMENT`, `TABLE ACCESS`, …), when available.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub operation: Option<String>,
    /// Operation options (`FULL`, `BY INDEX ROWID`, …), when available.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub options: Option<String>,
    /// Referenced object owner, when available.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub object_owner: Option<String>,
    /// Referenced object name, when available.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub object_name: Option<String>,
    /// Relative optimizer cost for this operation, or absent when unavailable.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cost: Option<i64>,
    /// Estimated rows this operation produces, or absent when unavailable.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cardinality: Option<i64>,
    /// Estimated bytes this operation produces, or absent when unavailable.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub bytes: Option<i64>,
    /// Redacted access predicate text, when available.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub access_predicates: Option<String>,
    /// Redacted filter predicate text, when available.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub filter_predicates: Option<String>,
}

/// Structured details for a pre-execution query cost refusal. This is additive
/// to the human message: agents can use it to tighten predicates or ask for a
/// smaller page without parsing prose.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QueryCostRefusal {
    /// Root-line optimizer estimate that exceeded the ceiling.
    pub estimated_cost: u64,
    /// Effective `max_query_cost` after profile and per-call ceilings were met.
    pub max_query_cost: u64,
    /// Sanitized plan rows used to make the refusal decision.
    pub plan_rows: Vec<OptimizerPlanRow>,
    /// Concrete, redacted predicate/index hints derived from the plan rows.
    pub predicate_hints: Vec<String>,
    /// Reminder that optimizer costs are relative estimates, not runtime.
    pub note: String,
}

/// The structured "why blocked + minimal safe rewrite" reason (K8) attached to
/// a refusal envelope. Additive and observational: it never changes the class
/// or the refusal, it only explains it and — where one exists — offers the
/// smallest edit that would make the statement acceptable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StructuredReason {
    /// The machine-stable cause category.
    pub category: ReasonCategory,
    /// The specific construct that triggered the refusal (a marker keyword, the
    /// matched pattern, `BEGIN/END`, …), when the guard can name it. Never
    /// contains bind values or secrets.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub offending_construct: Option<String>,
    /// The smallest rewrite that would make the statement acceptable (bind the
    /// literal, add a `WHERE`, submit statements separately, use the right
    /// level). `None` when no minimal rewrite exists — the agent should fall
    /// back to `suggested_tool`.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub minimal_rewrite: Option<String>,
    /// The operating level the statement requires, when it is a level gate.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub required_level: Option<String>,
    /// Structured optimizer-plan context for a query cost refusal.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub query_cost_refusal: Option<QueryCostRefusal>,
    /// The Arc N policy outcome (ADR 0009) when a profile policy was evaluated:
    /// `{"Deny": {reason, matched_rule_ids}}`. Carried opaquely so this crate
    /// stays free of a guard dependency, and shaped exactly as the guard emits
    /// it — which is the shape the operator console already parses, so the policy
    /// badge lights up with no client change. Absent means no policy was
    /// evaluated, which is NOT the claim that no policy applied.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub policy_tightening: Option<serde_json::Value>,
    /// Exact DB/container/edition/object key and the security catalog
    /// observation attached to an OLS/RAS/Redaction refusal.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub relation_security_observation: Option<serde_json::Value>,
}

impl StructuredReason {
    /// A reason of the given category with no extra detail yet.
    #[must_use]
    pub fn new(category: ReasonCategory) -> Self {
        Self {
            category,
            offending_construct: None,
            minimal_rewrite: None,
            required_level: None,
            query_cost_refusal: None,
            policy_tightening: None,
            relation_security_observation: None,
        }
    }

    /// Attach the Arc N policy outcome (ADR 0009) this refusal carries.
    #[must_use]
    pub fn with_policy_tightening(mut self, tightening: serde_json::Value) -> Self {
        self.policy_tightening = Some(tightening);
        self
    }

    /// Name the offending construct.
    #[must_use]
    pub fn with_offending_construct(mut self, construct: impl Into<String>) -> Self {
        self.offending_construct = Some(construct.into());
        self
    }

    /// Attach the minimal safe rewrite.
    #[must_use]
    pub fn with_minimal_rewrite(mut self, rewrite: impl Into<String>) -> Self {
        self.minimal_rewrite = Some(rewrite.into());
        self
    }

    /// Attach the required operating level.
    #[must_use]
    pub fn with_required_level(mut self, level: impl Into<String>) -> Self {
        self.required_level = Some(level.into());
        self
    }

    /// Attach structured query-cost refusal details.
    #[must_use]
    pub fn with_query_cost_refusal(mut self, detail: QueryCostRefusal) -> Self {
        self.query_cost_refusal = Some(detail);
        self
    }

    /// Attach the strict relation identity and catalog observation for a
    /// security-feature refusal.
    #[must_use]
    pub fn with_relation_security_observation(mut self, observation: serde_json::Value) -> Self {
        self.relation_security_observation = Some(observation);
        self
    }
}

/// Only a machine field identifier and cause; never the field's value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactDecisiveDetail {
    pub field: String,
    pub reason: String,
}

/// A wired advisory producer's closed field identifier and unavailable cause.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ImpactAdvisoryDetail {
    pub field: String,
    pub reason: String,
}

/// The specific output budget that stopped materialization or serialization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum OutputLimitKind {
    /// The cursor has more rows than the admitted page.
    RowLimit,
    /// The compact serialized row payload exhausted its byte budget.
    ByteLimit,
    /// The cursor's rows would exceed the admitted cell count.
    CellLimit,
    /// Another nested cursor would exceed the admitted depth.
    DepthLimit,
    /// One scalar value exceeded its signed byte budget.
    ScalarByteLimit,
    /// More DBMS_OUTPUT lines exist than the admitted capture.
    LineLimit,
    /// Oracle exhausted its bounded session output buffer.
    ServerBufferLimit,
    /// One DBMS_OUTPUT line exceeded Oracle's 32767-byte maximum.
    ServerLineLimit,
    /// The wire supplied a prefix: bytes for binary, characters for text.
    WireValueLimit,
}

/// Typed evidence of a cap; omitted values are never presented as complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OutputTruncation {
    /// Budget which stopped the channel.
    pub kind: OutputLimitKind,
    /// Admitted budget in the units named by `kind`.
    pub limit: usize,
    /// Observed size when known; `None` preserves uncertainty.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed: Option<usize>,
}

/// Result of comparing the signed package activation with current dictionary evidence.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosureDriftReason {
    /// Complete evidence differs from the accepted activation.
    Stale,
    /// The catalog could not establish fresh and valid evidence.
    Unknown,
}

/// The failing part of a package closure. Variants carry no Oracle values.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClosureComponent {
    /// A required dictionary read was unavailable or incomplete.
    Catalog,
    /// Current DB, PDB or edition.
    DatabaseIdentity,
    /// Source, validity, object identity, AUTHID or compiler settings.
    Member,
    /// A resolved dependency or synonym target.
    Dependency,
    /// A trigger installed on a mutation target.
    Trigger,
    /// Resolution of the schema qualifier.
    NameCapture,
    /// Signed execution, wrapper or callback facts.
    ExecutionPlan,
}

/// Closed, value-free audit and error detail for a quarantined tool.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustomToolQuarantine {
    /// Stale or incomplete proof.
    pub reason: ClosureDriftReason,
    /// Failing part of the proof.
    pub component: ClosureComponent,
}

/// The actionable, agent-facing error payload (plan §8.2).
///
/// `is_error` is serialized as `isError` to match the MCP tool-result shape.
/// Empty optional fields are omitted from the wire form so envelopes stay
/// terse.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ErrorEnvelope {
    /// Always `true`; marks the MCP tool result as an error.
    #[serde(rename = "isError")]
    pub is_error: bool,
    /// The machine-stable class.
    pub error_class: ErrorClass,
    /// Human/LLM-readable explanation. Never contains bind values or secrets.
    pub message: String,
    /// The originating Oracle `ORA-` code, when the error came from the DB.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ora_code: Option<i32>,
    /// The single best tool to call next.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub suggested_tool: Option<String>,
    /// Near-miss candidates (e.g. similarly-named objects) for `ObjectNotFound`.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub fuzzy_matches: Vec<String>,
    /// Ordered, concrete remediation steps an agent can follow.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub next_steps: Vec<String>,
    /// For `Busy`/`Transient`: how long to wait before retrying.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub retry_after_ms: Option<u64>,
    /// For a pinned-session queue refusal: how long this request waited before
    /// it was refused without reaching the Oracle driver.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub queued_ms: Option<u64>,
    /// The structured "why blocked + minimal safe rewrite" reason (K8), when the
    /// refusal came from the fail-closed guard. Additive; absent for non-guard
    /// errors and for older readers.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub structured_reason: Option<StructuredReason>,
    /// The failed package proof for CUSTOM_TOOL_QUARANTINED.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_tool_quarantine: Option<CustomToolQuarantine>,
    /// Why a required impact proof prevented minting or applying a grant.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub impact_decisive: Option<ImpactDecisiveDetail>,
    /// Why an opted-in advisory impact policy refused confirmation.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub impact_advisory: Option<ImpactAdvisoryDetail>,
    /// Proven fate of the statement, when the dispatch path can name it.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub statement_outcome: Option<StatementOutcome>,
    /// Proven state of an MCP cancellation request.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub cancel_outcome: Option<CancelOutcome>,
    /// The output channel cap hit by a database-side failure.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub output_truncation: Option<OutputTruncation>,
}

impl ErrorEnvelope {
    /// Construct a new envelope of the given class with a message, deriving the
    /// default suggested tool for the class.
    #[must_use]
    pub fn new(error_class: ErrorClass, message: impl Into<String>) -> Self {
        ErrorEnvelope {
            is_error: true,
            error_class,
            message: message.into(),
            ora_code: None,
            suggested_tool: error_class.default_suggested_tool().map(str::to_owned),
            fuzzy_matches: Vec::new(),
            next_steps: vec![error_class.next_action().to_owned()],
            retry_after_ms: None,
            queued_ms: None,
            structured_reason: None,
            custom_tool_quarantine: None,
            impact_decisive: None,
            impact_advisory: None,
            statement_outcome: None,
            cancel_outcome: None,
            output_truncation: None,
        }
    }

    /// Attach the originating Oracle error code.
    #[must_use]
    pub fn with_ora_code(mut self, code: i32) -> Self {
        self.ora_code = Some(code);
        self
    }

    /// Override the suggested tool.
    #[must_use]
    pub fn with_suggested_tool(mut self, tool: impl Into<String>) -> Self {
        self.suggested_tool = Some(tool.into());
        self
    }

    #[must_use]
    pub fn with_impact_decisive(
        mut self,
        field: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        self.impact_decisive = Some(ImpactDecisiveDetail {
            field: field.into(),
            reason: reason.into(),
        });
        self
    }

    #[must_use]
    pub fn with_impact_advisory(
        mut self,
        field: impl Into<String>,
        reason: impl Into<String>,
    ) -> Self {
        self.impact_advisory = Some(ImpactAdvisoryDetail {
            field: field.into(),
            reason: reason.into(),
        });
        self
    }

    /// Attach fuzzy near-miss candidates.
    #[must_use]
    pub fn with_fuzzy_matches(mut self, matches: Vec<String>) -> Self {
        self.fuzzy_matches = matches;
        self
    }

    /// Append a remediation step.
    #[must_use]
    pub fn with_next_step(mut self, step: impl Into<String>) -> Self {
        let step = step.into();
        if step.trim().is_empty() {
            return self;
        }
        if self.next_steps.len() == 1 && self.next_steps[0] == self.error_class.next_action() {
            self.next_steps.clear();
        }
        self.next_steps.push(step);
        self
    }

    /// Attach a retry-after hint (milliseconds).
    #[must_use]
    pub fn with_retry_after_ms(mut self, ms: u64) -> Self {
        self.retry_after_ms = Some(ms);
        self
    }

    /// Attach the measured pinned-session queue wait (milliseconds).
    #[must_use]
    pub fn with_queued_ms(mut self, ms: u64) -> Self {
        self.queued_ms = Some(ms);
        self
    }

    /// Attach the structured "why blocked" reason (K8).
    #[must_use]
    pub fn with_structured_reason(mut self, reason: StructuredReason) -> Self {
        if self.next_steps.len() == 1 && self.next_steps[0] == self.error_class.next_action() {
            self.next_steps[0] = reason.category.next_action().to_owned();
        }
        self.structured_reason = Some(reason);
        self
    }

    /// Attach the typed fate proven for this statement.
    #[must_use]
    pub fn with_statement_outcome(mut self, outcome: StatementOutcome) -> Self {
        self.statement_outcome = Some(outcome);
        self
    }

    /// Attach the proven cancellation result for this request.
    #[must_use]
    pub fn with_cancel_outcome(mut self, outcome: CancelOutcome) -> Self {
        self.cancel_outcome = Some(outcome);
        self
    }

    /// Render as a `serde_json::Value` for embedding in an MCP tool result.
    ///
    /// # Panics
    /// Never in practice — the envelope is composed of plain owned data that
    /// always serializes; a failure would indicate a serde bug, which we
    /// surface as a deterministic fallback object rather than unwrapping.
    #[must_use]
    pub fn to_json(&self) -> serde_json::Value {
        serde_json::to_value(self).unwrap_or_else(|_| {
            serde_json::json!({
                "isError": true,
                "error_class": "INTERNAL",
                "message": "error envelope failed to serialize",
            })
        })
    }
}

/// Parse the leading `ORA-NNNNN` code from an Oracle error message, if present.
///
/// `"ORA-00942: table or view does not exist"` → `Some(942)`.
#[must_use]
pub fn parse_ora_code(message: &str) -> Option<i32> {
    let message = message.to_ascii_uppercase();
    let idx = message.find("ORA-")?;
    let digits: String = message[idx + 4..]
        .chars()
        .take_while(char::is_ascii_digit)
        .collect();
    if digits.is_empty() {
        None
    } else {
        digits.parse::<i32>().ok()
    }
}

/// Recovery action for an Oracle error whose code has a stable retry meaning.
///
/// The connection-lost set is deliberately kept in this leaf crate so the DB
/// adapter, core retry policy, and envelope renderer cannot drift into separate
/// hand-maintained lists. It mirrors the pinned `oracledb` driver's public
/// `Error::is_connection_lost()` taxonomy; the DB adapter has a driver-seam
/// regression test that proves the two remain aligned at each driver bump.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OracleRetryAction {
    /// The error is deterministic or the connection state is not suitable for
    /// an automatic replay.
    Never,
    /// The connection remains usable; an idempotent read may run again on the
    /// same session.
    RetrySameConnection,
    /// The underlying session/socket is gone; discard it and reconnect before
    /// replaying an idempotent read.
    ReconnectThenRetry,
}

/// The pinned driver's connection-lost Oracle-code set.
///
/// This mirrors the pinned driver's `Error::is_connection_lost()` set for
/// server errors. Raw I/O and driver `ConnectionClosed` errors are classified by the
/// DB adapter directly, because they have no Oracle code.
pub const CONNECTION_LOST_ORA_CODES: &[i32] = &[
    28, 1012, 1041, 1089, 2396, 3113, 3114, 3135, 12537, 12547, 12570, 28511,
];

/// Driver transient codes that are safe to retry on the same connection for an
/// idempotent read.
const RETRY_SAME_CONNECTION_ORA_CODES: &[i32] = &[
    54, 60, 104, 257, 12516, 12520, 12526, 12528, 1466, 30006, 51535,
];

/// Oracle package-state reset: the session remains connected, and a plain
/// re-call may succeed after Oracle discards package state.
const PACKAGE_STATE_RESET_ORA_CODE: i32 = 4068;

/// Return the safe retry action for a parsed Oracle error code.
#[must_use]
pub fn oracle_retry_action(code: i32) -> OracleRetryAction {
    if CONNECTION_LOST_ORA_CODES.contains(&code) {
        OracleRetryAction::ReconnectThenRetry
    } else if RETRY_SAME_CONNECTION_ORA_CODES.contains(&code)
        || code == PACKAGE_STATE_RESET_ORA_CODE
    {
        OracleRetryAction::RetrySameConnection
    } else {
        OracleRetryAction::Never
    }
}

/// Return the retry action encoded in an Oracle error message, if present.
#[must_use]
pub fn oracle_retry_action_from_message(message: &str) -> OracleRetryAction {
    parse_ora_code(message).map_or(OracleRetryAction::Never, oracle_retry_action)
}

/// Map a numeric Oracle error code to its [`ErrorClass`].
///
/// Conservative by design: anything not explicitly recognised falls to
/// [`ErrorClass::Internal`] (an honest "we don't classify this yet") rather
/// than guessing a friendlier class.
#[must_use]
pub fn classify_ora_code(code: i32) -> ErrorClass {
    match code {
        // Object resolution (handled before the 900..=999 syntax range so
        // ORA-00942 classifies as a missing object, not a syntax error).
        942 | 4043 | 31603 => ErrorClass::ObjectNotFound,
        // ORA-01555 means the read's undo snapshot is no longer available.
        // It is a retryable data-retention condition, not a dead connection.
        1555 => ErrorClass::SnapshotTooOld,
        // Privilege / authentication — all TERMINAL (never auto-retried; not in
        // the shared retry taxonomy), so a wrong password or a locked account
        // can never drive a reconnect loop that locks the account harder.
        //   1031 insufficient privileges · 1017 invalid credential · 1045 no
        //   CREATE SESSION · 28009 must connect AS SYSDBA/SYSOPER.
        // Account/password lifecycle (multi-pass 2026-07): these previously fell
        // through to Internal and were rewritten on the connect path to
        // `ConnectionFailed` with "verify the connect string … reconnect" —
        // confidently WRONG guidance (a reconnect never clears a locked account or
        // an expired password; a DBA unlock / password change is required).
        // Classifying them as a terminal auth failure stops the misdirection and
        // keeps them non-retryable; the raw `ORA-2800x`/`ORA-01005` message (e.g.
        // "the account is locked") is still surfaced verbatim so the agent /
        // operator sees the real cause.
        //   28000 account locked · 28001 password expired · 28002 grace period ·
        //   28011 password will expire soon · 1005 null password given.
        1031 | 1017 | 1045 | 28009 | 28000 | 28001 | 28002 | 28011 | 1005 => {
            ErrorClass::InsufficientPrivilege
        }
        // Read-only transaction violation (SET TRANSACTION READ ONLY, §6.3).
        1456 | 16000 => ErrorClass::ForbiddenStatement,
        // Bind-shape family. These say the statement text and the bind vector
        // disagree; the session that reported them is by definition alive,
        // because the server had to parse the statement to complain. Left
        // unclassified they fell to the `DbError::Query` fallback below, which
        // calls an unknown ORA code a connection failure and suggests
        // `oracle_connection_info` — the same confidently-wrong misdirection
        // the account-lifecycle codes above were reclassified to stop. It cost
        // real time: a dictionary tool with one bind too few read as a dead
        // 23ai session nine seconds after an unrelated refusal.
        //   1006 bind variable does not exist · 1008 not all variables bound ·
        //   1036 illegal variable name/number.
        1006 | 1008 | 1036 => ErrorClass::InvalidArguments,
        // Driver-classified connection loss, retry-in-place conditions, and an
        // Oracle package-state reset are transient for idempotent reads. The
        // retry action (fresh connection vs same connection) is carried by
        // `oracle_retry_action`, not inferred from this envelope class alone.
        code if !matches!(oracle_retry_action(code), OracleRetryAction::Never) => {
            ErrorClass::Transient
        }
        // Listener/session failures detected before a usable session exists.
        // These need an operator/configuration correction; they are not safe
        // in-session retries under the driver's taxonomy.
        12514 | 12541 | 12543 | 12170 => ErrorClass::ConnectionFailed,
        // Listener / session limits — admission backpressure.
        12519 | 18 | 20 => ErrorClass::Busy,
        // Syntax / parse family (942 already matched above).
        900..=999 => ErrorClass::SyntaxError,
        // Anything else from Oracle: not yet classified — honest Internal.
        _ => ErrorClass::Internal,
    }
}

/// Build an agent-facing envelope from a raw Oracle error message, classifying
/// the `ORA-` code and seeding the default suggested tool.
#[must_use]
pub fn envelope_from_oracle_message(message: &str) -> ErrorEnvelope {
    match parse_ora_code(message) {
        Some(code) => {
            let class = classify_ora_code(code);
            ErrorEnvelope::new(class, message.to_owned()).with_ora_code(code)
        }
        None => ErrorEnvelope::new(ErrorClass::Internal, message.to_owned()),
    }
}

/// Library-side error type for `?`-propagation across the `oraclemcp` core.
///
/// Distinct from [`ErrorEnvelope`]: this is the internal `Result` error;
/// [`OracleMcpError::into_envelope`] renders the agent-facing shape at the
/// tool boundary.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum OracleMcpError {
    /// A raw Oracle driver/DB error (its `ORA-` code is parsed on conversion).
    #[error("oracle error: {0}")]
    Oracle(String),
    /// A referenced object was not found; carries near-miss candidates.
    #[error("object not found: {name}")]
    ObjectNotFound {
        /// The object the caller asked for.
        name: String,
        /// Near-miss candidates for the agent to consider.
        fuzzy_matches: Vec<String>,
    },
    /// The connected user lacks a required privilege.
    #[error("insufficient privilege: {0}")]
    InsufficientPrivilege(String),
    /// The statement failed the fail-closed classifier.
    #[error("statement refused by guard: {0}")]
    ForbiddenStatement(String),
    /// Required operating level exceeds the current level.
    #[error("operating level too low: {0}")]
    OperatingLevelTooLow(String),
    /// A human step-up confirmation is required.
    #[error("challenge required: {0}")]
    ChallengeRequired(String),
    /// Live runtime state (e.g. an Oracle connection) is required.
    #[error("runtime state required: {0}")]
    RuntimeStateRequired(String),
    /// Admission control rejected the call.
    #[error("server busy")]
    Busy {
        /// Suggested wait before retrying.
        retry_after_ms: u64,
    },
    /// Invalid request arguments.
    #[error("invalid arguments: {0}")]
    InvalidArguments(String),
    /// A policy denied the call.
    #[error("policy denied: {0}")]
    PolicyDenied(String),
    /// An internal error.
    #[error("internal error: {0}")]
    Internal(String),
}

impl OracleMcpError {
    /// Render the agent-facing [`ErrorEnvelope`].
    #[must_use]
    pub fn into_envelope(self) -> ErrorEnvelope {
        match self {
            OracleMcpError::Oracle(msg) => envelope_from_oracle_message(&msg),
            OracleMcpError::ObjectNotFound {
                name,
                fuzzy_matches,
            } => ErrorEnvelope::new(
                ErrorClass::ObjectNotFound,
                format!("object not found: {name}"),
            )
            .with_fuzzy_matches(fuzzy_matches),
            OracleMcpError::InsufficientPrivilege(msg) => {
                ErrorEnvelope::new(ErrorClass::InsufficientPrivilege, msg)
            }
            OracleMcpError::ForbiddenStatement(msg) => {
                ErrorEnvelope::new(ErrorClass::ForbiddenStatement, msg)
            }
            OracleMcpError::OperatingLevelTooLow(msg) => {
                ErrorEnvelope::new(ErrorClass::OperatingLevelTooLow, msg)
                    .with_next_step("call oracle_set_session_level with the requested target level")
            }
            OracleMcpError::ChallengeRequired(msg) => {
                ErrorEnvelope::new(ErrorClass::ChallengeRequired, msg)
            }
            OracleMcpError::RuntimeStateRequired(msg) => {
                ErrorEnvelope::new(ErrorClass::RuntimeStateRequired, msg)
            }
            OracleMcpError::Busy { retry_after_ms } => {
                ErrorEnvelope::new(ErrorClass::Busy, "server busy")
                    .with_retry_after_ms(retry_after_ms)
            }
            OracleMcpError::InvalidArguments(msg) => {
                ErrorEnvelope::new(ErrorClass::InvalidArguments, msg)
            }
            OracleMcpError::PolicyDenied(msg) => ErrorEnvelope::new(ErrorClass::PolicyDenied, msg),
            OracleMcpError::Internal(msg) => ErrorEnvelope::new(ErrorClass::Internal, msg),
        }
    }
}

/// Convenience alias for fallible `oraclemcp` core operations.
pub type Result<T> = std::result::Result<T, OracleMcpError>;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_caps_roundtrip_without_inventing_an_observed_size() {
        let mut error = ErrorEnvelope::new(
            ErrorClass::RuntimeStateRequired,
            "bounded output unavailable",
        );
        assert!(
            serde_json::to_value(&error)
                .unwrap()
                .get("output_truncation")
                .is_none()
        );
        for (kind, wire, limit) in [
            (
                OutputLimitKind::ServerBufferLimit,
                "SERVER_BUFFER_LIMIT",
                2_000,
            ),
            (
                OutputLimitKind::ServerLineLimit,
                "SERVER_LINE_LIMIT",
                32_767,
            ),
            (OutputLimitKind::WireValueLimit, "WIRE_VALUE_LIMIT", 32_767),
        ] {
            error.output_truncation = Some(OutputTruncation {
                kind,
                limit,
                observed: None,
            });
            let value = serde_json::to_value(&error).unwrap();
            assert_eq!(
                value["output_truncation"],
                serde_json::json!({"kind":wire,"limit":limit})
            );
            assert_eq!(
                serde_json::from_value::<ErrorEnvelope>(value).unwrap(),
                error
            );
        }
    }

    #[test]
    fn operator_only_statement_reason_has_stable_wire_name() {
        assert_eq!(
            serde_json::to_string(&ReasonCategory::OperatorOnlyStatement)
                .expect("reason category serializes"),
            "\"OPERATOR_ONLY_STATEMENT\""
        );
    }

    #[test]
    fn editions_not_enabled_reason_has_stable_wire_name() {
        assert_eq!(
            serde_json::to_string(&ReasonCategory::EditionsNotEnabled)
                .expect("reason category serializes"),
            "\"EDITIONS_NOT_ENABLED\""
        );
    }

    #[test]
    fn parse_ora_code_extracts_leading_code() {
        assert_eq!(
            parse_ora_code("ORA-00942: table or view does not exist"),
            Some(942)
        );
        assert_eq!(
            parse_ora_code("foo ORA-1031: insufficient privileges"),
            Some(1031)
        );
        assert_eq!(
            parse_ora_code("ora-03113: end-of-file on communication channel"),
            Some(3113)
        );
        assert_eq!(parse_ora_code("no oracle code here"), None);
        assert_eq!(parse_ora_code("ORA-: malformed"), None);
    }

    #[test]
    fn classify_known_codes() {
        assert_eq!(classify_ora_code(942), ErrorClass::ObjectNotFound);
        assert_eq!(classify_ora_code(4043), ErrorClass::ObjectNotFound);
        assert_eq!(classify_ora_code(31603), ErrorClass::ObjectNotFound);
        assert_eq!(classify_ora_code(1031), ErrorClass::InsufficientPrivilege);
        assert_eq!(classify_ora_code(1456), ErrorClass::ForbiddenStatement);
        assert_eq!(classify_ora_code(3113), ErrorClass::Transient);
        assert_eq!(classify_ora_code(12519), ErrorClass::Busy);
        assert_eq!(classify_ora_code(923), ErrorClass::SyntaxError);
        assert_eq!(classify_ora_code(1466), ErrorClass::Transient);
        assert_eq!(classify_ora_code(1555), ErrorClass::SnapshotTooOld);
        assert!(classify_ora_code(1555).is_retryable());
        assert_eq!(classify_ora_code(7777), ErrorClass::Internal);
    }

    #[test]
    fn retry_actions_keep_connection_loss_and_package_reset_distinct() {
        for code in CONNECTION_LOST_ORA_CODES {
            assert_eq!(
                oracle_retry_action(*code),
                OracleRetryAction::ReconnectThenRetry,
                "ORA-{code:05} must discard and reconnect before retry"
            );
            assert_eq!(classify_ora_code(*code), ErrorClass::Transient);
        }
        assert_eq!(
            oracle_retry_action(4068),
            OracleRetryAction::RetrySameConnection,
            "ORA-04068 resets package state but does not kill the session"
        );
        assert_eq!(classify_ora_code(4068), ErrorClass::Transient);
        assert_eq!(
            oracle_retry_action(1466),
            OracleRetryAction::RetrySameConnection
        );
        for code in [12514, 12541, 12543, 12170] {
            assert_eq!(oracle_retry_action(code), OracleRetryAction::Never);
            assert_eq!(classify_ora_code(code), ErrorClass::ConnectionFailed);
        }
        assert_eq!(oracle_retry_action(942), OracleRetryAction::Never);
    }

    #[test]
    fn account_lifecycle_codes_are_terminal_auth_not_retryable_connection_failures() {
        // multi-pass 2026-07: these must classify as a terminal auth failure, NOT
        // fall to Internal (which the connect path rewrites to a retry-oriented
        // ConnectionFailed with reconnect guidance). They must never be retryable.
        for code in [28000, 28001, 28002, 28011, 1005, 1017, 1045, 28009] {
            let class = classify_ora_code(code);
            assert_eq!(
                class,
                ErrorClass::InsufficientPrivilege,
                "ORA-{code:05} must be a terminal auth failure"
            );
            assert!(
                !class.is_retryable(),
                "auth failure ORA-{code:05} must never be retryable (no lockout amplification)"
            );
            // And never mis-guides the agent to reconnect.
            assert_eq!(class.default_suggested_tool(), None);
        }
        // A raw locked-account message classifies end-to-end without misdirection.
        let env = envelope_from_oracle_message("ORA-28000: the account is locked");
        assert_eq!(env.error_class, ErrorClass::InsufficientPrivilege);
        assert_eq!(env.ora_code, Some(28000));
    }

    #[test]
    fn bind_shape_codes_are_never_reported_as_a_broken_connection() {
        // A server that answers ORA-01008 has parsed the statement, so the
        // session is alive by construction. Calling this a connection failure
        // sent a reader looking for a dead 23ai session when the real defect
        // was a dictionary statement one bind short.
        for code in [1006, 1008, 1036] {
            let class = classify_ora_code(code);
            assert_eq!(
                class,
                ErrorClass::InvalidArguments,
                "ORA-{code:05} is a statement/bind shape error, not a transport failure"
            );
            assert_ne!(class, ErrorClass::ConnectionFailed);
            assert!(
                !class.is_retryable(),
                "ORA-{code:05} cannot be fixed by retrying the same statement"
            );
        }
        let env = envelope_from_oracle_message(
            "ORA-01008: value for bind variable placeholder was not provided",
        );
        assert_eq!(env.error_class, ErrorClass::InvalidArguments);
        assert_eq!(env.ora_code, Some(1008));
        // The point of the reclassification: no "go look at your connection".
        assert_ne!(
            env.suggested_tool.as_deref(),
            Some("oracle_connection_info"),
        );
    }

    #[test]
    fn object_not_found_envelope_golden() {
        let env = ErrorEnvelope::new(ErrorClass::ObjectNotFound, "object not found: EMPLOYES")
            .with_ora_code(942)
            .with_fuzzy_matches(vec!["EMPLOYEES".to_owned(), "EMPLOYEE".to_owned()]);
        let json = serde_json::to_value(&env).expect("serialize");
        assert_eq!(json["isError"], serde_json::json!(true));
        assert_eq!(json["error_class"], serde_json::json!("OBJECT_NOT_FOUND"));
        assert_eq!(json["ora_code"], serde_json::json!(942));
        assert_eq!(
            json["suggested_tool"],
            serde_json::json!("oracle_schema_inspect")
        );
        assert_eq!(
            json["fuzzy_matches"],
            serde_json::json!(["EMPLOYEES", "EMPLOYEE"])
        );
        // Every public refusal construction carries a canonical safe action.
        assert_eq!(
            json["next_steps"],
            serde_json::json!([ErrorClass::ObjectNotFound.next_action()])
        );
        assert!(json.get("retry_after_ms").is_none());
        assert!(json.get("statement_outcome").is_none());
    }

    #[test]
    fn not_started_outcome_round_trips_on_refusal_envelope() {
        let envelope = ErrorEnvelope::new(
            ErrorClass::OperatingLevelTooLow,
            "write refused before database I/O",
        )
        .with_statement_outcome(StatementOutcome::NotStarted);
        let wire = envelope.to_json();
        assert_eq!(wire["statement_outcome"], "not_started");
        let decoded: ErrorEnvelope = serde_json::from_value(wire).expect("typed envelope");
        assert_eq!(
            decoded.statement_outcome,
            Some(StatementOutcome::NotStarted)
        );
    }

    /// Every `OracleMcpError` variant besides `Busy` and `Oracle` (both covered
    /// elsewhere) had zero coverage of its `into_envelope()` mapping: the only
    /// production caller of this type constructs `Busy` exclusively (admission
    /// control), so a wrong `ErrorClass` on any other arm — e.g. `ForbiddenStatement`
    /// silently mapping to `Internal`, or `LeaseRequired`/`OperatingLevelTooLow`
    /// losing their `with_next_step` guidance — would have passed every existing
    /// test in the workspace. Pin the exact class and, where the variant attaches
    /// one, the next-step guidance for each remaining arm.
    #[test]
    fn every_oracle_mcp_error_variant_maps_to_its_documented_class() {
        let object_not_found = OracleMcpError::ObjectNotFound {
            name: "EMPLOYES".to_owned(),
            fuzzy_matches: vec!["EMPLOYEES".to_owned()],
        }
        .into_envelope();
        assert_eq!(object_not_found.error_class, ErrorClass::ObjectNotFound);
        assert_eq!(object_not_found.fuzzy_matches, vec!["EMPLOYEES".to_owned()]);

        let insufficient_privilege =
            OracleMcpError::InsufficientPrivilege("ORA-01031".to_owned()).into_envelope();
        assert_eq!(
            insufficient_privilege.error_class,
            ErrorClass::InsufficientPrivilege
        );

        let forbidden =
            OracleMcpError::ForbiddenStatement("multi-statement batch".to_owned()).into_envelope();
        assert_eq!(forbidden.error_class, ErrorClass::ForbiddenStatement);

        let level_too_low =
            OracleMcpError::OperatingLevelTooLow("needs READ_WRITE".to_owned()).into_envelope();
        assert_eq!(level_too_low.error_class, ErrorClass::OperatingLevelTooLow);
        assert!(
            level_too_low
                .next_steps
                .iter()
                .any(|step| step.contains("oracle_set_session_level"))
        );

        let challenge =
            OracleMcpError::ChallengeRequired("confirm the DDL".to_owned()).into_envelope();
        assert_eq!(challenge.error_class, ErrorClass::ChallengeRequired);

        let runtime_state =
            OracleMcpError::RuntimeStateRequired("no live connection".to_owned()).into_envelope();
        assert_eq!(runtime_state.error_class, ErrorClass::RuntimeStateRequired);

        let invalid_args =
            OracleMcpError::InvalidArguments("k must be in 1..=100".to_owned()).into_envelope();
        assert_eq!(invalid_args.error_class, ErrorClass::InvalidArguments);

        let policy_denied =
            OracleMcpError::PolicyDenied("profile policy denied it".to_owned()).into_envelope();
        assert_eq!(policy_denied.error_class, ErrorClass::PolicyDenied);

        let internal =
            OracleMcpError::Internal("unexpected join failure".to_owned()).into_envelope();
        assert_eq!(internal.error_class, ErrorClass::Internal);
    }

    #[test]
    fn busy_envelope_carries_retry_after() {
        let env = OracleMcpError::Busy {
            retry_after_ms: 250,
        }
        .into_envelope();
        let json = serde_json::to_value(&env).expect("serialize");
        assert_eq!(json["error_class"], serde_json::json!("BUSY"));
        assert_eq!(json["retry_after_ms"], serde_json::json!(250));
    }

    #[test]
    fn flashback_error_classes_have_stable_wire_names_and_are_not_retryable() {
        for (class, wire) in [
            (
                ErrorClass::FlashbackRetentionExceeded,
                "FLASHBACK_RETENTION_EXCEEDED",
            ),
            (
                ErrorClass::FlashbackDefinitionChanged,
                "FLASHBACK_DEFINITION_CHANGED",
            ),
            (
                ErrorClass::FlashbackNotFlashbackable,
                "FLASHBACK_NOT_FLASHBACKABLE",
            ),
            (
                ErrorClass::FlashbackCapabilityUnavailable,
                "FLASHBACK_CAPABILITY_UNAVAILABLE",
            ),
        ] {
            let env = ErrorEnvelope::new(class, "flashback refused");
            let json = serde_json::to_value(&env).expect("serialize");
            assert_eq!(json["error_class"], serde_json::json!(wire));
            assert!(
                !class.is_retryable(),
                "{wire} is a terminal input/snapshot limitation, not a same-call retry"
            );
            assert_eq!(class.default_suggested_tool(), None);
        }
    }

    #[test]
    fn oracle_message_roundtrips_through_envelope() {
        let env = OracleMcpError::Oracle("ORA-00942: table or view does not exist".to_owned())
            .into_envelope();
        assert_eq!(env.error_class, ErrorClass::ObjectNotFound);
        assert_eq!(env.ora_code, Some(942));
        assert_eq!(env.suggested_tool.as_deref(), Some("oracle_schema_inspect"));
    }

    #[test]
    fn dbms_metadata_missing_object_is_not_a_connection_failure() {
        let env = envelope_from_oracle_message(
            "ORA-31603: object \"MISSING_TABLE\" of type TABLE not found in schema \"APP\"",
        );
        assert_eq!(env.error_class, ErrorClass::ObjectNotFound);
        assert_eq!(env.ora_code, Some(31603));
        assert_eq!(env.suggested_tool.as_deref(), Some("oracle_schema_inspect"));
    }

    #[test]
    fn envelope_serde_roundtrip_is_stable() {
        let env = ErrorEnvelope::new(
            ErrorClass::LeaseRequired,
            "stateful HTTP dispatch requires an MCP-session-bound lane context",
        )
        .with_next_step("initialize the Streamable HTTP session before calling tools");
        let json = serde_json::to_string(&env).expect("serialize");
        let back: ErrorEnvelope = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(env, back);
    }

    #[test]
    fn impact_decisive_details_roundtrip_and_absent_details_are_omitted() {
        for class in [
            ErrorClass::ImpactDecisiveUnavailable,
            ErrorClass::ImpactDecisiveTruncated,
        ] {
            let envelope = ErrorEnvelope::new(class, "required facts are incomplete")
                .with_impact_decisive("dependents", "timeout");
            let value = serde_json::to_value(&envelope).unwrap();
            assert_eq!(
                value["impact_decisive"],
                serde_json::json!({"field":"dependents", "reason":"timeout"})
            );
            assert_eq!(
                serde_json::from_value::<ErrorEnvelope>(value).unwrap(),
                envelope
            );
        }
        let plain =
            serde_json::to_value(ErrorEnvelope::new(ErrorClass::Timeout, "deadline")).unwrap();
        assert!(plain.get("impact_decisive").is_none());
    }

    #[test]
    fn impact_advisory_detail_and_rate_retry_hint_roundtrip() {
        let advisory = ErrorEnvelope::new(
            ErrorClass::ImpactAdvisoryUnavailable,
            "wired producer unavailable",
        )
        .with_impact_advisory("cost", "read_only_txn")
        .with_statement_outcome(StatementOutcome::NotStarted);
        let value = serde_json::to_value(&advisory).unwrap();
        assert_eq!(value["error_class"], "IMPACT_ADVISORY_UNAVAILABLE");
        assert_eq!(
            value["impact_advisory"],
            serde_json::json!({"field":"cost","reason":"read_only_txn"})
        );
        assert!(value.get("impact_decisive").is_none());
        assert_eq!(
            serde_json::from_value::<ErrorEnvelope>(value).unwrap(),
            advisory
        );
        let rate = ErrorEnvelope::new(ErrorClass::RateLimited, "preview rate exceeded")
            .with_retry_after_ms(2000)
            .with_statement_outcome(StatementOutcome::NotStarted);
        let value = serde_json::to_value(&rate).unwrap();
        assert_eq!(value["error_class"], "RATE_LIMITED");
        assert_eq!(value["retry_after_ms"], 2000);
        assert!(value.get("impact_advisory").is_none());
        assert_eq!(
            serde_json::from_value::<ErrorEnvelope>(value).unwrap(),
            rate
        );
    }

    #[test]
    fn structured_reason_roundtrips_and_omits_empty_fields() {
        let env = ErrorEnvelope::new(ErrorClass::OperatingLevelTooLow, "needs a higher level")
            .with_structured_reason(
                StructuredReason::new(ReasonCategory::RequiresHigherLevel)
                    .with_required_level("READ_WRITE")
                    .with_minimal_rewrite("run this at operating level READ_WRITE"),
            );
        let json = serde_json::to_value(&env).expect("serialize");
        assert_eq!(
            json["structured_reason"]["category"],
            serde_json::json!("REQUIRES_HIGHER_LEVEL")
        );
        assert_eq!(
            json["structured_reason"]["required_level"],
            serde_json::json!("READ_WRITE")
        );
        // offending_construct is None -> omitted from the wire form.
        assert!(
            json["structured_reason"]
                .get("offending_construct")
                .is_none()
        );
        let back: ErrorEnvelope = serde_json::from_value(json).expect("deserialize");
        assert_eq!(env, back);
    }

    #[test]
    fn structured_reason_carries_query_cost_refusal_details() {
        let env = ErrorEnvelope::new(ErrorClass::PolicyDenied, "estimated cost too high")
            .with_structured_reason(
                StructuredReason::new(ReasonCategory::CostBudgetExceeded).with_query_cost_refusal(
                    QueryCostRefusal {
                        estimated_cost: 190_000,
                        max_query_cost: 50_000,
                        plan_rows: vec![OptimizerPlanRow {
                            id: 1,
                            operation: Some("TABLE ACCESS".to_owned()),
                            options: Some("FULL".to_owned()),
                            object_owner: Some("APP".to_owned()),
                            object_name: Some("ORDERS".to_owned()),
                            cost: Some(190_000),
                            cardinality: Some(1_000_000),
                            bytes: Some(64_000_000),
                            access_predicates: None,
                            filter_predicates: Some("\"STATUS\"='<redacted>'".to_owned()),
                        }],
                        predicate_hints: vec![
                            "line 1 TABLE ACCESS FULL on APP.ORDERS has filter predicates; tighten a selective predicate or add/support an index for that predicate"
                                .to_owned(),
                        ],
                        note: "optimizer estimate, not runtime".to_owned(),
                    },
                ),
            );

        let json = serde_json::to_value(&env).expect("serialize");
        assert_eq!(
            json["structured_reason"]["category"],
            serde_json::json!("COST_BUDGET_EXCEEDED")
        );
        assert_eq!(
            json["structured_reason"]["query_cost_refusal"]["estimated_cost"],
            serde_json::json!(190_000)
        );
        assert_eq!(
            json["structured_reason"]["query_cost_refusal"]["plan_rows"][0]["filter_predicates"],
            serde_json::json!("\"STATUS\"='<redacted>'")
        );
        let back: ErrorEnvelope = serde_json::from_value(json).expect("deserialize");
        assert_eq!(env, back);
    }

    #[test]
    fn relation_security_refusal_carries_observation_and_strict_key() {
        let observation = serde_json::json!({
            "key": {
                "dbid": "synthetic-db",
                "container": "SYNTHETIC_PDB",
                "edition": "ORA$BASE",
                "owner": "APP",
                "name": "SYNTHETIC_TABLE",
                "object_id": 42,
                "object_edition": null
            },
            "ols": "absent",
            "ras": "absent",
            "redaction": "protected"
        });
        let envelope = ErrorEnvelope::new(
            ErrorClass::ForbiddenStatement,
            "read refused by Data Redaction policy",
        )
        .with_structured_reason(
            StructuredReason::new(ReasonCategory::ProtectedByRedaction)
                .with_offending_construct("protected_by_redaction")
                .with_relation_security_observation(observation.clone()),
        );

        let json = serde_json::to_value(&envelope).expect("serialize");
        assert_eq!(
            json["structured_reason"]["category"],
            serde_json::json!("PROTECTED_BY_REDACTION")
        );
        assert_eq!(
            json["structured_reason"]["offending_construct"],
            serde_json::json!("protected_by_redaction")
        );
        assert_eq!(
            json["structured_reason"]["relation_security_observation"],
            observation
        );
        let decoded: ErrorEnvelope = serde_json::from_value(json).expect("decode");
        assert_eq!(decoded, envelope);
    }

    #[test]
    fn relation_security_reason_categories_have_stable_wire_names() {
        for (category, expected) in [
            (ReasonCategory::ProtectedByOls, "PROTECTED_BY_OLS"),
            (ReasonCategory::ProtectedByRas, "PROTECTED_BY_RAS"),
            (
                ReasonCategory::ProtectedByRedaction,
                "PROTECTED_BY_REDACTION",
            ),
            (
                ReasonCategory::SecurityFeatureVisibilityUnknown,
                "SECURITY_FEATURE_VISIBILITY_UNKNOWN",
            ),
        ] {
            let value = serde_json::to_value(StructuredReason::new(category)).expect("serialize");
            assert_eq!(value["category"], serde_json::json!(expected));
        }
    }

    #[test]
    fn structured_reason_absent_by_default() {
        let env = ErrorEnvelope::new(ErrorClass::ObjectNotFound, "missing");
        let json = serde_json::to_value(&env).expect("serialize");
        assert!(
            json.get("structured_reason").is_none(),
            "non-guard envelopes carry no structured reason"
        );
    }

    #[test]
    fn retryability_matches_class() {
        assert!(ErrorClass::RateLimited.is_retryable());
        assert!(!ErrorClass::ImpactAdvisoryUnavailable.is_retryable());
        assert!(ErrorClass::Busy.is_retryable());
        assert!(ErrorClass::AtCapacity.is_retryable());
        assert!(ErrorClass::Transient.is_retryable());
        assert!(!ErrorClass::ObjectNotFound.is_retryable());
        assert!(!ErrorClass::ForbiddenStatement.is_retryable());
    }

    #[test]
    fn every_error_class_has_next_action() {
        for class in ErrorClass::ALL {
            assert!(!class.next_action().trim().is_empty(), "{class:?}");
            assert!(!class.meaning().trim().is_empty(), "{class:?}");
            assert!(!class.typical_cause().trim().is_empty(), "{class:?}");
        }
    }

    #[test]
    fn every_reason_category_has_next_action() {
        for category in ReasonCategory::ALL {
            assert!(!category.next_action().trim().is_empty(), "{category:?}");
            assert!(!category.meaning().trim().is_empty(), "{category:?}");
            assert!(!category.typical_cause().trim().is_empty(), "{category:?}");
        }
    }

    #[test]
    fn blank_remediation_preserves_a_safe_next_action() {
        for blank in ["", " \n\t"] {
            for class in ErrorClass::ALL {
                let envelope = ErrorEnvelope::new(class, "synthetic refusal").with_next_step(blank);
                assert_eq!(envelope.next_steps, [class.next_action()], "{class:?}");
            }
            for category in ReasonCategory::ALL {
                let envelope =
                    ErrorEnvelope::new(ErrorClass::ForbiddenStatement, "synthetic refusal")
                        .with_structured_reason(StructuredReason::new(category))
                        .with_next_step(blank);
                assert_eq!(
                    envelope.next_steps,
                    [category.next_action()],
                    "{category:?}"
                );
            }
            let envelope = ErrorEnvelope::new(ErrorClass::InvalidArguments, "synthetic refusal")
                .with_next_step("supply the documented required argument")
                .with_next_step(blank);
            assert_eq!(
                envelope.next_steps,
                ["supply the documented required argument"]
            );
        }
    }

    #[test]
    fn refusal_envelopes_never_have_empty_next_steps() {
        for class in ErrorClass::ALL {
            assert!(
                !ErrorEnvelope::new(class, "synthetic refusal")
                    .next_steps
                    .is_empty(),
                "{class:?}"
            );
        }
        for category in ReasonCategory::ALL {
            let envelope = ErrorEnvelope::new(ErrorClass::ForbiddenStatement, "synthetic refusal")
                .with_structured_reason(StructuredReason::new(category));
            assert_eq!(envelope.next_steps, [category.next_action()]);
        }
    }
}
