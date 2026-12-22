//! The synchronous tool dispatcher wiring the advertised read-only tool surface
//! ([`crate::registry`]) to the engine-free `oraclemcp-db` dictionary ops.
//!
//! [`OracleDispatcher`] implements [`oraclemcp_core::ToolDispatch`]: the server
//! passes an explicit Asupersync [`Cx`](asupersync::Cx) at the dispatch boundary.
//! The DB-facing work remains synchronous for this slice and guards the single
//! connection with a `std::sync::Mutex`. Every arm deserializes a small args
//! struct, runs the matching `oraclemcp_db` op against the connection, and maps
//! the result to JSON; a [`oraclemcp_db::DbError`] becomes the agent-facing
//! [`ErrorEnvelope`] via `DbError::into_envelope`. The `oracle_capabilities`
//! discovery tool is answered by the server itself and never reaches here.

use std::collections::{HashMap, HashSet};
use std::future::Future;
use std::path::PathBuf;
use std::pin::Pin;
use std::sync::{Arc, LazyLock, Mutex as SyncMutex};
use std::time::{Duration, Instant};

use arrow_array::{ArrayRef, RecordBatch, StringArray};
use arrow_schema::{DataType, Field, Schema};
use base64::Engine;

#[path = "../refusal_corpus.rs"]
mod refusal_corpus;

use crate::cost_budget::{
    QueryCostBudgetAdmission, QueryCostBudgetStore, QueryCostBudgetStoreError,
};
use crate::masking_salts::{MaskingSaltLoadError, load_active_profile_masking_salt};
pub use refusal_corpus::CustomToolSignatureFailure;
use refusal_corpus::RefusalCorpusWriter;

use asupersync::combinator::try_commit_section;
use asupersync::sync::Mutex as AsyncMutex;
use asupersync::{CancelReason, Cx, Outcome, Time};
use oraclemcp_audit::{
    AuditCancel, AuditDecision, AuditEntryDraft, AuditFailureCause, AuditOutcome,
    AuditResultMaskingAction, AuditResultMaskingCertificate, AuditResultMaskingColumnDecision,
    AuditResultMaskingSource, AuditSubject, Auditor, DbEvidence,
};
use oraclemcp_auth::apply_oauth_scopes;
use oraclemcp_config::{
    ConfigReloadPlan, ConnectionProfile, CumulativeQueryCostBudgetConfig, OracleMcpConfig,
    ProfileMetadata, ReloadProfileAction, ReloadProfileReason,
};
use oraclemcp_core::{
    CLEANUP_POLL_QUOTA, ConnectionStatus, CustomToolCatalog, DEFAULT_REQUEST_TIMEOUT,
    DispatchCloseFuture, DispatchCloseReason, DispatchContext, DispatchFuture, McpSurfaceDetail,
    McpSurfaceFuture, McpSurfaceState, McpToolCatalogSnapshot, RequestBudget, ToolBody,
    ToolDispatch, ToolRegistry, ToolStreamFrame, ToolStreamSender, WriteIntent, WriteIntentDetails,
    WriteIntentError, WriteIntentLog, WriteIntentOutcome, bind_params, narrow_to_read_path,
    sign_token, verify_token,
};
use oraclemcp_db::{
    AsOf, CatalogInvalidation, CatalogQueryId, DbError, DbRequestQuota, DbmsOutput,
    FlashbackRefusalKind, HardParseEffectClosureV1, IncomparableMaskedColumn,
    MaskComparabilityBreak, OracleBackend, OracleBind, OracleCatalogResolverCache,
    OracleConnection, OracleConnectionInfo, OracleRow, PdbIdentityScope, PlanCostEstimate,
    PlanStatementId, PlanTableUnavailable, QuarantineOutcome, QueryCaps, QueryDiffSource,
    QueryResponse, QueryRowStream, QueryRowStreamStart, ReadQueryProvenance, ResultColumnMatch,
    ResultMaskingAction, ResultMaskingCertificate, ResultMaskingDecisionAction,
    ResultMaskingDecisionSource, ResultMaskingPolicy, ResultMaskingRule, ScnCapability,
    ScnProbeOutcome, SemanticSearchMetric, SerializeOptions, SourceReadOptions,
    StructuredDecodeCaps, VerifiedPlanTable, compile_errors, compile_object_statements,
    describe_columns, describe_constraints, describe_index, describe_trigger, describe_view,
    diff_query_responses, execute_immediate_audit, explain_plan, find_unused_declarations, get_ddl,
    get_source, get_sources_by_name, incomparable_masked_columns, list_objects, list_objects_page,
    list_schema_projection_page, list_schemas,
    observe_vpd_rls_for_relations_with_cached_bounded_probe, paginated_sql, plan_cost_estimate,
    plscope_identifiers, plscope_statements, primary_key_columns, prove_hard_parse_effect_closure,
    read_pdb_identity_scope, read_query, read_query_as_of, resolve_plan_table, run_catalog_query,
    search_objects, search_objects_by_types, search_source, semantic_search_query,
    semantic_search_query_with_filter, semantic_search_text_query,
    semantic_search_text_query_with_filter, serialize_row,
};
use oraclemcp_db::{
    FgaEvidence, FgaEvidencePolicy, RelationSecurityObservation, RelationSecurityState,
    RetryDecision, SearchDetailLevel, SourceText, StatementClass, StatementOutcome, retry_decision,
};
use oraclemcp_error::{
    ErrorClass, ErrorEnvelope, OptimizerPlanRow, QueryCostRefusal, ReasonCategory, StructuredReason,
};
use oraclemcp_guard::scoped_grant::{
    ScopedGrantLookupError, ScopedGrantStore, SignedGrantRef, WriteAuthRefusal, authorize_level,
};
use oraclemcp_guard::{
    ActionEnvelopeV1, ActionKind, BindEnvelope, CanonicalBind, CatalogObjectKind, Classifier,
    ClassifierConfig, DangerLevel, EditionIdentifier, EditionLifecycleParse, EditionLifecycleSql,
    EscalationError, ExecGrantBinding, ExecGrantError, ExecGrantStore, ExecLimits, GuardDecision,
    ImpactV1, LevelDecision, OperatingLevel, OperatorStatementClass, OutputCapture, PolicyGate,
    PolicyGateAdmission, PolicyGateDenial, PolicyGateRequest, QuoteSemantics, RawName,
    ResolvedObject, SessionLevelState, SqlPolicyConfig, VerdictCertificate, enforce_sql_policy,
    is_allowed_alter_session, parse_edition_lifecycle_sql,
};
use serde::Deserialize;
use serde_json::{Value, json};

/// Restart invalidates every signed scoped-grant reference. The grant store
/// remains lane-local and its binding prevents cross-lane replay.
static SCOPED_GRANT_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).expect("OS randomness required for scoped grants");
    key
});

/// Independent per-process key for canonical bind values. The grant store
/// retains only the resulting HMAC, never the canonical bind bytes.
static ACTION_BIND_HMAC_KEY: LazyLock<[u8; 32]> = LazyLock::new(|| {
    let mut key = [0u8; 32];
    getrandom::getrandom(&mut key).expect("OS randomness required for action bindings");
    key
});

/// State-file location for the served refusal corpus. It deliberately follows
/// the same XDG-first layout as the audit log, but remains a separate artifact:
/// a public training record is never part of the privileged audit chain.
fn default_refusal_corpus_path() -> PathBuf {
    if let Ok(state_dir) = oraclemcp_core::FileStore::default_state_dir() {
        return state_dir.join("corpus").join("refusals.jsonl");
    }
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .map(|home| home.join(".local/state/oraclemcp/corpus/refusals.jsonl"))
        .unwrap_or_else(|| PathBuf::from("oraclemcp-refusal-corpus.jsonl"))
}

/// Export a redacted refusal corpus as a deterministic, deduplicated,
/// re-validated dataset. `source` defaults to the served corpus the dispatcher
/// appends to ([`default_refusal_corpus_path`]). This is the operator surface
/// behind `oraclemcp refusal-corpus export`; the corpus writer, redaction, and
/// tamper checks stay inside the guard/dispatch boundary, so the caller only
/// sees a count or a human-readable refusal. Returns the number of unique
/// records written on success.
pub fn export_refusal_corpus(
    source: Option<&std::path::Path>,
    destination: &std::path::Path,
) -> Result<usize, String> {
    let source_path = source.map_or_else(default_refusal_corpus_path, std::path::Path::to_path_buf);
    RefusalCorpusWriter::new(source_path)
        .export_dataset(destination)
        .map(|export| export.record_count)
        .map_err(|error| error.to_string())
}

/// Append a typed custom-tool signature rejection to the B8c unsigned trail.
///
/// The raw writer stays private so startup code cannot manufacture SQL refusal
/// records or bypass the corpus validation boundary.
pub fn append_custom_tool_signature_rejection_to_trail(
    path: PathBuf,
    tool: &str,
    reason: CustomToolSignatureFailure,
) -> Result<(), String> {
    RefusalCorpusWriter::new(path)
        .append_custom_tool_signature_rejection(tool, reason)
        .map_err(|error| error.to_string())
}

/// Reconnect callback used by `oracle_switch_profile`. Async + `Cx`-first (B1):
/// opening a connection is a native-async DB round trip, so the connector
/// returns a boxed future awaited on the dispatch runtime.
pub type ProfileConnector = dyn for<'a> Fn(
        &'a Cx,
        &'a ProfileGenerationLease,
    ) -> Pin<Box<dyn Future<Output = Result<ProfileConnectionBundle, DbError>> + 'a>>
    + Sync
    + Send
    + 'static;

/// Primary and stateless connections opened from one resolved profile value.
pub struct ProfileConnectionBundle {
    session: Box<dyn OracleConnection>,
    stateless: Option<Box<dyn OracleConnection>>,
}

impl ProfileConnectionBundle {
    /// Build a connection bundle whose members share one resolved credential,
    /// target, pool, and session-option snapshot.
    #[must_use]
    pub fn new(
        session: Box<dyn OracleConnection>,
        stateless: Option<Box<dyn OracleConnection>>,
    ) -> Self {
        Self { session, stateless }
    }

    fn into_parts(self) -> (Box<dyn OracleConnection>, Option<Box<dyn OracleConnection>>) {
        (self.session, self.stateless)
    }
}

/// Profile-scoped custom-tool loader used by `oracle_switch_profile`.
pub type CustomToolLoader = dyn Fn(&ProfileGenerationLease, &SessionLevelState) -> Result<CustomToolCatalog, ErrorEnvelope>
    + Send
    + Sync
    + 'static;

/// Initial connection and profile-switch connector for the optional stateless
/// metadata-read pool.
pub struct StatelessReadStrategy {
    conn: Option<Box<dyn OracleConnection>>,
}

impl StatelessReadStrategy {
    /// Disable the stateless metadata-read path.
    #[must_use]
    pub fn none() -> Self {
        Self { conn: None }
    }

    /// Configure the initial stateless connection. Profile switches receive a
    /// complete primary/stateless bundle from [`ProfileConnector`].
    #[must_use]
    pub fn new(conn: Option<Box<dyn OracleConnection>>) -> Self {
        Self { conn }
    }
}

fn default_read_only_level() -> SessionLevelState {
    SessionLevelState::new(OperatingLevel::ReadOnly, false)
}

#[derive(Clone)]
struct ProfileDispatchPolicy {
    level: SessionLevelState,
    request_timeout: Option<Duration>,
    max_query_cost: Option<u64>,
    cumulative_query_cost_budget: Option<CumulativeQueryCostBudgetConfig>,
    result_masking: Option<ResultMaskingPolicy>,
    /// Arc N: the profile's tightening-only SQL policy, if it carries one.
    sql_policy: Option<SqlPolicyConfig>,
    /// R36: whether a read may proceed when the principal cannot read the FGA
    /// catalog (`require_fga_evidence`).
    fga_evidence_policy: FgaEvidencePolicy,
    /// R36: whether unavailable OLS/RAS/Redaction catalog evidence refuses reads.
    require_security_feature_evidence: bool,
    require_hard_parse_evidence: bool,
    require_query_cost_estimate: bool,
    trusted_views: Arc<[String]>,
}

struct PreparedProfileSwitch {
    profile: String,
    profile_generation: ProfileGenerationLease,
    conn: Box<dyn OracleConnection>,
    stateless_conn: Option<Box<dyn OracleConnection>>,
    level: SessionLevelState,
    request_timeout: Option<Duration>,
    max_query_cost: Option<u64>,
    cumulative_query_cost_budget: Option<CumulativeQueryCostBudgetConfig>,
    result_masking: Option<ResultMaskingPolicy>,
    sql_policy: Option<SqlPolicyConfig>,
    fga_evidence_policy: FgaEvidencePolicy,
    require_security_feature_evidence: bool,
    require_hard_parse_evidence: bool,
    require_query_cost_estimate: bool,
    trusted_views: Arc<[String]>,
    custom_catalog: CustomToolCatalog,
    response: Value,
}

fn standalone_read_only_policy() -> ProfileDispatchPolicy {
    ProfileDispatchPolicy {
        level: default_read_only_level(),
        request_timeout: Some(DEFAULT_REQUEST_TIMEOUT),
        max_query_cost: None,
        cumulative_query_cost_budget: None,
        result_masking: None,
        sql_policy: None,
        fga_evidence_policy: FgaEvidencePolicy::AdmitUnavailable,
        require_security_feature_evidence: false,
        require_hard_parse_evidence: false,
        require_query_cost_estimate: false,
        trusted_views: Arc::from([]),
    }
}

/// R36: take the startup profile's FGA evidence rule from the same accepted
/// config snapshot a profile switch reads, so the initially served profile is
/// governed exactly as it would be after switching to it. A snapshot that
/// cannot produce a dispatch policy keeps the strict rule.
fn install_bound_read_evidence_policies(state: &mut DispatcherState) {
    state.profile_classifier = served_classifier::ProfileClassifier::activate(
        state.active_profile.clone(),
        state.profile_generation.as_ref(),
    );
    if let Some(lease) = state.profile_generation.as_ref() {
        match profile_dispatch_policy(lease) {
            Ok(policy) => {
                state.fga_evidence_policy = policy.fga_evidence_policy;
                state.require_security_feature_evidence = policy.require_security_feature_evidence;
                state.require_hard_parse_evidence = policy.require_hard_parse_evidence;
                state.require_query_cost_estimate = policy.require_query_cost_estimate;
                state.trusted_views = Arc::clone(&policy.trusted_views);
            }
            Err(_) => {
                state.fga_evidence_policy = FgaEvidencePolicy::RequireProof;
                state.require_security_feature_evidence = true;
                state.require_hard_parse_evidence = true;
                state.require_query_cost_estimate = true;
                state.trusted_views = Arc::from([]);
            }
        }
    }
    state.profile_classifier.set_read_policy(
        state.fga_evidence_policy,
        state.require_security_feature_evidence,
        Arc::clone(&state.trusted_views),
    );
}

/// R36: the per-profile FGA evidence rule for reads.
fn fga_evidence_policy_for(profile: &ConnectionProfile) -> FgaEvidencePolicy {
    if profile.require_fga_evidence() {
        FgaEvidencePolicy::RequireProof
    } else {
        FgaEvidencePolicy::AdmitUnavailable
    }
}

fn require_security_feature_evidence_for(profile: &ConnectionProfile) -> bool {
    profile.require_security_feature_evidence()
}

/// Convert the validated profile config DTO into the DB-layer result masking
/// transformer. A configured tokenization rule is admitted only with the one
/// exact active state-file salt; an unavailable salt refuses policy loading
/// before a served query can silently collapse tokens to `mask`.
pub fn result_masking_policy_from_profile(
    profile: &ConnectionProfile,
) -> Result<Option<ResultMaskingPolicy>, MaskingSaltLoadError> {
    let Some(masking) = profile.masking.as_ref() else {
        return Ok(None);
    };
    let has_tokenize_rule = masking
        .rules
        .iter()
        .any(|rule| rule.action == oraclemcp_config::ResultMaskingActionConfig::Tokenize);
    let token_salt = if has_tokenize_rule {
        let Some(salt_ref) = masking.salt_ref.as_deref() else {
            // Config validation normally catches this, but the runtime seam
            // must remain fail-closed when an embedder constructs a DTO.
            return Err(MaskingSaltLoadError::ActiveSaltUnavailable);
        };
        Some(load_active_profile_masking_salt(&profile.name, salt_ref)?)
    } else {
        None
    };
    let rules = masking
        .rules
        .iter()
        .map(|rule| {
            let mut column_match = ResultColumnMatch {
                schema: rule.column_match.schema.clone(),
                table: rule.column_match.table.clone(),
                column: rule.column_match.column.clone(),
                tag: rule.column_match.tag.clone(),
            };
            if let Some(schema) = column_match.schema.as_mut() {
                *schema = schema.trim().to_owned();
            }
            if let Some(table) = column_match.table.as_mut() {
                *table = table.trim().to_owned();
            }
            if let Some(column) = column_match.column.as_mut() {
                *column = column.trim().to_owned();
            }
            if let Some(tag) = column_match.tag.as_mut() {
                *tag = tag.trim().to_owned();
            }
            ResultMaskingRule {
                column_match,
                action: match rule.action {
                    oraclemcp_config::ResultMaskingActionConfig::Mask => ResultMaskingAction::Mask,
                    oraclemcp_config::ResultMaskingActionConfig::Tokenize => {
                        ResultMaskingAction::Tokenize
                    }
                    oraclemcp_config::ResultMaskingActionConfig::Null => ResultMaskingAction::Null,
                },
                tag: rule.tag.as_ref().map(|tag| tag.trim().to_owned()),
            }
        })
        .collect();
    let policy =
        ResultMaskingPolicy::new(rules, masking.mask_unknown_default).with_profile(&profile.name);
    Ok(match token_salt {
        Some(salt) => Some(policy.with_token_salt(salt)),
        None => Some(policy),
    })
}

fn result_masking_policy_error(profile: &str, error: MaskingSaltLoadError) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::RuntimeStateRequired,
        format!("result masking cannot load an active tokenization salt for profile `{profile}`: {error}"),
    )
    .with_next_step(
        "install one private active masking-salt state record matching this profile's configured salt_ref",
    )
}

fn profile_dispatch_policy(
    lease: &ProfileGenerationLease,
) -> Result<ProfileDispatchPolicy, ErrorEnvelope> {
    let Some(profile) = lease
        .config()
        .and_then(|config| config.profile(lease.profile()))
    else {
        if !lease.snapshot_required {
            // The public standalone dispatcher constructors are intentionally
            // config-free: their caller supplies the connector and they pin
            // every switched profile to a conservative immutable READ_ONLY
            // policy. The served binary always installs `from_config`, where
            // a missing profile is a fail-closed generation mismatch.
            return Ok(standalone_read_only_policy());
        }
        return Err(ErrorEnvelope::new(
            ErrorClass::RuntimeStateRequired,
            format!(
                "accepted config snapshot has no profile `{}` for generation {}",
                lease.profile(),
                lease.generation()
            ),
        ));
    };
    Ok(ProfileDispatchPolicy {
        level: oraclemcp_core::session_level_state(profile, false),
        // #48: the single shared profile→timeout mapping. The whole-request
        // budget deadline and the per-call driver timeout are the same number,
        // always bounded (never `None`).
        request_timeout: Some(
            RequestBudget::from_profile(Time::ZERO, profile.call_timeout_seconds)
                .per_call_timeout(),
        ),
        max_query_cost: profile.max_query_cost,
        cumulative_query_cost_budget: profile.cumulative_query_cost_budget.clone(),
        result_masking: result_masking_policy_from_profile(profile)
            .map_err(|error| result_masking_policy_error(&profile.name, error))?,
        // Arc N: a configured policy now GOVERNS this profile's dispatch path.
        // It is validated at config load and can only ever restrict.
        sql_policy: profile.sql_policy.clone(),
        fga_evidence_policy: fga_evidence_policy_for(profile),
        require_security_feature_evidence: require_security_feature_evidence_for(profile),
        require_hard_parse_evidence: profile.require_hard_parse_evidence(),
        require_query_cost_estimate: profile.require_query_cost_estimate(),
        trusted_views: profile.trusted_views.clone().unwrap_or_default().into(),
    })
}

#[derive(Clone, Debug)]
struct ActiveCustomCatalog {
    generation: u64,
    catalog: Arc<CustomToolCatalog>,
    descriptors: Arc<[oraclemcp_core::ToolDescriptor]>,
    package_plans: HashMap<String, Result<PackageCallPlan, ErrorEnvelope>>,
    package_gates: HashMap<String, Arc<oraclemcp_core::custom_tools::PackageRunGate>>,
    activation_complete: bool,
}

impl ActiveCustomCatalog {
    fn new(generation: u64, catalog: CustomToolCatalog) -> Self {
        let mut registry = ToolRegistry::new();
        catalog.register_first_class(&mut registry);
        for descriptor in &mut registry.tools {
            descriptor.approval_action =
                Some(oraclemcp_core::tools::ApprovalAction::ExecuteStatement);
        }
        Self {
            generation,
            activation_complete: catalog.pending().is_empty(),
            catalog: Arc::new(catalog),
            descriptors: registry.tools.into(),
            package_plans: HashMap::new(),
            package_gates: HashMap::new(),
        }
    }

    fn snapshot(&self) -> McpToolCatalogSnapshot {
        let package_quarantines: std::collections::BTreeMap<_, _> = self
            .package_gates
            .iter()
            .map(|(name, gate)| (name.clone(), gate.quarantine().map(|(_, reason)| reason)))
            .collect();
        let tools = if package_quarantines.values().any(Option::is_some) {
            self.descriptors
                .iter()
                .filter(|d| !matches!(package_quarantines.get(&d.name), Some(Some(_))))
                .cloned()
                .collect()
        } else {
            Arc::clone(&self.descriptors)
        };
        McpToolCatalogSnapshot {
            generation: self.generation,
            tools,
            package_quarantines,
        }
    }
}

struct DispatcherState {
    preview_buckets: HashMap<String, (u64, impact_grants::PreviewBucket)>,
    profile_classifier: served_classifier::ProfileClassifier,
    conn: Box<dyn OracleConnection>,
    stateless_conn: Option<Box<dyn OracleConnection>>,
    active_profile: Option<String>,
    /// Arc N: the pinned session's `CURRENT_SCHEMA`, resolved once from the
    /// connection itself. A policy rule names a schema, so the schema a statement
    /// is matched against must be server-derived — a caller that could assert its
    /// own schema could dodge the very rule that names it. Cleared on a profile
    /// switch, because the new session has its own.
    current_schema: Option<String>,
    profile_generation: Option<ProfileGenerationLease>,
    level: SessionLevelState,
    custom_catalog: ActiveCustomCatalog,
    execute_grants: ExecGrantStore,
    pending_scopes: request_grant::PendingScopes,
    scoped_grants: Arc<ScopedGrantStore>,
    grant_generation: u64,
    /// Server-owned local session identity. Broker sessions have no HTTP
    /// context, but their signed grants must still bind to one client.
    default_session_id: Option<String>,
    execute_approved_tokens: HashMap<String, ExecuteApprovedGrant>,
    patch_previews: HashMap<String, PatchPreviewEntry>,
    /// Generation-scoped dictionary evidence for this lane/profile sequence.
    /// Profile switches advance rather than replace it, so an old context can
    /// never become current again after reconnecting to another session.
    catalog_cache: OracleCatalogResolverCache,
    /// C2: complete orient snapshots partitioned by the profile, catalog
    /// generation, and normalized requested owner. The generation is advanced
    /// before every uncertain DDL/session-context mutation, so stale snapshots
    /// are never reused as current catalog evidence.
    orient_snapshots: SyncMutex<HashMap<OrientSnapshotCacheKey, OrientSnapshot>>,
    /// A1: fresh-per-request read-only transaction backstop for the
    /// pinned/primary session.
    /// Scoped to `conn` only (the stateless metadata pool relies on the
    /// least-privilege DB user, A2). Each READ_ONLY request starts a fresh,
    /// engine-enforced transaction; it is disarmed by a gated write and reset
    /// on a profile switch.
    read_only_backstop: ReadOnlyBackstop,
    /// Arc I: the pinned session's reversible workspace — the live
    /// `SAVEPOINT` stack behind `oracle_checkpoint` / `oracle_undo_to`, and the
    /// held-work count that makes every committing operation refuse while it is
    /// open. Cleared at every transaction boundary the dispatcher issues.
    checkpoints: CheckpointWorkspace,
    /// R36: the active profile's FGA evidence rule for reads. Swapped with the
    /// pinned session on a profile switch.
    fga_evidence_policy: FgaEvidencePolicy,
    /// R36: the active profile's OLS/RAS/Redaction evidence rule for reads.
    require_security_feature_evidence: bool,
    require_hard_parse_evidence: bool,
    require_query_cost_estimate: bool,
    trusted_views: Arc<[String]>,
}

#[derive(Clone, Debug)]
struct ConnectionQuarantine {
    outcome: AuditOutcome,
    message: String,
    recycle_allowed: bool,
    /// The session itself is sound; only the effect of one failed statement
    /// is unknown. Proof about that statement can then lift the quarantine.
    only_statement_effect: bool,
}

struct ExecuteApprovedGrant {
    sql: String,
    required_level: OperatingLevel,
    active_profile: Option<String>,
    expires_at: Instant,
}

#[derive(Clone, Debug)]
struct PatchPreviewEntry {
    active_profile: Option<String>,
    owner: String,
    name: String,
    object_type: String,
    patched_ddl: String,
    tool_name: String,
    created_at: Instant,
}

// C2 orientation + fleet-orientation tool family (C6 de-monolith). Extracted
// isomorphically: `use orient::*;` restores the exact effective visibility these
// items had inline, so no call site, tool surface, or behavior changes.
mod orient;
use orient::*;

// Custom (operator-defined) tool execution family (C6 de-monolith). Extracted
// isomorphically: `use custom_tool::*;` restores the exact effective visibility
// these items had inline, so no call site, tool surface, or behavior changes.
mod custom_tool;
use custom_tool::*;

/// The dispatcher: owns the live connection behind an Asupersync [`AsyncMutex`]
/// so the now-async dispatch can hold the guard across a native-async DB round
/// trip (cancellation-safe; a `std::sync::Mutex` would be a deadlock/cancel
/// hazard across `.await`). The connection is still single-owner per dispatch
/// and never shared across threads without serialization.
pub struct OracleDispatcher {
    edition_owner: Option<oraclemcp_core::ServiceOwner>,
    edition_staging: Option<change_request::StagingAccess>,
    state: AsyncMutex<DispatcherState>,
    request_timeout: SyncMutex<Option<Duration>>,
    max_query_cost: SyncMutex<Option<u64>>,
    cumulative_query_cost_budget: SyncMutex<Option<CumulativeQueryCostBudgetConfig>>,
    /// Shared, service-owned durable state. A missing store for an enabled
    /// policy is a refusal, never an unmetered fallback.
    query_cost_budget_store: Option<Arc<QueryCostBudgetStore>>,
    result_masking: SyncMutex<Option<ResultMaskingPolicy>>,
    /// Arc N: the active profile's tightening-only SQL policy. Read on every
    /// guarded statement; a policy that is configured is a policy that governs.
    sql_policy: SyncMutex<Option<SqlPolicyConfig>>,
    quarantine: SyncMutex<Option<ConnectionQuarantine>>,
    connector: Option<Arc<ProfileConnector>>,
    custom_loader: Option<Arc<CustomToolLoader>>,
    /// Out-of-band, hash-chained, keyed-MAC auditor. Constructed once in server
    /// wiring; `None` only when no operating level above ReadOnly is reachable
    /// (so no write/escalation can ever occur). Every Guarded/Destructive write
    /// (`oracle_execute`/`execute_approved`) and every `oracle_set_session_level`
    /// escalation appends a record here.
    auditor: Option<Arc<Auditor>>,
    /// Server-derived subject used when a request has no transport principal
    /// (stdio/direct dispatch) and for lifecycle records that do not carry a
    /// request context.
    default_audit_subject: AuditSubject,
    /// Shared store for materialized large-result exports (E3). When set,
    /// oversized `oracle_query` results are exported to `oracle-export://{id}`
    /// and a `resource_link` is returned instead of inlining (E3b). `None`
    /// disables the export arm (results are inlined / row-capped as before).
    exports: Option<Arc<oraclemcp_core::ExportRegistry>>,
    /// E5 connection-scope isolation: which profiles the served surface may
    /// reach (switch/list/search/complete). Defaults to [`McpExposurePolicy::AllowAll`];
    /// the served binary installs a startup snapshot and [`ProfileDrainState`]
    /// overlays exposure transitions from every accepted live reload.
    mcp_exposure: McpExposurePolicy,
    /// S5 config reload/drain gate: profiles marked draining are omitted from
    /// runtime discovery, cannot be switched into, and cannot keep accepting
    /// non-diagnostic work on already-active lanes.
    profile_drain: ProfileDrainState,
    /// Durable write-ahead idempotency ledger for committing tools (CX-C1).
    write_intents: Option<Arc<WriteIntentLog>>,
    /// Append-only, redacted refusal corpus. This is an observer only: a
    /// corpus failure cannot alter the original guard refusal.
    refusal_corpus: Option<Arc<RefusalCorpusWriter>>,
    /// Per-service, in-process CREATE EDITION preflight reservations. Separate
    /// served services deliberately do not share this advisory state; Oracle
    /// remains the authority that reconciles their cross-service race.
    edition_creation_reservations: Arc<SyncMutex<HashSet<String>>>,
}

/// Error classes the post-dispatch refusal observer records in the signed
/// audit chain. Write-authorization refusals outside this set are recorded at
/// their source by [`audit_unobserved_write_auth_refusal`], so each refused
/// privileged attempt is recorded exactly once.
fn observer_audits_refusal(envelope: &ErrorEnvelope) -> bool {
    matches!(
        envelope.error_class,
        ErrorClass::ForbiddenStatement
            | ErrorClass::OperatingLevelTooLow
            | ErrorClass::PolicyDenied
    )
}

fn refusal_submitted_sql(args: &Value) -> Option<&str> {
    ["sql", "source_code", "ddl"]
        .iter()
        .find_map(|key| args.get(*key).and_then(Value::as_str))
}

/// Append one signed BLOCKED/REFUSED record for a refused request. Only the
/// statement (or a tagged descriptor of structured statement inputs) and the
/// typed failure cause enter the chain: never bind values, parser messages or
/// token material. A sink failure never replaces the refusal.
fn append_signed_refusal(
    auditor: &Auditor,
    subject: &AuditSubject,
    tool: &str,
    args: &Value,
    envelope: &ErrorEnvelope,
) {
    // Structured SQL operations (compile, patch, edition/level actions)
    // have no literal SQL argument. Fingerprint their statement inputs in
    // a stable, tagged representation. Authentication and bind material
    // are deliberately excluded, even from the fingerprint.
    let descriptor;
    let sql = if let Some(sql) = refusal_submitted_sql(args) {
        sql
    } else {
        let fields: std::collections::BTreeMap<_, _> = [
            "owner",
            "schema",
            "name",
            "object_name",
            "object_type",
            "old_text",
            "search_text",
            "new_text",
            "replacement",
            "edition",
            "level",
            "action",
            "plscope",
            "warnings",
            "historical",
            "sql_id",
            "top_n",
            "max_points",
            "allow_plan_table_write",
        ]
        .iter()
        .filter_map(|key| args.get(*key).map(|value| (*key, value)))
        .collect();
        descriptor = json!(["oraclemcp:statement-input:v1", tool, fields]).to_string();
        &descriptor
    };
    // Persist only typed causes; parser messages and bind values must never
    // enter the signed chain.
    let mut draft = audit_draft(
        AuditEntryCtx {
            auditor: Some(auditor),
            subject,
            db_evidence: None,
            impact: None,
        },
        tool,
        sql,
        "REFUSED",
        None,
        AuditOutcome::Failed,
    );
    draft.decision = AuditDecision::Blocked;
    let appended = audit_failure_cause(envelope).and_then(|cause| {
        auditor
            .append_correlated_with_observed_scn_and_verdict_certificate_and_failure(
                &draft,
                audit_timestamp(),
                true,
                None,
                None,
                None,
                cause,
            )
            .map_err(audit_error_to_envelope)
    });
    if appended.is_err() {
        // A failed sink cannot change the guard's verdict or cause the
        // statement to execute. The Auditor poisons further appends.
        tracing::error!("failed to append signed refusal; original request remains refused");
    }
}

/// wypfp: a malformed scoped-grant reference, a non-grant token supplied as
/// `scoped_grant`, or a grant reference supplied as `confirm` is refused as
/// INVALID_ARGUMENTS, a class the post-dispatch observer does not record.
/// Record it here as BLOCKED so every refused privileged attempt is
/// auditable. Only the statement and the typed class enter the chain, never
/// the submitted token. The refusal itself is returned unchanged.
///
/// cwpir: every write tool that refuses grant-token misuse before an Attempt
/// exists (oracle_execute, execute_approved, deploy_ddl,
/// oracle_create_or_replace, custom write tools, oracle_preview_dml) records
/// through here. Without a literal statement (execute_approved replaying a
/// token) the tagged statement-input descriptor stands in for it.
fn audit_unobserved_write_auth_refusal(
    auditor: Option<&Auditor>,
    subject: &AuditSubject,
    tool: &str,
    sql: Option<&str>,
    refusal: ErrorEnvelope,
) -> ErrorEnvelope {
    if let Some(auditor) = auditor
        && !observer_audits_refusal(&refusal)
    {
        let inputs = sql.map_or_else(|| json!({}), |sql| json!({ "sql": sql }));
        append_signed_refusal(auditor, subject, tool, &inputs, &refusal);
    }
    refusal
}

/// A grant reference (`sgr1.`) offered where a preview confirmation token is
/// expected. Such a request is refused as GRANT_TOKEN_KIND_MISMATCH.
fn is_grant_reference(token: Option<&str>) -> bool {
    token.is_some_and(|token| token.starts_with("sgr1."))
}

impl OracleDispatcher {
    /// Persist a redacted refusal after the guard or an explicit policy has
    /// rejected a request. This observer deliberately ignores persistence
    /// errors: failure to record must never weaken or replace the refusal.
    fn append_guard_refusal_from_result(
        &self,
        context: DispatchContext<'_>,
        tool: &str,
        args: &Value,
        result: &Result<Value, ErrorEnvelope>,
    ) {
        let Err(envelope) = result else {
            return;
        };
        self.observe_refusal(context, tool, args, envelope, true);
    }

    /// The observer's work for one refusal. `signed` is false only when the
    /// refused attempt already has its own signed record (a scoped-grant use
    /// refused after resolution, z6286): the lease event and the opt-in
    /// classifier corpus still see the refusal, the chain records it once.
    fn observe_refusal(
        &self,
        context: DispatchContext<'_>,
        tool: &str,
        args: &Value,
        envelope: &ErrorEnvelope,
        signed: bool,
    ) {
        if !observer_audits_refusal(envelope) {
            return;
        }
        if envelope.error_class == ErrorClass::PolicyDenied {
            emit_lease_event("policy.refused", "policy_refusal");
        } else {
            emit_lease_event("guard.refused", "classifier_or_level_refusal");
        }
        let submitted_sql = refusal_submitted_sql(args);
        if signed && let Some(auditor) = &self.auditor {
            let subject = audit_subject(context, &self.default_audit_subject);
            append_signed_refusal(auditor, &subject, tool, args, envelope);
        }
        // A policy refusal is not a SQL-classifier counterexample. Keep it in
        // the signed audit without contaminating the opt-in guard corpus.
        if envelope.error_class == ErrorClass::PolicyDenied {
            return;
        }
        let refusal_class = envelope
            .structured_reason
            .as_ref()
            .map_or(ReasonCategory::UnprovenSideEffect, |reason| reason.category);
        let Some(writer) = &self.refusal_corpus else {
            return;
        };
        let Some(sql) = submitted_sql else {
            // The classifier corpus requires literal SQL, not an operation
            // descriptor. Its opt-in behavior remains separate from auditing.
            return;
        };
        if writer
            .append_refusal(&DEFAULT_CLASSIFIER, sql, refusal_class)
            .is_err()
        {
            tracing::warn!(
                refusal_class = ?refusal_class,
                "failed to append redacted refusal corpus record; original SQL remains refused"
            );
        }
    }

    /// Build a dispatcher over an open (or stub) connection.
    pub fn new(conn: Box<dyn OracleConnection>) -> Self {
        Self::new_with_profile(conn, None)
    }

    /// Build a dispatcher with a known active profile name.
    pub fn new_with_profile(
        conn: Box<dyn OracleConnection>,
        active_profile: Option<String>,
    ) -> Self {
        Self::new_with_profile_level(conn, active_profile, default_read_only_level())
    }

    /// Build a dispatcher with a known active profile and policy level.
    pub fn new_with_profile_level(
        conn: Box<dyn OracleConnection>,
        active_profile: Option<String>,
        level: SessionLevelState,
    ) -> Self {
        let profile_drain = ProfileDrainState::default();
        let profile_generation = active_profile
            .as_deref()
            .and_then(|profile| profile_drain.bind_existing_profile(profile));
        OracleDispatcher {
            state: AsyncMutex::new(DispatcherState {
                profile_classifier: served_classifier::ProfileClassifier::activate(
                    active_profile.clone(),
                    profile_generation.as_ref(),
                ),
                conn,
                stateless_conn: None,
                active_profile,
                current_schema: None,
                profile_generation,
                level,
                custom_catalog: ActiveCustomCatalog::new(1, CustomToolCatalog::default()),
                execute_grants: ExecGrantStore::new(),
                pending_scopes: Default::default(),
                scoped_grants: Arc::new(ScopedGrantStore::new()),
                grant_generation: 1,
                default_session_id: None,
                execute_approved_tokens: HashMap::new(),
                patch_previews: HashMap::new(),
                catalog_cache: OracleCatalogResolverCache::new(),
                orient_snapshots: SyncMutex::new(HashMap::new()),
                read_only_backstop: ReadOnlyBackstop::new(),
                checkpoints: CheckpointWorkspace::new(),
                fga_evidence_policy: FgaEvidencePolicy::AdmitUnavailable,
                require_security_feature_evidence: false,
                require_hard_parse_evidence: false,
                require_query_cost_estimate: false,
                trusted_views: Arc::from([]),
                preview_buckets: HashMap::new(),
            }),
            request_timeout: SyncMutex::new(Some(DEFAULT_REQUEST_TIMEOUT)),
            max_query_cost: SyncMutex::new(None),
            cumulative_query_cost_budget: SyncMutex::new(None),
            query_cost_budget_store: None,
            result_masking: SyncMutex::new(None),
            sql_policy: SyncMutex::new(None),
            quarantine: SyncMutex::new(None),
            connector: None,
            custom_loader: None,
            auditor: None,
            default_audit_subject: process_audit_subject(),
            exports: None,
            mcp_exposure: McpExposurePolicy::default(),
            profile_drain,
            write_intents: None,
            refusal_corpus: None,
            edition_owner: None,
            edition_staging: None,
            edition_creation_reservations: Arc::new(SyncMutex::new(HashSet::new())),
        }
    }

    /// Build a dispatcher that can reconnect to other configured profiles.
    pub fn new_switchable(
        conn: Box<dyn OracleConnection>,
        active_profile: Option<String>,
        level: SessionLevelState,
        connector: Arc<ProfileConnector>,
    ) -> Self {
        Self::new_switchable_with_custom_tools(
            conn,
            active_profile,
            level,
            connector,
            CustomToolCatalog::default(),
            None,
        )
    }

    /// Build a switchable dispatcher with a profile-scoped custom-tool catalog.
    pub fn new_switchable_with_custom_tools(
        conn: Box<dyn OracleConnection>,
        active_profile: Option<String>,
        level: SessionLevelState,
        connector: Arc<ProfileConnector>,
        custom_catalog: CustomToolCatalog,
        custom_loader: Option<Arc<CustomToolLoader>>,
    ) -> Self {
        Self::new_switchable_with_custom_tools_and_stateless(
            conn,
            active_profile,
            level,
            connector,
            StatelessReadStrategy::none(),
            custom_catalog,
            custom_loader,
        )
    }

    /// Build a switchable dispatcher with a separate stateless metadata-read
    /// connection path for profile-backed pools.
    pub fn new_switchable_with_custom_tools_and_stateless(
        conn: Box<dyn OracleConnection>,
        active_profile: Option<String>,
        level: SessionLevelState,
        connector: Arc<ProfileConnector>,
        stateless: StatelessReadStrategy,
        custom_catalog: CustomToolCatalog,
        custom_loader: Option<Arc<CustomToolLoader>>,
    ) -> Self {
        let profile_drain = ProfileDrainState::default();
        let profile_generation = active_profile
            .as_deref()
            .and_then(|profile| profile_drain.bind_existing_profile(profile));
        OracleDispatcher {
            state: AsyncMutex::new(DispatcherState {
                profile_classifier: served_classifier::ProfileClassifier::activate(
                    active_profile.clone(),
                    profile_generation.as_ref(),
                ),
                conn,
                stateless_conn: stateless.conn,
                active_profile,
                current_schema: None,
                profile_generation,
                level,
                custom_catalog: ActiveCustomCatalog::new(1, custom_catalog),
                execute_grants: ExecGrantStore::new(),
                pending_scopes: Default::default(),
                scoped_grants: Arc::new(ScopedGrantStore::new()),
                grant_generation: 1,
                default_session_id: None,
                execute_approved_tokens: HashMap::new(),
                patch_previews: HashMap::new(),
                catalog_cache: OracleCatalogResolverCache::new(),
                orient_snapshots: SyncMutex::new(HashMap::new()),
                read_only_backstop: ReadOnlyBackstop::new(),
                checkpoints: CheckpointWorkspace::new(),
                fga_evidence_policy: FgaEvidencePolicy::AdmitUnavailable,
                require_security_feature_evidence: false,
                require_hard_parse_evidence: false,
                require_query_cost_estimate: false,
                trusted_views: Arc::from([]),
                preview_buckets: HashMap::new(),
            }),
            request_timeout: SyncMutex::new(Some(DEFAULT_REQUEST_TIMEOUT)),
            max_query_cost: SyncMutex::new(None),
            cumulative_query_cost_budget: SyncMutex::new(None),
            query_cost_budget_store: None,
            result_masking: SyncMutex::new(None),
            sql_policy: SyncMutex::new(None),
            quarantine: SyncMutex::new(None),
            connector: Some(connector),
            custom_loader,
            auditor: None,
            default_audit_subject: process_audit_subject(),
            exports: None,
            mcp_exposure: McpExposurePolicy::default(),
            profile_drain,
            write_intents: None,
            refusal_corpus: Some(Arc::new(RefusalCorpusWriter::new(
                default_refusal_corpus_path(),
            ))),
            edition_owner: None,
            edition_staging: None,
            edition_creation_reservations: Arc::new(SyncMutex::new(HashSet::new())),
        }
    }

    /// Install the service-owned CREATE EDITION reservation board.
    ///
    /// Stateful HTTP creates one dispatcher per session, so this board must be
    /// supplied by the server wiring rather than allocated per dispatcher.
    #[must_use]
    pub fn with_edition_creation_reservations(
        mut self,
        reservations: Arc<SyncMutex<HashSet<String>>>,
    ) -> Self {
        self.edition_creation_reservations = reservations;
        self
    }

    /// Register this dispatcher's scoped-grant store with the operator grants
    /// view. The registry holds a weak reference; the store keeps its own
    /// per-lane isolation and is never shared with another dispatcher.
    #[must_use]
    pub fn with_scoped_grant_registry(
        mut self,
        registry: &oraclemcp_core::ScopedGrantRegistry,
    ) -> Self {
        if let Ok(state) = self.state.get_mut() {
            registry.register(&state.scoped_grants, request_grant::MODE);
        }
        self
    }

    /// Share the acquired service-state owner with the edition board and operation journal.
    #[must_use]
    pub fn with_edition_owner(mut self, owner: Option<oraclemcp_core::ServiceOwner>) -> Self {
        self.edition_owner = owner;
        self
    }

    #[must_use]
    pub fn with_edition_staging(
        mut self,
        admission: Arc<oraclemcp_core::AdmissionController>,
        options: Arc<change_request::StageOptions>,
    ) -> Self {
        self.edition_staging = Some(change_request::StagingAccess::new(admission, options));
        self
    }

    /// Install the E5 connection-scope isolation policy (builder). The served
    /// binary calls this with the startup `mcp_exposed` snapshot. The shared
    /// reload state overlays later exposure changes so a hidden profile stays
    /// non-switchable, non-listable, non-searchable, and non-completable.
    #[must_use]
    pub fn with_mcp_exposure(mut self, exposure: McpExposurePolicy) -> Self {
        self.mcp_exposure = exposure;
        self
    }

    /// Install the shared S5 profile-drain state (builder). Reload controllers
    /// update this gate after validating a config diff; dispatch consults it
    /// before any target profile reconnect or active-lane work.
    #[must_use]
    pub fn with_profile_drain_state(mut self, state: ProfileDrainState) -> Self {
        if let Ok(dispatcher_state) = self.state.get_mut() {
            dispatcher_state.profile_generation = dispatcher_state
                .active_profile
                .as_deref()
                .and_then(|profile| state.bind_existing_profile(profile));
            install_bound_read_evidence_policies(dispatcher_state);
            self.profile_drain = state;
        }
        self
    }

    /// Install the shared reload state together with the generation reservation
    /// captured before an asynchronous connection open. This prevents a lane
    /// from binding a connection prepared from generation N to generation N+1.
    #[must_use = "a stale generation bind error must be handled"]
    pub fn with_profile_generation_lease(
        mut self,
        state: ProfileDrainState,
        lease: ProfileGenerationLease,
    ) -> Result<Self, ErrorEnvelope> {
        let profile = lease.profile().to_owned();
        let generation = lease.generation();
        if !lease.belongs_to(&state) {
            return Err(profile_draining_error(&profile));
        }
        let dispatcher_state = self.state.get_mut().map_err(|_| {
            ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
        })?;
        if dispatcher_state.active_profile.as_deref() != Some(profile.as_str()) {
            return Err(profile_draining_error(&profile));
        }

        // Discard the standalone constructor's placeholder lease before
        // entering the shared generation lock. The accepted lease itself stays
        // outside the closure until the commit succeeds, so an error cannot run
        // its Drop implementation while the same lifecycle mutex is held.
        dispatcher_state.profile_generation.take();
        let mut pending = Some(lease);
        state
            .commit_generation(&profile, generation, || {
                dispatcher_state.profile_generation = pending.take();
            })
            .map_err(|()| profile_draining_error(&profile))?;
        install_bound_read_evidence_policies(dispatcher_state);
        self.profile_drain = state;
        Ok(self)
    }

    /// Attach the out-of-band auditor (builder; consumes and returns `self`).
    /// The server wiring constructs the auditor once and attaches it here so
    /// every served write/escalation is recorded on the hash-chained, signed
    /// log.
    #[must_use]
    pub fn with_auditor(mut self, auditor: Arc<Auditor>) -> Self {
        self.auditor = Some(auditor);
        self
    }

    /// Install the server-derived subject used for lifecycle records and
    /// request contexts without an explicit transport principal.
    #[must_use]
    pub fn with_default_audit_subject(mut self, subject: AuditSubject) -> Self {
        if let Ok(state) = self.state.get_mut() {
            state.default_session_id = Some(subject.stable_id.clone());
        }
        self.default_audit_subject = subject;
        self
    }

    /// Attach the shared durable write-intent ledger. The served binary opens
    /// and recovers this once, then shares it across dispatchers and lanes.
    #[must_use]
    pub fn with_write_intent_log(mut self, write_intents: Arc<WriteIntentLog>) -> Self {
        self.write_intents = Some(write_intents);
        self
    }

    /// Direct a served dispatcher to append redacted guard refusals to `path`.
    ///
    /// The writer receives only a refusal after dispatch has already failed. It
    /// has no authority to change the guard result, and it reclassifies any
    /// proposed rewrite before storing it as advice.
    #[must_use]
    pub fn with_refusal_corpus_path(mut self, path: PathBuf) -> Self {
        self.refusal_corpus = Some(Arc::new(RefusalCorpusWriter::new(path)));
        self
    }

    /// Disable the optional unsigned refusal trail for an operator who has
    /// explicitly opted out. This never changes the guard result or the signed
    /// audit chain; it only removes the observer.
    #[must_use]
    pub fn without_refusal_corpus(mut self) -> Self {
        self.refusal_corpus = None;
        self
    }

    /// Attach the shared export registry (E3/E3b; builder). When set, oversized
    /// `oracle_query` results are materialized as an `oracle-export://{id}`
    /// resource and returned as a `resource_link` instead of being inlined.
    #[must_use]
    pub fn with_exports(mut self, exports: Arc<oraclemcp_core::ExportRegistry>) -> Self {
        self.exports = Some(exports);
        self
    }

    /// Install the active profile's resolved request timeout.
    ///
    /// `None` is an explicit operator opt-out from the driver call timeout; the
    /// request-budget layer still applies its own 30-second default.
    #[must_use]
    pub fn with_request_timeout(self, request_timeout: Option<Duration>) -> Self {
        self.set_request_timeout(request_timeout)
            .expect("request-timeout mutex is healthy during construction");
        self
    }

    /// Install the active profile's resolved `oracle_query` cost ceiling.
    #[must_use]
    pub fn with_max_query_cost(self, max_query_cost: Option<u64>) -> Self {
        self.set_max_query_cost(max_query_cost)
            .expect("max-query-cost mutex is healthy during construction");
        self
    }

    /// Install the active profile's cumulative, per-principal query-cost
    /// budget. This can only add a refusal after the regular read guard and
    /// per-statement ceiling already admit the query.
    #[must_use]
    pub fn with_cumulative_query_cost_budget(
        self,
        cumulative_query_cost_budget: Option<CumulativeQueryCostBudgetConfig>,
    ) -> Self {
        self.set_cumulative_query_cost_budget(cumulative_query_cost_budget)
            .expect("cumulative-query-cost-budget mutex is healthy during construction");
        self
    }

    /// Attach the shared, service-owned durable accounting store.
    #[must_use]
    pub fn with_query_cost_budget_store(mut self, store: Arc<QueryCostBudgetStore>) -> Self {
        self.query_cost_budget_store = Some(store);
        self
    }

    /// Install the active profile's result masking policy.
    #[must_use]
    pub fn with_result_masking_policy(self, result_masking: Option<ResultMaskingPolicy>) -> Self {
        self.set_result_masking_policy(result_masking)
            .expect("result-masking mutex is healthy during construction");
        self
    }

    fn request_timeout(&self) -> Result<Option<Duration>, ErrorEnvelope> {
        self.request_timeout
            .lock()
            .map(|guard| *guard)
            .map_err(|err| {
                ErrorEnvelope::new(
                    ErrorClass::Internal,
                    format!("request-timeout mutex lock failed: {err}"),
                )
            })
    }

    fn set_request_timeout(&self, request_timeout: Option<Duration>) -> Result<(), ErrorEnvelope> {
        let mut guard = self.request_timeout.lock().map_err(|err| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                format!("request-timeout mutex lock failed: {err}"),
            )
        })?;
        *guard = request_timeout;
        Ok(())
    }

    fn max_query_cost(&self) -> Result<Option<u64>, ErrorEnvelope> {
        self.max_query_cost
            .lock()
            .map(|guard| *guard)
            .map_err(|err| {
                ErrorEnvelope::new(
                    ErrorClass::Internal,
                    format!("max-query-cost mutex lock failed: {err}"),
                )
            })
    }

    fn set_max_query_cost(&self, max_query_cost: Option<u64>) -> Result<(), ErrorEnvelope> {
        let mut guard = self.max_query_cost.lock().map_err(|err| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                format!("max-query-cost mutex lock failed: {err}"),
            )
        })?;
        *guard = max_query_cost;
        Ok(())
    }

    fn cumulative_query_cost_budget(
        &self,
    ) -> Result<Option<CumulativeQueryCostBudgetConfig>, ErrorEnvelope> {
        self.cumulative_query_cost_budget
            .lock()
            .map(|guard| guard.clone())
            .map_err(|err| {
                ErrorEnvelope::new(
                    ErrorClass::Internal,
                    format!("cumulative-query-cost-budget mutex lock failed: {err}"),
                )
            })
    }

    fn set_cumulative_query_cost_budget(
        &self,
        cumulative_query_cost_budget: Option<CumulativeQueryCostBudgetConfig>,
    ) -> Result<(), ErrorEnvelope> {
        let mut guard = self.cumulative_query_cost_budget.lock().map_err(|err| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                format!("cumulative-query-cost-budget mutex lock failed: {err}"),
            )
        })?;
        *guard = cumulative_query_cost_budget;
        Ok(())
    }

    fn result_masking_policy(&self) -> Result<Option<ResultMaskingPolicy>, ErrorEnvelope> {
        self.result_masking
            .lock()
            .map(|guard| guard.clone())
            .map_err(|err| {
                ErrorEnvelope::new(
                    ErrorClass::Internal,
                    format!("result-masking mutex lock failed: {err}"),
                )
            })
    }

    fn set_result_masking_policy(
        &self,
        result_masking: Option<ResultMaskingPolicy>,
    ) -> Result<(), ErrorEnvelope> {
        let mut guard = self.result_masking.lock().map_err(|err| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                format!("result-masking mutex lock failed: {err}"),
            )
        })?;
        *guard = result_masking;
        Ok(())
    }

    /// Install the startup profile's R36 FGA evidence rule (`require_fga_evidence`).
    #[must_use]
    pub fn with_fga_evidence_policy(mut self, policy: FgaEvidencePolicy) -> Self {
        if let Ok(state) = self.state.get_mut() {
            state.fga_evidence_policy = policy;
            state.profile_classifier.set_read_policy(
                policy,
                state.require_security_feature_evidence,
                Arc::clone(&state.trusted_views),
            );
        }
        self
    }

    #[cfg(test)]
    fn with_security_feature_evidence_requirement(mut self, required: bool) -> Self {
        if let Ok(state) = self.state.get_mut() {
            state.require_security_feature_evidence = required;
            state.profile_classifier.set_read_policy(
                state.fga_evidence_policy,
                required,
                Arc::clone(&state.trusted_views),
            );
        }
        self
    }

    /// Install a profile's Arc N SQL policy on this lane (tests + profile switch).
    #[must_use]
    pub fn with_sql_policy(self, sql_policy: Option<SqlPolicyConfig>) -> Self {
        let _ = self.set_sql_policy(sql_policy);
        self
    }

    fn sql_policy(&self) -> Result<Option<SqlPolicyConfig>, ErrorEnvelope> {
        self.sql_policy
            .lock()
            .map(|guard| guard.clone())
            .map_err(|err| {
                ErrorEnvelope::new(
                    ErrorClass::Internal,
                    format!("sql-policy mutex lock failed: {err}"),
                )
            })
    }

    fn set_sql_policy(&self, sql_policy: Option<SqlPolicyConfig>) -> Result<(), ErrorEnvelope> {
        let mut guard = self.sql_policy.lock().map_err(|err| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                format!("sql-policy mutex lock failed: {err}"),
            )
        })?;
        *guard = sql_policy;
        Ok(())
    }

    /// Read one C2 orientation snapshot from an MCP-visible profile without
    /// installing that profile into the caller's session lane.
    ///
    /// Fleet orientation adds only independent reach. It repeats the profile
    /// admission and per-connection limit installation used by profile switches
    /// and cross-database diff, while preserving the caller's pinned session,
    /// transaction, catalog cache, and quarantine state. Every failure stays
    /// attached to this one profile in the returned lane status.
    async fn read_orient_lane_from_profile(
        &self,
        cx: &Cx,
        profile: String,
        owner: Option<&str>,
        offset: usize,
        max_rows: usize,
        request_budget: &RequestBudget,
    ) -> FleetOrientLane {
        let lease = match self
            .profile_drain
            .admit_mcp_profile(&profile, self.mcp_exposure.is_exposed(&profile))
        {
            ProfileGenerationAdmission::Ready(lease) => lease,
            ProfileGenerationAdmission::NotExposed => {
                return FleetOrientLane::FailClosed {
                    profile,
                    reason: "profile is no longer exposed to this MCP caller",
                };
            }
            ProfileGenerationAdmission::Draining => {
                return FleetOrientLane::FailClosed {
                    profile,
                    reason: "profile is draining and cannot accept a fleet read",
                };
            }
        };
        let Some(connector) = &self.connector else {
            return FleetOrientLane::FailClosed {
                profile,
                reason: "fleet orientation is unavailable in this server instance",
            };
        };
        let policy = match profile_dispatch_policy(&lease) {
            Ok(policy) => policy,
            Err(_) => {
                return FleetOrientLane::FailClosed {
                    profile,
                    reason: "accepted profile policy is unavailable",
                };
            }
        };
        let (conn, _stateless) = match connector(cx, &lease).await {
            Ok(bundle) => bundle.into_parts(),
            Err(_) => return FleetOrientLane::Unreachable { profile },
        };
        let limits = match ConnectionLimitGuard::install(
            cx,
            conn.as_ref(),
            None,
            policy.request_timeout,
            request_budget.deadline(),
            Some(request_budget.db_quota()),
        ) {
            Ok(limits) => limits,
            Err(_) => return FleetOrientLane::Unreachable { profile },
        };

        let orient = async {
            let observed = ReadUncertaintyConn {
                inner: conn.as_ref(),
                quarantine: None,
                provenance: ReadQueryProvenance::ServerRead,
            };
            let connection = describe_conn(cx, &observed).await?;
            let catalog_revision = OracleCatalogResolverCache::new().generation().0;
            let snapshot =
                load_orient_snapshot(cx, &observed, owner, catalog_revision, offset, max_rows)
                    .await?;
            Ok::<_, DbError>((connection, snapshot))
        }
        .await;
        let restore = limits.restore();

        match (orient, restore) {
            (Ok((connection, snapshot)), Ok(())) => FleetOrientLane::Reachable {
                profile,
                evidence: Box::new(FleetOrientEvidence {
                    connection,
                    snapshot,
                }),
            },
            _ => FleetOrientLane::Unreachable { profile },
        }
    }

    /// Search one profile's names-only catalog contribution without installing
    /// it into the caller's session lane.
    ///
    /// This is intentionally stricter than fleet orientation: profiles that
    /// cannot be admitted, connected, or audit-bound are absent from the
    /// *merged index*. Exposing a lane roster or a per-profile object count
    /// would let a caller distinguish a forbidden profile from an absent one.
    /// The profile is admitted before its connector is touched, and its own Arc
    /// M policy serializes the source row before any fleet aggregation occurs.
    async fn read_fleet_catalog_profile(
        &self,
        cx: &Cx,
        request: FleetCatalogRequest<'_>,
    ) -> Option<FleetCatalogProfileResult> {
        let FleetCatalogRequest {
            profile,
            owner,
            object_types,
            name_like,
            max_rows,
            request_budget,
            subject,
        } = request;
        let lease = match self
            .profile_drain
            .admit_mcp_profile(&profile, self.mcp_exposure.is_exposed(&profile))
        {
            ProfileGenerationAdmission::Ready(lease) => lease,
            ProfileGenerationAdmission::NotExposed | ProfileGenerationAdmission::Draining => {
                return None;
            }
        };
        let connector = self.connector.as_ref()?;
        let policy = profile_dispatch_policy(&lease).ok()?;
        let (conn, _stateless) = connector(cx, &lease).await.ok()?.into_parts();
        let limits = ConnectionLimitGuard::install(
            cx,
            conn.as_ref(),
            None,
            policy.request_timeout,
            request_budget.deadline(),
            Some(request_budget.db_quota()),
        )
        .ok()?;

        let catalog = async {
            let observed = ReadUncertaintyConn {
                inner: conn.as_ref(),
                quarantine: None,
                provenance: ReadQueryProvenance::ServerRead,
            };
            let objects = if let Some(object_types) = object_types {
                search_objects_by_types(
                    cx,
                    &observed,
                    owner,
                    object_types,
                    name_like,
                    SearchDetailLevel::Names,
                    max_rows,
                )
                .await?
            } else {
                search_objects(
                    cx,
                    &observed,
                    owner,
                    None,
                    name_like,
                    SearchDetailLevel::Names,
                    max_rows,
                )
                .await?
            };
            let source_row = objects.first().map(fleet_catalog_source_row);
            let mut audit_response = QueryResponse {
                columns: source_row
                    .as_ref()
                    .map(|row| row.columns.iter().map(|(name, _)| name.clone()).collect())
                    .unwrap_or_default(),
                rows: Vec::new(),
                row_count: objects.len(),
                truncated: objects.len() == max_rows,
                next_cursor: None,
                total_bytes: 0,
                observed_scn: None,
                rls_vpd: None,
                mask_certificate: source_row.as_ref().and_then(|row| {
                    policy
                        .result_masking
                        .as_ref()
                        .and_then(|masking| masking.certificate_for_row(row))
                }),
            };
            bind_result_masking_audit(
                cx,
                &observed,
                self.auditor.as_deref(),
                subject,
                "oracle_search_objects",
                FLEET_CATALOG_AUDIT_SQL,
                &mut audit_response,
            )
            .await
            .map_err(|error| DbError::Refused(Box::new(error)))?;
            Ok::<_, DbError>(FleetCatalogProfileResult {
                profile,
                results: objects
                    .iter()
                    .map(|object| {
                        fleet_catalog_result_row(
                            lease.profile(),
                            object,
                            policy.result_masking.as_ref(),
                        )
                    })
                    .collect(),
                mask_certificate: audit_response.mask_certificate,
                truncated: audit_response.truncated,
            })
        }
        .await;
        let restore = limits.restore();
        match (catalog, restore) {
            (Ok(result), Ok(())) => Some(result),
            _ => None,
        }
    }

    fn connection_quarantine(&self) -> Result<Option<ConnectionQuarantine>, ErrorEnvelope> {
        self.quarantine
            .lock()
            .map(|guard| guard.clone())
            .map_err(|err| {
                ErrorEnvelope::new(
                    ErrorClass::Internal,
                    format!("connection-quarantine mutex lock failed: {err}"),
                )
            })
    }

    fn clear_connection_quarantine(&self) -> Result<(), ErrorEnvelope> {
        let mut guard = self.quarantine.lock().map_err(|err| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                format!("connection-quarantine mutex lock failed: {err}"),
            )
        })?;
        *guard = None;
        Ok(())
    }

    fn quarantined_connection_error(&self, quarantine: &ConnectionQuarantine) -> ErrorEnvelope {
        ErrorEnvelope::new(
            ErrorClass::RuntimeStateRequired,
            format!(
                "active Oracle connection is quarantined after {}: {}",
                audit_outcome_label(quarantine.outcome),
                quarantine.message
            ),
        )
        .with_next_step("switch to a fresh profile connection or restart the server")
        .with_next_step("do not retry non-idempotent work until the database outcome is verified")
    }

    async fn recycle_pinned_session_if_needed(
        &self,
        cx: &Cx,
        request_budget: &RequestBudget,
    ) -> Result<(), ErrorEnvelope> {
        let Some(quarantine) = self.connection_quarantine()? else {
            return Ok(());
        };
        if !quarantine.recycle_allowed {
            return Err(self.quarantined_connection_error(&quarantine));
        }
        let Some(connector) = &self.connector else {
            return Err(self.quarantined_connection_error(&quarantine));
        };

        let profile = {
            let state = self.state.lock(cx).await.map_err(|_| {
                ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
            })?;
            let Some(profile) = state.active_profile.clone() else {
                return Ok(());
            };
            let Some(generation) = state.profile_generation.as_ref() else {
                return Err(profile_generation_inactive_error(&profile));
            };
            if generation.is_draining() {
                return Err(profile_draining_error(&profile));
            }
            profile
        };
        {
            let state = self.state.lock(cx).await.map_err(|_| {
                ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
            })?;
            if state.checkpoints.is_open() {
                // Oracle discards the transaction when its physical session is
                // lost.  Do not silently swap the wire and leave the caller
                // believing the checkpoint chain survived on the new session.
                state.checkpoints.clear();
                drop(state);
                let message = "pinned Oracle session was lost while the reversible workspace was open; Oracle rolled back the checkpoint chain and the session will not be re-leased automatically";
                mark_connection_quarantined(&self.quarantine, AuditOutcome::RolledBack, message)?;
                return Err(
                    ErrorEnvelope::new(ErrorClass::RuntimeStateRequired, message)
                        .with_statement_outcome(StatementOutcome::RolledBack)
                        .with_next_step("verify the rolled-back work, then switch or restart the profile session"),
                );
            }
        }
        request_budget.enforce(cx).map_err(DbError::into_envelope)?;
        let old_quarantine = self.connection_quarantine()?;
        let old_quarantine = old_quarantine
            .as_ref()
            .filter(|quarantine| quarantine.recycle_allowed)
            .cloned()
            .ok_or_else(|| {
                self.connection_quarantine()
                    .ok()
                    .flatten()
                    .map(|quarantine| self.quarantined_connection_error(&quarantine))
                    .unwrap_or_else(|| {
                        ErrorEnvelope::new(
                            ErrorClass::RuntimeStateRequired,
                            "pinned session recycle lost its quarantine marker",
                        )
                    })
            })?;

        let profile_generation = match self
            .profile_drain
            .admit_mcp_profile(&profile, self.mcp_exposure.is_exposed(&profile))
        {
            ProfileGenerationAdmission::Ready(lease) => lease,
            ProfileGenerationAdmission::NotExposed => return Err(profile_not_available(&profile)),
            ProfileGenerationAdmission::Draining => return Err(profile_draining_error(&profile)),
        };
        let (conn, stateless_conn) = connector(cx, &profile_generation)
            .await
            .map_err(DbError::into_envelope)?
            .into_parts();
        let ProfileDispatchPolicy {
            level,
            request_timeout,
            max_query_cost,
            cumulative_query_cost_budget,
            result_masking,
            sql_policy,
            fga_evidence_policy,
            require_security_feature_evidence,
            require_hard_parse_evidence,
            require_query_cost_estimate,
            trusted_views,
        } = profile_dispatch_policy(&profile_generation)?;
        let new_custom_catalog = match &self.custom_loader {
            Some(loader) => loader(&profile_generation, &level)?,
            None => CustomToolCatalog::default(),
        };
        let generation = profile_generation.generation();
        let mut pending_profile_generation = Some(profile_generation);
        let mut retired_connections = None;
        let mut retired_generation = None;
        let mut state = self.state.lock(cx).await.map_err(|_| {
            ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
        })?;
        let old_request_timeout = self.request_timeout()?;
        let old_max_query_cost = self.max_query_cost()?;
        let old_cumulative_query_cost_budget = self.cumulative_query_cost_budget()?;
        let old_result_masking = self.result_masking_policy()?;
        let old_sql_policy = self.sql_policy()?;
        let custom_catalog = ActiveCustomCatalog::new(
            state.custom_catalog.generation.saturating_add(1),
            new_custom_catalog,
        );
        self.profile_drain
            .commit_generation(&profile, generation, || {
                self.set_request_timeout(request_timeout)?;
                if let Err(err) = self.set_max_query_cost(max_query_cost) {
                    let _ = self.set_request_timeout(old_request_timeout);
                    return Err(err);
                }
                if let Err(err) =
                    self.set_cumulative_query_cost_budget(cumulative_query_cost_budget)
                {
                    let _ = self.set_request_timeout(old_request_timeout);
                    let _ = self.set_max_query_cost(old_max_query_cost);
                    return Err(err);
                }
                if let Err(err) = self.set_result_masking_policy(result_masking) {
                    let _ = self.set_request_timeout(old_request_timeout);
                    let _ = self.set_max_query_cost(old_max_query_cost);
                    let _ = self.set_cumulative_query_cost_budget(old_cumulative_query_cost_budget);
                    return Err(err);
                }
                if let Err(err) = self.set_sql_policy(sql_policy) {
                    let _ = self.set_request_timeout(old_request_timeout);
                    let _ = self.set_max_query_cost(old_max_query_cost);
                    let _ = self
                        .set_cumulative_query_cost_budget(old_cumulative_query_cost_budget.clone());
                    let _ = self.set_result_masking_policy(old_result_masking);
                    return Err(err);
                }
                if let Err(err) = self.clear_connection_quarantine() {
                    let _ = self.set_request_timeout(old_request_timeout);
                    let _ = self.set_max_query_cost(old_max_query_cost);
                    let _ = self.set_cumulative_query_cost_budget(old_cumulative_query_cost_budget);
                    let _ = self.set_result_masking_policy(old_result_masking);
                    let _ = self.set_sql_policy(old_sql_policy);
                    return Err(err);
                }
                let profile_generation = pending_profile_generation.take().ok_or_else(|| {
                    ErrorEnvelope::new(
                        ErrorClass::Internal,
                        "prepared profile generation was already consumed",
                    )
                })?;
                let previous_conn = std::mem::replace(&mut state.conn, conn);
                let previous_stateless =
                    std::mem::replace(&mut state.stateless_conn, stateless_conn);
                retired_connections = Some((previous_conn, previous_stateless));
                retired_generation = state.profile_generation.replace(profile_generation);
                state.profile_classifier = served_classifier::ProfileClassifier::activate(
                    state.active_profile.clone(),
                    state.profile_generation.as_ref(),
                );
                state.current_schema = None;
                state.level = level;
                state.fga_evidence_policy = fga_evidence_policy;
                state.require_security_feature_evidence = require_security_feature_evidence;
                state.require_hard_parse_evidence = require_hard_parse_evidence;
                state.require_query_cost_estimate = require_query_cost_estimate;
                state.trusted_views = trusted_views;
                let routine_fga = state.fga_evidence_policy;
                let routine_security = state.require_security_feature_evidence;
                let routine_views = Arc::clone(&state.trusted_views);
                state.profile_classifier.set_read_policy(
                    routine_fga,
                    routine_security,
                    routine_views,
                );
                state.custom_catalog = custom_catalog;
                state.grant_generation = state.grant_generation.saturating_add(1);
                state.execute_grants.clear();
                state.pending_scopes.clear();
                state.scoped_grants.revoke_all();
                state.execute_approved_tokens.clear();
                state.patch_previews.clear();
                state
                    .catalog_cache
                    .invalidate(CatalogInvalidation::Reconnect);
                state
                    .orient_snapshots
                    .lock()
                    .map_err(|err| {
                        ErrorEnvelope::new(
                            ErrorClass::Internal,
                            format!("oracle_orient snapshot cache lock failed: {err}"),
                        )
                    })?
                    .clear();
                state.read_only_backstop.reset();
                state.checkpoints.clear();
                Ok(())
            })
            .map_err(|()| profile_draining_error(&profile))??;
        drop(retired_generation);
        drop(state);

        let recycle_evidence = DbEvidence::unavailable("pinned_session_recycle");
        append_lifecycle_audit(
            self.auditor.as_deref(),
            &self.default_audit_subject,
            Some(&recycle_evidence),
            DispatchCloseReason::SessionRecycle,
            old_quarantine.outcome,
        )?;
        if let Some((previous_conn, previous_stateless)) = retired_connections {
            close_retired_connections(
                cx,
                previous_conn.as_ref(),
                previous_stateless.as_deref(),
                "session_recycle",
            )
            .await;
        }
        let _ = (profile, generation, old_quarantine);
        emit_lease_event("lease.relet", "recoverable_quarantine");
        Ok(())
    }

    fn dispatch_request_budget(
        &self,
        cx: &Cx,
        context: DispatchContext<'_>,
    ) -> Result<RequestBudget, ErrorEnvelope> {
        let timeout = self.request_timeout()?;
        let admitted_at = context.admitted_at().unwrap_or_else(|| cx.now());
        let budget = if let Some(lane_budget) = context.request_budget() {
            lane_budget.tighten_timeout(timeout.unwrap_or(DEFAULT_REQUEST_TIMEOUT))
        } else {
            let caller_budget = context.caller_budget().unwrap_or_else(|| cx.budget());
            RequestBudget::from_call_timeout(admitted_at, timeout).meet(caller_budget)
        };
        budget.enforce(cx).map_err(DbError::into_envelope)?;
        Ok(budget)
    }
}

/// The process-wide strict SQL classifier for caller-supplied SQL (the
/// fail-closed `UnknownOracle`). `Classifier::classify` takes `&self` and is
/// pure given a fixed config + oracle, so every request arm can share one
/// instance instead of rebuilding it on each call.
///
/// The served surface opts into the `.102` qualified-paren-less-callable guard:
/// Oracle invokes a zero-arg function with no parentheses, so
/// `SELECT app_admin.run_ddl FROM dual` *runs* `run_ddl`, but the `ident(`-only
/// UDF scan reads it as a column reference and clears it to Safe. The guard
/// forces a `SELECT` carrying a qualified identifier in value position whose
/// qualifier is not an exact relation/alias in the current or correlated scope to
/// `≥ Guarded` (so this READ_ONLY-ceilinged gate refuses it). It is surgical —
/// an in-scope `alias.column` reference is never flagged.
///
static DEFAULT_CLASSIFIER: LazyLock<Classifier> = LazyLock::new(|| {
    Classifier::new(ClassifierConfig::new().with_unresolved_qualified_calls_guarded())
});

/// The deliberately narrow text-only precheck for a served read that will
/// immediately pass through [`resolve_read_only_relations`]. The semantic phase
/// binds the exact live relation/VPD/virtual-column proof into a strict
/// classifier before Oracle sees caller SQL. This explicit opt-out preserves
/// that two-phase protocol after the guard library default became fail-closed;
/// it is never a standalone admission gate.
static READ_PRECHECK_CLASSIFIER: LazyLock<Classifier> = LazyLock::new(|| {
    Classifier::engine_free_baseline(
        ClassifierConfig::new().with_unresolved_qualified_calls_guarded(),
    )
});

/// Serialize a slice of rows to a JSON array via the canonical row serializer.
fn rows_to_json(rows: &[oraclemcp_db::OracleRow]) -> Value {
    let opts = SerializeOptions::default();
    Value::Array(rows.iter().map(|r| serialize_row(r, &opts)).collect())
}

/// Serialize source-search rows with a per-line cap before they enter an MCP
/// response. `ALL_SOURCE.TEXT` is normally short, but generated source can use
/// multi-thousand-character lines; preserving the line number while bounding
/// its text lets callers fetch an exact range with `oracle_get_source`.
fn source_search_rows_to_json(
    rows: &[oraclemcp_db::OracleRow],
    max_line_chars: usize,
) -> (Value, usize) {
    let Value::Array(mut matches) = rows_to_json(rows) else {
        unreachable!("rows_to_json always produces an array")
    };
    let marker_chars = SOURCE_SEARCH_LINE_TRUNCATION_MARKER.chars().count();
    let content_cap = max_line_chars.saturating_sub(marker_chars);
    let mut truncated_lines = 0_usize;

    for matched in &mut matches {
        let Some(object) = matched.as_object_mut() else {
            continue;
        };
        let Some(text) = object.get("TEXT").and_then(Value::as_str) else {
            continue;
        };
        let char_count = text.chars().count();
        if char_count <= max_line_chars {
            continue;
        }

        let mut truncated = text.chars().take(content_cap).collect::<String>();
        truncated.push_str(SOURCE_SEARCH_LINE_TRUNCATION_MARKER);
        object.insert("TEXT".to_owned(), Value::String(truncated));
        object.insert("TEXT_TRUNCATED".to_owned(), Value::Bool(true));
        object.insert("TEXT_CHAR_COUNT".to_owned(), json!(char_count));
        truncated_lines = truncated_lines.saturating_add(1);
    }

    (Value::Array(matches), truncated_lines)
}

async fn send_stream_frame(cx: &Cx, frames: &ToolStreamSender, frame: ToolStreamFrame) -> bool {
    frames.send(cx, frame).await.is_ok()
}

/// The agent-facing `oracle_list_profiles` response (E5). Only profiles the
/// dispatcher's [`McpExposurePolicy`] admits are surfaced — a non-exposed
/// profile is omitted entirely (not redacted), so an agent never learns it
/// exists. The CLI/operator path uses `cfg.list_profiles()` directly and still
/// sees every profile.
fn profiles_response(
    exposure: &McpExposurePolicy,
    drain: &ProfileDrainState,
) -> Result<Value, ErrorEnvelope> {
    drain
        .mcp_profiles_snapshot(exposure)
        .map(|profiles| json!({ "profiles": profiles }))
        .ok_or_else(|| {
            DbError::UnsupportedAuth("accepted runtime config snapshot is unavailable".to_owned())
                .into_envelope()
        })
}

/// Fail-closed envelope (E5) for a profile that is not exposed to the MCP
/// surface. Deliberately indistinguishable from an unknown profile so a guessed
/// non-exposed name leaks nothing: same class, same message, no acknowledgement
/// that the name happens to match a hidden profile.
pub fn profile_not_available(profile: &str) -> ErrorEnvelope {
    invalid_args(format!(
        "connection profile `{profile}` is not available on this MCP server"
    ))
    .with_suggested_tool("oracle_list_profiles")
    .with_next_step("call oracle_list_profiles to see the profiles this server exposes")
}

/// Fail-closed envelope for profiles drained by an accepted config reload.
pub fn profile_draining_error(profile: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::RuntimeStateRequired,
        format!("connection profile `{profile}` is draining after config reload"),
    )
    .with_suggested_tool("oracle_list_profiles")
    .with_next_step("open a new lane on a listed profile")
    .with_next_step("delete this MCP session to close a lane pinned to the drained profile")
}

fn profile_generation_inactive_error(profile: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::RuntimeStateRequired,
        format!(
            "connection lane for profile `{profile}` no longer owns an active profile generation"
        ),
    )
    .with_next_step("open a new MCP session to create a fresh profile-generation lane")
}

/// Shared hot-reload drain gate for profile-scoped dispatch.
#[derive(Clone, Default)]
pub struct ProfileDrainState {
    package_runs: oraclemcp_core::custom_tools::PackageRunRegistry,
    inner: Arc<SyncMutex<ProfileDrainInner>>,
}

#[derive(Debug)]
struct ProfileDrainInner {
    profiles: HashMap<String, ProfileLifecycle>,
    accepted_config: Option<Arc<OracleMcpConfig>>,
    snapshot_required: bool,
}

impl Default for ProfileDrainInner {
    fn default() -> Self {
        Self {
            profiles: HashMap::new(),
            accepted_config: Some(Arc::new(OracleMcpConfig::default())),
            snapshot_required: false,
        }
    }
}

#[derive(Debug)]
struct ProfileLifecycle {
    current_generation: Option<u64>,
    last_generation: u64,
    live_generations: HashMap<u64, usize>,
    manually_drained: HashSet<u64>,
    mcp_exposed: Option<bool>,
}

impl ProfileLifecycle {
    fn initial() -> Self {
        Self {
            current_generation: Some(1),
            last_generation: 1,
            live_generations: HashMap::new(),
            manually_drained: HashSet::new(),
            mcp_exposed: None,
        }
    }

    fn advance_generation(&mut self) {
        self.current_generation = self.last_generation.checked_add(1).inspect(|next| {
            self.last_generation = *next;
        });
    }

    fn current_is_draining(&self) -> bool {
        self.current_generation
            .is_none_or(|generation| self.manually_drained.contains(&generation))
    }

    fn has_live_stale_generation(&self) -> bool {
        self.live_generations
            .keys()
            .any(|generation| Some(*generation) != self.current_generation)
    }
}

/// One live lane's binding to the exact profile generation it opened from.
/// Dropping the lease releases that generation's lifecycle reference.
pub struct ProfileGenerationLease {
    state: ProfileDrainState,
    profile: String,
    generation: u64,
    config: Option<Arc<OracleMcpConfig>>,
    snapshot_required: bool,
}

impl std::fmt::Debug for ProfileGenerationLease {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileGenerationLease")
            .field("profile", &self.profile)
            .field("generation", &self.generation)
            .field("draining", &self.is_draining())
            .finish()
    }
}

impl ProfileGenerationLease {
    /// Profile name bound by this lease.
    #[must_use]
    pub fn profile(&self) -> &str {
        &self.profile
    }

    /// Monotone generation number bound by this lease.
    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    /// Immutable accepted configuration snapshot captured atomically with this
    /// generation reservation. Production leases always carry one; focused
    /// dispatcher tests built without service config may omit it.
    #[must_use]
    pub fn config(&self) -> Option<&OracleMcpConfig> {
        self.config.as_deref()
    }

    /// Whether this lease is no longer the admitted current generation.
    #[must_use]
    pub fn is_draining(&self) -> bool {
        self.state
            .generation_is_draining(&self.profile, self.generation)
    }

    /// Edition authority is revoked by the accepted config or a retired lane
    /// generation, even while this lease retains its original opted-in snapshot.
    fn edition_change_requests_enabled(&self) -> bool {
        let Ok(guard) = self.state.inner.lock() else {
            return false;
        };
        guard.profiles.get(&self.profile).is_some_and(|lifecycle| {
            lifecycle.current_generation == Some(self.generation)
                && !lifecycle.manually_drained.contains(&self.generation)
        }) && guard
            .accepted_config
            .as_deref()
            .and_then(|config| config.profile(&self.profile))
            .is_some_and(|profile| profile.edition_change_requests())
    }

    fn belongs_to(&self, state: &ProfileDrainState) -> bool {
        Arc::ptr_eq(&self.state.inner, &state.inner)
    }
}

impl Drop for ProfileGenerationLease {
    fn drop(&mut self) {
        self.state
            .release_generation(&self.profile, self.generation);
    }
}

/// Result of atomically checking MCP exposure and reserving a current profile
/// generation for a new lane or profile switch.
#[derive(Debug)]
pub enum ProfileGenerationAdmission {
    /// The profile is exposed and its current generation is reserved.
    Ready(ProfileGenerationLease),
    /// The profile is hidden from the MCP surface.
    NotExposed,
    /// No current usable generation exists (removed, drained, or lock poison).
    Draining,
}

impl std::fmt::Debug for ProfileDrainState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ProfileDrainState")
            .field("profiles", &self.draining_profiles())
            .finish()
    }
}

impl ProfileDrainState {
    /// Create an empty drain gate.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Create the runtime gate from the one configuration snapshot accepted at
    /// process startup. Later hot reloads replace this snapshot only inside the
    /// same mutex critical section that advances profile generations.
    #[must_use]
    pub fn from_config(config: OracleMcpConfig) -> Self {
        Self {
            package_runs: Default::default(),
            inner: Arc::new(SyncMutex::new(ProfileDrainInner {
                profiles: HashMap::new(),
                accepted_config: Some(Arc::new(config)),
                snapshot_required: true,
            })),
        }
    }

    /// Return the exact configuration generation currently accepted by the
    /// live service. A missing snapshot or poisoned lifecycle lock fails
    /// closed; serving paths must never compensate by re-reading the file.
    #[must_use]
    pub fn accepted_config(&self) -> Option<Arc<OracleMcpConfig>> {
        self.inner
            .lock()
            .ok()
            .and_then(|guard| guard.accepted_config.clone())
    }

    /// Return agent-visible profile metadata from one linearized generation
    /// snapshot. Config contents, exposure overrides, and generation usability
    /// are all examined while holding the same lifecycle lock.
    #[must_use]
    pub fn mcp_profiles_snapshot(
        &self,
        exposure: &McpExposurePolicy,
    ) -> Option<Vec<ProfileMetadata>> {
        let guard = self.inner.lock().ok()?;
        let config = guard.accepted_config.as_deref()?;
        Some(
            config
                .list_profiles()
                .into_iter()
                .filter(|metadata| {
                    let startup_exposed = exposure.is_exposed(&metadata.name);
                    let Some(lifecycle) = guard.profiles.get(&metadata.name) else {
                        return startup_exposed;
                    };
                    lifecycle.mcp_exposed.unwrap_or(startup_exposed)
                        && !lifecycle.current_is_draining()
                })
                .collect(),
        )
    }

    /// Return every agent-visible configured profile for a fleet operation.
    ///
    /// Unlike [`Self::mcp_profiles_snapshot`], this retains a profile that is
    /// currently draining. The caller still has to admit each lane below, but
    /// retaining it here lets a fleet response report `FAIL_CLOSED` rather than
    /// silently omit a database the caller was just permitted to observe.
    #[must_use]
    pub fn mcp_fleet_profiles_snapshot(
        &self,
        exposure: &McpExposurePolicy,
    ) -> Option<Vec<ProfileMetadata>> {
        let guard = self.inner.lock().ok()?;
        let config = guard.accepted_config.as_deref()?;
        Some(
            config
                .list_profiles()
                .into_iter()
                .filter(|metadata| {
                    let startup_exposed = exposure.is_exposed(&metadata.name);
                    guard
                        .profiles
                        .get(&metadata.name)
                        .and_then(|lifecycle| lifecycle.mcp_exposed)
                        .unwrap_or(startup_exposed)
                })
                .collect(),
        )
    }

    /// Replace the explicitly drained current-generation set atomically.
    /// Config reloads use [`Self::apply_config_reload_plan`] instead so retired
    /// generations remain monotone across later adjacent reloads.
    pub fn replace_draining_profiles<I, S>(&self, profiles: I)
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let requested: HashSet<String> = profiles.into_iter().map(Into::into).collect();
        let mut guard = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        for lifecycle in guard.profiles.values_mut() {
            lifecycle.manually_drained.clear();
        }
        for profile in requested {
            let lifecycle = guard
                .profiles
                .entry(profile)
                .or_insert_with(ProfileLifecycle::initial);
            if let Some(generation) = lifecycle.current_generation {
                lifecycle.manually_drained.insert(generation);
            }
        }
    }

    /// Apply a validated config transition atomically. Incompatible or removed
    /// generations are retired; later Retain decisions never reauthorize them.
    /// A replacement profile receives a fresh generation that new lanes may
    /// reserve while old live generations continue draining.
    pub fn apply_config_reload_plan(
        &self,
        plan: &ConfigReloadPlan,
        expected: &OracleMcpConfig,
        next: &OracleMcpConfig,
    ) -> Result<(), &'static str> {
        let mut guard = self
            .inner
            .lock()
            .map_err(|_| "profile generation state lock is poisoned")?;
        if let Some(current) = guard.accepted_config.as_deref()
            && current != expected
        {
            return Err("reload base does not match the accepted config generation");
        }
        if ConfigReloadPlan::between(expected, next) != *plan {
            return Err("reload plan does not match its exact config snapshots");
        }
        if !plan.hot_reloadable {
            return Err("reload plan requires a service restart");
        }
        for decision in &plan.profiles {
            let existed = guard.profiles.contains_key(&decision.profile);
            let lifecycle = guard
                .profiles
                .entry(decision.profile.clone())
                .or_insert_with(ProfileLifecycle::initial);
            if decision.mcp_exposure_changed || matches!(decision.action, ReloadProfileAction::Add)
            {
                lifecycle.mcp_exposed = decision.next_mcp_exposed;
            }
            match (decision.action, decision.reason) {
                (ReloadProfileAction::Retain, _) => {}
                (ReloadProfileAction::Add, _) if !existed => {}
                (ReloadProfileAction::Add, _) => lifecycle.advance_generation(),
                (ReloadProfileAction::Drain, ReloadProfileReason::Removed) => {
                    lifecycle.current_generation = None;
                }
                (ReloadProfileAction::Drain, _) => lifecycle.advance_generation(),
            }
        }
        guard.accepted_config = Some(Arc::new(next.clone()));
        Ok(())
    }

    /// Atomically check effective MCP exposure and reserve the current
    /// generation for a new lane. `startup_exposed` is the immutable startup
    /// policy fallback until the first applied reload supplies a live value.
    #[must_use]
    pub fn admit_mcp_profile(
        &self,
        profile: &str,
        startup_exposed: bool,
    ) -> ProfileGenerationAdmission {
        let Ok(mut guard) = self.inner.lock() else {
            return ProfileGenerationAdmission::Draining;
        };
        let config = guard.accepted_config.clone();
        let snapshot_required = guard.snapshot_required;
        if snapshot_required
            && config
                .as_deref()
                .and_then(|accepted| accepted.profile(profile))
                .is_none()
        {
            return ProfileGenerationAdmission::NotExposed;
        }
        if let Some(lifecycle) = guard.profiles.get(profile) {
            if !lifecycle.mcp_exposed.unwrap_or(startup_exposed) {
                return ProfileGenerationAdmission::NotExposed;
            }
        } else if !startup_exposed {
            // Refuse hidden/unknown guesses before allocating lifecycle state.
            return ProfileGenerationAdmission::NotExposed;
        }
        let lifecycle = guard
            .profiles
            .entry(profile.to_owned())
            .or_insert_with(ProfileLifecycle::initial);
        let Some(generation) = lifecycle.current_generation else {
            return ProfileGenerationAdmission::Draining;
        };
        if lifecycle.manually_drained.contains(&generation) {
            return ProfileGenerationAdmission::Draining;
        }
        let live = lifecycle.live_generations.entry(generation).or_default();
        *live = live.saturating_add(1);
        ProfileGenerationAdmission::Ready(ProfileGenerationLease {
            state: self.clone(),
            profile: profile.to_owned(),
            generation,
            config,
            snapshot_required,
        })
    }

    fn bind_existing_profile(&self, profile: &str) -> Option<ProfileGenerationLease> {
        let mut guard = self.inner.lock().ok()?;
        let config = guard.accepted_config.clone();
        let snapshot_required = guard.snapshot_required;
        if snapshot_required
            && config
                .as_deref()
                .and_then(|accepted| accepted.profile(profile))
                .is_none()
        {
            return None;
        }
        let lifecycle = guard
            .profiles
            .entry(profile.to_owned())
            .or_insert_with(ProfileLifecycle::initial);
        let generation = lifecycle.current_generation?;
        let live = lifecycle.live_generations.entry(generation).or_default();
        *live = live.saturating_add(1);
        Some(ProfileGenerationLease {
            state: self.clone(),
            profile: profile.to_owned(),
            generation,
            config,
            snapshot_required,
        })
    }

    /// Effective MCP exposure after live reload overrides the startup policy.
    #[must_use]
    pub fn is_mcp_exposed(&self, profile: &str, startup_exposed: bool) -> bool {
        self.inner.lock().is_ok_and(|guard| {
            guard
                .profiles
                .get(profile)
                .and_then(|lifecycle| lifecycle.mcp_exposed)
                .unwrap_or(startup_exposed)
        })
    }

    /// Whether a profile is both exposed and backed by an admitted current
    /// generation. Exposure and generation are read from one mutex snapshot so
    /// a concurrent visible-to-hidden reload cannot splice the old exposure
    /// value together with the new non-draining generation.
    #[must_use]
    pub fn is_mcp_available(&self, profile: &str, startup_exposed: bool) -> bool {
        self.inner.lock().is_ok_and(|guard| {
            let Some(lifecycle) = guard.profiles.get(profile) else {
                return startup_exposed;
            };
            lifecycle.mcp_exposed.unwrap_or(startup_exposed) && !lifecycle.current_is_draining()
        })
    }

    /// Whether the current generation cannot admit a new lane. A poisoned lock
    /// fails closed.
    #[must_use]
    pub fn is_draining(&self, profile: &str) -> bool {
        self.inner
            .lock()
            .map(|guard| {
                guard
                    .profiles
                    .get(profile)
                    .is_some_and(ProfileLifecycle::current_is_draining)
            })
            .unwrap_or(true)
    }

    fn generation_is_draining(&self, profile: &str, generation: u64) -> bool {
        self.inner
            .lock()
            .map(|guard| {
                guard.profiles.get(profile).is_none_or(|lifecycle| {
                    lifecycle.current_generation != Some(generation)
                        || lifecycle.manually_drained.contains(&generation)
                })
            })
            .unwrap_or(true)
    }

    fn commit_generation<T>(
        &self,
        profile: &str,
        generation: u64,
        commit: impl FnOnce() -> T,
    ) -> Result<T, ()> {
        let guard = self.inner.lock().map_err(|_| ())?;
        let lifecycle = guard.profiles.get(profile).ok_or(())?;
        if lifecycle.current_generation != Some(generation)
            || lifecycle.manually_drained.contains(&generation)
        {
            return Err(());
        }
        Ok(commit())
    }

    fn release_generation(&self, profile: &str, generation: u64) {
        let Ok(mut guard) = self.inner.lock() else {
            return;
        };
        let Some(lifecycle) = guard.profiles.get_mut(profile) else {
            return;
        };
        let Some(count) = lifecycle.live_generations.get_mut(&generation) else {
            return;
        };
        *count = count.saturating_sub(1);
        if *count == 0 {
            lifecycle.live_generations.remove(&generation);
            lifecycle.manually_drained.remove(&generation);
            emit_lease_event("lease.released", "last_generation_reference_released");
        }
    }

    /// Sorted profiles with at least one live retired generation or an
    /// explicitly drained current generation.
    #[must_use]
    pub fn draining_profiles(&self) -> Vec<String> {
        let mut profiles = self
            .inner
            .lock()
            .map(|guard| {
                guard
                    .profiles
                    .iter()
                    .filter(|(_, lifecycle)| {
                        (lifecycle.current_is_draining() && !lifecycle.live_generations.is_empty())
                            || lifecycle.has_live_stale_generation()
                    })
                    .map(|(profile, _)| profile.clone())
                    .collect::<Vec<_>>()
            })
            .unwrap_or_default();
        profiles.sort();
        profiles
    }
}

#[cfg(test)]
mod profile_drain_state_tests {
    use super::*;

    #[test]
    fn issue35_profile_trusted_views_reach_dispatch_policy() {
        let config = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "trusted"
            description = "trusted view proof profile"
            connect_string = "trusted:1521/svc"
            trusted_views = ["APP.REPORTING_VIEW"]
            "#,
        )
        .expect("trusted-view profile config");
        let drain = ProfileDrainState::from_config(config);
        let lease = match drain.admit_mcp_profile("trusted", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("trusted profile was not admitted: {other:?}"),
        };
        let policy = profile_dispatch_policy(&lease).expect("profile policy");
        assert_eq!(policy.trusted_views.as_ref(), ["APP.REPORTING_VIEW"]);
    }

    #[test]
    fn issue35_served_read_proof_receives_profile_trusted_views() {
        let config = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "trusted"
            description = "trusted view proof profile"
            connect_string = "trusted:1521/svc"
            trusted_views = ["APP.V35_OUTER"]
            "#,
        )
        .expect("trusted-view profile config");
        let drain = ProfileDrainState::from_config(config);
        let lease = match drain.admit_mcp_profile("trusted", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("trusted profile was not admitted: {other:?}"),
        };
        let policy = profile_dispatch_policy(&lease).expect("profile policy");

        let read_policy = read_proof_policy(
            policy.fga_evidence_policy,
            policy.require_security_feature_evidence,
            policy.trusted_views.as_ref(),
            None,
        );
        assert_eq!(read_policy.trusted_views, ["APP.V35_OUTER"]);
    }

    /// The profile's list reaches the served read proof as a prover; a
    /// profile that trusts no policy function gets none, so every VPD row
    /// stays Unknown.
    #[test]
    fn issue34rdk_trusted_policy_functions_reach_the_served_read_proof() {
        let config = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "trusted"
            description = "trusted policy function profile"
            connect_string = "trusted:1521/svc"
            trusted_policy_functions = ["APP.POLICY_FN"]

            [[profiles]]
            name = "plain"
            description = "no trusted policy function"
            connect_string = "plain:1521/svc"
            "#,
        )
        .expect("trusted policy function config");
        let drain = ProfileDrainState::from_config(config);
        let cache = OracleCatalogResolverCache::new();
        for (profile, expect_prover) in [
            ("trusted", cfg!(feature = "plsql-intelligence")),
            ("plain", false),
        ] {
            let lease = match drain.admit_mcp_profile(profile, true) {
                ProfileGenerationAdmission::Ready(lease) => lease,
                other => panic!("{profile} was not admitted: {other:?}"),
            };
            let classifier =
                served_classifier::ProfileClassifier::activate(Some(profile.into()), Some(&lease));
            assert_eq!(
                classifier.policy_function_prover(&cache).is_some(),
                expect_prover,
                "{profile}"
            );
        }
    }

    #[test]
    fn incompatible_generation_stays_drained_after_later_retain_reload() {
        let admin = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            description = "initial"
            connect_string = "prod:1521/svc"
            max_level = "ADMIN"
            "#,
        )
        .expect("initial config");
        let lowered = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            description = "initial"
            connect_string = "prod:1521/svc"
            max_level = "READ_ONLY"
            "#,
        )
        .expect("lowered config");
        let relabelled = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            description = "harmless metadata edit"
            connect_string = "prod:1521/svc"
            max_level = "READ_ONLY"
            "#,
        )
        .expect("metadata-only config");

        let drain = ProfileDrainState::from_config(admin.clone());
        let old_admin = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("initial generation was not admitted: {other:?}"),
        };
        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&admin, &lowered),
                &admin,
                &lowered,
            )
            .expect("lowering reload applies");
        assert!(old_admin.is_draining());
        let current_read_only = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("replacement generation was not admitted: {other:?}"),
        };
        assert_ne!(old_admin.generation(), current_read_only.generation());
        assert!(!current_read_only.is_draining());

        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&lowered, &relabelled),
                &lowered,
                &relabelled,
            )
            .expect("metadata reload applies");
        assert!(
            old_admin.is_draining(),
            "a later compatible reload must not revive the older ADMIN generation"
        );
        assert!(
            !current_read_only.is_draining(),
            "the compatible current READ_ONLY generation remains admitted"
        );

        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&relabelled, &relabelled),
                &relabelled,
                &relabelled,
            )
            .expect("no-op reload applies");
        assert!(
            old_admin.is_draining(),
            "a later no-op reload must not revive the older ADMIN generation"
        );
        assert!(
            !current_read_only.is_draining(),
            "the current READ_ONLY generation survives a no-op reload"
        );
        assert_eq!(drain.draining_profiles(), vec!["prod"]);

        drop(old_admin);
        assert!(
            drain.draining_profiles().is_empty(),
            "closing the last old-generation lane clears only that stale generation"
        );
    }

    #[test]
    fn removed_then_readded_name_never_reuses_the_removed_generation() {
        let present = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "old:1521/svc"
            "#,
        )
        .expect("present config");
        let removed = OracleMcpConfig::from_toml_str("").expect("empty config");
        let readded = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "new:1521/svc"
            "#,
        )
        .expect("readded config");
        let drain = ProfileDrainState::from_config(present.clone());
        let removed_generation = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("initial generation was not admitted: {other:?}"),
        };

        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&present, &removed),
                &present,
                &removed,
            )
            .expect("removal applies");
        assert!(removed_generation.is_draining());
        assert!(matches!(
            drain.admit_mcp_profile("prod", true),
            ProfileGenerationAdmission::NotExposed
        ));

        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&removed, &readded),
                &removed,
                &readded,
            )
            .expect("re-add applies");
        let readded_generation = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("readded generation was not admitted: {other:?}"),
        };
        assert_ne!(
            removed_generation.generation(),
            readded_generation.generation()
        );
        assert!(removed_generation.is_draining());
        assert!(!readded_generation.is_draining());
    }

    #[test]
    fn exposure_removal_survives_unrelated_reloads_and_hides_current_generation() {
        let visible = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            description = "visible"
            connect_string = "prod:1521/svc"
            mcp_exposed = true
            "#,
        )
        .expect("visible config");
        let hidden = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            description = "visible"
            connect_string = "prod:1521/svc"
            mcp_exposed = false
            "#,
        )
        .expect("hidden config");
        let relabelled_hidden = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            description = "still hidden"
            connect_string = "prod:1521/svc"
            mcp_exposed = false
            "#,
        )
        .expect("relabelled hidden config");
        let drain = ProfileDrainState::from_config(visible.clone());
        let visible_generation = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("visible generation was not admitted: {other:?}"),
        };

        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&visible, &hidden),
                &visible,
                &hidden,
            )
            .expect("exposure removal applies");
        assert!(visible_generation.is_draining());
        assert!(!drain.is_mcp_exposed("prod", true));
        assert!(
            !drain.is_draining("prod"),
            "the replacement generation is usable; exposure alone must hide it"
        );
        assert!(!drain.is_mcp_available("prod", true));
        assert!(matches!(
            drain.admit_mcp_profile("prod", true),
            ProfileGenerationAdmission::NotExposed
        ));

        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&hidden, &relabelled_hidden),
                &hidden,
                &relabelled_hidden,
            )
            .expect("hidden metadata reload applies");
        assert!(visible_generation.is_draining());
        assert!(!drain.is_mcp_exposed("prod", true));
        let listed = profiles_response(&McpExposurePolicy::AllowAll, &drain)
            .expect("accepted profile snapshot");
        assert_eq!(listed["profiles"], json!([]));
    }

    #[test]
    fn retain_reload_does_not_revoke_operator_selected_initially_hidden_profile() {
        let hidden = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "operator_only"
            description = "before"
            connect_string = "prod:1521/svc"
            mcp_exposed = false
            "#,
        )
        .expect("hidden config");
        let relabelled = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "operator_only"
            description = "after"
            connect_string = "prod:1521/svc"
            mcp_exposed = false
            "#,
        )
        .expect("relabelled hidden config");
        let drain = ProfileDrainState::from_config(hidden.clone());

        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&hidden, &relabelled),
                &hidden,
                &relabelled,
            )
            .expect("metadata reload applies");

        assert!(
            drain.is_mcp_exposed("operator_only", true),
            "operator-selected startup fallback remains authoritative"
        );
        assert!(
            !drain.is_mcp_exposed("operator_only", false),
            "MCP switch/list fallback remains hidden"
        );
        assert!(matches!(
            drain.admit_mcp_profile("operator_only", true),
            ProfileGenerationAdmission::Ready(_)
        ));
    }

    #[test]
    fn stale_generation_cannot_cross_the_atomic_switch_commit_point() {
        let before = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "old:1521/svc"
            "#,
        )
        .expect("before config");
        let after = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "new:1521/svc"
            "#,
        )
        .expect("after config");
        let drain = ProfileDrainState::from_config(before.clone());
        let prepared = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("initial generation was not admitted: {other:?}"),
        };
        drain
            .apply_config_reload_plan(&ConfigReloadPlan::between(&before, &after), &before, &after)
            .expect("replacement applies");

        let mut committed = false;
        assert!(
            drain
                .commit_generation("prod", prepared.generation(), || committed = true)
                .is_err()
        );
        assert!(
            !committed,
            "stale preparation must not run its commit closure"
        );
    }

    #[test]
    fn rollback_transition_allocates_another_generation_without_reviving_older_lanes() {
        let old = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "old:1521/svc"
            max_level = "ADMIN"
            "#,
        )
        .expect("old config");
        let replacement = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "replacement:1521/svc"
            max_level = "ADMIN"
            "#,
        )
        .expect("replacement config");
        let drain = ProfileDrainState::from_config(old.clone());
        let generation_one = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("initial generation was not admitted: {other:?}"),
        };
        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&old, &replacement),
                &old,
                &replacement,
            )
            .expect("replacement applies");
        let generation_two = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("lowered generation was not admitted: {other:?}"),
        };

        drain
            .apply_config_reload_plan(
                &ConfigReloadPlan::between(&replacement, &old),
                &replacement,
                &old,
            )
            .expect("rollback applies");
        let generation_three = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("rollback generation was not admitted: {other:?}"),
        };

        assert!(generation_one.is_draining());
        assert!(generation_two.is_draining());
        assert!(!generation_three.is_draining());
        assert!(generation_one.generation() < generation_two.generation());
        assert!(generation_two.generation() < generation_three.generation());

        drop(generation_one);
        assert_eq!(
            drain.draining_profiles(),
            vec!["prod"],
            "closing generation one cannot clear the still-live stale generation two"
        );
        drop(generation_two);
        assert!(
            drain.draining_profiles().is_empty(),
            "only the final stale generation close clears the draining diagnostic"
        );
        assert!(!generation_three.is_draining());
    }

    #[test]
    fn reload_and_switch_commit_have_one_generation_linearization_point() {
        let before = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "old:1521/svc"
            "#,
        )
        .expect("before config");
        let after = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "new:1521/svc"
            "#,
        )
        .expect("after config");
        let plan = ConfigReloadPlan::between(&before, &after);
        let drain = ProfileDrainState::from_config(before.clone());
        let prepared = match drain.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("initial generation was not admitted: {other:?}"),
        };
        let generation = prepared.generation();
        let commit_state = drain.clone();
        let (entered_tx, entered_rx) = std::sync::mpsc::channel();
        let (release_tx, release_rx) = std::sync::mpsc::channel();
        let commit = std::thread::spawn(move || {
            commit_state
                .commit_generation("prod", generation, || {
                    entered_tx.send(()).expect("announce commit lock");
                    release_rx.recv().expect("release commit lock");
                })
                .expect("generation is current before reload")
        });
        entered_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("commit reached its generation-locked critical section");
        assert!(matches!(
            drain.inner.try_lock(),
            Err(std::sync::TryLockError::WouldBlock)
        ));

        let reload_state = drain.clone();
        let reload = std::thread::spawn(move || {
            reload_state.apply_config_reload_plan(&plan, &before, &after)
        });
        release_tx.send(()).expect("release commit");
        commit.join().expect("commit thread");
        reload
            .join()
            .expect("reload thread")
            .expect("reload applies");

        assert!(
            prepared.is_draining(),
            "reload linearized after the completed commit and retired its generation"
        );
    }

    #[test]
    fn stale_coarse_reload_plan_cannot_replace_the_accepted_snapshot() {
        let config = |connect_string: &str| {
            OracleMcpConfig::from_toml_str(&format!(
                r#"
                [[profiles]]
                name = "prod"
                connect_string = "{connect_string}"
                "#
            ))
            .expect("config")
        };
        let a = config("a:1521/svc");
        let b = config("b:1521/svc");
        let c = config("c:1521/svc");
        let state = ProfileDrainState::from_config(a.clone());

        let error = state
            .apply_config_reload_plan(&ConfigReloadPlan::between(&b, &c), &b, &c)
            .expect_err("B to C is stale while A is accepted");
        assert!(error.contains("reload base"), "{error}");
        assert_eq!(
            state
                .accepted_config()
                .expect("accepted A")
                .profile("prod")
                .and_then(|profile| profile.connect_string.as_deref()),
            Some("a:1521/svc")
        );

        state
            .apply_config_reload_plan(&ConfigReloadPlan::between(&a, &b), &a, &b)
            .expect("A to B applies");
        let error = state
            .apply_config_reload_plan(&ConfigReloadPlan::between(&a, &c), &a, &c)
            .expect_err("stale A to C cannot overwrite accepted B");
        assert!(error.contains("reload base"), "{error}");
        assert_eq!(
            state
                .accepted_config()
                .expect("accepted B")
                .profile("prod")
                .and_then(|profile| profile.connect_string.as_deref()),
            Some("b:1521/svc")
        );
    }

    #[test]
    fn lifecycle_state_rejects_restart_required_authority_expansion() {
        let read_only = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "prod:1521/svc"
            max_level = "READ_ONLY"
            "#,
        )
        .expect("read-only config");
        let admin = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "prod:1521/svc"
            max_level = "ADMIN"
            "#,
        )
        .expect("admin config");
        let state = ProfileDrainState::from_config(read_only.clone());
        let original = match state.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("initial generation was not admitted: {other:?}"),
        };
        let plan = ConfigReloadPlan::between(&read_only, &admin);
        assert!(!plan.hot_reloadable);

        let error = state
            .apply_config_reload_plan(&plan, &read_only, &admin)
            .expect_err("restart-required authority expansion must fail closed");
        assert!(error.contains("requires a service restart"), "{error}");
        assert!(!original.is_draining());
        assert_eq!(
            state
                .accepted_config()
                .expect("read-only snapshot remains accepted")
                .profile("prod")
                .expect("prod profile")
                .max_level(),
            OperatingLevel::ReadOnly
        );
    }

    #[test]
    fn unknown_profile_guesses_never_allocate_lifecycle_state() {
        let config = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "known"
            connect_string = "known:1521/svc"
            "#,
        )
        .expect("config");
        let state = ProfileDrainState::from_config(config);
        assert_eq!(state.inner.lock().expect("state lock").profiles.len(), 0);

        for index in 0..1_000 {
            let guessed = format!("unknown-{index}");
            assert!(matches!(
                state.admit_mcp_profile(&guessed, true),
                ProfileGenerationAdmission::NotExposed
            ));
            assert!(state.bind_existing_profile(&guessed).is_none());
        }

        assert_eq!(
            state.inner.lock().expect("state lock").profiles.len(),
            0,
            "untrusted profile names must not grow the lifecycle map"
        );
    }

    #[test]
    fn poisoned_generation_lock_rejects_reload_and_fails_closed() {
        let config = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "prod:1521/svc"
            "#,
        )
        .expect("config");
        let next = OracleMcpConfig::from_toml_str(
            r#"
            [[profiles]]
            name = "prod"
            connect_string = "replacement:1521/svc"
            "#,
        )
        .expect("next config");
        let state = ProfileDrainState::from_config(config.clone());
        let lease = match state.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("initial generation was not admitted: {other:?}"),
        };
        let poisoned = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = state.commit_generation("prod", lease.generation(), || {
                panic!("poison generation lock for regression");
            });
        }));
        assert!(poisoned.is_err());

        let error = state
            .apply_config_reload_plan(&ConfigReloadPlan::between(&config, &next), &config, &next)
            .expect_err("poisoned state must reject live reload");
        assert!(error.contains("lock is poisoned"), "{error}");
        assert!(state.accepted_config().is_none());
        assert!(state.is_draining("prod"));
    }

    #[test]
    fn competing_reloads_from_one_base_have_exactly_one_winner() {
        let config = |connect_string: &str| {
            OracleMcpConfig::from_toml_str(&format!(
                r#"
                [[profiles]]
                name = "prod"
                connect_string = "{connect_string}"
                "#
            ))
            .expect("config")
        };
        let a = config("a:1521/svc");
        let b = config("b:1521/svc");
        let c = config("c:1521/svc");
        let state = ProfileDrainState::from_config(a.clone());
        let old = match state.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("initial generation was not admitted: {other:?}"),
        };
        let barrier = Arc::new(std::sync::Barrier::new(3));

        let spawn_reload = |next: OracleMcpConfig| {
            let state = state.clone();
            let expected = a.clone();
            let plan = ConfigReloadPlan::between(&expected, &next);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                state.apply_config_reload_plan(&plan, &expected, &next)
            })
        };
        let to_b = spawn_reload(b);
        let to_c = spawn_reload(c);
        barrier.wait();
        let results = [
            to_b.join().expect("B reload thread"),
            to_c.join().expect("C reload thread"),
        ];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(results.iter().filter(|result| result.is_err()).count(), 1);
        assert!(old.is_draining());
        let current = match state.admit_mcp_profile("prod", true) {
            ProfileGenerationAdmission::Ready(lease) => lease,
            other => panic!("winning generation was not admitted: {other:?}"),
        };
        assert_eq!(current.generation(), old.generation() + 1);
    }
}

/// The E5 connection-scope isolation policy: which profiles the *served*
/// surface may switch to / list / search / complete. The operator's startup
/// `--profile` choice is authoritative and out of scope here; this governs only
/// what the agent can reach at runtime.
#[derive(Clone, Debug, Default)]
pub enum McpExposurePolicy {
    /// No isolation configured: every profile in the config is reachable. This
    /// is the default for focused dispatcher construction and tests; the served
    /// binary always installs an explicit [`Self::AllowList`].
    #[default]
    AllowAll,
    /// Only these profile names (the startup exposed set — every profile except
    /// those hidden with `mcp_exposed = false`) are reachable by the agent until
    /// live generation state overlays a later exposure transition.
    AllowList(std::collections::HashSet<String>),
}

impl McpExposurePolicy {
    /// Build the startup exposure policy from config (E5), per-profile opt-out.
    /// Accepted reload plans update exposure through [`ProfileDrainState`].
    ///
    /// A profile is reachable by the agent UNLESS it sets `mcp_exposed = false`.
    /// When nothing is hidden (the common case) that is exactly
    /// [`Self::AllowAll`]; otherwise the exposed (non-hidden) startup set is an
    /// [`Self::AllowList`] so the hidden profiles are unreachable. One
    /// profile's flag never changes another's exposure (no global activation).
    #[must_use]
    pub fn from_config(cfg: &OracleMcpConfig) -> Self {
        if cfg.profiles.iter().all(|p| p.mcp_exposed()) {
            return McpExposurePolicy::AllowAll;
        }
        McpExposurePolicy::AllowList(
            cfg.list_mcp_profiles()
                .into_iter()
                .map(|metadata| metadata.name)
                .collect(),
        )
    }

    /// Whether `profile` is reachable by the served surface under this policy.
    #[must_use]
    pub fn is_exposed(&self, profile: &str) -> bool {
        match self {
            McpExposurePolicy::AllowAll => true,
            McpExposurePolicy::AllowList(names) => names.contains(profile),
        }
    }
}

fn optional_row_to_json(row: Option<&oraclemcp_db::OracleRow>) -> Value {
    let opts = SerializeOptions::default();
    row.map(|r| serialize_row(r, &opts)).unwrap_or(Value::Null)
}

/// K9: validate the STRUCTURED `as_of` argument and translate it into a
/// [`oraclemcp_db::AsOf`] flashback target. Exactly one of `scn` / `timestamp`
/// must be set; both-set, or an empty `{}` (neither set), is a hard
/// `InvalidArguments` refusal returned BEFORE any classification or I/O. The
/// value never enters the classifier input (the base SELECT is classified
/// unchanged) and never enters SQL text (it is bound at execution).
fn query_as_of_from_args(arg: Option<&AsOfArg>) -> Result<Option<AsOf>, ErrorEnvelope> {
    let Some(arg) = arg else {
        return Ok(None);
    };
    let timestamp = arg
        .timestamp
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty());
    match (arg.scn, timestamp) {
        (Some(_), Some(_)) => Err(invalid_args(
            "as_of accepts exactly one of `scn` or `timestamp`, not both",
        )),
        (None, None) => Err(invalid_args(
            "as_of requires one of `scn` (a system change number) or `timestamp` \
             (\"YYYY-MM-DD HH24:MI:SS\")",
        )),
        (Some(scn), None) => Ok(Some(AsOf::Scn(scn))),
        (None, Some(ts)) => Ok(Some(AsOf::Timestamp(ts.to_owned()))),
    }
}

fn query_caps_from_args(args: &QueryArgs) -> QueryCaps {
    let defaults = QueryCaps::default();
    QueryCaps {
        max_rows: args
            .max_rows
            .unwrap_or(defaults.max_rows)
            .clamp(1, MAX_QUERY_MAX_ROWS),
        max_result_bytes: args
            .max_result_bytes
            .unwrap_or(defaults.max_result_bytes)
            .clamp(1, MAX_QUERY_RESULT_BYTES),
    }
}

struct SemanticSearchResponseMetadata {
    metric: &'static str,
    k: usize,
    /// `query_text` is admitted only after `semantic_search_text_model` proves
    /// a single local model. It is the sole signal that permits the narrow
    /// classifier exception for server-constructed VECTOR_EMBEDDING syntax.
    verified_local_vector_embedding: bool,
}

/// Parse the `<major>.<minor>` prefix of an Oracle `COMPATIBLE` setting.
/// Values we cannot parse are not evidence of support.
fn compatible_major_minor(value: &str) -> Option<(u16, u16)> {
    let mut components = value.trim().split('.');
    let major = components.next()?.parse::<u16>().ok()?;
    let minor = components.next()?.parse::<u16>().ok()?;
    Some((major, minor))
}

/// Return whether an Oracle `COMPATIBLE` value reaches the minimum 23.4
/// contract for in-database `VECTOR_EMBEDDING`.
fn compatible_supports_in_database_embedding(value: &str) -> bool {
    compatible_major_minor(value)
        .is_some_and(|(major, minor)| major > 23 || (major == 23 && minor >= 4))
}

/// Return whether an Oracle `COMPATIBLE` value can resolve the native `VECTOR`
/// type and `VECTOR_DISTANCE` at all. Both arrived with `VECTOR_MIN_MAJOR`
/// (23ai), so an older server has no vector column to search; a value we cannot
/// parse is not evidence of support.
fn compatible_supports_vector(value: &str) -> bool {
    compatible_major_minor(value)
        .is_some_and(|(major, _)| major >= u16::from(oraclemcp_db::VECTOR_MIN_MAJOR))
}

/// Return whether a driver-supplied Oracle version banner proves native VECTOR
/// support. Unlike `COMPATIBLE`, the server banner is not constrained to a
/// dotted value (for example, it may be `Oracle Database 23ai`), so only its
/// first numeric component is relevant here.
fn server_version_supports_vector(value: &str) -> bool {
    value
        .split(|character: char| !character.is_ascii_digit())
        .find(|component| !component.is_empty())
        .and_then(|component| component.parse::<u16>().ok())
        .is_some_and(|major| major >= u16::from(oraclemcp_db::VECTOR_MIN_MAJOR))
}

/// Build a typed, fail-closed semantic-search capability refusal. The stable
/// `offending_construct` token lets MCP clients branch without scraping prose.
fn semantic_search_capability_refusal(
    capability: &'static str,
    message: impl Into<String>,
    next_step: &'static str,
    minimal_rewrite: &'static str,
) -> ErrorEnvelope {
    ErrorEnvelope::new(ErrorClass::RuntimeStateRequired, message)
        .with_next_step(next_step)
        .with_structured_reason(
            StructuredReason::new(ReasonCategory::Other)
                .with_offending_construct(capability)
                .with_minimal_rewrite(minimal_rewrite),
        )
}

/// Prove the two preconditions for text embedding and return the single
/// dictionary-derived ONNX model name. A failed/insufficient probe is a typed
/// refusal; the server never falls back to client embedding or a full scan.
async fn semantic_search_text_model(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<String, ErrorEnvelope> {
    let compatible = run_catalog_query(cx, conn, CatalogQueryId::SemanticSearchCompatible, &[])
        .await
        .ok()
        .and_then(|rows| {
            rows.into_iter()
                .next()
                .and_then(|row| row.text("COMPATIBLE").map(str::to_owned))
        });
    if !compatible
        .as_deref()
        .is_some_and(compatible_supports_in_database_embedding)
    {
        return Err(semantic_search_capability_refusal(
            "requires_23ai",
            "oracle_semantic_search query_text requires Oracle COMPATIBLE >= 23.4; the active profile did not prove that capability",
            "use a 23.4-or-newer compatible profile, or supply query_vector",
            "supply query_vector for a caller-provided local vector",
        ));
    }

    let models = run_catalog_query(cx, conn, CatalogQueryId::SemanticSearchOnnxModel, &[])
        .await
        .ok()
        .map(|rows| {
            rows.into_iter()
                .filter_map(|row| row.text("MODEL_NAME").map(str::trim).map(str::to_owned))
                .filter(|name| oraclemcp_db::is_simple_identifier(name))
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let [model] = models.as_slice() else {
        return Err(semantic_search_capability_refusal(
            "no_in_db_model",
            "oracle_semantic_search query_text requires exactly one visible local ONNX embedding model; none or an ambiguous set was proven",
            "load one ONNX embedding model into the active schema, or supply query_vector",
            "supply query_vector for a caller-provided local vector",
        ));
    };
    Ok(model.clone())
}

/// Prove the native `VECTOR` capability for the caller-supplied `query_vector`
/// path. `VECTOR_DISTANCE` and the native `VECTOR` column type were introduced
/// in 23ai, so a pre-23ai server cannot resolve the requested vector column at
/// all. Refuse with the stable `requires_23ai` token *before* any relation or
/// column resolution, so the capability gap is reported as the capability gap
/// rather than a misleading `OBJECT_NOT_FOUND`. A probe that returns no
/// parseable `COMPATIBLE` value is not evidence of support.
async fn prove_semantic_search_vector_capability(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<(), ErrorEnvelope> {
    let proven =
        match run_catalog_query(cx, conn, CatalogQueryId::SemanticSearchCompatible, &[]).await {
            Ok(rows) => rows
                .into_iter()
                .next()
                .and_then(|row| row.text("COMPATIBLE").map(str::to_owned))
                .as_deref()
                .is_some_and(compatible_supports_vector),
            // `v$parameter` visibility is optional dictionary metadata, whereas
            // the connection's negotiated server version is an independent typed
            // proof of native VECTOR availability. Fall back only when the catalog
            // read itself failed: an empty or malformed COMPATIBLE row remains no
            // proof and therefore fails closed.
            Err(_) => conn
                .describe(cx)
                .await
                .ok()
                .and_then(|info| info.server_version)
                .as_deref()
                .is_some_and(server_version_supports_vector),
        };
    if proven {
        return Ok(());
    }
    Err(semantic_search_capability_refusal(
        "requires_23ai",
        "oracle_semantic_search query_vector requires Oracle Database 23ai+ (native VECTOR and VECTOR_DISTANCE); the active profile did not prove that capability",
        "use a 23ai-or-newer compatible profile, or use query_text on a 23.4-or-newer compatible profile",
        "use a 23ai-or-newer profile for a native VECTOR column",
    ))
}

#[cfg(test)]
mod semantic_search_capability_tests {
    use super::{
        compatible_supports_in_database_embedding, compatible_supports_vector,
        server_version_supports_vector,
    };

    #[test]
    fn vector_capability_gate_refuses_every_pre_23ai_compatible() {
        for unsupported in [
            "18.0.0.0.0",
            "19.0.0.0.0",
            "21.0.0.0.0",
            "12.2.0.1.0",
            "not-a-version",
            "",
        ] {
            assert!(
                !compatible_supports_vector(unsupported),
                "{unsupported:?} must not admit the VECTOR path"
            );
        }
        assert!(compatible_supports_vector("23.0.0.0.0"));
        assert!(compatible_supports_vector(" 23.1 "));
        assert!(compatible_supports_vector("23.26.0.0.0"));
    }

    #[test]
    fn in_database_embedding_gate_still_requires_the_23_4_minimum() {
        assert!(!compatible_supports_in_database_embedding("23.0.0.0.0"));
        assert!(compatible_supports_in_database_embedding("23.4.0.0.0"));
        assert!(compatible_supports_in_database_embedding("23.26.0.0.0"));
        assert!(!compatible_supports_in_database_embedding("21.0.0.0.0"));
        assert!(!compatible_supports_in_database_embedding("broken"));
    }

    #[test]
    fn server_version_fallback_requires_a_23ai_or_newer_numeric_banner() {
        assert!(server_version_supports_vector("23.26.2.0.0"));
        assert!(server_version_supports_vector("Oracle Database 23ai"));
        assert!(!server_version_supports_vector("21c Express Edition"));
        assert!(!server_version_supports_vector("unknown"));
    }
}

/// Turn the constrained semantic-search request into the same internally-owned
/// `QueryArgs` shape that powers `oracle_query`.  This is intentionally the
/// only SQL-construction seam: identifiers are validated here, values stay
/// binds, and the caller cannot inject a filter or metric fragment.
async fn semantic_search_as_query_args(
    cx: &Cx,
    conn: &dyn OracleConnection,
    result_masking: Option<&ResultMaskingPolicy>,
    tool_name: &str,
    args: Value,
) -> Result<(QueryArgs, SemanticSearchResponseMetadata), ErrorEnvelope> {
    let args: SemanticSearchArgs = parse_args(tool_name, args)?;
    let has_vector = args.query_vector.is_some();
    let has_text = args.query_text.is_some();
    if has_vector == has_text {
        return Err(invalid_args(
            "oracle_semantic_search requires exactly one of query_vector or query_text",
        ));
    }
    let filter = args
        .filter
        .as_ref()
        .map(|filter| {
            let column = filter.column.trim();
            if !oraclemcp_db::is_simple_identifier(column) {
                return Err(invalid_args(
                    "hybrid filter.column must be a simple unquoted identifier; raw predicates and widening expressions are refused",
                ));
            }
            json_to_bind(&filter.value).map_err(|_| {
                invalid_args(
                    "hybrid filter.value must be a scalar bound (string, number, boolean, or null), not a SQL expression",
                )
            })?;
            Ok((column.to_owned(), filter.value.clone()))
        })
        .transpose()?;
    if let Some(query_text) = args.query_text.as_deref() {
        let trimmed = query_text.trim();
        if trimmed.is_empty() || trimmed.chars().count() > MAX_SEMANTIC_SEARCH_TEXT_CHARS {
            return Err(invalid_args(format!(
                "query_text must contain 1..={MAX_SEMANTIC_SEARCH_TEXT_CHARS} characters",
            )));
        }
    }
    if let Some(vector) = args.query_vector.as_deref() {
        if vector.is_empty() || vector.len() > MAX_SEMANTIC_SEARCH_VECTOR_DIMENSIONS {
            return Err(invalid_args(format!(
                "query_vector must contain 1..={MAX_SEMANTIC_SEARCH_VECTOR_DIMENSIONS} finite dimensions",
            )));
        }
        if vector.iter().any(|value| !value.is_finite()) {
            return Err(invalid_args(
                "query_vector dimensions must be finite numbers",
            ));
        }
    }
    let k = args
        .k
        .unwrap_or(DEFAULT_SEMANTIC_SEARCH_K)
        .clamp(1, MAX_SEMANTIC_SEARCH_K);
    if args
        .k
        .is_some_and(|requested| !(1..=MAX_SEMANTIC_SEARCH_K).contains(&requested))
    {
        return Err(invalid_args(format!(
            "k must be in 1..={MAX_SEMANTIC_SEARCH_K}",
        )));
    }
    let metric = SemanticSearchMetric::parse(args.metric.as_deref())
        .ok_or_else(|| invalid_args("metric must be COSINE, EUCLIDEAN, or DOT"))?;
    if has_vector {
        // The native VECTOR type and VECTOR_DISTANCE are 23ai-only. Establish
        // the capability before resolving the relation/column so a pre-23ai
        // server reports the version gap instead of a misleading
        // OBJECT_NOT_FOUND for a vector column it cannot represent.
        prove_semantic_search_vector_capability(cx, conn).await?;
    }
    let (owner, table) =
        owner_and_name_arg(cx, conn, args.over.owner, args.over.table, "table").await?;
    let column = args.over.column.trim();
    if let (Some(masking), Some((filter_column, _))) = (result_masking, filter.as_ref())
        && masking.transforms_filter_column(Some(&owner), Some(&table), filter_column)
    {
        return Err(ErrorEnvelope::new(
            ErrorClass::PolicyDenied,
            "hybrid filter targets a column that the active profile masks; refusing row-presence inference",
        )
        .with_structured_reason(
            StructuredReason::new(ReasonCategory::PolicyDenied)
                .with_offending_construct("masked hybrid filter column"),
        )
        .with_next_step(
            "filter only on a profile-visible column, or use a profile whose egress policy permits that predicate",
        ));
    }
    let (sql, embedding_bind) = if let Some(query_text) = args.query_text.as_deref() {
        let model = semantic_search_text_model(cx, conn).await?;
        let sql = match filter.as_ref() {
            Some((filter_column, _)) => semantic_search_text_query_with_filter(
                &owner,
                &table,
                column,
                &model,
                filter_column,
                metric,
                k,
            ),
            None => semantic_search_text_query(&owner, &table, column, &model, metric),
        }
        .map_err(DbError::into_envelope)?;
        (sql, Value::String(query_text.trim().to_owned()))
    } else {
        let vector = args
            .query_vector
            .expect("query_vector is present when the one-of validation accepts it");
        let sql = match filter.as_ref() {
            Some((filter_column, _)) => {
                semantic_search_query_with_filter(&owner, &table, column, filter_column, metric, k)
            }
            None => semantic_search_query(&owner, &table, column, metric),
        }
        .map_err(DbError::into_envelope)?;
        let vector_literal = format!(
            "[{}]",
            vector
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(",")
        );
        (sql, Value::String(vector_literal))
    };

    Ok((
        QueryArgs {
            sql,
            binds: {
                if let Some((_, value)) = filter {
                    vec![value, embedding_bind]
                } else {
                    vec![embedding_bind, json!(k)]
                }
            },
            cursor: None,
            max_rows: Some(k),
            max_result_bytes: None,
            max_lob_chars: None,
            max_blob_bytes: None,
            max_col_width: None,
            numbers_as_float: None,
            deep_decode: false,
            max_structured_rows: None,
            max_structured_cells: None,
            max_structured_bytes: None,
            max_structured_depth: None,
            timeout_seconds: args.timeout_seconds,
            max_query_cost: None,
            read_only_standby: false,
            allow_plan_table_write: false,
            export: false,
            format: QueryFormat::Json,
            export_format: None,
            streaming: false,
            as_of: None,
        },
        SemanticSearchResponseMetadata {
            metric: metric.as_sql(),
            k,
            verified_local_vector_embedding: has_text,
        },
    ))
}

fn diff_query_caps_from_args(args: &DiffArgs) -> QueryCaps {
    let defaults = QueryCaps::default();
    QueryCaps {
        max_rows: args
            .max_rows
            .unwrap_or(defaults.max_rows)
            .clamp(1, MAX_QUERY_MAX_ROWS),
        max_result_bytes: args
            .max_result_bytes
            .unwrap_or(defaults.max_result_bytes)
            .clamp(1, MAX_QUERY_RESULT_BYTES),
    }
}

fn effective_query_cost_limit(
    profile_max_query_cost: Option<u64>,
    per_call_max_query_cost: Option<u64>,
) -> Option<u64> {
    match (profile_max_query_cost, per_call_max_query_cost) {
        (Some(profile), Some(per_call)) => Some(profile.min(per_call)),
        (Some(profile), None) => Some(profile),
        (None, Some(per_call)) => Some(per_call),
        (None, None) => None,
    }
}

fn query_cost_unavailable(reason: impl Into<String>) -> ErrorEnvelope {
    let reason = reason.into();
    if matches!(
        reason.as_str(),
        "odci_stats_callback" | "domain_index_callback" | "policy_code"
    ) {
        return ErrorEnvelope::new(
            ErrorClass::ForbiddenStatement,
            format!("oracle_query cost gate refused: hard-parse risk ({reason})"),
        )
        .with_structured_reason(
            StructuredReason::new(ReasonCategory::UnprovenSideEffect)
                .with_offending_construct(reason),
        );
    }
    query_cost_runtime_unavailable(reason)
}

fn query_cost_runtime_unavailable(reason: impl Into<String>) -> ErrorEnvelope {
    let reason = reason.into();
    let mut error = ErrorEnvelope::new(
        ErrorClass::RuntimeStateRequired,
        format!("oracle_query cost gate unavailable before execution: cost_unavailable ({reason})"),
    )
    .with_suggested_tool("oracle_explain_plan");
    if matches!(
        reason.as_str(),
        "read_only_txn"
            | "no_privilege"
            | "truncated"
            | "callback_unprovable"
            | "odci_stats_callback"
            | "domain_index_callback"
            | "policy_code"
    ) {
        error = error.with_structured_reason(
            StructuredReason::new(ReasonCategory::UnprovenSideEffect)
                .with_offending_construct(reason),
        );
    }
    error
}

fn append_query_cost_unavailable_audit(
    ctx: AuditEntryCtx<'_>,
    reason: &'static str,
) -> Result<(), ErrorEnvelope> {
    let tool = format!("query_cost_unavailable[served_tool=oracle_query;reason={reason}]");
    append_audit_with_observed_scn(
        ctx,
        &tool,
        &format!(
            "-- query_cost: unavailable ({reason}); oracle_query admitted with an explicit observation under the non-strict profile policy"
        ),
        "READ_ONLY",
        None,
        AuditOutcome::Succeeded,
        None,
    )
}

fn explain_plan_unavailable(reason: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::RuntimeStateRequired,
        format!("oracle_explain_plan unavailable ({reason})"),
    )
    .with_structured_reason(
        StructuredReason::new(ReasonCategory::UnprovenSideEffect).with_offending_construct(reason),
    )
}

fn hard_parse_closure_error(
    closure: HardParseEffectClosureV1,
    require_evidence: bool,
) -> Option<ErrorEnvelope> {
    match closure {
        HardParseEffectClosureV1::Proven => None,
        HardParseEffectClosureV1::AdmittedWithObservation { reason: _ } if !require_evidence => {
            None
        }
        HardParseEffectClosureV1::AdmittedWithObservation { reason } => {
            Some(explain_plan_unavailable(reason))
        }
        HardParseEffectClosureV1::Refused { reason } => Some(
            ErrorEnvelope::new(
                ErrorClass::ForbiddenStatement,
                format!("EXPLAIN PLAN refused: hard-parse callback risk ({reason})"),
            )
            .with_structured_reason(
                StructuredReason::new(ReasonCategory::UnprovenSideEffect)
                    .with_offending_construct(reason),
            ),
        ),
        HardParseEffectClosureV1::Unavailable { reason } => Some(explain_plan_unavailable(reason)),
    }
}

const QUERY_COST_REFUSAL_PLAN_ROW_LIMIT: usize = 25;
const QUERY_COST_REFUSAL_HINT_LIMIT: usize = 8;
const QUERY_COST_REFUSAL_TEXT_LIMIT: usize = 512;

fn query_cost_exceeded(
    estimate: &PlanCostEstimate,
    observed_cost: u64,
    max_query_cost: u64,
) -> ErrorEnvelope {
    let detail = query_cost_refusal_detail(estimate, observed_cost, max_query_cost);
    let reason = StructuredReason::new(ReasonCategory::CostBudgetExceeded)
        .with_minimal_rewrite("tighten the WHERE clause, add a narrower predicate, or ask for a lower-cardinality page")
        .with_query_cost_refusal(detail);
    ErrorEnvelope::new(
        ErrorClass::PolicyDenied,
        format!(
            "oracle_query cost gate refused before execution: query_cost_exceeded (estimated total_cost {observed_cost} exceeds max_query_cost {max_query_cost})"
        ),
    )
    .with_suggested_tool("oracle_explain_plan")
    .with_structured_reason(reason.with_offending_construct("query_cost_exceeded"))
    .with_next_step("tighten the WHERE clause, add a narrower predicate, or ask for a lower-cardinality page")
}

fn cumulative_query_cost_budget_exhausted(
    observed_cost: u64,
    consumed_cost: u64,
    max_cost: u64,
) -> ErrorEnvelope {
    let reason = StructuredReason::new(ReasonCategory::CostBudgetExceeded).with_minimal_rewrite(
        "tighten the WHERE clause, add a narrower predicate, or wait for the configured budget window to roll",
    );
    ErrorEnvelope::new(
        ErrorClass::PolicyDenied,
        format!(
            "oracle_query cumulative cost budget refused before execution: cumulative_query_cost_budget_exhausted (estimated cost {observed_cost}; window consumed {consumed_cost} of {max_cost})"
        ),
    )
    .with_suggested_tool("oracle_explain_plan")
    .with_structured_reason(reason)
    .with_next_step("tighten the query or retry after the configured cumulative cost window rolls")
}

fn cumulative_query_cost_budget_unavailable() -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::PolicyDenied,
        "oracle_query cumulative cost budget refused before execution: cumulative_query_cost_budget_unavailable",
    )
    .with_structured_reason(StructuredReason::new(ReasonCategory::CostBudgetExceeded))
    .with_next_step("ask an operator to restore durable budget state before retrying")
}

fn query_cost_refusal_detail(
    estimate: &PlanCostEstimate,
    observed_cost: u64,
    max_query_cost: u64,
) -> QueryCostRefusal {
    let plan_rows = estimate
        .rows
        .iter()
        .take(QUERY_COST_REFUSAL_PLAN_ROW_LIMIT)
        .map(|row| OptimizerPlanRow {
            id: row.id,
            operation: row.operation.as_deref().map(sanitize_plan_text),
            options: row.options.as_deref().map(sanitize_plan_text),
            object_owner: row.object_owner.as_deref().map(sanitize_plan_text),
            object_name: row.object_name.as_deref().map(sanitize_plan_text),
            cost: row.cost,
            cardinality: row.cardinality,
            bytes: row.bytes,
            access_predicates: row.access_predicates.as_deref().map(sanitize_plan_text),
            filter_predicates: row.filter_predicates.as_deref().map(sanitize_plan_text),
        })
        .collect();
    QueryCostRefusal {
        estimated_cost: observed_cost,
        max_query_cost,
        plan_rows,
        predicate_hints: query_cost_predicate_hints(estimate),
        note: estimate.note.clone(),
    }
}

fn query_cost_predicate_hints(estimate: &PlanCostEstimate) -> Vec<String> {
    let mut hints = Vec::new();
    for row in &estimate.rows {
        for (kind, predicate) in [
            ("access", row.access_predicates.as_deref()),
            ("filter", row.filter_predicates.as_deref()),
        ] {
            let Some(predicate) = predicate else {
                continue;
            };
            let predicate = sanitize_plan_text(predicate);
            if predicate.is_empty() {
                continue;
            }
            let mut location = format!("line {}", row.id);
            if let Some(operation) = row.operation.as_deref().map(sanitize_plan_text)
                && !operation.is_empty()
            {
                location.push(' ');
                location.push_str(&operation);
            }
            if let Some(options) = row.options.as_deref().map(sanitize_plan_text)
                && !options.is_empty()
            {
                location.push(' ');
                location.push_str(&options);
            }
            if let Some(object_name) = row.object_name.as_deref().map(sanitize_plan_text)
                && !object_name.is_empty()
            {
                location.push_str(" on ");
                if let Some(owner) = row.object_owner.as_deref().map(sanitize_plan_text)
                    && !owner.is_empty()
                {
                    location.push_str(&owner);
                    location.push('.');
                }
                location.push_str(&object_name);
            }
            hints.push(format!(
                "{location} has {kind} predicate {predicate}; tighten a selective predicate or add/support an index for that predicate"
            ));
            if hints.len() >= QUERY_COST_REFUSAL_HINT_LIMIT {
                return hints;
            }
        }
    }
    hints
}

fn sanitize_plan_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len().min(QUERY_COST_REFUSAL_TEXT_LIMIT));
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if out.chars().count() >= QUERY_COST_REFUSAL_TEXT_LIMIT {
            out.push('…');
            break;
        }
        match ch {
            '\'' => {
                out.push_str("'<redacted>'");
                while let Some(next) = chars.next() {
                    if next == '\'' {
                        if chars.next_if_eq(&'\'').is_some() {
                            continue;
                        }
                        break;
                    }
                }
            }
            '"' => {
                out.push('"');
                for next in chars.by_ref() {
                    out.push(next);
                    if next == '"' {
                        break;
                    }
                }
            }
            digit if digit.is_ascii_digit() => {
                out.push_str("<number>");
                while matches!(chars.peek(), Some(next) if next.is_ascii_digit() || *next == '.') {
                    chars.next();
                }
            }
            other => out.push(other),
        }
    }
    out.split_whitespace().collect::<Vec<_>>().join(" ")
}

struct QueryCostGateCtx<'a> {
    cx: &'a Cx,
    conn: &'a dyn OracleConnection,
    auditor: Option<&'a Auditor>,
    subject: &'a AuditSubject,
    session: &'a SessionLevelState,
    request_budget: &'a RequestBudget,
    quarantine: &'a SyncMutex<Option<ConnectionQuarantine>>,
    require_hard_parse_evidence: bool,
    require_query_cost_estimate: bool,
}

/// Server-derived cumulative accounting inputs. Profile/principal are copied
/// from dispatcher state and transport context, never from query arguments.
struct CumulativeQueryCostGate<'a> {
    profile: &'a str,
    principal: &'a str,
    policy: Option<&'a CumulativeQueryCostBudgetConfig>,
    store: Option<&'a QueryCostBudgetStore>,
}

const EXPLAIN_SAVEPOINT_SQL: &str = "SAVEPOINT OMCP_EXPLAIN_PLAN";
const EXPLAIN_ROLLBACK_SQL: &str = "ROLLBACK TO SAVEPOINT OMCP_EXPLAIN_PLAN";

fn explain_plan_audit_transcript(
    sql: &str,
    table: &VerifiedPlanTable,
    statement_id: &PlanStatementId,
    hard_parse_observation: bool,
) -> String {
    let observation =
        explain_plan_audit_observation(hard_parse_observation, table.verification_observation());
    format!(
        "{EXPLAIN_SAVEPOINT_SQL}; EXPLAIN PLAN SET STATEMENT_ID = '{}' INTO {}.{} FOR {sql}; {EXPLAIN_ROLLBACK_SQL}{observation}",
        statement_id.as_str(),
        table.owner(),
        table.name(),
    )
}

fn explain_plan_audit_observation(
    hard_parse_observation: bool,
    plan_table_observation: Option<&'static str>,
) -> String {
    let mut observations = Vec::new();
    if hard_parse_observation {
        observations.push("hard_parse_evidence_no_privilege");
    }
    if let Some(observation) = plan_table_observation {
        observations.push(observation);
    }
    if observations.is_empty() {
        String::new()
    } else {
        format!("; AUDIT OBSERVATION: {}", observations.join(","))
    }
}

fn append_explain_plan_audit(
    audit_entry: AuditEntryCtx<'_>,
    transcript: &str,
    outcome: AuditOutcome,
) -> Result<(), ErrorEnvelope> {
    append_audit(
        audit_entry,
        "oracle_explain_plan",
        transcript,
        &audit_danger_string(DangerLevel::Guarded),
        None,
        outcome,
    )
}

#[cfg(test)]
mod explain_plan_audit_transcript_tests {
    use super::*;

    #[test]
    fn privilege_limited_hard_parse_evidence_is_in_the_audit_transcript() {
        assert_eq!(
            explain_plan_audit_observation(true, None),
            "; AUDIT OBSERVATION: hard_parse_evidence_no_privilege"
        );
        assert_eq!(
            explain_plan_audit_observation(false, Some("plan_table_verification_no_privilege")),
            "; AUDIT OBSERVATION: plan_table_verification_no_privilege"
        );
    }

    #[test]
    fn hard_parse_observation_obeys_the_profile_strict_key() {
        let admitted = HardParseEffectClosureV1::AdmittedWithObservation {
            reason: "no_privilege",
        };
        assert!(hard_parse_closure_error(admitted.clone(), false).is_none());
        let refused = hard_parse_closure_error(admitted, true).expect("strict profile refusal");
        assert_eq!(refused.error_class, ErrorClass::RuntimeStateRequired);
    }

    #[test]
    fn admitted_query_observation_is_attached_to_the_result() {
        let mut response = json!({"rows": []});
        attach_hard_parse_evidence(&mut response, &["hard_parse_evidence_no_privilege"]);
        assert_eq!(
            response["verification_observations"],
            json!(["hard_parse_evidence_no_privilege"])
        );
    }
}

async fn rollback_explain_savepoint(cx: &Cx, conn: &dyn OracleConnection) -> Result<(), DbError> {
    conn.execute(cx, EXPLAIN_ROLLBACK_SQL, &[])
        .await
        .map(|_| ())
}

fn is_read_only_transaction_error(error: &DbError) -> bool {
    error.to_string().contains("ORA-01456")
}

async fn enforce_query_cost_gate(
    ctx: QueryCostGateCtx<'_>,
    args: &QueryArgs,
    executed_sql: &str,
    relations: &[ResolvedObject],
    configured_plan_table: Option<&str>,
    max_query_cost: Option<u64>,
    cumulative: CumulativeQueryCostGate<'_>,
) -> Result<Vec<&'static str>, ErrorEnvelope> {
    if max_query_cost.is_none() && cumulative.policy.is_none() {
        return Ok(Vec::new());
    }
    // A configured cumulative policy without its durable store must refuse
    // before any database I/O. Falling back to an unmetered query would widen
    // the guard surface.
    if cumulative.policy.is_some() && cumulative.store.is_none() {
        return Err(cumulative_query_cost_budget_unavailable());
    }
    ensure_query_cost_plan_write_allowed(args, ctx.session)?;
    ctx.request_budget
        .enforce(ctx.cx)
        .map_err(DbError::into_envelope)?;
    let closure = prove_hard_parse_effect_closure(ctx.cx, ctx.conn, executed_sql, relations).await;
    if let Some(error) = hard_parse_closure_error(closure.clone(), ctx.require_hard_parse_evidence)
    {
        return Err(error);
    }
    let table = match resolve_plan_table(ctx.cx, ctx.conn, configured_plan_table).await {
        Ok(table) => table,
        Err(_error) if !ctx.require_query_cost_estimate && cumulative.policy.is_none() => {
            append_query_cost_unavailable_audit(
                AuditEntryCtx {
                    auditor: ctx.auditor,
                    subject: ctx.subject,
                    db_evidence: None,
                    impact: None,
                },
                "plan_table_unavailable",
            )?;
            return Ok(vec!["cost_unavailable"]);
        }
        Err(error) => return Err(query_cost_unavailable(error.reason())),
    };
    let hard_parse_observation = closure.requires_observation();
    let plan_table_observation = table.verification_observation();
    if (ctx.require_hard_parse_evidence || ctx.require_query_cost_estimate)
        && plan_table_observation.is_some()
    {
        return Err(query_cost_runtime_unavailable("no_privilege"));
    }
    let mut verification_observations = Vec::new();
    if hard_parse_observation {
        verification_observations.push("hard_parse_evidence_no_privilege");
    }
    if let Some(observation) = plan_table_observation {
        verification_observations.push(observation);
    }
    let statement_id = PlanStatementId::generate().map_err(DbError::into_envelope)?;
    let audit_db_evidence = collect_read_audit_db_evidence(ctx.cx, ctx.auditor, ctx.conn).await?;
    let audit_entry = AuditEntryCtx {
        auditor: ctx.auditor,
        subject: ctx.subject,
        db_evidence: audit_db_evidence.as_ref(),
        impact: None,
    };
    if hard_parse_observation || plan_table_observation.is_some() {
        append_hard_parse_evidence_unavailable_audit(
            AuditEntryCtx {
                auditor: ctx.auditor,
                subject: ctx.subject,
                db_evidence: None,
                impact: None,
            },
            "oracle_query",
            hard_parse_observation,
            plan_table_observation,
        )?;
    }
    let audit_transcript =
        explain_plan_audit_transcript(executed_sql, &table, &statement_id, hard_parse_observation);
    append_explain_plan_audit(audit_entry, &audit_transcript, AuditOutcome::Pending)?;
    if let Err(error) = ctx.conn.execute(ctx.cx, EXPLAIN_SAVEPOINT_SQL, &[]).await {
        append_explain_plan_audit(audit_entry, &audit_transcript, AuditOutcome::Failed)?;
        return Err(if is_read_only_transaction_error(&error) {
            if !ctx.require_query_cost_estimate && cumulative.policy.is_none() {
                verification_observations.push("cost_unavailable_read_only_txn");
                append_query_cost_unavailable_audit(audit_entry, "read_only_txn")?;
                return Ok(verification_observations);
            }
            query_cost_runtime_unavailable("read_only_txn")
        } else {
            DbError::into_envelope(error)
        });
    }
    let execution = async {
        explain_plan(
            ctx.cx,
            ctx.conn,
            executed_sql,
            &table,
            &statement_id,
            args.read_only_standby,
        )
        .await?;
        ctx.request_budget.enforce(ctx.cx)?;
        plan_cost_estimate(ctx.cx, ctx.conn, &table, &statement_id).await
    }
    .await;
    if let Err(cleanup_err) = rollback_explain_savepoint(ctx.cx, ctx.conn).await {
        let message = format!(
            "oracle_query cost estimation finished, but EXPLAIN savepoint rollback failed: {cleanup_err}"
        );
        mark_connection_quarantined(
            ctx.quarantine,
            AuditOutcome::UnknownDiscarded,
            message.clone(),
        )?;
        append_explain_plan_audit(
            audit_entry,
            &audit_transcript,
            AuditOutcome::UnknownDiscarded,
        )?;
        return Err(
            quarantined_db_error(QuarantineOutcome::UnknownDiscarded, message).into_envelope(),
        );
    }
    append_explain_plan_audit(audit_entry, &audit_transcript, AuditOutcome::RolledBack)?;
    let estimate_result = execution;

    ctx.request_budget
        .enforce(ctx.cx)
        .map_err(DbError::into_envelope)?;

    let decision = match estimate_result {
        Ok(Some(estimate)) => match estimate.summary.total_cost {
            Some(total_cost) => match u64::try_from(total_cost) {
                Ok(observed) if max_query_cost.is_none_or(|limit| observed <= limit) => {
                    Ok(observed)
                }
                Ok(observed) => Err(query_cost_exceeded(
                    &estimate,
                    observed,
                    max_query_cost.expect("checked above"),
                )),
                Err(_) => Err(query_cost_unavailable(format!(
                    "PLAN_TABLE root total_cost was negative: {total_cost}"
                ))),
            },
            None => Err(query_cost_unavailable(
                "PLAN_TABLE root total_cost was NULL",
            )),
        },
        Ok(None) => Err(query_cost_unavailable(
            "PLAN_TABLE returned no scoped plan-root (id=0) row",
        )),
        Err(err) if is_read_only_transaction_error(&err) => {
            Err(query_cost_runtime_unavailable("read_only_txn"))
        }
        Err(err) => Err(query_cost_unavailable(format!(
            "PLAN_TABLE cost estimate query failed: {err}"
        ))),
    };

    if let Err(cleanup_err) = rollback_conn_cleanup(ctx.cx, ctx.conn).await {
        let message = format!(
            "oracle_query cost estimation completed, but PLAN_TABLE rollback cleanup failed: {cleanup_err}"
        );
        mark_connection_quarantined(
            ctx.quarantine,
            AuditOutcome::UnknownDiscarded,
            message.clone(),
        )?;
        return Err(
            quarantined_db_error(QuarantineOutcome::UnknownDiscarded, message).into_envelope(),
        );
    }
    ctx.request_budget
        .enforce(ctx.cx)
        .map_err(DbError::into_envelope)?;
    let observed_cost = match decision {
        Ok(cost) => cost,
        Err(error)
            if query_cost_is_unavailable(&error)
                && !ctx.require_query_cost_estimate
                && cumulative.policy.is_none() =>
        {
            verification_observations.push("cost_unavailable");
            append_query_cost_unavailable_audit(audit_entry, "estimate_unavailable")?;
            return Ok(verification_observations);
        }
        Err(error) => return Err(error),
    };

    if let (Some(policy), Some(store)) = (cumulative.policy, cumulative.store) {
        match store.reserve(
            cumulative.profile,
            cumulative.principal,
            policy,
            observed_cost,
        ) {
            Ok(QueryCostBudgetAdmission::Admitted { .. }) => {}
            Ok(QueryCostBudgetAdmission::Exhausted {
                consumed_cost,
                max_cost,
            }) => {
                return Err(cumulative_query_cost_budget_exhausted(
                    observed_cost,
                    consumed_cost,
                    max_cost,
                ));
            }
            Err(
                QueryCostBudgetStoreError::StateUnavailable
                | QueryCostBudgetStoreError::InvalidState
                | QueryCostBudgetStoreError::ClockUnavailable
                | QueryCostBudgetStoreError::ClockRegression
                | QueryCostBudgetStoreError::CounterOverflow,
            ) => return Err(cumulative_query_cost_budget_unavailable()),
        }
    }
    Ok(verification_observations)
}

/// A missing cost estimate is an observation in the default profile, while
/// positive callback evidence and a measured over-cap cost remain refusals.
fn query_cost_is_unavailable(error: &ErrorEnvelope) -> bool {
    error.error_class == ErrorClass::RuntimeStateRequired
        && error.message.contains("cost_unavailable (")
}

#[cfg(test)]
fn query_serialize_options_from_args(args: &QueryArgs) -> SerializeOptions {
    query_serialize_options_from_args_with_policy(args, None)
}

fn query_serialize_options_from_args_with_policy(
    args: &QueryArgs,
    result_masking: Option<&ResultMaskingPolicy>,
) -> SerializeOptions {
    let defaults = SerializeOptions::default();
    SerializeOptions {
        numbers_as_float: args.numbers_as_float.unwrap_or(defaults.numbers_as_float),
        max_text_chars: args.max_col_width.map(|n| n.clamp(1, MAX_QUERY_TEXT_CHARS)),
        max_lob_chars: args
            .max_lob_chars
            .unwrap_or(defaults.max_lob_chars)
            .clamp(1, MAX_QUERY_TEXT_CHARS),
        max_blob_bytes: args
            .max_blob_bytes
            .unwrap_or(defaults.max_blob_bytes)
            .clamp(1, MAX_QUERY_BLOB_BYTES),
        structured_decode_caps: query_structured_decode_caps_from_args(args),
        result_masking: result_masking.cloned(),
        ..defaults
    }
}

fn diff_serialize_options_from_args_with_policy(
    args: &DiffArgs,
    result_masking: Option<&ResultMaskingPolicy>,
) -> SerializeOptions {
    let defaults = SerializeOptions::default();
    SerializeOptions {
        numbers_as_float: args.numbers_as_float.unwrap_or(defaults.numbers_as_float),
        max_text_chars: args.max_col_width.map(|n| n.clamp(1, MAX_QUERY_TEXT_CHARS)),
        max_lob_chars: args
            .max_lob_chars
            .unwrap_or(defaults.max_lob_chars)
            .clamp(1, MAX_QUERY_TEXT_CHARS),
        max_blob_bytes: args
            .max_blob_bytes
            .unwrap_or(defaults.max_blob_bytes)
            .clamp(1, MAX_QUERY_BLOB_BYTES),
        result_masking: result_masking.cloned(),
        ..defaults
    }
}

fn query_structured_decode_caps_from_args(args: &QueryArgs) -> StructuredDecodeCaps {
    let defaults = if args.deep_decode {
        StructuredDecodeCaps::deep()
    } else {
        StructuredDecodeCaps::default()
    };
    let ceiling = if args.deep_decode {
        StructuredDecodeCaps::deep()
    } else {
        StructuredDecodeCaps::default()
    };

    StructuredDecodeCaps {
        max_rows: args
            .max_structured_rows
            .unwrap_or(defaults.max_rows)
            .clamp(1, ceiling.max_rows.min(MAX_QUERY_STRUCTURED_ROWS)),
        max_cells: args
            .max_structured_cells
            .unwrap_or(defaults.max_cells)
            .clamp(1, ceiling.max_cells.min(MAX_QUERY_STRUCTURED_CELLS)),
        max_bytes: args
            .max_structured_bytes
            .unwrap_or(defaults.max_bytes)
            .clamp(1, ceiling.max_bytes.min(MAX_QUERY_STRUCTURED_BYTES)),
        max_depth: args
            .max_structured_depth
            .unwrap_or(defaults.max_depth)
            .clamp(1, ceiling.max_depth.min(MAX_QUERY_STRUCTURED_DEPTH)),
    }
}

/// Tamper-token scope for `oracle_query` pagination cursors (E2).
const QUERY_CURSOR_SCOPE: &str = "cursor:query";
const ORIENT_CURSOR_SCOPE: &str = "cursor:orient";
const GET_SCHEMA_CURSOR_SCOPE: &str = "cursor:get-schema";

/// Stable per-query binding for an `oracle_query` pagination cursor: the SHA-256
/// of the EXACT executed SQL plus the active profile. A cursor minted for one
/// statement/profile must not let a client page a *different* statement, so the
/// offset is signed against this context (E2). The bind values are deliberately
/// NOT part of the binding — a cursor is bound to the statement shape, and the
/// caller resupplies binds with the next page exactly as MCP cursor pagination
/// expects.
fn query_cursor_binding(sql: &str, active_profile: Option<&str>) -> String {
    let sql_hash = oraclemcp_audit::sha256_hex(sql.as_bytes());
    format!("{sql_hash}|{}", active_profile.unwrap_or(""))
}

/// Decode a client-supplied opaque `oracle_query` cursor to a raw offset for
/// this exact statement/profile. Absent cursor starts at offset 0; a present
/// cursor that is forged, edited, or minted for a different statement/profile
/// is a hard `InvalidArguments` error (fail closed), never a silent reset.
fn decode_query_cursor(
    cursor: Option<&str>,
    sql: &str,
    active_profile: Option<&str>,
) -> Result<usize, ErrorEnvelope> {
    let Some(cursor) = non_empty_arg(cursor.map(str::to_owned)) else {
        return Ok(0);
    };
    let binding = query_cursor_binding(sql, active_profile);
    let payload = oraclemcp_core::verify_token(QUERY_CURSOR_SCOPE, &cursor, &[&binding])
        .ok_or_else(|| {
            invalid_args(
                "invalid or tampered oracle_query pagination cursor (it does not match this statement)",
            )
            .with_next_step("re-run oracle_query without a cursor to restart from the first page")
        })?;
    payload
        .parse::<usize>()
        .map_err(|_| invalid_args("invalid oracle_query pagination cursor payload"))
}

/// Sign one raw next-page offset as an opaque, tamper-evident cursor bound to
/// this statement/profile (E2). The single sealing primitive shared by the
/// inline-page path ([`reseal_query_cursor`]) and the streaming path
/// ([`OracleMcpDispatcher::stream_query_response`]) so a streamed chunk's cursor
/// is byte-identical to the one a paginated caller would receive.
fn seal_raw_query_cursor(offset: &str, sql: &str, active_profile: Option<&str>) -> String {
    let binding = query_cursor_binding(sql, active_profile);
    oraclemcp_core::sign_token(QUERY_CURSOR_SCOPE, offset, &[&binding])
}

/// Re-sign a raw next-page offset from [`read_query`] as an opaque,
/// tamper-evident cursor bound to this statement/profile. Replaces the raw
/// `next_cursor` offset in the serialized response (E2).
fn reseal_query_cursor(mut response: Value, sql: &str, active_profile: Option<&str>) -> Value {
    let Some(offset) = response
        .get("next_cursor")
        .and_then(Value::as_str)
        .map(str::to_owned)
    else {
        return response;
    };
    let sealed = seal_raw_query_cursor(&offset, sql, active_profile);
    if let Value::Object(map) = &mut response {
        map.insert("next_cursor".to_owned(), Value::String(sealed));
    }
    response
}

/// Decode a cursor emitted by a bounded generated-metadata tool. The token is
/// tied to the exact non-secret selector tuple; a forged cursor never becomes a
/// raw offset, and a valid cursor cannot make the server scan beyond its own
/// fixed continuation ceiling.
fn decode_metadata_cursor(
    cursor: Option<&str>,
    scope: &str,
    binding: &str,
    max_offset: usize,
    tool_name: &str,
) -> Result<usize, ErrorEnvelope> {
    let Some(cursor) = non_empty_arg(cursor.map(str::to_owned)) else {
        return Ok(0);
    };
    let payload = verify_token(scope, &cursor, &[binding]).ok_or_else(|| {
        invalid_args(format!("invalid or tampered {tool_name} pagination cursor")).with_next_step(
            format!("re-run {tool_name} without a cursor to restart from the first bounded page"),
        )
    })?;
    let offset = payload
        .parse::<usize>()
        .map_err(|_| invalid_args(format!("invalid {tool_name} pagination cursor payload")))?;
    if offset > max_offset {
        return Err(invalid_args(format!(
            "{tool_name} pagination cursor exceeds the server continuation ceiling"
        )));
    }
    Ok(offset)
}

fn metadata_next_cursor(
    scope: &str,
    binding: &str,
    offset: usize,
    max_rows: usize,
    max_offset: usize,
) -> (Option<String>, bool) {
    let Some(next_offset) = offset.checked_add(max_rows) else {
        return (None, true);
    };
    if next_offset > max_offset {
        return (None, true);
    }
    (
        Some(sign_token(scope, &next_offset.to_string(), &[binding])),
        false,
    )
}

fn metadata_cursor_binding(
    kind: &str,
    active_profile: Option<&str>,
    owner: Option<&str>,
    selector: &str,
) -> String {
    format!(
        "{kind}|{}|{}|{selector}",
        active_profile.unwrap_or(""),
        owner.unwrap_or("*")
    )
}

fn add_metadata_cursor(
    mut response: Value,
    scope: &str,
    binding: &str,
    offset: usize,
    max_rows: usize,
    max_offset: usize,
) -> Value {
    let truncated = response
        .get("truncated")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let (next_cursor, cursor_limit_reached) = if truncated {
        metadata_next_cursor(scope, binding, offset, max_rows, max_offset)
    } else {
        (None, false)
    };
    if let Some(map) = response.as_object_mut() {
        map.insert(
            "next_cursor".to_owned(),
            next_cursor.map_or(Value::Null, Value::String),
        );
        if cursor_limit_reached {
            map.insert("cursor_limit_reached".to_owned(), Value::Bool(true));
            map.insert(
                "next_step".to_owned(),
                Value::String(
                    "narrow owner, object type, name filter, or orient include before continuing"
                        .to_owned(),
                ),
            );
        }
    }
    response
}

/// Encode an already-serialized query page as a base64 Arrow IPC stream.
///
/// This deliberately operates only after [`SerializeOptions`] has applied
/// egress masking and the normal read path has bound the mask certificate into
/// the audit chain. Every Arrow field is UTF-8 JSON literals so decoding the
/// stream gives exactly the row values that JSON mode would have returned.
fn query_response_as_arrow(response: QueryResponse) -> Result<Value, ErrorEnvelope> {
    let fields = response
        .columns
        .iter()
        .map(|column| {
            Field::new(column, DataType::Utf8, true).with_metadata(HashMap::from([(
                "oraclemcp:cell_encoding".to_owned(),
                ARROW_CELL_ENCODING.to_owned(),
            )]))
        })
        .collect::<Vec<_>>();
    let arrays = response
        .columns
        .iter()
        .map(|column| {
            response
                .rows
                .iter()
                .map(|row| {
                    serde_json::to_string(row.get(column).unwrap_or(&Value::Null)).map_err(
                        |error| {
                            ErrorEnvelope::new(
                                ErrorClass::Internal,
                                format!(
                                    "cannot serialize governed query cell for Arrow IPC: {error}"
                                ),
                            )
                        },
                    )
                })
                .collect::<Result<Vec<_>, _>>()
                .map(|cells| Arc::new(StringArray::from(cells)) as ArrayRef)
        })
        .collect::<Result<Vec<_>, _>>()?;
    let schema = Arc::new(Schema::new_with_metadata(
        fields,
        HashMap::from([
            ("oraclemcp:format".to_owned(), "arrow_ipc_v1".to_owned()),
            (
                "oraclemcp:cell_encoding".to_owned(),
                ARROW_CELL_ENCODING.to_owned(),
            ),
        ]),
    ));
    let batch = RecordBatch::try_new(schema, arrays).map_err(|error| {
        ErrorEnvelope::new(
            ErrorClass::Internal,
            format!("cannot assemble governed query page for Arrow IPC: {error}"),
        )
    })?;
    let ipc = arrow_ipc::writer::StreamWriter::try_new(Vec::new(), batch.schema().as_ref())
        .and_then(|mut writer| {
            writer.write(&batch)?;
            writer.finish()?;
            writer.into_inner()
        })
        .map_err(|error| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                format!("cannot encode governed query page as Arrow IPC: {error}"),
            )
        })?;

    let mut value = serde_json::to_value(response).map_err(|error| {
        ErrorEnvelope::new(
            ErrorClass::Internal,
            format!("cannot serialize governed query response metadata: {error}"),
        )
    })?;
    let object = value.as_object_mut().ok_or_else(|| {
        ErrorEnvelope::new(
            ErrorClass::Internal,
            "governed query response must serialize as an object",
        )
    })?;
    object.remove("rows");
    object.insert("format".to_owned(), Value::String("arrow".to_owned()));
    object.insert(
        "arrow_ipc_b64".to_owned(),
        Value::String(base64::engine::general_purpose::STANDARD.encode(ipc)),
    );
    object.insert(
        "arrow_cell_encoding".to_owned(),
        Value::String(ARROW_CELL_ENCODING.to_owned()),
    );
    Ok(value)
}

/// Stringify one serialized query cell for an export. NUMBER/text cells are
/// already strings; everything else (booleans, the truncated-LOB object, nested
/// arrays) renders to its compact JSON so the export is lossless and unambiguous.
fn export_cell_string(cell: &Value) -> String {
    match cell {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        other => other.to_string(),
    }
}

/// Convert a [`oraclemcp_db::QueryResponse`]-shaped JSON value into
/// `(columns, string-cell rows)` for export materialization. Rows are objects
/// keyed by column name; cells are pulled in `columns` order.
fn query_value_to_export_rows(response: &Value) -> (Vec<String>, Vec<Vec<String>>) {
    let columns: Vec<String> = response
        .get("columns")
        .and_then(Value::as_array)
        .map(|cols| {
            cols.iter()
                .filter_map(|c| c.as_str().map(str::to_owned))
                .collect()
        })
        .unwrap_or_default();
    let rows: Vec<Vec<String>> = response
        .get("rows")
        .and_then(Value::as_array)
        .map(|rows| {
            rows.iter()
                .map(|row| {
                    columns
                        .iter()
                        .map(|col| row.get(col).map(export_cell_string).unwrap_or_default())
                        .collect()
                })
                .collect()
        })
        .unwrap_or_default();
    (columns, rows)
}

fn call_timeout_duration(seconds: Option<u64>) -> Result<Option<Duration>, ErrorEnvelope> {
    let Some(seconds) = seconds else {
        return Ok(None);
    };
    if seconds == 0 {
        return Err(invalid_args(
            "timeout_seconds must be at least 1 when provided",
        ));
    }
    Ok(Some(Duration::from_secs(
        seconds.min(MAX_CALL_TIMEOUT_SECONDS),
    )))
}

/// Parse the per-call timeout override at the dispatch boundary.
///
/// This must run before tool-specific argument parsing: every live-DB tool
/// advertises `timeout_seconds`, but not every DTO carries the field.  Letting
/// an explicit zero fall through made its meaning depend on which handler a
/// caller selected.  Reuse [`call_timeout_duration`] so the boundary and the
/// handlers share the same fail-closed zero refusal and positive-value clamp.
fn explicit_timeout_duration(args: &Value) -> Result<Option<Duration>, ErrorEnvelope> {
    call_timeout_duration(args.get("timeout_seconds").and_then(Value::as_u64))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum CompletionPolicy {
    /// The body is a read or preview. A deadline observed after it completes
    /// still wins because replay cannot duplicate a persistent effect.
    EnforceDeadlineAfterBody,
    /// A successful body proves a persistent effect completed. A deadline
    /// observed afterwards is reported in-band, never as a retryable timeout.
    PreserveSuccessfulEffect,
}

/// Synchronous scope guard for connection-local wire limits.
///
/// `Drop` is the cancellation/panic backstop. Normal completion calls
/// [`Self::restore`] so restoration failures can quarantine the session.
struct ConnectionLimitGuard<'a> {
    cx: &'a Cx,
    conn: &'a dyn OracleConnection,
    quarantine: Option<&'a SyncMutex<Option<ConnectionQuarantine>>>,
    previous_call_timeout: Option<Duration>,
    previous_request_deadline: Option<Time>,
    previous_request_quota: Option<DbRequestQuota>,
    call_timeout_changed: bool,
    request_deadline_changed: bool,
    request_quota_changed: bool,
    active: bool,
}

impl<'a> ConnectionLimitGuard<'a> {
    fn install(
        cx: &'a Cx,
        conn: &'a dyn OracleConnection,
        quarantine: Option<&'a SyncMutex<Option<ConnectionQuarantine>>>,
        call_timeout: Option<Duration>,
        request_deadline: Option<Time>,
        request_quota: Option<DbRequestQuota>,
    ) -> Result<Self, DbError> {
        let previous_call_timeout = conn.call_timeout()?;
        let previous_request_deadline = conn.request_deadline(cx)?;
        let previous_request_quota = conn.request_quota(cx)?;
        let effective_call_timeout = match (previous_call_timeout, call_timeout) {
            (Some(previous), Some(requested)) => Some(previous.min(requested)),
            (previous, None) => previous,
            (None, requested) => requested,
        };
        let effective_request_deadline = match (previous_request_deadline, request_deadline) {
            (Some(previous), Some(requested)) => Some(previous.min(requested)),
            (previous, None) => previous,
            (None, requested) => requested,
        };
        // A nested scope must never replace an already-installed shared quota
        // with a fresh counter. The outer handle already represents the
        // tighter inherited request and is retained until its owner restores.
        let effective_request_quota = previous_request_quota.clone().or(request_quota);

        let call_timeout_changed = effective_call_timeout != previous_call_timeout;
        let request_deadline_changed = effective_request_deadline != previous_request_deadline;
        let request_quota_changed = match (&previous_request_quota, &effective_request_quota) {
            (Some(previous), Some(requested)) => !previous.ptr_eq(requested),
            (None, None) => false,
            _ => true,
        };
        if call_timeout_changed {
            conn.set_call_timeout(effective_call_timeout)?;
        }
        if request_deadline_changed
            && let Err(err) = conn.set_request_deadline(cx, effective_request_deadline)
        {
            if call_timeout_changed
                && let Err(restore_err) = conn.set_call_timeout(previous_call_timeout)
            {
                record_limit_restore_uncertainty(
                    quarantine,
                    "request-deadline installation failed and call-timeout rollback failed",
                    &restore_err,
                );
                return Err(DbError::Internal(format!(
                    "request-deadline installation failed: {err}; call-timeout rollback also failed: {restore_err}"
                )));
            }
            return Err(err);
        }
        if request_quota_changed
            && let Err(err) = conn.set_request_quota(cx, effective_request_quota)
        {
            let mut restore_errors = Vec::new();
            if request_deadline_changed
                && let Err(restore_err) = conn.set_request_deadline(cx, previous_request_deadline)
            {
                restore_errors.push(format!("request deadline: {restore_err}"));
            }
            if call_timeout_changed
                && let Err(restore_err) = conn.set_call_timeout(previous_call_timeout)
            {
                restore_errors.push(format!("call timeout: {restore_err}"));
            }
            if !restore_errors.is_empty() {
                let restore_summary = restore_errors.join("; ");
                record_limit_restore_uncertainty(
                    quarantine,
                    "request-quota installation failed and prior limits could not be restored",
                    &DbError::Internal(restore_summary.clone()),
                );
                return Err(DbError::Internal(format!(
                    "request-quota installation failed: {err}; limit rollback also failed: {restore_summary}"
                )));
            }
            return Err(err);
        }
        Ok(Self {
            cx,
            conn,
            quarantine,
            previous_call_timeout,
            previous_request_deadline,
            previous_request_quota,
            call_timeout_changed,
            request_deadline_changed,
            request_quota_changed,
            active: true,
        })
    }

    fn restore(mut self) -> Result<(), DbError> {
        let quota_restore = if self.request_quota_changed {
            self.conn
                .set_request_quota(self.cx, self.previous_request_quota.clone())
        } else {
            Ok(())
        };
        let deadline_restore = if self.request_deadline_changed {
            self.conn
                .set_request_deadline(self.cx, self.previous_request_deadline)
        } else {
            Ok(())
        };
        let timeout_restore = if self.call_timeout_changed {
            self.conn.set_call_timeout(self.previous_call_timeout)
        } else {
            Ok(())
        };
        self.active = false;
        quota_restore.and(deadline_restore).and(timeout_restore)
    }
}

impl Drop for ConnectionLimitGuard<'_> {
    fn drop(&mut self) {
        if !self.active {
            return;
        }
        let mut restore_errors = Vec::new();
        if self.request_quota_changed
            && let Err(err) = self
                .conn
                .set_request_quota(self.cx, self.previous_request_quota.clone())
        {
            tracing::error!(error = %err, "failed to restore Oracle request quota during drop");
            restore_errors.push(format!("request quota: {err}"));
        }
        if self.request_deadline_changed
            && let Err(err) = self
                .conn
                .set_request_deadline(self.cx, self.previous_request_deadline)
        {
            tracing::error!(error = %err, "failed to restore Oracle request deadline during drop");
            restore_errors.push(format!("request deadline: {err}"));
        }
        if self.call_timeout_changed
            && let Err(err) = self.conn.set_call_timeout(self.previous_call_timeout)
        {
            tracing::error!(error = %err, "failed to restore Oracle call timeout during drop");
            restore_errors.push(format!("call timeout: {err}"));
        }
        if !restore_errors.is_empty() {
            record_limit_restore_uncertainty(
                self.quarantine,
                "request-limit guard was dropped before explicit finalization",
                &DbError::Internal(restore_errors.join("; ")),
            );
        }
    }
}

fn record_limit_restore_uncertainty(
    quarantine: Option<&SyncMutex<Option<ConnectionQuarantine>>>,
    context: &str,
    error: &DbError,
) {
    let message = format!("{context}: {error}");
    tracing::error!(error = %error, context, "Oracle request limits are in an uncertain state");
    if let Some(quarantine) = quarantine
        && let Err(mark_error) =
            mark_connection_quarantined(quarantine, AuditOutcome::UnknownDiscarded, message)
    {
        tracing::error!(error = %mark_error.message, "failed to quarantine uncertain Oracle request limits");
    }
}

fn limit_restore_failure(
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
    effect_succeeded: bool,
    err: DbError,
) -> ErrorEnvelope {
    let outcome = if effect_succeeded {
        AuditOutcome::Succeeded
    } else {
        AuditOutcome::UnknownDiscarded
    };
    let message = if effect_succeeded {
        format!(
            "database effect succeeded, but request-limit finalization failed; do not retry the operation: {err}"
        )
    } else {
        format!(
            "request completed, but connection request-limit restoration failed; the session was quarantined: {err}"
        )
    };
    if let Err(lock_err) = mark_connection_quarantined(quarantine, outcome, message.clone()) {
        return lock_err;
    }
    ErrorEnvelope::new(ErrorClass::RuntimeStateRequired, message)
        .with_next_step("switch to a fresh profile connection or restart the server")
        .with_next_step(if effect_succeeded {
            "verify the completed database effect before issuing any retry"
        } else {
            "do not reuse the quarantined session"
        })
}

trait DeadlineAnnotation {
    fn annotate_deadline_after_effect(&mut self);
}

impl DeadlineAnnotation for Value {
    fn annotate_deadline_after_effect(&mut self) {
        if let Value::Object(map) = self {
            map.insert(
                "deadline_observed_after_effect".to_owned(),
                Value::Bool(true),
            );
            map.insert(
                "deadline_note".to_owned(),
                json!("the requested effect completed; do not retry solely because the request deadline elapsed during finalization"),
            );
        }
    }
}

impl DeadlineAnnotation for (Value, Option<PatchPreviewEntry>) {
    fn annotate_deadline_after_effect(&mut self) {
        self.0.annotate_deadline_after_effect();
    }
}

/// Apply one absolute whole-request deadline plus an optional relative Oracle
/// round-trip cap around an async DB body.
async fn with_call_timeout<T, Fut>(
    cx: &Cx,
    conn: &dyn OracleConnection,
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
    request_budget: RequestBudget,
    timeout_seconds: Option<u64>,
    completion: CompletionPolicy,
    f: impl FnOnce() -> Fut,
) -> Result<T, ErrorEnvelope>
where
    T: DeadlineAnnotation,
    Fut: Future<Output = Result<T, ErrorEnvelope>>,
{
    dispatch_checkpoint(cx, "oraclemcp.dispatch.call_timeout.before")?;
    let timeout = call_timeout_duration(timeout_seconds)?;
    let request_budget = match timeout {
        Some(timeout) => request_budget.tighten_timeout(timeout),
        None => request_budget,
    };
    request_budget.enforce(cx).map_err(DbError::into_envelope)?;
    let limits = ConnectionLimitGuard::install(
        cx,
        conn,
        Some(quarantine),
        timeout,
        request_budget.deadline(),
        Some(request_budget.db_quota()),
    )
    .map_err(DbError::into_envelope)?;
    let result = f().await;
    let budget_after = request_budget.enforce(cx).map_err(DbError::into_envelope);
    let restore_error = limits.restore().err();

    // The body error is primary. In particular, a structured quarantined
    // CommitInDoubt/UnknownDiscarded result must never be overwritten by a late
    // timeout or a secondary local restoration error.
    let mut value = match result {
        Ok(value) => value,
        Err(primary) => {
            if let Some(restore_err) = restore_error.as_ref() {
                let _ = mark_connection_quarantined(
                    quarantine,
                    AuditOutcome::UnknownDiscarded,
                    format!(
                        "database operation failed and request-limit restoration also failed: {restore_err}"
                    ),
                );
            }
            return Err(primary);
        }
    };
    if let Some(err) = restore_error {
        return Err(limit_restore_failure(
            quarantine,
            completion == CompletionPolicy::PreserveSuccessfulEffect,
            err,
        ));
    }
    match budget_after {
        Ok(()) => Ok(value),
        Err(err) if completion == CompletionPolicy::PreserveSuccessfulEffect => {
            value.annotate_deadline_after_effect();
            tracing::warn!(error = %err.message, "request deadline observed after a completed database effect");
            Ok(value)
        }
        Err(err) => Err(err),
    }
}

/// Cancellation/budget checkpoint. Generic over the capability row so it can be
/// driven by the narrowed read-path context (`ReadPathCaps`) as well as the full
/// row — checkpointing only observes TIME/cancellation, never an effect bit.
fn dispatch_checkpoint<Caps>(cx: &Cx<Caps>, phase: &'static str) -> Result<(), ErrorEnvelope> {
    cx.checkpoint_with(phase).map_err(|err| {
        ErrorEnvelope::new(ErrorClass::Timeout, format!("tool call cancelled: {err}"))
    })
}

async fn describe_conn(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<OracleConnectionInfo, DbError> {
    conn.describe(cx).await
}

/// Establish that a connection is live before reporting its best-effort
/// metadata. `describe` intentionally degrades individual metadata probes when
/// their views are unavailable, so a successful describe alone is not evidence
/// that the session can still make a current Oracle round trip.
async fn observe_connection_info(
    cx: &Cx,
    conn: &dyn OracleConnection,
) -> Result<OracleConnectionInfo, DbError> {
    conn.ping(cx).await?;
    describe_conn(cx, conn).await
}

async fn execute_conn(
    cx: &Cx,
    conn: &dyn OracleConnection,
    sql: &str,
    binds: &[OracleBind],
) -> Result<u64, DbError> {
    conn.execute(cx, sql, binds).await
}

async fn commit_conn(cx: &Cx, conn: &dyn OracleConnection) -> Result<(), DbError> {
    conn.commit(cx).await
}

async fn run_cleanup_with_budget<T, Fut>(
    cx: &Cx,
    cleanup_budget: &RequestBudget,
    future: Fut,
) -> Result<T, DbError>
where
    Fut: Future<Output = Result<T, DbError>>,
{
    let mut masked = std::pin::pin!(try_commit_section(cx, CLEANUP_POLL_QUOTA, future));
    let driven = std::future::poll_fn(|task_cx| {
        // Cleanup intentionally ignores the dead primary Cx cancellation, but
        // charges a fresh independent application quota and deadline.
        if let Err(error) = cleanup_budget.enforce_at(cx.now()) {
            return std::task::Poll::Ready(Err(error));
        }
        masked.as_mut().poll(task_cx)
    });
    match cleanup_budget.deadline() {
        Some(deadline) => asupersync::time::timeout_at(deadline, driven)
            .await
            .map_err(|_| {
                DbError::Cancelled(
                    "cleanup finalizer exceeded its fresh bounded deadline".to_owned(),
                )
            })?,
        None => driven.await,
    }
}

/// Run rollback as a bounded cancellation-masked finalizer. The real thin
/// adapter additionally applies its independent five-second wire ceiling; the
/// mask also keeps cancellation-aware test/backends from skipping cleanup.
async fn rollback_conn_cleanup(cx: &Cx, conn: &dyn OracleConnection) -> Result<(), DbError> {
    let cleanup_budget = RequestBudget::fresh_cleanup(cx.now());
    run_cleanup_with_budget(cx, &cleanup_budget, conn.rollback(cx)).await
}

/// Finish a retired physical session after its lifecycle rollback. This must
/// use a fresh bounded cleanup allowance: a profile switch or lane shutdown is
/// already committed by the time it retires the old connection, so a request's
/// expired budget must not turn the remaining logical logoff into a bare drop.
async fn close_conn_cleanup(cx: &Cx, conn: &dyn OracleConnection) -> Result<(), DbError> {
    let cleanup_budget = RequestBudget::fresh_cleanup(cx.now());
    run_cleanup_with_budget(cx, &cleanup_budget, conn.close(cx)).await
}

async fn close_retired_connections(
    cx: &Cx,
    primary: &dyn OracleConnection,
    stateless: Option<&dyn OracleConnection>,
    lifecycle: &'static str,
) {
    if let Err(error) = close_conn_cleanup(cx, primary).await {
        tracing::warn!(error = %error, lifecycle, "primary Oracle logical close failed after retirement");
    }
    if let Some(stateless) = stateless
        && let Err(error) = close_conn_cleanup(cx, stateless).await
    {
        tracing::warn!(error = %error, lifecycle, "stateless Oracle logical close failed after retirement");
    }
}

async fn recover_row_stream_cleanup(cx: &Cx, stream: QueryRowStream) -> Result<(), DbError> {
    let cleanup_budget = RequestBudget::fresh_cleanup(cx.now());
    run_cleanup_with_budget(cx, &cleanup_budget, stream.recover(cx)).await
}

async fn enable_dbms_output_conn(
    cx: &Cx,
    conn: &dyn OracleConnection,
    buffer_bytes: Option<u32>,
) -> Result<(), DbError> {
    conn.enable_dbms_output(cx, buffer_bytes).await
}

async fn read_dbms_output_conn(
    cx: &Cx,
    conn: &dyn OracleConnection,
    max_lines: usize,
    max_chars: usize,
) -> Result<DbmsOutput, DbError> {
    conn.read_dbms_output(cx, max_lines, max_chars).await
}

pub(crate) mod args;
use args::*;

mod limits;
use limits::*;

mod audit_marker;
use audit_marker::with_audit_marker;

#[path = "../compile_parse_closure.rs"]
pub mod compile_parse_closure;
mod policy_scope;
mod read_executor;
mod served_classifier;
pub use read_executor::{AdmittedRead, ServerSql};
use read_executor::{
    GeneratedReadAuditCtx, GuardedGeneratedReadConn, GuardedReadExecutor, ReadOnlyBackstop,
    ReadUncertaintyConn, ensure_read_only_backstop_bounded,
};

pub mod change_request;

mod impact;
mod impact_grants;
mod request_grant;
mod scoped_grant_exec;
use impact_grants::*;
use oraclemcp_guard::FieldStatus;
use oraclemcp_guard::impact_binding::{DecisiveField, DecisiveMatrixContext};

mod workspace;
use workspace::CheckpointWorkspace;

mod metadata_cache_key;
use metadata_cache_key::metadata_cache_key_json;

pub(crate) mod tool_routing;
use tool_routing::{
    canonical_tool_name, error_reports_terminal_effect, response_reports_terminal_effect,
};

/// Map a JSON value to an [`OracleBind`]. Agent argument values are always
/// bound, never interpolated. Unsupported JSON (arrays/objects) is an
/// `InvalidArguments` error rather than a silent coercion.
fn json_to_bind(v: &Value) -> Result<OracleBind, ErrorEnvelope> {
    match v {
        Value::Null => Ok(OracleBind::Null),
        Value::Bool(b) => Ok(OracleBind::Bool(*b)),
        Value::String(s) => Ok(OracleBind::String(s.clone())),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Ok(OracleBind::I64(i))
            } else if let Some(f) = n.as_f64() {
                Ok(OracleBind::F64(f))
            } else {
                Err(invalid_args(format!("unsupported numeric bind: {n}")))
            }
        }
        other => Err(invalid_args(format!(
            "bind values must be string/number/bool/null, got: {other}"
        ))),
    }
}

fn canonical_bind_view(bind: &OracleBind) -> CanonicalBind<'_> {
    match bind {
        OracleBind::Null => CanonicalBind::Null,
        OracleBind::String(value) => CanonicalBind::String(value),
        OracleBind::I64(value) => CanonicalBind::I64(*value),
        OracleBind::F64(value) => CanonicalBind::F64(*value),
        OracleBind::Bool(value) => CanonicalBind::Bool(*value),
        OracleBind::TimestampTz {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanosecond,
            offset_minutes,
        } => CanonicalBind::TimestampTz {
            year: *year,
            month: *month,
            day: *day,
            hour: *hour,
            minute: *minute,
            second: *second,
            nanosecond: *nanosecond,
            offset_minutes: *offset_minutes,
        },
    }
}

struct ActionEnvelopeInput<'a> {
    sql: &'a str,
    binds: &'a [OracleBind],
    kind: ActionKind,
    commit: bool,
    hold: bool,
    capture_dbms_output: bool,
    max_lines: Option<usize>,
    max_chars: Option<usize>,
    timeout_seconds: Option<u64>,
    scoped_grant: Option<&'a str>,
}

fn action_envelope(input: ActionEnvelopeInput<'_>) -> ActionEnvelopeV1 {
    let bind_views = input
        .binds
        .iter()
        .map(canonical_bind_view)
        .collect::<Vec<_>>();
    ActionEnvelopeV1 {
        version: 1,
        action_kind: input.kind,
        statement_digest: ActionEnvelopeV1::statement_digest(input.sql),
        binds: BindEnvelope::from_binds(&ACTION_BIND_HMAC_KEY, &bind_views),
        commit: input.commit,
        hold: input.hold,
        output: OutputCapture {
            capture_dbms_output: input.capture_dbms_output,
            max_lines: input
                .max_lines
                .unwrap_or(DEFAULT_DBMS_OUTPUT_MAX_LINES)
                .clamp(1, MAX_DBMS_OUTPUT_MAX_LINES),
            max_chars: input
                .max_chars
                .unwrap_or(DEFAULT_DBMS_OUTPUT_MAX_CHARS)
                .clamp(1, MAX_DBMS_OUTPUT_MAX_CHARS),
        },
        limits: ExecLimits {
            timeout_seconds: input.timeout_seconds,
        },
        scoped_grant_ref: input.scoped_grant.map(ActionEnvelopeV1::reference_digest),
    }
}

fn action_envelope_material(input: ActionEnvelopeInput<'_>) -> String {
    let digest = action_envelope(input).digest();
    let mut material = String::from("action-envelope/v1:");
    for byte in digest {
        use std::fmt::Write as _;
        write!(material, "{byte:02x}").expect("formatting into String cannot fail");
    }
    material
}

impl PreviewSqlArgs {
    fn execution_material(&self, binds: &[OracleBind], kind: ActionKind) -> String {
        action_envelope_material(ActionEnvelopeInput {
            sql: &self.sql,
            binds,
            kind,
            commit: self.commit,
            hold: self.hold,
            capture_dbms_output: self.capture_dbms_output,
            max_lines: self.dbms_output_max_lines,
            max_chars: self.dbms_output_max_chars,
            timeout_seconds: self.timeout_seconds,
            scoped_grant: self.scoped_grant.as_deref(),
        })
    }
}

fn action_kind_for_tool(
    tool: &str,
    required_level: OperatingLevel,
    ttl: u64,
) -> Result<ActionKind, ErrorEnvelope> {
    crate::registry::approval_action(tool)
        .map(|action| action.resolve(required_level, ttl))
        .ok_or_else(|| {
            oraclemcp_guard::impact_binding::DecisiveRefusal {
                field: DecisiveField::Envelope,
                reason: oraclemcp_guard::impact_binding::DecisiveRefusalReason::Missing,
            }
            .into_envelope()
        })
}

fn ddl_action_material(sql: &str, kind: ActionKind, timeout_seconds: Option<u64>) -> String {
    action_envelope_material(ActionEnvelopeInput {
        sql,
        binds: &[],
        kind,
        commit: true,
        hold: false,
        capture_dbms_output: false,
        max_lines: None,
        max_chars: None,
        timeout_seconds,
        scoped_grant: None,
    })
}

/// Build an `InvalidArguments` envelope (malformed args / unknown tool).
fn invalid_args(message: impl Into<String>) -> ErrorEnvelope {
    ErrorEnvelope::new(ErrorClass::InvalidArguments, message)
}

/// Validate the inclusive line range accepted by `oracle_get_source` before
/// it reaches the bound `ALL_SOURCE` query.
fn source_line_range(
    from_line: Option<usize>,
    to_line: Option<usize>,
) -> Result<(Option<usize>, Option<usize>), ErrorEnvelope> {
    if from_line == Some(0) || to_line == Some(0) {
        return Err(invalid_args(
            "invalid arguments for oracle_get_source: from_line and to_line must be at least 1",
        ));
    }
    if let (Some(from_line), Some(to_line)) = (from_line, to_line)
        && from_line > to_line
    {
        return Err(invalid_args(
            "invalid arguments for oracle_get_source: from_line must not exceed to_line",
        ));
    }
    Ok((from_line, to_line))
}

/// Describe both the requested and actual `ALL_SOURCE.LINE` bounds for a
/// bounded source read. `ALL_SOURCE` line numbering starts at one and is
/// contiguous for one stored source unit, so the query's first row is the
/// requested lower bound (or one) and `line_count` determines the last row.
///
/// An empty bounded result is never represented as a successful empty source:
/// the caller needs to distinguish a source range outside the visible object
/// from a successful fetch whose text happens to be empty.
fn source_range_metadata(
    source: &SourceText,
    from_line: Option<usize>,
    to_line: Option<usize>,
) -> Result<Value, ErrorEnvelope> {
    let requested = json!({
        "from_line": from_line,
        "to_line": to_line,
    });
    if source.line_count == 0 {
        if from_line.is_some() || to_line.is_some() {
            return Err(invalid_args(format!(
                "invalid arguments for oracle_get_source: requested source range {requested} is outside the visible source"
            ))
            .with_suggested_tool("oracle_search_source")
            .with_next_step(
                "search the object's source to find a visible LINE value, then request an inclusive range containing it",
            ));
        }
        return Ok(json!({
            "requested": requested,
            "returned": Value::Null,
        }));
    }

    let returned_from_line = from_line.unwrap_or(1);
    let returned_to_line = returned_from_line
        .checked_add(source.line_count - 1)
        .ok_or_else(|| {
            invalid_args("invalid arguments for oracle_get_source: returned source range exceeds supported line numbers")
        })?;
    Ok(json!({
        "requested": requested,
        "returned": {
            "from_line": returned_from_line,
            "to_line": returned_to_line,
        },
    }))
}

/// Deserialize a tool's args struct, mapping a serde error to a structured
/// `InvalidArguments` envelope (never a panic).
fn validate_declared_args(tool: &str, args: &Value) -> Result<(), ErrorEnvelope> {
    if let Some((unknown, accepted)) = crate::registry::undeclared_arguments(tool, args) {
        return Err(invalid_args(format!(
            "invalid arguments for {tool}: unknown argument(s) {}; accepted arguments: {}",
            unknown.join(", "),
            accepted.join(", ")
        ))
        .with_next_step("call tools/list and inspect this tool's inputSchema.properties"));
    }
    Ok(())
}

/// Refuse the served string enums before the dispatcher locks or consults an
/// Oracle session. These values previously reached tool arms only after session
/// metadata work; XE18 could then lose the connection while rolling back that
/// work even though the caller's argument was already invalid.
fn validate_enum_arguments(tool: &str, args: &Value) -> Result<(), ErrorEnvelope> {
    match canonical_tool_name(tool) {
        #[cfg(feature = "plsql-intelligence")]
        "oracle_lineage" | "oracle_plsql_live_snapshot" | "oracle_plsql_blast_radius" => {
            crate::plsql_tools::validate_advertised_enum_arguments(tool, args)?;
        }
        "oracle_search_objects" => {
            validate_object_type_field(
                tool,
                args,
                "object_type",
                oraclemcp_db::catalog_object_types(),
            )?;
            if args.get("object_type").is_some() && args.get("object_types").is_some() {
                return Err(invalid_args(
                    "object_type and object_types cannot be supplied together",
                ));
            }
            if let Some(raw_types) = args.get("object_types") {
                let Some(types) = raw_types.as_array() else {
                    return Err(invalid_args(
                        "object_types must be a JSON array of strings, not a JSON-encoded string",
                    ));
                };
                if types.is_empty() || types.len() > oraclemcp_db::catalog_object_types().len() {
                    return Err(invalid_args(format!(
                        "object_types must contain between 1 and {} values",
                        oraclemcp_db::catalog_object_types().len()
                    )));
                }
                let mut seen = std::collections::BTreeSet::new();
                for value in types {
                    let Some(value) = value.as_str() else {
                        return Err(invalid_args("object_types must be a JSON array of strings"));
                    };
                    if !oraclemcp_db::catalog_object_types().contains(&value) {
                        return Err(invalid_args(format!(
                            "object_types values must be one of: {}",
                            oraclemcp_db::catalog_object_types().join(", ")
                        )));
                    }
                    if !seen.insert(value) {
                        return Err(invalid_args(format!(
                            "object_types contains duplicate value {value:?}"
                        )));
                    }
                }
            }
            for field in ["detail_level", "detail"] {
                let Some(value) = args.get(field) else {
                    continue;
                };
                let Some(raw) = value.as_str() else {
                    return Err(invalid_args(format!(
                        "invalid arguments for {tool}: {field} must be a string"
                    )));
                };
                if oraclemcp_db::SearchDetailLevel::parse(Some(raw)).is_none() {
                    return Err(invalid_args(
                        "detail_level must be one of: names, summary, standard, full",
                    ));
                }
            }
        }
        "oracle_orient" => {
            if let Some(include) = args.get("include")
                && !include.is_array()
            {
                return Err(invalid_args(
                    "include must be a JSON array of strings, not a JSON-encoded string",
                ));
            }
        }
        "oracle_schema_inspect" => validate_object_type_field(
            tool,
            args,
            "object_type",
            oraclemcp_db::catalog_object_types(),
        )?,
        "oracle_get_ddl" => {
            validate_object_type_field(tool, args, "object_type", oraclemcp_db::ddl_object_types())?
        }
        "oracle_get_source" => validate_object_type_field(
            tool,
            args,
            "object_type",
            oraclemcp_db::source_object_types(),
        )?,
        "oracle_search_source" => validate_object_type_field(
            tool,
            args,
            "object_type",
            oraclemcp_db::source_search_object_types(),
        )?,
        "oracle_compile_object" => validate_object_type_field(
            tool,
            args,
            "object_type",
            oraclemcp_db::compile_object_types(),
        )?,
        "oracle_patch_source" => validate_object_type_field(
            tool,
            args,
            "object_type",
            oraclemcp_db::patch_source_object_types(),
        )?,
        "oracle_top_queries" => {
            if let Some(value) = args.get("metric") {
                let Some(metric) = value.as_str() else {
                    return Err(invalid_args(format!(
                        "invalid arguments for {tool}: metric must be a string"
                    )));
                };
                if oraclemcp_db::TopSqlMetric::parse(metric).is_none() {
                    return Err(invalid_args(format!(
                        "unknown metric '{metric}': use elapsed, cpu, buffer_gets, or disk_reads"
                    )));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn validate_object_type_field(
    tool: &str,
    args: &Value,
    field: &str,
    allowed: &[&str],
) -> Result<(), ErrorEnvelope> {
    let Some(value) = args.get(field) else {
        return Ok(());
    };
    let Some(raw) = value.as_str() else {
        return Err(invalid_args(format!(
            "invalid arguments for {tool}: {field} must be a string"
        )));
    };
    if !allowed.contains(&raw) {
        return Err(invalid_args(format!(
            "{field} must be one of: {}",
            allowed.join(", ")
        )));
    }
    Ok(())
}

fn validate_json_array_arguments(tool: &str, args: &Value) -> Result<(), ErrorEnvelope> {
    let schema = crate::registry::tool_registry()
        .tools
        .into_iter()
        .find(|descriptor| descriptor.name == tool)
        .and_then(|descriptor| descriptor.input_schema);
    let Some(properties) = schema
        .as_ref()
        .and_then(|schema| schema.get("properties"))
        .and_then(Value::as_object)
    else {
        return Ok(());
    };
    for (field, property) in properties {
        if property.get("type").and_then(Value::as_str) != Some("array") {
            continue;
        }
        let Some(value) = args.get(field) else {
            continue;
        };
        if value.is_array() {
            continue;
        }
        let item_type = property
            .pointer("/items/type")
            .and_then(Value::as_str)
            .map(|item_type| match item_type {
                "string" => "strings",
                "integer" => "integers",
                "number" => "numbers",
                "boolean" => "booleans",
                other => other,
            })
            .unwrap_or("values");
        return Err(invalid_args(format!(
            "{field} must be a JSON array of {item_type}, not a JSON-encoded string"
        )));
    }
    Ok(())
}

fn parse_args<T: for<'de> Deserialize<'de>>(tool: &str, args: Value) -> Result<T, ErrorEnvelope> {
    // An MCP client may legally omit `arguments`; the transport maps that to
    // `Value::Null`, which `from_value` rejects even for all-optional structs.
    let args = match args {
        Value::Null => Value::Object(serde_json::Map::new()),
        other => other,
    };
    let (args, _) = normalize_call_args(tool, args)?;
    validate_declared_args(tool, &args)?;
    serde_json::from_value(args).map_err(|e| {
        invalid_args(format!("invalid arguments for {tool}: {e}"))
            .with_next_step("call tools/list and inspect this tool's inputSchema.properties")
    })
}

fn ensure_no_args(tool: &str, args: Value) -> Result<(), ErrorEnvelope> {
    validate_declared_args(tool, &args)?;
    match args {
        Value::Object(map) if map.is_empty() => Ok(()),
        Value::Null => Ok(()),
        other => Err(invalid_args(format!(
            "invalid arguments for {tool}: expected an empty object, got {other}"
        ))),
    }
}

fn non_empty_arg(value: Option<String>) -> Option<String> {
    value.and_then(|v| {
        let trimmed = v.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

async fn owner_or_current_cx(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: Option<String>,
) -> Result<String, DbError> {
    match non_empty_arg(owner) {
        Some(owner) => Ok(owner.to_ascii_uppercase()),
        None => {
            let info = describe_conn(cx, conn).await?;
            info.current_schema
                .map(|owner| owner.to_ascii_uppercase())
                .ok_or_else(|| {
                    DbError::Query(
                        "owner is required because current_schema could not be detected".to_owned(),
                    )
                })
        }
    }
}

fn required_non_empty_arg(
    tool: &str,
    field: &str,
    value: Option<String>,
) -> Result<String, ErrorEnvelope> {
    non_empty_arg(value).ok_or_else(|| {
        invalid_args(format!(
            "invalid arguments for {tool}: missing required `{field}`"
        ))
    })
}

fn required_switch_profile_arg(tool: &str, value: Option<String>) -> Result<String, ErrorEnvelope> {
    non_empty_arg(value).ok_or_else(|| {
        invalid_args(format!(
            "invalid arguments for {tool}: provide `profile` or compatibility alias `db`"
        ))
        .with_suggested_tool("oracle_list_profiles")
        .with_next_step("call oracle_list_profiles to inspect configured profile names")
        .with_next_step(
            "call oracle_switch_profile with {\"profile\":\"<name>\"} or {\"db\":\"<name>\"}",
        )
    })
}

fn split_qualified_name(
    value: &str,
    label: &str,
) -> Result<(Option<String>, String), ErrorEnvelope> {
    let value = value.trim();
    if value.is_empty() {
        return Err(invalid_args(format!("{label} must not be empty")));
    }

    let mut parts = Vec::new();
    let mut in_quotes = false;
    let mut part_start = 0;
    let mut chars = value.char_indices().peekable();
    while let Some((index, character)) = chars.next() {
        if character == '"' {
            if in_quotes && chars.peek().is_some_and(|(_, next)| *next == '"') {
                chars.next();
            } else {
                in_quotes = !in_quotes;
            }
        } else if character == '.' && !in_quotes {
            parts.push(&value[part_start..index]);
            part_start = index + character.len_utf8();
        }
    }
    if in_quotes {
        return Err(invalid_args(format!(
            "{label} has an unterminated quoted identifier"
        )));
    }
    parts.push(&value[part_start..]);

    match parts.as_slice() {
        [name] if !name.trim().is_empty() => {
            Ok((None, normalize_dictionary_identifier(name, label)?))
        }
        [owner, name] if !owner.trim().is_empty() && !name.trim().is_empty() => Ok((
            Some(normalize_dictionary_identifier(owner, "owner")?),
            normalize_dictionary_identifier(name, label)?,
        )),
        _ => Err(invalid_args(format!(
            "{label} must be a name or OWNER.NAME, with each identifier optionally double-quoted"
        ))),
    }
}

/// Normalize a dictionary identifier while preserving a double-quoted Oracle
/// identifier's case. These values are always bound in dictionary queries, so
/// this parser exists for exact identifier semantics rather than SQL escaping.
fn normalize_dictionary_identifier(value: &str, label: &str) -> Result<String, ErrorEnvelope> {
    let value = value.trim();
    if value.is_empty() {
        return Err(invalid_args(format!("{label} must not be empty")));
    }
    if !value.starts_with('"') {
        if value.contains('"') {
            return Err(invalid_args(format!(
                "{label} has an invalid quoted identifier"
            )));
        }
        return Ok(value.to_ascii_uppercase());
    }
    if !value.ends_with('"') || value.len() < 2 {
        return Err(invalid_args(format!(
            "{label} has an unterminated quoted identifier"
        )));
    }

    let mut identifier = String::new();
    let mut chars = value[1..value.len() - 1].chars().peekable();
    while let Some(character) = chars.next() {
        if character == '"' {
            if chars.next_if_eq(&'"').is_some() {
                identifier.push('"');
            } else {
                return Err(invalid_args(format!(
                    "{label} has an invalid quoted identifier"
                )));
            }
        } else {
            identifier.push(character);
        }
    }
    if identifier.is_empty() {
        return Err(invalid_args(format!("{label} must not be empty")));
    }
    Ok(identifier)
}

async fn owner_and_name_arg(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: Option<String>,
    name: String,
    label: &str,
) -> Result<(String, String), ErrorEnvelope> {
    let explicit_owner = non_empty_arg(owner)
        .map(|owner| normalize_dictionary_identifier(&owner, "owner"))
        .transpose()?;
    let (qualified_owner, object_name) = split_qualified_name(&name, label)?;
    let owner = match (explicit_owner, qualified_owner) {
        (Some(explicit), Some(qualified)) if !explicit.eq_ignore_ascii_case(&qualified) => {
            return Err(invalid_args(format!(
                "conflicting owner arguments: owner={explicit:?}, {label}={name:?}"
            )));
        }
        (Some(explicit), _) => explicit,
        (None, Some(qualified)) => qualified,
        (None, None) => owner_or_current_cx(cx, conn, None)
            .await
            .map_err(DbError::into_envelope)?,
    };
    Ok((owner, object_name))
}

/// The fail-closed read-only gate for tools that accept a raw caller SQL
/// statement (`oracle_query`, plus the inner SQL of `oracle_explain_plan`).
/// Every such statement is run through the `oraclemcp-guard` classifier and
/// refused — *before* it can reach Oracle — unless the guard proves it needs no
/// more than `READ_ONLY`. Writes, DDL/DCL, and any `Forbidden` construct
/// (multi-statement batch, string-concat dynamic SQL, an unproven function call
/// in a SELECT, …) are rejected with a structured envelope. Proven read-only
/// `SELECT`/`WITH` and dictionary introspection pass.
fn ensure_read_only(sql: &str) -> Result<(), ErrorEnvelope> {
    ensure_read_only_decision(READ_PRECHECK_CLASSIFIER.classify(sql))
        .map_err(|envelope| attach_parameterization_hint(envelope, sql))
}

fn is_read_query_candidate(sql: &str) -> bool {
    let sql_head = sql.trim_start();
    ["SELECT", "WITH"].iter().any(|keyword| {
        sql_head
            .get(..keyword.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(keyword))
    })
}

fn unresolved_semantic_read(reason: &'static str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::ForbiddenStatement,
        format!("read-only server could not prove this statement safe: {reason}"),
    )
    .with_structured_reason(
        StructuredReason::new(ReasonCategory::UnprovenSideEffect)
            .with_offending_construct("unresolved semantic read dependency"),
    )
    .with_next_step(
        "query an ordinary table using explicit table aliases and real columns; views, VPD-protected tables, virtual columns, remote objects, ambiguous names, and unrepresented query scopes are refused",
    )
    .with_next_step(
        "inspect allowed objects with oracle_schema_inspect, discover visible schemas with oracle_list_schemas, check database posture with oracle_db_health, or review the enabled surface with oracle_capabilities",
    )
}

/// Render a parser-observed identifier for an error without changing the
/// identifier that the resolver uses as its proof input. Unquoted Oracle names
/// are shown in their database-normalized form; quoted parts retain their
/// exact spelling and escape embedded quotes for an unambiguous message.
fn semantic_name_for_error(name: &RawName) -> String {
    name.parts
        .iter()
        .map(|part| match part.quoting {
            QuoteSemantics::Unquoted => part.text.to_ascii_uppercase(),
            QuoteSemantics::Quoted => format!("\"{}\"", part.text.escape_default()),
        })
        .collect::<Vec<_>>()
        .join(".")
}

/// A catalog miss is not a policy refusal. The semantic read gate still refuses
/// every unknown dependency before caller SQL reaches Oracle, but an operator
/// needs to distinguish a spelling/visibility problem from a request to
/// escalate privileges.
fn missing_semantic_relation(name: &RawName) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::ObjectNotFound,
        format!(
            "relation {} does not exist or is not visible to this principal",
            semantic_name_for_error(name)
        ),
    )
    .with_next_step(
        "use oracle_schema_inspect to inspect the expected owner, or oracle_list_schemas to discover schemas visible to this principal",
    )
}

fn missing_semantic_column(name: &RawName) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::ObjectNotFound,
        format!(
            "column {} does not exist or is not visible to this principal",
            semantic_name_for_error(name)
        ),
    )
    .with_next_step(
        "use oracle_schema_inspect to inspect the relation columns visible to this principal",
    )
}

/// Resolve every caller-controlled read dependency against the exact live
/// session before the submitted statement can execute. Dictionary lookup is
/// observational I/O; the caller's SQL remains untouched until this returns.
#[cfg(test)]
async fn resolve_read_only_relations(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    sql: &str,
    fga_policy: FgaEvidencePolicy,
) -> Result<read_executor::ResolvedRead, ErrorEnvelope> {
    resolve_read_only_relations_inner(
        cx,
        conn,
        cache,
        sql,
        false,
        read_proof_policy(fga_policy, false, &[], None),
    )
    .await
}

async fn resolve_read_only_relations_with_security_policy(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    sql: &str,
    fga_policy: FgaEvidencePolicy,
    require_security_feature_evidence: bool,
    trusted_views: &[String],
) -> Result<read_executor::ResolvedRead, ErrorEnvelope> {
    resolve_read_only_relations_inner(
        cx,
        conn,
        cache,
        sql,
        false,
        read_proof_policy(
            fga_policy,
            require_security_feature_evidence,
            trusted_views,
            None,
        ),
    )
    .await
}

async fn resolve_read_only_relations_inner(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    sql: &str,
    verified_local_vector_embedding: bool,
    policy: read_executor::ReadProofPolicy<'_>,
) -> Result<read_executor::ResolvedRead, ErrorEnvelope> {
    read_executor::resolve_query_block_read_with_security_policy(
        cx,
        conn,
        cache,
        sql,
        verified_local_vector_embedding,
        policy,
    )
    .await
}

fn read_proof_policy<'a>(
    fga_evidence: FgaEvidencePolicy,
    require_security_feature_evidence: bool,
    trusted_views: &'a [String],
    policy_functions: Option<&'a dyn oraclemcp_db::PolicyFunctionProver>,
) -> read_executor::ReadProofPolicy<'a> {
    read_executor::ReadProofPolicy {
        fga_evidence,
        require_security_feature_evidence,
        trusted_views,
        policy_functions,
    }
}

fn normalize_diff_key_columns(raw: Vec<String>) -> Result<Vec<String>, ErrorEnvelope> {
    let mut columns = Vec::<String>::new();
    for column in raw {
        let column = column.trim();
        if column.is_empty() {
            return Err(invalid_args(
                "oracle_diff key columns must be non-empty strings",
            ));
        }
        if !columns
            .iter()
            .any(|existing| existing.eq_ignore_ascii_case(column))
        {
            columns.push(column.to_owned());
        }
    }
    Ok(columns)
}

async fn inferred_diff_key_columns(
    cx: &Cx,
    metadata_conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
) -> Result<Vec<String>, ErrorEnvelope> {
    let [relation] = relations else {
        return Ok(Vec::new());
    };
    if relation.kind != CatalogObjectKind::Table || relation.db_link.is_some() {
        return Ok(Vec::new());
    }
    primary_key_columns(cx, metadata_conn, &relation.owner, &relation.name)
        .await
        .map_err(DbError::into_envelope)
}

/// Which two sides `oracle_diff` compares.
///
/// The alignment maths is the same either way; only where each page is read
/// from changes. Time compares one database against itself at two SCNs; Fleet
/// compares two databases (Arc H) — the same proven read, classified and masked
/// independently under each profile.
enum DiffMode {
    /// The pinned session at two system change numbers.
    Time { scn_a: u64, scn_b: u64 },
    /// Two configured profiles, each optionally pinned to its own SCN.
    Fleet {
        profile_a: String,
        scn_a: Option<u64>,
        profile_b: String,
        scn_b: Option<u64>,
    },
}

/// One side of a diff, named for refusals and provenance.
#[derive(Clone, Copy, PartialEq, Eq)]
enum DiffSide {
    A,
    B,
}

/// One page of a cross-database diff, to be read from `profile`.
struct DiffSideRequest<'a> {
    side: DiffSide,
    profile: &'a str,
    sql: &'a str,
    binds: &'a [OracleBind],
    caps: QueryCaps,
    /// Pin this side to a flashback read, or read the current committed state.
    scn: Option<u64>,
    /// Serializer options for the call, minus the masking policy: that is taken
    /// from the side's own profile, never the active session's.
    serialize_defaults: SerializeOptions,
    subject: &'a AuditSubject,
    budget: &'a RequestBudget,
    /// Infer the row key from this side's primary key. Only side A does this;
    /// both sides must align on one key, and it is side A's shape that names it.
    infer_key: bool,
    principal: Option<&'a str>,
}

/// What one side of a cross-database diff returned.
struct DiffSideRead {
    response: QueryResponse,
    inferred_key: Vec<String>,
    fga_evidence: FgaEvidence,
    relation_security: Vec<RelationSecurityObservation>,
}

/// Both flashback reads use one admission verdict for the exact SQL and binds.
struct TimeDiffReadRequest<'a> {
    conn: &'a dyn OracleConnection,
    observed_conn: &'a dyn OracleConnection,
    metadata_conn: &'a dyn OracleConnection,
    catalog_cache: &'a OracleCatalogResolverCache,
    sql: &'a str,
    active_profile: Option<&'a str>,
    binds: &'a [OracleBind],
    caps: QueryCaps,
    args: &'a DiffArgs,
    explicit_key: Vec<String>,
    scn_a: u64,
    scn_b: u64,
    subject: &'a AuditSubject,
    fga_evidence_policy: FgaEvidencePolicy,
    require_security_feature_evidence: bool,
    trusted_views: &'a [String],
    policy_scope: policy_scope::PolicyScope<'a>,
    session: &'a SessionLevelState,
}

struct TimeDiffRead {
    before: QueryResponse,
    after: QueryResponse,
    key_columns: Vec<String>,
    fga_evidence: FgaEvidence,
    relation_security: Vec<RelationSecurityObservation>,
}

impl DiffSide {
    fn label(self) -> &'static str {
        match self {
            DiffSide::A => "a",
            DiffSide::B => "b",
        }
    }
}

fn diff_scn_at_least_one(scn: Option<u64>, arg: &str) -> Result<Option<u64>, ErrorEnvelope> {
    if scn == Some(0) {
        return Err(invalid_args(format!("oracle_diff {arg} must be >= 1")));
    }
    Ok(scn)
}

/// Decide which two sides the call compares, and reject an ambiguous request.
///
/// A half-specified fleet diff is refused rather than silently falling back to a
/// same-database read: an agent that names one profile clearly meant to compare
/// two databases, and quietly comparing the active one twice would answer a
/// question nobody asked.
fn diff_mode_from_args(args: &DiffArgs) -> Result<DiffMode, ErrorEnvelope> {
    let scn_a = diff_scn_at_least_one(args.scn_a, "scn_a")?;
    let scn_b = diff_scn_at_least_one(args.scn_b, "scn_b")?;
    match (args.profile_a.as_deref(), args.profile_b.as_deref()) {
        (None, None) => {
            let (Some(scn_a), Some(scn_b)) = (scn_a, scn_b) else {
                return Err(invalid_args(
                    "oracle_diff needs either scn_a and scn_b (compare one database at two SCNs) \
                     or profile_a and profile_b (compare two databases)",
                ));
            };
            Ok(DiffMode::Time { scn_a, scn_b })
        }
        (Some(profile_a), Some(profile_b)) => {
            let profile_a = profile_a.trim();
            let profile_b = profile_b.trim();
            if profile_a.is_empty() || profile_b.is_empty() {
                return Err(invalid_args(
                    "oracle_diff profile_a and profile_b must be non-empty profile names",
                ));
            }
            if profile_a.eq_ignore_ascii_case(profile_b) && scn_a == scn_b {
                return Err(invalid_args(
                    "oracle_diff was asked to compare a database against itself at the same point \
                     in time; name two profiles, or two SCNs, so the delta can mean something",
                ));
            }
            Ok(DiffMode::Fleet {
                profile_a: profile_a.to_owned(),
                scn_a,
                profile_b: profile_b.to_owned(),
                scn_b,
            })
        }
        _ => Err(invalid_args(
            "oracle_diff cross-database mode needs both profile_a and profile_b",
        )),
    }
}

/// Name the side and profile a cross-database failure came from.
///
/// A cross-database diff cannot degrade to a partial answer: if one database is
/// unreachable there is no delta to report, and an empty delta would assert that
/// the two databases agree. So the whole call fails, saying exactly which side
/// failed and why.
fn diff_side_failure(side: DiffSide, profile: &str, error: ErrorEnvelope) -> ErrorEnvelope {
    let mut error = error;
    error.message = format!(
        "oracle_diff side {} (profile `{profile}`) failed, so no delta can be reported: {}",
        side.label(),
        error.message
    );
    error
}

/// Refuse a cross-database diff whose two sides do not return the same columns.
fn diff_shape_mismatch(
    profile_a: &str,
    columns_a: &[String],
    profile_b: &str,
    columns_b: &[String],
) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::InvalidArguments,
        format!(
            "oracle_diff cannot compare two databases whose result shapes differ: \
             `{profile_a}` returned [{}] and `{profile_b}` returned [{}]",
            columns_a.join(", "),
            columns_b.join(", "),
        ),
    )
    .with_next_step(
        "project the columns explicitly in the SELECT so both databases return the same shape, \
         or reconcile the schema drift between the two profiles",
    )
}

/// Render one incomparable column as `COLUMN (why)` for a refusal message.
fn incomparable_column_detail(entry: &IncomparableMaskedColumn) -> String {
    let reason = match &entry.reason {
        MaskComparabilityBreak::ValueDestroyed { action } => format!(
            "both profiles apply {}, which collapses distinct values",
            masking_action_label(*action)
        ),
        MaskComparabilityBreak::ActionMismatch { a, b } => format!(
            "masking policy has drifted: `{}` on side a, `{}` on side b",
            masking_action_label(*a),
            masking_action_label(*b)
        ),
        MaskComparabilityBreak::SaltMismatch { a, b } => match (a, b) {
            (Some(a), Some(b)) => format!("tokenized under different salts (`{a}` vs `{b}`)"),
            _ => "tokenized without an active salt on both sides".to_owned(),
        },
        MaskComparabilityBreak::DecisionMissing => {
            "the mask certificate carries no decision for this column".to_owned()
        }
        // A masking break we do not have words for yet is still a break: refuse
        // it rather than describe it away.
        _ => "the egress mask does not preserve equality for this column".to_owned(),
    };
    format!("{} ({reason})", entry.column)
}

fn masking_action_label(action: ResultMaskingDecisionAction) -> &'static str {
    match action {
        ResultMaskingDecisionAction::Pass => "pass",
        ResultMaskingDecisionAction::Mask => "mask",
        ResultMaskingDecisionAction::Tokenize => "tokenize",
        ResultMaskingDecisionAction::Null => "null",
        _ => "an unrecognized masking action",
    }
}

/// Refuse a cross-database diff whose masked columns cannot be soundly compared.
///
/// Egress masking is applied per profile, and the diff compares the **masked**
/// rows — plaintext of a masked column never enters the comparison. That only
/// proves anything when the masked form preserves equality (both sides pass, or
/// both tokenize under one salt). Otherwise the honest answer is a refusal: a
/// `mask`ed column collapses every value to the same marker, so comparing it
/// would report "unchanged" for rows that really differ.
fn diff_incomparable_masking(
    profile_a: &str,
    profile_b: &str,
    incomparable: &[IncomparableMaskedColumn],
) -> ErrorEnvelope {
    let columns = incomparable
        .iter()
        .map(incomparable_column_detail)
        .collect::<Vec<_>>()
        .join("; ");
    ErrorEnvelope::new(
        ErrorClass::PolicyDenied,
        format!(
            "oracle_diff cannot compare masked columns across `{profile_a}` and `{profile_b}`: \
             the egress mask does not preserve equality for {columns}. A delta over these columns \
             would be wrong, not merely redacted",
        ),
    )
    .with_next_step(
        "select only columns both profiles pass through, or give the two profiles one shared \
         tokenization salt so equal values tokenize equally",
    )
}

/// K7: if a refused statement carries inline literals at bind-safe positions,
/// append a concrete "parameterize these literals" next step. Purely additive
/// coaching — it never changes the class or the refusal, only the guidance —
/// and it is skipped when there is nothing bind-safe to suggest.
fn attach_parameterization_hint(envelope: ErrorEnvelope, sql: &str) -> ErrorEnvelope {
    if !matches!(
        envelope.error_class,
        ErrorClass::ForbiddenStatement | ErrorClass::OperatingLevelTooLow
    ) {
        return envelope;
    }
    match oraclemcp_guard::suggest_parameterized_form(sql).filter(|rewrite| {
        oraclemcp_guard::corpus::classifier_proves_rewrite(&READ_PRECHECK_CLASSIFIER, rewrite)
    }) {
        Some(rewrite) => envelope.with_next_step(format!(
            "parameterize inline literals to enable cursor sharing and avoid literal exposure, \
             e.g. `{rewrite}`"
        )),
        None => envelope,
    }
}

fn ensure_read_only_decision(decision: GuardDecision) -> Result<(), ErrorEnvelope> {
    // A session whose ceiling is READ_ONLY: `gate` returns `Allow` only for
    // statements the guard proved read-only; everything else is `Blocked` or
    // `RequireStepUp`, both of which this (step-up-less) server rejects.
    let session = SessionLevelState::new(OperatingLevel::ReadOnly, false);
    if matches!(decision.gate(&session), LevelDecision::Allow) {
        return Ok(());
    }
    // `Forbidden` (never dispatchable at any level) vs. merely needs-a-higher-
    // level — surfaced as distinct, machine-stable error classes.
    let class = if decision.required_level.is_none() {
        ErrorClass::ForbiddenStatement
    } else {
        ErrorClass::OperatingLevelTooLow
    };
    // K8: build the structured "why blocked + minimal safe rewrite" reason from
    // the decision before we consume its fields for the legacy next step.
    let structured = structured_reason_for(&decision, class);
    Err(ErrorEnvelope::new(
        class,
        format!(
            "read-only server refused this statement: {}",
            decision.reason
        ),
    )
    .with_structured_reason(structured)
    .with_next_step(decision.safe_alternative.unwrap_or_else(|| {
        "this server accepts only read-only statements — SELECT/WITH plus the \
         dictionary tools (oracle_schema_inspect, oracle_describe, oracle_get_ddl, \
         oracle_get_source, oracle_describe_index, oracle_describe_trigger, \
         oracle_describe_view, oracle_sample_rows, oracle_read_clob, \
         oracle_compile_errors, oracle_search_source, oracle_plscope_inspect)"
            .to_owned()
    })))
}

/// K8: translate a refusing [`GuardDecision`] into the structured reason carried
/// on the error envelope — the machine-stable category, the offending construct,
/// the required level (for a level gate), and the *minimal* rewrite that would
/// make the statement acceptable. Some refusals (an unbalanced block, dynamic
/// SQL) have no minimal rewrite; the agent should then fall back to
/// `suggested_tool`. Purely additive: it reads the decision, never alters it.
fn structured_reason_for(decision: &GuardDecision, class: ErrorClass) -> StructuredReason {
    let category = decision.reason_category.unwrap_or(ReasonCategory::Other);
    let mut reason = StructuredReason::new(category);
    if let Some(construct) = &decision.offending_construct {
        reason = reason.with_offending_construct(construct.clone());
    }
    // The required operating level is only meaningful for a level gate.
    if class == ErrorClass::OperatingLevelTooLow
        && let Some(level) = decision.required_level
    {
        reason = reason.with_required_level(level.as_str());
    }
    if let Some(rewrite) = minimal_rewrite_for(decision) {
        reason = reason.with_minimal_rewrite(rewrite);
    }
    reason
}

/// The smallest edit that would make a refused statement acceptable, or `None`
/// when no minimal rewrite exists (fall back to `suggested_tool`).
fn minimal_rewrite_for(decision: &GuardDecision) -> Option<String> {
    match decision.reason_category {
        Some(ReasonCategory::MultiStatementBatch) => Some(
            "submit each statement in its own oracle_query / oracle_execute call so the \
             classifier can level them individually"
                .to_owned(),
        ),
        // A benign PL/SQL block carries its own packaging suggestion.
        Some(ReasonCategory::PlSqlBlock) => decision.safe_alternative.clone(),
        Some(ReasonCategory::TransactionControl) => decision.safe_alternative.clone(),
        // A well-formed write/DDL that only needs a higher level: the minimal
        // change is to run it at that level (surfaced via `required_level`).
        Some(ReasonCategory::RequiresHigherLevel) => decision.required_level.map(|level| {
            format!(
                "run this at operating level {} (oracle_set_session_level), or issue a read instead",
                level.as_str()
            )
        }),
        // Dynamic SQL, unbalanced blocks, block-list hits, and unproven
        // side-effects have no single safe rewrite.
        _ => None,
    }
}

fn explain_plan_gate_error(gate: LevelDecision, session: &SessionLevelState) -> ErrorEnvelope {
    gate_error(
        gate,
        session,
        &GateErrorLabels {
            subject: "oracle_explain_plan PLAN_TABLE diagnostic write",
            step_up_tool: "oracle_set_session_level",
            step_up_inspect_step: "call oracle_set_session_level without execute=true to preview a READ_WRITE elevation",
            step_up_elevation_step: "retry oracle_explain_plan with allow_plan_table_write=true only after the session is at READ_WRITE",
            ceiling_step: "choose a profile whose max_level permits READ_WRITE, or use DBMS_XPLAN.DISPLAY_CURSOR against an existing cursor",
            policy_denied_message: "oracle_explain_plan PLAN_TABLE diagnostic write is blocked by policy",
            internal_message: "oracle_explain_plan gate produced an unexpected decision",
        },
        None,
    )
}

fn query_cost_plan_gate_error(gate: LevelDecision, session: &SessionLevelState) -> ErrorEnvelope {
    gate_error(
        gate,
        session,
        &GateErrorLabels {
            subject: "oracle_query cost gate PLAN_TABLE diagnostic write",
            step_up_tool: "oracle_set_session_level",
            step_up_inspect_step: "call oracle_set_session_level without execute=true to preview a READ_WRITE elevation",
            step_up_elevation_step: "retry oracle_query with allow_plan_table_write=true only after the session is at READ_WRITE",
            ceiling_step: "choose a profile whose max_level permits READ_WRITE, or remove max_query_cost so oracle_query does not need a PLAN_TABLE diagnostic write",
            policy_denied_message: "oracle_query cost gate PLAN_TABLE diagnostic write is blocked by policy",
            internal_message: "oracle_query cost gate produced an unexpected PLAN_TABLE gate decision",
        },
        None,
    )
}

fn ensure_explain_plan_write_allowed(
    args: &ExplainPlanArgs,
    session: &SessionLevelState,
) -> Result<(), ErrorEnvelope> {
    if args.read_only_standby {
        return Err(ErrorEnvelope::new(
            ErrorClass::PolicyDenied,
            "oracle_explain_plan writes PLAN_TABLE and is disabled on a read-only standby",
        )
        .with_next_step("use DBMS_XPLAN.DISPLAY_CURSOR against an existing cursor instead"));
    }

    if !args.allow_plan_table_write {
        return Err(ErrorEnvelope::new(
            ErrorClass::PolicyDenied,
            "oracle_explain_plan writes PLAN_TABLE; pass allow_plan_table_write=true only when a diagnostic write is acceptable",
        )
        .with_suggested_tool("oracle_set_session_level")
        .with_next_step("call oracle_preview_sql first if you only need to verify the inner SQL is read-only")
        .with_next_step("for primary databases where PLAN_TABLE writes are acceptable, elevate to READ_WRITE and retry with allow_plan_table_write=true"));
    }

    let gate = session.evaluate(Some(OperatingLevel::ReadWrite));
    if matches!(gate, LevelDecision::Allow) {
        Ok(())
    } else {
        Err(explain_plan_gate_error(gate, session))
    }
}

fn ensure_query_cost_plan_write_allowed(
    args: &QueryArgs,
    session: &SessionLevelState,
) -> Result<(), ErrorEnvelope> {
    if args.read_only_standby {
        return Err(ErrorEnvelope::new(
            ErrorClass::PolicyDenied,
            "oracle_query max_query_cost requires EXPLAIN PLAN, which writes PLAN_TABLE and is disabled on a read-only standby",
        )
        .with_next_step("remove max_query_cost for this call/profile, or use DBMS_XPLAN.DISPLAY_CURSOR against an existing cursor"));
    }

    if !args.allow_plan_table_write {
        return Err(ErrorEnvelope::new(
            ErrorClass::PolicyDenied,
            "oracle_query max_query_cost requires EXPLAIN PLAN, which writes PLAN_TABLE; pass allow_plan_table_write=true only when a diagnostic write is acceptable",
        )
        .with_suggested_tool("oracle_set_session_level")
        .with_next_step("call oracle_preview_sql first if you only need to verify the SQL is read-only")
        .with_next_step("for primary databases where PLAN_TABLE writes are acceptable, elevate to READ_WRITE and retry oracle_query with allow_plan_table_write=true"));
    }

    let gate = session.evaluate(Some(OperatingLevel::ReadWrite));
    if matches!(gate, LevelDecision::Allow) {
        Ok(())
    } else {
        Err(query_cost_plan_gate_error(gate, session))
    }
}

fn session_level_view(session: &SessionLevelState) -> Value {
    json!({
        "current_level": session.effective_level(),
        "profile_ceiling": session.effective_ceiling(),
        "max_level": session.max_level(),
        "protected": session.is_protected(),
        "has_active_elevation": session.has_active_elevation(),
    })
}

fn parse_session_level(tool: &str, raw: &str) -> Result<OperatingLevel, ErrorEnvelope> {
    OperatingLevel::parse(raw).ok_or_else(|| {
        invalid_args(format!(
            "invalid arguments for {tool}: unknown operating level {:?}; use READ_ONLY, READ_WRITE, DDL, or ADMIN",
            raw.trim()
        ))
        .with_next_step("call oracle_set_session_level with level=\"READ_WRITE\", \"DDL\", \"ADMIN\", or \"READ_ONLY\"")
    })
}

fn ttl_from_session_level_args(args: &SetSessionLevelArgs) -> Result<u64, ErrorEnvelope> {
    let ttl = args
        .ttl_seconds
        .unwrap_or(DEFAULT_SESSION_LEVEL_TTL_SECONDS);
    if ttl == 0 || ttl > MAX_SESSION_LEVEL_TTL_SECONDS {
        return Err(invalid_args(format!(
            "ttl_seconds must be between 1 and {MAX_SESSION_LEVEL_TTL_SECONDS}"
        )));
    }
    Ok(ttl)
}

fn normalized_session_level_action(invoked_as: &str, args: &SetSessionLevelArgs) -> String {
    if invoked_as == "disable_writes" {
        return "drop".to_owned();
    }
    args.action
        .as_deref()
        .unwrap_or(if args.execute { "apply" } else { "preview" })
        .trim()
        .to_ascii_lowercase()
}

fn session_level_grant_material(target: OperatingLevel, ttl_seconds: u64) -> String {
    let statement = format!("session-level:{}:{ttl_seconds}", target.as_str());
    ddl_action_material(
        &statement,
        oraclemcp_core::tools::ApprovalAction::SetSessionLevel.resolve(target, ttl_seconds),
        None,
    )
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GrantVerification {
    Required,
    AlreadyVerified,
}

#[derive(Clone, Copy)]
struct SessionGrantContext<'a> {
    active_profile: Option<&'a str>,
    grants: &'a ExecGrantStore,
    binding: &'a ExecGrantBinding,
    generations: ImpactGenerations,
    require_impact: bool,
}

fn session_level_gate_json(session: &SessionLevelState, target: OperatingLevel) -> Value {
    match session.evaluate(Some(target)) {
        LevelDecision::Allow => json!({
            "decision": "allow",
        }),
        LevelDecision::RequireStepUp { target } => json!({
            "decision": "require_step_up",
            "target": target,
        }),
        LevelDecision::Blocked { reason } => match reason {
            oraclemcp_guard::BlockReason::ExceedsCeiling { required, ceiling } => json!({
                "decision": "blocked",
                "reason": {
                    "type": "exceeds_ceiling",
                    "required": required,
                    "ceiling": ceiling,
                },
            }),
            oraclemcp_guard::BlockReason::Forbidden => json!({
                "decision": "blocked",
                "reason": { "type": "forbidden" },
            }),
            _ => json!({
                "decision": "blocked",
                "reason": { "type": "unknown" },
            }),
        },
        _ => json!({
            "decision": "unknown",
        }),
    }
}

fn session_level_gate_error(session: &SessionLevelState, target: OperatingLevel) -> ErrorEnvelope {
    match session.evaluate(Some(target)) {
        LevelDecision::Blocked {
            reason: oraclemcp_guard::BlockReason::ExceedsCeiling { required, ceiling },
        } => ErrorEnvelope::new(
            ErrorClass::OperatingLevelTooLow,
            format!(
                "session level {} exceeds the active profile ceiling {}",
                required.as_str(),
                ceiling.as_str()
            ),
        )
        .with_suggested_tool("oracle_list_profiles")
        .with_next_step("choose a profile whose max_level permits the requested operation"),
        LevelDecision::Blocked { .. } => {
            ErrorEnvelope::new(ErrorClass::PolicyDenied, "session level change is blocked")
        }
        LevelDecision::RequireStepUp { target } => ErrorEnvelope::new(
            ErrorClass::ChallengeRequired,
            format!(
                "session level elevation to {} requires the single-use confirmation grant returned by oracle_set_session_level preview",
                target.as_str()
            ),
        )
        .with_suggested_tool("oracle_set_session_level")
        .with_next_step("call oracle_set_session_level without execute=true, then pass confirmation.confirm as confirm"),
        LevelDecision::Allow => ErrorEnvelope::new(
            ErrorClass::Internal,
            "session level gate unexpectedly allowed a failed request",
        ),
        _ => ErrorEnvelope::new(
            ErrorClass::Internal,
            "session level gate produced an unexpected decision",
        ),
    }
}

fn escalation_error_to_envelope(e: EscalationError) -> ErrorEnvelope {
    match e {
        EscalationError::ExceedsCeiling { requested, ceiling } => ErrorEnvelope::new(
            ErrorClass::OperatingLevelTooLow,
            format!(
                "cannot elevate to {} because the active profile ceiling is {}",
                requested.as_str(),
                ceiling.as_str()
            ),
        )
        .with_suggested_tool("oracle_list_profiles")
        .with_next_step("choose a profile whose max_level permits the requested operation"),
        _ => ErrorEnvelope::new(ErrorClass::PolicyDenied, "session level elevation rejected"),
    }
}

/// Outcome of per-lane preview admission, carried to the tool handler.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PreviewAdmission {
    /// Not a preview, or the lane bucket was charged.
    Settled,
    /// An elevation preview to `target` was above the effective ceiling at
    /// admission and was not charged; the handler charges it if the ceiling
    /// no longer blocks it under the handler's lock.
    CeilingDeferred { target: OperatingLevel },
}

/// Enforce the lane-generation fence on the per-lane preview bucket and,
/// when `charge` is set, take one preview token (RATE_LIMITED when empty).
fn charge_preview_bucket(
    state: &mut DispatcherState,
    context: DispatchContext<'_>,
    charge: bool,
) -> Result<(), ErrorEnvelope> {
    let rate = state.profile_classifier.preview_policy().rate_per_minute;
    let lane = context.lane_id().unwrap_or("process").to_owned();
    let generation = context.lane_generation().unwrap_or(0);
    let now = Instant::now();
    let (seen_generation, bucket) = state
        .preview_buckets
        .entry(lane)
        .or_insert_with(|| (generation, impact_grants::PreviewBucket::new(rate, now)));
    if generation < *seen_generation {
        return Err(ErrorEnvelope::new(
            ErrorClass::LeaseRequired,
            "preview belongs to a retired lane generation",
        )
        .with_statement_outcome(StatementOutcome::NotStarted));
    }
    if generation != *seen_generation {
        *seen_generation = generation;
        *bucket = impact_grants::PreviewBucket::new(rate, now);
    }
    if charge {
        bucket.take_at(rate, now)
    } else {
        Ok(())
    }
}

fn scoped_session_level(
    session: &SessionLevelState,
    context: DispatchContext<'_>,
) -> SessionLevelState {
    let mut scoped = session.clone();
    if let Some(grant) = context.scope_grant() {
        let scopes = grant.0.iter().map(String::as_str).collect::<Vec<_>>();
        apply_oauth_scopes(&mut scoped, &scopes);
    }
    scoped
}

fn session_level_response_changed(response: &Value) -> bool {
    response
        .get("changed")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        && !response
            .get("preview")
            .and_then(Value::as_bool)
            .unwrap_or(false)
}

fn set_session_level_with_scope(
    stored_session: &mut SessionLevelState,
    scoped_session: &SessionLevelState,
    grant_ctx: SessionGrantContext<'_>,
    invoked_as: &str,
    args: SetSessionLevelArgs,
    scoped: bool,
) -> Result<Value, ErrorEnvelope> {
    if !scoped {
        return set_session_level(
            stored_session,
            grant_ctx,
            invoked_as,
            args,
            GrantVerification::Required,
        );
    }
    let mut request_session = scoped_session.clone();
    let response = set_session_level(
        &mut request_session,
        grant_ctx,
        invoked_as,
        args.clone(),
        GrantVerification::Required,
    )?;
    if session_level_response_changed(&response) {
        set_session_level(
            stored_session,
            grant_ctx,
            invoked_as,
            args,
            GrantVerification::AlreadyVerified,
        )?;
    }
    Ok(response)
}

fn set_session_level(
    session: &mut SessionLevelState,
    grant_ctx: SessionGrantContext<'_>,
    invoked_as: &str,
    args: SetSessionLevelArgs,
    verification: GrantVerification,
) -> Result<Value, ErrorEnvelope> {
    let action = normalized_session_level_action(invoked_as, &args);
    if matches!(
        action.as_str(),
        "status" | "get" | "show" | "inspect" | "current"
    ) {
        return Ok(json!({
            "changed": false,
            "preview": false,
            "action": "status",
            "session": session_level_view(session),
        }));
    }
    if matches!(
        action.as_str(),
        "drop" | "de_escalate" | "de-escalate" | "disable" | "read_only"
    ) {
        session.drop_elevation();
        session
            .set_current_level(OperatingLevel::ReadOnly)
            .map_err(escalation_error_to_envelope)?;
        return Ok(json!({
            "changed": true,
            "preview": false,
            "action": "drop",
            "target_level": OperatingLevel::ReadOnly,
            "session": session_level_view(session),
            "next_actions": [
                {
                    "intent": "run_reads_only",
                    "tool": "oracle_query",
                    "args": { "sql": "SELECT 1 FROM SYS.DUAL" }
                }
            ],
        }));
    }
    if !matches!(action.as_str(), "preview" | "apply" | "execute") {
        return Err(invalid_args(format!(
            "invalid arguments for {invoked_as}: action must be preview, apply, drop, or status"
        )));
    }

    let ttl_seconds = ttl_from_session_level_args(&args)?;
    let target = if invoked_as == "enable_writes" {
        OperatingLevel::ReadWrite
    } else {
        let raw = required_non_empty_arg(invoked_as, "level", args.level)?;
        parse_session_level(invoked_as, &raw)?
    };
    if target == OperatingLevel::ReadOnly {
        session.drop_elevation();
        session
            .set_current_level(OperatingLevel::ReadOnly)
            .map_err(escalation_error_to_envelope)?;
        return Ok(json!({
            "changed": true,
            "preview": false,
            "action": "drop",
            "target_level": OperatingLevel::ReadOnly,
            "session": session_level_view(session),
        }));
    }

    let current = session.effective_level();
    if target < current {
        if action == "preview" {
            return Ok(json!({
                "changed": false,
                "preview": true,
                "action": "preview",
                "target_level": target,
                "session": session_level_view(session),
                "gate": {
                    "decision": "allow_lowering",
                    "from": current,
                    "to": target,
                },
                "confirmation": Value::Null,
                "next_actions": [
                    {
                        "intent": "apply_session_level_lowering",
                        "tool": "oracle_set_session_level",
                        "args": { "level": target, "action": "apply" }
                    }
                ],
            }));
        }
        session.drop_elevation();
        session
            .set_current_level(target)
            .map_err(escalation_error_to_envelope)?;
        return Ok(json!({
            "changed": true,
            "preview": false,
            "action": "apply",
            "target_level": target,
            "session": session_level_view(session),
            "next_actions": [
                {
                    "intent": "drop_session_level",
                    "tool": "oracle_set_session_level",
                    "args": { "action": "drop" }
                }
            ],
        }));
    }

    let gate = session.evaluate(Some(target));
    let grant_envelope = session_level_grant_material(target, ttl_seconds);
    let mut grant_impact = local_impact(&grant_envelope, grant_ctx.generations);
    grant_impact.decisive.action_fields.insert(
        DecisiveField::ProfileCeiling,
        FieldStatus::Computed {
            value: digest_json(&(session.max_level(), session.is_protected())),
        },
    );
    grant_impact.decisive.action_fields.insert(
        DecisiveField::OAuthCeiling,
        FieldStatus::Computed {
            value: digest_json(&session.effective_ceiling()),
        },
    );
    let grant_material = oraclemcp_guard::GrantMaterial::new(&grant_envelope, &grant_impact)
        .expect("current impact binding version");
    let session_impact = ImpactV1 {
        binding: grant_impact.clone(),
        ..ImpactV1::default()
    };
    let approval = DecisiveApproval::check(
        &grant_material,
        &grant_impact,
        &action_kind_for_tool(invoked_as, target, ttl_seconds)?,
        DecisiveMatrixContext {
            dml_rows_supported: false,
            has_ddl_event: false,
            ..Default::default()
        },
    )?
    .with_advisory(grant_ctx.require_impact, &session_impact)?;
    let confirm = (action == "preview" && matches!(gate, LevelDecision::RequireStepUp { .. }))
        .then(|| {
            issue_confirmation_grant(
                grant_ctx.grants,
                grant_ctx.binding,
                grant_ctx.active_profile,
                &approval,
                target,
            )
        });
    let next_actions = match gate {
        LevelDecision::Allow => json!([
            {
                "intent": "continue",
                "message": "The active session already permits this level."
            }
        ]),
        LevelDecision::RequireStepUp { .. } => json!([
            {
                "intent": "apply_session_level",
                "tool": invoked_as,
                "args": {
                    "level": target,
                    "ttl_seconds": ttl_seconds,
                    "execute": true,
                    "confirm": confirm.clone()
                }
            },
            {
                "intent": "drop_session_level",
                "tool": "oracle_set_session_level",
                "args": { "action": "drop" }
            }
        ]),
        LevelDecision::Blocked { .. } => json!([
            {
                "intent": "choose_different_profile",
                "tool": "oracle_list_profiles",
                "args": {},
                "required_level": target,
                "current_ceiling": session.effective_ceiling()
            }
        ]),
        _ => Value::Array(Vec::new()),
    };

    if action == "preview" {
        let mut response = json!({
            "changed": false,
            "preview": true,
            "action": "preview",
            "target_level": target,
            "ttl_seconds": ttl_seconds,
            "session": session_level_view(session),
            "impact": session_impact,
            "gate": session_level_gate_json(session, target),
            "confirmation": if matches!(gate, LevelDecision::RequireStepUp { .. }) {
                json!({
                    "tool": invoked_as,
                    "confirm": confirm.clone().expect("step-up gate minted a confirmation grant"),
                    "execute": true,
                    "ttl_seconds": ttl_seconds,
                    "target_level": target,
                    "note": "Pass confirm only when you intend to temporarily elevate this active session within the profile ceiling."
                })
            } else {
                Value::Null
            },
            "next_actions": next_actions,
        });
        if let Some(coverage) = &approval.strict_impact {
            response["strict_impact"] =
                serde_json::to_value(coverage).expect("coverage serializes");
        }
        return Ok(response);
    }

    match gate {
        LevelDecision::Allow => Ok(json!({
            "changed": false,
            "preview": false,
            "action": "apply",
            "target_level": target,
            "ttl_seconds": ttl_seconds,
            "session": session_level_view(session),
            "message": "The active session already permits this level.",
        })),
        LevelDecision::RequireStepUp { .. } => {
            if verification == GrantVerification::Required {
                consume_confirmation_grant(ConfirmationGrantRequest {
                    approval: &approval,
                    required_level: target,
                    active_profile: grant_ctx.active_profile,
                    grants: grant_ctx.grants,
                    binding: grant_ctx.binding,
                    confirm: args.confirm.as_deref(),
                    challenge_message: "session level elevation requires the single-use confirmation grant returned by oracle_set_session_level preview",
                    suggested_tool: "oracle_set_session_level",
                    next_step: "call oracle_set_session_level without execute=true, then pass confirmation.confirm as confirm",
                })?;
            }
            // Sample wall time before the monotonic authority window is installed.
            // The displayed instant may be conservative if this task is delayed,
            // but it can never outlive the actual server-side authority.
            let elevation_expires_unix =
                install_escalation_window(session, target, ttl_seconds, unix_now_seconds())?;
            Ok(json!({
                "changed": true,
                "preview": false,
                "action": "apply",
                "target_level": target,
                "ttl_seconds": ttl_seconds,
                "elevation_expires_unix": elevation_expires_unix,
                "session": session_level_view(session),
                "next_actions": [
                    {
                        "intent": "drop_session_level",
                        "tool": "oracle_set_session_level",
                        "args": { "action": "drop" }
                    }
                ],
            }))
        }
        LevelDecision::Blocked { .. } => Err(session_level_gate_error(session, target)),
        _ => Err(ErrorEnvelope::new(
            ErrorClass::Internal,
            "session level gate produced an unexpected decision",
        )),
    }
}

fn install_escalation_window(
    session: &mut SessionLevelState,
    target: OperatingLevel,
    ttl_seconds: u64,
    wall_start_unix: u64,
) -> Result<u64, ErrorEnvelope> {
    let elevation_expires_unix = wall_start_unix.saturating_add(ttl_seconds);
    session
        .escalate_window(target, Duration::from_secs(ttl_seconds))
        .map_err(escalation_error_to_envelope)?;
    Ok(elevation_expires_unix)
}

fn execute_confirmation_json(
    decision: &GuardDecision,
    gate: &LevelDecision,
    required_level: Option<OperatingLevel>,
    confirm: Option<&str>,
    commit: bool,
) -> Value {
    if decision.query_effect_requires_fetch {
        return Value::Null;
    }
    // The level the grant is minted at, which is the classifier's composed with
    // any Arc N floor — never the classifier's alone, or a policy that raised the
    // bar would hand out a grant that can never be consumed.
    let Some(required_level) = required_level else {
        return Value::Null;
    };
    let Some(confirm) = confirm else {
        return Value::Null;
    };
    if required_level <= OperatingLevel::ReadOnly || !matches!(gate, LevelDecision::Allow) {
        return Value::Null;
    }
    if !commit {
        json!({
            "tool": "oracle_execute",
            "confirm": confirm,
            "commit": false,
            "required_level": required_level,
            "note": "This confirmation is bound to commit=false. Re-preview with commit=true before committing. A non-transactional effect may still persist despite rollback.",
        })
    } else {
        json!({
            "tool": "oracle_execute",
            "confirm": confirm,
            "commit": true,
            "required_level": required_level,
            "note": "Pass confirm only when you intend to commit this exact statement on this active profile.",
        })
    }
}

/// Add the status-complete impact seam to every result shaped as a
/// confirmation preview. This runs at the single dispatch return boundary,
/// so compatibility aliases and future preview arms cannot omit the field.
fn attach_preview_impact(mut response: Value) -> Result<Value, ErrorEnvelope> {
    if let Value::Object(fields) = &mut response {
        let is_confirmation_preview = fields.contains_key("execute_confirmation")
            || (fields.get("preview").and_then(Value::as_bool) == Some(true)
                && fields.contains_key("confirmation"));
        if is_confirmation_preview && !fields.contains_key("impact") {
            let impact = serde_json::to_value(ImpactV1::default())
                .map_err(|_| ErrorEnvelope::new(ErrorClass::Internal, "impact encoding failed"))?;
            fields.insert("impact".to_owned(), impact);
        }
    }
    Ok(response)
}

// The RequireStepUp and ExceedsCeiling next_actions arms are identical across
// every builder (preview/compile/create-or-replace/patch); only the Allow arm
// and the Forbidden message vary per tool.
fn push_step_up_actions(actions: &mut Vec<Value>, target: &OperatingLevel) {
    actions.push(json!({
        "intent": "preview_session_level_step_up",
        "tool": "oracle_set_session_level",
        "args": { "level": target, "ttl_seconds": DEFAULT_SESSION_LEVEL_TTL_SECONDS },
        "required_level": target,
    }));
    actions.push(json!({
        "intent": "choose_different_profile",
        "tool": "oracle_list_profiles",
        "args": {},
        "required_level": target,
    }));
}

fn push_exceeds_ceiling_action(
    actions: &mut Vec<Value>,
    required: &OperatingLevel,
    ceiling: &OperatingLevel,
) {
    actions.push(json!({
        "intent": "choose_different_profile",
        "tool": "oracle_list_profiles",
        "args": {},
        "required_level": required,
        "current_ceiling": ceiling,
    }));
}

fn preview_next_actions(
    args: &PreviewSqlArgs,
    decision: &GuardDecision,
    gate: &LevelDecision,
    confirm: Option<&str>,
) -> Value {
    let sql = args.sql.as_str();
    let mut actions: Vec<Value> = Vec::new();
    match gate {
        LevelDecision::Allow if decision.query_effect_requires_fetch => {
            actions.push(json!({
                "intent": "rewrite_sql",
                "message": "Query-shaped NEXTVAL is refused because oracle_execute does not fetch query rows; use NEXTVAL inside governed DML or PL/SQL instead."
            }));
        }
        LevelDecision::Allow => match decision.required_level {
            Some(level) if level <= OperatingLevel::ReadOnly => {
                actions.push(json!({
                    "intent": "run_read",
                    "tool": "oracle_query",
                    "args": { "sql": sql, "binds": [] },
                }));
            }
            Some(level) if level < OperatingLevel::Ddl => {
                if decision.non_transactional_effect {
                    if let Some(confirm) = confirm.filter(|_| !args.commit && args.binds.is_empty())
                    {
                        actions.push(json!({
                            "intent": "execute_non_transactional_effect",
                            "tool": "oracle_execute",
                            "args": {
                                "sql": sql,
                                "binds": [],
                                "commit": false,
                                "confirm": confirm,
                            },
                            "note": "The surrounding transaction rolls back, but this statement's non-transactional effect persists.",
                        }));
                    }
                } else if args.binds.is_empty() {
                    actions.push(json!({
                        "intent": "rollback_preview",
                        "tool": "oracle_execute",
                        "args": { "sql": sql, "binds": [], "commit": false },
                    }));
                }
                if let Some(confirm) = confirm.filter(|_| args.commit && args.binds.is_empty()) {
                    actions.push(json!({
                        "intent": "commit",
                        "tool": "oracle_execute",
                        "args": { "sql": sql, "binds": [], "commit": true, "confirm": confirm },
                    }));
                } else if !args.commit && args.binds.is_empty() {
                    actions.push(json!({
                        "intent": "preview_for_commit",
                        "tool": "oracle_preview_sql",
                        "args": { "sql": sql, "commit": true },
                    }));
                }
            }
            Some(_) => {
                if let Some(confirm) = confirm.filter(|_| args.commit && args.binds.is_empty()) {
                    actions.push(json!({
                        "intent": "commit_ddl_or_admin",
                        "tool": "oracle_execute",
                        "args": { "sql": sql, "binds": [], "commit": true, "confirm": confirm },
                    }));
                } else if !args.commit && args.binds.is_empty() {
                    actions.push(json!({
                        "intent": "preview_for_commit",
                        "tool": "oracle_preview_sql",
                        "args": { "sql": sql, "commit": true },
                    }));
                }
            }
            None => {}
        },
        LevelDecision::RequireStepUp { target } => push_step_up_actions(&mut actions, target),
        LevelDecision::Blocked { reason } => match reason {
            oraclemcp_guard::BlockReason::ExceedsCeiling { required, ceiling } => {
                push_exceeds_ceiling_action(&mut actions, required, ceiling);
            }
            oraclemcp_guard::BlockReason::Forbidden => {
                actions.push(json!({
                    "intent": "rewrite_sql",
                    "message": decision.safe_alternative.clone().unwrap_or_else(|| {
                        "rewrite as a simpler single statement or use a dedicated safe tool".to_owned()
                    }),
                }));
            }
            _ => {}
        },
        _ => {}
    }
    Value::Array(actions)
}

// Per-tool copy for the shared gate-error builder. The execute and compile tools
// share the gate-decision dispatch but differ in subject noun and remediation text.
struct GateErrorLabels {
    subject: &'static str,
    step_up_tool: &'static str,
    step_up_inspect_step: &'static str,
    step_up_elevation_step: &'static str,
    ceiling_step: &'static str,
    policy_denied_message: &'static str,
    internal_message: &'static str,
}

// `decision` is Some only on the execute path, where a Forbidden gate carries a
// classifier reason and safe-alternative; the compile path never produces a
// Forbidden gate, so it passes None and Forbidden falls through to PolicyDenied.
/// Arc N: a policy refusal.
///
/// The proof rides on the envelope in exactly the shape the operator console
/// already parses, so the policy badge lights up with no client change. A policy
/// can only ever restrict, so no confirmation token and no elevation can override
/// this — saying otherwise in the next step would be a lie.
fn policy_denied_envelope(denial: &PolicyGateDenial) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::PolicyDenied,
        format!(
            "the active profile's SQL policy denied this statement ({})",
            denial.reason.as_str()
        ),
    )
    .with_structured_reason(
        StructuredReason::new(ReasonCategory::PolicyDenied)
            .with_policy_tightening(denial.attachment()),
    )
    .with_next_step(
        "a profile policy can only restrict: no confirmation token and no elevation overrides it",
    )
}

/// Apply the active profile's policy to an already-classified statement.
///
/// The single place dispatch consults Arc N. `Deny` refuses here, before the
/// statement can reach the level gate or the database; `Narrow` returns the
/// composed level, the re-classified candidate to run (SEC-1), and the proof to
/// attach to the response.
fn apply_sql_policy(
    sql_policy: Option<&SqlPolicyConfig>,
    current_schema: Option<&str>,
    principal: Option<&str>,
    classifier: &Classifier,
    base: &GuardDecision,
    sql: &str,
) -> Result<PolicyGateAdmission, ErrorEnvelope> {
    // The classifier already refused this statement. Its refusal stands on its
    // own and is returned unchanged: relabelling it POLICY_DENIED would credit the
    // wrong control, and would say a policy refused a statement even on a profile
    // that has none. The policy cannot admit it either way — the decision below is
    // still `Forbidden`, and every caller refuses on that before it reads a level.
    if base.danger == DangerLevel::Forbidden {
        return Ok(PolicyGateAdmission {
            effective_sql: None,
            effective_decision: base.clone(),
            // Never consulted: `required_level` is `None` on a forbidden decision,
            // so each caller has already refused by the time a level is read. It
            // can only ever be composed with `max()`, which cannot lower anything.
            required_level: OperatingLevel::ReadOnly,
            danger: base.danger,
            attachment: None,
        });
    }
    match enforce_sql_policy(&PolicyGateRequest {
        classifier,
        policy: sql_policy,
        base,
        sql,
        current_schema,
        principal,
    }) {
        PolicyGate::Denied(denial) => Err(policy_denied_envelope(&denial)),
        PolicyGate::Admitted(admission) => Ok(*admission),
    }
}

/// Extract only an explicit RequireLevel floor from the policy engine's typed
/// matched-rule proof. `PolicyGateAdmission.required_level` also includes the
/// classifier's own level, so using it as the floor would make every ordinary
/// UPDATE appear to require session-wide READ_WRITE and defeat scoped grants.
fn sql_policy_level_floor(
    config: Option<&SqlPolicyConfig>,
    admission: &PolicyGateAdmission,
) -> Result<OperatingLevel, ErrorEnvelope> {
    let Some(config) = config else {
        return Ok(OperatingLevel::ReadOnly);
    };
    let narrowing: oraclemcp_guard::policy::PolicyTightening =
        serde_json::from_value(admission.attachment.clone().ok_or_else(|| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                "SQL policy admission lacks its rule proof",
            )
        })?)
        .map_err(|_| {
            ErrorEnvelope::new(ErrorClass::Internal, "SQL policy rule proof is malformed")
        })?;
    let oraclemcp_guard::policy::PolicyTightening::Narrow(narrowing) = narrowing else {
        return Err(ErrorEnvelope::new(
            ErrorClass::Internal,
            "SQL policy admission carried a denial proof",
        ));
    };
    let mut floor = OperatingLevel::ReadOnly;
    for id in &narrowing.matched_rule_ids {
        let mut found = false;
        for rule in &config.rules {
            if &rule.id == id {
                found = true;
                if let oraclemcp_guard::SqlPolicyEffectConfig::RequireLevel { level } = &rule.effect
                {
                    floor = floor.max(*level);
                }
            }
        }
        if !found {
            return Err(ErrorEnvelope::new(
                ErrorClass::Internal,
                "SQL policy admission names an unknown rule",
            ));
        }
    }
    Ok(floor)
}

/// The preview's view of the policy. A statement the CLASSIFIER refused keeps the
/// classifier's refusal — the preview must say "forbidden", not "policy denied",
/// or it would credit the wrong control (and would say a policy refused it on a
/// profile that has none).
fn apply_preview_sql_policy(
    sql_policy: Option<&SqlPolicyConfig>,
    current_schema: Option<&str>,
    binding: &ExecGrantBinding,
    classifier: &Classifier,
    base: &GuardDecision,
    sql: &str,
) -> PolicyGate {
    if base.danger == DangerLevel::Forbidden {
        return PolicyGate::Admitted(Box::new(PolicyGateAdmission {
            effective_sql: None,
            effective_decision: base.clone(),
            // Never consulted: a forbidden decision has no required level, so the
            // preview's gate reports the classifier's refusal before reading one.
            required_level: OperatingLevel::ReadOnly,
            danger: base.danger,
            attachment: None,
        }));
    }
    enforce_sql_policy(&PolicyGateRequest {
        classifier,
        policy: sql_policy,
        base,
        sql,
        current_schema,
        principal: Some(binding.subject_id.as_str()),
    })
}

fn gate_error(
    gate: LevelDecision,
    session: &SessionLevelState,
    labels: &GateErrorLabels,
    decision: Option<&GuardDecision>,
) -> ErrorEnvelope {
    match gate {
        LevelDecision::RequireStepUp { target } => ErrorEnvelope::new(
            ErrorClass::OperatingLevelTooLow,
            format!(
                "{} requires {} but the active session level is {}",
                labels.subject,
                target.as_str(),
                session.effective_level().as_str()
            ),
        )
        .with_suggested_tool(labels.step_up_tool)
        .with_next_step(labels.step_up_inspect_step)
        .with_next_step(labels.step_up_elevation_step),
        LevelDecision::Blocked { reason } => match reason {
            oraclemcp_guard::BlockReason::Forbidden if decision.is_some() => {
                let decision = decision.expect("decision is Some in this arm");
                ErrorEnvelope::new(
                    ErrorClass::ForbiddenStatement,
                    format!(
                        "{} is forbidden by the SQL classifier: {}",
                        labels.subject, decision.reason
                    ),
                )
                .with_structured_reason(structured_reason_for(
                    decision,
                    ErrorClass::ForbiddenStatement,
                ))
                .with_next_step(decision.safe_alternative.clone().unwrap_or_else(|| {
                    "rewrite the statement as a simpler, single SQL statement".to_owned()
                }))
            }
            oraclemcp_guard::BlockReason::ExceedsCeiling { required, ceiling } => {
                ErrorEnvelope::new(
                    ErrorClass::OperatingLevelTooLow,
                    format!(
                        "{} requires {} but the active profile ceiling is {}",
                        labels.subject,
                        required.as_str(),
                        ceiling.as_str()
                    ),
                )
                .with_suggested_tool("oracle_list_profiles")
                .with_next_step(labels.ceiling_step)
            }
            _ => ErrorEnvelope::new(ErrorClass::PolicyDenied, labels.policy_denied_message),
        },
        _ => ErrorEnvelope::new(ErrorClass::Internal, labels.internal_message),
    }
}

fn execute_gate_error(
    decision: &GuardDecision,
    gate: LevelDecision,
    session: &SessionLevelState,
) -> ErrorEnvelope {
    gate_error(
        gate,
        session,
        &GateErrorLabels {
            subject: "statement",
            step_up_tool: "oracle_preview_sql",
            step_up_inspect_step: "call oracle_preview_sql to inspect the required level and profile ceiling",
            step_up_elevation_step: "call oracle_set_session_level to preview a temporary elevation, or keep the profile read-only",
            ceiling_step: "choose a profile whose max_level permits the statement",
            policy_denied_message: "statement is blocked by policy",
            internal_message: "execute gate produced an unexpected decision",
        },
        Some(decision),
    )
}

fn write_auth_error(refusal: WriteAuthRefusal) -> ErrorEnvelope {
    let class = match refusal {
        WriteAuthRefusal::GrantTokenKindMismatch | WriteAuthRefusal::GrantMismatch => {
            ErrorClass::InvalidArguments
        }
        WriteAuthRefusal::SessionGate(_) => ErrorClass::OperatingLevelTooLow,
        _ => ErrorClass::PolicyDenied,
    };
    ErrorEnvelope::new(
        class,
        format!(
            "{}: scoped or session write authorization refused",
            refusal.code()
        ),
    )
    .with_statement_outcome(StatementOutcome::NotStarted)
}

fn write_not_started(error: ErrorEnvelope) -> ErrorEnvelope {
    error.with_statement_outcome(StatementOutcome::NotStarted)
}

fn scoped_lookup_refusal(error: ScopedGrantLookupError) -> WriteAuthRefusal {
    use oraclemcp_guard::scoped_grant::SuspendReason;
    match error {
        ScopedGrantLookupError::RowLimit => WriteAuthRefusal::GrantRowLimit,
        ScopedGrantLookupError::StatementLimit => WriteAuthRefusal::GrantStatementLimit,
        ScopedGrantLookupError::Unknown => WriteAuthRefusal::GrantUnknown,
        ScopedGrantLookupError::Expired => WriteAuthRefusal::GrantExpired,
        ScopedGrantLookupError::Revoked | ScopedGrantLookupError::GenerationMismatch { .. } => {
            WriteAuthRefusal::GrantRevoked
        }
        ScopedGrantLookupError::Suspended {
            reason:
                SuspendReason::TargetDrift | SuspendReason::ClosureDrift | SuspendReason::DigestMismatch,
        } => WriteAuthRefusal::GrantSuspendedDrift,
        ScopedGrantLookupError::Suspended { .. } => WriteAuthRefusal::GrantSuspended,
        ScopedGrantLookupError::SessionMismatch
        | ScopedGrantLookupError::LaneMismatch
        | ScopedGrantLookupError::SubjectMismatch
        | ScopedGrantLookupError::StoreFull => WriteAuthRefusal::GrantMismatch,
        _ => WriteAuthRefusal::GrantMismatch,
    }
}

fn resolve_scoped_grant(
    ctx: &DbToolCtx<'_>,
    material: &str,
) -> Result<std::sync::Arc<oraclemcp_guard::ScopedGrant>, WriteAuthRefusal> {
    resolve_scoped_grant_reference(
        ctx.scoped_grants,
        ctx.grant_binding,
        ctx.active_profile,
        material,
    )
}

fn resolve_scoped_grant_reference(
    store: &ScopedGrantStore,
    binding: &ExecGrantBinding,
    active_profile: Option<&str>,
    material: &str,
) -> Result<std::sync::Arc<oraclemcp_guard::ScopedGrant>, WriteAuthRefusal> {
    if !material.starts_with("sgr1.") {
        return Err(WriteAuthRefusal::GrantTokenKindMismatch);
    }
    let reference = SignedGrantRef::from_client(material);
    let id = reference
        .grant_id_unverified()
        .ok_or(WriteAuthRefusal::GrantMismatch)?;
    let grant = store.get(id, binding).map_err(scoped_lookup_refusal)?;
    reference
        .verify(&SCOPED_GRANT_KEY, binding, &grant.scope_digest())
        .ok_or(WriteAuthRefusal::GrantMismatch)?;
    if grant.profile() != active_profile.unwrap_or_default() {
        return Err(WriteAuthRefusal::GrantMismatch);
    }
    Ok(grant)
}

fn consume_execute_confirmation(
    approval: &DecisiveApproval<'_>,
    required_level: OperatingLevel,
    active_profile: Option<&str>,
    grants: &ExecGrantStore,
    binding: &ExecGrantBinding,
    confirm: Option<&str>,
    non_transactional_effect: bool,
) -> Result<ConsumedApproval, ErrorEnvelope> {
    let (challenge_message, next_step) = execute_challenge(non_transactional_effect);
    consume_confirmation_grant(ConfirmationGrantRequest {
        approval,
        required_level,
        active_profile,
        grants,
        binding,
        confirm,
        challenge_message,
        suggested_tool: "oracle_preview_sql",
        next_step,
    })
}

fn execute_challenge(non_transactional_effect: bool) -> (&'static str, &'static str) {
    if non_transactional_effect {
        (
            "the statement has a non-transactional effect that persists even when rollback is requested; execution requires the single-use grant from oracle_preview_sql",
            "call oracle_preview_sql with the exact sql, then pass execute_confirmation.confirm; commit=false still rolls back any surrounding transactional work",
        )
    } else {
        (
            "commit or hold requires the execution grant from oracle_preview_sql for this exact statement and execution envelope, lane, principal, and active profile",
            "call oracle_preview_sql with the exact sql, binds, commit/hold and output options, then pass execute_confirmation.confirm as confirm",
        )
    }
}

fn dbms_output_limits(args: &ExecuteArgs) -> (usize, usize, u32) {
    let max_lines = args
        .dbms_output_max_lines
        .unwrap_or(DEFAULT_DBMS_OUTPUT_MAX_LINES)
        .clamp(1, MAX_DBMS_OUTPUT_MAX_LINES);
    let max_chars = args
        .dbms_output_max_chars
        .unwrap_or(DEFAULT_DBMS_OUTPUT_MAX_CHARS)
        .clamp(1, MAX_DBMS_OUTPUT_MAX_CHARS);
    let buffer_bytes = max_chars
        .saturating_mul(4)
        .clamp(2_000, MAX_DBMS_OUTPUT_BUFFER_BYTES) as u32;
    (max_lines, max_chars, buffer_bytes)
}

fn dbms_output_json(out: &DbmsOutput, max_lines: usize, max_chars: usize) -> Value {
    json!({
        "enabled": true,
        "lines": out.lines.clone(),
        "line_count": out.line_count,
        "char_count": out.char_count,
        "max_lines": max_lines,
        "max_chars": max_chars,
        "truncated": out.truncated,
    })
}

/// Bound the compatibility-token store, evicting by AGE and saying so.
///
/// Two properties this owes an operator (finding DI4). Eviction order used to be
/// `keys().next()` — arbitrary `HashMap` iteration order — so a grant issued
/// seconds ago could be dropped while an older one survived, making
/// compatibility behaviour nondeterministic and retries flaky. And it was
/// silent: a caller replaying a token that had been evicted saw the same
/// "unknown token" it would see for an expired or forged one, with nothing
/// anywhere recording that the store had dropped live deposits.
///
/// Expiry is the age key: every grant is issued with the same TTL, so the
/// earliest `expires_at` is the earliest issuance. Counts only are logged —
/// these are credential-adjacent deposits and the token text never appears.
fn prune_execute_approved_tokens(state: &mut DispatcherState) {
    let now = Instant::now();
    let before_expiry = state.execute_approved_tokens.len();
    state
        .execute_approved_tokens
        .retain(|_, grant| grant.expires_at > now);
    let expired = before_expiry - state.execute_approved_tokens.len();

    let mut evicted_live = 0usize;
    while state.execute_approved_tokens.len() >= MAX_EXECUTE_APPROVED_TOKENS {
        let Some(key) = oldest_execute_approved_key(&state.execute_approved_tokens) else {
            break;
        };
        state.execute_approved_tokens.remove(&key);
        evicted_live += 1;
    }

    if expired > 0 {
        tracing::debug!(
            expired_grants = expired,
            "expired compatibility execute grants pruned"
        );
    }
    if evicted_live > 0 {
        tracing::warn!(
            evicted_grants = evicted_live,
            capacity = MAX_EXECUTE_APPROVED_TOKENS,
            retained_grants = state.execute_approved_tokens.len(),
            "compatibility execute-grant store hit its capacity; evicted the oldest LIVE grant(s). A caller replaying an evicted token must re-run preview_sql"
        );
    }
}

/// The oldest live grant, by expiry. Split out as a pure function so the
/// eviction ORDER is testable without standing up a dispatcher: the defect this
/// replaced was `keys().next()`, and a test that cannot see which key was chosen
/// cannot tell the two apart.
fn oldest_execute_approved_key(grants: &HashMap<String, ExecuteApprovedGrant>) -> Option<String> {
    grants
        .iter()
        .min_by_key(|(_, grant)| grant.expires_at)
        .map(|(key, _)| key.clone())
}

fn remember_execute_approved_token(state: &mut DispatcherState, sql: &str, preview: &Value) {
    let Some(confirm) = preview
        .pointer("/execute_confirmation/confirm")
        .and_then(Value::as_str)
    else {
        return;
    };
    let Some(required_level) = preview
        .pointer("/execute_confirmation/required_level")
        .and_then(Value::as_str)
        .and_then(OperatingLevel::parse)
    else {
        return;
    };
    prune_execute_approved_tokens(state);
    state.execute_approved_tokens.insert(
        confirm.to_owned(),
        ExecuteApprovedGrant {
            sql: sql.to_owned(),
            required_level,
            active_profile: state.active_profile.clone(),
            expires_at: Instant::now() + Duration::from_secs(EXECUTE_APPROVED_TOKEN_TTL_SECONDS),
        },
    );
}

fn execute_approved_args(
    state: &DispatcherState,
    session: &SessionLevelState,
    args: ExecuteApprovedArgs,
) -> Result<ExecuteArgs, ErrorEnvelope> {
    let timeout_seconds = args.timeout_seconds;
    // Compatibility aliases inherit the canonical oracle_execute safety
    // default: omitting commit always means rollback-preview for DML. A preview
    // grant proves which SQL was reviewed; it is not implicit commit intent.
    let commit = args.commit.unwrap_or(false);
    if args.save_output.is_some() {
        return Err(invalid_args(
            "execute_approved does not write DBMS_OUTPUT to files; set capture_dbms_output=true and read dbms_output.lines from the tool result",
        )
        .with_suggested_tool("oracle_execute"));
    }

    let token = args.token.filter(|s| !s.trim().is_empty());
    if token.as_deref().is_some_and(|s| s.starts_with("sgr1.")) {
        return Err(write_auth_error(WriteAuthRefusal::GrantTokenKindMismatch));
    }
    if let Some(sql) = args.sql.filter(|s| !s.trim().is_empty()) {
        if token.is_none() && args.scoped_grant.is_none() {
            return Err(invalid_args("execute_approved requires token from preview_sql or an explicit scoped_grant with sql")
                .with_suggested_tool("preview_sql"));
        }
        return Ok(ExecuteArgs {
            rollback_from_commit_preview: false,
            sql,
            binds: args.binds,
            commit,
            // The compat alias replays a previewed statement; the reversible
            // workspace is offered on oracle_execute only.
            hold: false,
            confirm: token,
            scoped_grant: args.scoped_grant,
            capture_dbms_output: args.capture_dbms_output,
            dbms_output_max_lines: args.dbms_output_max_lines,
            dbms_output_max_chars: args.dbms_output_max_chars,
            timeout_seconds,
        });
    }

    let token = token.ok_or_else(|| {
        invalid_args("execute_approved requires token from preview_sql when sql is omitted")
            .with_suggested_tool("preview_sql")
    })?;
    let Some(grant) = state
        .execute_approved_tokens
        .get(&token)
        .filter(|grant| grant.expires_at > Instant::now())
    else {
        return Err(ErrorEnvelope::new(
            ErrorClass::ChallengeRequired,
            "execute_approved token is unknown or expired in this server process",
        )
        .with_suggested_tool("preview_sql")
        .with_next_step("call preview_sql again, then call execute_approved with the returned token within five minutes")
        .with_next_step("or call oracle_execute with sql, commit=true, and confirm"));
    };

    if grant.active_profile != state.active_profile {
        return Err(ErrorEnvelope::new(
            ErrorClass::ChallengeRequired,
            "execute_approved token belongs to a different active profile",
        )
        .with_suggested_tool("preview_sql")
        .with_next_step(
            "switch back to the previewed profile or preview the SQL again on the active profile",
        ));
    }
    if args.scoped_grant.is_none()
        && session.evaluate(Some(grant.required_level)) != LevelDecision::Allow
    {
        return Err(execute_gate_error(
            &state.profile_classifier.fallback_decision(&grant.sql),
            session.evaluate(Some(grant.required_level)),
            session,
        ));
    }

    Ok(ExecuteArgs {
        rollback_from_commit_preview: false,
        sql: grant.sql.clone(),
        binds: args.binds,
        commit,
        hold: false,
        confirm: Some(token),
        scoped_grant: args.scoped_grant,
        capture_dbms_output: args.capture_dbms_output,
        dbms_output_max_lines: args.dbms_output_max_lines,
        dbms_output_max_chars: args.dbms_output_max_chars,
        timeout_seconds,
    })
}

struct CheckedExecuteArgs {
    request: ExecuteArgs,
    approval: Option<oraclemcp_guard::GrantMaterial>,
}

impl OracleDispatcher {
    fn checked_execute_args(
        &self,
        state: &DispatcherState,
        context: DispatchContext<'_>,
        name: &str,
        args: &Value,
        refusal_recorded: &std::cell::Cell<bool>,
    ) -> Result<Option<CheckedExecuteArgs>, ErrorEnvelope> {
        let tool = canonical_tool_name(name);
        let session = scoped_session_level(&state.level, context);
        let mut route = ConfirmationRoute::Execute;
        let mut request = if tool == "oracle_execute" {
            parse_args::<ExecuteArgs>(name, args.clone()).map_err(write_not_started)?
        } else if tool == "execute_approved" {
            let wrapper: ExecuteApprovedArgs =
                parse_args(name, args.clone()).map_err(write_not_started)?;
            if args.get("commit").is_none() {
                route = ConfirmationRoute::WrapperRollbackDefault;
            }
            let refusal_sql = wrapper
                .sql
                .as_ref()
                .is_none_or(|sql| sql.trim().is_empty())
                .then(|| {
                    wrapper
                        .token
                        .as_ref()
                        .and_then(|token| state.execute_approved_tokens.get(token))
                })
                .flatten();
            // cwpir: a grant reference passed as the execute_approved token is
            // refused before any request exists; record it at its source.
            // `save_output` is refused first, as a plain argument error.
            let grant_as_token =
                wrapper.save_output.is_none() && is_grant_reference(wrapper.token.as_deref());
            let literal_sql = wrapper.sql.clone().filter(|sql| !sql.trim().is_empty());
            execute_approved_args(state, &session, wrapper).map_err(|error| {
                if let Some(grant) = refusal_sql
                    && matches!(
                        error.error_class,
                        ErrorClass::ForbiddenStatement | ErrorClass::OperatingLevelTooLow
                    )
                {
                    refusal_recorded.set(true);
                    self.append_guard_refusal_from_result(
                        context,
                        name,
                        &json!({"sql":grant.sql}),
                        &Err(error.clone()),
                    );
                } else if grant_as_token && !observer_audits_refusal(&error) {
                    // Only what the guard-refusal branch above and the
                    // post-dispatch observer leave unrecorded is recorded
                    // here, so a guard refusal is never re-routed.
                    let subject = audit_subject(context, &self.default_audit_subject);
                    return write_not_started(audit_unobserved_write_auth_refusal(
                        self.auditor.as_deref(),
                        &subject,
                        name,
                        literal_sql.as_deref(),
                        error,
                    ));
                }
                write_not_started(error)
            })?
        } else if tool == "deploy_ddl" {
            let wrapper: DeployDdlArgs =
                parse_args(name, args.clone()).map_err(write_not_started)?;
            if !wrapper.execute {
                return Ok(None);
            }
            let ddl =
                required_non_empty_arg(name, "ddl", wrapper.ddl).map_err(write_not_started)?;
            route = if deploys_source(&ddl) {
                ConfirmationRoute::CreateOrReplace
            } else {
                ConfirmationRoute::DeployDdl
            };
            ddl_execute_args(ddl, wrapper.confirm, wrapper.timeout_seconds)
        } else if tool == "oracle_create_or_replace" {
            let source: CreateOrReplaceArgs =
                parse_args(name, args.clone()).map_err(write_not_started)?;
            if !source.execute {
                return Ok(None);
            }
            route = ConfirmationRoute::CreateOrReplace;
            let ddl = create_or_replace_source_arg(name, source.source_code)
                .map_err(write_not_started)?;
            ddl_execute_args(ddl, source.confirm, source.timeout_seconds)
        } else if let Some(loaded) = state.custom_catalog.catalog.get(tool)
            && loaded.required_level > OperatingLevel::ReadOnly
            && loaded.def.routine.is_none()
        {
            custom_tool_execute_args(tool, loaded, args)?
        } else {
            return Ok(None);
        };
        if let Some(profile) = state.active_profile.as_deref() {
            let lease = state
                .profile_generation
                .as_ref()
                .ok_or_else(|| profile_generation_inactive_error(profile))?;
            if lease.is_draining() {
                return Err(profile_draining_error(profile));
            }
        }
        // wypfp/cwpir: the scoped-grant reference is resolved and a grant
        // reference passed as `confirm` is refused here, before any Attempt
        // exists, for every write tool routed through this preflight
        // (oracle_execute, execute_approved, deploy_ddl,
        // oracle_create_or_replace, custom inline-SQL write tools). Record
        // such a refusal (a malformed reference, a non-grant token as
        // `scoped_grant`, a grant as `confirm`) instead of letting it vanish.
        let grant_authorization =
            request.scoped_grant.is_some() || is_grant_reference(request.confirm.as_deref());
        let approval = preflight_execute_confirmation(
            state,
            context,
            &session,
            &mut request,
            self.sql_policy()?.as_ref(),
            route,
        )
        .map_err(|error| {
            let error = write_not_started(error);
            if !grant_authorization {
                return error;
            }
            let subject = audit_subject(context, &self.default_audit_subject);
            audit_unobserved_write_auth_refusal(
                self.auditor.as_deref(),
                &subject,
                name,
                Some(&request.sql),
                error,
            )
        })?;
        if request.scoped_grant.is_none() {
            impact::preflight_count_predicate(&request.sql)?;
        }
        Ok(Some(CheckedExecuteArgs { request, approval }))
    }
}

/// An RFC-3339-ish UTC timestamp for audit records (display/forensics only; the
/// monotonic seq is the chain's order key, so a coarse clock string suffices and
/// we avoid a date-formatting dependency).
fn audit_timestamp() -> String {
    format!("unix:{}", unix_now_seconds())
}

fn unix_now_seconds() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Map an `oraclemcp-audit` error to an agent-facing envelope. A failed audit
/// append is fail-closed: the served call errors and the statement does NOT run.
fn audit_error_to_envelope(e: oraclemcp_audit::AuditError) -> ErrorEnvelope {
    ErrorEnvelope::new(ErrorClass::Internal, format!("audit append failed: {e}"))
}

fn process_audit_subject() -> AuditSubject {
    AuditSubject::new("process", "stdio").with_authn_method("process")
}

fn audit_subject_from_principal_key(principal_key: &str) -> AuditSubject {
    if principal_key == "anonymous-http" {
        return AuditSubject::new("anonymous-http", "server-derived").with_authn_method("none");
    }
    let (kind, stable_id) = principal_key
        .split_once(':')
        .filter(|(kind, stable_id)| !kind.is_empty() && !stable_id.is_empty())
        .unwrap_or(("principal", principal_key));
    let authn_method = match kind {
        "oauth" => "oauth",
        "mtls" | "cert" => "mtls",
        "process" => "process",
        _ => "server",
    };
    AuditSubject::new(kind, stable_id).with_authn_method(authn_method)
}

/// The server-controlled subject recorded in the audit chain. Transports attach
/// a validated, redacted principal key; stdio/direct calls use the dispatcher
/// fallback. Tool arguments are deliberately ignored.
fn audit_subject(context: DispatchContext<'_>, fallback: &AuditSubject) -> AuditSubject {
    context
        .principal_key()
        .map(audit_subject_from_principal_key)
        .unwrap_or_else(|| fallback.clone())
}

fn grant_binding_for_context(
    state: &DispatcherState,
    context: DispatchContext<'_>,
) -> ExecGrantBinding {
    let session_id = context
        .http_session_id()
        .or(state.default_session_id.as_deref())
        .unwrap_or("process");
    let lane_id = context.lane_id().unwrap_or(session_id);
    let subject_id = context
        .principal_key()
        .or(state.default_session_id.as_deref())
        .unwrap_or("process");
    ExecGrantBinding::new(session_id, lane_id, subject_id, state.grant_generation)
}

/// The audit-sink bundle threaded through the execute-path tools: the optional
/// out-of-band [`Auditor`] and the server-controlled `subject` recorded
/// on every entry. Bundling these two always-paired values keeps the
/// execute/create-or-replace/deploy-DDL signatures under the argument-count
/// limit (so no `#[allow(clippy::too_many_arguments)]` is needed) without
/// changing any behavior — every consumer reads the same two fields.
#[derive(Clone, Copy)]
struct AuditCtx<'a> {
    auditor: Option<&'a Auditor>,
    subject: &'a AuditSubject,
}

#[derive(Clone, Copy)]
struct AuditEntryCtx<'a> {
    auditor: Option<&'a Auditor>,
    subject: &'a AuditSubject,
    db_evidence: Option<&'a DbEvidence>,
    impact: Option<&'a oraclemcp_audit::AuditImpactBinding>,
}

#[derive(Clone)]
struct DbToolCtx<'a> {
    profile_generation: Option<&'a ProfileGenerationLease>,
    registered_action: Option<oraclemcp_core::tools::ApprovalAction>,
    dml_impact: Option<&'a impact::PreparedDmlImpact>,
    profile_classifier: &'a served_classifier::ProfileClassifier,
    cx: &'a Cx,
    conn: &'a dyn OracleConnection,
    read_only_backstop: &'a ReadOnlyBackstop,
    /// Arc I: the pinned session's reversible workspace. Every write path
    /// consults it before committing and clears it at its transaction boundary.
    checkpoints: &'a CheckpointWorkspace,
    request_budget: RequestBudget,
    active_profile: Option<&'a str>,
    session: &'a SessionLevelState,
    execute_grants: &'a ExecGrantStore,
    scoped_grants: &'a ScopedGrantStore,
    grant_binding: &'a ExecGrantBinding,
    impact_generations: ImpactGenerations,
    write_intents: Option<&'a WriteIntentLog>,
    catalog_cache: &'a OracleCatalogResolverCache,
    /// Arc N: the active profile's tightening-only policy, applied to every
    /// guarded statement on this path.
    sql_policy: Option<&'a SqlPolicyConfig>,
    sql_policy_provider: Option<&'a SyncMutex<Option<SqlPolicyConfig>>>,
    /// The session's server-derived `CURRENT_SCHEMA`, used to qualify an
    /// unqualified policy target. Never a tool argument.
    current_schema: Option<&'a str>,
    audit: AuditCtx<'a>,
    quarantine: &'a SyncMutex<Option<ConnectionQuarantine>>,
    edition_creation_reservations: &'a Arc<SyncMutex<HashSet<String>>>,
}

/// In-process reservation held from the one-child dictionary preflight through
/// the terminal CREATE call. It never holds the underlying mutex across an
/// await, so it cannot block unrelated database I/O or cancellation cleanup.
struct EditionCreationReservation {
    key: String,
    reservations: Arc<SyncMutex<HashSet<String>>>,
}

impl Drop for EditionCreationReservation {
    fn drop(&mut self) {
        if let Ok(mut reservations) = self.reservations.lock() {
            reservations.remove(&self.key);
        }
    }
}

fn one_child_edition_error() -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::ForbiddenStatement,
        "edition proposal refused: this parent already has (or is currently creating) its one permitted child; Oracle editions are a linear chain, not a branch graph (ORA-38807)",
    )
    // The server checked the documented ORA-38807 condition before issuing the
    // DDL. Exposing its code lets clients correlate the proactive refusal with
    // Oracle's native constraint without leaking a raw backend message.
    .with_ora_code(38_807)
    .with_structured_reason(
        StructuredReason::new(ReasonCategory::OneChildEdition)
            .with_offending_construct("CREATE EDITION … AS CHILD OF …")
            .with_minimal_rewrite(
                "retire or merge the existing child before proposing the next linear edition",
            ),
    )
    .with_next_step(
        "Oracle allows at most one child per edition (ORA-38807); inspect the current edition timeline, then retire or merge its existing child before creating another",
    )
}

/// Refuse an edition-scoped source change that would falsely imply table or
/// data isolation. This is deliberately narrower than ordinary `oracle_execute`:
/// a normal, governed table migration remains a DDL/DML operation, but it must
/// never be represented as an edition stage.
fn not_editionable_error(object_type: &str) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::ForbiddenStatement,
        format!(
            "edition stage refused: {object_type} is not editionable; an edition isolates editionable program units and views, never tables or data"
        ),
    )
    .with_structured_reason(
        StructuredReason::new(ReasonCategory::NotEditionable)
            .with_offending_construct(format!("non-editionable object type {object_type}"))
            .with_minimal_rewrite(
                "stage an editionable view, synonym, or PL/SQL unit; plan table and data changes as a separate governed migration",
            ),
    )
    .with_next_step(
        "edition flips redirect new sessions to editionable definitions only; table definitions and data remain shared, so apply their governed DDL/DML independently rather than claiming they are staged",
    )
}

fn reserve_edition_child_slot(
    parent: &EditionIdentifier,
    pdb_identity_scope: &PdbIdentityScope,
    active_profile: Option<&str>,
    reservations: &Arc<SyncMutex<HashSet<String>>>,
) -> Result<EditionCreationReservation, ErrorEnvelope> {
    let key = match pdb_identity_scope {
        PdbIdentityScope::ServiceStateStore { identity } => {
            format!(
                "{}\0{}\0{}",
                identity.dbid,
                identity.con_uid,
                parent.as_str()
            )
        }
        PdbIdentityScope::LocalOnly { .. } => format!(
            "local-only\0{}\0{}",
            active_profile.unwrap_or("<unnamed-profile>"),
            parent.as_str()
        ),
    };
    let mut held_reservations = reservations.lock().map_err(|_| {
        ErrorEnvelope::new(
            ErrorClass::Internal,
            "edition lifecycle reservation lock is poisoned; refusing CREATE EDITION",
        )
    })?;
    if !held_reservations.insert(key.clone()) {
        return Err(one_child_edition_error());
    }
    Ok(EditionCreationReservation {
        key,
        reservations: Arc::clone(reservations),
    })
}

async fn reserve_checked_edition_child_slot(
    ctx: &DbToolCtx<'_>,
    parent: &EditionIdentifier,
) -> Result<EditionCreationReservation, ErrorEnvelope> {
    let pdb_identity_scope = read_pdb_identity_scope(ctx.cx, ctx.conn).await;
    let reservation = reserve_edition_child_slot(
        parent,
        &pdb_identity_scope,
        ctx.active_profile,
        ctx.edition_creation_reservations,
    )?;
    let rows = run_catalog_query(
        ctx.cx,
        ctx.conn,
        CatalogQueryId::EditionChildren,
        &[OracleBind::String(parent.as_str().to_owned())],
    )
    .await
    .map_err(DbError::into_envelope)?;
    if !rows.is_empty() {
        return Err(one_child_edition_error());
    }
    // The preflight is a database round trip of its own. Re-check the request
    // budget before consuming an approval or starting the irreversible DDL.
    ctx.request_budget
        .enforce(ctx.cx)
        .map_err(DbError::into_envelope)?;
    Ok(reservation)
}

/// End the real Oracle read-only transaction before the first governed write.
///
/// `ReadOnlyBackstop::disarm` alone cannot change Oracle transaction state. A
/// failed rollback means the session cannot prove whether it crossed the
/// boundary, so fail before executing the approved statement and quarantine it.
async fn clear_read_only_transaction_before_write(
    ctx: &DbToolCtx<'_>,
) -> Result<(), ErrorEnvelope> {
    match ctx
        .read_only_backstop
        .clear_before_write(ctx.cx, ctx.conn)
        .await
    {
        // A disarmed backstop crosses no transaction boundary — and a held
        // statement's whole point is to land inside the transaction the
        // workspace's savepoints live in, so this must not touch them.
        Ok(false) => {}
        // It rolled back, so Oracle erased every savepoint with the
        // transaction (Arc I). The belief must never outlive them.
        Ok(true) => ctx.checkpoints.clear(),
        Err(error) => {
            let message = format!(
                "could not end the armed read-only transaction before the governed write; the approved statement was not executed and the session was quarantined: {error}"
            );
            mark_connection_quarantined(
                ctx.quarantine,
                AuditOutcome::UnknownDiscarded,
                message.clone(),
            )?;
            return Err(
                quarantined_db_error(QuarantineOutcome::UnknownDiscarded, message).into_envelope(),
            );
        }
    }
    // The rollback finalizer deliberately has a fresh cleanup budget. Re-check
    // the original request after it completes so a slow transition cannot let
    // the approved effect start after the caller's total budget expired.
    ctx.request_budget
        .enforce(ctx.cx)
        .map_err(DbError::into_envelope)
}

/// Arc I: refuse an operation that would end the pinned transaction while the
/// reversible workspace is open.
///
/// Two different failures hide behind one rule:
///
/// - **Safety.** `COMMIT` is transaction-wide. A held statement never passed the
///   single-use grant (it is reversible, so it does not need one), and Oracle
///   commits DDL/Admin *implicitly*. Without this refusal, an agent could hold
///   arbitrary ungranted DML and then ride any confirmed statement's commit into
///   permanence — the guard's "never auto-commit DML" invariant, defeated by the
///   transaction's own semantics rather than by a classifier gap.
/// - **Honesty.** The diagnostic paths whose cleanup rolls the transaction back
///   (EXPLAIN PLAN / `PLAN_TABLE` cost estimation, the flashback session reset)
///   would silently destroy held work and erase every savepoint. Refusing beats
///   discarding an agent's uncommitted work without telling it.
///
/// Committing held work needs a gate that re-classifies the exact statements at
/// commit time (SEC-1); until that lands, the only way out of the workspace is
/// `oracle_undo_to`.
fn ensure_workspace_closed(
    workspace: &CheckpointWorkspace,
    operation: &str,
) -> Result<(), ErrorEnvelope> {
    if !workspace.is_open() {
        return Ok(());
    }
    let held = workspace.held_statements();
    Err(ErrorEnvelope::new(
        ErrorClass::PolicyDenied,
        format!(
            "{operation} would end the transaction, and the reversible workspace is open with {held} held statement(s) across {} live checkpoint(s); held work is uncommitted and must not be committed or silently discarded by another operation",
            workspace.view()["checkpoints"]
                .as_array()
                .map_or(0, Vec::len)
        ),
    )
    .with_suggested_tool("oracle_undo_to")
    .with_next_step(
        "call oracle_undo_to with a checkpoint to walk the held work back, or with no name to discard the whole workspace",
    )
    .with_next_step("then retry this call on the closed workspace"))
}

/// Build an audit draft for a served committing tool at a known danger level.
fn audit_draft(
    ctx: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    danger_level: &str,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
) -> AuditEntryDraft {
    AuditEntryDraft {
        subject: ctx.subject.clone(),
        db_evidence: ctx.db_evidence.cloned(),
        cancel: None,
        result_masking: None,
        tool: tool.to_owned(),
        sql: sql.to_owned(),
        danger_level: danger_level.to_owned(),
        decision: AuditDecision::Allowed,
        rows_affected,
        outcome,
    }
}

fn present(value: Option<String>) -> Option<String> {
    value.filter(|value| !value.trim().is_empty())
}

fn db_evidence_from_connection_info(info: OracleConnectionInfo) -> DbEvidence {
    DbEvidence {
        grant_use: None,
        grant_request: None,
        custom_tool: None,
        view_proofs: Vec::new(),
        availability: Some("captured".to_owned()),
        db_unique_name: present(info.db_unique_name),
        service_name: present(info.service_name),
        instance_name: present(info.instance_name),
        session_user: present(info.session_user),
        current_user: present(info.current_user),
        proxy_user: present(info.proxy_user),
        current_schema: present(info.current_schema),
        sid: present(info.sid),
        serial_number: present(info.serial_number),
        client_identifier: present(info.client_identifier),
        module: present(info.module),
        action: present(info.action),
        database_role: present(info.database_role),
        open_mode: present(info.open_mode),
    }
}

async fn collect_audit_db_evidence(
    cx: &Cx,
    auditor: Option<&Auditor>,
    conn: &dyn OracleConnection,
) -> Option<DbEvidence> {
    auditor?;
    match conn.describe(cx).await {
        Ok(info) => Some(db_evidence_from_connection_info(info)),
        Err(_) => Some(DbEvidence::unavailable("describe_failed")),
    }
}

/// Collect identity evidence for a read path without erasing an uncertain
/// session boundary. Ordinary metadata/privilege failures remain observational
/// and degrade to an unavailable marker; cancellation or connection ambiguity
/// must stop the active call so its ownership-aware wrapper can quarantine the
/// retained physical session.
async fn collect_read_audit_db_evidence(
    cx: &Cx,
    auditor: Option<&Auditor>,
    conn: &dyn OracleConnection,
) -> Result<Option<DbEvidence>, ErrorEnvelope> {
    let Some(_) = auditor else {
        return Ok(None);
    };
    match conn.describe(cx).await {
        Ok(info) => Ok(Some(db_evidence_from_connection_info(info))),
        Err(err) if err.is_uncertain_session_state() => Err(DbError::into_envelope(err)),
        Err(_) => Ok(Some(DbEvidence::unavailable("describe_failed"))),
    }
}

/// Mutation preflight may degrade an ordinary metadata/privilege failure, but
/// cancellation or a structurally uncertain session cannot be relabelled as
/// harmless "evidence unavailable" and followed by a write.
async fn collect_effect_audit_db_evidence(
    ctx: &DbToolCtx<'_>,
) -> Result<Option<DbEvidence>, ErrorEnvelope> {
    collect_effect_audit_db_evidence_for_conn(ctx.cx, ctx.audit.auditor, ctx.conn, ctx.quarantine)
        .await
}

async fn collect_effect_audit_db_evidence_for_conn(
    cx: &Cx,
    auditor: Option<&Auditor>,
    conn: &dyn OracleConnection,
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
) -> Result<Option<DbEvidence>, ErrorEnvelope> {
    let Some(_) = auditor else {
        return Ok(None);
    };
    match conn.describe(cx).await {
        Ok(info) => Ok(Some(db_evidence_from_connection_info(info))),
        Err(err) if err.is_uncertain_session_state() => {
            let message = format!(
                "database audit-evidence preflight failed at an uncertain boundary; no statement was executed: {err}"
            );
            mark_connection_quarantined(
                quarantine,
                AuditOutcome::UnknownDiscarded,
                message.clone(),
            )?;
            Err(quarantined_db_error(QuarantineOutcome::UnknownDiscarded, message).into_envelope())
        }
        Err(_) => Ok(Some(DbEvidence::unavailable("describe_failed"))),
    }
}

/// Capture pre-effect audit identity under the same absolute request deadline
/// and shared quota as the operation it governs. This is needed by early
/// session-state arms, which return before the dispatch-wide connection guards
/// are installed.
async fn collect_effect_audit_db_evidence_bounded(
    cx: &Cx,
    auditor: Option<&Auditor>,
    conn: &dyn OracleConnection,
    request_budget: &RequestBudget,
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
) -> Result<Option<DbEvidence>, ErrorEnvelope> {
    if auditor.is_none() {
        return Ok(None);
    }
    request_budget.enforce(cx).map_err(DbError::into_envelope)?;
    let limits = ConnectionLimitGuard::install(
        cx,
        conn,
        Some(quarantine),
        None,
        request_budget.deadline(),
        Some(request_budget.db_quota()),
    )
    .map_err(DbError::into_envelope)?;
    let result = collect_effect_audit_db_evidence_for_conn(cx, auditor, conn, quarantine).await;
    let budget_after = request_budget.enforce(cx).map_err(DbError::into_envelope);
    let restore_error = limits.restore().err();

    let evidence = match result {
        Ok(evidence) => evidence,
        Err(primary) => {
            if let Some(restore_error) = restore_error {
                let _ = mark_connection_quarantined(
                    quarantine,
                    AuditOutcome::UnknownDiscarded,
                    format!(
                        "audit-evidence preflight failed and request-limit restoration also failed: {restore_error}"
                    ),
                );
            }
            return Err(primary);
        }
    };
    if let Some(restore_error) = restore_error {
        return Err(limit_restore_failure(quarantine, false, restore_error));
    }
    budget_after?;
    Ok(evidence)
}

fn audit_danger_string(danger: DangerLevel) -> String {
    serde_json::to_value(danger)
        .ok()
        .and_then(|v| v.as_str().map(str::to_owned))
        .unwrap_or_else(|| "UNKNOWN".to_owned())
}

/// Durably append one execute-path audit entry when an auditor is configured.
/// Fail-closed: a failed append surfaces as an [`ErrorEnvelope`] so the call
/// errors rather than proceeding un-audited. No-op when `auditor` is `None`.
fn append_audit(
    ctx: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    danger_level: &str,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
) -> Result<(), ErrorEnvelope> {
    append_audit_with_observed_scn(ctx, tool, sql, danger_level, rows_affected, outcome, None)
}

/// Durably append one audit entry, optionally binding it to an observed read
/// snapshot. The normal execute paths deliberately pass `None`; only read
/// paths may supply an SCN.
fn append_audit_with_observed_scn(
    ctx: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    danger_level: &str,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    observed_scn: Option<u64>,
) -> Result<(), ErrorEnvelope> {
    append_audit_with_observed_scn_and_failure(
        ctx,
        tool,
        sql,
        danger_level,
        rows_affected,
        outcome,
        observed_scn,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn append_audit_with_observed_scn_and_failure(
    ctx: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    danger_level: &str,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    observed_scn: Option<u64>,
    failure: Option<&ErrorEnvelope>,
) -> Result<(), ErrorEnvelope> {
    if let Some(auditor) = ctx.auditor {
        let draft = audit_draft(ctx, tool, sql, danger_level, rows_affected, outcome);
        let result = if let Some(impact) = ctx.impact {
            if observed_scn.is_some() {
                return Err(ErrorEnvelope::new(
                    ErrorClass::Internal,
                    "write approval audit cannot carry a read snapshot",
                ));
            }
            auditor.append_with_impact(
                &draft,
                audit_timestamp(),
                true,
                impact.clone(),
                None,
                failure.map(audit_failure_cause).transpose()?,
            )
        } else if let Some(failure) = failure {
            let cause = audit_failure_cause(failure)?;
            auditor.append_correlated_with_observed_scn_and_verdict_certificate_and_failure(
                &draft,
                audit_timestamp(),
                true,
                None,
                observed_scn,
                None,
                cause,
            )
        } else {
            auditor.append_correlated_with_observed_scn(
                &draft,
                audit_timestamp(),
                true,
                None,
                observed_scn,
            )
        };
        result.map_err(audit_error_to_envelope)?;
    }
    Ok(())
}

fn audit_failure_cause(failure: &ErrorEnvelope) -> Result<AuditFailureCause, ErrorEnvelope> {
    let error_class = serde_json::to_value(failure.error_class)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .ok_or_else(|| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                "cannot encode the typed audit failure class",
            )
        })?;
    let reason_category = failure.structured_reason.as_ref().and_then(|reason| {
        serde_json::to_value(reason.category)
            .ok()
            .and_then(|value| value.as_str().map(str::to_owned))
    });
    AuditFailureCause::new(error_class, failure.ora_code, reason_category.as_deref()).map_err(
        |_| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                "cannot encode a redaction-safe audit failure cause",
            )
        },
    )
}

/// Fixed, server-owned marker recorded when the `DBMS_FLASHBACK`-backed
/// SCN-capture probe ([`AsOf::current_system_change_number`]) finds the
/// capability absent (F-S1; SEC-4: self-heal DOWN, never silently UP). Never a
/// real tool name or SQL statement — greppable in the audit trail so a
/// probed, explicitly-degraded read is never confused with an ordinary one.
const SCN_CAPABILITY_PROBE_TOOL: &str = "scn_capability_probe";

/// Durably record that the SCN-capture probe found `DBMS_FLASHBACK`
/// unavailable for this session, before the caller proceeds without an
/// observed SCN. Reuses the existing audit-append surface
/// ([`append_audit_with_observed_scn`]) with a fixed, server-owned marker
/// `tool`/`sql` — never real SQL, never agent-controlled text — so the
/// degradation is explicit and durable rather than folded invisibly into the
/// SQL the agent actually ran.
fn append_scn_capability_degraded_audit(
    ctx: AuditEntryCtx<'_>,
    failure: &ErrorEnvelope,
) -> Result<(), ErrorEnvelope> {
    append_audit_with_observed_scn_and_failure(
        ctx,
        SCN_CAPABILITY_PROBE_TOOL,
        "-- SCN-capture probe: DBMS_FLASHBACK.GET_SYSTEM_CHANGE_NUMBER capability \
         unavailable; the surrounding read proceeds without an observed SCN",
        "READ_ONLY",
        None,
        AuditOutcome::Failed,
        None,
        Some(failure),
    )
}

/// Fixed, server-owned marker recorded when a read was admitted although this
/// principal cannot read the FGA catalog (R36). Like the SCN-capability
/// marker, it is never a real tool name or caller SQL: the durable, signed
/// record says which served tool was admitted on `fga_evidence: unavailable`.
const FGA_EVIDENCE_UNAVAILABLE_TOOL: &str = "fga_evidence_unavailable";
const SECURITY_FEATURE_EVIDENCE_UNAVAILABLE_TOOL: &str = "security_feature_evidence_unavailable";
const HARD_PARSE_EVIDENCE_UNAVAILABLE_TOOL: &str = "hard_parse_evidence_unavailable";

/// R36 extension: write a readable, independent record when the served SQL
/// transcript cannot explain why hard-parse or PLAN_TABLE evidence was
/// incomplete. The record contains fixed observation codes only, never SQL.
fn append_hard_parse_evidence_unavailable_audit(
    ctx: AuditEntryCtx<'_>,
    served_tool: &str,
    hard_parse_unavailable: bool,
    plan_table_observation: Option<&'static str>,
) -> Result<(), ErrorEnvelope> {
    let mut observations = Vec::new();
    if hard_parse_unavailable {
        observations.push("hard_parse_evidence_no_privilege");
    }
    if let Some(observation) = plan_table_observation {
        observations.push(observation);
    }
    for observation in observations {
        let tool = format!(
            "{HARD_PARSE_EVIDENCE_UNAVAILABLE_TOOL}[served_tool={served_tool};observation={observation}]"
        );
        append_audit_with_observed_scn(
            ctx,
            &tool,
            &format!(
                "-- hard_parse_evidence: unavailable; {served_tool} admitted for execution with observation={observation} \
                 profile require_hard_parse_evidence = false"
            ),
            "READ_ONLY",
            None,
            AuditOutcome::Succeeded,
            None,
        )?;
    }
    Ok(())
}

/// R36: durably record that `served_tool` was admitted without FGA proof,
/// before its caller SQL executes. A no-op without a configured auditor.
fn append_fga_evidence_unavailable_audit(
    ctx: AuditEntryCtx<'_>,
    served_tool: &str,
) -> Result<(), ErrorEnvelope> {
    append_audit_with_observed_scn(
        ctx,
        FGA_EVIDENCE_UNAVAILABLE_TOOL,
        &format!(
            "-- fga_evidence: unavailable; {served_tool} admitted although this principal \
             cannot read ALL_AUDIT_POLICIES (profile require_fga_evidence = false)"
        ),
        "READ_ONLY",
        None,
        AuditOutcome::Succeeded,
        None,
    )
}

fn security_feature_evidence_details(observations: &[RelationSecurityObservation]) -> Vec<Value> {
    observations
        .iter()
        .filter_map(|observation| {
            let mut features = Vec::new();
            if observation.ols == RelationSecurityState::Unavailable {
                features.push("ols");
            }
            if observation.ras == RelationSecurityState::Unavailable {
                features.push("ras");
            }
            if observation.redaction == RelationSecurityState::Unavailable {
                features.push("redaction");
            }
            (!features.is_empty()).then(|| {
                json!({
                    "relation": format!("{}.{}", observation.key.owner, observation.key.name),
                    "object_id": observation.key.object_id,
                    "features": features,
                })
            })
        })
        .collect()
}

fn append_security_feature_evidence_unavailable_audit(
    ctx: AuditEntryCtx<'_>,
    served_tool: &str,
    observations: &[RelationSecurityObservation],
) -> Result<(), ErrorEnvelope> {
    let details = security_feature_evidence_details(observations);
    if details.is_empty() {
        return Ok(());
    }
    let details = serde_json::to_string(&details).map_err(|_| {
        ErrorEnvelope::new(
            ErrorClass::Internal,
            "cannot encode security feature evidence observations for audit",
        )
    })?;
    append_audit_with_observed_scn(
        ctx,
        SECURITY_FEATURE_EVIDENCE_UNAVAILABLE_TOOL,
        &format!(
            "-- security_feature_evidence: unavailable; served_tool={served_tool}; relations={details}"
        ),
        "READ_ONLY",
        None,
        AuditOutcome::Succeeded,
        None,
    )
}

/// R36: the agent-visible observation on a read admitted without FGA proof.
fn attach_fga_evidence(response: &mut Value, evidence: FgaEvidence) {
    if evidence == FgaEvidence::Unavailable
        && let Value::Object(map) = response
    {
        map.insert("fga_evidence".to_owned(), json!("unavailable"));
    }
}

fn attach_security_feature_evidence(
    response: &mut Value,
    observations: &[RelationSecurityObservation],
) {
    let details = security_feature_evidence_details(observations);
    if !details.is_empty()
        && let Value::Object(map) = response
    {
        map.insert("security_feature_evidence".to_owned(), json!("unavailable"));
        map.insert(
            "security_feature_evidence_details".to_owned(),
            json!(details),
        );
    }
}

fn attach_hard_parse_evidence(response: &mut Value, observations: &[&'static str]) {
    if !observations.is_empty()
        && let Value::Object(map) = response
    {
        map.insert("verification_observations".to_owned(), json!(observations));
    }
}

/// Capture the SCN of the current read snapshot for audit provenance without
/// ever silently swapping the mechanism used underneath a `Ok` result (F-S1;
/// SEC-4: self-heal DOWN, never silently UP).
///
/// [`AsOf::current_system_change_number`] types a missing `DBMS_FLASHBACK`
/// grant (ORA-00904) as [`DbError::FlashbackRefusal`] /
/// [`FlashbackRefusalKind::CapabilityUnavailable`] instead of quietly
/// re-issuing a different server-owned query and returning `Ok` as though
/// nothing changed. This is where that typed signal becomes policy: the read
/// is not blocked on it — a hard refusal here would break every audited
/// profile that has not separately granted `DBMS_FLASHBACK` execute, an
/// ordinary deployment gap rather than a security event — but the
/// degradation is explicit and durably audited (via
/// [`append_scn_capability_degraded_audit`]) before the caller proceeds with
/// `observed_scn = None`. Any OTHER error (privilege, connection,
/// cancellation, …) still propagates untouched, exactly as before.
async fn observed_scn_for_audit(
    cx: &Cx,
    conn: &dyn OracleConnection,
    catalog_cache: &OracleCatalogResolverCache,
    ctx: AuditEntryCtx<'_>,
) -> Result<Option<u64>, DbError> {
    if matches!(
        catalog_cache.scn_capability(),
        ScnCapability::NotGranted { .. }
    ) {
        return Ok(None);
    }
    match AsOf::probe_current_system_change_number(cx, conn).await? {
        ScnProbeOutcome::Granted(scn) => {
            catalog_cache.cache_scn_capability(ScnCapability::Granted);
            Ok(Some(scn))
        }
        ScnProbeOutcome::NotGranted(reason) => {
            let failure = DbError::FlashbackRefusal {
                kind: FlashbackRefusalKind::CapabilityUnavailable,
                message: reason.message.clone(),
                ora_code: reason.ora_code,
            }
            .into_envelope();
            let was_not_granted = matches!(
                catalog_cache.scn_capability(),
                ScnCapability::NotGranted { .. }
            );
            if !was_not_granted {
                append_scn_capability_degraded_audit(ctx, &failure)
                    .map_err(|error| DbError::Refused(Box::new(error)))?;
            }
            // Publish only after the degradation is durable. A failed append
            // must leave the next read responsible for probing and auditing.
            catalog_cache.cache_scn_capability(ScnCapability::NotGranted { reason });
            Ok(None)
        }
        ScnProbeOutcome::Desync => Err(DbError::ConnectionLost(
            "Oracle returned no current system change number".to_owned(),
        )),
    }
}

fn audit_masking_action(action: ResultMaskingDecisionAction) -> AuditResultMaskingAction {
    match action {
        ResultMaskingDecisionAction::Pass => AuditResultMaskingAction::Pass,
        ResultMaskingDecisionAction::Mask => AuditResultMaskingAction::Mask,
        ResultMaskingDecisionAction::Tokenize => AuditResultMaskingAction::Tokenize,
        ResultMaskingDecisionAction::Null => AuditResultMaskingAction::Null,
        _ => AuditResultMaskingAction::Mask,
    }
}

fn audit_masking_source(source: ResultMaskingDecisionSource) -> AuditResultMaskingSource {
    match source {
        ResultMaskingDecisionSource::Rule => AuditResultMaskingSource::Rule,
        ResultMaskingDecisionSource::MaskUnknownDefault => {
            AuditResultMaskingSource::MaskUnknownDefault
        }
        ResultMaskingDecisionSource::Pass => AuditResultMaskingSource::Pass,
        _ => AuditResultMaskingSource::MaskUnknownDefault,
    }
}

fn audit_result_masking_certificate(
    certificate: &ResultMaskingCertificate,
) -> AuditResultMaskingCertificate {
    AuditResultMaskingCertificate {
        schema_version: certificate.schema_version,
        profile: certificate.profile.clone(),
        policy_id: certificate.policy_id.clone(),
        decisions: certificate
            .decisions
            .iter()
            .map(|decision| AuditResultMaskingColumnDecision {
                column: decision.column.clone(),
                oracle_type: decision.oracle_type.clone(),
                action: audit_masking_action(decision.action),
                source: audit_masking_source(decision.source),
                rule_index: decision.rule_index,
                rule_tag: decision.rule_tag.clone(),
                salt_id: decision.salt_id.clone(),
            })
            .collect(),
    }
}

/// Durably record one phase of an `oracle_query` read, with its replay SCN
/// when one was captured.
///
/// The pending record is written before the data query is issued, so an audit
/// failure refuses the agent-visible read. The terminal record binds any result
/// masking certificate to the same replayable snapshot before rows leave the
/// process. `observed_scn` is `None` only for the F-S1 explicit-degraded-mode
/// case (the `DBMS_FLASHBACK` capability probe found it unavailable and
/// [`observed_scn_for_audit`] already recorded that fact); the read is still
/// durably audited, just without a captured snapshot.
#[allow(clippy::too_many_arguments)]
fn append_query_read_audit(
    ctx: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    observed_scn: Option<u64>,
    verdict_certificate: &oraclemcp_audit::AuditVerdictCertificate,
    outcome: AuditOutcome,
    response: Option<&mut QueryResponse>,
    failure: Option<&ErrorEnvelope>,
) -> Result<(), ErrorEnvelope> {
    let Some(auditor) = ctx.auditor else {
        return Ok(());
    };
    let result_masking = response.as_ref().and_then(|response| {
        response
            .mask_certificate
            .as_ref()
            .map(audit_result_masking_certificate)
    });
    let rows_affected = response.as_ref().map(|response| response.row_count as u64);
    let draft = AuditEntryDraft {
        subject: ctx.subject.clone(),
        db_evidence: ctx.db_evidence.cloned(),
        cancel: None,
        result_masking,
        tool: tool.to_owned(),
        sql: sql.to_owned(),
        danger_level: "READ_ONLY".to_owned(),
        decision: AuditDecision::Allowed,
        rows_affected,
        outcome,
    };
    let record = if let Some(failure) = failure {
        auditor.append_correlated_with_observed_scn_and_verdict_certificate_and_failure(
            &draft,
            audit_timestamp(),
            true,
            None,
            observed_scn,
            Some(verdict_certificate),
            audit_failure_cause(failure)?,
        )
    } else {
        auditor.append_correlated_with_observed_scn_and_verdict_certificate(
            &draft,
            audit_timestamp(),
            true,
            None,
            observed_scn,
            Some(verdict_certificate),
        )
    }
    .map_err(audit_error_to_envelope)?;
    if let Some(certificate) = response.and_then(|response| response.mask_certificate.as_mut()) {
        certificate.audit_entry_hash = Some(record.entry_hash);
    }
    Ok(())
}

/// Bind a masking certificate for read paths that materialize a result before
/// this dispatcher can establish a replay SCN (for example an export or a
/// two-sided diff). These paths retain their existing fail-closed certificate
/// contract; the ordinary `oracle_query` path uses [`append_query_read_audit`]
/// above, which records both phases with the exact SCN.
fn append_result_masking_audit(
    ctx: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    response: &mut QueryResponse,
) -> Result<(), ErrorEnvelope> {
    let Some(certificate) = response.mask_certificate.as_mut() else {
        return Ok(());
    };
    let Some(auditor) = ctx.auditor else {
        return Err(ErrorEnvelope::new(
            ErrorClass::RuntimeStateRequired,
            "result masking is active but no audit sink is configured; refusing to return a \
             masked result without hash-chain binding",
        )
        .with_next_step("configure audit logging, or disable result masking for this profile"));
    };
    let draft = AuditEntryDraft {
        subject: ctx.subject.clone(),
        db_evidence: ctx.db_evidence.cloned(),
        cancel: None,
        result_masking: Some(audit_result_masking_certificate(certificate)),
        tool: tool.to_owned(),
        sql: sql.to_owned(),
        danger_level: "READ_ONLY".to_owned(),
        decision: AuditDecision::Allowed,
        rows_affected: Some(response.row_count as u64),
        outcome: AuditOutcome::Succeeded,
    };
    let record = auditor
        .append(&draft, audit_timestamp(), true)
        .map_err(audit_error_to_envelope)?;
    certificate.audit_entry_hash = Some(record.entry_hash);
    Ok(())
}

async fn bind_result_masking_audit(
    cx: &Cx,
    conn: &dyn OracleConnection,
    auditor: Option<&Auditor>,
    subject: &AuditSubject,
    tool: &str,
    sql: &str,
    response: &mut QueryResponse,
) -> Result<(), ErrorEnvelope> {
    if response.mask_certificate.is_none() {
        return Ok(());
    }
    let Some(auditor) = auditor else {
        return append_result_masking_audit(
            AuditEntryCtx {
                auditor: None,
                subject,
                db_evidence: None,
                impact: None,
            },
            tool,
            sql,
            response,
        );
    };
    let db_evidence = collect_read_audit_db_evidence(cx, Some(auditor), conn).await?;
    append_result_masking_audit(
        AuditEntryCtx {
            auditor: Some(auditor),
            subject,
            db_evidence: db_evidence.as_ref(),
            impact: None,
        },
        tool,
        sql,
        response,
    )
}

fn system_generated_read_subject() -> AuditSubject {
    AuditSubject::new("system", "generated-read").with_authn_method("server")
}

fn generated_read_tool(tool: &str) -> bool {
    matches!(
        tool,
        "oracle_schema_inspect"
            | "oracle_search_objects"
            | "oracle_orient"
            | "oracle_list_schemas"
            | "oracle_describe"
            | "oracle_describe_index"
            | "oracle_describe_trigger"
            | "oracle_describe_view"
            | "oracle_get_ddl"
            | "oracle_get_source"
            | "oracle_sample_rows"
            | "oracle_top_queries"
            | "oracle_plan_timeline"
            | "oracle_db_health"
            | "oracle_read_clob"
            | "oracle_compile_errors"
            | "oracle_search_source"
            | "oracle_plscope_inspect"
    )
}

fn generated_read_uses_primary_session(tool: &str) -> bool {
    matches!(
        tool,
        "oracle_sample_rows"
            | "oracle_top_queries"
            | "oracle_plan_timeline"
            | "oracle_db_health"
            | "oracle_read_clob"
    )
}

/// Whether a tool can run on a stateless read-worker lane instead of the
/// control/session lane.
///
/// This is deliberately narrower than "read-only": caller SQL, LOB reads,
/// samples, health/top-query diagnostics, and anything needing the pinned
/// session stay on the control lane. The worker set is for generated metadata
/// reads that can safely use a separate per-subject/profile connection.
#[must_use]
pub fn stateless_read_worker_tool(name: &str) -> bool {
    let tool = canonical_tool_name(name);
    generated_read_tool(tool) && !generated_read_uses_primary_session(tool)
}

fn close_reason_cancel(reason: DispatchCloseReason) -> AuditCancel {
    let kind = match reason {
        DispatchCloseReason::SessionDelete | DispatchCloseReason::OperatorCancel => "User",
        DispatchCloseReason::Timeout | DispatchCloseReason::RequestFinalizationTimeout => "Timeout",
        DispatchCloseReason::ServerShutdown
        | DispatchCloseReason::RuntimeDrop
        | DispatchCloseReason::SessionRecycle => "Shutdown",
    };
    AuditCancel::new(kind, reason.as_str())
}

fn append_lifecycle_audit(
    auditor: Option<&Auditor>,
    subject: &AuditSubject,
    db_evidence: Option<&DbEvidence>,
    reason: DispatchCloseReason,
    outcome: AuditOutcome,
) -> Result<(), ErrorEnvelope> {
    if let Some(auditor) = auditor {
        let draft = AuditEntryDraft {
            subject: subject.clone(),
            db_evidence: db_evidence.cloned(),
            cancel: Some(close_reason_cancel(reason)),
            result_masking: None,
            tool: "lane_lifecycle".to_owned(),
            sql: "LANE_CLOSE".to_owned(),
            danger_level: "LIFECYCLE".to_owned(),
            decision: AuditDecision::Allowed,
            rows_affected: None,
            outcome,
        };
        auditor
            .append(&draft, audit_timestamp(), true)
            .map_err(audit_error_to_envelope)?;
    }
    Ok(())
}

fn write_intent_error_to_envelope(e: WriteIntentError) -> ErrorEnvelope {
    let error_class = match &e {
        WriteIntentError::AlreadyResolved { .. } | WriteIntentError::IdempotencyConflict { .. } => {
            ErrorClass::RuntimeStateRequired
        }
        _ => ErrorClass::Internal,
    };
    let next_step = match &e {
        WriteIntentError::AlreadyResolved { .. } => {
            "do not replay this confirmation grant; inspect the prior durable write-intent/audit outcome"
        }
        WriteIntentError::IdempotencyConflict { .. } => {
            "do not reuse a confirmation grant for different SQL; preview the intended statement again"
        }
        _ => "do not retry non-idempotent work until the durable intent log is healthy",
    };
    ErrorEnvelope::new(error_class, format!("write-intent operation failed: {e}"))
        .with_next_step(next_step)
}

fn append_write_intent(
    ctx: &DbToolCtx<'_>,
    tool: &str,
    sql: &str,
    required_level: OperatingLevel,
    idempotency_key_material: &str,
) -> Result<Option<String>, ErrorEnvelope> {
    let Some(log) = ctx.write_intents else {
        return Ok(None);
    };
    let subject = ctx.audit.subject.legacy_agent_identity();
    let intent = WriteIntent::new(WriteIntentDetails {
        idempotency_key_material,
        subject: &subject,
        active_profile: ctx.active_profile,
        tool,
        sql,
        required_level,
        binding: ctx.grant_binding,
    });
    log.append_pending(intent)
        .map(Some)
        .map_err(write_intent_error_to_envelope)
}

fn resolve_write_intent(
    ctx: &DbToolCtx<'_>,
    intent_id: Option<&str>,
    outcome: WriteIntentOutcome,
) -> Result<(), ErrorEnvelope> {
    let (Some(log), Some(intent_id)) = (ctx.write_intents, intent_id) else {
        return Ok(());
    };
    log.resolve(intent_id, outcome)
        .map_err(write_intent_error_to_envelope)
}

fn resolve_write_intent_after_db(
    ctx: &DbToolCtx<'_>,
    intent_id: Option<&str>,
    outcome: WriteIntentOutcome,
    db_outcome: AuditOutcome,
    boundary: &str,
) -> Result<(), ErrorEnvelope> {
    if let Err(err) = resolve_write_intent(ctx, intent_id, outcome) {
        let message = format!(
            "{boundary}; database outcome is {}, but durable write-intent resolution failed; do not retry the database operation: {}",
            audit_outcome_label(db_outcome),
            err.message
        );
        mark_connection_quarantined(ctx.quarantine, db_outcome, message.clone())?;
        return Err(
            ErrorEnvelope::new(ErrorClass::RuntimeStateRequired, message)
                .with_next_step("switch to a fresh profile connection or restart the server")
                .with_next_step("verify the recorded database outcome before issuing any retry"),
        );
    }
    Ok(())
}

fn audit_outcome_label(outcome: AuditOutcome) -> &'static str {
    match outcome {
        AuditOutcome::Pending => "pending",
        AuditOutcome::Succeeded => "succeeded",
        AuditOutcome::Failed => "failed",
        AuditOutcome::RolledBack => "rolled_back",
        AuditOutcome::HeldUncommitted => "held_uncommitted",
        AuditOutcome::DiscardedUncommitted => "discarded_uncommitted",
        AuditOutcome::CommitInDoubt => "commit_in_doubt",
        AuditOutcome::UnknownDiscarded => "unknown_discarded",
        _ => "unknown",
    }
}

fn append_terminal_audit(
    ctx: &DbToolCtx<'_>,
    audit_entry: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    danger_level: &str,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
) -> Result<(), ErrorEnvelope> {
    if let Err(err) = append_audit(audit_entry, tool, sql, danger_level, rows_affected, outcome) {
        let message = format!(
            "database outcome is {}, but mandatory terminal audit finalization failed; do not retry the database operation: {}",
            audit_outcome_label(outcome),
            err.message
        );
        mark_connection_quarantined(ctx.quarantine, outcome, message.clone())?;
        return Err(
            ErrorEnvelope::new(ErrorClass::RuntimeStateRequired, message)
                .with_next_step("switch to a fresh profile connection or restart the server")
                .with_next_step(
                    "verify the database outcome and repair the audit sink before retrying",
                ),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn append_terminal_audit_with_failure(
    ctx: &DbToolCtx<'_>,
    audit_entry: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    danger_level: &str,
    rows_affected: Option<u64>,
    outcome: AuditOutcome,
    failure: &ErrorEnvelope,
) -> Result<(), ErrorEnvelope> {
    if let Err(err) = append_audit_with_observed_scn_and_failure(
        audit_entry,
        tool,
        sql,
        danger_level,
        rows_affected,
        outcome,
        None,
        Some(failure),
    ) {
        let message = format!(
            "database outcome is {}, but mandatory terminal audit finalization failed; do not retry the database operation: {}",
            audit_outcome_label(outcome),
            err.message
        );
        mark_connection_quarantined(ctx.quarantine, outcome, message.clone())?;
        return Err(
            ErrorEnvelope::new(ErrorClass::RuntimeStateRequired, message)
                .with_next_step("switch to a fresh profile connection or restart the server")
                .with_next_step(
                    "verify the database outcome and repair the audit sink before retrying",
                ),
        );
    }
    Ok(())
}

fn mark_connection_quarantined(
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
    outcome: AuditOutcome,
    message: impl Into<String>,
) -> Result<(), ErrorEnvelope> {
    mark_connection_quarantined_with_recycle(quarantine, outcome, message, false)
}

/// The statement failed and its effect is unknown, but Oracle answered and the
/// rollback worked.
fn mark_statement_effect_unknown(
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
    message: String,
) -> Result<(), ErrorEnvelope> {
    let first = quarantine.lock().is_ok_and(|current| current.is_none());
    mark_connection_quarantined(quarantine, AuditOutcome::UnknownDiscarded, message)?;
    if let Ok(mut current) = quarantine.lock()
        && let Some(current) = current.as_mut()
    {
        current.only_statement_effect = first;
    }
    Ok(())
}

fn mark_connection_quarantined_recoverable(
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
    outcome: AuditOutcome,
    message: impl Into<String>,
) -> Result<(), ErrorEnvelope> {
    mark_connection_quarantined_with_recycle(quarantine, outcome, message, true)
}

fn mark_connection_quarantined_with_recycle(
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
    outcome: AuditOutcome,
    message: impl Into<String>,
    recycle_allowed: bool,
) -> Result<(), ErrorEnvelope> {
    let mut guard = quarantine.lock().map_err(|err| {
        ErrorEnvelope::new(
            ErrorClass::Internal,
            format!("connection-quarantine mutex lock failed: {err}"),
        )
    })?;
    let message = message.into();
    if let Some(existing) = guard.as_mut() {
        let preserve_existing = match existing.outcome {
            // These outcomes all forbid retry and carry stronger/more specific
            // terminal knowledge than a later cleanup, restore, or audit-sink
            // failure. Never downgrade them with a secondary `Failed` or
            // `RolledBack` classification.
            AuditOutcome::CommitInDoubt | AuditOutcome::Succeeded => true,
            AuditOutcome::UnknownDiscarded => {
                outcome != AuditOutcome::CommitInDoubt && outcome != AuditOutcome::RolledBack
            }
            _ => false,
        };
        if preserve_existing {
            existing.recycle_allowed &= recycle_allowed;
            existing.only_statement_effect = false;
            existing
                .message
                .push_str(&format!("; additional quarantine evidence: {message}"));
            return Ok(());
        }
    }
    *guard = Some(ConnectionQuarantine {
        outcome,
        message,
        recycle_allowed,
        only_statement_effect: false,
    });
    emit_lease_event(
        "lease.quarantined",
        if recycle_allowed {
            "recoverable_connection_loss"
        } else {
            "uncertain_connection_state"
        },
    );
    Ok(())
}

/// Bounded lifecycle telemetry. Audit remains the durable authoritative record;
/// these logs deliberately expose only a stable event and reason code.
fn emit_lease_event(event: &'static str, reason_code: &'static str) {
    tracing::info!(target: "oraclemcp::lease", lifecycle_event = event, reason_code, "lease lifecycle transition");
}

fn quarantined_db_error(outcome: QuarantineOutcome, message: impl Into<String>) -> DbError {
    DbError::Quarantined {
        outcome,
        message: message.into(),
    }
}

/// Classify why a statement invalidates dictionary resolution evidence.
///
/// Every DDL/Admin call advances the generation regardless of this label. The
/// narrower reasons also identify lower-level session-context mutations (for
/// example `CURRENT_SCHEMA`) that must invalidate without a DDL floor.
fn catalog_invalidation_for_sql(sql: &str) -> CatalogInvalidation {
    let sql = sql.trim_start().to_ascii_uppercase();
    if sql.starts_with("ALTER SESSION") && sql.contains("CURRENT_SCHEMA") {
        CatalogInvalidation::CurrentSchema
    } else if sql.starts_with("ALTER SESSION") && sql.contains("EDITION") {
        CatalogInvalidation::Edition
    } else if sql.contains("SYNONYM") {
        CatalogInvalidation::Synonym
    } else if sql.starts_with("SET ROLE") || sql.starts_with("GRANT ") || sql.starts_with("REVOKE ")
    {
        CatalogInvalidation::Roles
    } else if sql.contains("PACKAGE") || sql.contains(" TYPE ") {
        CatalogInvalidation::Package
    } else if sql.contains("PROCEDURE") || sql.contains("FUNCTION") {
        CatalogInvalidation::Overload
    } else {
        CatalogInvalidation::Ddl
    }
}

fn catalog_invalidation_for_object_type(object_type: &str) -> CatalogInvalidation {
    match object_type {
        "PACKAGE" | "PACKAGE BODY" | "TYPE" | "TYPE BODY" => CatalogInvalidation::Package,
        "PROCEDURE" | "FUNCTION" => CatalogInvalidation::Overload,
        _ => CatalogInvalidation::Ddl,
    }
}

fn quarantine_uncertain_optional_diagnostic(
    quarantine: &SyncMutex<Option<ConnectionQuarantine>>,
    label: &str,
    completed_outcome: AuditOutcome,
    err: &DbError,
) {
    if !err.is_uncertain_session_state() {
        return;
    }
    let message = format!(
        "database outcome is {}, but optional {label} failed at an uncertain session boundary: {err}",
        audit_outcome_label(completed_outcome)
    );
    if let Err(lock_err) = mark_connection_quarantined(quarantine, completed_outcome, message) {
        tracing::error!(error = %lock_err.message, "could not record quarantine after optional diagnostic failure");
    }
}

/// The reversible workspace is a *write* surface: it only exists to make DML
/// undoable, so it needs the same `READ_WRITE` floor the DML does. A `protected`
/// or `READ_ONLY`-ceilinged profile can never open one.
fn ensure_workspace_level(session: &SessionLevelState, tool: &str) -> Result<(), ErrorEnvelope> {
    if session.effective_level() >= OperatingLevel::ReadWrite {
        return Ok(());
    }
    let ceiling = session.effective_ceiling();
    let mut envelope = ErrorEnvelope::new(
        ErrorClass::OperatingLevelTooLow,
        format!(
            "{tool} needs READ_WRITE — the reversible workspace exists to make DML undoable — and this session is at {}",
            session.effective_level().as_str()
        ),
    );
    if ceiling < OperatingLevel::ReadWrite {
        envelope.message.push_str(&format!(
            "; the profile ceiling {} cannot be raised",
            ceiling.as_str()
        ));
        return Err(envelope);
    }
    Err(envelope
        .with_suggested_tool("oracle_set_session_level")
        .with_next_step("elevate with oracle_set_session_level to READ_WRITE, then retry"))
}

/// Run one server-generated transaction-control statement on the pinned session,
/// bracketed by the same durable pre/post audit records the governed write path
/// uses. `SAVEPOINT` / `ROLLBACK TO SAVEPOINT` are the statements the classifier
/// refuses from callers precisely because the server owns them; when the server
/// issues one, the audit chain must still show it.
async fn run_workspace_statement(
    ctx: &DbToolCtx<'_>,
    tool: &str,
    statement: &str,
) -> Result<(), ErrorEnvelope> {
    let danger = audit_danger_string(DangerLevel::Guarded);
    let db_evidence = collect_effect_audit_db_evidence(ctx).await?;
    let audit_entry = AuditEntryCtx {
        auditor: ctx.audit.auditor,
        subject: ctx.audit.subject,
        db_evidence: db_evidence.as_ref(),
        impact: None,
    };
    append_audit(
        audit_entry,
        tool,
        statement,
        &danger,
        None,
        AuditOutcome::Pending,
    )?;
    match execute_conn(ctx.cx, ctx.conn, statement, &[] as &[OracleBind]).await {
        Ok(_) => {
            append_terminal_audit(
                ctx,
                audit_entry,
                tool,
                statement,
                &danger,
                None,
                AuditOutcome::Succeeded,
            )?;
            Ok(())
        }
        Err(error) => {
            let failure = error.clone().into_envelope();
            // An uncertain boundary means we cannot prove whether Oracle moved
            // the savepoint stack, so the session is no longer trustworthy.
            let outcome = if error.is_uncertain_session_state() {
                mark_connection_quarantined(
                    ctx.quarantine,
                    AuditOutcome::UnknownDiscarded,
                    format!("{tool} failed at an uncertain database boundary: {error}"),
                )?;
                AuditOutcome::UnknownDiscarded
            } else {
                AuditOutcome::Failed
            };
            let terminal = if outcome == AuditOutcome::Failed {
                append_terminal_audit_with_failure(
                    ctx,
                    audit_entry,
                    tool,
                    statement,
                    &danger,
                    None,
                    outcome,
                    &failure,
                )
            } else {
                append_terminal_audit(ctx, audit_entry, tool, statement, &danger, None, outcome)
            };
            if outcome == AuditOutcome::Failed {
                terminal?;
                return Err(failure);
            }
            if let Err(audit_error) = terminal {
                tracing::error!(error = %audit_error.message, "terminal audit failed after an uncertain workspace statement");
            }
            Err(quarantined_db_error(
                QuarantineOutcome::UnknownDiscarded,
                format!("{tool} failed at an uncertain database boundary: {error}"),
            )
            .into_envelope())
        }
    }
}

/// `oracle_checkpoint` — establish a named `SAVEPOINT` on the pinned session,
/// opening (or extending) the reversible workspace.
async fn open_checkpoint(ctx: DbToolCtx<'_>, args: CheckpointArgs) -> Result<Value, ErrorEnvelope> {
    let name = workspace::validated_checkpoint_name(&args.name)?;
    ensure_workspace_level(ctx.session, "oracle_checkpoint")?;
    // Refuse duplicates and the stack cap before any database I/O.
    ctx.checkpoints.check_can_open(&name)?;
    // A savepoint is a write on the transaction. If an earlier read left this
    // session inside `SET TRANSACTION READ ONLY`, end that transaction first —
    // exactly as the governed write path does — or Oracle refuses the savepoint.
    clear_read_only_transaction_before_write(&ctx).await?;
    let statement = workspace::savepoint_statement(&name);
    run_workspace_statement(&ctx, "oracle_checkpoint", &statement).await?;
    // Oracle accepted it; only now is the checkpoint real.
    ctx.checkpoints.commit_open(&name);
    Ok(json!({
        "checkpoint": name,
        "statement": statement,
        "workspace": ctx.checkpoints.view(),
        "next_step": "run reversible DML with oracle_execute hold=true, then oracle_undo_to to walk it back",
    }))
}

/// `oracle_undo_to` — `ROLLBACK TO SAVEPOINT <name>`, or a full rollback that
/// discards the whole workspace when no name is given. Undo never commits.
async fn undo_to_checkpoint(ctx: DbToolCtx<'_>, args: UndoToArgs) -> Result<Value, ErrorEnvelope> {
    // Deliberately NO operating-level gate. Undo only ever *removes* effects, and
    // an elevation window can expire while work is held — refusing to let the
    // agent walk its own uncommitted work back would strand it above a workspace
    // it can no longer close. Lowering is always safe; that principle holds here.
    let Some(raw_name) = args.name else {
        // No target: discard the whole workspace with a full ROLLBACK. This is
        // the agent's way out — it undoes every held statement and releases
        // every checkpoint, which is what re-opens the committing paths.
        let discarded = ctx.checkpoints.held_statements();
        let released = ctx.checkpoints.view()["checkpoints"].clone();
        run_workspace_statement(&ctx, "oracle_undo_to", "ROLLBACK").await?;
        ctx.checkpoints.clear();
        return Ok(json!({
            "undone_to": Value::Null,
            "statement": "ROLLBACK",
            "discarded_statements": discarded,
            "released_checkpoints": released,
            "workspace": ctx.checkpoints.view(),
            "next_step": "the workspace is closed; committing operations are available again",
        }));
    };
    let name = workspace::validated_checkpoint_name(&raw_name)?;
    // Plan first: an unknown checkpoint is refused before any database I/O, and
    // the stack is only truncated once Oracle has accepted the rollback.
    let summary = ctx.checkpoints.plan_undo_to(&name)?;
    let statement = workspace::undo_statement(&name);
    run_workspace_statement(&ctx, "oracle_undo_to", &statement).await?;
    ctx.checkpoints.commit_undo_to(&name);
    Ok(json!({
        "undone_to": name,
        "statement": statement,
        "discarded_statements": summary.discarded_statements,
        "released_checkpoints": summary.released_checkpoints,
        "workspace": ctx.checkpoints.view(),
    }))
}

/// DI2: the witness page size for `oracle_preview_dml`, clamped to the same
/// ceiling every other read obeys.
///
/// A pure seam so the boundary values are testable without a database: the
/// interesting inputs are the ones that never occur in a well-behaved call —
/// `usize::MAX`, a value far above the ceiling, and 0, which the schema forbids
/// but which a non-conforming client can still put on the wire.
fn preview_witness_max_rows(requested: Option<usize>) -> usize {
    requested
        .unwrap_or(QueryCaps::default().max_rows)
        .clamp(1, MAX_QUERY_MAX_ROWS)
}

/// `oracle_preview_dml` — the dry run (Arc I / bead `.11.2`).
///
/// The sandbox is a savepoint the *server* owns: `SAVEPOINT OMCP_PREVIEW_DML` →
/// witness read → the DML → witness read → `ROLLBACK TO SAVEPOINT
/// OMCP_PREVIEW_DML`. Because the sandbox savepoint is the newest one, rolling
/// back to it restores the exact pre-preview state and leaves an agent's own
/// checkpoints — and any work held above them — untouched. When no workspace is
/// open the transaction is then ended outright, exactly as a `commit=false`
/// execute does, so a dry run never leaves an open transaction behind.
///
/// Three properties make this honest:
///
/// - **A dry run must not cause what it cannot undo.** A statement the classifier
///   proves has a non-transactional effect (sequence `NEXTVAL`) is *refused*, not
///   executed, and returned labeled `cannot_undo`. Autonomous transactions and
///   triggers can escape rollback without being provable from the text; the
///   response says so rather than implying a guarantee we cannot make.
/// - **The preview grants nothing.** It mints no confirmation and consumes none.
///   Committing the change afterwards goes through `oracle_execute`, which
///   re-classifies and re-gates the exact statement (SEC-1) — a previewed verdict
///   is never trusted at commit time.
/// - **The witness is a real read.** It is proven read-only by the same
///   classifier as `oracle_query`, so "before/after" is never a hole through
///   which unproven SQL runs.
async fn preview_dml(
    ctx: DbToolCtx<'_>,
    args: PreviewDmlArgs,
    witness_refusal: impl Fn(&str, &ErrorEnvelope),
) -> Result<Value, ErrorEnvelope> {
    let timeout_seconds = args.timeout_seconds;
    with_call_timeout(
        ctx.cx,
        ctx.conn,
        ctx.quarantine,
        ctx.request_budget.clone(),
        timeout_seconds,
        CompletionPolicy::EnforceDeadlineAfterBody,
        || preview_dml_inner(ctx, args, witness_refusal),
    )
    .await
}

fn sandbox_not_applicable(
    decision: &GuardDecision,
    reason: oraclemcp_guard::NotApplicableReason,
) -> Value {
    json!({
        "sandbox": oraclemcp_guard::FieldStatus::<u64>::NotApplicable { reason },
        "previewed": false, "reversible": false, "rolled_back": false, "committed": false,
        "required_level": decision.required_level, "danger": decision.danger,
        "reason": decision.reason, "cannot_undo": [],
    })
}

fn unproven_routine_not_previewed(decision: &GuardDecision, refusal: ErrorEnvelope) -> Value {
    let mut refused = sandbox_not_applicable(
        decision,
        oraclemcp_guard::NotApplicableReason::UntrustedTriggers,
    );
    refused["reason"] = json!(refusal.message);
    refused
}

async fn preview_dml_inner(
    ctx: DbToolCtx<'_>,
    args: PreviewDmlArgs,
    witness_refusal: impl Fn(&str, &ErrorEnvelope),
) -> Result<Value, ErrorEnvelope> {
    let cx = ctx.cx;
    let conn = ctx.conn;
    // This selects the sandbox protocol, not whether a read may execute: every
    // read is refused from this write-only tool before database I/O, while a
    // supplied witness goes through `resolve_read_only_relations` below. Preserve
    // the explicit text precheck so an ordinary SELECT is not misclassified as
    // sandboxable DML by the guard library's strict admission default.
    let decision = READ_PRECHECK_CLASSIFIER.classify(&args.sql);
    let gate = decision.gate(ctx.session);
    if !matches!(gate, LevelDecision::Allow) {
        if decision
            .required_level
            .is_some_and(|required| required == OperatingLevel::ReadWrite)
        {
            return Ok(sandbox_not_applicable(
                &decision,
                oraclemcp_guard::NotApplicableReason::LevelBelowRequired,
            ));
        }
        return Err(execute_gate_error(&decision, gate, ctx.session));
    }
    let required_level = decision.required_level.ok_or_else(|| {
        ErrorEnvelope::new(
            ErrorClass::ForbiddenStatement,
            format!(
                "statement is forbidden by the SQL classifier: {}",
                decision.reason
            ),
        )
    })?;
    if required_level <= OperatingLevel::ReadOnly {
        return Err(ErrorEnvelope::new(
            ErrorClass::ForbiddenStatement,
            "oracle_preview_dml accepts only reversible DML; use oracle_query for reads",
        )
        .with_suggested_tool("oracle_query"));
    }
    if required_level >= OperatingLevel::Ddl {
        return Err(invalid_args(
            "DDL/Admin statements cannot be dry-run: Oracle commits them implicitly, so the sandbox could not roll them back",
        )
        .with_suggested_tool("oracle_preview_sql")
        .with_next_step(
            "use oracle_preview_sql to see the classifier verdict for DDL without executing anything",
        ));
    }
    // A dry run must not cause an effect it cannot take back. Refuse — and label
    // it — instead of advancing the sequence and calling the result a preview.
    if decision.non_transactional_effect || decision.query_effect_requires_fetch {
        return Ok(json!({
            "sandbox": oraclemcp_guard::FieldStatus::<u64>::NotApplicable { reason: oraclemcp_guard::NotApplicableReason::UntrustedTriggers },
            "previewed": false,
            "reversible": false,
            "rolled_back": false,
            "committed": false,
            "cannot_undo": [decision.reason.clone()],
            "required_level": required_level,
            "danger": decision.danger,
            "objects_affected": decision.objects_affected,
            "reason": decision.reason,
            "next_step": "this statement was NOT executed: its effect escapes rollback, so no sandbox could undo it. Preview it with oracle_preview_sql and run it deliberately with oracle_execute once you accept the permanent effect",
        }));
    }
    if args.scoped_grant.is_some() {
        // cwpir: a dry run takes no scoped grant. Record the refused grant
        // use; only the statement and the typed class enter the chain.
        return Err(audit_unobserved_write_auth_refusal(
            ctx.audit.auditor,
            ctx.audit.subject,
            "oracle_preview_dml",
            Some(&args.sql),
            write_auth_error(WriteAuthRefusal::GrantMismatch),
        ));
    }
    let proof = ctx
        .profile_classifier
        .prepare(cx, conn, ctx.catalog_cache, &args.sql)
        .await;
    if let Err(error) = proof.require_readonly_routine_closures(&args.sql) {
        return Ok(unproven_routine_not_previewed(&decision, error));
    }
    let base = proof.precheck.classify(&args.sql);
    let policy = apply_sql_policy(
        ctx.sql_policy,
        ctx.current_schema,
        Some(ctx.grant_binding.subject_id.as_str()),
        &proof.precheck,
        &base,
        &args.sql,
    )?;
    let policy_scope = policy_scope::PolicyScope {
        policy: ctx.sql_policy,
        current_schema: ctx.current_schema,
        principal: Some(ctx.grant_binding.subject_id.as_str()),
    };
    let decision = policy.effective_decision.clone();
    if decision.danger == DangerLevel::Forbidden {
        return Err(execute_gate_error(
            &decision,
            decision.gate(ctx.session),
            ctx.session,
        ));
    }
    let required_level = decision
        .required_level
        .unwrap_or(OperatingLevel::Admin)
        .max(policy.required_level);
    if !matches!(
        ctx.session.evaluate(Some(required_level)),
        LevelDecision::Allow
    ) {
        return Ok(sandbox_not_applicable(
            &decision,
            oraclemcp_guard::NotApplicableReason::LevelBelowRequired,
        ));
    }
    policy_scope
        .ensure_dml_target_seen(cx, conn, ctx.catalog_cache, &args.sql)
        .await?;
    policy_scope.ensure_routine_reads_seen(&proof)?;
    match served_classifier::require_no_unproven_routine(cx, conn, ctx.quarantine, &args.sql).await
    {
        Err(error) if error.error_class == ErrorClass::ForbiddenStatement => {
            return Ok(unproven_routine_not_previewed(&decision, error));
        }
        checked => checked?,
    }
    let requested_sql = args.sql.clone();
    let mut args = args;
    if let Some(sql) = policy.effective_sql.as_ref() {
        args.sql.clone_from(sql);
    }
    if !ctx
        .dml_impact
        .and_then(|proof| proof.mutation.as_ref())
        .is_some_and(|closure| {
            impact::mutation_is_reversible(closure, ctx.session.effective_level())
        })
    {
        return Ok(sandbox_not_applicable(
            &decision,
            oraclemcp_guard::NotApplicableReason::UntrustedTriggers,
        ));
    }
    ensure_workspace_level(ctx.session, "oracle_preview_dml")?;

    // The witness is an ordinary proven read — same classifier, same gate.
    let witness = match args
        .witness
        .as_deref()
        .map(str::trim)
        .filter(|w| !w.is_empty())
    {
        Some(witness) => {
            let binds = args
                .witness_binds
                .iter()
                .map(json_to_bind)
                .collect::<Result<Vec<_>, _>>()?;
            Some(
                read_executor::AdmittedWitnessRead::admit(
                    cx,
                    conn,
                    ctx.catalog_cache,
                    read_executor::WitnessRequest {
                        sql: witness,
                        binds,
                        active_profile: ctx.active_profile,
                        policy_scope,
                        session: ctx.session,
                    },
                )
                .await
                .inspect_err(|error| witness_refusal(witness, error))?,
            )
        }
        None => None,
    };
    let binds = args
        .binds
        .iter()
        .map(json_to_bind)
        .collect::<Result<Vec<_>, _>>()?;
    let sandbox_envelope = action_envelope_material(ActionEnvelopeInput {
        sql: &requested_sql,
        binds: &binds,
        kind: ActionKind::PreviewDmlSandbox,
        commit: args.commit,
        hold: args.hold,
        capture_dbms_output: args.capture_dbms_output,
        max_lines: args.dbms_output_max_lines,
        max_chars: args.dbms_output_max_chars,
        timeout_seconds: args.timeout_seconds,
        scoped_grant: args.scoped_grant.as_deref(),
    });
    let bound_impact = BoundImpact::capture(
        ctx.fact_probe(),
        &requested_sql,
        &sandbox_envelope,
        &binds,
        Some(&policy),
        args.scoped_grant.as_deref(),
        None,
    )
    .await?;
    let bound_impact = bound_impact.with_routine_calls(&proof, &requested_sql);
    let bound_impact = Box::pin(bound_impact.prepare_action(
        ctx.fact_probe(),
        &requested_sql,
        action_kind_for_tool("oracle_preview_dml", required_level, 0)?,
        ctx.dml_impact,
        impact_grants::ApprovalMode {
            commit: args.commit,
            hold: args.hold,
            non_transactional: false,
        },
    ))
    .await?;
    let executed_sql = with_audit_marker(&args.sql, ctx.active_profile, "oracle_preview_dml");
    if proof.precheck.classify(&executed_sql) != decision {
        return Err(ErrorEnvelope::new(
            ErrorClass::Internal,
            "audit marker changed the classifier verdict; refusing to execute",
        ));
    }
    // DI2: the witness is an ordinary read and gets the ordinary read's ceiling.
    // Copying `args.max_rows` in raw let a caller ask for a usize-scale witness
    // page — unbounded Oracle work and an unbounded materialization, from a tool
    // whose entire purpose is to show a SAMPLE of what a statement touches.
    let requested_max_rows = args.max_rows;
    let witness_max_rows = preview_witness_max_rows(requested_max_rows);
    let caps = QueryCaps {
        max_rows: witness_max_rows,
        ..QueryCaps::default()
    };

    // The sandbox is a write on the transaction: end any armed read-only one
    // first, exactly as the governed write path does.
    clear_read_only_transaction_before_write(&ctx).await?;
    let danger_str = audit_danger_string(decision.danger);
    let db_evidence = collect_effect_audit_db_evidence(&ctx).await?;
    let audit_entry = AuditEntryCtx {
        auditor: ctx.audit.auditor,
        subject: ctx.audit.subject,
        db_evidence: db_evidence.as_ref(),
        impact: Some(
            &bound_impact.audit_binding(oraclemcp_audit::AuditRevalidationStage::BeforeExecute)?,
        ),
    };
    // fsync-before-execute: the dry run really does run, so it is logged before
    // it can touch the database, and its rollback is logged after.
    append_audit(
        audit_entry,
        "oracle_preview_dml",
        &executed_sql,
        &danger_str,
        None,
        AuditOutcome::Pending,
    )?;

    bound_impact
        .before_execute(
            &ctx,
            audit_entry,
            "oracle_preview_dml",
            &executed_sql,
            &danger_str,
            None,
        )
        .await?;
    let sandbox = workspace::savepoint_statement(workspace::PREVIEW_SANDBOX);
    if let Err(error) = execute_conn(cx, conn, &sandbox, &[] as &[OracleBind]).await {
        let failure = error.clone().into_envelope();
        append_terminal_audit_with_failure(
            &ctx,
            audit_entry,
            "oracle_preview_dml",
            &executed_sql,
            &danger_str,
            None,
            AuditOutcome::Failed,
            &failure,
        )?;
        return Err(failure);
    }

    // Everything from here rolls back to the sandbox savepoint, whatever happens.
    let sandboxed = async {
        let before = match &witness {
            Some(witness) => Some(witness.fetch(cx, conn, caps).await?),
            None => None,
        };
        let rows_affected = execute_conn(cx, conn, &executed_sql, &binds)
            .await
            .map_err(DbError::into_envelope)?;
        let after = match &witness {
            Some(witness) => Some(witness.fetch(cx, conn, caps).await?),
            None => None,
        };
        Ok::<_, ErrorEnvelope>((before, rows_affected, after))
    }
    .await;

    // Undo the sandbox. This is the whole contract, so a failure here is a
    // quarantine: we could not prove the dry run left nothing behind.
    let undo = workspace::undo_statement(workspace::PREVIEW_SANDBOX);
    let undone = run_cleanup_with_budget(
        cx,
        &RequestBudget::fresh_cleanup(cx.now()),
        conn.execute(cx, &undo, &[] as &[OracleBind]),
    )
    .await;
    if let Err(error) = undone {
        let message = format!(
            "oracle_preview_dml could not roll its sandbox back, so its effect cannot be proven absent: {error}"
        );
        mark_connection_quarantined(
            ctx.quarantine,
            AuditOutcome::UnknownDiscarded,
            message.clone(),
        )?;
        if let Err(audit_error) = append_terminal_audit(
            &ctx,
            audit_entry,
            "oracle_preview_dml",
            &executed_sql,
            &danger_str,
            None,
            AuditOutcome::UnknownDiscarded,
        ) {
            tracing::error!(error = %audit_error.message, "terminal audit failed after an unrolled-back preview sandbox");
        }
        return Err(
            quarantined_db_error(QuarantineOutcome::UnknownDiscarded, message).into_envelope(),
        );
    }
    // With no workspace open there is nothing to preserve, so end the transaction
    // outright rather than leaving one open — the same posture a rollback-preview
    // execute leaves the session in.
    if !ctx.checkpoints.is_open()
        && let Err(error) = rollback_conn_cleanup(cx, conn).await
    {
        let message = format!(
            "oracle_preview_dml rolled its sandbox back, but could not end the transaction: {error}"
        );
        mark_connection_quarantined(
            ctx.quarantine,
            AuditOutcome::UnknownDiscarded,
            message.clone(),
        )?;
        return Err(
            quarantined_db_error(QuarantineOutcome::UnknownDiscarded, message).into_envelope(),
        );
    }

    let (before, rows_affected, after) = match sandboxed {
        Ok(result) => result,
        Err(error) => {
            append_terminal_audit_with_failure(
                &ctx,
                audit_entry,
                "oracle_preview_dml",
                &executed_sql,
                &danger_str,
                None,
                AuditOutcome::Failed,
                &error,
            )?;
            return Err(error);
        }
    };
    // The documented meaning of RolledBack is exactly this: a savepoint preview.
    append_terminal_audit(
        &ctx,
        audit_entry,
        "oracle_preview_dml",
        &executed_sql,
        &danger_str,
        Some(rows_affected),
        AuditOutcome::RolledBack,
    )?;

    let mut response = json!({
        "sandbox": oraclemcp_guard::FieldStatus::Computed { value: rows_affected },
        "previewed": true,
        "reversible": true,
        "rolled_back": true,
        "committed": false,
        "rows_affected": rows_affected,
        "cannot_undo": Value::Array(Vec::new()),
        "required_level": required_level,
        "danger": decision.danger,
        "objects_affected": decision.objects_affected,
        "reason": decision.reason,
        "action_envelope_digest": sandbox_envelope,
        "next_step": "nothing was committed. To apply this exact change: oracle_preview_sql for its confirmation, then oracle_execute with commit=true — which re-classifies and re-gates the statement rather than trusting this preview",
        "caveat": "the sandbox requires a current complete mutation-effect proof; its affected row count is an observation of this rolled-back execution, not a guarantee for a later execution under concurrency",
    });
    // DI2: a clamp nobody can see is worse than no clamp. Someone approves a DML
    // on the strength of the witness rows in front of them, so a preview that
    // quietly shows fewer rows than the statement touches is how a change gets
    // approved on a partial view of its blast radius. Both facts — that the
    // requested page was cut down, and that the rows shown are not all of them —
    // are stated at the TOP level of the response, not buried inside `before`
    // and `after` where an approver has to go looking.
    let witness_truncated = before.as_ref().is_some_and(|page| page.truncated)
        || after.as_ref().is_some_and(|page| page.truncated);
    if witness.is_some() {
        response["witness_max_rows"] = json!(witness_max_rows);
        if let Some(requested) = requested_max_rows
            && requested > witness_max_rows
        {
            response["witness_max_rows_clamped"] = json!({
                "requested": requested,
                "applied": witness_max_rows,
                "ceiling": MAX_QUERY_MAX_ROWS,
            });
        }
        if witness_truncated {
            response["witness_truncated"] = json!(true);
            response["witness_caveat"] = json!(format!(
                "the witness rows shown are NOT the complete set: the read hit the {witness_max_rows}-row cap. \
                 rows_affected is the authoritative count of what this statement touched — do not approve \
                 this change on the assumption that the rows below are all of it"
            ));
        }
    }
    if let Some(before) = before {
        response["before"] = serde_json::to_value(&before).unwrap_or(Value::Null);
    }
    if let Some(after) = after {
        response["after"] = serde_json::to_value(&after).unwrap_or(Value::Null);
    }
    if witness.is_none() {
        response["next_actions"] = json!([{
            "intent": "see_the_rows_it_changes",
            "tool": "oracle_preview_dml",
            "args": { "sql": args.sql, "witness": "SELECT … FROM <table> WHERE <the rows this DML targets>" },
        }]);
    }
    bound_impact.attach(&mut response);
    Ok(response)
}

async fn execute_sql(
    ctx: DbToolCtx<'_>,
    audit_tool: &str,
    args: ExecuteArgs,
) -> Result<Value, ErrorEnvelope> {
    let timeout_seconds = args.timeout_seconds;
    let completion = if args.commit
        || args.hold
        || ctx
            .profile_classifier
            .fallback_decision(&args.sql)
            .non_transactional_effect
    {
        // A held statement's effect survives the call inside the open
        // transaction (Arc I). A late deadline must not discard the fact that it
        // ran — the workspace, and the agent's undo stack, now depend on it.
        CompletionPolicy::PreserveSuccessfulEffect
    } else {
        CompletionPolicy::EnforceDeadlineAfterBody
    };
    with_call_timeout(
        ctx.cx,
        ctx.conn,
        ctx.quarantine,
        ctx.request_budget.clone(),
        timeout_seconds,
        completion,
        || Box::pin(execute_sql_inner(ctx, audit_tool, args)),
    )
    .await
}

fn authorize_execute_level(
    args: &ExecuteArgs,
    decision: &GuardDecision,
    statement_level: OperatingLevel,
    policy_level_floor: OperatingLevel,
    session: &SessionLevelState,
    lookup: impl FnOnce(&str) -> Result<Arc<oraclemcp_guard::ScopedGrant>, WriteAuthRefusal>,
) -> Result<(), ErrorEnvelope> {
    if args
        .confirm
        .as_deref()
        .is_some_and(|s| s.starts_with("sgr1."))
    {
        return Err(write_auth_error(WriteAuthRefusal::GrantTokenKindMismatch));
    }
    // Supplying a reference irrevocably selects the scoped path. Resolve it
    // before considering session authority, including when already elevated.
    if args.scoped_grant.is_some() {
        if session.is_protected() || session.effective_ceiling() < OperatingLevel::ReadWrite {
            return Err(write_auth_error(WriteAuthRefusal::GrantAboveCeiling));
        }
        if session.effective_level() < policy_level_floor {
            return Err(write_auth_error(WriteAuthRefusal::GrantPolicyFloorUnmet));
        }
        if statement_level != OperatingLevel::ReadWrite {
            return Err(write_auth_error(WriteAuthRefusal::GrantLevelNotGrantable));
        }
    }
    let scoped_grant = args
        .scoped_grant
        .as_deref()
        .map(lookup)
        .transpose()
        .map_err(write_auth_error)?;
    authorize_level(
        statement_level,
        policy_level_floor,
        session,
        session.effective_ceiling(),
        scoped_grant.as_deref(),
    )
    .map_err(|refusal| match refusal {
        WriteAuthRefusal::SessionGate(gate) => {
            write_not_started(execute_gate_error(decision, gate, session))
        }
        other => write_auth_error(other),
    })?;
    Ok(())
}

fn validate_execute_intent(
    args: &ExecuteArgs,
    decision: &GuardDecision,
    statement_level: OperatingLevel,
    checkpoints: &CheckpointWorkspace,
) -> Result<(), ErrorEnvelope> {
    if statement_level <= OperatingLevel::ReadOnly {
        return Err(invalid_args(
            "oracle_execute is for non-read statements; use oracle_query for SELECT/WITH",
        )
        .with_suggested_tool("oracle_query")
        .with_statement_outcome(StatementOutcome::NotStarted));
    }
    if decision.query_effect_requires_fetch {
        return Err(invalid_args(
            "query-shaped sequence NEXTVAL is refused: oracle_execute does not fetch query rows and therefore cannot prove that the permanent sequence effect occurred",
        )
        .with_next_step(
            "use NEXTVAL inside a governed DML or PL/SQL statement, then preview and confirm that exact statement",
        )
        .with_statement_outcome(StatementOutcome::NotStarted));
    }
    // Arc I: hold = "leave this effect pending inside the reversible workspace".
    // It only means something with a checkpoint to undo to, it can never apply
    // to a statement Oracle commits implicitly, and it is the opposite of a
    // commit — each of those is a refusal, before any grant is consumed.
    if args.hold {
        if args.commit {
            return Err(invalid_args(
                "hold and commit are mutually exclusive: hold leaves the statement pending in the reversible workspace, commit makes it durable",
            )
            .with_statement_outcome(StatementOutcome::NotStarted));
        }
        if statement_level >= OperatingLevel::Ddl {
            return Err(invalid_args(
                "DDL/Admin statements cannot be held: Oracle commits them implicitly, so no checkpoint could undo them",
            )
            .with_next_step(
                "hold is for reversible DML; run DDL with commit=true on a closed workspace",
            )
            .with_statement_outcome(StatementOutcome::NotStarted));
        }
        if decision.non_transactional_effect {
            return Err(invalid_args(
                "this statement cannot be held: its effect escapes rollback (for example a sequence NEXTVAL), so no checkpoint could undo it",
            )
            .with_next_step(
                "the reversible workspace only holds fully undoable DML; run this statement with commit=true and its confirmation on a closed workspace",
            )
            .with_statement_outcome(StatementOutcome::NotStarted));
        }
        if !checkpoints.is_open() {
            return Err(invalid_args(
                "hold requires an open reversible workspace: without a checkpoint there is nothing to undo the held statement back to",
            )
            .with_suggested_tool("oracle_checkpoint")
            .with_next_step("call oracle_checkpoint to establish a checkpoint, then retry with hold=true")
            .with_statement_outcome(StatementOutcome::NotStarted));
        }
    }
    if statement_level >= OperatingLevel::Ddl && !args.commit {
        return Err(ErrorEnvelope::new(
            ErrorClass::ChallengeRequired,
            "DDL/Admin statements cannot be rollback-previewed by Oracle; commit=true and confirm are required",
        )
        .with_suggested_tool("oracle_preview_sql")
        .with_next_step("call oracle_preview_sql and pass execute_confirmation.confirm to oracle_execute with commit=true")
        .with_statement_outcome(StatementOutcome::NotStarted));
    }
    // A COMMIT is transaction-wide, and Oracle commits DDL/Admin implicitly:
    // either would durably persist every statement held in an open workspace,
    // none of which passed the single-use grant. Refuse before the grant is
    // consumed so a refusal never burns the agent's confirmation.
    if args.commit || statement_level >= OperatingLevel::Ddl {
        ensure_workspace_closed(
            checkpoints,
            if args.commit {
                "committing this statement"
            } else {
                "this DDL/Admin statement (Oracle commits it implicitly)"
            },
        )
        .map_err(write_not_started)?;
    }

    Ok(())
}

async fn execute_sql_inner(
    ctx: DbToolCtx<'_>,
    audit_tool: &str,
    args: ExecuteArgs,
) -> Result<Value, ErrorEnvelope> {
    if args.scoped_grant.is_some() {
        return Err(write_auth_error(WriteAuthRefusal::GrantMismatch));
    }
    let cx = ctx.cx;
    let conn = ctx.conn;
    let active_profile = ctx.active_profile;
    let session = ctx.session;
    let audit = ctx.audit;
    let proof = compile_parse_closure::prepare(
        ctx.profile_classifier,
        cx,
        conn,
        ctx.catalog_cache,
        ctx.session,
        &args.sql,
    )
    .await;
    let classifier = &proof.classifier;
    let base = classifier.classify(&args.sql);
    if base.danger != DangerLevel::Forbidden {
        proof
            .require_compile_parse_closure(&args.sql)
            .map_err(|error| {
                write_not_started(if args.confirm.is_some() {
                    compile_parse_closure::stale()
                } else {
                    error
                })
            })?;
        proof
            .require_readonly_routine_closures(&args.sql)
            .map_err(write_not_started)?;
    }
    // Arc N: base AND policy. A deny refuses HERE — before the level gate, before
    // a grant can be consumed, before the database is touched. A narrow raises the
    // level the gate must satisfy and, when it carries predicates, hands back a
    // candidate that has already re-entered the classifier (SEC-1): that candidate
    // is what runs, not the bytes the caller sent. A policy cannot widen anything:
    // there is no Allow outcome to return.
    let policy = apply_sql_policy(
        ctx.sql_policy,
        ctx.current_schema,
        Some(ctx.grant_binding.subject_id.as_str()),
        classifier,
        &base,
        &args.sql,
    )
    .map_err(write_not_started)?;
    let decision = policy.effective_decision.clone();
    // Two different levels, and conflating them is a bug:
    //   `statement_level` is what the statement IS — it decides what ORACLE does
    //     with it (DDL commits implicitly and cannot be rollback-previewed);
    //   `required_level` is what the session must HAVE — the classifier's level
    //     raised by any policy floor. It decides AUTHORIZATION: the gate and the
    //     single-use grant.
    // A policy floor of DDL on an UPDATE means "only a DDL-cleared caller may run
    // this UPDATE" — it does not make the UPDATE un-rollbackable.
    let Some(statement_level) = decision.required_level else {
        // Keep the classifier's structured reason, including the operator-only
        // default-edition refusal. No grant can turn a forbidden verdict into a
        // level requirement.
        return Err(write_not_started(execute_gate_error(
            &decision,
            decision.gate(session),
            session,
        )));
    };
    let required_level = statement_level.max(policy.required_level);
    let policy_level_floor =
        sql_policy_level_floor(ctx.sql_policy, &policy).map_err(write_not_started)?;
    authorize_execute_level(
        &args,
        &decision,
        statement_level,
        policy_level_floor,
        session,
        |material| resolve_scoped_grant(&ctx, material),
    )?;
    let composed_gate = session.evaluate(Some(required_level));
    if !matches!(composed_gate, LevelDecision::Allow) {
        return Err(write_not_started(execute_gate_error(
            &decision,
            composed_gate,
            session,
        )));
    }
    // Needs the catalog, so only a statement that passed the level gate gets here.
    let policy_scope = policy_scope::PolicyScope {
        policy: ctx.sql_policy,
        current_schema: ctx.current_schema,
        principal: Some(ctx.grant_binding.subject_id.as_str()),
    };
    policy_scope
        .ensure_dml_target_seen(cx, conn, ctx.catalog_cache, &args.sql)
        .await
        .map_err(write_not_started)?;
    policy_scope
        .ensure_routine_reads_seen(&proof)
        .map_err(write_not_started)?;
    validate_execute_intent(&args, &decision, statement_level, ctx.checkpoints)?;
    served_classifier::require_no_unproven_routine(cx, conn, ctx.quarantine, &args.sql).await?;

    // D2: CREATE EDITION has a database-enforced one-child constraint
    // (ORA-38807). This preflight follows classification, policy composition,
    // level gating, commit intent, and workspace safety, but precedes
    // confirmation consumption, audit, and the CREATE itself. A refused second
    // proposal therefore reaches neither the DDL executor nor the audit/write
    // intent path, and it does not burn a valid confirmation token.
    let policy_sql = policy.effective_sql.as_deref().unwrap_or(args.sql.as_str());
    let edition_create_parent = match parse_edition_lifecycle_sql(policy_sql) {
        EditionLifecycleParse::Parsed(EditionLifecycleSql::CreateChild { parent, .. }) => {
            Some(parent)
        }
        EditionLifecycleParse::Parsed(EditionLifecycleSql::Retire { .. })
        | EditionLifecycleParse::NotEdition
        | EditionLifecycleParse::Invalid => None,
    };
    let _edition_creation_reservation = match edition_create_parent.as_ref() {
        Some(parent) => Some(
            reserve_checked_edition_child_slot(&ctx, parent)
                .await
                .map_err(write_not_started)?,
        ),
        None => None,
    };
    // A rollback-preview normally needs no per-statement confirmation because
    // Oracle can undo its effects. A held statement persists in the reversible
    // workspace, and sequence NEXTVAL advances independently of rollback, so
    // both must consume a preview-bound single-use grant.
    let binds = args
        .binds
        .iter()
        .map(json_to_bind)
        .collect::<Result<Vec<_>, _>>()
        .map_err(write_not_started)?;
    let kind = ctx
        .registered_action
        .ok_or_else(|| {
            oraclemcp_guard::impact_binding::DecisiveRefusal {
                field: DecisiveField::Envelope,
                reason: oraclemcp_guard::impact_binding::DecisiveRefusalReason::Missing,
            }
            .into_envelope()
        })?
        .resolve(statement_level, 0);
    let mut preview_args = PreviewSqlArgs::from(&args);
    if args.rollback_from_commit_preview {
        if args.commit
            || args.hold
            || decision.non_transactional_effect
            || kind != ActionKind::ExecuteDml
        {
            return Err(write_not_started(repreview_required()));
        }
        // Revalidate the original approval. Actual execution still uses the
        // wrapper's rollback default for transaction completion.
        preview_args.commit = true;
    }
    let action_material = proof.bind_material(preview_args.execution_material(&binds, kind));
    let bound_impact = BoundImpact::capture(
        ctx.fact_probe(),
        &args.sql,
        &action_material,
        &binds,
        Some(&policy),
        args.scoped_grant.as_deref(),
        proof.compile_parse_digest(),
    )
    .await?;
    let bound_impact = bound_impact.with_routine_calls(&proof, &args.sql);
    let mut bound_impact = Box::pin(
        bound_impact.prepare_action(
            ctx.fact_probe(),
            &args.sql,
            ctx.registered_action
                .ok_or_else(|| {
                    oraclemcp_guard::impact_binding::DecisiveRefusal {
                        field: DecisiveField::Envelope,
                        reason: oraclemcp_guard::impact_binding::DecisiveRefusalReason::Missing,
                    }
                    .into_envelope()
                })?
                .resolve(statement_level, 0),
            ctx.dml_impact,
            impact_grants::ApprovalMode {
                commit: preview_args.commit,
                hold: args.hold,
                non_transactional: decision.non_transactional_effect,
            },
        ),
    )
    .await?;
    let approval = bound_impact.approval()?;
    let confirmation_required = args.commit || args.hold || decision.non_transactional_effect;
    let confirmation_idempotency_key = if confirmation_required || args.confirm.is_some() {
        let consumed = consume_execute_confirmation(
            &approval,
            required_level,
            active_profile,
            ctx.execute_grants,
            ctx.grant_binding,
            args.confirm.as_deref(),
            decision.non_transactional_effect && !args.commit,
        )
        .map_err(write_not_started)?;
        bound_impact.material = consumed.material;
        confirmation_required.then_some(consumed.confirmation)
    } else {
        None
    };

    // A3: prepend the per-statement audit marker. The gate/confirmation above ran
    // on the bare SQL (the text the agent previewed/confirmed); `with_audit_marker`
    // re-classifies the marked text and adopts it ONLY when its verdict is
    // identical to the bare verdict (else it returns the bare SQL), so the text we
    // are about to execute carries the SAME, already-gated classification. We
    // additionally assert that here — defense in depth — and fail closed on any
    // divergence so a marker can never change what runs. The marked text is what
    // we execute AND what the audit log records (A8 digest covers the real text).
    // When the policy added predicates, the rewritten candidate is what executes
    // and what the audit records. The grant above stayed bound to the statement
    // the AGENT previewed and submitted; the narrowing is a server-side
    // tightening applied after it, and the caller never saw the rewritten text.
    let executed_sql = with_audit_marker(policy_sql, active_profile, audit_tool);
    if classifier.classify(&executed_sql) != decision {
        return Err(ErrorEnvelope::new(
            ErrorClass::Internal,
            "audit marker changed the classifier verdict; refusing to execute",
        )
        .with_statement_outcome(StatementOutcome::NotStarted));
    }

    // The read-only backstop is transaction-scoped in Oracle. A prior read can
    // leave this pinned session inside `SET TRANSACTION READ ONLY` even after a
    // later request elevates the operating level. End that real transaction
    // only after every classifier/gate/confirmation check has passed, but
    // before audit evidence, DBMS_OUTPUT setup, or the approved statement can
    // touch the database.
    clear_read_only_transaction_before_write(&ctx).await?;

    // The audited danger tier (SAFE/GUARDED/DESTRUCTIVE) as a string; reads were
    // rejected above, so this is always a Guarded/Destructive write/DDL/Admin.
    let danger_str = audit_danger_string(decision.danger);
    let write_intent_id = match confirmation_idempotency_key.as_deref() {
        Some(key) => append_write_intent(&ctx, audit_tool, &executed_sql, required_level, key)?,
        None => None,
    };
    let db_evidence = match collect_effect_audit_db_evidence(&ctx).await {
        Ok(evidence) => evidence,
        Err(primary) => {
            resolve_write_intent_after_db(
                &ctx,
                write_intent_id.as_deref(),
                WriteIntentOutcome::AbortedBeforeExecute,
                AuditOutcome::UnknownDiscarded,
                "audit-evidence preflight failed before execute",
            )?;
            return Err(primary);
        }
    };
    let impact_audit =
        bound_impact.audit_binding(oraclemcp_audit::AuditRevalidationStage::BeforeConsume)?;
    let audit_entry = AuditEntryCtx {
        auditor: audit.auditor,
        subject: audit.subject,
        db_evidence: db_evidence.as_ref(),
        impact: Some(&impact_audit),
    };

    proof.revalidate(cx, conn).await?;
    // fsync-before-execute (§5.13): durably log the approved statement BEFORE it
    // runs so a crash between here and the execute leaves the log written and the
    // database untouched. A failed durable append fails the call closed.
    if let Err(err) = append_audit(
        audit_entry,
        audit_tool,
        &executed_sql,
        &danger_str,
        None,
        AuditOutcome::Pending,
    ) {
        resolve_write_intent(
            &ctx,
            write_intent_id.as_deref(),
            WriteIntentOutcome::AbortedBeforeExecute,
        )?;
        return Err(err);
    }

    let dbms_output_limits = if args.capture_dbms_output {
        let (max_lines, max_chars, buffer_bytes) = dbms_output_limits(&args);
        if let Err(error) = enable_dbms_output_conn(cx, conn, Some(buffer_bytes)).await {
            let failure = error.clone().into_envelope();
            let outcome = if error.is_uncertain_session_state() {
                mark_connection_quarantined(
                    ctx.quarantine,
                    AuditOutcome::UnknownDiscarded,
                    format!(
                        "DBMS_OUTPUT setup failed at an uncertain boundary before the approved statement executed: {error}"
                    ),
                )?;
                AuditOutcome::UnknownDiscarded
            } else {
                AuditOutcome::Failed
            };
            let terminal_audit = if outcome == AuditOutcome::Failed {
                append_terminal_audit_with_failure(
                    &ctx,
                    audit_entry,
                    audit_tool,
                    &executed_sql,
                    &danger_str,
                    None,
                    outcome,
                    &failure,
                )
            } else {
                append_terminal_audit(
                    &ctx,
                    audit_entry,
                    audit_tool,
                    &executed_sql,
                    &danger_str,
                    None,
                    outcome,
                )
            };
            if outcome == AuditOutcome::Failed {
                terminal_audit?;
            } else if let Err(audit_error) = terminal_audit {
                tracing::error!(error = %audit_error.message, "terminal audit failed after uncertain DBMS_OUTPUT setup");
            }
            resolve_write_intent_after_db(
                &ctx,
                write_intent_id.as_deref(),
                WriteIntentOutcome::AbortedBeforeExecute,
                outcome,
                "DBMS_OUTPUT setup failed before the approved statement executed",
            )?;
            if outcome == AuditOutcome::UnknownDiscarded {
                return Err(quarantined_db_error(
                    QuarantineOutcome::UnknownDiscarded,
                    format!(
                        "DBMS_OUTPUT setup failed at an uncertain boundary; the approved statement was not executed: {error}"
                    ),
                )
                .into_envelope());
            }
            return Err(failure);
        }
        Some((max_lines, max_chars))
    } else {
        None
    };
    // Oracle DDL/Admin implicitly commits and can survive rollback even when
    // the adapter observes an error after the wire response. Treat that class
    // like explicit non-transactional effects for outcome accounting.
    let effect_may_survive_rollback =
        decision.non_transactional_effect || statement_level >= OperatingLevel::Ddl;
    let invalidation = catalog_invalidation_for_sql(&args.sql);
    if statement_level >= OperatingLevel::Ddl || invalidation != CatalogInvalidation::Ddl {
        // Invalidate before the wire call. Oracle DDL can commit implicitly and
        // session-context changes take effect on the live connection; an
        // adapter error may leave either effect uncertain. Waiting for success
        // could therefore preserve stale proof after a real mutation.
        ctx.catalog_cache.invalidate(invalidation);
    }
    revalidate_compile_before_ddl(
        &ctx,
        &proof,
        audit_entry,
        audit_tool,
        &executed_sql,
        &danger_str,
        write_intent_id.as_deref(),
    )
    .await?;
    bound_impact
        .before_execute(
            &ctx,
            audit_entry,
            audit_tool,
            &executed_sql,
            &danger_str,
            write_intent_id.as_deref(),
        )
        .await?;
    let impact_final =
        bound_impact.audit_binding(oraclemcp_audit::AuditRevalidationStage::BeforeExecute)?;
    let audit_entry = AuditEntryCtx {
        impact: Some(&impact_final),
        ..audit_entry
    };
    let rows_affected = match execute_conn(cx, conn, &executed_sql, &binds).await {
        Ok(rows) => rows,
        Err(e) => {
            let failure = e.clone().into_envelope();
            // Arc I: a held statement runs inside the agent's open workspace, and
            // `hold` already refused everything whose effect can escape rollback,
            // so Oracle's statement-level atomicity has undone this failed
            // statement completely. The surrounding transaction — its savepoints
            // and the work held above them — is intact and still the agent's to
            // undo. A full ROLLBACK here would destroy exactly what the agent
            // asked us to keep. Only an uncertain DB boundary forces one, because
            // then we cannot prove what the session did.
            if args.hold && !e.is_uncertain_session_state() {
                append_terminal_audit_with_failure(
                    &ctx,
                    audit_entry,
                    audit_tool,
                    &executed_sql,
                    &danger_str,
                    None,
                    AuditOutcome::Failed,
                    &failure,
                )?;
                resolve_write_intent(
                    &ctx,
                    write_intent_id.as_deref(),
                    WriteIntentOutcome::AbortedBeforeExecute,
                )?;
                return Err(failure);
            }
            let rollback = rollback_conn_cleanup(cx, conn).await;
            if rollback.is_ok() {
                // The transaction ended, so Oracle erased every savepoint.
                ctx.checkpoints.clear();
            }
            let outcome = if rollback.is_ok() && !effect_may_survive_rollback {
                AuditOutcome::RolledBack
            } else {
                let message = if rollback.is_ok() {
                    format!(
                        "execute failed after a non-transactional effect may have occurred; rollback cannot establish its outcome: {e}"
                    )
                } else {
                    format!("execute failed and rollback cleanup failed: {e}")
                };
                if rollback.is_ok() && !e.is_uncertain_session_state() {
                    mark_statement_effect_unknown(ctx.quarantine, message)?;
                } else {
                    mark_connection_quarantined(
                        ctx.quarantine,
                        AuditOutcome::UnknownDiscarded,
                        message,
                    )?;
                }
                AuditOutcome::UnknownDiscarded
            };
            if e.is_uncertain_session_state() && rollback.is_ok() && !effect_may_survive_rollback {
                mark_connection_quarantined(
                    ctx.quarantine,
                    AuditOutcome::RolledBack,
                    format!(
                        "execute failed after an uncertain DB boundary; rollback succeeded: {e}"
                    ),
                )?;
            }
            // Durably log the terminal DB outcome. If the audit sink is also
            // broken, an uncertain/quarantined DB result remains primary.
            let terminal_audit = append_terminal_audit(
                &ctx,
                audit_entry,
                audit_tool,
                &executed_sql,
                &danger_str,
                None,
                outcome,
            );
            if outcome == AuditOutcome::RolledBack {
                terminal_audit?;
                resolve_write_intent_after_db(
                    &ctx,
                    write_intent_id.as_deref(),
                    WriteIntentOutcome::RolledBack,
                    AuditOutcome::RolledBack,
                    "execute failed and rollback completed",
                )?;
            } else if let Err(audit_err) = terminal_audit {
                tracing::error!(error = %audit_err.message, "terminal audit failed after an uncertain execute outcome");
            }
            if let Err(cleanup_err) = rollback {
                return Err(quarantined_db_error(
                    QuarantineOutcome::UnknownDiscarded,
                    format!("execute failed and rollback cleanup failed: {cleanup_err}"),
                )
                .into_envelope());
            }
            if outcome == AuditOutcome::UnknownDiscarded {
                let mut envelope = quarantined_db_error(
                    QuarantineOutcome::UnknownDiscarded,
                    format!(
                        "execute failed after a non-transactional or otherwise uncertain boundary; rollback could not prove the effect absent: {e}"
                    ),
                )
                .into_envelope();
                if statement_level >= OperatingLevel::Ddl {
                    // Oracle DDL may have committed before the wire loss; a
                    // rollback cannot turn that into a recoverable read-style
                    // desynchronization. Preserve that distinct uncertainty
                    // for callers and the no-retry policy.
                    envelope = envelope.with_statement_outcome(StatementOutcome::DdlOutcomeUnknown);
                }
                return Err(envelope);
            }
            let mut envelope = DbError::into_envelope(e.clone());
            if envelope.ora_code == Some(1013) || matches!(e, DbError::Cancelled(_)) {
                // This branch is reached only after bounded cleanup rollback
                // succeeded and no effect can survive rollback. Transaction
                // certainty is independent of conservative wire quarantine.
                envelope = envelope.with_statement_outcome(StatementOutcome::RolledBack);
            } else if e.is_uncertain_session_state() {
                // The request crossed an uncertain wire boundary. A cleanup
                // rollback may have succeeded, but it cannot establish the
                // statement's wire outcome for a caller; preserve the
                // no-replay protocol uncertainty rather than presenting a
                // rollback as a retryable terminal result.
                envelope =
                    envelope.with_statement_outcome(StatementOutcome::ProtocolUnsynchronized);
            }
            return Err(envelope);
        }
    };
    if args.hold {
        // Arc I: the whole point — no COMMIT, no ROLLBACK. The effect stays
        // pending in the transaction, above the newest checkpoint, until the
        // agent undoes it (or the session/elevation ends and Oracle discards it).
        ctx.checkpoints.note_held_statement();
    } else if args.commit {
        if let Err(e) = commit_conn(cx, conn).await {
            mark_connection_quarantined(
                ctx.quarantine,
                AuditOutcome::CommitInDoubt,
                format!("commit failed after {rows_affected} affected row(s): {e}"),
            )?;
            if let Err(audit_err) = append_terminal_audit(
                &ctx,
                audit_entry,
                audit_tool,
                &executed_sql,
                &danger_str,
                Some(rows_affected),
                AuditOutcome::CommitInDoubt,
            ) {
                tracing::error!(error = %audit_err.message, "terminal audit failed after commit-in-doubt");
            }
            return Err(quarantined_db_error(
                QuarantineOutcome::CommitInDoubt,
                format!("commit failed after {rows_affected} affected row(s): {e}"),
            )
            .into_envelope());
        }
    } else {
        if let Err(e) = rollback_conn_cleanup(cx, conn).await {
            mark_connection_quarantined(
                ctx.quarantine,
                AuditOutcome::UnknownDiscarded,
                format!(
                    "rollback preview cleanup failed after {rows_affected} affected row(s): {e}"
                ),
            )?;
            if let Err(audit_err) = append_terminal_audit(
                &ctx,
                audit_entry,
                audit_tool,
                &executed_sql,
                &danger_str,
                Some(rows_affected),
                AuditOutcome::UnknownDiscarded,
            ) {
                tracing::error!(error = %audit_err.message, "terminal audit failed after rollback cleanup failure");
            }
            return Err(quarantined_db_error(
                QuarantineOutcome::UnknownDiscarded,
                format!(
                    "rollback preview cleanup failed after {rows_affected} affected row(s): {e}"
                ),
            )
            .into_envelope());
        }
    }
    if args.commit || !args.hold {
        // Either branch above ended the transaction, so Oracle erased every
        // savepoint. (The committing branch is only reachable on a closed
        // workspace; the rollback branch closes whatever was open.)
        ctx.checkpoints.clear();
    }

    // A confirmed non-transactional statement is a successful persistent
    // effect even when the surrounding transaction was rolled back. Recording
    // it as `RolledBack` would falsely imply that replay is safe. A held
    // statement is neither: it ran, nothing is durable, and nothing has been
    // undone yet — only the workspace's undo (or the session ending) will
    // decide, and until then no commit can reach it.
    let outcome = if args.commit || decision.non_transactional_effect {
        AuditOutcome::Succeeded
    } else if args.hold {
        AuditOutcome::HeldUncommitted
    } else {
        AuditOutcome::RolledBack
    };
    append_terminal_audit(
        &ctx,
        audit_entry,
        audit_tool,
        &executed_sql,
        &danger_str,
        Some(rows_affected),
        outcome,
    )?;
    if confirmation_required {
        resolve_write_intent_after_db(
            &ctx,
            write_intent_id.as_deref(),
            WriteIntentOutcome::Succeeded,
            outcome,
            if args.commit {
                "commit completed"
            } else {
                "confirmed non-transactional effect completed"
            },
        )?;
    }
    // DBMS_OUTPUT is optional diagnostics. Once commit/rollback, durable audit,
    // and write-intent resolution have completed, a late timeout while draining
    // lines must not replace the terminal mutation outcome with a retryable
    // error. Surface the diagnostic loss in-band instead.
    let (dbms_output, dbms_output_unavailable) = match dbms_output_limits {
        Some((max_lines, max_chars)) => {
            match read_dbms_output_conn(cx, conn, max_lines, max_chars).await {
                Ok(out) => (Some(dbms_output_json(&out, max_lines, max_chars)), None),
                Err(err) => {
                    quarantine_uncertain_optional_diagnostic(
                        ctx.quarantine,
                        "DBMS_OUTPUT drain",
                        outcome,
                        &err,
                    );
                    (
                        None,
                        Some(format!(
                            "DBMS_OUTPUT unavailable after the terminal database outcome: {err}"
                        )),
                    )
                }
            }
        }
        None => (None, None),
    };

    let mut response = json!({
        "executed": true,
        "committed": args.commit,
        "rolled_back": !args.commit && !args.hold,
        "rows_affected": rows_affected,
        "required_level": required_level,
        "danger": decision.danger,
        "non_transactional_effect": decision.non_transactional_effect,
        "objects_affected": decision.objects_affected,
        "reason": decision.reason,
    });
    if impact::is_dml_statement(&args.sql) {
        response["observed_rows"] = json!(rows_affected);
    }
    // Arc I honesty (bead .11.3): `rolled_back: true` reports the TRANSACTION,
    // and on its own it reads as "nothing happened". For a statement whose effect
    // escapes rollback — a sequence NEXTVAL the classifier can prove, and by
    // nature an autonomous transaction or trigger it cannot — that reading is
    // false: the transaction went back, the effect did not. Say so in the same
    // words the dry run uses, so an agent never has to infer permanence from a
    // flag named after the transaction.
    if decision.non_transactional_effect && !args.commit {
        response["cannot_undo"] = json!([decision.reason]);
        response["fully_reverted"] = json!(false);
        response["next_step"] = json!(
            "the transaction was rolled back, but this statement's effect persists anyway — treat it as applied, not undone"
        );
    }
    if let Some(tightening) = policy.attachment.clone() {
        // The proof of what the policy took away, in the shape the operator
        // console already parses.
        response["policy"] = tightening;
    }
    if args.hold {
        response["held"] = json!(true);
        response["workspace"] = ctx.checkpoints.view();
        response["next_step"] = json!(
            "the effect is pending and undoable; call oracle_undo_to to walk it back. It cannot be committed while the workspace is open"
        );
    }
    if let Some(dbms_output) = dbms_output {
        response["dbms_output"] = dbms_output;
    }
    if let Some(reason) = dbms_output_unavailable {
        response["dbms_output_unavailable"] = json!(reason);
    }
    proof.attach_compile_parse_observations(&mut response);
    Ok(response)
}

fn normalize_compile_type_for_wire(object_type: &str) -> String {
    object_type.trim().replace('_', " ").to_ascii_uppercase()
}

fn gate_decision_json(gate: &LevelDecision) -> (&'static str, Value, Value) {
    match gate {
        LevelDecision::Allow => ("allow", Value::Null, Value::Null),
        LevelDecision::RequireStepUp { target } => ("require_step_up", Value::Null, json!(target)),
        LevelDecision::Blocked { reason } => {
            let reason = match reason {
                oraclemcp_guard::BlockReason::Forbidden => json!({ "type": "forbidden" }),
                oraclemcp_guard::BlockReason::ExceedsCeiling { required, ceiling } => {
                    json!({
                        "type": "exceeds_ceiling",
                        "required": required,
                        "ceiling": ceiling,
                    })
                }
                _ => json!({ "type": "unknown" }),
            };
            ("blocked", reason, Value::Null)
        }
        _ => ("unknown", Value::Null, Value::Null),
    }
}

fn compile_gate_error(gate: LevelDecision, session: &SessionLevelState) -> ErrorEnvelope {
    gate_error(
        gate,
        session,
        &GateErrorLabels {
            subject: "compile",
            step_up_tool: "oracle_compile_object",
            step_up_inspect_step: "call oracle_compile_object without execute=true to inspect the required level and confirmation grant",
            step_up_elevation_step: "call oracle_set_session_level with level=\"DDL\" to preview a temporary elevation, or keep the profile read-only",
            ceiling_step: "choose a profile whose max_level permits DDL",
            policy_denied_message: "compile is blocked by policy",
            internal_message: "compile gate produced an unexpected decision",
        },
        None,
    )
}

fn classify_compile_statements(statements: &[String]) -> Result<DangerLevel, ErrorEnvelope> {
    let mut danger = DangerLevel::Safe;
    for statement in statements {
        let decision = DEFAULT_CLASSIFIER.classify(statement);
        let Some(required_level) = decision.required_level else {
            return Err(ErrorEnvelope::new(
                ErrorClass::ForbiddenStatement,
                format!(
                    "generated compile statement is forbidden by the SQL classifier: {}",
                    decision.reason
                ),
            ));
        };
        if required_level > OperatingLevel::Ddl {
            return Err(ErrorEnvelope::new(
                ErrorClass::ForbiddenStatement,
                format!(
                    "generated compile statement unexpectedly requires {}; refusing",
                    required_level.as_str()
                ),
            ));
        }
        danger = danger.max(decision.danger);
    }
    Ok(danger)
}

fn compile_next_actions(
    gate: &LevelDecision,
    owner: &str,
    name: &str,
    object_type: &str,
    plscope: bool,
    warnings: bool,
    confirm: Option<&str>,
) -> Value {
    let mut actions = Vec::new();
    match gate {
        LevelDecision::Allow => {
            if let Some(confirm) = confirm {
                actions.push(json!({
                    "intent": "compile",
                    "tool": "oracle_compile_object",
                    "args": {
                        "owner": owner,
                        "name": name,
                        "object_type": object_type,
                        "plscope": plscope,
                        "warnings": warnings,
                        "execute": true,
                        "confirm": confirm,
                    },
                }));
            }
        }
        LevelDecision::RequireStepUp { target } => push_step_up_actions(&mut actions, target),
        LevelDecision::Blocked {
            reason: oraclemcp_guard::BlockReason::ExceedsCeiling { required, ceiling },
        } => push_exceeds_ceiling_action(&mut actions, required, ceiling),
        LevelDecision::Blocked { .. } => {}
        _ => {}
    }
    Value::Array(actions)
}

fn compile_diagnostic_counts(errors: &[oraclemcp_db::OracleRow]) -> (usize, usize) {
    let error_count = errors
        .iter()
        .filter(|row| {
            row.text("ATTRIBUTE")
                .is_some_and(|attr| attr.eq_ignore_ascii_case("ERROR"))
        })
        .count();
    let warning_count = errors.len().saturating_sub(error_count);
    (error_count, warning_count)
}

async fn revalidate_compile_before_ddl(
    ctx: &DbToolCtx<'_>,
    proof: &compile_parse_closure::PreparedSqlProof,
    audit_entry: AuditEntryCtx<'_>,
    tool: &str,
    sql: &str,
    danger: &str,
    intent: Option<&str>,
) -> Result<(), ErrorEnvelope> {
    if let Err(failure) = proof
        .revalidate_compile_parse_closure(ctx.cx, ctx.conn)
        .await
    {
        append_terminal_audit_with_failure(
            ctx,
            audit_entry,
            tool,
            sql,
            danger,
            None,
            AuditOutcome::Failed,
            &failure,
        )?;
        resolve_write_intent_after_db(
            ctx,
            intent,
            WriteIntentOutcome::AbortedBeforeExecute,
            AuditOutcome::Failed,
            "compile callback proof changed before candidate DDL",
        )?;
        return Err(write_not_started(failure));
    }
    Ok(())
}

async fn compile_object(
    ctx: DbToolCtx<'_>,
    tool_name: &str,
    args: CompileObjectArgs,
) -> Result<Value, ErrorEnvelope> {
    let timeout_seconds = args.timeout_seconds;
    let completion = if args.execute {
        CompletionPolicy::PreserveSuccessfulEffect
    } else {
        CompletionPolicy::EnforceDeadlineAfterBody
    };
    with_call_timeout(
        ctx.cx,
        ctx.conn,
        ctx.quarantine,
        ctx.request_budget.clone(),
        timeout_seconds,
        completion,
        || Box::pin(compile_object_inner(ctx, tool_name, args)),
    )
    .await
}

async fn compile_object_inner(
    ctx: DbToolCtx<'_>,
    tool_name: &str,
    args: CompileObjectArgs,
) -> Result<Value, ErrorEnvelope> {
    let cx = ctx.cx;
    let conn = ctx.conn;
    let active_profile = ctx.active_profile;
    let session = ctx.session;
    let audit = ctx.audit;
    let object_name = required_non_empty_arg(tool_name, "name", args.name)?;
    let (owner, object_name) =
        owner_and_name_arg(cx, conn, args.owner, object_name, "name").await?;
    let object_type = normalize_compile_type_for_wire(&args.object_type);
    if object_type == "TABLE" {
        return Err(not_editionable_error(&object_type));
    }
    let warnings = args.warnings || tool_name == "compile_with_warnings";
    let statements =
        compile_object_statements(&object_type, &owner, &object_name, args.plscope, warnings)
            .map_err(DbError::into_envelope)?;
    let compile_danger = classify_compile_statements(&statements)?;
    let gate = session.evaluate(Some(OperatingLevel::Ddl));
    let (gate_decision, blocked_reason, step_up_target) = gate_decision_json(&gate);
    if args.execute && !matches!(gate, LevelDecision::Allow) {
        return Err(write_not_started(compile_gate_error(gate, session)));
    }
    let audited_sql = statements.join(";\n");
    let proof = compile_parse_closure::prepare(
        ctx.profile_classifier,
        cx,
        conn,
        ctx.catalog_cache,
        ctx.session,
        &audited_sql,
    )
    .await;
    proof
        .require_compile_parse_closure(&audited_sql)
        .map_err(|error| {
            if args.execute && args.confirm.is_some() {
                compile_parse_closure::stale()
            } else {
                error
            }
        })?;
    let action_material = proof.bind_material(ddl_action_material(
        &audited_sql,
        action_kind_for_tool(tool_name, OperatingLevel::Ddl, 0)?,
        args.timeout_seconds,
    ));
    let compile_target = oraclemcp_db::DependentObject {
        owner: owner.clone(),
        name: object_name.clone(),
        object_type: object_type.clone(),
    };
    let bound_impact = if matches!(gate, LevelDecision::Allow) {
        BoundImpact::capture(
            FactProbeContext {
                is_preview: !args.execute,
                named_target: Some(&compile_target),
                ..ctx.fact_probe()
            },
            &audited_sql,
            &action_material,
            &[],
            None,
            None,
            proof.compile_parse_digest(),
        )
        .await?
    } else {
        BoundImpact::unobserved(&audited_sql, &action_material, ctx.impact_generations)
    };
    let mut bound_impact = if matches!(gate, LevelDecision::Allow) {
        Box::pin(bound_impact.prepare_action(
            ctx.fact_probe(),
            &audited_sql,
            action_kind_for_tool(tool_name, OperatingLevel::Ddl, 0)?,
            None,
            impact_grants::ApprovalMode {
                commit: true,
                hold: false,
                non_transactional: false,
            },
        ))
        .await?
    } else {
        bound_impact
    };
    let approval = if matches!(gate, LevelDecision::Allow) {
        Some(bound_impact.approval()?)
    } else {
        None
    };

    let confirm = matches!(gate, LevelDecision::Allow).then(|| {
        issue_confirmation_grant(
            ctx.execute_grants,
            ctx.grant_binding,
            active_profile,
            approval
                .as_ref()
                .expect("allowed action checked its decisive facts"),
            OperatingLevel::Ddl,
        )
    });

    let preview = || {
        let mut response = json!({
            "compiled": false,
            "preview": true,
            "owner": owner,
            "name": object_name,
            "object_type": object_type,
            "plscope": args.plscope,
            "warnings": warnings,
            "required_level": OperatingLevel::Ddl,
            "session_level": session.effective_level(),
            "profile_ceiling": session.effective_ceiling(),
            "gate_decision": gate_decision,
            "blocked_reason": blocked_reason,
            "step_up_target": step_up_target,
            "statements": statements,
            "confirmation": confirmation_block(tool_name, confirm.as_deref(), None),
            "next_actions": compile_next_actions(
                &gate,
                &owner,
                &object_name,
                &object_type,
                args.plscope,
                warnings,
                confirm.as_deref(),
            ),
        });
        bound_impact.attach(&mut response);
        response
    };

    if !args.execute {
        let mut preview = preview();
        // A recompile changes no source: effects describe the stored unit and
        // there is no changed source for SAST.
        if !matches!(gate, LevelDecision::Allow) {
            let stored =
                impact::read_stored_unit(cx, conn, &owner, &object_name, &object_type, tool_name)
                    .await;
            impact::attach_source_impact(
                &mut preview,
                &object_type,
                &impact::SourceChange {
                    before: stored.source(),
                    after: None,
                },
                Some(impact::SourceImpactCatalog {
                    cx,
                    conn,
                    owner: &owner,
                    name: &object_name,
                    object_type: &object_type,
                }),
            )
            .await;
        }
        proof.attach_compile_parse_binding(&mut preview);
        return Ok(preview);
    }
    if !matches!(gate, LevelDecision::Allow) {
        return Err(compile_gate_error(gate, session));
    }
    // Arc I: Oracle commits DDL implicitly, so this compile would durably
    // persist every statement held in an open reversible workspace — none of
    // which passed the single-use grant. Refuse before the grant is consumed.
    ensure_workspace_closed(
        ctx.checkpoints,
        "this compile (Oracle commits DDL implicitly)",
    )?;
    let consumed = consume_confirmation_grant(ConfirmationGrantRequest {
        approval: approval
            .as_ref()
            .expect("allowed action checked its decisive facts"),
        required_level: OperatingLevel::Ddl,
        active_profile,
        grants: ctx.execute_grants,
        binding: ctx.grant_binding,
        confirm: args.confirm.as_deref(),
        challenge_message: "compile requires the single-use confirmation grant from a preview of this exact object/profile/options",
        suggested_tool: "oracle_compile_object",
        next_step: "call oracle_compile_object without execute=true, then pass confirmation.confirm with execute=true",
    })?;

    bound_impact.material = consumed.material;
    let confirmation_key = consumed.confirmation;

    clear_read_only_transaction_before_write(&ctx).await?;

    let danger_str = audit_danger_string(compile_danger);
    let write_intent_id = append_write_intent(
        &ctx,
        tool_name,
        &audited_sql,
        OperatingLevel::Ddl,
        &confirmation_key,
    )?;
    let db_evidence = match collect_effect_audit_db_evidence(&ctx).await {
        Ok(evidence) => evidence,
        Err(primary) => {
            resolve_write_intent_after_db(
                &ctx,
                write_intent_id.as_deref(),
                WriteIntentOutcome::AbortedBeforeExecute,
                AuditOutcome::UnknownDiscarded,
                "audit-evidence preflight failed before compile",
            )?;
            return Err(primary);
        }
    };
    let impact_audit =
        bound_impact.audit_binding(oraclemcp_audit::AuditRevalidationStage::BeforeConsume)?;
    let mut audit_entry = AuditEntryCtx {
        auditor: audit.auditor,
        subject: audit.subject,
        db_evidence: db_evidence.as_ref(),
        impact: Some(&impact_audit),
    };
    if let Err(err) = append_audit(
        audit_entry,
        tool_name,
        &audited_sql,
        &danger_str,
        None,
        AuditOutcome::Pending,
    ) {
        resolve_write_intent(
            &ctx,
            write_intent_id.as_deref(),
            WriteIntentOutcome::AbortedBeforeExecute,
        )?;
        return Err(err);
    }
    ctx.catalog_cache
        .invalidate(catalog_invalidation_for_object_type(&object_type));
    let mut rows_affected = Vec::with_capacity(statements.len());
    let impact_final =
        bound_impact.audit_binding(oraclemcp_audit::AuditRevalidationStage::BeforeExecute)?;
    for stmt in &statements {
        revalidate_compile_before_ddl(
            &ctx,
            &proof,
            audit_entry,
            tool_name,
            &audited_sql,
            &danger_str,
            write_intent_id.as_deref(),
        )
        .await?;
        if rows_affected.is_empty() {
            bound_impact
                .before_execute(
                    &ctx,
                    audit_entry,
                    tool_name,
                    &audited_sql,
                    &danger_str,
                    write_intent_id.as_deref(),
                )
                .await?;
        }
        audit_entry = AuditEntryCtx {
            impact: Some(&impact_final),
            ..audit_entry
        };
        match execute_conn(cx, conn, stmt, &[]).await {
            Ok(rows) => rows_affected.push(rows),
            Err(e) => {
                let failure = e.clone().into_envelope();
                let outcome = if e.is_uncertain_session_state() {
                    mark_connection_quarantined(
                        ctx.quarantine,
                        AuditOutcome::UnknownDiscarded,
                        format!("compile execution failed after an uncertain DB boundary: {e}"),
                    )?;
                    AuditOutcome::UnknownDiscarded
                } else {
                    AuditOutcome::Failed
                };
                let terminal_audit = if outcome == AuditOutcome::Failed {
                    append_terminal_audit_with_failure(
                        &ctx,
                        audit_entry,
                        tool_name,
                        &audited_sql,
                        &danger_str,
                        None,
                        outcome,
                        &failure,
                    )
                } else {
                    append_terminal_audit(
                        &ctx,
                        audit_entry,
                        tool_name,
                        &audited_sql,
                        &danger_str,
                        None,
                        outcome,
                    )
                };
                if outcome == AuditOutcome::Failed {
                    terminal_audit?;
                    resolve_write_intent_after_db(
                        &ctx,
                        write_intent_id.as_deref(),
                        WriteIntentOutcome::Failed,
                        AuditOutcome::Failed,
                        "compile execution failed before a commit boundary",
                    )?;
                } else if let Err(audit_err) = terminal_audit {
                    tracing::error!(error = %audit_err.message, "terminal audit failed after uncertain compile outcome");
                    return Err(quarantined_db_error(
                        QuarantineOutcome::UnknownDiscarded,
                        format!("compile execution failed after an uncertain DB boundary: {e}"),
                    )
                    .into_envelope());
                }
                return Err(failure);
            }
        }
    }
    let rows_affected_total = rows_affected.iter().copied().sum::<u64>();
    append_terminal_audit(
        &ctx,
        audit_entry,
        tool_name,
        &audited_sql,
        &danger_str,
        Some(rows_affected_total),
        AuditOutcome::Succeeded,
    )?;
    resolve_write_intent_after_db(
        &ctx,
        write_intent_id.as_deref(),
        WriteIntentOutcome::Succeeded,
        AuditOutcome::Succeeded,
        "compile execution completed",
    )?;
    // DDL has already taken effect and its audit/intent are terminal. Compile
    // diagnostics are observational; deadline/cancellation here degrades the
    // response instead of turning a successful DDL into a retryable timeout.
    let diagnostics = async {
        dispatch_checkpoint(cx, "oraclemcp.dispatch.compile_errors.before")?;
        let errors =
            match compile_errors(cx, conn, &owner, Some(&object_name), MAX_METADATA_MAX_ROWS).await
            {
                Ok(errors) => errors,
                Err(err) => {
                    quarantine_uncertain_optional_diagnostic(
                        ctx.quarantine,
                        "compile diagnostics",
                        AuditOutcome::Succeeded,
                        &err,
                    );
                    return Err(DbError::into_envelope(err));
                }
            };
        dispatch_checkpoint(cx, "oraclemcp.dispatch.compile_errors.after")?;
        Ok::<_, ErrorEnvelope>(errors)
    }
    .await;
    let (errors, diagnostics_unavailable) = match diagnostics {
        Ok(errors) => (Some(errors), None),
        Err(err) => (
            None,
            Some(format!(
                "compile diagnostics unavailable after DDL completion: {}",
                err.message
            )),
        ),
    };
    let (error_count, warning_count) = errors
        .as_deref()
        .map(compile_diagnostic_counts)
        .unwrap_or((0, 0));
    let mut response = json!({
        "compiled": true,
        "preview": false,
        "owner": owner,
        "name": object_name,
        "object_type": object_type,
        "plscope": args.plscope,
        "warnings": warnings,
        "required_level": OperatingLevel::Ddl,
        "statements_executed": statements,
        "rows_affected": rows_affected,
        "errors": errors.as_ref().map(|rows| rows_to_json(rows)),
        "diagnostic_count": errors.as_ref().map(Vec::len),
        "error_count": errors.as_ref().map(|_| error_count),
        "warning_count": errors.as_ref().map(|_| warning_count),
        "diagnostics_unavailable": diagnostics_unavailable,
    });
    proof.attach_compile_parse_observations(&mut response);
    Ok(response)
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct SourceObjectHint {
    owner: String,
    name: String,
    object_type: String,
}

async fn detect_create_or_replace_object(
    cx: &Cx,
    conn: &dyn OracleConnection,
    source: &str,
) -> Option<SourceObjectHint> {
    let mut rest = strip_header_keyword(source, "CREATE")?;
    rest = strip_header_keyword(rest, "OR")?;
    rest = strip_header_keyword(rest, "REPLACE")?;
    while let Some(after) = ["EDITIONABLE", "NONEDITIONABLE", "FORCE", "NOFORCE"]
        .into_iter()
        .find_map(|keyword| strip_header_keyword(rest, keyword))
    {
        rest = after;
    }

    let (kind, rest) = [
        "PACKAGE",
        "PROCEDURE",
        "FUNCTION",
        "TRIGGER",
        "TYPE",
        "VIEW",
    ]
    .into_iter()
    .find_map(|kind| strip_header_keyword(rest, kind).map(|after| (kind, after)))?;
    let mut object_type = kind.to_owned();
    let rest = if matches!(kind, "PACKAGE" | "TYPE")
        && let Some(after) = strip_header_keyword(rest, "BODY")
    {
        object_type.push_str(" BODY");
        after
    } else {
        rest
    };
    let (owner, name, tail) = parse_header_qualified_name(rest).ok()?;
    if tail
        .chars()
        .next()
        .is_some_and(|c| !c.is_whitespace() && !matches!(c, '(' | ';'))
        || tail.trim_start().starts_with(['.', '@', '"'])
    {
        return None;
    }
    let owner = match owner {
        Some(owner) => owner,
        None => describe_conn(cx, conn).await.ok()?.current_schema?,
    };
    // The source and diagnostic catalog helpers fold their binds to upper
    // case. Only offer a hint when those helpers address this exact object.
    if owner.is_empty()
        || [&owner, &name].into_iter().any(|identifier| {
            identifier
                .bytes()
                .any(|byte| byte.is_ascii_lowercase() || byte == 0)
        })
    {
        return None;
    }
    Some(SourceObjectHint {
        owner,
        name,
        object_type,
    })
}

// Preview-side confirmation block shared by the create-or-replace and patch
// previews; `note` is omitted (compile preview) or carried verbatim.
fn confirmation_block(tool: &str, confirm: Option<&str>, note: Option<&str>) -> Value {
    confirm.map_or(Value::Null, |confirm| {
        let mut block = json!({
            "tool": tool,
            "execute": true,
            "confirm": confirm,
        });
        if let (Value::Object(map), Some(note)) = (&mut block, note) {
            map.insert("note".to_owned(), json!(note));
        }
        block
    })
}

fn source_preview_json(source: &str, max_chars: usize) -> Value {
    let mut preview = String::new();
    let mut truncated = false;
    for (idx, ch) in source.chars().enumerate() {
        if idx >= max_chars {
            truncated = true;
            break;
        }
        preview.push(ch);
    }
    json!({
        "text": preview,
        "truncated": truncated,
        "max_chars": max_chars,
    })
}

fn detected_object_json(hint: Option<&SourceObjectHint>) -> Value {
    hint.map(|hint| {
        json!({
            "owner": hint.owner,
            "name": hint.name,
            "object_type": hint.object_type,
        })
    })
    .unwrap_or(Value::Null)
}

fn create_or_replace_next_actions(
    gate: &LevelDecision,
    source: &str,
    required_level: Option<OperatingLevel>,
    confirm: Option<&str>,
) -> Value {
    let mut actions = Vec::new();
    match gate {
        LevelDecision::Allow => {
            if let Some(confirm) = confirm {
                actions.push(json!({
                    "intent": "apply_create_or_replace",
                    "tool": "oracle_create_or_replace",
                    "args": {
                        "source_code": source,
                        "execute": true,
                        "confirm": confirm,
                    },
                }));
            }
        }
        LevelDecision::RequireStepUp { target } => push_step_up_actions(&mut actions, target),
        LevelDecision::Blocked { reason } => match reason {
            oraclemcp_guard::BlockReason::ExceedsCeiling { required, ceiling } => {
                push_exceeds_ceiling_action(&mut actions, required, ceiling);
            }
            oraclemcp_guard::BlockReason::Forbidden => {
                actions.push(json!({
                    "intent": "rewrite_source",
                    "message": "submit one plain CREATE OR REPLACE statement without dynamic SQL or extra statements",
                }));
            }
            _ => {}
        },
        _ => {}
    }
    if matches!(gate, LevelDecision::Allow)
        && required_level.is_some_and(|l| l < OperatingLevel::Ddl)
    {
        actions.push(json!({
            "intent": "use_general_execute",
            "tool": "oracle_preview_sql",
            "args": { "sql": source },
        }));
    }
    Value::Array(actions)
}

fn create_or_replace_source_arg(
    tool_name: &str,
    value: Option<String>,
) -> Result<String, ErrorEnvelope> {
    let source = required_non_empty_arg(tool_name, "source_code", value)?;
    let normalized = source.trim_start();
    let upper = normalized.to_ascii_uppercase();
    // Let the normal classifier and DDL ladder inspect a table-shaped source
    // before the edition-specific refusal below explains why it cannot be a
    // stage. Ordinary table DDL remains on oracle_execute/deploy_ddl.
    if upper.starts_with("CREATE TABLE ") || upper.starts_with("CREATE OR REPLACE TABLE ") {
        return Ok(source);
    }
    if !upper.starts_with("CREATE OR REPLACE ") {
        return Err(ErrorEnvelope::new(
            ErrorClass::SyntaxError,
            format!("{tool_name} requires CREATE OR REPLACE SQL source"),
        )
        .with_next_step("pass one full CREATE OR REPLACE statement, or use oracle_preview_sql/oracle_execute for other SQL"));
    }
    Ok(source)
}

#[derive(Clone, Debug)]
struct PatchSourceDocument {
    text: String,
    source_kind: &'static str,
    line_count: Option<usize>,
    char_count: usize,
}

fn normalize_patch_object_type(
    tool_name: &str,
    value: Option<String>,
) -> Result<String, ErrorEnvelope> {
    let value = non_empty_arg(value).or_else(|| match tool_name {
        "patch_package" => Some("PACKAGE BODY".to_owned()),
        "patch_view" => Some("VIEW".to_owned()),
        _ => None,
    });
    let Some(value) = value else {
        return Err(invalid_args(format!(
            "invalid arguments for {tool_name}: missing required `object_type`"
        ))
        .with_next_step(
            "use PACKAGE, PACKAGE_BODY, PROCEDURE, FUNCTION, TRIGGER, TYPE, TYPE_BODY, or VIEW",
        ));
    };
    let normalized = value.trim().to_ascii_uppercase().replace('_', " ");
    match normalized.as_str() {
        "PACKAGE" | "PROCEDURE" | "FUNCTION" | "TRIGGER" | "TYPE" | "VIEW" => Ok(normalized),
        "PACKAGE BODY" | "TYPE BODY" => Ok(normalized),
        "TABLE" => Err(not_editionable_error("TABLE")),
        _ => Err(invalid_args(format!(
            "invalid arguments for {tool_name}: unsupported object_type {value:?}"
        ))
        .with_next_step(
            "use PACKAGE, PACKAGE_BODY, PROCEDURE, FUNCTION, TRIGGER, TYPE, TYPE_BODY, or VIEW",
        )),
    }
}

fn required_patch_old_text(
    tool_name: &str,
    value: Option<String>,
) -> Result<String, ErrorEnvelope> {
    match value {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(invalid_args(format!(
            "invalid arguments for {tool_name}: missing required non-empty `old_text`"
        ))),
    }
}

fn required_patch_new_text(
    tool_name: &str,
    value: Option<String>,
) -> Result<String, ErrorEnvelope> {
    value.ok_or_else(|| {
        invalid_args(format!(
            "invalid arguments for {tool_name}: missing required `new_text`"
        ))
    })
}

async fn fetch_patch_source_document(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: &str,
    name: &str,
    object_type: &str,
    max_chars: usize,
) -> Result<PatchSourceDocument, ErrorEnvelope> {
    if object_type == "VIEW" {
        dispatch_checkpoint(cx, "oraclemcp.dispatch.patch.get_ddl.before")?;
        let ddl = get_ddl(cx, conn, "VIEW", owner, name)
            .await
            .map_err(DbError::into_envelope)?
            .ok_or_else(|| {
                ErrorEnvelope::new(
                    ErrorClass::ObjectNotFound,
                    format!("VIEW {owner}.{name} is not visible to this session"),
                )
                .with_suggested_tool("oracle_get_ddl")
            })?;
        dispatch_checkpoint(cx, "oraclemcp.dispatch.patch.get_ddl.after")?;
        if ddl.truncated {
            return Err(invalid_args(format!(
                "DDL for VIEW {owner}.{name} is truncated at {} of {} characters; refusing to patch partial DDL",
                ddl.text.chars().count(),
                ddl.char_count,
            ))
            .with_suggested_tool("oracle_get_ddl"));
        }
        return Ok(PatchSourceDocument {
            char_count: ddl.char_count,
            text: ddl.text,
            source_kind: "dbms_metadata",
            line_count: None,
        });
    }

    dispatch_checkpoint(cx, "oraclemcp.dispatch.patch.get_source.before")?;
    let source = get_source(
        cx,
        conn,
        owner,
        name,
        object_type,
        SourceReadOptions {
            from_line: None,
            to_line: None,
            max_chars,
        },
    )
    .await
    .map_err(DbError::into_envelope)?;
    dispatch_checkpoint(cx, "oraclemcp.dispatch.patch.get_source.after")?;
    if source.line_count == 0 {
        return Err(ErrorEnvelope::new(
            ErrorClass::ObjectNotFound,
            format!("{object_type} {owner}.{name} source is not visible to this session"),
        )
        .with_suggested_tool("oracle_get_source"));
    }
    if source.truncated {
        return Err(invalid_args(format!(
            "source for {owner}.{name} was truncated at {max_chars} characters; refusing to patch partial source"
        ))
        .with_suggested_tool("oracle_get_source")
        .with_next_step("raise max_chars and preview the patch again"));
    }
    Ok(PatchSourceDocument {
        text: source.source,
        source_kind: "all_source",
        line_count: Some(source.line_count),
        char_count: source.char_count,
    })
}

fn find_unique_patch_match(
    source: &str,
    old_text: &str,
    tool_name: &str,
) -> Result<usize, ErrorEnvelope> {
    let mut matches = source.match_indices(old_text);
    let Some((first_idx, _)) = matches.next() else {
        return Err(ErrorEnvelope::new(
            ErrorClass::ObjectNotFound,
            "old_text was not found exactly in the current source",
        )
        .with_suggested_tool("oracle_get_source")
        .with_next_step("fetch the current source and pass an exact old_text slice"));
    };
    if matches.next().is_some() {
        return Err(invalid_args(format!(
            "invalid arguments for {tool_name}: old_text matches more than once; include more surrounding context"
        ))
        .with_suggested_tool("oracle_get_source"));
    }
    Ok(first_idx)
}

/// Re-emit a patched stored unit as `CREATE OR REPLACE` bound to the previewed
/// owner and name.
///
/// ALL_SOURCE never stores the schema: Oracle blanks the qualifier on line 1
/// (`PROCEDURE        NAME AS`). Prepending `CREATE OR REPLACE` to that text
/// created the unit in the session's current schema while the response named
/// the previewed owner (oraclemcp-nqauq). The header is parsed instead and the
/// resolved identity written back as `"OWNER"."NAME"`; a header that names any
/// other owner or object, including one the patch itself edited, is refused.
/// The confirmation is minted over this exact DDL, so a grant previewed for one
/// target can never validate another.
fn owner_qualified_patch_ddl(
    source: &str,
    owner: &str,
    name: &str,
    object_type: &str,
    tool_name: &str,
) -> Result<String, ErrorEnvelope> {
    let refuse = |why: String| {
        invalid_args(format!(
            "invalid arguments for {tool_name}: {why}; a source patch must keep the header of {object_type} {owner}.{name}"
        ))
        .with_suggested_tool("oracle_get_source")
        .with_next_step("patch the body only; renaming or re-homing a unit is not a source patch")
    };
    let trimmed = source.trim_start();
    let body = match strip_header_keyword(trimmed, "CREATE") {
        Some(rest) => strip_header_keyword(rest, "OR")
            .and_then(|rest| strip_header_keyword(rest, "REPLACE"))
            .ok_or_else(|| refuse("the stored header is not CREATE OR REPLACE".to_owned()))?,
        None => trimmed,
    };
    let body = body.trim_start();
    let mut rest = body;
    if object_type == "VIEW" {
        // DBMS_METADATA view DDL: CREATE OR REPLACE [NO]FORCE [NON]EDITIONABLE [EDITIONING] VIEW.
        for force in ["FORCE", "NOFORCE"] {
            if let Some(after) = strip_header_keyword(rest, force) {
                rest = after;
                break;
            }
        }
    }
    for editionability in ["EDITIONABLE", "NONEDITIONABLE"] {
        if let Some(after) = strip_header_keyword(rest, editionability) {
            rest = after;
            break;
        }
    }
    if object_type == "VIEW"
        && let Some(after) = strip_header_keyword(rest, "EDITIONING")
    {
        rest = after;
    }
    for keyword in object_type.split(' ') {
        rest = strip_header_keyword(rest, keyword).ok_or_else(|| {
            refuse(format!(
                "the stored header does not start with {object_type}"
            ))
        })?;
    }
    let keywords = &body[..body.len() - rest.len()];
    let (stated_owner, stated_name, tail) =
        parse_header_qualified_name(rest).map_err(|message| refuse(message.to_owned()))?;
    if let Some(stated_owner) = stated_owner
        && stated_owner != owner
    {
        return Err(refuse(format!("the header names owner {stated_owner}")));
    }
    if stated_name != name {
        return Err(refuse(format!("the header names {stated_name}")));
    }
    Ok(format!(
        "CREATE OR REPLACE {} {}.{}{tail}",
        keywords.trim_end(),
        quote_header_identifier(owner).map_err(refuse)?,
        quote_header_identifier(name).map_err(refuse)?,
    ))
}

/// Strip one case-insensitive keyword that must end at an identifier boundary.
fn strip_header_keyword<'a>(text: &'a str, keyword: &str) -> Option<&'a str> {
    let text = text.trim_start();
    let head = text.get(..keyword.len())?;
    if !head.eq_ignore_ascii_case(keyword) {
        return None;
    }
    let rest = &text[keyword.len()..];
    match rest.chars().next() {
        Some(next) if next.is_ascii_alphanumeric() || matches!(next, '_' | '$' | '#') => None,
        _ => Some(rest),
    }
}

/// Parse one Oracle identifier: a quoted name is exact, an unquoted one is
/// folded to upper case as Oracle stores it.
fn parse_header_identifier(text: &str) -> Option<(String, &str)> {
    if let Some(quoted) = text.strip_prefix('"') {
        let end = quoted.find('"')?;
        let name = &quoted[..end];
        return (!name.is_empty()).then(|| (name.to_owned(), &quoted[end + 1..]));
    }
    let end = text
        .char_indices()
        .find(|(_, c)| !(c.is_ascii_alphanumeric() || matches!(c, '_' | '$' | '#')))
        .map_or(text.len(), |(index, _)| index);
    let name = &text[..end];
    (name.chars().next()?.is_ascii_alphabetic()).then(|| (name.to_ascii_uppercase(), &text[end..]))
}

fn parse_header_qualified_name(text: &str) -> Result<(Option<String>, String, &str), &'static str> {
    let (first, tail) =
        parse_header_identifier(text.trim_start()).ok_or("the stored header has no object name")?;
    let Some(after_dot) = tail.trim_start().strip_prefix('.') else {
        return Ok((None, first, tail));
    };
    let (second, tail) = parse_header_identifier(after_dot.trim_start())
        .ok_or("the stored header has a malformed qualified name")?;
    Ok((Some(first), second, tail))
}

/// Write a dictionary identifier back into DDL: a plain upper-case name stays
/// unquoted (the form the stored-unit classifier matches against the unit's
/// END label), anything else is quoted exactly.
fn quote_header_identifier(identifier: &str) -> Result<String, String> {
    if identifier.is_empty() || identifier.contains('"') {
        return Err(format!("cannot quote the identifier {identifier:?}"));
    }
    let plain = identifier.starts_with(|c: char| c.is_ascii_uppercase())
        && identifier
            .chars()
            .all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || matches!(c, '_' | '$' | '#'));
    Ok(if plain {
        identifier.to_owned()
    } else {
        format!("\"{identifier}\"")
    })
}

fn line_number_at(source: &str, byte_idx: usize) -> usize {
    source[..byte_idx].bytes().filter(|b| *b == b'\n').count() + 1
}

fn logical_line_count(value: &str) -> usize {
    if value.is_empty() {
        0
    } else {
        value.lines().count().max(1)
    }
}

fn patch_diff_json(source: &str, match_idx: usize, old_text: &str, new_text: &str) -> Value {
    json!({
        "format": "exact-replacement",
        "start_line": line_number_at(source, match_idx),
        "old_line_count": logical_line_count(old_text),
        "new_line_count": logical_line_count(new_text),
        "old_preview": source_preview_json(old_text, DEFAULT_PATCH_PREVIEW_CHARS),
        "new_preview": source_preview_json(new_text, DEFAULT_PATCH_PREVIEW_CHARS),
    })
}

fn patch_next_actions(
    tool_name: &str,
    gate: &LevelDecision,
    identity: (&str, &str, &str),
    patch: (&str, &str),
    max_chars: usize,
    confirm: Option<&str>,
) -> Value {
    let (owner, name, object_type) = identity;
    let (old_text, new_text) = patch;
    let mut actions = Vec::new();
    match gate {
        LevelDecision::Allow => {
            if let Some(confirm) = confirm {
                actions.push(json!({
                    "intent": "apply_source_patch",
                    "tool": tool_name,
                    "args": {
                        "owner": owner,
                        "name": name,
                        "object_type": object_type,
                        "old_text": old_text,
                        "new_text": new_text,
                        "max_chars": max_chars,
                        "execute": true,
                        "confirm": confirm,
                    },
                }));
            }
        }
        LevelDecision::RequireStepUp { target } => push_step_up_actions(&mut actions, target),
        LevelDecision::Blocked { reason } => match reason {
            oraclemcp_guard::BlockReason::ExceedsCeiling { required, ceiling } => {
                push_exceeds_ceiling_action(&mut actions, required, ceiling);
            }
            oraclemcp_guard::BlockReason::Forbidden => {
                actions.push(json!({
                    "intent": "adjust_patch",
                    "message": "patch result must be one plain CREATE OR REPLACE statement without dynamic SQL or extra statements",
                }));
            }
            _ => {}
        },
        _ => {}
    }
    Value::Array(actions)
}

fn patch_preview_key(active_profile: Option<&str>, owner: &str, name: &str) -> String {
    format!(
        "{}\0{}\0{}",
        active_profile.unwrap_or(""),
        owner.to_ascii_uppercase(),
        name.to_ascii_uppercase()
    )
}

fn remember_patch_preview(state: &mut DispatcherState, entry: PatchPreviewEntry) {
    if state.patch_previews.len() >= MAX_PATCH_PREVIEWS
        && let Some(oldest_key) = state
            .patch_previews
            .iter()
            .min_by_key(|(_, entry)| entry.created_at)
            .map(|(key, _)| key.clone())
    {
        state.patch_previews.remove(&oldest_key);
    }
    let key = patch_preview_key(entry.active_profile.as_deref(), &entry.owner, &entry.name);
    state.patch_previews.insert(key, entry);
}

fn read_patch_preview(
    state: &DispatcherState,
    tool_name: &str,
    args: ReadPatchPreviewArgs,
) -> Result<Value, ErrorEnvelope> {
    let max_chars = args.max_chars.unwrap_or(100_000).clamp(1, 10_000_000);
    let active_profile = state.active_profile.as_deref();
    if let Some(name) = non_empty_arg(args.name) {
        let (_owner, name) = split_qualified_name(&name, "name")?;
        let wanted_name = name.to_ascii_uppercase();
        let mut matches = state
            .patch_previews
            .values()
            .filter(|entry| {
                entry.active_profile.as_deref() == active_profile && entry.name == wanted_name
            })
            .cloned()
            .collect::<Vec<_>>();
        matches.sort_by_key(|entry| entry.created_at);
        let Some(entry) = matches.pop() else {
            return Err(ErrorEnvelope::new(
                ErrorClass::ObjectNotFound,
                "no source patch preview is remembered for that object in the active profile",
            )
            .with_suggested_tool("oracle_patch_source")
            .with_next_step(
                "rerun oracle_patch_source, patch_package, or patch_view without execute=true",
            ));
        };
        return Ok(json!({
            "preview_available": true,
            "compatibility_tool": tool_name,
            "source": "in_memory_patch_preview",
            "active_profile": active_profile,
            "owner": entry.owner,
            "name": entry.name,
            "object_type": entry.object_type,
            "patch_tool": entry.tool_name,
            "ddl_char_count": entry.patched_ddl.chars().count(),
            "ddl_preview": source_preview_json(&entry.patched_ddl, max_chars),
            "next_actions": [
                {
                    "intent": "apply_source_patch",
                    "tool": entry.tool_name,
                    "message": "rerun the same patch tool with execute=true and the confirmation grant from its preview"
                }
            ],
        }));
    }

    let mut entries = state
        .patch_previews
        .values()
        .filter(|entry| entry.active_profile.as_deref() == active_profile)
        .map(|entry| {
            json!({
                "owner": entry.owner,
                "name": entry.name,
                "object_type": entry.object_type,
                "patch_tool": entry.tool_name,
                "ddl_char_count": entry.patched_ddl.chars().count(),
            })
        })
        .collect::<Vec<_>>();
    entries.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or_default()
            .cmp(b["name"].as_str().unwrap_or_default())
    });
    Ok(json!({
        "preview_available": !entries.is_empty(),
        "compatibility_tool": tool_name,
        "source": "in_memory_patch_preview",
        "active_profile": active_profile,
        "preview_count": entries.len(),
        "previews": entries,
        "next_actions": if entries.is_empty() {
            json!([
                {
                    "intent": "create_source_patch_preview",
                    "tool": "oracle_patch_source",
                    "message": "run oracle_patch_source, patch_package, or patch_view without execute=true"
                }
            ])
        } else {
            json!([
                {
                    "intent": "read_one_preview",
                    "tool": "read_patch_preview",
                    "args": { "name": "<object_name>" }
                }
            ])
        },
    }))
}

async fn patch_source(
    ctx: DbToolCtx<'_>,
    tool_name: &str,
    args: PatchSourceArgs,
) -> Result<(Value, Option<PatchPreviewEntry>), ErrorEnvelope> {
    let timeout_seconds = args.timeout_seconds;
    let completion = if args.execute {
        CompletionPolicy::PreserveSuccessfulEffect
    } else {
        CompletionPolicy::EnforceDeadlineAfterBody
    };
    with_call_timeout(
        ctx.cx,
        ctx.conn,
        ctx.quarantine,
        ctx.request_budget.clone(),
        timeout_seconds,
        completion,
        || Box::pin(patch_source_inner(ctx, tool_name, args)),
    )
    .await
}

async fn patch_source_inner(
    ctx: DbToolCtx<'_>,
    tool_name: &str,
    args: PatchSourceArgs,
) -> Result<(Value, Option<PatchPreviewEntry>), ErrorEnvelope> {
    let cx = ctx.cx;
    let conn = ctx.conn;
    let active_profile = ctx.active_profile;
    let session = ctx.session;
    let audit = ctx.audit;
    let object_name = required_non_empty_arg(tool_name, "name", args.name)?;
    let object_type = normalize_patch_object_type(
        tool_name,
        args.object_type.map(|object_type| object_type.to_string()),
    )?;
    let old_text = required_patch_old_text(tool_name, args.old_text)?;
    let new_text = required_patch_new_text(tool_name, args.new_text)?;
    let max_chars = args.max_chars.unwrap_or(DEFAULT_SOURCE_MAX_CHARS).max(1);
    let (owner, object_name) =
        owner_and_name_arg(cx, conn, args.owner, object_name, "name").await?;
    let document =
        fetch_patch_source_document(cx, conn, &owner, &object_name, &object_type, max_chars)
            .await?;
    let match_idx = find_unique_patch_match(&document.text, &old_text, tool_name)?;
    let mut patched_source = document.text.clone();
    patched_source.replace_range(match_idx..match_idx + old_text.len(), &new_text);
    let patched_ddl = owner_qualified_patch_ddl(
        &patched_source,
        &owner,
        &object_name,
        &object_type,
        tool_name,
    )?;
    let patched_ddl = create_or_replace_source_arg(tool_name, Some(patched_ddl))?;
    let proof = compile_parse_closure::prepare(
        ctx.profile_classifier,
        cx,
        conn,
        ctx.catalog_cache,
        ctx.session,
        &patched_ddl,
    )
    .await;
    proof
        .require_compile_parse_closure(&patched_ddl)
        .map_err(|error| {
            if args.execute && args.confirm.is_some() {
                compile_parse_closure::stale()
            } else {
                error
            }
        })?;
    let action_material = proof.bind_material(ddl_action_material(
        &patched_ddl,
        action_kind_for_tool(tool_name, OperatingLevel::Ddl, 0)?,
        args.timeout_seconds,
    ));

    let decision = DEFAULT_CLASSIFIER.classify(&patched_ddl);
    // Source patches and direct CREATE OR REPLACE now share the guard's
    // token-aware stored-unit shape analysis. There is no patch-only
    // "balanced enough" override: malformed nesting, trailing SQL, and every
    // dynamic side-effect marker receive the exact same fail-closed decision on
    // both paths.
    let patch_required_level = decision.required_level;
    let gate = decision.gate(session);
    let (gate_decision, blocked_reason, step_up_target) = gate_decision_json(&gate);
    let bound_impact = if matches!(gate, LevelDecision::Allow) {
        BoundImpact::capture(
            FactProbeContext {
                is_preview: !args.execute,
                ..ctx.fact_probe()
            },
            &patched_ddl,
            &action_material,
            &[],
            None,
            None,
            proof.compile_parse_digest(),
        )
        .await?
    } else {
        BoundImpact::unobserved(&patched_ddl, &action_material, ctx.impact_generations)
    };
    let mut bound_impact = if matches!(gate, LevelDecision::Allow) {
        Box::pin(bound_impact.prepare_action(
            ctx.fact_probe(),
            &patched_ddl,
            action_kind_for_tool(tool_name, OperatingLevel::Ddl, 0)?,
            None,
            impact_grants::ApprovalMode {
                commit: true,
                hold: false,
                non_transactional: false,
            },
        ))
        .await?
    } else {
        bound_impact
    };
    let approval = if matches!(gate, LevelDecision::Allow) {
        Some(bound_impact.approval()?)
    } else {
        None
    };
    let confirm = match (patch_required_level, &gate) {
        (Some(level), LevelDecision::Allow) => Some(issue_confirmation_grant(
            ctx.execute_grants,
            ctx.grant_binding,
            active_profile,
            approval
                .as_ref()
                .expect("allowed action checked its decisive facts"),
            level,
        )),
        _ => None,
    };

    if !args.execute {
        let preview_entry = confirm.as_ref().map(|_| PatchPreviewEntry {
            active_profile: active_profile.map(str::to_owned),
            owner: owner.clone(),
            name: object_name.clone(),
            object_type: object_type.clone(),
            patched_ddl: patched_ddl.clone(),
            tool_name: tool_name.to_owned(),
            created_at: Instant::now(),
        });
        let preview = json!({
            "applied": false,
            "preview": true,
            "owner": owner,
            "name": object_name,
            "object_type": object_type,
            "source_kind": document.source_kind,
            "line_count": document.line_count,
            "char_count": document.char_count,
            "match_count": 1,
            "diff": patch_diff_json(&document.text, match_idx, &old_text, &new_text),
            "patched_source_preview": source_preview_json(&patched_source, DEFAULT_PATCH_PREVIEW_CHARS),
            "patched_ddl_preview": source_preview_json(&patched_ddl, DEFAULT_PATCH_PREVIEW_CHARS),
            "danger": decision.danger,
            "required_level": patch_required_level,
            "session_level": session.effective_level(),
            "profile_ceiling": session.effective_ceiling(),
            "gate_decision": gate_decision,
            "blocked_reason": blocked_reason,
            "step_up_target": step_up_target,
            "reason": decision.reason,
            "confirmation": confirmation_block(
                tool_name,
                confirm.as_deref(),
                Some("Pass confirm only when you intend to apply this exact source patch on this active profile."),
            ),
            "next_actions": patch_next_actions(
                tool_name,
                &gate,
                (&owner, &object_name, &object_type),
                (&old_text, &new_text),
                max_chars,
                confirm.as_deref(),
            ),
        });
        let mut preview = preview;
        bound_impact.attach(&mut preview);
        // The stored side goes through the same header normalization as the
        // candidate, so the engine compares like with like.
        if !matches!(gate, LevelDecision::Allow) {
            let stored_ddl = owner_qualified_patch_ddl(
                &document.text,
                &owner,
                &object_name,
                &object_type,
                tool_name,
            )
            .ok();
            impact::attach_source_impact(
                &mut preview,
                &object_type,
                &impact::SourceChange {
                    before: stored_ddl.as_deref().map_or(
                        impact::StoredSource::Unavailable,
                        impact::StoredSource::Text,
                    ),
                    after: Some(&patched_ddl),
                },
                Some(impact::SourceImpactCatalog {
                    cx,
                    conn,
                    owner: &owner,
                    name: &object_name,
                    object_type: &object_type,
                }),
            )
            .await;
        }
        proof.attach_compile_parse_binding(&mut preview);
        return Ok((preview, preview_entry));
    }

    if !matches!(gate, LevelDecision::Allow) {
        return Err(execute_gate_error(&decision, gate, session));
    }
    let required_level = patch_required_level.ok_or_else(|| {
        ErrorEnvelope::new(
            ErrorClass::Internal,
            "patch confirmation was verified without a required operating level",
        )
    })?;
    // Arc I: the patch is DDL and Oracle commits it implicitly — it would carry
    // an open workspace's held, ungranted statements into permanence with it.
    ensure_workspace_closed(
        ctx.checkpoints,
        "this source patch (Oracle commits DDL implicitly)",
    )?;
    let consumed = consume_confirmation_grant(ConfirmationGrantRequest {
        approval: approval
            .as_ref()
            .expect("allowed action checked its decisive facts"),
        required_level,
        active_profile,
        grants: ctx.execute_grants,
        binding: ctx.grant_binding,
        confirm: args.confirm.as_deref(),
        challenge_message: "source patch requires the single-use confirmation grant from a preview of this exact object/profile/patch",
        suggested_tool: tool_name,
        next_step: "call the patch tool without execute=true, then pass confirmation.confirm with execute=true",
    })?;

    bound_impact.material = consumed.material;
    let confirmation_key = consumed.confirmation;

    clear_read_only_transaction_before_write(&ctx).await?;

    let danger_str = audit_danger_string(decision.danger);
    let write_intent_id = append_write_intent(
        &ctx,
        tool_name,
        &patched_ddl,
        required_level,
        &confirmation_key,
    )?;
    let db_evidence = match collect_effect_audit_db_evidence(&ctx).await {
        Ok(evidence) => evidence,
        Err(primary) => {
            resolve_write_intent_after_db(
                &ctx,
                write_intent_id.as_deref(),
                WriteIntentOutcome::AbortedBeforeExecute,
                AuditOutcome::UnknownDiscarded,
                "audit-evidence preflight failed before source patch",
            )?;
            return Err(primary);
        }
    };
    let impact_audit =
        bound_impact.audit_binding(oraclemcp_audit::AuditRevalidationStage::BeforeConsume)?;
    let audit_entry = AuditEntryCtx {
        auditor: audit.auditor,
        subject: audit.subject,
        db_evidence: db_evidence.as_ref(),
        impact: Some(&impact_audit),
    };
    if let Err(err) = append_audit(
        audit_entry,
        tool_name,
        &patched_ddl,
        &danger_str,
        None,
        AuditOutcome::Pending,
    ) {
        resolve_write_intent(
            &ctx,
            write_intent_id.as_deref(),
            WriteIntentOutcome::AbortedBeforeExecute,
        )?;
        return Err(err);
    }
    ctx.catalog_cache
        .invalidate(catalog_invalidation_for_sql(&patched_ddl));
    revalidate_compile_before_ddl(
        &ctx,
        &proof,
        audit_entry,
        tool_name,
        &patched_ddl,
        &danger_str,
        write_intent_id.as_deref(),
    )
    .await?;
    bound_impact
        .before_execute(
            &ctx,
            audit_entry,
            tool_name,
            &patched_ddl,
            &danger_str,
            write_intent_id.as_deref(),
        )
        .await?;
    let impact_final =
        bound_impact.audit_binding(oraclemcp_audit::AuditRevalidationStage::BeforeExecute)?;
    let audit_entry = AuditEntryCtx {
        impact: Some(&impact_final),
        ..audit_entry
    };
    let rows_affected = match execute_conn(cx, conn, &patched_ddl, &[]).await {
        Ok(rows) => rows,
        Err(e) => {
            let failure = e.clone().into_envelope();
            let rollback = rollback_conn_cleanup(cx, conn).await;
            let outcome = if !e.is_uncertain_session_state() && rollback.is_ok() {
                // A definite Oracle DDL failure means the requested object
                // change did not complete. It is Failed, never RolledBack:
                // Oracle DDL is not transactionally undoable.
                AuditOutcome::Failed
            } else {
                mark_connection_quarantined(
                    ctx.quarantine,
                    AuditOutcome::UnknownDiscarded,
                    if rollback.is_ok() {
                        format!(
                            "patch execution failed after an uncertain DDL boundary; rollback cannot prove the implicit-commit effect absent: {e}"
                        )
                    } else {
                        format!("patch execution failed and rollback cleanup failed: {e}")
                    },
                )?;
                AuditOutcome::UnknownDiscarded
            };
            let terminal_audit = if outcome == AuditOutcome::Failed {
                append_terminal_audit_with_failure(
                    &ctx,
                    audit_entry,
                    tool_name,
                    &patched_ddl,
                    &danger_str,
                    None,
                    outcome,
                    &failure,
                )
            } else {
                append_terminal_audit(
                    &ctx,
                    audit_entry,
                    tool_name,
                    &patched_ddl,
                    &danger_str,
                    None,
                    outcome,
                )
            };
            if outcome == AuditOutcome::Failed {
                terminal_audit?;
                resolve_write_intent_after_db(
                    &ctx,
                    write_intent_id.as_deref(),
                    WriteIntentOutcome::Failed,
                    AuditOutcome::Failed,
                    "patch DDL failed before any persistent object change completed",
                )?;
            } else if let Err(audit_err) = terminal_audit {
                tracing::error!(error = %audit_err.message, "terminal audit failed after uncertain patch outcome");
            }
            if let Err(cleanup_err) = rollback {
                return Err(quarantined_db_error(
                    QuarantineOutcome::UnknownDiscarded,
                    format!("patch execution failed and rollback cleanup failed: {cleanup_err}"),
                )
                .into_envelope());
            }
            if outcome == AuditOutcome::UnknownDiscarded {
                return Err(quarantined_db_error(
                    QuarantineOutcome::UnknownDiscarded,
                    format!(
                        "patch execution crossed an uncertain DDL boundary; rollback cannot prove the implicit-commit effect absent: {e}"
                    ),
                )
                .into_envelope());
            }
            return Err(failure);
        }
    };
    if let Err(e) = commit_conn(cx, conn).await {
        mark_connection_quarantined(
            ctx.quarantine,
            AuditOutcome::CommitInDoubt,
            format!("patch commit failed after {rows_affected} affected row(s): {e}"),
        )?;
        if let Err(audit_err) = append_terminal_audit(
            &ctx,
            audit_entry,
            tool_name,
            &patched_ddl,
            &danger_str,
            Some(rows_affected),
            AuditOutcome::CommitInDoubt,
        ) {
            tracing::error!(error = %audit_err.message, "terminal audit failed after patch commit-in-doubt");
        }
        return Err(quarantined_db_error(
            QuarantineOutcome::CommitInDoubt,
            format!("patch commit failed after {rows_affected} affected row(s): {e}"),
        )
        .into_envelope());
    }
    append_terminal_audit(
        &ctx,
        audit_entry,
        tool_name,
        &patched_ddl,
        &danger_str,
        Some(rows_affected),
        AuditOutcome::Succeeded,
    )?;
    resolve_write_intent_after_db(
        &ctx,
        write_intent_id.as_deref(),
        WriteIntentOutcome::Succeeded,
        AuditOutcome::Succeeded,
        "patch commit completed",
    )?;
    let include_errors = args.include_errors.unwrap_or(true);
    let diagnostics = if include_errors {
        async {
            dispatch_checkpoint(cx, "oraclemcp.dispatch.patch.compile_errors.before")?;
            let rows =
                match compile_errors(cx, conn, &owner, Some(&object_name), MAX_METADATA_MAX_ROWS)
                    .await
                {
                    Ok(rows) => rows,
                    Err(err) => {
                        quarantine_uncertain_optional_diagnostic(
                            ctx.quarantine,
                            "patch compile diagnostics",
                            AuditOutcome::Succeeded,
                            &err,
                        );
                        return Err(DbError::into_envelope(err));
                    }
                };
            dispatch_checkpoint(cx, "oraclemcp.dispatch.patch.compile_errors.after")?;
            Ok::<_, ErrorEnvelope>(rows)
        }
        .await
        .map(Some)
    } else {
        Ok(None)
    };
    let (errors, diagnostics_unavailable) = match diagnostics {
        Ok(errors) => (errors, None),
        Err(err) => (
            None,
            Some(format!(
                "compile diagnostics unavailable after patch commit: {}",
                err.message
            )),
        ),
    };
    let mut response = json!({
        "applied": true,
        "preview": false,
        "executed": true,
        "committed": true,
        "rows_affected": rows_affected,
        "patch_tool": tool_name,
        "owner": owner,
        "name": object_name,
        "object_type": object_type,
        // What actually ran: the statement is bound to this owner and name.
        "executed_target": {
            "owner": owner,
            "name": object_name,
            "object_type": object_type,
            "statement_head": patched_ddl.lines().next().unwrap_or_default(),
        },
        "source_kind": document.source_kind,
        "required_level": OperatingLevel::Ddl,
        "danger": decision.danger,
        "objects_affected": decision.objects_affected,
        "reason": decision.reason,
        "diff": patch_diff_json(&document.text, match_idx, &old_text, &new_text),
        "errors": errors.as_ref().map(|rows| rows_to_json(rows)),
        "error_count": errors.as_ref().map(Vec::len),
        "diagnostics_unavailable": diagnostics_unavailable,
    });
    proof.attach_compile_parse_observations(&mut response);
    Ok((response, None))
}

// Audit context (auditor + subject) is threaded through the DDL path so
// every CREATE OR REPLACE is hash-chained (A8). TODO(simplify): bundle the audit
// context into an `AuditCtx` to drop back under the arg-count lint.
async fn create_or_replace(
    ctx: DbToolCtx<'_>,
    tool_name: &str,
    args: CreateOrReplaceArgs,
) -> Result<Value, ErrorEnvelope> {
    let timeout_seconds = args.timeout_seconds;
    let completion = if args.execute {
        CompletionPolicy::PreserveSuccessfulEffect
    } else {
        CompletionPolicy::EnforceDeadlineAfterBody
    };
    with_call_timeout(
        ctx.cx,
        ctx.conn,
        ctx.quarantine,
        ctx.request_budget.clone(),
        timeout_seconds,
        completion,
        || Box::pin(create_or_replace_inner(ctx, tool_name, args)),
    )
    .await
}

async fn create_or_replace_inner(
    ctx: DbToolCtx<'_>,
    tool_name: &str,
    args: CreateOrReplaceArgs,
) -> Result<Value, ErrorEnvelope> {
    let ctx = DbToolCtx {
        registered_action: crate::registry::approval_action("oracle_create_or_replace"),
        ..ctx
    };
    let cx = ctx.cx;
    let conn = ctx.conn;
    let active_profile = ctx.active_profile;
    let session = ctx.session;
    let source = create_or_replace_source_arg(tool_name, args.source_code)?;
    let decision = DEFAULT_CLASSIFIER.classify(&source);
    let gate = decision.gate(session);
    let (gate_decision, blocked_reason, step_up_target) = gate_decision_json(&gate);
    if args.execute && !matches!(gate, LevelDecision::Allow) {
        return Err(write_not_started(execute_gate_error(
            &decision, gate, session,
        )));
    }
    let upper_source = source.trim_start().to_ascii_uppercase();
    if upper_source.starts_with("CREATE TABLE ")
        || upper_source.starts_with("CREATE OR REPLACE TABLE ")
    {
        return Err(not_editionable_error("TABLE"));
    }
    let detected = detect_create_or_replace_object(cx, conn, &source).await;
    let proof = compile_parse_closure::prepare(
        ctx.profile_classifier,
        cx,
        conn,
        ctx.catalog_cache,
        ctx.session,
        &source,
    )
    .await;
    proof
        .require_compile_parse_closure(&source)
        .map_err(|error| {
            if args.execute && args.confirm.is_some() {
                compile_parse_closure::stale()
            } else {
                error
            }
        })?;
    let kind = action_kind_for_tool("oracle_create_or_replace", OperatingLevel::Ddl, 0)?;
    let envelope = ddl_action_material(&source, kind.clone(), args.timeout_seconds);
    let request_digest = ActionEnvelopeV1::statement_digest(&envelope);
    let action_material = proof.bind_material(envelope);
    // Apply delegates to execute_sql, which performs both fresh fact checks.
    // This snapshot is needed only for the preview's signed binding.
    let bound_impact = if !args.execute && matches!(gate, LevelDecision::Allow) {
        BoundImpact::capture(
            FactProbeContext {
                is_preview: !args.execute,
                ..ctx.fact_probe()
            },
            &source,
            &action_material,
            &[],
            None,
            None,
            proof.compile_parse_digest(),
        )
        .await?
    } else {
        BoundImpact::unobserved(&source, &action_material, ctx.impact_generations)
    };
    let mut bound_impact = if !args.execute && matches!(gate, LevelDecision::Allow) {
        Box::pin(bound_impact.prepare_action(
            ctx.fact_probe(),
            &source,
            kind.clone(),
            None,
            impact_grants::ApprovalMode {
                commit: true,
                hold: false,
                non_transactional: false,
            },
        ))
        .await?
    } else {
        bound_impact
    };
    let approval = if !args.execute && matches!(gate, LevelDecision::Allow) {
        bound_impact.material.execute_envelope = Some((kind, request_digest));
        Some(bound_impact.approval()?)
    } else {
        None
    };

    let confirm = match (args.execute, decision.required_level, &gate) {
        (false, Some(level), LevelDecision::Allow) if level >= OperatingLevel::Ddl => {
            Some(issue_confirmation_grant(
                ctx.execute_grants,
                ctx.grant_binding,
                active_profile,
                approval
                    .as_ref()
                    .expect("allowed action checked its decisive facts"),
                level,
            ))
        }
        _ => None,
    };

    if !args.execute {
        let preview = json!({
            "applied": false,
            "preview": true,
            "source_preview": source_preview_json(&source, 500),
            "detected_object": detected_object_json(detected.as_ref()),
            "danger": decision.danger,
            "required_level": decision.required_level,
            "session_level": session.effective_level(),
            "profile_ceiling": session.effective_ceiling(),
            "gate_decision": gate_decision,
            "blocked_reason": blocked_reason,
            "step_up_target": step_up_target,
            "reason": decision.reason,
            "confirmation": confirmation_block(
                "oracle_create_or_replace",
                confirm.as_deref(),
                Some("Pass confirm only when you intend to apply this exact CREATE OR REPLACE statement on this active profile."),
            ),
            "next_actions": create_or_replace_next_actions(
                &gate,
                &source,
                decision.required_level,
                confirm.as_deref(),
            ),
        });
        let mut preview = preview;
        bound_impact.attach(&mut preview);
        if !matches!(gate, LevelDecision::Allow)
            && let Some(object) = detected.as_ref()
        {
            let stored = impact::read_stored_unit(
                cx,
                conn,
                &object.owner,
                &object.name,
                &object.object_type,
                tool_name,
            )
            .await;
            impact::attach_source_impact(
                &mut preview,
                &object.object_type,
                &impact::SourceChange {
                    before: stored.source(),
                    after: Some(&source),
                },
                Some(impact::SourceImpactCatalog {
                    cx,
                    conn,
                    owner: &object.owner,
                    name: &object.name,
                    object_type: &object.object_type,
                }),
            )
            .await;
        }
        proof.attach_compile_parse_binding(&mut preview);
        return Ok(preview);
    }

    if !matches!(gate, LevelDecision::Allow) {
        return Err(execute_gate_error(&decision, gate, session));
    }
    let diagnostic_quarantine = ctx.quarantine;
    let mut executed = execute_sql(
        ctx,
        // This typed path issued a CreateOrReplace grant even when entered
        // through deploy_ddl. Consume the same action and attribute its audit
        // to that action; deploy_ddl's generic DDL branch remains separate.
        "oracle_create_or_replace",
        ddl_execute_args(source.clone(), args.confirm, args.timeout_seconds),
    )
    .await?;
    let include_errors = args.include_errors.unwrap_or(true);
    if let Value::Object(map) = &mut executed {
        map.insert("applied".to_owned(), json!(true));
        map.insert("preview".to_owned(), json!(false));
        map.insert(
            "detected_object".to_owned(),
            detected_object_json(detected.as_ref()),
        );
        if include_errors {
            if let Some(hint) = detected.as_ref() {
                let diagnostics = async {
                    dispatch_checkpoint(
                        cx,
                        "oraclemcp.dispatch.create_or_replace.compile_errors.before",
                    )?;
                    let errors = match compile_errors(
                        cx,
                        conn,
                        &hint.owner,
                        Some(&hint.name),
                        MAX_METADATA_MAX_ROWS,
                    )
                    .await
                    {
                        Ok(errors) => errors,
                        Err(err) => {
                            quarantine_uncertain_optional_diagnostic(
                                diagnostic_quarantine,
                                "CREATE OR REPLACE compile diagnostics",
                                AuditOutcome::Succeeded,
                                &err,
                            );
                            return Err(DbError::into_envelope(err));
                        }
                    };
                    dispatch_checkpoint(
                        cx,
                        "oraclemcp.dispatch.create_or_replace.compile_errors.after",
                    )?;
                    Ok::<_, ErrorEnvelope>(errors)
                }
                .await;
                match diagnostics {
                    Ok(errors) => {
                        map.insert("errors".to_owned(), rows_to_json(&errors));
                        map.insert("error_count".to_owned(), json!(errors.len()));
                    }
                    Err(err) => {
                        map.insert("errors".to_owned(), Value::Null);
                        map.insert("error_count".to_owned(), Value::Null);
                        map.insert(
                            "diagnostics_unavailable".to_owned(),
                            json!(format!(
                                "compile diagnostics unavailable after CREATE OR REPLACE commit: {}",
                                err.message
                            )),
                        );
                    }
                }
            } else {
                map.insert("errors".to_owned(), Value::Null);
                map.insert("error_count".to_owned(), Value::Null);
                map.insert(
                    "error_lookup_note".to_owned(),
                    json!("object name could not be inferred from the source"),
                );
            }
        }
    }
    Ok(executed)
}

fn ddl_execute_args(
    sql: String,
    confirm: Option<String>,
    timeout_seconds: Option<u64>,
) -> ExecuteArgs {
    ExecuteArgs {
        rollback_from_commit_preview: false,
        sql,
        binds: Vec::new(),
        commit: true,
        hold: false,
        confirm,
        scoped_grant: None,
        capture_dbms_output: false,
        dbms_output_max_lines: None,
        dbms_output_max_chars: None,
        timeout_seconds,
    }
}

fn deploys_source(ddl: &str) -> bool {
    ddl.trim_start()
        .to_ascii_uppercase()
        .starts_with("CREATE OR REPLACE ")
}

async fn deploy_ddl(ctx: DbToolCtx<'_>, args: DeployDdlArgs) -> Result<Value, ErrorEnvelope> {
    let timeout_seconds = args.timeout_seconds;
    let completion = if args.execute {
        CompletionPolicy::PreserveSuccessfulEffect
    } else {
        CompletionPolicy::EnforceDeadlineAfterBody
    };
    with_call_timeout(
        ctx.cx,
        ctx.conn,
        ctx.quarantine,
        ctx.request_budget.clone(),
        timeout_seconds,
        completion,
        || Box::pin(deploy_ddl_inner(ctx, args)),
    )
    .await
}

async fn deploy_ddl_inner(ctx: DbToolCtx<'_>, args: DeployDdlArgs) -> Result<Value, ErrorEnvelope> {
    let session = ctx.session;
    let ddl = required_non_empty_arg("deploy_ddl", "ddl", args.ddl)?;
    let deploy_name = non_empty_arg(args.name);
    let wait_seconds = args.wait_seconds.unwrap_or(0);
    if deploys_source(&ddl) {
        let mut out = create_or_replace(
            ctx,
            "deploy_ddl",
            CreateOrReplaceArgs {
                source_code: Some(ddl),
                execute: args.execute,
                confirm: args.confirm,
                include_errors: args.include_errors,
                timeout_seconds: args.timeout_seconds,
            },
        )
        .await?;
        if let Value::Object(map) = &mut out {
            map.insert("deploy_name".to_owned(), json!(deploy_name));
            map.insert("wait_seconds".to_owned(), json!(wait_seconds));
            map.insert("compatibility_tool".to_owned(), json!("deploy_ddl"));
        }
        return Ok(out);
    }

    let decision = DEFAULT_CLASSIFIER.classify(&ddl);
    let required_level = decision.required_level.ok_or_else(|| {
        ErrorEnvelope::new(
            ErrorClass::ForbiddenStatement,
            format!(
                "statement is forbidden by the SQL classifier: {}",
                decision.reason
            ),
        )
    })?;
    if required_level < OperatingLevel::Ddl {
        return Err(invalid_args(
            "deploy_ddl is for DDL statements; use oracle_preview_sql/oracle_execute for DML",
        )
        .with_suggested_tool("oracle_preview_sql"));
    }

    if !args.execute {
        let proof = compile_parse_closure::prepare(
            ctx.profile_classifier,
            ctx.cx,
            ctx.conn,
            ctx.catalog_cache,
            ctx.session,
            &ddl,
        )
        .await;
        let mut preview = preview_sql(
            &PreviewSqlArgs {
                sql: ddl.clone(),
                binds: Vec::new(),
                commit: true,
                hold: false,
                scoped_grant: None,
                capture_dbms_output: false,
                dbms_output_max_lines: None,
                dbms_output_max_chars: None,
                timeout_seconds: args.timeout_seconds,
            },
            session,
            ctx.execute_grants,
            ctx.fact_probe(),
            &proof,
            None,
        )
        .await?;
        if let Value::Object(map) = &mut preview {
            map.insert("preview".to_owned(), json!(true));
            map.insert("applied".to_owned(), json!(false));
            map.insert("deploy_name".to_owned(), json!(deploy_name));
            map.insert("wait_seconds".to_owned(), json!(wait_seconds));
            map.insert("source_preview".to_owned(), source_preview_json(&ddl, 500));
            map.insert("compatibility_tool".to_owned(), json!("deploy_ddl"));
            if let Some(confirm) = map
                .get("execute_confirmation")
                .and_then(|v| v.get("confirm"))
                .and_then(Value::as_str)
                .map(str::to_owned)
            {
                map.insert(
                    "confirmation".to_owned(),
                    json!({
                        "tool": "deploy_ddl",
                        "execute": true,
                        "confirm": confirm,
                        "note": "Pass confirm only when you intend to apply this exact DDL statement on this active profile."
                    }),
                );
            }
        }
        impact::attach_ddl_source_impact(&mut preview, ctx.cx, ctx.conn, &ddl, "deploy_ddl").await;
        return Ok(preview);
    }

    let mut out = execute_sql(
        ctx,
        "deploy_ddl",
        ddl_execute_args(ddl, args.confirm, args.timeout_seconds),
    )
    .await?;
    if let Value::Object(map) = &mut out {
        map.insert("applied".to_owned(), json!(true));
        map.insert("preview".to_owned(), json!(false));
        map.insert("deploy_name".to_owned(), json!(deploy_name));
        map.insert("wait_seconds".to_owned(), json!(wait_seconds));
        map.insert("compatibility_tool".to_owned(), json!("deploy_ddl"));
    }
    Ok(out)
}

async fn preview_sql(
    args: &PreviewSqlArgs,
    session: &SessionLevelState,
    grants: &ExecGrantStore,
    fact_context: FactProbeContext<'_>,
    proof: &compile_parse_closure::PreparedSqlProof,
    dml_impact: Option<&impact::PreparedDmlImpact>,
) -> Result<Value, ErrorEnvelope> {
    let fact_context = FactProbeContext {
        is_preview: true,
        ..fact_context
    };
    let binding = fact_context.binding;
    let sql_policy = fact_context.policy;
    let current_schema = fact_context.current_schema;
    let sql = args.sql.as_str();
    let active_profile = proof.active_profile();
    // Previewing never admits or executes SQL. Mirror the read path's explicit
    // text precheck so an ordinary read remains previewable; any later execute
    // still re-enters the strict execution gate, and oracle_query still binds
    // live semantic purity before its own effect.
    let base = proof.precheck.classify(sql);
    if base.danger != DangerLevel::Forbidden {
        proof.require_compile_parse_closure(sql)?;
        proof.require_readonly_routine_closures(sql)?;
    }
    // Arc N runs at PREVIEW too, and it has to: the grant is minted here, at the
    // required level. If a policy floor raised that level and preview did not know
    // it, the grant would be issued below the bar and refused at execute — the
    // agent could never obtain a usable one. A denied statement mints NOTHING.
    let admission = match apply_preview_sql_policy(
        sql_policy,
        current_schema,
        binding,
        &proof.precheck,
        &base,
        sql,
    ) {
        PolicyGate::Denied(denial) => {
            return Ok(json!({
                "danger": base.danger,
                "required_level": base.required_level,
                "allowed_on_read_only": false,
                "session_level": session.effective_level(),
                "profile_ceiling": session.effective_ceiling(),
                "protected": session.is_protected(),
                "gate_decision": "blocked",
                "blocked_reason": {
                    "type": "policy_denied",
                    "reason": denial.reason.as_str(),
                    "matched_rule_ids": denial.matched_rule_ids,
                },
                "step_up_target": Value::Null,
                "objects_affected": base.objects_affected,
                "reason": format!(
                    "the active profile's SQL policy denied this statement ({})",
                    denial.reason.as_str()
                ),
                "reason_category": base.reason_category,
                "safe_alternative": Value::Null,
                // No grant: previewing a statement the policy forbids must not
                // hand out authority to run it.
                "execute_confirmation": Value::Null,
                "next_actions": Value::Array(Vec::new()),
                "policy": denial.attachment(),
            }));
        }
        PolicyGate::Admitted(admission) => *admission,
    };
    let decision = admission.effective_decision.clone();
    let policy_attachment = admission.attachment.clone();
    // The composed level: the classifier's, raised by any policy floor.
    let required_level = decision
        .required_level
        .map(|level| level.max(admission.required_level));
    let gate = match required_level {
        Some(level) => session.evaluate(Some(level)),
        None => decision.gate(session),
    };
    if matches!(gate, LevelDecision::Allow) {
        served_classifier::require_no_unproven_routine(
            fact_context.cx,
            fact_context.conn,
            fact_context.quarantine,
            sql,
        )
        .await?;
    }
    let (gate_decision, blocked_reason, step_up_target) = match gate {
        LevelDecision::Allow => ("allow", Value::Null, Value::Null),
        LevelDecision::RequireStepUp { target } => ("require_step_up", Value::Null, json!(target)),
        LevelDecision::Blocked { reason } => {
            let reason = match reason {
                oraclemcp_guard::BlockReason::Forbidden => {
                    json!({ "type": "forbidden" })
                }
                oraclemcp_guard::BlockReason::ExceedsCeiling { required, ceiling } => {
                    json!({
                        "type": "exceeds_ceiling",
                        "required": required,
                        "ceiling": ceiling,
                    })
                }
                _ => json!({ "type": "unknown" }),
            };
            ("blocked", reason, Value::Null)
        }
        _ => ("unknown", Value::Null, Value::Null),
    };
    let typed_binds = args
        .binds
        .iter()
        .map(json_to_bind)
        .collect::<Result<Vec<_>, _>>()?;
    let mut bound_impact = None;
    let execute_confirm = match (required_level, &gate) {
        (Some(level), LevelDecision::Allow) if level > OperatingLevel::ReadOnly => {
            if decision.query_effect_requires_fetch {
                None
            } else {
                grants.purge_expired();
                let kind = action_kind_for_tool(
                    "oracle_preview_sql",
                    decision.required_level.unwrap_or(level),
                    0,
                )?;
                let envelope = args.execution_material(&typed_binds, kind.clone());
                let request_digest = ActionEnvelopeV1::statement_digest(&envelope);
                let material = proof.bind_material(envelope);
                let captured = BoundImpact::capture(
                    fact_context,
                    sql,
                    &material,
                    &typed_binds,
                    Some(&admission),
                    args.scoped_grant.as_deref(),
                    proof.compile_parse_digest(),
                )
                .await?;
                let captured = captured.with_routine_calls(proof, sql);
                let mut captured = Box::pin(captured.prepare_action(
                    fact_context,
                    sql,
                    kind.clone(),
                    dml_impact,
                    impact_grants::ApprovalMode {
                        commit: args.commit,
                        hold: args.hold,
                        non_transactional: decision.non_transactional_effect,
                    },
                ))
                .await?;
                captured.material.execute_envelope = Some((kind, request_digest));
                let approval = captured.approval()?;
                let confirm =
                    issue_confirmation_grant(grants, binding, active_profile, &approval, level);
                bound_impact = Some(captured);
                Some(confirm)
            }
        }
        _ => None,
    };

    let mut preview = json!({
        "danger": decision.danger,
        "required_level": required_level,
        "allowed_on_read_only": matches!(
            decision.gate(&SessionLevelState::new(OperatingLevel::ReadOnly, false)),
            LevelDecision::Allow
        ),
        "session_level": session.effective_level(),
        "profile_ceiling": session.effective_ceiling(),
        "protected": session.is_protected(),
        "gate_decision": gate_decision,
        "blocked_reason": blocked_reason,
        "step_up_target": step_up_target,
        "objects_affected": decision.objects_affected,
        "reason": decision.reason,
        "reason_category": decision.reason_category,
        "safe_alternative": decision.safe_alternative,
        "execute_confirmation": execute_confirmation_json(
            &decision,
            &gate,
            required_level,
            execute_confirm.as_deref(),
            args.commit,
        ),
        "next_actions": preview_next_actions(args, &decision, &gate, execute_confirm.as_deref()),
    });
    if let Some(tightening) = policy_attachment {
        preview["policy"] = tightening;
    }
    if bound_impact.is_none() {
        attach_routine_call_impact(&mut preview, proof, sql);
    }
    proof.attach_compile_parse_binding(&mut preview);
    if let Some(binding) = bound_impact {
        binding.attach(&mut preview);
    }
    Ok(preview)
}

/// Effects of the routines a previewed statement calls (custom tools, routine
/// calls) come from the closures the served engine proved for this profile
/// generation; nothing is analyzed twice. A statement that calls no routine
/// and changes no source has no effect or SAST field. A CREATE OR REPLACE
/// preview replaces both with its source change afterwards.
fn attach_routine_call_impact(
    preview: &mut Value,
    proof: &served_classifier::PreparedClassifier,
    sql: &str,
) {
    let Some(fields) = preview.as_object_mut() else {
        return;
    };
    let mut impact = fields
        .get("impact")
        .and_then(|value| serde_json::from_value::<ImpactV1>(value.clone()).ok())
        .unwrap_or_default();
    impact.sast = oraclemcp_guard::FieldStatus::NotApplicable {
        reason: oraclemcp_guard::NotApplicableReason::NoSource,
    };
    impact.effects = match proof.call_effects(sql) {
        None => oraclemcp_guard::FieldStatus::NotApplicable {
            reason: oraclemcp_guard::NotApplicableReason::NoSource,
        },
        Some(calls) => routine_call_effects_status(&calls),
    };
    if let Ok(value) = serde_json::to_value(impact) {
        fields.insert("impact".to_owned(), value);
    }
}

#[cfg(feature = "plsql-intelligence")]
fn routine_call_effects_status(
    calls: &served_classifier::CallEffects,
) -> oraclemcp_guard::FieldStatus<Value> {
    use std::fmt::Write;
    let mut after = oraclemcp_guard::RoutineEffectsV1::default();
    for (_, effects) in &calls.calls {
        after = after.union(effects);
    }
    if !calls.unknown_reasons.is_empty() {
        after = after.union(&oraclemcp_guard::RoutineEffectsV1::new([
            oraclemcp_guard::RoutineEffect::Unknown,
        ]));
    }
    let names = |effects: &oraclemcp_guard::RoutineEffectsV1| {
        Value::Array(
            effects
                .iter()
                .filter_map(|effect| serde_json::to_value(effect).ok())
                .collect(),
        )
    };
    let mut digest = String::new();
    for byte in crate::plsql_tools::sast_ruleset_digest() {
        let _ = write!(digest, "{byte:02x}");
    }
    oraclemcp_guard::FieldStatus::Computed {
        value: json!({
            "contract": "RoutineEffectsV1",
            "kind": "routine_calls",
            "calls": calls.calls.iter().map(|(routine, effects)| {
                json!({"routine": routine, "effects": names(effects)})
            }).collect::<Vec<_>>(),
            // A call changes no source: there is no stored side to diff.
            "before": Value::Null,
            "before_status": "not_applicable",
            "after": names(&after),
            "added": Value::Null,
            "removed": Value::Null,
            "unknown_reasons": {"before": [], "after": calls.unknown_reasons},
            "engine_version": crate::plsql_tools::ENGINE_VERSION,
            "ruleset_digest": digest,
        }),
    }
}

#[cfg(not(feature = "plsql-intelligence"))]
fn routine_call_effects_status(
    calls: &served_classifier::CallEffects,
) -> oraclemcp_guard::FieldStatus<Value> {
    let _ = (&calls.calls, &calls.unknown_reasons);
    oraclemcp_guard::FieldStatus::Unavailable {
        reason: oraclemcp_guard::UnavailableReason::EngineNotWired,
    }
}

fn connection_info_json(
    active_profile: Option<String>,
    info: Result<OracleConnectionInfo, DbError>,
    local_transport: bool,
) -> Value {
    match info {
        Ok(info) => json!({
            "metadata_cache_key": metadata_cache_key_json(active_profile.as_deref(), &info),
            "active_profile": active_profile,
            "connected": true,
            "connection": connection_info_for_transport(&info, local_transport),
        }),
        Err(err) => {
            let mut next_actions = vec![json!({
                "intent": "inspect_profiles",
                "tool": "oracle_list_profiles",
                "args": {},
            })];
            let doctor_args = match active_profile.as_deref() {
                Some(profile) => json!(["--json", "doctor", "--online", "--profile", profile]),
                None => json!(["--json", "doctor"]),
            };
            next_actions.push(json!({
                "intent": "run_cli_doctor",
                "command": "oraclemcp",
                "args": doctor_args,
            }));

            let connection_error = err
                .into_envelope()
                .with_suggested_tool("oracle_list_profiles")
                .with_next_step(
                    "inspect configured profiles with oracle_list_profiles, then run the listed doctor command for connection diagnostics",
                );

            json!({
                "active_profile": active_profile,
                "connected": false,
                "connection": Value::Null,
                "connection_error": connection_error.to_json(),
                "next_actions": next_actions,
            })
        }
    }
}

fn connection_info_for_transport(info: &OracleConnectionInfo, local_transport: bool) -> Value {
    let mut connection =
        serde_json::to_value(info.redacted()).expect("redacted connection info serializes");
    if let Some(fields) = connection.as_object_mut() {
        // Keep the original fields for clients that already consume them, and
        // group an explicitly labelled copy so database state cannot be read
        // as the MCP profile's granted operating level.
        fields.insert(
            "database_state".to_owned(),
            json!({
                "database_role": info.database_role,
                "open_mode": info.open_mode,
                "read_only": info.read_only,
                "read_only_reason": info.read_only_reason,
            }),
        );
        if local_transport {
            fields.insert("current_schema".to_owned(), json!(info.current_schema));
            fields.insert("service_name".to_owned(), json!(info.service_name));
            if let Some(redacted_fields) = fields
                .get_mut("redacted_fields")
                .and_then(Value::as_array_mut)
            {
                redacted_fields.retain(|field| {
                    !matches!(field.as_str(), Some("current_schema" | "service_name"))
                });
            }
        }
    }
    connection
}

fn effective_access_json(session: &SessionLevelState) -> Value {
    let operating_level = session.effective_level();
    json!({
        "operating_level": operating_level.as_str(),
        "max_level": session.max_level().as_str(),
        "protected": session.is_protected(),
        "writes_permitted_now": operating_level > OperatingLevel::ReadOnly,
    })
}

async fn connection_strategy_json(cx: &Cx, conn: &dyn OracleConnection) -> Value {
    match observe_connection_info(cx, conn).await {
        Ok(info) => json!({
            "connected": true,
            "strategy": info.connection_strategy,
            "pool_open_connections": info.pool_open_connections,
        }),
        Err(err) => json!({
            "connected": false,
            "connection_error": err.into_envelope(),
        }),
    }
}

impl ToolDispatch for OracleDispatcher {
    fn request_timeout_ceiling(&self) -> Result<Duration, ErrorEnvelope> {
        // `None` is the operator's driver-call-timeout opt-out; the documented
        // whole-request safety default remains active. A poisoned policy lock
        // fails before the lane polls any dispatcher work.
        Ok(self.request_timeout()?.unwrap_or(DEFAULT_REQUEST_TIMEOUT))
    }

    fn dispatch<'a>(
        &'a self,
        cx: &'a Cx,
        context: DispatchContext<'a>,
        name: &'a str,
        args: Value,
    ) -> DispatchFuture<'a> {
        Box::pin(async move {
            if cx.checkpoint().is_err() {
                return Outcome::Cancelled(
                    cx.cancel_reason().unwrap_or_else(CancelReason::timeout),
                );
            }
            let refusal_args = args.clone();
            let refusal_recorded = std::cell::Cell::new(false);
            let result = self
                .dispatch_with_cx_inner(cx, context, name, args, &refusal_recorded)
                .await;
            if !refusal_recorded.get() {
                self.append_guard_refusal_from_result(context, name, &refusal_args, &result);
            }
            let terminal_result = match &result {
                Ok(value) => response_reports_terminal_effect(name, value),
                Err(error) => {
                    error_reports_terminal_effect(error)
                        || self.connection_quarantine().ok().flatten().is_some()
                }
            };
            if cx.is_cancel_requested() && !terminal_result {
                Outcome::Cancelled(cx.cancel_reason().unwrap_or_else(CancelReason::timeout))
            } else {
                result.into()
            }
        })
    }

    fn dispatch_stream<'a>(
        &'a self,
        cx: &'a Cx,
        context: DispatchContext<'a>,
        name: &'a str,
        args: Value,
        frames: ToolStreamSender,
    ) -> DispatchFuture<'a> {
        Box::pin(async move {
            if cx.checkpoint().is_err() {
                return Outcome::Cancelled(
                    cx.cancel_reason().unwrap_or_else(CancelReason::timeout),
                );
            }
            let refusal_args = args.clone();
            let refusal_recorded = std::cell::Cell::new(false);
            let result = if canonical_tool_name(name) == "oracle_query" {
                async {
                    let (args, notes) = normalize_call_args(name, args)?;
                    let value = GuardedReadExecutor::new(self)
                        .dispatch_query_stream_with_cx(cx, context, name, args, frames)
                        .await?;
                    attach_argument_deprecations(value, notes)
                }
                .await
            } else {
                self.dispatch_with_cx_inner(cx, context, name, args, &refusal_recorded)
                    .await
            };
            if !refusal_recorded.get() {
                self.append_guard_refusal_from_result(context, name, &refusal_args, &result);
            }
            let terminal_result = match &result {
                Ok(value) => response_reports_terminal_effect(name, value),
                Err(error) => {
                    error_reports_terminal_effect(error)
                        || self.connection_quarantine().ok().flatten().is_some()
                }
            };
            if cx.is_cancel_requested() && !terminal_result {
                Outcome::Cancelled(cx.cancel_reason().unwrap_or_else(CancelReason::timeout))
            } else {
                result.into()
            }
        })
    }

    fn close<'a>(&'a self, cx: &'a Cx, reason: DispatchCloseReason) -> DispatchCloseFuture<'a> {
        Box::pin(async move { self.close_with_cx(reason, cx).await })
    }

    fn mcp_surface_state<'a>(
        &'a self,
        cx: &'a Cx,
        context: DispatchContext<'a>,
        detail: McpSurfaceDetail,
    ) -> McpSurfaceFuture<'a> {
        Box::pin(async move {
            if cx.checkpoint().is_err() {
                return Outcome::Cancelled(
                    cx.cancel_reason().unwrap_or_else(CancelReason::timeout),
                );
            }
            match self.surface_state_with_cx(cx, context, detail).await {
                Ok(surface) => Outcome::Ok(Some(surface)),
                Err(envelope) => Outcome::Err(envelope),
            }
        })
    }

    fn service_state_pdb_identity<'a>(
        &'a self,
        cx: &'a Cx,
        _context: DispatchContext<'a>,
    ) -> oraclemcp_core::server::PdbIdentityScopeFuture<'a> {
        Box::pin(async move {
            let Ok(state) = self.state.lock(cx).await else {
                return PdbIdentityScope::LocalOnly {
                    observation: oraclemcp_db::PdbIdentityObservation::Unreadable,
                };
            };
            read_pdb_identity_scope(cx, state.conn.as_ref()).await
        })
    }
}

/// Canonical export ownership copied out of the request context before the
/// dispatcher borrows its connection state across the async query path.
struct QueryExportAccess {
    principal_key: String,
    scopes: Option<Vec<String>>,
}

/// Runtime inputs for a prepared `oracle_query` execution. Kept bundled so the
/// read handler signature stays small as cross-cutting controls are added.
struct PreparedQueryRuntime<'a> {
    conn: &'a dyn OracleConnection,
    catalog_cache: &'a OracleCatalogResolverCache,
    request_budget: RequestBudget,
    active_profile: Option<String>,
    export_access: QueryExportAccess,
    request_subject: AuditSubject,
}

struct QueryRowStreamPlan {
    stream: QueryRowStream,
    columns: Vec<String>,
    cursor_sql: String,
    active_profile: Option<String>,
    start_offset: usize,
    serialize_opts: SerializeOptions,
    request_budget: RequestBudget,
}

enum QueryStreamDelivery {
    Rows(Box<QueryRowStreamPlan>),
    Chunked(Value),
}

impl OracleDispatcher {
    fn stream_db_error_envelope(&self, err: DbError) -> ErrorEnvelope {
        let uncertain = err.is_uncertain_session_state();
        let message = err.to_string();
        if uncertain
            && let Err(envelope) = mark_connection_quarantined_recoverable(
                &self.quarantine,
                AuditOutcome::UnknownDiscarded,
                message,
            )
        {
            return envelope;
        }
        DbError::into_envelope(err)
    }

    /// Synchronous concrete dispatch used by focused dispatcher tests and the
    /// non-Cx convenience callers. Builds a one-shot current-thread Asupersync
    /// runtime to drive the now-async dispatch and obtain a request `Cx`.
    pub fn dispatch(&self, name: &str, args: Value) -> Result<Value, ErrorEnvelope> {
        self.dispatch_blocking(DispatchContext::default(), name, args)
    }

    /// Synchronous concrete dispatch with an explicit Asupersync cancellation
    /// context. DB-backed tool arms classify/gate input before calling Cx-aware
    /// DB methods.
    pub fn dispatch_with_cx(
        &self,
        cx: &Cx,
        name: &str,
        args: Value,
    ) -> Result<Value, ErrorEnvelope> {
        // Drive the async body to completion on a one-shot current-thread
        // runtime, but thread the CALLER's `cx` (clone) through — its
        // cancellation/budget state is the contract the dispatch must honor (a
        // fresh runtime's ambient Cx would lose a pre-cancelled request).
        let caller_cx = cx.clone();
        let refusal_args = args.clone();
        // block-on-boundary: sync->async dispatch ENTRY shim (not the per-call
        // DB round-trip path). The server's real entry is the async
        // `ToolDispatch::dispatch` which is `.await`-ed on the dispatch runtime;
        // this sync wrapper exists only for non-server/test callers.
        // A reactor is required for the async `oracledb` driver's socket I/O
        // (release-gre.16).
        let reactor = asupersync::runtime::reactor::create_reactor()
            .expect("native reactor for dispatch I/O");
        asupersync::runtime::RuntimeBuilder::current_thread()
            .with_reactor(reactor)
            .build()
            .expect("current-thread runtime")
            // block-on-boundary: one-shot dispatch ENTRY runtime (release-gre.16).
            .block_on(async move {
                let refusal_recorded = std::cell::Cell::new(false);
                let result = self
                    .dispatch_with_cx_inner(
                        &caller_cx,
                        DispatchContext::default(),
                        name,
                        args,
                        &refusal_recorded,
                    )
                    .await;
                if !refusal_recorded.get() {
                    self.append_guard_refusal_from_result(
                        DispatchContext::default(),
                        name,
                        &refusal_args,
                        &result,
                    );
                }
                result
            })
    }

    /// Synchronous concrete dispatch with a transport authorization context.
    pub fn dispatch_with_context(
        &self,
        name: &str,
        args: Value,
        context: DispatchContext<'_>,
    ) -> Result<Value, ErrorEnvelope> {
        self.dispatch_blocking(context, name, args)
    }

    /// Drive the async dispatch to completion on a one-shot current-thread
    /// runtime, supplying the installed request `Cx`.
    fn dispatch_blocking(
        &self,
        context: DispatchContext<'_>,
        name: &str,
        args: Value,
    ) -> Result<Value, ErrorEnvelope> {
        // block-on-boundary: sync->async dispatch ENTRY shim (not the per-call
        // DB round-trip path); see `dispatch_with_cx`.
        // A reactor is required for the async `oracledb` driver's socket I/O
        // (release-gre.16).
        let reactor = asupersync::runtime::reactor::create_reactor()
            .expect("native reactor for dispatch I/O");
        let refusal_args = args.clone();
        asupersync::runtime::RuntimeBuilder::current_thread()
            .with_reactor(reactor)
            .build()
            .expect("current-thread runtime")
            // block-on-boundary: one-shot dispatch ENTRY runtime (release-gre.16).
            .block_on(async move {
                let cx = Cx::current().expect("block_on installs a request Cx");
                let refusal_recorded = std::cell::Cell::new(false);
                let result = self
                    .dispatch_with_cx_inner(&cx, context, name, args, &refusal_recorded)
                    .await;
                if !refusal_recorded.get() {
                    self.append_guard_refusal_from_result(context, name, &refusal_args, &result);
                }
                result
            })
    }

    async fn close_with_cx(
        &self,
        reason: DispatchCloseReason,
        cx: &Cx,
    ) -> Result<(), ErrorEnvelope> {
        let mut state = self.state.lock(cx).await.map_err(|_| {
            ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
        })?;
        if let Some(staging) = &self.edition_staging {
            staging.close(cx).await;
        }
        let active_profile = state.active_profile.clone();
        let subject = self.default_audit_subject.clone();
        state.level.drop_elevation();
        state.grant_generation = state.grant_generation.saturating_add(1);
        state.execute_grants.clear();
        state.pending_scopes.clear();
        state.scoped_grants.revoke_all();
        state.execute_approved_tokens.clear();
        state.patch_previews.clear();
        state
            .catalog_cache
            .invalidate(CatalogInvalidation::Reconnect);
        state.read_only_backstop.reset();

        if reason == DispatchCloseReason::RequestFinalizationTimeout {
            // The command's own terminal-finalization grace already expired.
            // Record the known-unknown outcome before attempting any more
            // Oracle I/O: a hung describe or rollback must not consume the
            // lane-close budget and erase the durable lifecycle evidence.
            let message =
                "request terminal finalization timed out; the lane was discarded and the database outcome requires verification"
                    .to_owned();
            mark_connection_quarantined(&self.quarantine, AuditOutcome::UnknownDiscarded, message)?;
            emit_lease_event("lease.expired", "request_finalization_timeout");
            state.profile_generation.take();
            let unavailable_evidence = self
                .auditor
                .as_ref()
                .map(|_| DbEvidence::unavailable("request_finalization_timeout"));
            let audit_result = append_lifecycle_audit(
                self.auditor.as_deref(),
                &subject,
                unavailable_evidence.as_ref(),
                reason,
                AuditOutcome::UnknownDiscarded,
            );
            let rollback_result = rollback_conn_cleanup(cx, state.conn.as_ref()).await;
            match rollback_result {
                Ok(()) => tracing::info!(
                    close_reason = reason.as_str(),
                    active_profile = active_profile.as_deref().unwrap_or(""),
                    outcome = audit_outcome_label(AuditOutcome::UnknownDiscarded),
                    "bounded rollback completed after finalization timeout; prior DDL or commit remains outcome-unknown"
                ),
                Err(error) => {
                    mark_connection_quarantined(
                        &self.quarantine,
                        AuditOutcome::UnknownDiscarded,
                        format!(
                            "bounded rollback after request finalization timeout also failed: {error}"
                        ),
                    )?;
                    tracing::warn!(
                        close_reason = reason.as_str(),
                        active_profile = active_profile.as_deref().unwrap_or(""),
                        error = %error,
                        "bounded rollback failed after finalization timeout"
                    );
                }
            }
            audit_result?;
            close_retired_connections(
                cx,
                state.conn.as_ref(),
                state.stateless_conn.as_deref(),
                "request_finalization_timeout",
            )
            .await;
            return Ok(());
        }

        let db_evidence =
            collect_audit_db_evidence(cx, self.auditor.as_deref(), state.conn.as_ref()).await;
        let rollback_result = rollback_conn_cleanup(cx, state.conn.as_ref()).await;
        let outcome = match rollback_result {
            Ok(()) => AuditOutcome::RolledBack,
            Err(err) => {
                mark_connection_quarantined(
                    &self.quarantine,
                    AuditOutcome::UnknownDiscarded,
                    format!(
                        "lane close rollback failed for reason {}: {err}",
                        reason.as_str()
                    ),
                )?;
                AuditOutcome::UnknownDiscarded
            }
        };
        // Closing the lane is the lifecycle point at which its exact profile
        // generation stops contributing to drain diagnostics/refcounts.
        state.profile_generation.take();

        append_lifecycle_audit(
            self.auditor.as_deref(),
            &subject,
            db_evidence.as_ref(),
            reason,
            outcome,
        )?;

        close_retired_connections(
            cx,
            state.conn.as_ref(),
            state.stateless_conn.as_deref(),
            reason.as_str(),
        )
        .await;

        tracing::info!(
            close_reason = reason.as_str(),
            active_profile = active_profile.as_deref().unwrap_or(""),
            outcome = audit_outcome_label(outcome),
            "stateful Oracle dispatcher lifecycle cleanup completed"
        );
        Ok(())
    }

    async fn surface_state_with_cx(
        &self,
        cx: &Cx,
        context: DispatchContext<'_>,
        detail: McpSurfaceDetail,
    ) -> Result<McpSurfaceState, ErrorEnvelope> {
        let mut state = self.state.lock(cx).await.map_err(|_| {
            ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
        })?;
        if detail != McpSurfaceDetail::PolicyOnly {
            let budget = RequestBudget::from_call_timeout(cx.now(), self.request_timeout()?);
            Box::pin(self.activate_package_catalog(cx, &mut state, &budget)).await?;
        }
        let scoped_level = scoped_session_level(&state.level, context);
        let active_profile = state.active_profile.clone();
        let mut connection = ConnectionStatus {
            connected: false,
            profile: active_profile.clone(),
            server_version: None,
            read_only_standby: false,
            server_features: None,
        };
        if detail == McpSurfaceDetail::Connection {
            let observed_conn = ReadUncertaintyConn {
                inner: state.conn.as_ref(),
                quarantine: Some(&self.quarantine),
                provenance: ReadQueryProvenance::ServerRead,
            };
            match observe_connection_info(cx, &observed_conn).await {
                Ok(info) => {
                    connection.connected = true;
                    connection.read_only_standby = info.is_read_only_standby();
                    connection.server_version = info.server_version;
                    // K2: additive server-capability block. `describe` populates it only
                    // for a live thin connection, so mocks/degraded backends leave it
                    // `None` and the field is omitted from the report.
                    connection.server_features = info.server_features;
                }
                Err(err) if err.is_uncertain_session_state() => {
                    return Err(DbError::into_envelope(err));
                }
                Err(_) => {}
            }
        }
        Ok(McpSurfaceState {
            current_level: scoped_level.effective_level(),
            effective_ceiling: scoped_level.effective_ceiling(),
            max_level: scoped_level.max_level(),
            protected: scoped_level.is_protected(),
            edition_change_requests: state
                .profile_generation
                .as_ref()
                .is_some_and(ProfileGenerationLease::edition_change_requests_enabled),
            active_profile,
            custom_catalog: state.custom_catalog.snapshot(),
            connection,
        })
    }

    async fn dispatch_with_cx_inner(
        &self,
        cx: &Cx,
        context: DispatchContext<'_>,
        name: &str,
        args: Value,
        refusal_recorded: &std::cell::Cell<bool>,
    ) -> Result<Value, ErrorEnvelope> {
        let (args, notes) = normalize_call_args(name, args)?;
        let response = self
            .dispatch_with_normalized_args(cx, context, name, args, refusal_recorded)
            .await?;
        attach_argument_deprecations(response, notes)
    }

    async fn admit_preview(
        &self,
        cx: &Cx,
        context: DispatchContext<'_>,
        name: &str,
        args: &Value,
    ) -> Result<PreviewAdmission, ErrorEnvelope> {
        use oraclemcp_core::tools::ApprovalAction;
        let tool = canonical_tool_name(name);
        let mut session_level_target = None;
        let static_preview = if tool == "oracle_preview_dml" || tool == "oracle_preview_sql" {
            Some(true)
        } else if tool == "oracle_change_request" {
            Some(matches!(
                parse_args::<change_request::Request>(name, args.clone())?,
                change_request::Request::Open { confirm: None, .. }
                    | change_request::Request::Stage { confirm: None, .. }
            ))
        } else {
            match crate::registry::approval_action(tool) {
                Some(ApprovalAction::GrantCreate) => Some(
                    parse_args::<RequestGrantArgs>(name, args.clone())?.action
                        == GrantAction::Preview,
                ),
                Some(
                    ApprovalAction::CompileObject
                    | ApprovalAction::CreateOrReplace
                    | ApprovalAction::PatchSource,
                ) => Some(args.get("execute").and_then(Value::as_bool) != Some(true)),
                Some(ApprovalAction::SetSessionLevel) => {
                    let parsed: SetSessionLevelArgs = parse_args(name, args.clone())?;
                    session_level_target = if name == "enable_writes" {
                        Some(OperatingLevel::ReadWrite)
                    } else {
                        parsed
                            .level
                            .as_deref()
                            .and_then(|raw| parse_session_level(name, raw).ok())
                    };
                    Some(normalized_session_level_action(name, &parsed) == "preview")
                }
                Some(_) => Some(false),
                // Custom tools cannot use this reserved prefix. Ordinary
                // built-in reads/applies need no preview lock or quota work.
                None if tool.starts_with("oracle_") => Some(false),
                None => None,
            }
        };
        if static_preview == Some(false) {
            return Ok(PreviewAdmission::Settled);
        }
        validate_declared_args(name, args)?;
        validate_json_array_arguments(name, args)?;
        validate_enum_arguments(name, args)?;
        let budget = self.dispatch_request_budget(cx, context)?;
        let mut state = self.state.lock(cx).await.map_err(|error| {
            use asupersync::sync::LockError;
            match error {
                LockError::Cancelled | LockError::TimedOut(_) => DbError::Cancelled(
                    "preview admission cancelled while waiting for lane state".into(),
                )
                .into_envelope(),
                LockError::Poisoned | LockError::PolledAfterCompletion => {
                    ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
                }
            }
        })?;
        if cx.is_cancel_requested() || budget.is_exhausted_at(cx.now()) {
            return Err(
                DbError::Cancelled("preview admission budget exhausted".into()).into_envelope(),
            );
        }
        let preview = static_preview.unwrap_or_else(|| {
            let package = match state.custom_catalog.package_plans.get(tool) {
                Some(plan) => plan
                    .as_ref()
                    .is_ok_and(|plan| plan.required_level > OperatingLevel::ReadOnly),
                None => state.custom_catalog.catalog.pending().iter().any(|signed| {
                    signed.definition().name == tool && signed.definition().routine.is_some()
                }),
            };
            package
                && !["confirm", "confirmation_token"].iter().any(|key| {
                    args.get(*key)
                        .and_then(Value::as_str)
                        .is_some_and(|value| !value.is_empty())
                })
        });
        if !preview {
            return Ok(PreviewAdmission::Settled);
        }
        // klec6: an elevation preview above the effective (profile/OAuth)
        // ceiling can never succeed; the handler answers it with the precise
        // `exceeds_ceiling` gate and mints no confirmation. Charging it would
        // let a budget-exhausted lane hide that non-retryable answer behind a
        // retryable RATE_LIMITED. The lane-generation check still runs, and
        // the handler re-evaluates the ceiling under its own lock and charges
        // the lane if the ceiling was raised in between.
        if let Some(target) = session_level_target
            && target > scoped_session_level(&state.level, context).effective_ceiling()
        {
            charge_preview_bucket(&mut state, context, false)?;
            return Ok(PreviewAdmission::CeilingDeferred { target });
        }
        charge_preview_bucket(&mut state, context, true)?;
        Ok(PreviewAdmission::Settled)
    }

    async fn dispatch_with_normalized_args(
        &self,
        cx: &Cx,
        context: DispatchContext<'_>,
        name: &str,
        args: Value,
        refusal_recorded: &std::cell::Cell<bool>,
    ) -> Result<Value, ErrorEnvelope> {
        let preview_admission = self.admit_preview(cx, context, name, &args).await?;
        let canonical_name = canonical_tool_name(name);
        let preview_sql = args
            .get("sql")
            .or_else(|| args.get("ddl"))
            .or_else(|| args.get("source_code"))
            .and_then(Value::as_str)
            .map(str::to_owned);
        let commit = args.get("commit").and_then(Value::as_bool) == Some(true);
        let hold = args.get("hold").and_then(Value::as_bool) == Some(true);
        let timeout_seconds = args.get("timeout_seconds").and_then(Value::as_u64);
        let can_carry_impact = matches!(
            canonical_name,
            "oracle_preview_sql"
                | "oracle_compile_object"
                | "oracle_create_or_replace"
                | "oracle_patch_source"
        );
        let before_generation = if can_carry_impact {
            let state = self.state.lock(cx).await.map_err(|_| {
                ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
            })?;
            Some((
                state.active_profile.clone(),
                state
                    .profile_generation
                    .as_ref()
                    .map(|lease| (lease.profile().to_owned(), lease.generation())),
            ))
        } else {
            None
        };
        let retry_args = args.clone();
        let mut response = match Box::pin(self.dispatch_with_cx_inner_core(
            cx,
            context,
            name,
            args,
            refusal_recorded,
            preview_admission,
        ))
        .await
        {
            Ok(response) => response,
            Err(error) => {
                let decision = error.statement_outcome.and_then(|outcome| {
                    (canonical_name == "oracle_query")
                        .then(|| retry_decision(outcome, StatementClass::ProvenIdempotentRead))
                });
                if decision == Some(RetryDecision::AutoRetry) {
                    // `ProtocolUnsynchronized` is minted only by the guarded
                    // read executor after it quarantines the failed pinned
                    // wire. The next core dispatch re-leases once before it
                    // reaches Oracle; writes and unproven reads never enter
                    // this branch.
                    match Box::pin(self.dispatch_with_cx_inner_core(
                        cx,
                        context,
                        name,
                        retry_args,
                        refusal_recorded,
                        preview_admission,
                    ))
                    .await
                    {
                        Ok(response) => response,
                        // A standalone dispatcher has no connector with which
                        // to obtain the required fresh lease. Preserve the
                        // original read-loss result rather than replacing it
                        // with a misleading runtime-state failure.
                        Err(retry_error)
                            if retry_error.error_class == ErrorClass::RuntimeStateRequired =>
                        {
                            return Err(error);
                        }
                        Err(retry_error) => return Err(retry_error),
                    }
                } else {
                    return Err(error);
                }
            }
        };
        let sql = preview_sql.unwrap_or_default();
        if !can_carry_impact
            || !impact::is_confirmation_preview(&response)
            || response.get("strict_impact").is_some()
        {
            return attach_preview_impact(response);
        }
        let Some((active_profile, generation)) = before_generation else {
            return attach_preview_impact(response);
        };

        let state = self.state.lock(cx).await.map_err(|_| {
            ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
        })?;
        let current_generation = state
            .profile_generation
            .as_ref()
            .map(|lease| (lease.profile().to_owned(), lease.generation()));
        if state.active_profile != active_profile || current_generation != generation {
            // The preview was rendered against a different pinned-session
            // generation than the one currently owned by the dispatcher.
            // Keep the status-complete default; never recompute evidence on a
            // connection/profile that did not produce the preview.
            return attach_preview_impact(response);
        }
        let profile = state
            .profile_generation
            .as_ref()
            .and_then(|lease| lease.config())
            .and_then(|config| {
                state
                    .profile_generation
                    .as_ref()
                    .and_then(|lease| config.profile(lease.profile()))
            });
        let required_level = response
            .get("required_level")
            .cloned()
            .and_then(|value| serde_json::from_value::<OperatingLevel>(value).ok());
        let current_level = scoped_session_level(&state.level, context).effective_level();
        let request_budget = self.dispatch_request_budget(cx, context)?;
        let result = with_call_timeout(
            cx,
            state.conn.as_ref(),
            &self.quarantine,
            request_budget,
            timeout_seconds,
            CompletionPolicy::EnforceDeadlineAfterBody,
            || async {
                if let Some(profile) = profile {
                    impact::enrich_preview_impact(
                        &mut response,
                        cx,
                        state.conn.as_ref(),
                        &state.read_only_backstop,
                        &self.quarantine,
                        &state.catalog_cache,
                        &sql,
                        required_level,
                        impact::is_dml_statement(&sql),
                        commit,
                        hold,
                        sql.to_ascii_uppercase().contains("NEXTVAL"),
                        current_level,
                        profile.explain_plan_table.as_deref(),
                        profile.max_query_cost,
                        profile.read_only_standby(),
                    )
                    .await
                    .map_err(DbError::into_envelope)?;
                } else {
                    // Dependency observation needs no profile cost settings.
                    // Keep all other config-free fields at their seam status.
                    impact::enrich_dependents_preview(
                        &mut response,
                        cx,
                        state.conn.as_ref(),
                        &sql,
                        required_level,
                        &self.quarantine,
                    )
                    .await;
                }
                Ok(response)
            },
        )
        .await?;
        attach_preview_impact(result)
    }

    async fn dispatch_with_cx_inner_core(
        &self,
        cx: &Cx,
        context: DispatchContext<'_>,
        name: &str,
        args: Value,
        refusal_recorded: &std::cell::Cell<bool>,
        preview_admission: PreviewAdmission,
    ) -> Result<Value, ErrorEnvelope> {
        // Reject schema-forbidden keys before connection metadata, audit, or
        // any generated SQL can observe an ambiguously shaped request.
        validate_declared_args(name, &args)?;
        validate_json_array_arguments(name, &args)?;
        validate_enum_arguments(name, &args)?;
        // Read the local budget before waiting for policy state; cancellation
        // must retain its typed refusal without touching OracleConnection.
        let mut request_budget = self.dispatch_request_budget(cx, context)?;
        if let Some(timeout) = explicit_timeout_duration(&args)? {
            request_budget = request_budget.tighten_timeout(timeout);
            request_budget.enforce(cx).map_err(DbError::into_envelope)?;
        }
        // An opted-in profile routes all code changes through the server-owned
        // change-request staging capability. This preflight precedes even
        // driver timeout getters, schema discovery, reconnect and audit DB evidence.
        {
            let state = self.state.lock(cx).await.map_err(|error| {
                use asupersync::sync::LockError;
                match error {
                    LockError::Cancelled | LockError::TimedOut(_) => ErrorEnvelope::new(
                        ErrorClass::Timeout,
                        "tool call cancelled or timed out while waiting for edition policy",
                    ),
                    LockError::Poisoned | LockError::PolledAfterCompletion => {
                        ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
                    }
                }
            })?;
            // Observe time spent waiting without charging another shared
            // checkpoint to the operation's cooperative quota.
            if cx.is_cancel_requested() || request_budget.is_exhausted_at(cx.now()) {
                return Err(DbError::Cancelled(
                    "request cancelled or budget exhausted while waiting for edition policy"
                        .to_owned(),
                )
                .into_envelope());
            }
            let opted_in = state.profile_generation.as_ref().is_some_and(|lease| {
                lease
                    .config()
                    .and_then(|config| config.profile(lease.profile()))
                    .is_some_and(|profile| profile.edition_change_requests())
            });
            if name == oraclemcp_core::server::OPERATOR_EDITION_INTERNAL_DISPATCH
                && !state
                    .profile_generation
                    .as_ref()
                    .is_some_and(ProfileGenerationLease::edition_change_requests_enabled)
            {
                return Err(ErrorEnvelope::new(
                    ErrorClass::PolicyDenied,
                    "edition_change_requests must be enabled on the current operator profile",
                ));
            }
            if opted_in {
                let tool = canonical_tool_name(name);
                let sql = args
                    .get("sql")
                    .or_else(|| args.get("source_code"))
                    .or_else(|| args.get("ddl"))
                    .and_then(Value::as_str)
                    .filter(|sql| !sql.trim().is_empty())
                    .or_else(|| {
                        (tool == "execute_approved")
                            .then(|| {
                                args.get("token")
                                    .and_then(Value::as_str)
                                    .and_then(|token| state.execute_approved_tokens.get(token))
                                    .map(|grant| grant.sql.as_str())
                            })
                            .flatten()
                    });
                let restricted = match tool {
                    "oracle_compile_object" | "oracle_patch_source" => true,
                    "oracle_execute"
                    | "execute_approved"
                    | "oracle_preview_sql"
                    | "oracle_create_or_replace"
                    | "deploy_ddl" => {
                        sql.is_some_and(|sql| oraclemcp_guard::requires_change_request(sql, true))
                    }
                    _ => state
                        .custom_catalog
                        .catalog
                        .get(tool)
                        .and_then(|loaded| loaded.def.sql.as_deref())
                        .is_some_and(|sql| oraclemcp_guard::requires_change_request(sql, true)),
                };
                if restricted {
                    return Err(ErrorEnvelope::new(ErrorClass::ForbiddenStatement,
                        "edition selection and editionable code changes require oracle_change_request on this profile")
                        .with_structured_reason(StructuredReason::new(ReasonCategory::UseChangeRequest))
                        .with_next_step("use oracle_change_request to stage and verify in a dedicated child-edition lane"));
                }
            }
        }
        let tool = canonical_tool_name(name);
        if tool == "oracle_request_grant" {
            let a = parse_args(name, args)?;
            let mut state = self.state.lock(cx).await.map_err(|_| {
                ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
            })?;
            let subject = audit_subject(context, &self.default_audit_subject);
            return Box::pin(request_grant::dispatch(
                cx,
                self,
                &mut state,
                context,
                &request_budget,
                &subject,
                a,
            ))
            .await;
        }
        if tool == "oracle_preview_sql"
            && args.get("scoped_grant").is_none()
            && let Some(sql) = args.get("sql").and_then(Value::as_str)
        {
            impact::preflight_count_predicate(sql)?;
        }
        if tool == "oracle_switch_profile" {
            {
                let state = self.state.lock(cx).await.map_err(|_| {
                    ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
                })?;
                if let Some(active_profile) = state.active_profile.as_deref()
                    && state.profile_generation.is_none()
                {
                    return Err(profile_generation_inactive_error(active_profile));
                }
            }
            let a: SwitchProfileArgs = parse_args(name, args)?;
            let profile = required_switch_profile_arg(name, a.profile)?;
            // E5 connection-scope isolation: the served surface may only switch
            // to a profile the operator flagged `mcp_exposed`. A non-exposed or
            // unknown name is rejected here, BEFORE the connector ever resolves
            // the profile's credentials/DSN, with an envelope that does not
            // reveal whether the guessed name matched a hidden profile.
            let profile_generation = match self
                .profile_drain
                .admit_mcp_profile(&profile, self.mcp_exposure.is_exposed(&profile))
            {
                ProfileGenerationAdmission::Ready(lease) => lease,
                ProfileGenerationAdmission::NotExposed => {
                    return Err(profile_not_available(&profile));
                }
                ProfileGenerationAdmission::Draining => {
                    return Err(profile_draining_error(&profile));
                }
            };
            let Some(connector) = &self.connector else {
                return Err(ErrorEnvelope::new(
                    ErrorClass::RuntimeStateRequired,
                    "profile switching is unavailable in this server instance",
                )
                .with_next_step("restart the server with `oraclemcp serve --profile <name>`"));
            };
            let (conn, stateless_conn) = connector(cx, &profile_generation)
                .await
                .map_err(DbError::into_envelope)?
                .into_parts();
            let primary_limits = ConnectionLimitGuard::install(
                cx,
                conn.as_ref(),
                None,
                None,
                request_budget.deadline(),
                Some(request_budget.db_quota()),
            )
            .map_err(DbError::into_envelope)?;
            let stateless_limits = match stateless_conn.as_deref() {
                Some(stateless) if !std::ptr::eq(conn.as_ref(), stateless) => Some(
                    ConnectionLimitGuard::install(
                        cx,
                        stateless,
                        None,
                        None,
                        request_budget.deadline(),
                        Some(request_budget.db_quota()),
                    )
                    .map_err(DbError::into_envelope)?,
                ),
                _ => None,
            };
            let candidate_level = scoped_session_level(
                &profile_dispatch_policy(&profile_generation)?.level,
                context,
            );
            let _candidate_metadata_scope = if profile_generation
                .config()
                .and_then(|config| config.profile(profile_generation.profile()))
                .is_some_and(|profile| profile.metadata_read_only_transaction())
            {
                stateless_conn.as_ref().map_or(Ok(None), |pool| {
                    pool.metadata_read_only_scope(cx, candidate_level)
                        .map_err(DbError::into_envelope)
                })?
            } else {
                None
            };
            // Candidate metadata is normally best-effort, but an uncertain
            // primary describe means this newly opened physical session is not
            // safe to install. Defer the error until both request-limit guards
            // restore, then drop the whole candidate bundle without poisoning
            // the still-active dispatcher session.
            let mut response = match describe_conn(cx, conn.as_ref()).await {
                Err(err) if err.is_uncertain_session_state() => Err(err),
                result => Ok(connection_info_json(
                    Some(profile.clone()),
                    result,
                    context.is_local_transport(),
                )),
            };
            if let Ok(Value::Object(map)) = &mut response
                && let Some(stateless_conn) = stateless_conn.as_ref()
            {
                map.insert(
                    "stateless_read_connection".to_owned(),
                    connection_strategy_json(cx, stateless_conn.as_ref()).await,
                );
            }
            let budget_after_prepare = request_budget.enforce(cx).map_err(DbError::into_envelope);
            let stateless_restore = stateless_limits.and_then(|limits| limits.restore().err());
            let primary_restore = primary_limits.restore().err();
            if let Some(error) = stateless_restore.or(primary_restore) {
                return Err(DbError::into_envelope(error));
            }
            budget_after_prepare?;
            let mut response = response.map_err(DbError::into_envelope)?;
            let new_policy = profile_dispatch_policy(&profile_generation)?;
            let response_level = scoped_session_level(&new_policy.level, context);
            if let Value::Object(map) = &mut response {
                map.insert(
                    "effective_access".to_owned(),
                    effective_access_json(&response_level),
                );
            }
            let new_level = new_policy.level;
            let new_custom_catalog = match &self.custom_loader {
                Some(loader) => loader(&profile_generation, &new_level)?,
                None => CustomToolCatalog::default(),
            };
            let prepared = PreparedProfileSwitch {
                profile,
                profile_generation,
                conn,
                stateless_conn,
                level: new_level,
                request_timeout: new_policy.request_timeout,
                max_query_cost: new_policy.max_query_cost,
                cumulative_query_cost_budget: new_policy.cumulative_query_cost_budget,
                result_masking: new_policy.result_masking,
                sql_policy: new_policy.sql_policy,
                fga_evidence_policy: new_policy.fga_evidence_policy,
                require_security_feature_evidence: new_policy.require_security_feature_evidence,
                require_hard_parse_evidence: new_policy.require_hard_parse_evidence,
                require_query_cost_estimate: new_policy.require_query_cost_estimate,
                trusted_views: new_policy.trusted_views,
                custom_catalog: new_custom_catalog,
                response,
            };
            // C-5: every capacity-, metadata-, and config-dependent operation
            // above runs before this commit point. The critical section below
            // performs only ownership swaps after its fallible mutex updates
            // succeed, so BUSY/AT_CAPACITY during preparation cannot strand the
            // lane connection-less or overwrite the old profile.
            let mut state = self.state.lock(cx).await.map_err(|_| {
                ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
            })?;
            request_budget.enforce(cx).map_err(DbError::into_envelope)?;
            let old_request_timeout = self.request_timeout()?;
            let old_max_query_cost = self.max_query_cost()?;
            let old_cumulative_query_cost_budget = self.cumulative_query_cost_budget()?;
            let old_result_masking = self.result_masking_policy()?;
            let old_sql_policy = self.sql_policy()?;
            let PreparedProfileSwitch {
                profile,
                profile_generation,
                conn,
                stateless_conn,
                level,
                request_timeout,
                max_query_cost,
                cumulative_query_cost_budget,
                result_masking,
                sql_policy,
                fga_evidence_policy,
                require_security_feature_evidence,
                require_hard_parse_evidence,
                require_query_cost_estimate,
                trusted_views,
                custom_catalog,
                mut response,
            } = prepared;
            let generation = profile_generation.generation();
            let custom_catalog = ActiveCustomCatalog::new(
                state.custom_catalog.generation.saturating_add(1),
                custom_catalog,
            );
            // Keep the lease outside the generation-locked closure until every
            // fallible setup step has succeeded. If the closure captured the
            // lease by value, an early `?` would drop it while
            // `commit_generation` still held the same profile mutex, and its
            // `Drop` implementation would deadlock trying to release the
            // generation reference.
            let mut pending_profile_generation = Some(profile_generation);
            let mut retired_generation = None;
            let mut retired_connections = None;
            let mut response = self
                .profile_drain
                .commit_generation(&profile, generation, || {
                    self.set_request_timeout(request_timeout)?;
                    if let Err(err) = self.set_max_query_cost(max_query_cost) {
                        let _ = self.set_request_timeout(old_request_timeout);
                        return Err(err);
                    }
                    if let Err(err) =
                        self.set_cumulative_query_cost_budget(cumulative_query_cost_budget)
                    {
                        let _ = self.set_request_timeout(old_request_timeout);
                        let _ = self.set_max_query_cost(old_max_query_cost);
                        return Err(err);
                    }
                    if let Err(err) = self.set_result_masking_policy(result_masking) {
                        let _ = self.set_request_timeout(old_request_timeout);
                        let _ = self.set_max_query_cost(old_max_query_cost);
                        let _ =
                            self.set_cumulative_query_cost_budget(old_cumulative_query_cost_budget);
                        return Err(err);
                    }
                    // Arc N: the new profile's policy is installed inside the same
                    // generation-locked commit as its level and masking, so a lane
                    // can never run one profile's statements under another
                    // profile's policy.
                    if let Err(err) = self.set_sql_policy(sql_policy) {
                        let _ = self.set_request_timeout(old_request_timeout);
                        let _ = self.set_max_query_cost(old_max_query_cost);
                        let _ = self.set_cumulative_query_cost_budget(
                            old_cumulative_query_cost_budget.clone(),
                        );
                        let _ = self.set_result_masking_policy(old_result_masking);
                        return Err(err);
                    }
                    if let Err(err) = self.clear_connection_quarantine() {
                        let _ = self.set_request_timeout(old_request_timeout);
                        let _ = self.set_max_query_cost(old_max_query_cost);
                        let _ =
                            self.set_cumulative_query_cost_budget(old_cumulative_query_cost_budget);
                        let _ = self.set_result_masking_policy(old_result_masking);
                        let _ = self.set_sql_policy(old_sql_policy);
                        return Err(err);
                    }
                    let profile_generation =
                        pending_profile_generation.take().ok_or_else(|| {
                            ErrorEnvelope::new(
                                ErrorClass::Internal,
                                "prepared profile generation was already consumed",
                            )
                        })?;
                    let previous_conn = std::mem::replace(&mut state.conn, conn);
                    let previous_stateless =
                        std::mem::replace(&mut state.stateless_conn, stateless_conn);
                    retired_connections = Some((previous_conn, previous_stateless));
                    state.active_profile = Some(profile.clone());
                    // The new physical session has its own CURRENT_SCHEMA; the old
                    // one must never qualify a policy target on it.
                    state.current_schema = None;
                    retired_generation = state.profile_generation.replace(profile_generation);
                    state.profile_classifier = served_classifier::ProfileClassifier::activate(
                        state.active_profile.clone(),
                        state.profile_generation.as_ref(),
                    );
                    state.level = level;
                    state.fga_evidence_policy = fga_evidence_policy;
                    state.require_security_feature_evidence = require_security_feature_evidence;
                    state.require_hard_parse_evidence = require_hard_parse_evidence;
                    state.require_query_cost_estimate = require_query_cost_estimate;
                    state.trusted_views = trusted_views;
                    let routine_fga = state.fga_evidence_policy;
                    let routine_security = state.require_security_feature_evidence;
                    let routine_views = Arc::clone(&state.trusted_views);
                    state.profile_classifier.set_read_policy(
                        routine_fga,
                        routine_security,
                        routine_views,
                    );
                    state.custom_catalog = custom_catalog;
                    state.grant_generation = state.grant_generation.saturating_add(1);
                    state.execute_grants.clear();
                    state.pending_scopes.clear();
                    state.scoped_grants.revoke_all();
                    state.execute_approved_tokens.clear();
                    state.patch_previews.clear();
                    state
                        .catalog_cache
                        .invalidate(CatalogInvalidation::Reconnect);
                    // A1: the pinned session was replaced; the new session's
                    // transaction is fresh, so re-assert the read-only backstop
                    // on its first read.
                    state.read_only_backstop.reset();
                    // Arc I: the old physical session (and any uncommitted work
                    // held in it) is gone with it, so its savepoints are too.
                    state.checkpoints.clear();
                    if let Value::Object(map) = &mut response {
                        map.insert(
                            "custom_tool_count".to_owned(),
                            json!(state.custom_catalog.catalog.len()),
                        );
                        map.insert(
                            "custom_catalog_generation".to_owned(),
                            json!(state.custom_catalog.generation),
                        );
                        map.insert("profile_generation".to_owned(), json!(generation));
                        // The switched-to profile's session-level ceiling must be
                        // visible in the response so callers (and the e2e ladder)
                        // can verify a protected profile's immutable READ_ONLY cap.
                        map.insert("session".to_owned(), session_level_view(&state.level));
                    }
                    Ok(response)
                })
                .map_err(|()| profile_draining_error(&profile))??;
            drop(retired_generation);
            drop(state);
            if let Some((previous_conn, previous_stateless)) = retired_connections {
                close_retired_connections(
                    cx,
                    previous_conn.as_ref(),
                    previous_stateless.as_deref(),
                    "profile_switch",
                )
                .await;
            }
            if let Err(error) = request_budget.enforce(cx) {
                response.annotate_deadline_after_effect();
                tracing::warn!(
                    error = %error,
                    profile = profile.as_str(),
                    generation,
                    "request deadline observed after a completed profile switch"
                );
            }
            return Ok(response);
        }

        if self.connection_quarantine()?.is_some() {
            // A refused confirmation must not reconnect just to be rejected.
            let state = self.state.lock(cx).await.map_err(|_| {
                ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
            })?;
            self.checked_execute_args(&state, context, name, &args, refusal_recorded)?;
        }
        self.recycle_pinned_session_if_needed(cx, &request_budget)
            .await?;
        if let Some(quarantine) = self.connection_quarantine()? {
            return Err(self.quarantined_connection_error(&quarantine));
        }

        // The async mutex serializes dispatch over the single connection and is
        // safe to hold across the DB `.await`s below (the dispatch future is
        // `!Send` and never spawned cross-thread). A lock failure surfaces as an
        // Internal error rather than a panic.
        let mut state = self.state.lock(cx).await.map_err(|_| {
            ErrorEnvelope::new(ErrorClass::Internal, "connection mutex lock failed")
        })?;
        // Mutex wait is part of the same total request budget. Re-check before
        // any arm can mint/consume authority or mutate lane-local state.
        if request_budget.is_exhausted_at(cx.now())
            || request_budget.deadline().is_some_and(|deadline| {
                Duration::from_nanos(deadline.duration_since(cx.now())) < Duration::from_millis(250)
            })
        {
            return Err(ErrorEnvelope::new(
                ErrorClass::SessionBusy,
                "pinned session could not start this request before its deadline",
            )
            .with_retry_after_ms(250)
            .with_queued_ms(0));
        }
        request_budget.enforce(cx).map_err(DbError::into_envelope)?;
        let edition_flip = if tool == oraclemcp_core::server::OPERATOR_EDITION_INTERNAL_DISPATCH {
            Some(OperatorEditionExecution::observe(cx, &state, context, &args).await?)
        } else {
            None
        };
        let request_subject = audit_subject(context, &self.default_audit_subject);
        if state
            .custom_catalog
            .catalog
            .pending()
            .iter()
            .any(|signed| signed.definition().name == tool)
        {
            Box::pin(self.activate_package_catalog(cx, &mut state, &request_budget)).await?;
        }
        if let Some((_, reason)) = state
            .custom_catalog
            .package_gates
            .get(tool)
            .and_then(|gate| gate.quarantine())
        {
            return Err(custom_tool::quarantined(reason));
        }
        if let Some(Err(error)) = state.custom_catalog.package_plans.get(tool) {
            return Err(error.clone());
        }
        let checked = self.checked_execute_args(&state, context, name, &args, refusal_recorded)?;
        if let Some(approval) = checked
            .as_ref()
            .and_then(|checked| checked.approval.as_ref())
        {
            let identity = read_execution_identity(cx, state.conn.as_ref()).await?;
            if !approval.matches_execution_identity(identity) {
                return Err(
                    oraclemcp_guard::impact_binding::DecisiveRevalidationRefusal::Changed {
                        field: DecisiveField::ExecutionIdentity,
                    }
                    .into_envelope(),
                );
            }
        }
        let mut pending_execute_args = checked.map(|checked| checked.request);
        let scoped_level = scoped_session_level(&state.level, context);
        let _metadata_scope =
            GuardedReadExecutor::new(self).metadata_scope(cx, &state, &scoped_level)?;
        // Arc N: the active profile's tightening-only policy governs every guarded
        // statement below. A policy rule names a schema, so the schema it is
        // matched against is resolved from the CONNECTION, once per session — a
        // caller that could assert its own schema could dodge the rule naming it.
        // The round trip is paid only by a lane that actually has a policy.
        let sql_policy = self.sql_policy()?;
        // A write that is about to fail its level or explicit-grant gate must
        // not perform even this schema-discovery round trip. Qualified targets
        // can still be checked by the policy engine without CURRENT_SCHEMA;
        // an unresolved unqualified target is refused closed.
        let write_auth_pre_io = matches!(tool, "oracle_execute" | "execute_approved")
            && (scoped_level.effective_level() < OperatingLevel::ReadWrite
                || args.get("scoped_grant").is_some()
                || ["confirm", "token", "confirmation_token"]
                    .iter()
                    .any(|field| {
                        args.get(*field)
                            .and_then(Value::as_str)
                            .is_some_and(|token| token.starts_with("sgr1."))
                    }));
        if sql_policy.is_some() && state.current_schema.is_none() && !write_auth_pre_io {
            let described = describe_conn(cx, state.conn.as_ref())
                .await
                .ok()
                .and_then(|info| info.current_schema);
            state.current_schema = described.map(|schema| schema.to_ascii_uppercase());
        }
        let current_schema = state.current_schema.clone();
        let scoped = context.scope_grant().is_some();
        if tool != "oracle_list_profiles"
            && tool != "oracle_connection_info"
            && let Some(active_profile) = state.active_profile.as_deref()
        {
            match state.profile_generation.as_ref() {
                None => return Err(profile_generation_inactive_error(active_profile)),
                Some(generation) if generation.is_draining() => {
                    return Err(profile_draining_error(active_profile));
                }
                Some(_) => {}
            }
        }
        if matches!(tool, "oracle_execute" | "execute_approved")
            && pending_execute_args
                .as_ref()
                .is_some_and(|args| args.scoped_grant.is_some())
        {
            let args = pending_execute_args
                .take()
                .expect("checked scoped execute arguments");
            return Box::pin(scoped_grant_exec::execute(
                cx,
                self,
                &mut state,
                context,
                request_budget,
                &request_subject,
                name,
                args,
                refusal_recorded,
            ))
            .await;
        }
        if tool == "oracle_set_session_level" {
            let a: SetSessionLevelArgs = parse_args(name, args)?;
            // klec6: admission skipped the preview charge because the target
            // was above the ceiling then. If a concurrent profile switch has
            // since raised the ceiling, this preview can now proceed and must
            // pay for it before anything is evaluated or minted.
            if let PreviewAdmission::CeilingDeferred { target } = preview_admission
                && target <= scoped_level.effective_ceiling()
            {
                charge_preview_bucket(&mut state, context, true)?;
            }
            let active_profile = state.active_profile.clone();
            let grant_binding = grant_binding_for_context(&state, context);
            let before = state.level.effective_level();
            request_budget.enforce(cx).map_err(DbError::into_envelope)?;

            // Prepare the transition on a detached state. The audit-evidence
            // lookup below is cancellable and the lane may drop this future at
            // its hard finalization bound; live authorization must therefore
            // remain untouched until every fallible/awaiting precondition has
            // completed. The submitted confirmation grant stays single-use if
            // preparation succeeds, even when later evidence/audit fails.
            let mut staged_level = state.level.clone();
            let mut value = set_session_level_with_scope(
                &mut staged_level,
                &scoped_level,
                SessionGrantContext {
                    active_profile: active_profile.as_deref(),
                    grants: &state.execute_grants,
                    binding: &grant_binding,
                    generations: impact_generations(&state, context),
                    require_impact: state.profile_classifier.preview_policy().require_impact,
                },
                name,
                a,
                scoped,
            )?;
            let changed = value.get("changed").and_then(Value::as_bool) == Some(true);
            let after = staged_level.effective_level();
            let mut db_evidence = None;
            // Audit a successful level INCREASE (step-up approval). De-escalation
            // and status reads are not escalations and are not chained.
            if changed
                && after > before
                && let Some(auditor) = self.auditor.as_deref()
            {
                let subject = request_subject.clone();
                db_evidence = collect_effect_audit_db_evidence_bounded(
                    cx,
                    Some(auditor),
                    state.conn.as_ref(),
                    &request_budget,
                    &self.quarantine,
                )
                .await?;
                request_budget.enforce(cx).map_err(DbError::into_envelope)?;
                let draft = AuditEntryDraft {
                    subject,
                    db_evidence: db_evidence.clone(),
                    cancel: None,
                    result_masking: None,
                    tool: "oracle_set_session_level".to_owned(),
                    sql: format!("ESCALATE {} -> {}", before.as_str(), after.as_str()),
                    danger_level: after.as_str().to_owned(),
                    decision: AuditDecision::StepUpRequired,
                    rows_affected: None,
                    outcome: AuditOutcome::Succeeded,
                };
                auditor
                    .append(&draft, audit_timestamp(), true)
                    .map_err(audit_error_to_envelope)?;
            }
            if changed {
                // Commit point: no await or fallible state operation may occur
                // between the live authorization swap and the response.
                state.level = staged_level;
                state.grant_generation = state.grant_generation.saturating_add(1);
                state.execute_grants.clear();
                state.pending_scopes.clear();
                state.scoped_grants.revoke_all();
                state.execute_approved_tokens.clear();
                state.patch_previews.clear();
            }
            match request_budget.enforce(cx) {
                Ok(()) => {}
                Err(error) if changed => {
                    value.annotate_deadline_after_effect();
                    tracing::warn!(
                        error = %error,
                        before = before.as_str(),
                        after = after.as_str(),
                        evidence = db_evidence.is_some(),
                        "request deadline observed after a completed session-level transition"
                    );
                }
                Err(error) => return Err(DbError::into_envelope(error)),
            }
            return Ok(value);
        }
        if tool == "oracle_preview_sql" {
            let a: PreviewSqlArgs = parse_args(name, args)?;
            let binding = grant_binding_for_context(&state, context);
            let proof = compile_parse_closure::prepare(
                &state.profile_classifier,
                cx,
                state.conn.as_ref(),
                &state.catalog_cache,
                &state.level,
                &a.sql,
            )
            .await;
            let dml_impact = Box::pin(impact::compute_dml_approval_facts(
                cx,
                impact::RowsImpactContext {
                    dispatcher: self,
                    state: &mut state,
                    context,
                    request_budget: request_budget.clone(),
                    subject: &request_subject,
                    level: &scoped_level,
                    sql_policy: sql_policy.as_ref(),
                    current_schema: current_schema.as_deref(),
                },
                &a,
                &proof,
                &binding,
            ))
            .await;
            let mut preview = preview_sql(
                &a,
                &scoped_level,
                &state.execute_grants,
                FactProbeContext {
                    cx,
                    conn: state.conn.as_ref(),
                    binding: &binding,
                    generations: impact_generations(&state, context),
                    policy: sql_policy.as_ref(),
                    policy_provider: Some(&self.sql_policy),
                    current_schema: current_schema.as_deref(),
                    quarantine: &self.quarantine,
                    scoped_grants: &state.scoped_grants,
                    active_profile: state.active_profile.as_deref(),
                    is_preview: true,
                    require_impact: state.profile_classifier.preview_policy().require_impact,
                    advisory: Some(impact_grants::AdvisoryProbeContext {
                        policy: state.profile_classifier.preview_policy(),
                        backstop: &state.read_only_backstop,
                        cache: &state.catalog_cache,
                        level: scoped_level.effective_level(),
                    }),
                    named_target: None,
                    dependency_budget: impact_grants::dependency_read_budget(
                        state.profile_generation.as_ref(),
                        &request_budget,
                        cx.now(),
                    ),
                },
                &proof,
                Some(&dml_impact),
            )
            .await?;
            if preview
                .pointer("/impact/binding/decisive/action_fields/source_effects")
                .is_none()
            {
                impact::attach_ddl_source_impact(
                    &mut preview,
                    cx,
                    state.conn.as_ref(),
                    &a.sql,
                    "oracle_preview_sql",
                )
                .await;
            }
            impact::attach_rows_impact(&mut preview, dml_impact.rows);
            remember_execute_approved_token(&mut state, &a.sql, &preview);
            return Ok(preview);
        }
        if tool == "execute_approved" {
            let execute_args = pending_execute_args
                .take()
                .expect("wrapper validated before fact reads");
            if args
                .get("sql")
                .and_then(Value::as_str)
                .is_none_or(|sql| sql.trim().is_empty())
                && let Some(token) = &execute_args.confirm
            {
                state.execute_approved_tokens.remove(token);
            }
            let count_args = PreviewSqlArgs::from(&execute_args);
            let binding = grant_binding_for_context(&state, context);
            let dml_impact = if count_args.scoped_grant.is_none()
                && impact::is_dml_statement(&count_args.sql)
                && matches!(
                    READ_PRECHECK_CLASSIFIER
                        .classify(&count_args.sql)
                        .gate(&scoped_level),
                    LevelDecision::Allow
                ) {
                let proof = state
                    .profile_classifier
                    .prepare(
                        cx,
                        state.conn.as_ref(),
                        &state.catalog_cache,
                        &count_args.sql,
                    )
                    .await;
                Some(
                    Box::pin(impact::compute_dml_approval_facts(
                        cx,
                        impact::RowsImpactContext {
                            dispatcher: self,
                            state: &mut state,
                            context,
                            request_budget: request_budget.clone(),
                            subject: &request_subject,
                            level: &scoped_level,
                            sql_policy: sql_policy.as_ref(),
                            current_schema: current_schema.as_deref(),
                        },
                        &count_args,
                        &proof,
                        &binding,
                    ))
                    .await,
                )
            } else {
                None
            };
            let changes_session_context = is_allowed_alter_session(&execute_args.sql);
            let active_profile = state.active_profile.clone();
            let subject = request_subject.clone();
            let grant_binding = grant_binding_for_context(&state, context);
            let conn: &dyn OracleConnection = state.conn.as_ref();
            let audit = AuditCtx {
                auditor: self.auditor.as_deref(),
                subject: &subject,
            };
            let tool_ctx = DbToolCtx {
                registered_action: crate::registry::approval_action(tool),
                dml_impact: dml_impact.as_ref(),
                profile_classifier: &state.profile_classifier,
                cx,
                conn,
                profile_generation: state.profile_generation.as_ref(),
                read_only_backstop: &state.read_only_backstop,
                checkpoints: &state.checkpoints,
                request_budget,
                active_profile: active_profile.as_deref(),
                session: &scoped_level,
                execute_grants: &state.execute_grants,
                scoped_grants: &state.scoped_grants,
                grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                write_intents: self.write_intents.as_deref(),
                catalog_cache: &state.catalog_cache,
                sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                current_schema: current_schema.as_deref(),
                audit,
                quarantine: &self.quarantine,
                edition_creation_reservations: &self.edition_creation_reservations,
            };
            let result = execute_sql(tool_ctx, "oracle_execute", execute_args).await;
            if changes_session_context {
                // An error after Oracle accepted the statement can still leave
                // its session settings changed. Invalidate conservatively.
                state.grant_generation = state.grant_generation.saturating_add(1);
                state.execute_grants.clear();
                state.pending_scopes.clear();
                state.scoped_grants.revoke_all();
                state.execute_approved_tokens.clear();
            }
            return result;
        }
        if tool == "deploy_ddl" {
            let a: DeployDdlArgs = parse_args(name, args)?;
            let active_profile = state.active_profile.clone();
            let subject = request_subject.clone();
            let grant_binding = grant_binding_for_context(&state, context);
            let conn: &dyn OracleConnection = state.conn.as_ref();
            let audit = AuditCtx {
                auditor: self.auditor.as_deref(),
                subject: &subject,
            };
            let tool_ctx = DbToolCtx {
                registered_action: crate::registry::approval_action(tool),
                dml_impact: None,
                profile_classifier: &state.profile_classifier,
                cx,
                conn,
                profile_generation: state.profile_generation.as_ref(),
                read_only_backstop: &state.read_only_backstop,
                checkpoints: &state.checkpoints,
                request_budget,
                active_profile: active_profile.as_deref(),
                session: &scoped_level,
                execute_grants: &state.execute_grants,
                scoped_grants: &state.scoped_grants,
                grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                write_intents: self.write_intents.as_deref(),
                catalog_cache: &state.catalog_cache,
                sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                current_schema: current_schema.as_deref(),
                audit,
                quarantine: &self.quarantine,
                edition_creation_reservations: &self.edition_creation_reservations,
            };
            return deploy_ddl(tool_ctx, a).await;
        }
        if tool == "read_patch_preview" {
            let a: ReadPatchPreviewArgs = parse_args(name, args)?;
            return read_patch_preview(&state, name, a);
        }
        // A3/perf: the constrained semantic-search surface deliberately enters
        // through the same early-return path as oracle_query. It constructs a
        // server-owned QueryArgs value, then shares policy narrowing, semantic
        // proof, the read-only transaction backstop, masking, and audit.
        // (like the write-class tools above) so its args are parsed ONCE and the
        // mark+classify pipeline runs ONCE. The prior code parsed `QueryArgs`
        // twice and marked/classified the same SQL on both the backstop path and
        // the read path — six classifier runs per call under the held
        // per-connection lock. Here we parse once, compute the single marked
        // `executed_sql` (classified == executed) and its single read-only gate
        // verdict, and reuse them for both the backstop and the read. Behavior
        // is identical; the conditional `args` move is confined to this diverging
        // branch, so `args` stays owned for the non-query match below.
        if matches!(tool, "oracle_query" | "oracle_semantic_search") {
            let result = GuardedReadExecutor::new(self)
                .run_caller_read(
                    cx,
                    &mut state,
                    context,
                    name,
                    args,
                    request_budget,
                    &request_subject,
                    sql_policy,
                    current_schema,
                    &scoped_level,
                    tool,
                    ReadQueryProvenance::CallerRead,
                )
                .await;
            // Some read admission probes (catalog/FGA/audit provenance) run
            // before the read executor reaches its per-query connection
            // decorator. A typed fresh-connection transient from one of those
            // probes still proves this pinned wire is dead. Quarantine it now;
            // the *next* statement, after this lock is released, performs the
            // only permitted re-lease. No in-flight statement is replayed.
            if let Err(error) = &result
                && error.error_class == ErrorClass::Transient
                && self.connector.is_some()
                && error
                    .next_steps
                    .iter()
                    .any(|step| step.contains("fresh connection"))
            {
                mark_connection_quarantined_recoverable(
                    &self.quarantine,
                    AuditOutcome::UnknownDiscarded,
                    format!("{tool} admission probe lost the Oracle connection"),
                )?;
                // A connector proves a fresh physical lease can be obtained.
                // This remains limited to the guarded caller-read arm; the
                // retry matrix rejects every mutation and unproven statement.
                return result.map_err(|error| {
                    error.with_statement_outcome(StatementOutcome::ProtocolUnsynchronized)
                });
            }
            return result;
        }
        if tool == "oracle_sample_rows" {
            let a: SampleRowsArgs = parse_args(name, args)?;
            let max_rows = a
                .max_rows
                .unwrap_or(DEFAULT_SAMPLE_MAX_ROWS)
                .clamp(1, MAX_SAMPLE_MAX_ROWS);
            let (owner, table) =
                owner_and_name_arg(cx, state.conn.as_ref(), a.owner, a.table, "name").await?;
            let sql =
                oraclemcp_db::sample_rows_sql(&owner, &table).map_err(DbError::into_envelope)?;
            let mut response = GuardedReadExecutor::new(self)
                .run_server_read(
                    cx,
                    &mut state,
                    context,
                    "oracle_sample_rows",
                    json!({ "binds": [max_rows], "max_rows": max_rows }),
                    ServerSql::new(sql, Vec::new()),
                    request_budget,
                    &request_subject,
                    sql_policy,
                    current_schema,
                    &scoped_level,
                )
                .await?;
            if let Value::Object(ref mut fields) = response {
                fields.insert("owner".to_owned(), json!(owner));
                fields.insert("table".to_owned(), json!(table));
            }
            return Ok(response);
        }
        if tool == "oracle_read_clob" {
            let a: ReadClobArgs = parse_args(name, args)?;
            let max_chars = a.max_chars.unwrap_or(DEFAULT_LOB_MAX_CHARS).max(1);
            let (owner, table) =
                owner_and_name_arg(cx, state.conn.as_ref(), a.owner, a.table, "name").await?;
            let sql = oraclemcp_db::read_lob_sql(&owner, &table, &a.clob_column, &a.pk_column)
                .map_err(DbError::into_envelope)?;
            // Keep the validated source name through serialization so named
            // masking rules see the column the caller actually requested.
            let clob_column = a.clob_column.to_ascii_uppercase();
            let mut response = GuardedReadExecutor::new(self)
                .run_server_read(
                    cx,
                    &mut state,
                    context,
                    "oracle_read_clob",
                    json!({
                        "binds": [a.pk_value],
                        "max_rows": 1,
                        "max_lob_chars": max_chars,
                        "max_col_width": max_chars,
                    }),
                    ServerSql::new(sql, Vec::new()),
                    request_budget,
                    &request_subject,
                    sql_policy,
                    current_schema,
                    &scoped_level,
                )
                .await?;
            // A missing primary key and a present row whose CLOB column is NULL
            // both serialize to a `clob` of null, but they are different
            // outcomes: the former is a typed OBJECT_NOT_FOUND naming the key,
            // the latter is a successful read of a genuinely NULL value. The
            // only reliable discriminator is whether the read returned a row at
            // all — so refuse before mapping the (absent) cell to null.
            let Some(cell) = response["rows"]
                .as_array()
                .and_then(|rows| rows.first())
                .map(|row| &row[&clob_column])
            else {
                let pk_column = a.pk_column.to_ascii_uppercase();
                return Err(ErrorEnvelope::new(
                    ErrorClass::ObjectNotFound,
                    format!(
                        "no row in {owner}.{table} with {pk_column} = {:?}",
                        a.pk_value
                    ),
                )
                .with_suggested_tool("oracle_schema_inspect")
                .with_next_step(format!(
                    "verify the key column and value against {owner}.{table}"
                ))
                .with_next_step("call oracle_sample_rows to list rows in the table"));
            };
            let (value, char_count, truncated) = match cell {
                Value::String(text) => (Some(text.clone()), text.chars().count(), false),
                Value::Object(fields) => {
                    let value = fields
                        .get("value")
                        .and_then(Value::as_str)
                        .map(str::to_owned);
                    let char_count = fields
                        .get("char_length")
                        .and_then(Value::as_u64)
                        .and_then(|length| usize::try_from(length).ok())
                        .or_else(|| value.as_ref().map(|text| text.chars().count()))
                        .unwrap_or(0);
                    let truncated = fields
                        .get("truncated")
                        .and_then(Value::as_bool)
                        .unwrap_or(false);
                    (value, char_count, truncated)
                }
                _ => (None, 0, false),
            };
            let clob = json!({
                "owner": owner,
                "table": table,
                "column": clob_column,
                "pk_column": a.pk_column.to_ascii_uppercase(),
                "value": value,
                "char_count": char_count,
                "truncated": truncated,
            });
            if let Value::Object(ref mut fields) = response {
                fields.insert("clob".to_owned(), clob);
            }
            return Ok(response);
        }
        if let Some(loaded) = state.custom_catalog.catalog.get(tool)
            && loaded
                .def
                .sql
                .as_deref()
                .is_some_and(|sql| oraclemcp_guard::semantic_read_plan_checked(sql).is_ok())
        {
            let loaded = loaded.clone();
            let declared = match loaded.def.declared_level.as_deref() {
                Some(value) => OperatingLevel::parse(value)
                    .ok_or_else(|| invalid_args("custom tool declared level is invalid"))?,
                None => OperatingLevel::ReadOnly,
            };
            if !matches!(scoped_level.evaluate(Some(declared)), LevelDecision::Allow) {
                return Err(session_level_gate_error(&scoped_level, declared));
            }
            let binds = bind_params(&loaded.def, &args)?;
            let ToolBody::InlineSql(sql) = loaded.def.body().map_err(|error| {
                ErrorEnvelope::new(
                    ErrorClass::InvalidArguments,
                    format!("invalid tool body: {error}"),
                )
            })?;
            let ordered_binds = ordered_custom_tool_binds(sql, binds)?;
            let server_sql = ServerSql::new(sql.to_owned(), Vec::new());
            return GuardedReadExecutor::new(self)
                .run_server_read(
                    cx,
                    &mut state,
                    context,
                    tool,
                    json!({ "binds": ordered_binds }),
                    server_sql,
                    request_budget,
                    &request_subject,
                    sql_policy,
                    current_schema,
                    &scoped_level,
                )
                .await;
        }
        if state.custom_catalog.package_plans.get(tool).is_some_and(
            |plan| matches!(plan, Ok(plan) if plan.required_level == OperatingLevel::ReadOnly),
        ) {
            let DispatcherState {
                conn,
                read_only_backstop,
                checkpoints,
                ..
            } = &mut *state;
            ensure_read_only_backstop_bounded(
                cx,
                conn.as_ref(),
                read_only_backstop,
                checkpoints,
                &scoped_level,
                &request_budget,
                &self.quarantine,
            )
            .await?;
        }
        let mut pending_sandbox_args = if tool == "oracle_preview_dml" {
            Some(parse_args::<PreviewDmlArgs>(name, args.clone())?)
        } else {
            None
        };
        let count_args = pending_execute_args
            .as_ref()
            .map(PreviewSqlArgs::from)
            .or_else(|| pending_sandbox_args.as_ref().map(PreviewSqlArgs::from));
        let request_dml_impact = if let Some(count_args) = count_args.as_ref()
            && count_args.scoped_grant.is_none()
            && !pending_execute_args
                .as_ref()
                .and_then(|args| args.confirm.as_deref())
                .is_some_and(|confirm| confirm.starts_with("sgr1."))
            && impact::is_dml_statement(&count_args.sql)
            && matches!(
                READ_PRECHECK_CLASSIFIER
                    .classify(&count_args.sql)
                    .gate(&scoped_level),
                LevelDecision::Allow
            ) {
            let binding = grant_binding_for_context(&state, context);
            let proof = state
                .profile_classifier
                .prepare(
                    cx,
                    state.conn.as_ref(),
                    &state.catalog_cache,
                    &count_args.sql,
                )
                .await;
            Some(
                Box::pin(impact::compute_dml_approval_facts(
                    cx,
                    impact::RowsImpactContext {
                        dispatcher: self,
                        state: &mut state,
                        context,
                        request_budget: request_budget.clone(),
                        subject: &request_subject,
                        level: &scoped_level,
                        sql_policy: sql_policy.as_ref(),
                        current_schema: current_schema.as_deref(),
                    },
                    count_args,
                    &proof,
                    &binding,
                ))
                .await,
            )
        } else {
            None
        };
        let generated_read = generated_read_tool(tool);
        if generated_read
            && (generated_read_uses_primary_session(tool) || state.stateless_conn.is_none())
        {
            let DispatcherState {
                conn,
                read_only_backstop,
                checkpoints,
                ..
            } = &mut *state;
            ensure_read_only_backstop_bounded(
                cx,
                conn.as_ref(),
                read_only_backstop,
                checkpoints,
                &scoped_level,
                &request_budget,
                &self.quarantine,
            )
            .await?;
        }

        let conn: &dyn OracleConnection = state.conn.as_ref();
        let metadata_conn: &dyn OracleConnection = state
            .stateless_conn
            .as_deref()
            .unwrap_or_else(|| state.conn.as_ref());
        let final_budget = request_budget.clone();
        let primary_limits = ConnectionLimitGuard::install(
            cx,
            conn,
            Some(&self.quarantine),
            None,
            request_budget.deadline(),
            Some(request_budget.db_quota()),
        )
        .map_err(DbError::into_envelope)?;
        let metadata_limits = if std::ptr::eq(conn, metadata_conn) {
            None
        } else {
            Some(
                ConnectionLimitGuard::install(
                    cx,
                    metadata_conn,
                    None,
                    None,
                    request_budget.deadline(),
                    Some(request_budget.db_quota()),
                )
                .map_err(DbError::into_envelope)?,
            )
        };
        let observed_conn = ReadUncertaintyConn {
            inner: conn,
            quarantine: Some(&self.quarantine),
            provenance: ReadQueryProvenance::ServerRead,
        };
        let observed_metadata_conn = ReadUncertaintyConn {
            inner: metadata_conn,
            quarantine: std::ptr::eq(conn, metadata_conn).then_some(&self.quarantine),
            provenance: ReadQueryProvenance::ServerRead,
        };
        let generated_read_subject = system_generated_read_subject();
        let (generated_read_db_evidence, generated_read_evidence_error) = if generated_read {
            match collect_read_audit_db_evidence(cx, self.auditor.as_deref(), &observed_conn).await
            {
                Ok(evidence) => (evidence, None),
                Err(error) => (None, Some(error)),
            }
        } else {
            (None, None)
        };
        let generated_read_audit = GeneratedReadAuditCtx {
            entry: AuditEntryCtx {
                auditor: self.auditor.as_deref(),
                subject: &generated_read_subject,
                db_evidence: generated_read_db_evidence.as_ref(),
                impact: None,
            },
            tool,
            quarantine: &self.quarantine,
        };
        let guarded_conn = GuardedGeneratedReadConn {
            inner: &observed_conn,
            catalog_cache: &state.catalog_cache,
            audit: generated_read_audit,
        };
        let guarded_metadata_conn = GuardedGeneratedReadConn {
            inner: &observed_metadata_conn,
            catalog_cache: &state.catalog_cache,
            audit: generated_read_audit,
        };

        let mut patch_preview_to_remember = None;
        let mut alter_session_attempted = false;
        // The tool family future contains native connection setup as well as
        // execution. Keep it separate from the outer dispatch state so their
        // debug-build poll frames do not exhaust a default thread stack.
        let result: Result<Value, ErrorEnvelope> = Box::pin(async {
            if let Some(error) = generated_read_evidence_error {
                return Err(error);
            }
            match tool {
            oraclemcp_core::server::OPERATOR_EDITION_INTERNAL_DISPATCH => {
                let flip = edition_flip.ok_or_else(execution_identity_unavailable)?;
                flip.revalidate()?;
                let sql = flip.sql;
                let db_evidence = collect_effect_audit_db_evidence_bounded(
                    cx, self.auditor.as_deref(), conn, &request_budget, &self.quarantine,
                ).await?;
                let audit_entry = AuditEntryCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &request_subject,
                    db_evidence: db_evidence.as_ref(),
                    impact: None,
                };
                if !state.profile_generation.as_ref()
                    .is_some_and(ProfileGenerationLease::edition_change_requests_enabled)
                {
                    return Err(ErrorEnvelope::new(ErrorClass::PolicyDenied,
                        "edition_change_requests must be enabled on the current operator profile"));
                }
                reviewed_edition_destination(cx, conn, &flip.review.binding).await?;
                append_audit(audit_entry, "operator_edition_default_flip", &sql,
                    "ADMIN", None, AuditOutcome::Pending)?;
                state.catalog_cache.invalidate(CatalogInvalidation::Ddl);
                let outcome = execute_conn(cx, conn, &sql, &[]).await;
                match outcome {
                    Ok(rows) => {
                        if let Err(error) = append_audit(audit_entry,
                            "operator_edition_default_flip", &sql, "ADMIN",
                            Some(rows), AuditOutcome::Succeeded)
                        {
                            mark_connection_quarantined(&self.quarantine,
                                AuditOutcome::Succeeded,
                                "operator edition succeeded but terminal audit failed")?;
                            return Err(error);
                        }
                        Ok(json!({ "status": "applied", "edition": flip.edition,
                            "rows_affected": rows }))
                    }
                    Err(error) => {
                        mark_connection_quarantined(&self.quarantine,
                            AuditOutcome::UnknownDiscarded,
                            format!("operator edition outcome uncertain: {error}"))?;
                        let terminal = append_audit(audit_entry,
                            "operator_edition_default_flip", &sql, "ADMIN", None,
                            AuditOutcome::UnknownDiscarded);
                        if let Err(audit_error) = terminal {
                            tracing::error!(error = %audit_error.message,
                                "operator edition terminal audit failed after uncertain outcome");
                        }
                        Err(DbError::into_envelope(error))
                    }
                }
            }
            #[cfg(feature = "plsql-intelligence")]
            "oracle_lineage" => {
                return crate::plsql_tools::dispatch_live(cx, &guarded_metadata_conn, tool, args)
                    .await;
            }
            #[cfg(feature = "plsql-intelligence")]
            tool if crate::plsql_tools::is_static_tool(tool) => {
                crate::plsql_tools::dispatch_static(tool, args)
            }
            // Same conn as oracle_lineage above (bead oraclemcp-jr2i). These
            // read the catalog in bulk, so running them on the bare observed
            // conn meant their reads were neither proven read-only against the
            // generated-read allowlist nor recorded in the audit chain — while
            // oracle_lineage, an identical class of dictionary read, was both.
            #[cfg(feature = "plsql-intelligence")]
            "oracle_plsql_live_snapshot" | "oracle_plsql_blast_radius" => {
                return crate::plsql_tools::dispatch_live(cx, &guarded_metadata_conn, tool, args)
                    .await;
            }
            "oracle_execute" => {
                let a = pending_execute_args.take().expect("execute arguments were validated before fact reads");
                let changes_session_context = is_allowed_alter_session(&a.sql);
                let subject = request_subject.clone();
                let grant_binding = grant_binding_for_context(&state, context);
                let audit = AuditCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &subject,
                };
                let tool_ctx = DbToolCtx {
                registered_action: crate::registry::approval_action(tool),
                dml_impact: request_dml_impact.as_ref(),
                profile_classifier: &state.profile_classifier,
                    cx,
                    conn,
                    profile_generation: state.profile_generation.as_ref(),
                    read_only_backstop: &state.read_only_backstop,
                    checkpoints: &state.checkpoints,
                    request_budget,
                    active_profile: state.active_profile.as_deref(),
                    session: &scoped_level,
                    execute_grants: &state.execute_grants,
                    scoped_grants: &state.scoped_grants,
                    grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                    write_intents: self.write_intents.as_deref(),
                    catalog_cache: &state.catalog_cache,
                    sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                    current_schema: current_schema.as_deref(),
                    audit,
                    quarantine: &self.quarantine,
                    edition_creation_reservations: &self.edition_creation_reservations,
                };
                let result = execute_sql(tool_ctx, "oracle_execute", a).await;
                if changes_session_context {
                    alter_session_attempted = true;
                }
                result
            }
            "oracle_checkpoint" => {
                let a: CheckpointArgs = parse_args(name, args)?;
                let subject = request_subject.clone();
                let grant_binding = grant_binding_for_context(&state, context);
                let audit = AuditCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &subject,
                };
                let tool_ctx = DbToolCtx {
                registered_action: crate::registry::approval_action(tool),
                dml_impact: request_dml_impact.as_ref(),
                profile_classifier: &state.profile_classifier,
                    cx,
                    conn,
                    profile_generation: state.profile_generation.as_ref(),
                    read_only_backstop: &state.read_only_backstop,
                    checkpoints: &state.checkpoints,
                    request_budget,
                    active_profile: state.active_profile.as_deref(),
                    session: &scoped_level,
                    execute_grants: &state.execute_grants,
                    scoped_grants: &state.scoped_grants,
                    grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                    write_intents: self.write_intents.as_deref(),
                    catalog_cache: &state.catalog_cache,
                    sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                    current_schema: current_schema.as_deref(),
                    audit,
                    quarantine: &self.quarantine,
                    edition_creation_reservations: &self.edition_creation_reservations,
                };
                return open_checkpoint(tool_ctx, a).await;
            }
            "oracle_preview_dml" => {
                let a = pending_sandbox_args.take().expect("sandbox arguments were validated before fact reads");
                let subject = request_subject.clone();
                let grant_binding = grant_binding_for_context(&state, context);
                let audit = AuditCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &subject,
                };
                let tool_ctx = DbToolCtx {
                registered_action: crate::registry::approval_action(tool),
                dml_impact: request_dml_impact.as_ref(),
                profile_classifier: &state.profile_classifier,
                    cx,
                    conn,
                    profile_generation: state.profile_generation.as_ref(),
                    read_only_backstop: &state.read_only_backstop,
                    checkpoints: &state.checkpoints,
                    request_budget,
                    active_profile: state.active_profile.as_deref(),
                    session: &scoped_level,
                    execute_grants: &state.execute_grants,
                    scoped_grants: &state.scoped_grants,
                    grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                    write_intents: self.write_intents.as_deref(),
                    catalog_cache: &state.catalog_cache,
                    sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                    current_schema: current_schema.as_deref(),
                    audit,
                    quarantine: &self.quarantine,
                    edition_creation_reservations: &self.edition_creation_reservations,
                };
                return preview_dml(tool_ctx, a, |sql, error| {
                    if matches!(error.error_class, ErrorClass::ForbiddenStatement | ErrorClass::OperatingLevelTooLow) {
                        // Positive evidence at the witness gate: record the
                        // statement it actually refused, not the main DML.
                        // The outer observer must not append a second record.
                        refusal_recorded.set(true);
                        self.append_guard_refusal_from_result(
                            context, name, &json!({"sql": sql}), &Err(error.clone()),
                        );
                    }
                }).await;
            }
            "oracle_undo_to" => {
                let a: UndoToArgs = parse_args(name, args)?;
                let subject = request_subject.clone();
                let grant_binding = grant_binding_for_context(&state, context);
                let audit = AuditCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &subject,
                };
                let tool_ctx = DbToolCtx {
                registered_action: crate::registry::approval_action(tool),
                dml_impact: request_dml_impact.as_ref(),
                profile_classifier: &state.profile_classifier,
                    cx,
                    conn,
                    profile_generation: state.profile_generation.as_ref(),
                    read_only_backstop: &state.read_only_backstop,
                    checkpoints: &state.checkpoints,
                    request_budget,
                    active_profile: state.active_profile.as_deref(),
                    session: &scoped_level,
                    execute_grants: &state.execute_grants,
                    scoped_grants: &state.scoped_grants,
                    grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                    write_intents: self.write_intents.as_deref(),
                    catalog_cache: &state.catalog_cache,
                    sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                    current_schema: current_schema.as_deref(),
                    audit,
                    quarantine: &self.quarantine,
                    edition_creation_reservations: &self.edition_creation_reservations,
                };
                return undo_to_checkpoint(tool_ctx, a).await;
            }
            "oracle_compile_object" => {
                let a: CompileObjectArgs = parse_args(name, args)?;
                let subject = request_subject.clone();
                let grant_binding = grant_binding_for_context(&state, context);
                let audit = AuditCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &subject,
                };
                let tool_ctx = DbToolCtx {
                registered_action: crate::registry::approval_action(tool),
                dml_impact: request_dml_impact.as_ref(),
                profile_classifier: &state.profile_classifier,
                    cx,
                    conn,
                    profile_generation: state.profile_generation.as_ref(),
                    read_only_backstop: &state.read_only_backstop,
                    checkpoints: &state.checkpoints,
                    request_budget,
                    active_profile: state.active_profile.as_deref(),
                    session: &scoped_level,
                    execute_grants: &state.execute_grants,
                    scoped_grants: &state.scoped_grants,
                    grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                    write_intents: self.write_intents.as_deref(),
                    catalog_cache: &state.catalog_cache,
                    sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                    current_schema: current_schema.as_deref(),
                    audit,
                    quarantine: &self.quarantine,
                    edition_creation_reservations: &self.edition_creation_reservations,
                };
                return compile_object(tool_ctx, name, a).await;
            }
            "oracle_create_or_replace" | "oracle_change_request" => {
                let subject = request_subject.clone();
                let grant_binding = grant_binding_for_context(&state, context);
                let audit = AuditCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &subject,
                };
                let tool_ctx = DbToolCtx {
                registered_action: crate::registry::approval_action(tool),
                dml_impact: request_dml_impact.as_ref(),
                profile_classifier: &state.profile_classifier,
                    cx,
                    conn,
                    profile_generation: state.profile_generation.as_ref(),
                    read_only_backstop: &state.read_only_backstop,
                    checkpoints: &state.checkpoints,
                    request_budget,
                    active_profile: state.active_profile.as_deref(),
                    session: &scoped_level,
                    execute_grants: &state.execute_grants,
                    scoped_grants: &state.scoped_grants,
                    grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                    write_intents: self.write_intents.as_deref(),
                    catalog_cache: &state.catalog_cache,
                    sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                    current_schema: current_schema.as_deref(),
                    audit,
                    quarantine: &self.quarantine,
                    edition_creation_reservations: &self.edition_creation_reservations,
                };
                if tool == "oracle_change_request" {
                    return Box::pin(change_request::handle(tool_ctx, state.profile_generation.as_ref(), self.edition_owner.as_ref(), self.edition_staging.as_ref(), args)).await;
                }
                return create_or_replace(tool_ctx, name, parse_args(name, args)?).await;
            }
            "oracle_patch_source" => {
                let a: PatchSourceArgs = parse_args(name, args)?;
                let subject = request_subject.clone();
                let grant_binding = grant_binding_for_context(&state, context);
                let audit = AuditCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &subject,
                };
                let tool_ctx = DbToolCtx {
                registered_action: crate::registry::approval_action(tool),
                dml_impact: request_dml_impact.as_ref(),
                profile_classifier: &state.profile_classifier,
                    cx,
                    conn,
                    profile_generation: state.profile_generation.as_ref(),
                    read_only_backstop: &state.read_only_backstop,
                    checkpoints: &state.checkpoints,
                    request_budget,
                    active_profile: state.active_profile.as_deref(),
                    session: &scoped_level,
                    execute_grants: &state.execute_grants,
                    scoped_grants: &state.scoped_grants,
                    grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                    write_intents: self.write_intents.as_deref(),
                    catalog_cache: &state.catalog_cache,
                    sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                    current_schema: current_schema.as_deref(),
                    audit,
                    quarantine: &self.quarantine,
                    edition_creation_reservations: &self.edition_creation_reservations,
                };
                let (value, preview_entry) = patch_source(tool_ctx, name, a).await?;
                // Mutate the state-owned preview log only after the connection
                // borrows end and both request-limit guards restore explicitly.
                patch_preview_to_remember = preview_entry;
                Ok(value)
            }
            "oracle_list_profiles" => {
                ensure_no_args(name, args)?;
                profiles_response(&self.mcp_exposure, &self.profile_drain)
            }
            "oracle_connection_info" => {
                ensure_no_args(name, args)?;
                let mut value = connection_info_json(
                    state.active_profile.clone(),
                    observe_connection_info(cx, &observed_conn).await,
                    context.is_local_transport(),
                );
                if let Value::Object(map) = &mut value {
                    if let Some(finding) = state.profile_classifier.finding() {
                        map.insert("routine_classifier_finding".into(), json!({
                            "code": finding,
                            "admission": "unknown",
                            "next_step": "inspect the routine source, complete catalog access and engine diagnostics before retrying"
                        }));
                    }
                    map.insert(
                        "effective_access".to_owned(),
                        effective_access_json(&scoped_level),
                    );
                    if let Some(generation) = state.profile_generation.as_ref() {
                        map.insert("profile_generation_active".to_owned(), json!(true));
                        map.insert(
                            "profile_generation".to_owned(),
                            json!(generation.generation()),
                        );
                        map.insert(
                            "profile_generation_draining".to_owned(),
                            json!(generation.is_draining()),
                        );
                    } else if state.active_profile.is_some() {
                        map.insert("profile_generation_active".to_owned(), json!(false));
                    }
                    if let Some(stateless_conn) = state.stateless_conn.as_ref() {
                        map.insert(
                            "stateless_read_connection".to_owned(),
                            connection_strategy_json(cx, stateless_conn.as_ref()).await,
                        );
                        if let Some(connection) =
                            map.get_mut("connection").and_then(Value::as_object_mut)
                        {
                            connection.insert(
                                "connection_strategy".to_owned(),
                                json!("pinned_plus_stateless"),
                            );
                        }
                    }
                }
                Ok(value)
            }
            "oracle_diff" => {
                let a: DiffArgs = parse_args(name, args)?;
                let mode = diff_mode_from_args(&a)?;
                // Arc I: a flashback read resets the pinned session's
                // transaction, which erases the reversible workspace's savepoints
                // and every statement held above them. A cross-database diff
                // reads on its own transient connections and never touches the
                // pinned session, so it leaves the workspace intact.
                if matches!(mode, DiffMode::Time { .. }) {
                    ensure_workspace_closed(
                        &state.checkpoints,
                        "oracle_diff (its flashback read resets the session transaction)",
                    )?;
                }
                let timeout_seconds = a.timeout_seconds;
                let active_profile = state.active_profile.clone();
                with_call_timeout(
                    cx,
                    conn,
                    &self.quarantine,
                    final_budget.clone(),
                    timeout_seconds,
                    CompletionPolicy::EnforceDeadlineAfterBody,
                    || async {
                        let read_cx = narrow_to_read_path(cx);
                        dispatch_checkpoint(&read_cx, "oraclemcp.dispatch.diff.before")?;
                        let binds = a
                            .binds
                            .iter()
                            .map(json_to_bind)
                            .collect::<Result<Vec<_>, _>>()?;
                        let explicit_key = normalize_diff_key_columns(a.key.clone())?;
                        let caps = diff_query_caps_from_args(&a);

                        let (
                            before,
                            after,
                            key_columns,
                            source_a,
                            source_b,
                            fga_evidence,
                            relation_security,
                        ) =
                            match &mode {
                            DiffMode::Time { scn_a, scn_b } => {
                                let read = self
                                    .read_diff_time_pair(
                                        cx,
                                        TimeDiffReadRequest {
                                            conn,
                                            observed_conn: &observed_conn,
                                            metadata_conn: &guarded_metadata_conn,
                                            catalog_cache: &state.catalog_cache,
                                            sql: &a.sql,
                                            active_profile: active_profile.as_deref(),
                                            binds: &binds,
                                            caps,
                                            args: &a,
                                            explicit_key,
                                            scn_a: *scn_a,
                                            scn_b: *scn_b,
                                            subject: &request_subject,
                                            fga_evidence_policy: state.fga_evidence_policy,
                                            require_security_feature_evidence: state
                                                .require_security_feature_evidence,
                                            trusted_views: state.trusted_views.as_ref(),
                                            policy_scope: policy_scope::PolicyScope {
                                                policy: sql_policy.as_ref(),
                                                current_schema: current_schema.as_deref(),
                                                principal: context.principal_key(),
                                            },
                                            session: &scoped_level,
                                        },
                                    )
                                    .await?;
                                (
                                    read.before,
                                    read.after,
                                    read.key_columns,
                                    QueryDiffSource::scn(*scn_a),
                                    QueryDiffSource::scn(*scn_b),
                                    read.fga_evidence,
                                    read.relation_security,
                                )
                            }
                            DiffMode::Fleet {
                                profile_a,
                                scn_a,
                                profile_b,
                                scn_b,
                            } => {
                                let serialize_defaults =
                                    diff_serialize_options_from_args_with_policy(&a, None);
                                let side_a = self
                                    .read_diff_side_from_profile(
                                        cx,
                                        DiffSideRequest {
                                            side: DiffSide::A,
                                            profile: profile_a,
                                            sql: &a.sql,
                                            binds: &binds,
                                            caps,
                                            scn: *scn_a,
                                            serialize_defaults: serialize_defaults.clone(),
                                            subject: &request_subject,
                                            budget: &final_budget,
                                            infer_key: explicit_key.is_empty(),
                                            principal: context.principal_key(),
                                        },
                                    )
                                    .await?;
                                let side_b = self
                                    .read_diff_side_from_profile(
                                        cx,
                                        DiffSideRequest {
                                            side: DiffSide::B,
                                            profile: profile_b,
                                            sql: &a.sql,
                                            binds: &binds,
                                            caps,
                                            scn: *scn_b,
                                            serialize_defaults,
                                            subject: &request_subject,
                                            budget: &final_budget,
                                            infer_key: false,
                                            principal: context.principal_key(),
                                        },
                                    )
                                    .await?;
                                let before = side_a.response;
                                let after = side_b.response;
                                let mut relation_security = side_a.relation_security;
                                relation_security.extend(side_b.relation_security);
                                if !before.columns.is_empty()
                                    && !after.columns.is_empty()
                                    && before.columns != after.columns
                                {
                                    return Err(diff_shape_mismatch(
                                        profile_a,
                                        &before.columns,
                                        profile_b,
                                        &after.columns,
                                    ));
                                }
                                // Masked values are only ever tested for equality
                                // when both sides have rows. With one side empty
                                // every row of the other is a pure add/remove, so
                                // no masked value is compared and there is nothing
                                // to prove sound.
                                if before.row_count > 0 && after.row_count > 0 {
                                    let compared = if after.columns.is_empty() {
                                        &before.columns
                                    } else {
                                        &after.columns
                                    };
                                    let incomparable = incomparable_masked_columns(
                                        compared,
                                        before.mask_certificate.as_ref(),
                                        after.mask_certificate.as_ref(),
                                    );
                                    if !incomparable.is_empty() {
                                        return Err(diff_incomparable_masking(
                                            profile_a,
                                            profile_b,
                                            &incomparable,
                                        ));
                                    }
                                }
                                let key_columns = if explicit_key.is_empty() {
                                    side_a.inferred_key
                                } else {
                                    explicit_key
                                };
                                let fga_evidence = if side_a.fga_evidence == FgaEvidence::Proven
                                    && side_b.fga_evidence == FgaEvidence::Proven
                                {
                                    FgaEvidence::Proven
                                } else {
                                    FgaEvidence::Unavailable
                                };
                                (
                                    before,
                                    after,
                                    key_columns,
                                    QueryDiffSource::profile(profile_a).at_scn(*scn_a),
                                    QueryDiffSource::profile(profile_b).at_scn(*scn_b),
                                    fga_evidence,
                                    relation_security,
                                )
                            }
                        };

                        let before_mask_certificate = before.mask_certificate.clone();
                        let after_mask_certificate = after.mask_certificate.clone();
                        let diff = diff_query_responses(&before, &after, &key_columns)
                            .map_err(|err| invalid_args(err.to_string()))?
                            .with_sources(source_a, source_b);
                        dispatch_checkpoint(&read_cx, "oraclemcp.dispatch.diff.after")?;
                        let mut value = serde_json::to_value(diff).map_err(|err| {
                            ErrorEnvelope::new(
                                ErrorClass::Internal,
                                format!("oracle_diff serialization failed: {err}"),
                            )
                        })?;
                        if (before_mask_certificate.is_some()
                            || after_mask_certificate.is_some())
                            && let Some(object) = value.as_object_mut()
                        {
                            object.insert(
                                "mask_certificates".to_owned(),
                                json!({
                                    "before": before_mask_certificate,
                                    "after": after_mask_certificate,
                                }),
                            );
                        }
                        attach_fga_evidence(&mut value, fga_evidence);
                        attach_security_feature_evidence(&mut value, &relation_security);
                        Ok(value)
                    },
                )
                .await
            }
            "oracle_schema_inspect" => {
                let a: SchemaInspectArgs = parse_args(name, args)?;
                let compact_alias = name == "get_schema";
                let owner_arg = non_empty_arg(a.owner);
                let object_type = non_empty_arg(a.object_type.map(|value| value.to_string()));
                let name_like = non_empty_arg(a.name_like);
                let max_rows = if compact_alias {
                    a.max_rows
                        .unwrap_or(DEFAULT_GET_SCHEMA_MAX_ROWS)
                        .clamp(1, MAX_GET_SCHEMA_MAX_ROWS)
                } else {
                    a.max_rows
                        .unwrap_or(DEFAULT_SCHEMA_INSPECT_MAX_ROWS)
                        .clamp(1, MAX_SCHEMA_INSPECT_MAX_ROWS)
                };
                let owner_filter: Option<String> = match owner_arg.as_deref() {
                    Some("*") => None,
                    Some(owner) => Some(owner.to_owned()),
                    None => {
                        let info = describe_conn(cx, &observed_metadata_conn)
                            .await
                            .map_err(DbError::into_envelope)?;
                        Some(
                            info.current_schema
                                .ok_or_else(|| {
                                    DbError::Query(
                                        "owner is required because current_schema could not be detected"
                                            .to_owned(),
                                    )
                                })
                                .map_err(DbError::into_envelope)?,
                        )
                    }
                };
                let compact_default_projection = compact_alias && object_type.is_none();
                let cursor_binding = metadata_cursor_binding(
                    "get-schema",
                    state.active_profile.as_deref(),
                    owner_filter.as_deref(),
                    &format!(
                        "projection={};object_type={};name_like={}",
                        if compact_default_projection {
                            "TABLE,VIEW,PACKAGE"
                        } else {
                            "explicit"
                        },
                        object_type.as_deref().unwrap_or(""),
                        name_like.as_deref().unwrap_or(""),
                    ),
                );
                let offset = if compact_alias {
                    decode_metadata_cursor(
                        a.cursor.as_deref(),
                        GET_SCHEMA_CURSOR_SCOPE,
                        &cursor_binding,
                        MAX_GET_SCHEMA_CURSOR_OFFSET,
                        "get_schema",
                    )?
                } else {
                    if a.cursor.is_some() {
                        return Err(invalid_args(
                            "oracle_schema_inspect does not accept a cursor; use the get_schema alias for bounded continuation",
                        ));
                    }
                    0
                };
                dispatch_checkpoint(cx, "oraclemcp.dispatch.schema_inspect.before")?;
                let mut rows = if compact_alias {
                    let fetch_rows = max_rows.saturating_add(1);
                    if compact_default_projection {
                        list_schema_projection_page(
                            cx,
                            &guarded_metadata_conn,
                            owner_filter.as_deref(),
                            name_like.as_deref(),
                            offset,
                            fetch_rows,
                        )
                        .await
                    } else {
                        list_objects_page(
                            cx,
                            &guarded_metadata_conn,
                            owner_filter.as_deref(),
                            object_type.as_deref(),
                            name_like.as_deref(),
                            offset,
                            fetch_rows,
                        )
                        .await
                    }
                } else {
                    list_objects(
                        cx,
                        &guarded_metadata_conn,
                        owner_filter.as_deref(),
                        object_type.as_deref(),
                        name_like.as_deref(),
                        max_rows,
                    )
                    .await
                }
                .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.schema_inspect.after")?;
                let truncated = if compact_alias {
                    let more = rows.len() > max_rows;
                    rows.truncate(max_rows);
                    more
                } else {
                    rows.len() == max_rows
                };
                let response = json!({
                    "objects": rows_to_json(&rows),
                    "owner": owner_filter.as_deref().unwrap_or("*"),
                    "object_type": object_type,
                    "name_like": name_like,
                    "max_rows": max_rows,
                    "projection": if compact_default_projection { json!(["TABLE", "VIEW", "PACKAGE"]) } else { Value::Null },
                    "truncated": truncated,
                });
                if compact_alias {
                    Ok(add_metadata_cursor(
                        response,
                        GET_SCHEMA_CURSOR_SCOPE,
                        &cursor_binding,
                        offset,
                        max_rows,
                        MAX_GET_SCHEMA_CURSOR_OFFSET,
                    ))
                } else {
                    Ok(response)
                }
            }
            "oracle_search_objects" => {
                // E4: unified read-only object search/inspection. Read-only
                // dictionary surface (ALL_OBJECTS/ALL_TABLES/ALL_TAB_COLUMNS/…),
                // so it takes the read-path narrowed capability row like the
                // other dictionary tools and never executes caller SQL.
                let a: SearchObjectsArgs = parse_args(name, args)?;
                let detail =
                    SearchDetailLevel::parse(a.detail_level.as_deref()).ok_or_else(|| {
                        invalid_args("detail_level must be one of: names, summary, standard, full")
                    })?;
                let owner_arg = non_empty_arg(a.owner);
                let object_types = a.object_types.map(|values| {
                    values
                        .into_iter()
                        .map(|value| value.to_string())
                        .collect::<Vec<_>>()
                });
                let name_like = non_empty_arg(a.name_like);
                let max_rows = a
                    .max_rows
                    .unwrap_or(DEFAULT_SEARCH_OBJECTS_MAX_ROWS)
                    .clamp(1, MAX_SEARCH_OBJECTS_MAX_ROWS);
                if a.fleet {
                    if detail != SearchDetailLevel::Names {
                        return Err(invalid_args(
                            "fleet catalog requires detail_level=names so every merged field is \
                             covered by its source profile's egress policy",
                        ));
                    }
                    let owner_filter = owner_arg
                        .as_deref()
                        .filter(|owner| *owner != "*")
                        .map(str::to_owned);
                    let profiles = self
                        .profile_drain
                        .mcp_profiles_snapshot(&self.mcp_exposure)
                        .ok_or_else(|| {
                            ErrorEnvelope::new(
                                ErrorClass::RuntimeStateRequired,
                                "accepted runtime config snapshot is unavailable",
                            )
                        })?;
                    if self.connector.is_none() {
                        return Err(ErrorEnvelope::new(
                            ErrorClass::RuntimeStateRequired,
                            "fleet catalog is unavailable in this server instance",
                        )
                        .with_next_step(
                            "restart the server with a configured profile connector",
                        ));
                    }
                    let read_cx = narrow_to_read_path(cx);
                    dispatch_checkpoint(&read_cx, "oraclemcp.dispatch.fleet_catalog.before")?;
                    let mut remaining = max_rows;
                    let mut lanes = Vec::new();
                    for profile in profiles {
                        if remaining == 0 {
                            break;
                        }
                        if let Some(lane) = self
                            .read_fleet_catalog_profile(
                                cx,
                                FleetCatalogRequest {
                                    profile: profile.name,
                                    owner: owner_filter.as_deref(),
                                    object_types: object_types.as_deref(),
                                    name_like: name_like.as_deref(),
                                    max_rows: remaining,
                                    request_budget: &request_budget,
                                    subject: &request_subject,
                                },
                            )
                            .await
                        {
                            remaining = remaining.saturating_sub(lane.results.len());
                            lanes.push(lane);
                        }
                    }
                    dispatch_checkpoint(&read_cx, "oraclemcp.dispatch.fleet_catalog.after")?;
                    return Ok(fleet_catalog_response(
                        lanes,
                        owner_filter.as_deref(),
                        object_types.as_deref(),
                        name_like.as_deref(),
                        max_rows,
                    ));
                }
                let owner_filter: Option<String> = match owner_arg.as_deref() {
                    Some("*") => None,
                    Some(owner) => Some(owner.to_owned()),
                    None => {
                        let info = describe_conn(cx, &observed_metadata_conn)
                            .await
                            .map_err(DbError::into_envelope)?;
                        Some(
                            info.current_schema
                                .ok_or_else(|| {
                                    DbError::Query(
                                        "owner is required because current_schema could not be detected"
                                            .to_owned(),
                                    )
                                })
                                .map_err(DbError::into_envelope)?,
                        )
                    }
                };
                // A9: the dispatch-level handler work (cancellation checkpoints)
                // runs under the narrowed read-path row — no SPAWN / REMOTE /
                // RANDOM is reachable here.
                let read_cx = narrow_to_read_path(cx);
                dispatch_checkpoint(&read_cx, "oraclemcp.dispatch.search_objects.before")?;
                // The DB round trip is the single documented IO exception: the
                // object-safe, API-locked `OracleConnection` trait takes `&Cx`
                // (the full row) because the native driver needs `IO`, so the
                // round trip itself is handed the full `cx`. `ReadPathCaps` does
                // carry `IO`, but the locked trait cannot be made generic without
                // breaking object safety — narrowing therefore applies to the
                // handler scaffolding, and the IO call is the explicit exception.
                let results = if let Some(object_types) = object_types.as_deref() {
                    search_objects_by_types(
                        cx,
                        &guarded_metadata_conn,
                        owner_filter.as_deref(),
                        object_types,
                        name_like.as_deref(),
                        detail,
                        max_rows,
                    )
                    .await
                } else {
                    search_objects(
                        cx,
                        &guarded_metadata_conn,
                        owner_filter.as_deref(),
                        None,
                        name_like.as_deref(),
                        detail,
                        max_rows,
                    )
                    .await
                }
                .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(&read_cx, "oraclemcp.dispatch.search_objects.after")?;
                Ok(json!({
                    "owner": owner_filter.as_deref().unwrap_or("*"),
                    "object_types": object_types,
                    "name_like": name_like,
                    "detail_level": detail.as_str(),
                    "count": results.len(),
                    "results": results,
                    "max_rows": max_rows,
                    "truncated": results.len() == max_rows,
                }))
            }
            "oracle_orient" => {
                let a: OrientArgs = parse_args(name, args)?;
                let owner = orient_owner_arg(a.owner)?;
                let include = OrientInclude::parse(&a.include)?;
                let fleet = a.fleet;
                let max_rows = a
                    .max_rows
                    .unwrap_or(DEFAULT_ORIENT_MAX_ROWS)
                    .clamp(1, MAX_ORIENT_MAX_ROWS);
                let cursor_binding = metadata_cursor_binding(
                    "orient",
                    state.active_profile.as_deref(),
                    owner.as_deref(),
                    &include.cursor_selector(fleet),
                );
                let offset = decode_metadata_cursor(
                    a.cursor.as_deref(),
                    ORIENT_CURSOR_SCOPE,
                    &cursor_binding,
                    MAX_ORIENT_CURSOR_OFFSET,
                    "oracle_orient",
                )?;
                if fleet {
                    let profiles = self
                        .profile_drain
                        .mcp_fleet_profiles_snapshot(&self.mcp_exposure)
                        .ok_or_else(|| {
                            ErrorEnvelope::new(
                                ErrorClass::RuntimeStateRequired,
                                "accepted runtime config snapshot is unavailable",
                            )
                        })?;
                    let mut lanes = Vec::with_capacity(profiles.len());
                    for profile in profiles {
                        lanes.push(
                            self.read_orient_lane_from_profile(
                                cx,
                                profile.name,
                                owner.as_deref(),
                                offset,
                                max_rows,
                                &request_budget,
                            )
                            .await,
                        );
                    }
                    return Ok(add_metadata_cursor(
                        fleet_orient_response(lanes, &include, max_rows),
                        ORIENT_CURSOR_SCOPE,
                        &cursor_binding,
                        offset,
                        max_rows,
                        MAX_ORIENT_CURSOR_OFFSET,
                    ));
                }
                let catalog_revision = state.catalog_cache.generation().0;
                let cache_key = OrientSnapshotCacheKey {
                    profile: state.active_profile.clone(),
                    catalog_revision,
                    owner: owner.clone(),
                    max_rows,
                    offset,
                };
                let cached_snapshot = state
                    .orient_snapshots
                    .lock()
                    .map_err(|_| {
                        ErrorEnvelope::new(
                            ErrorClass::Internal,
                            "oracle_orient snapshot cache lock is poisoned",
                        )
                    })?
                    .get(&cache_key)
                    .cloned();
                let snapshot = if let Some(snapshot) = cached_snapshot {
                    snapshot.clone()
                } else {
                    dispatch_checkpoint(cx, "oraclemcp.dispatch.orient.before")?;
                    let snapshot = load_orient_snapshot(
                        cx,
                        &guarded_metadata_conn,
                        owner.as_deref(),
                        catalog_revision,
                        offset,
                        max_rows,
                    )
                    .await
                    .map_err(DbError::into_envelope)?;
                    dispatch_checkpoint(cx, "oraclemcp.dispatch.orient.after")?;
                    let mut snapshots = state.orient_snapshots.lock().map_err(|_| {
                        ErrorEnvelope::new(
                            ErrorClass::Internal,
                            "oracle_orient snapshot cache lock is poisoned",
                        )
                    })?;
                    if snapshots.len() >= MAX_ORIENT_SNAPSHOT_CACHE_ENTRIES {
                        snapshots.clear();
                    }
                    snapshots.insert(cache_key, snapshot.clone());
                    snapshot
                };
                Ok(add_metadata_cursor(
                    orient_snapshot_response(&snapshot, &include, max_rows),
                    ORIENT_CURSOR_SCOPE,
                    &cursor_binding,
                    offset,
                    max_rows,
                    MAX_ORIENT_CURSOR_OFFSET,
                ))
            }
            "oracle_list_schemas" => {
                let a: ListSchemasArgs = parse_args(name, args)?;
                let name_like = non_empty_arg(a.name_like);
                let max_rows = a
                    .max_rows
                    .unwrap_or(DEFAULT_SCHEMA_LIST_MAX_ROWS)
                    .clamp(1, MAX_SCHEMA_LIST_MAX_ROWS);
                dispatch_checkpoint(cx, "oraclemcp.dispatch.list_schemas.before")?;
                let rows = list_schemas(cx, &guarded_metadata_conn, name_like.as_deref(), max_rows)
                    .await
                    .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.list_schemas.after")?;
                Ok(json!({
                    "schemas": rows_to_json(&rows),
                    "name_like": name_like,
                    "max_rows": max_rows,
                    "truncated": rows.len() == max_rows,
                }))
            }
            "oracle_describe" => {
                let a: DescribeArgs = parse_args(name, args)?;
                let constraints_max_rows = a
                    .max_rows
                    .unwrap_or(DEFAULT_METADATA_MAX_ROWS)
                    .clamp(1, MAX_METADATA_MAX_ROWS);
                let table = required_non_empty_arg(name, "name", a.table)?;
                let (owner, table) =
                    owner_and_name_arg(cx, &observed_metadata_conn, a.owner, table, "table")
                        .await?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.describe_columns.before")?;
                let columns = describe_columns(cx, &guarded_metadata_conn, &owner, &table)
                    .await
                    .map_err(DbError::into_envelope)?;
                if columns.is_empty() {
                    return Err(ErrorEnvelope::new(
                        ErrorClass::ObjectNotFound,
                        format!("table or view {owner}.{table} was not found or is not visible to this session"),
                    )
                    .with_suggested_tool("oracle_schema_inspect")
                    .with_next_step(
                        "call oracle_schema_inspect to list the tables and views visible to this session",
                    )
                    .with_next_step(
                        "verify the owner, object name, and exact case for any double-quoted identifier",
                    ));
                }
                dispatch_checkpoint(cx, "oraclemcp.dispatch.describe_constraints.before")?;
                let mut constraints = describe_constraints(
                    cx,
                    &guarded_metadata_conn,
                    &owner,
                    &table,
                    constraints_max_rows.saturating_add(1),
                )
                .await
                .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.describe_constraints.after")?;
                let constraints_truncated = constraints.len() > constraints_max_rows;
                constraints.truncate(constraints_max_rows);
                Ok(json!({
                    "owner": owner,
                    "table": table,
                    "columns": rows_to_json(&columns),
                    "constraints": rows_to_json(&constraints),
                    "constraints_max_rows": constraints_max_rows,
                    "constraints_truncated": constraints_truncated,
                }))
            }
            "oracle_describe_index" => {
                let a: DescribeIndexArgs = parse_args(name, args)?;
                let (owner, object_name) =
                    owner_and_name_arg(cx, &observed_metadata_conn, a.owner, a.name, "index")
                        .await?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.describe_index.before")?;
                let desc = describe_index(cx, &guarded_metadata_conn, &owner, &object_name)
                    .await
                    .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.describe_index.after")?;
                Ok(json!({
                    "owner": owner,
                    "name": object_name,
                    "index": optional_row_to_json(desc.metadata.as_ref()),
                    "columns": rows_to_json(&desc.columns),
                    "expressions": rows_to_json(&desc.expressions),
                }))
            }
            "oracle_describe_trigger" => {
                let a: DescribeTriggerArgs = parse_args(name, args)?;
                let (owner, object_name) =
                    owner_and_name_arg(cx, &observed_metadata_conn, a.owner, a.name, "trigger")
                        .await?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.describe_trigger.before")?;
                let desc = describe_trigger(cx, &guarded_metadata_conn, &owner, &object_name)
                    .await
                    .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.describe_trigger.after")?;
                Ok(json!({
                    "owner": owner,
                    "name": object_name,
                    "trigger": optional_row_to_json(desc.metadata.as_ref()),
                }))
            }
            "oracle_describe_view" => {
                let a: DescribeViewArgs = parse_args(name, args)?;
                let (owner, object_name) =
                    owner_and_name_arg(cx, &observed_metadata_conn, a.owner, a.name, "view")
                        .await?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.describe_view.before")?;
                let desc = describe_view(cx, &guarded_metadata_conn, &owner, &object_name)
                    .await
                    .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.describe_view.after")?;
                Ok(json!({
                    "owner": owner,
                    "name": object_name,
                    "view": optional_row_to_json(desc.metadata.as_ref()),
                    "columns": rows_to_json(&desc.columns),
                }))
            }
            "oracle_get_ddl" => {
                let a: GetDdlArgs = parse_args(name, args)?;
                let (owner, object_name) =
                    owner_and_name_arg(cx, &observed_metadata_conn, a.owner, a.name, "name")
                        .await?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.get_ddl.before")?;
                let ddl = get_ddl(
                    cx,
                    &guarded_metadata_conn,
                    &a.object_type,
                    &owner,
                    &object_name,
                )
                .await
                .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.get_ddl.after")?;
                let truncated = ddl.as_ref().is_some_and(|ddl| ddl.truncated);
                let ddl_char_count = ddl.as_ref().map(|ddl| ddl.char_count);
                let returned_ddl_char_count = ddl.as_ref().map(|ddl| ddl.text.chars().count());
                let ddl = ddl.map(|ddl| ddl.text);
                Ok(json!({
                    "owner": owner,
                    "name": object_name,
                    "ddl": ddl,
                    "ddl_char_count": ddl_char_count,
                    "returned_ddl_char_count": returned_ddl_char_count,
                    "truncated": truncated,
                    "truncation": {
                        "ddl_prefix": truncated,
                        "kind": if truncated { "DBMS_METADATA prefix" } else { "complete" },
                    },
                    "next_step": if truncated {
                        "DDL exceeds the fixed 4000-character server prefix; this response is explicitly partial and must not be executed as a complete document"
                    } else {
                        "DDL is complete"
                    },
                }))
            }
            "oracle_get_source" => {
                let a: GetSourceArgs = parse_args(name, args)?;
                let max_chars = a.max_chars.unwrap_or(DEFAULT_SOURCE_MAX_CHARS);
                let (from_line, to_line) = source_line_range(a.from_line, a.to_line)?;
                let (owner, object_name) =
                    owner_and_name_arg(cx, &observed_metadata_conn, a.owner, a.name, "name")
                        .await?;
                match a.object_type.as_deref().filter(|s| !s.trim().is_empty()) {
                    Some(object_type) => {
                        dispatch_checkpoint(cx, "oraclemcp.dispatch.get_source.before")?;
                        let source = get_source(
                            cx,
                            &guarded_metadata_conn,
                            &owner,
                            &object_name,
                            object_type,
                            SourceReadOptions {
                                from_line,
                                to_line,
                                max_chars,
                            },
                        )
                        .await
                        .map_err(DbError::into_envelope)?;
                        dispatch_checkpoint(cx, "oraclemcp.dispatch.get_source.after")?;
                        let range = source_range_metadata(&source, from_line, to_line)?;
                        Ok(json!({
                            "source": source,
                            "range": range,
                        }))
                    }
                    None => {
                        dispatch_checkpoint(cx, "oraclemcp.dispatch.get_sources_by_name.before")?;
                        let sources = get_sources_by_name(
                            cx,
                            &guarded_metadata_conn,
                            &owner,
                            &object_name,
                            from_line,
                            to_line,
                            max_chars,
                        )
                        .await
                        .map_err(DbError::into_envelope)?;
                        dispatch_checkpoint(cx, "oraclemcp.dispatch.get_sources_by_name.after")?;
                        let returned_ranges = sources
                            .iter()
                            .map(|source| {
                                source_range_metadata(source, from_line, to_line).map(|range| {
                                    json!({
                                        "object_type": source.object_type,
                                        "range": range,
                                    })
                                })
                            })
                            .collect::<Result<Vec<_>, _>>()?;
                        Ok(json!({
                            "owner": owner,
                            "name": object_name,
                            "source_count": sources.len(),
                            "range": {
                                "from_line": from_line,
                                "to_line": to_line,
                            },
                            "returned_ranges": returned_ranges,
                            "sources": sources,
                        }))
                    }
                }
            }
            "oracle_top_queries" => {
                let a: TopQueriesArgs = parse_args(name, args)?;
                let metric = match a.metric.as_deref() {
                    None => oraclemcp_db::TopSqlMetric::Elapsed,
                    Some(raw) => oraclemcp_db::TopSqlMetric::parse(raw).ok_or_else(|| {
                        invalid_args(format!(
                            "unknown metric '{raw}': use elapsed, cpu, buffer_gets, or disk_reads"
                        ))
                    })?,
                };
                let top_n = a.top_n.unwrap_or(20);
                let min_pct = a.min_pct_of_total;
                let sql_id = a.sql_id;
                let sql_text = a.sql_text;
                let historical = a.historical;
                let timeout_seconds = a.timeout_seconds;
                // Read-only diagnostic: resolve the source (free live cursor cache
                // by default; AWR only when the Diagnostics Pack is licensed, else
                // Statspack, else a structured-unavailable error), build the ranked
                // SQL, and run it as a bounded read.
                return with_call_timeout(
                    cx,
                    conn,
                    &self.quarantine,
                    request_budget,
                    timeout_seconds,
                    CompletionPolicy::EnforceDeadlineAfterBody,
                    || async {
                        self.read_top_queries_catalog(
                            cx,
                            &guarded_conn,
                            metric,
                            read_executor::TopQueriesOptions {
                                top_n,
                                min_pct,
                                sql_id, // live cursor identity filter
                                sql_text, // bounded live SQL-text filter
                                historical,
                                diagnostics_pack_licensed: state
                                    .profile_generation
                                    .as_ref()
                                    .is_some_and(|lease| {
                                        lease
                                            .config()
                                            .and_then(|config| config.profile(lease.profile()))
                                            .is_some_and(
                                                ConnectionProfile::diagnostics_pack_licensed,
                                            )
                                    }),
                            },
                        )
                        .await
                    },
                )
                .await;
            }
            "oracle_plan_timeline" => {
                let a: PlanTimelineArgs = parse_args(name, args)?;
                let sql_id = a.sql_id;
                let max_points = a.max_points.unwrap_or(100);
                let timeout_seconds = a.timeout_seconds;
                // AWR is a licensed historical source. The DB helper probes
                // control_management_pack_access before it can issue any
                // DBA_HIST_* statement, and returns a typed refusal when the
                // license cannot be positively established.
                return with_call_timeout(
                    cx,
                    conn,
                    &self.quarantine,
                    request_budget,
                    timeout_seconds,
                    CompletionPolicy::EnforceDeadlineAfterBody,
                    || async {
                        let timeline = oraclemcp_db::plan_cost_timeline_with_license(
                            cx,
                            &guarded_conn,
                            &sql_id,
                            max_points,
                            state.profile_generation.as_ref().is_some_and(|lease| {
                                lease
                                    .config()
                                    .and_then(|config| config.profile(lease.profile()))
                                    .is_some_and(ConnectionProfile::diagnostics_pack_licensed)
                            }),
                        )
                        .await?;
                        Ok(json!({
                            "sql_id": timeline.sql_id,
                            "points": timeline.points,
                            "note": timeline.note,
                        }))
                    },
                )
                .await;
            }
            "oracle_db_health" => {
                let a: DbHealthArgs = parse_args(name, args)?;
                let request =
                    oraclemcp_db::parse_health_request(a.health_type.as_deref().unwrap_or("all"));
                let timeout_seconds = a.timeout_seconds;
                // Read-only DBA health suite: each requested subcheck runs a pure
                // V$/DBA_*/ALL_* read with DBA_*->ALL_* privilege degradation, and
                // any per-subcheck failure becomes a structured `skipped` finding
                // rather than failing the whole call. Unknown subcheck names are
                // reported, never fatal.
                return with_call_timeout(
                    cx,
                    conn,
                    &self.quarantine,
                    request_budget,
                    timeout_seconds,
                    CompletionPolicy::EnforceDeadlineAfterBody,
                    || async {
                    let findings = match oraclemcp_db::run_health(
                        cx,
                        &guarded_conn,
                        &request.subchecks,
                    )
                    .await
                    {
                        Ok(findings) => findings,
                        Err(err) => {
                            if err.is_uncertain_session_state() {
                                mark_connection_quarantined(
                                    &self.quarantine,
                                    AuditOutcome::UnknownDiscarded,
                                    format!(
                                        "oracle_db_health aborted at an uncertain database boundary: {err}"
                                    ),
                                )?;
                            }
                            return Err(DbError::into_envelope(err));
                        }
                    };
                    let checks_run: Vec<&str> = findings
                        .iter()
                        .filter(|f| {
                            f.detail.get("status").and_then(Value::as_str) == Some("ok")
                        })
                        .map(|f| f.subcheck.name())
                        .collect();
                    let checks_skipped: Vec<&str> = findings
                        .iter()
                        .filter(|f| {
                            f.detail.get("status").and_then(Value::as_str) == Some("skipped")
                        })
                        .map(|f| f.subcheck.name())
                        .collect();
                    let checks_failed: Vec<&str> = findings
                        .iter()
                        .filter(|f| {
                            f.detail.get("status").and_then(Value::as_str) == Some("failed")
                        })
                        .map(|f| f.subcheck.name())
                        .collect();
                    Ok(json!({
                        "findings": serde_json::to_value(&findings).unwrap_or(Value::Null),
                        "checks_run": checks_run,
                        "checks_skipped": checks_skipped,
                        "checks_failed": checks_failed,
                        "unknown_checks": request.unknown,
                    }))
                    },
                )
                .await;
            }
            "oracle_compile_errors" => {
                let a: CompileErrorsArgs = parse_args(name, args)?;
                let max_rows = a
                    .max_rows
                    .unwrap_or(DEFAULT_METADATA_MAX_ROWS)
                    .clamp(1, MAX_METADATA_MAX_ROWS);
                let object_name = non_empty_arg(a.name);
                match object_name {
                    Some(object_name) => {
                        let (owner, object_name) =
                            owner_and_name_arg(
                                cx,
                                &observed_metadata_conn,
                                a.owner,
                                object_name,
                                "name",
                            )
                                .await?;
                        dispatch_checkpoint(cx, "oraclemcp.dispatch.compile_errors.before")?;
                        let mut rows = compile_errors(
                            cx,
                            &guarded_metadata_conn,
                            &owner,
                            Some(&object_name),
                            max_rows.saturating_add(1),
                        )
                        .await
                        .map_err(DbError::into_envelope)?;
                        dispatch_checkpoint(cx, "oraclemcp.dispatch.compile_errors.after")?;
                        let truncated = rows.len() > max_rows;
                        rows.truncate(max_rows);
                        Ok(json!({
                            "owner": owner,
                            "name": object_name,
                            "errors": rows_to_json(&rows),
                            "max_rows": max_rows,
                            "truncated": truncated,
                        }))
                    }
                    None => {
                        let owner = owner_or_current_cx(cx, &observed_metadata_conn, a.owner)
                            .await
                            .map_err(DbError::into_envelope)?;
                        dispatch_checkpoint(cx, "oraclemcp.dispatch.compile_errors.before")?;
                        let mut rows = compile_errors(
                            cx,
                            &guarded_metadata_conn,
                            &owner,
                            None,
                            max_rows.saturating_add(1),
                        )
                        .await
                        .map_err(DbError::into_envelope)?;
                        dispatch_checkpoint(cx, "oraclemcp.dispatch.compile_errors.after")?;
                        let truncated = rows.len() > max_rows;
                        rows.truncate(max_rows);
                        Ok(json!({
                            "owner": owner,
                            "errors": rows_to_json(&rows),
                            "max_rows": max_rows,
                            "truncated": truncated,
                        }))
                    }
                }
            }
            "oracle_search_source" => {
                let a: SearchSourceArgs = parse_args(name, args)?;
                let max_rows = a
                    .max_rows
                    .unwrap_or(DEFAULT_SEARCH_MAX_ROWS)
                    .clamp(1, MAX_SEARCH_MAX_ROWS);
                let max_line_chars = a
                    .max_line_chars
                    .unwrap_or(DEFAULT_SEARCH_MAX_LINE_CHARS)
                    .clamp(MIN_SEARCH_MAX_LINE_CHARS, MAX_SEARCH_MAX_LINE_CHARS);
                let requested_owner = non_empty_arg(a.owner);
                let owner = match requested_owner.as_deref() {
                    Some("*") => None,
                    Some(owner) => Some(owner.to_ascii_uppercase()),
                    None => Some(
                        owner_or_current_cx(cx, &observed_metadata_conn, None)
                            .await
                            .map_err(DbError::into_envelope)?,
                    ),
                };
                let object_type = non_empty_arg(a.object_type.map(|value| value.to_string()));
                let name_like = non_empty_arg(a.name_like);
                dispatch_checkpoint(cx, "oraclemcp.dispatch.search_source.before")?;
                let rows = search_source(
                    cx,
                    &guarded_metadata_conn,
                    owner.as_deref(),
                    &a.needle,
                    object_type.as_deref(),
                    name_like.as_deref(),
                    max_rows,
                )
                .await
                .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.search_source.after")?;
                let (matches, truncated_lines) = source_search_rows_to_json(&rows, max_line_chars);
                Ok(json!({
                    "owner": owner.as_deref().unwrap_or("*"),
                    "object_type": object_type,
                    "name_like": name_like,
                    "max_rows": max_rows,
                    "max_line_chars": max_line_chars,
                    "truncated_lines": truncated_lines,
                    "matches": matches,
                }))
            }
            "oracle_plscope_inspect" => {
                let a: PlscopeInspectArgs = parse_args(name, args)?;
                let max_rows = a
                    .max_rows
                    .unwrap_or(DEFAULT_METADATA_MAX_ROWS)
                    .clamp(1, MAX_METADATA_MAX_ROWS);
                let object_name = required_non_empty_arg(name, "name", a.name)?;
                let (owner, object_name) =
                    owner_and_name_arg(
                        cx,
                        &observed_metadata_conn,
                        a.owner,
                        object_name,
                        "name",
                    )
                    .await?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.plscope_identifiers.before")?;
                let mut identifiers = plscope_identifiers(
                    cx,
                    &guarded_metadata_conn,
                    &owner,
                    &object_name,
                    max_rows.saturating_add(1),
                )
                .await
                .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.plscope_identifiers.after")?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.plscope_statements.before")?;
                let mut statements = plscope_statements(
                    cx,
                    &guarded_metadata_conn,
                    &owner,
                    &object_name,
                    max_rows.saturating_add(1),
                )
                .await
                .map_err(DbError::into_envelope)?;
                dispatch_checkpoint(cx, "oraclemcp.dispatch.plscope_statements.after")?;
                let identifiers_truncated = identifiers.len() > max_rows;
                identifiers.truncate(max_rows);
                let statements_truncated = statements.len() > max_rows;
                statements.truncate(max_rows);
                // A declaration can only be called unused after the complete
                // identifier graph was inspected; emitting a partial-list
                // verdict would be a silent false positive.
                let unused_declarations = if identifiers_truncated {
                    Vec::new()
                } else {
                    find_unused_declarations(&identifiers)
                };
                let dynamic_sql_lines = execute_immediate_audit(&statements);
                Ok(json!({
                    "owner": owner,
                    "name": object_name,
                    "identifier_count": identifiers.len(),
                    "statement_count": statements.len(),
                    "max_rows": max_rows,
                    "identifiers_truncated": identifiers_truncated,
                    "statements_truncated": statements_truncated,
                    "truncated": identifiers_truncated || statements_truncated,
                    "unused_declarations_complete": !identifiers_truncated,
                    "unused_declarations": unused_declarations,
                    "dynamic_sql_lines": dynamic_sql_lines,
                    "identifiers": identifiers,
                    "statements": statements,
                }))
            }
            "oracle_explain_plan" => {
                let a: ExplainPlanArgs = parse_args(name, args)?;
                if !is_read_query_candidate(&a.sql) {
                    ensure_read_only(&a.sql)?;
                }
                ensure_explain_plan_write_allowed(&a, &scoped_level)?;
                let relations = read_executor::resolve_hard_parse_relations(
                    cx,
                    conn,
                    &state.catalog_cache,
                    &a.sql,
                )
                .await?;
                let closure = prove_hard_parse_effect_closure(
                    cx,
                    conn,
                    &a.sql,
                    &relations,
                )
                .await;
                let hard_parse_observation = closure.requires_observation();
                if let Some(error) = hard_parse_closure_error(
                    closure.clone(),
                    state.require_hard_parse_evidence,
                ) {
                    return Err(error);
                }
                // Prefer the typed hard-parse refusal when catalog evidence
                // proves a callback could run. The ordinary read-only guard
                // still rejects every non-READ_ONLY statement before EXPLAIN.
                ensure_read_only(&a.sql)?;
                let explain_policy_functions = state
                    .profile_classifier
                    .policy_function_prover(&state.catalog_cache);
                let read = read_executor::resolve_query_block_read_with_security_policy(
                    cx,
                    conn,
                    &state.catalog_cache,
                    &a.sql,
                    false,
                    read_executor::ReadProofPolicy {
                        fga_evidence: state.fga_evidence_policy,
                        require_security_feature_evidence: state.require_security_feature_evidence,
                        trusted_views: state.trusted_views.as_ref(),
                        policy_functions: explain_policy_functions.as_deref(),
                    },
                )
                .await?;
                let fga_evidence = read.fga_evidence;
                let relation_security = read.relation_security;
                read_executor::append_view_proof_admission_audit(
                    cx, conn,
                    AuditEntryCtx { auditor: self.auditor.as_deref(), subject: &request_subject, db_evidence: None, impact: None },
                    "oracle_explain_plan", &a.sql, &read.view_proofs,
                ).await?;
                if fga_evidence == FgaEvidence::Unavailable {
                    append_fga_evidence_unavailable_audit(
                        AuditEntryCtx {
                            auditor: self.auditor.as_deref(),
                            subject: &request_subject,
                            db_evidence: None,
                            impact: None,
                        },
                        "oracle_explain_plan",
                    )?;
                }
                append_security_feature_evidence_unavailable_audit(
                    AuditEntryCtx {
                        auditor: self.auditor.as_deref(),
                        subject: &request_subject,
                        db_evidence: None,
                        impact: None,
                    },
                    "oracle_explain_plan",
                    &relation_security,
                )?;
                let configured_plan_table = self
                    .profile_drain
                    .accepted_config()
                    .and_then(|config| {
                        state
                            .active_profile
                            .as_deref()
                            .and_then(|profile| config.profile(profile))
                            .and_then(|profile| profile.explain_plan_table.clone())
                    });
                let table = resolve_plan_table(
                    cx,
                    conn,
                    configured_plan_table.as_deref(),
                )
                .await
                .map_err(|error: PlanTableUnavailable| explain_plan_unavailable(error.reason()))?;
                if state.require_hard_parse_evidence
                    && table.verification_observation().is_some()
                {
                    return Err(explain_plan_unavailable("no_privilege"));
                }
                let statement_id = PlanStatementId::generate().map_err(DbError::into_envelope)?;
                let audit_db_evidence =
                    collect_read_audit_db_evidence(cx, self.auditor.as_deref(), conn).await?;
                let audit_entry = AuditEntryCtx {
                    auditor: self.auditor.as_deref(),
                    subject: &request_subject,
                    db_evidence: audit_db_evidence.as_ref(),
                    impact: None,
                };
                let audit_transcript = explain_plan_audit_transcript(
                    &a.sql,
                    &table,
                    &statement_id,
                    hard_parse_observation,
                );
                dispatch_checkpoint(cx, "oraclemcp.dispatch.explain_plan.before")?;
                append_explain_plan_audit(
                    audit_entry,
                    &audit_transcript,
                    AuditOutcome::Pending,
                )?;
                if hard_parse_observation || table.verification_observation().is_some() {
                    append_hard_parse_evidence_unavailable_audit(
                        AuditEntryCtx {
                            auditor: self.auditor.as_deref(),
                            subject: &request_subject,
                            db_evidence: None,
                            impact: None,
                        },
                        "oracle_explain_plan",
                        hard_parse_observation,
                        table.verification_observation(),
                    )?;
                }
                if let Err(error) = conn.execute(cx, EXPLAIN_SAVEPOINT_SQL, &[]).await {
                    append_explain_plan_audit(
                        audit_entry,
                        &audit_transcript,
                        AuditOutcome::Failed,
                    )?;
                    if is_read_only_transaction_error(&error) {
                        return Err(explain_plan_unavailable("read_only_txn"));
                    }
                    return Err(DbError::into_envelope(error));
                }
                let operation = async {
                    let rows = explain_plan(
                        cx,
                        conn,
                        &a.sql,
                        &table,
                        &statement_id,
                        a.read_only_standby,
                    )
                    .await?;
                    let mut response = json!({
                        "plan": rows_to_json(&rows),
                        "diagnostic_write": {
                            "statement": "EXPLAIN PLAN",
                            "writes": "PLAN_TABLE",
                            "statement_id": statement_id.as_str(),
                            "required_level": OperatingLevel::ReadWrite,
                            "savepoint": "OMCP_EXPLAIN_PLAN",
                            "explicitly_allowed": a.allow_plan_table_write,
                            "rolled_back": true,
                        },
                    });
                    let mut verification_observations = Vec::new();
                    if hard_parse_observation {
                        verification_observations.push("hard_parse_evidence_no_privilege");
                    }
                    if let Some(observation) = table.verification_observation() {
                        verification_observations.push(observation);
                    }
                    if !verification_observations.is_empty() {
                        response["verification_observations"] = json!(verification_observations);
                    }
                    match plan_cost_estimate(cx, conn, &table, &statement_id).await {
                        Ok(Some(estimate)) => {
                            if let Ok(value) = serde_json::to_value(&estimate) {
                                response["cost_estimate"] = value;
                            }
                        }
                        Ok(None) => {
                            response["cost_estimate_unavailable"] = json!(
                                "PLAN_TABLE returned no scoped plan-root (id=0) row for a cost estimate"
                            );
                        }
                        Err(error) => {
                            response["cost_estimate_unavailable"] =
                                json!(format!("cost estimate unavailable: {error}"));
                        }
                    }
                    Ok::<Value, DbError>(response)
                }
                .await;
                if let Err(cleanup_err) = rollback_explain_savepoint(cx, conn).await {
                    let message = format!(
                        "EXPLAIN PLAN completed, but savepoint rollback failed: {cleanup_err}"
                    );
                    mark_connection_quarantined(
                        &self.quarantine,
                        AuditOutcome::UnknownDiscarded,
                        message.clone(),
                    )?;
                    append_explain_plan_audit(
                        audit_entry,
                        &audit_transcript,
                        AuditOutcome::UnknownDiscarded,
                    )?;
                    return Err(
                        quarantined_db_error(QuarantineOutcome::UnknownDiscarded, message)
                        .into_envelope(),
                    );
                }
                append_explain_plan_audit(
                    audit_entry,
                    &audit_transcript,
                    AuditOutcome::RolledBack,
                )?;
                let mut response = match operation {
                    Ok(response) => response,
                    Err(error) if is_read_only_transaction_error(&error) => {
                        return Err(explain_plan_unavailable("read_only_txn"));
                    }
                    Err(error) => return Err(DbError::into_envelope(error)),
                };
                dispatch_checkpoint(cx, "oraclemcp.dispatch.explain_plan.after")?;
                attach_fga_evidence(&mut response, fga_evidence);
                attach_security_feature_evidence(&mut response, &relation_security);
                Ok(response)
            }
            other => {
                if let Some(loaded) = state.custom_catalog.catalog.get(other) {
                    if loaded.required_level <= OperatingLevel::ReadOnly && loaded.def.routine.is_none() {
                        Err(ErrorEnvelope::new(
                            ErrorClass::Internal,
                            "custom read bypassed the guarded read dispatch entry",
                        ))
                    } else {
                        let grant_binding = grant_binding_for_context(&state, context);
                        let active_profile = state.active_profile.clone();
                        let audit = AuditCtx {
                            auditor: self.auditor.as_deref(),
                            subject: &request_subject,
                        };
                        let tool_ctx = DbToolCtx {
                registered_action: state.custom_catalog.descriptors.iter().find(|descriptor| descriptor.name == other).and_then(|descriptor| descriptor.approval_action),
                dml_impact: request_dml_impact.as_ref(),
                            profile_classifier: &state.profile_classifier,
                            cx,
                            conn,
                            profile_generation: state.profile_generation.as_ref(),
                            read_only_backstop: &state.read_only_backstop,
                            checkpoints: &state.checkpoints,
                            request_budget,
                            active_profile: active_profile.as_deref(),
                            session: &scoped_level,
                            execute_grants: &state.execute_grants,
                            scoped_grants: &state.scoped_grants,
                            grant_binding: &grant_binding,
                impact_generations: impact_generations(&state, context),
                            write_intents: self.write_intents.as_deref(),
                            catalog_cache: &state.catalog_cache,
                            sql_policy: sql_policy.as_ref(),
                sql_policy_provider: Some(&self.sql_policy),
                            current_schema: current_schema.as_deref(),
                            audit,
                            quarantine: &self.quarantine,
                            edition_creation_reservations: &self.edition_creation_reservations,
                        };
                        if loaded.def.routine.is_some() {
                            let plan = state.custom_catalog.package_plans.get(other)
                                .ok_or_else(|| package_unavailable("package tool has no live activation"))?
                                .as_ref().map_err(Clone::clone)?;
                            let gate = state.custom_catalog.package_gates.get(other).ok_or_else(|| package_unavailable("missing package run gate"))?;
                            Box::pin(self.execute_package_call(tool_ctx, plan, &args, state.profile_generation.as_ref(), gate)).await
                        } else {
                            let execute_args = pending_execute_args.take().expect("registered SQL arguments were prepared before count");
                            execute_sql(tool_ctx, other, execute_args).await
                        }
                    }
                } else {
                    Err(invalid_args(format!(
                        "unknown tool: {other:?} (call oracle_capabilities for the tool surface)"
                    )))
                }
            }
            }
        })
        .await;

        let budget_after = final_budget.enforce(cx).map_err(DbError::into_envelope);
        let metadata_restore_error = metadata_limits.and_then(|limits| limits.restore().err());
        let primary_restore_error = primary_limits.restore().err();
        if alter_session_attempted {
            // An error after Oracle accepted ALTER SESSION can leave its
            // settings changed. Invalidate even on an uncertain result.
            state.grant_generation = state.grant_generation.saturating_add(1);
            state.execute_grants.clear();
            state.pending_scopes.clear();
            state.scoped_grants.revoke_all();
            state.execute_approved_tokens.clear();
        }
        match result {
            Err(primary) => {
                if let Some(restore_err) = primary_restore_error {
                    let _ = mark_connection_quarantined(
                        &self.quarantine,
                        AuditOutcome::UnknownDiscarded,
                        format!(
                            "database operation failed and request-limit restoration also failed: {restore_err}"
                        ),
                    );
                }
                if let Some(restore_err) = metadata_restore_error {
                    tracing::warn!(
                        error = %restore_err,
                        "stateless read request-limit restoration also failed; the active primary session remains independent"
                    );
                }
                Err(primary)
            }
            Ok(mut value) => {
                let effect_succeeded = response_reports_terminal_effect(tool, &value);
                if let Some(restore_err) = primary_restore_error {
                    return Err(limit_restore_failure(
                        &self.quarantine,
                        effect_succeeded,
                        restore_err,
                    ));
                }
                if let Some(restore_err) = metadata_restore_error {
                    return Err(DbError::into_envelope(restore_err));
                }
                match budget_after {
                    Ok(()) => {
                        if let Some(preview_entry) = patch_preview_to_remember {
                            remember_patch_preview(&mut state, preview_entry);
                        }
                        Ok(value)
                    }
                    Err(err) if effect_succeeded => {
                        value.annotate_deadline_after_effect();
                        tracing::warn!(error = %err.message, "request deadline observed after a completed database effect");
                        Ok(value)
                    }
                    Err(err) => Err(err),
                }
            }
        }
    }

    async fn drive_query_row_stream(
        &self,
        cx: &Cx,
        mut plan: QueryRowStreamPlan,
        frames: ToolStreamSender,
    ) -> Result<Value, ErrorEnvelope> {
        let mut row_count = 0usize;
        let mut total_bytes = 0usize;
        let mut truncated = false;
        let mut disconnected = false;
        let mut failure: Option<ErrorEnvelope> = None;
        loop {
            if let Err(err) = plan
                .request_budget
                .enforce(cx)
                .map_err(DbError::into_envelope)
            {
                failure = Some(err);
                break;
            }
            let next = plan
                .stream
                .next_row(cx)
                .await
                .map_err(|err| self.stream_db_error_envelope(err));
            let row = match next {
                Ok(Some(row)) => row,
                Ok(None) => break,
                Err(err) => {
                    failure = Some(err);
                    break;
                }
            };
            if row_count >= MAX_QUERY_STREAM_ROWS {
                truncated = true;
                break;
            }
            let row_json = serialize_row(&row, &plan.serialize_opts);
            total_bytes = total_bytes.saturating_add(
                serde_json::to_vec(&row_json)
                    .map(|bytes| bytes.len())
                    .unwrap_or(0),
            );
            let seq = u64::try_from(row_count).unwrap_or(u64::MAX);
            if !send_stream_frame(cx, &frames, ToolStreamFrame::Row { seq, row: row_json }).await {
                disconnected = true;
                break;
            }
            row_count = row_count.saturating_add(1);
        }
        let recover = recover_row_stream_cleanup(cx, plan.stream)
            .await
            .map_err(|err| self.stream_db_error_envelope(err));
        recover?;
        if let Some(err) = failure {
            return Err(err);
        }
        if disconnected {
            return Err(ErrorEnvelope::new(
                ErrorClass::Timeout,
                "stream receiver disconnected before oracle_query row streaming completed",
            ));
        }
        let next_cursor = if truncated {
            Value::String(seal_raw_query_cursor(
                &(plan.start_offset + row_count).to_string(),
                &plan.cursor_sql,
                plan.active_profile.as_deref(),
            ))
        } else {
            Value::Null
        };
        Ok(json!({
            "streaming": true,
            "streaming_mode": "rows",
            "columns": plan.columns,
            "row_count": row_count,
            "total_bytes": total_bytes,
            "truncated": truncated,
            "next_cursor": next_cursor,
        }))
    }

    async fn emit_chunked_stream_frames(
        cx: &Cx,
        response: Value,
        frames: ToolStreamSender,
    ) -> Result<Value, ErrorEnvelope> {
        if let Some(chunks) = response.get("chunks").and_then(Value::as_array) {
            for (idx, chunk) in chunks.iter().enumerate() {
                let seq = chunk
                    .get("seq")
                    .and_then(Value::as_u64)
                    .unwrap_or(idx as u64);
                if !send_stream_frame(
                    cx,
                    &frames,
                    ToolStreamFrame::Chunk {
                        seq,
                        chunk: chunk.clone(),
                    },
                )
                .await
                {
                    return Err(ErrorEnvelope::new(
                        ErrorClass::Timeout,
                        "stream receiver disconnected before oracle_query chunk fallback completed",
                    ));
                }
            }
        }
        Ok(response)
    }
}

#[cfg(test)]
#[path = "h6r4w_contract_tests.rs"]
mod h6r4w_contract_tests;
#[cfg(test)]
#[path = "object_types_contract_tests.rs"]
mod object_types_contract_tests;
#[cfg(test)]
mod tests;
