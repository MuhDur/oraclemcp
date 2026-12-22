#![forbid(unsafe_code)]
// The canonical shared foundation (ADR-0006) is a product API: every public
// item carries rustdoc, enforced here so the surface never silently grows an
// undocumented item.
#![deny(missing_docs)]

//! Oracle connectivity for the `oraclemcp` server (plan §4.3, §5.1, §5.2; bead
//! P0-3) — and the **canonical shared Oracle foundation** for the two-binary
//! family (ADR-0006).
//!
//! # Canonical foundation (ADR-0006)
//!
//! `oraclemcp-db` is the single, deliberately-governed home for the
//! correctness-critical Oracle layer that both `oraclemcp` and the sibling
//! PL/SQL-intelligence superset (`plsql-mcp`) build on: thin connectivity, the
//! NLS-stable serializer with NUMBER→string fidelity, dictionary operations,
//! and the connection pool. `plsql-mcp` converges onto this
//! crate (and the other engine-free spine crates `oraclemcp-error` /
//! `oraclemcp-guard`) rather than carrying its own copies; its added value
//! (offline PL/SQL parse/analyze, lineage, SAST) layers *on top*. Because this
//! surface has two consumers, the public API below is treated as a product: it
//! is snapshot-locked in CI (`cargo public-api` baseline +
//! `cargo semver-checks`, see ADR-0002) so an unintended breaking change is
//! caught before it reaches `plsql-mcp`.
//!
//! The crate imports **no** PL/SQL analysis engine — the one-way engine-free
//! dependency boundary CI enforces (`scripts/oraclemcp_boundary_lint.sh`).
//!
//! # Layers
//!
//! - [`OracleConnection`] — the backend-independent connection trait, with the
//!   thin `oraclemcp-driver-cx`-backed [`RustOracleConnection`]. The trait is `async`
//!   and `Cx`-first (B1): every method takes an explicit `&asupersync::Cx` so
//!   cancellation and the deadline/budget travel with the call, and each round
//!   trip is bracketed by explicit `Cx` checkpoints (the native-async
//!   `oraclemcp-driver-cx` driver also checkpoints `cx` internally). Every real
//!   `oraclemcp-driver-cx` driver call is confined to the adapter seam (`connection.rs`,
//!   ADR-0002), so no driver type leaks into this public surface — callers
//!   depend only on the `oraclemcp-db` types below.
//! - [`OraclePool`] — a bounded pure-Rust thin session pool.
//! - [`detect_oracle_driver`] — thin-driver posture data for `doctor`; thin
//!   mode never requires Instant Client.
//!
//! The deterministic NUMBER→string / ISO-8601 / NLS serializer (P0-5) builds
//! on these.
//!
//! # Stability
//!
//! The crate follows SemVer once published. The accepted published-spine
//! dependency on `oraclemcp-error` is part of the locked surface, not pretended
//! away: it is re-exported as [`error_envelope`] and its [`ErrorEnvelope`]
//! type appears in return positions (e.g. [`DbError::into_envelope`]), so a
//! breaking bump to it is a deliberate, snapshot-visible change. The
//! `oraclemcp-guard` normally remains an implementation dependency (the pool
//! consumes its validators). The one deliberate public exception is the
//! engine-free semantic resolver port implemented by [`OracleCatalogResolver`].
//! See `README.md` for the API-stability note and baseline-refresh procedure.
//!
//! [`ErrorEnvelope`]: oraclemcp_error::ErrorEnvelope

mod auth_adapter;
mod awr;
mod catalog_editions;
mod catalog_extract;
pub mod catalog_facts;
mod catalog_query;
mod catalog_resolver;
mod connection;
pub mod ddl_closure;
mod doctor;
mod drcp;
mod error;
mod hard_parse_closure;
mod health;
mod intelligence;
mod masking;
pub mod mutation_closure;
mod native_redaction;
mod oci;
#[cfg(feature = "oracledb")]
mod oracledb_actor;
#[cfg(feature = "oracledb")]
mod oracledb_backend;
mod plscope;
mod privileges;
mod query;
mod schema_diff;
mod serialize;
mod server_features;
mod standby;
mod tns;
mod types;

mod metadata_read_only;
mod pool;

pub use auth_adapter::{AuthAdapter, AuthAdapterError};
pub use awr::{
    DiagnosticsSource, PLAN_COST_TIMELINE_NOTE, PlanCostTimeline, PlanCostTimelinePoint,
    TopSqlMetric, detect_diagnostics_pack, detect_statspack, plan_cost_timeline,
    plan_cost_timeline_with_license, resolve_top_sql_source, resolve_top_sql_source_with_license,
    select_diagnostics_source, top_sql_query, top_sql_query_filtered,
};
pub use catalog_editions::{
    EditionBranchEntry, EditionConnectionState, EditionSession, EditionsCatalogCapabilities,
    EditionsCatalogColumn, EditionsEnabledProof, EditionsProbeAuditRecord, EditionsProofStatus,
    MAX_EDITIONED_TYPES, edition_session_has_ended, probe_editions_catalog, probe_editions_enabled,
    read_edition_branch, read_edition_connection_state, read_edition_operation_session,
};
pub use catalog_extract::{
    CatalogExtractReport, CatalogExtractRequest, CatalogExtractWarning, CatalogRowBatch,
    CatalogRowSetName, CatalogSchemaFilter, catalog_extract_rowsets, extract_catalog_rowsets,
};
pub use catalog_facts::{
    CLOSURE_FACT_SCHEMA_VERSION, ClosureDatabaseIdentity, ClosureFactKey, ClosureFactStore,
    ClosureFacts, ClosureMember, DependencyFact, DmlTarget, MAX_CLOSURE_DEPENDENCIES,
    MAX_CLOSURE_DML_TARGETS, MAX_CLOSURE_MEMBERS, MAX_CLOSURE_SOURCE_BYTES,
    MAX_CLOSURE_SOURCE_ROWS, MAX_CLOSURE_TOTAL_DEPENDENCIES, MAX_CLOSURE_TOTAL_SOURCE_ROWS,
    MAX_CLOSURE_TOTAL_TRIGGERS, MAX_CLOSURE_TRIGGERS, MemberFact, PdbIdentity,
    PdbIdentityObservation, PdbIdentityScope, Revalidation, RoutineClosure, TriggerFact,
    extract_closure_facts, fact_record_valid, read_closure_database_identity,
    read_pdb_identity_scope, read_verified_closure_source, revalidate,
};
pub use catalog_query::{
    BindSchema, CatalogAuditClass, CatalogBindKind, CatalogOutputPolicy, CatalogQueryId,
    CatalogReadSpec, ReadQueryProvenance, run_catalog_query,
};
pub use catalog_resolver::{
    CatalogInvalidation, FgaAppliesTo, FgaClosure, FgaEvidence, FgaEvidencePolicy,
    FgaPolicyEvidence, FgaStatementKind, MAX_CATALOG_NAMES, MAX_VPD_RLS_POLICY_ROWS,
    OracleCatalogResolver, OracleCatalogResolverCache, OraclePolicyCatalogProbe,
    OraclePolicyCatalogVisibility, OracleSessionSecurityContext, OracleVpdRlsObservation,
    OracleVpdRlsObservationStatus, OracleVpdRlsPolicy, PolicyFunctionProver, PolicyFunctionRef,
    ReadPlanProof, ReadPlanProofError, RelationSecurityFeature, RelationSecurityKey,
    RelationSecurityObservation, RelationSecurityProofError, RelationSecurityState, ScnCapability,
    UnprovenNameLookup, ViewProof, ViewProofBasis, ViewProofIdentity, bounded_policy_catalog_probe,
    fga_closure, find_unproven_routine, observe_relation_security, observe_vpd_rls_for_relations,
    observe_vpd_rls_for_relations_with_cached_bounded_probe,
    observe_vpd_rls_for_relations_with_probe, observe_vpd_rls_for_schema,
    ols_installation_evidence, policy_predicate_proven_builtin, prove_semantic_read_plan,
    read_catalog_resolve_context, read_session_security_context, resolve_semantic_read_relations,
    resolved_relations_read_purity,
};
pub use connection::{
    BoundedDbmsOutput, CqnDriverNotification, CqnNotificationOutcome, CqnNotificationReceiver,
    CqnQueryRegistration, DRIVER_VERSION, DbRequestQuota, DbmsOutput, ExecuteOutcome,
    OracleBackendCapabilities, OracleBackendRegistration, OracleConnection,
    OracleConnectionCapability, OracleRoutineArg, QueryRowStream, QueryRowStreamStart,
    RustOracleConnection, WalletCertValidity, WalletFileChoice, WalletFileReadError,
    WalletResolutionReport, WalletResolveError, connect_oracle, connection_backend_registry,
    is_standalone_p12, read_wallet_file_bounded, resolve_wallet_choice, select_connection_backend,
    selected_endpoint_uses_tcps, wallet_certificate_validity,
};
pub use doctor::{OracleDriverPosture, detect_oracle_driver, oracle_driver_compiled};
pub use drcp::{DrcpConfig, SessionPurity};
pub use error::{
    CONNECT_TRACE_NEXT_STEP, ConnectFailureKind, ConnectPhaseReached, DbError,
    FlashbackRefusalKind, QuarantineOutcome, RetryDecision, RetryPolicy, StatementClass,
    StatementOutcome, connect_hint_for, is_transient_error, retry_decision,
};
pub use hard_parse_closure::{
    CompileParseCallbackClass, CompileParseCallbackFact, CompileParseEffectClosureV1,
    CompileParseEffectOracle, CompileParseStatementClosure, CompileParseUnproven,
    HardParseEffectClosureV1, collect_compile_parse_effect_closure,
    prove_hard_parse_effect_closure,
};
pub use health::{
    Finding, HealthSubcheck, ParsedHealthRequest, PreflightReport, Severity, SubcheckPreflight,
    ViewTier, buffer_cache_hit_ratio_sql, detect_view_tier, disabled_constraints_sql,
    invalid_objects_sql, parse_health_request, preflight, run_health, sequence_ceiling_sql,
    tablespace_usage_sql, unusable_indexes_sql,
};
pub use intelligence::{
    CATALOG_OBJECT_TYPES, COMPILE_OBJECT_TYPES, DDL_OBJECT_TYPES, DdlText, DependentObject,
    IndexDescription, OrientForeignKey, OrientForeignKeyColumn, OrientHotObject,
    OrientRecentDdlObject, OrientSchemaObject, PATCH_SOURCE_OBJECT_TYPES, PLAN_COST_ESTIMATE_NOTE,
    PlanCostEstimate, PlanCostRow, PlanCostSummary, QueryDiff, QueryDiffChange, QueryDiffError,
    QueryDiffSource, SOURCE_OBJECT_TYPES, SOURCE_SEARCH_OBJECT_TYPES, SearchColumn,
    SearchDetailLevel, SearchIndex, SearchObject, SemanticSearchMetric, SourceReadOptions,
    SourceText, TriggerDescription, ViewDescription, assemble_cost_estimate, catalog_object_types,
    compile_errors, compile_object_types, ddl_object_types, describe_columns, describe_constraints,
    describe_index, describe_trigger, describe_view, diff_query_responses, explain_plan, get_ddl,
    get_source, get_sources_by_name, is_ddl_object_type, is_simple_identifier, list_objects,
    list_objects_by_types, list_objects_page, list_schema_projection_page, list_schemas,
    list_source_types, normalize_source_object_type, normalize_source_search_object_type,
    orient_fks, orient_fks_page, orient_hot_objects, orient_hot_objects_page, orient_recent_ddl,
    orient_recent_ddl_page, orient_schema, orient_schema_page, patch_source_object_types,
    plan_cost_estimate, primary_key_columns, search_objects, search_objects_by_types,
    search_source, semantic_search_query, semantic_search_query_with_filter,
    semantic_search_text_query, semantic_search_text_query_with_filter, source_object_types,
    source_search_object_types,
};
pub use intelligence::{
    DepCaps, DependencyEdge, DependencySourceHash, DependencyTruncation, DependencyUncertainty,
    DependencyUncertaintyKind, DependentNode, DependentsClosure, DependentsError,
    probe_dependents_transitive,
};
pub use intelligence::{
    PlanStatementId, PlanTableUnavailable, VerifiedPlanTable, resolve_plan_table,
};
pub use masking::{
    IncomparableMaskedColumn, MASKED_RESULT_VALUE, MIN_PROFILE_MASKING_SALT_BYTES,
    MaskComparabilityBreak, MaskingPolicyError, ProfileMaskingSalt, ResultColumnMatch,
    ResultMaskingAction, ResultMaskingCertificate, ResultMaskingColumnDecision,
    ResultMaskingDecisionAction, ResultMaskingDecisionSource, ResultMaskingPolicy,
    ResultMaskingRule, incomparable_masked_columns,
};
pub use native_redaction::{
    NATIVE_REDACTION_ADD_POLICY_SQL, NATIVE_REDACTION_OPTION_SQL, NativeRedactionApplyError,
    NativeRedactionAvailability, NativeRedactionGate, NativeRedactionPolicy,
    NativeRedactionPolicyError, apply_native_redaction_policy, gate_native_redaction,
    probe_native_redaction,
};
pub use oci::{
    AdbConnectInfo, CloudStatus, IamToken, IamTokenSource, OciError, WalletContents, WalletMode,
    classify_wallet, discover_wallet, ensure_fresh_token, supported_wallet_modes,
    validate_adb_connect_string,
};
#[cfg(feature = "oracledb")]
pub use oracledb_backend::OfficialOracleConnection;
pub use plscope::{
    PlscopeIdentifier, PlscopeStatement, compile_object_statements, execute_immediate_audit,
    find_unused_declarations, plscope_identifiers, plscope_statements,
    recompile_with_plscope_statements,
};
pub use privileges::{
    DictionaryTier, PrivilegeProfile, ToolRequirement, WritePosture, probe_privileges,
    probe_write_posture, requirement_matrix,
};
pub use query::{
    AsOf, QueryCaps, QueryResponse, ScnCapabilityUnavailable, ScnProbeOutcome, cursor_to_offset,
    paginated_sql, read_lob_sql, read_query, read_query_as_of, read_query_named, sample_rows_sql,
};
pub use schema_diff::{
    ChangeKind, MigrationStep, OracleIdentifier, SchemaDiff, SchemaDiffError, SchemaObject,
    SchemaObjectType, SchemaSnapshot, StepKind, compare_schemas, migration_plan,
};
pub use serialize::{
    OracleMetadataCacheKey, SerializeOptions, StructuredDecodeCaps, TypeRepr, base64_encode,
    canonical_nls_statements, canonicalize_datetime, classify_type, serialize_cell, serialize_row,
};
pub use server_features::{
    BOOLEAN_MIN_MAJOR, DerivedVersionCapabilities, JSON_MIN_MAJOR, SODA_MIN_MAJOR, ServerFeatures,
    ServerVersion, VECTOR_MIN_MAJOR, derive_version_capabilities,
};
pub use standby::{StandbyStatus, detect_standby};
pub use tns::{
    TnsDescriptorHints, TnsNetService, TnsParseError, TnsParseResult, extract_hints,
    parse_tnsnames_dir,
};
pub use types::{
    DEFAULT_ORACLE_CALL_TIMEOUT, IamTokenFuture, IamTokenRefreshError, IamTokenSourceHandle,
    ORACLE_CELL_STRUCTURED_CONTRACT_VERSION, OracleBackend, OracleBind, OracleCell,
    OracleConnectOptions, OracleConnectionInfo, OracleRow, OracleSessionIdentity,
    RedactedNamedOracleBinds, RedactedOracleBind, RedactedOracleBinds,
    RedactedOracleConnectionInfo, RefreshableIamTokenSource, redacted_named_oracle_binds,
    redacted_oracle_binds,
};

pub use pool::{
    MetadataReadOnlyScope, OracleConnectionManager, OraclePool, PoolMetrics, PoolSettings,
};

/// Re-export the shared agent-facing error envelope.
pub use oraclemcp_error as error_envelope;
/// Shared typed output-cap evidence, also carried by error envelopes.
pub use oraclemcp_error::{OutputLimitKind, OutputTruncation};
