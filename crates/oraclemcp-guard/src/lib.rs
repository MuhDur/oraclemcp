#![forbid(unsafe_code)]

//! The safety guard for the `oraclemcp` server: the fail-closed, engine-aware
//! statement classifier (§5.3), the ordered operating-level model (§6.6), the
//! `SideEffectOracle` purity port (default `Unknown` = fail-closed), per-schema
//! policy (§6.2), and the monotonic-deadline approval/elevation tokens
//! (§5.5, §5.10) — beads P0-7, P0-CLK, P1-1, P1-10, P1-POLICY.
//!
//! Phase-A skeleton. The guard ships fully functional with **no** engine
//! dependency: the `SideEffectOracle` port's default impl returns `Unknown`, so
//! a statement is cleared to `Safe` only on an explicit `ProvenReadOnly`
//! verdict the engine binds from the consumer side (keeps the one-way boundary
//! intact — §0 hard rule 1).

mod classifier_grammar;

pub mod action_envelope;
pub mod classifier;
pub mod clock;
pub mod corpus;
pub mod ddl_closure;
pub mod edition_lifecycle;
pub mod effective_dml_plan;
pub mod enforcement;
pub mod exec_grant;
pub mod impact_binding;
pub mod incident;
pub mod levels;
pub mod mutation_closure;
pub mod policy;
pub mod policy_gate;
pub mod purity;
pub mod resolver;
pub mod rewrite;
pub mod scoped_grant;
pub mod shape_oracle;
pub mod stepup;
pub mod token;
pub mod view_eligibility;

pub use action_envelope::{
    ActionEnvelopeV1, ActionKind, BindEnvelope, CanonicalBind, ExecLimits, OracleBindType,
    OutputCapture, bind_value_hmac, canonical_binds,
};
pub use edition_lifecycle::{
    EditionIdentifier, EditionLifecycleParse, EditionLifecycleSql, parse_edition_lifecycle_sql,
};
pub use effective_dml_plan::{
    DML_REWRITE_ALGORITHM_VERSION, DmlCallerPredicateV1, DmlCallerStatementV1, DmlPlanError,
    EffectiveDmlPlanV1,
};
pub use enforcement::{
    SET_TRANSACTION_READ_ONLY, is_allowed_alter_session, is_allowed_alter_session_for_profile,
    read_only_setup_statements, requires_change_request,
};

pub use classifier::{
    BatchShape, Classifier, ClassifierConfig, GuardDecision, PlanMismatch, StageA,
    VERDICT_CERTIFICATE_CLASSIFIER_VERSION, VERDICT_CERTIFICATE_REGISTRY_GENERATION,
    VerdictCertificate, VerdictCertificateBindingError, VerdictDerivationStep, analyze_batch,
    builtin_only_virtual_column_expression, function_free_virtual_column_expression,
    hard_parse_user_calls, named_bind_placeholders, semantic_read_plan, semantic_read_plan_checked,
    semantic_read_plan_checked_with_shape, stage_a,
};
pub use clock::MonotonicDeadline;

/// Reviewed SYS routine effect policy, embedded by its owning package.
/// Consumers must validate its schema and review marker before serving tools.
pub const SYS_EFFECTS_TOML: &str = include_str!("sys_effects.toml");

pub use exec_grant::{ExecGrantBinding, ExecGrantError, ExecGrantStore, GrantMaterial};
pub use impact_binding::{
    DbIdentity, DecisiveFacts, FieldBudget, FieldCaps, FieldMeasure, FieldStatus,
    IMPACT_BINDING_VERSION, ImpactBindingV1, ImpactV1, ImpactVersionError, NotApplicableReason,
    ObjectFact, Observations, RowEstimate, RowEstimateKind, ScnBounds, UnavailableReason,
};
pub use incident::{
    BuildIdentity, BundleEntry, BundleEntryKind, CapturedLane, CapturedVerdict,
    INCIDENT_MANIFEST_VERSION, IncidentCapture, IncidentManifest, IncidentManifestError,
    IncidentTrigger, reclassify_at_replay,
};
pub use levels::{
    BlockReason, DangerLevel, EscalationError, LevelDecision, OperatingLevel, SessionLevelState,
};
pub use policy::{
    DefaultMode, PolicyDecision, SQL_POLICY_VERSION, SchemaPolicy, SchemaPolicyRaw,
    SchemaPolicySet, SqlPolicyConfig, SqlPolicyEffectConfig, SqlPolicyEvaluationContext,
    SqlPolicyMatchConfig, SqlPolicyRuleConfig, SqlPolicyValidationError, SqlPolicyVerb,
};
pub use policy_gate::{
    PolicyGate, PolicyGateAdmission, PolicyGateDenial, PolicyGateDenialReason, PolicyGateRequest,
    StatementPolicyFacts, enforce_sql_policy, enforce_sql_policy_with_effects, exact_dml_target,
    policy_selects_a_target, policy_targets,
};
pub use purity::{
    AdmissionContext, EffectRefusal, ObjectRef, OperatorPureFunction,
    OperatorPureFunctionAllowlist, OperatorPureFunctionError, OperatorPureFunctionRestriction,
    OperatorStatementClass, Purity, RoutineArgument, RoutineArgumentValue, RoutineEffect,
    RoutineEffectsV1, RoutineIdentifier, RoutineRef, SideEffectOracle, UnknownOracle, admit,
};
pub use resolver::{
    CatalogGeneration, CatalogObjectKind, CatalogResolver, QueryBlock, QueryBlockId,
    QueryBlockKind, QuoteSemantics, RawName, RawNamePart, Resolution, ResolveCtx,
    ResolvedContainer, ResolvedIdentity, ResolvedObject, ResolvedOverload, SemanticReadPlan,
    StatementRelation, StatementScope, SynonymHop, SyntacticRole, UnresolvedCatalogResolver,
};
pub use rewrite::suggest_parameterized_form;
pub use scoped_grant::{
    ClosureFingerprints, ColumnIdent, EffectiveCeiling, GrantComparison, GrantContainer,
    GrantLimits, GrantOp, GrantOperand, GrantPredicateV1, GrantState, GrantTargetIdentity,
    GrantValue, GrantValueKind, GrantVerb, GrantVerbError, GrantVerbs, LastDdlTime,
    SCOPED_GRANT_TOKEN_SCOPE, ScopeDigests, ScopedGrant, ScopedGrantError, ScopedGrantLookupError,
    ScopedGrantRequest, ScopedGrantStatus, ScopedGrantStore, SignedGrantRef, SynonymIdentity,
};
pub use stepup::{
    ChallengeStatus, CiToken, StepUpChallenge, StepUpOption, StepUpRegistry, StepUpResolution,
};
pub use token::{ALLOW_ONCE_TTL, AllowOnceError, AllowOnceStore, sql_digest};
pub use view_eligibility::{is_builtin_dictionary_view, parse_trusted_proof_target};

/// Re-export the shared agent-facing error envelope.
pub use oraclemcp_error as error;
