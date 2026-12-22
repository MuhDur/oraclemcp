//! Shared impact facts for previews and approval bindings. Computing an
//! observation never grants authority; the SQL guard remains authoritative.

use asupersync::Cx;
use oraclemcp_db::{
    CatalogQueryId, DbError, DependentObject, HardParseEffectClosureV1, OracleBind,
    OracleCatalogResolverCache, OracleConnection, PlanStatementId, QuarantineOutcome, explain_plan,
    plan_cost_estimate, prove_hard_parse_effect_closure, resolve_plan_table, run_catalog_query,
};
#[cfg(feature = "plsql-intelligence")]
use oraclemcp_db::{DepCaps, DependentsError, probe_dependents_transitive};
use oraclemcp_guard::{
    CatalogObjectKind, CatalogResolver, FieldStatus, ImpactV1, NotApplicableReason, OperatingLevel,
    RawName, RawNamePart, Resolution, ResolvedObject, StatementScope, SyntacticRole,
    UnavailableReason,
};
use serde_json::{Value, json};

const MAX_IMPACT_SQL_BYTES: usize = 64 * 1024;

/// Immutable operator policy from the accepted profile generation. Tool
/// arguments and OAuth grants cannot replace these values.
#[derive(Clone, Debug)]
pub(super) struct PreviewPolicy {
    pub require_impact: bool,
    pub rate_per_minute: u32,
    pub plan_table: Option<String>,
    pub max_query_cost: Option<u64>,
    pub read_only_standby: bool,
}

impl Default for PreviewPolicy {
    fn default() -> Self {
        Self {
            require_impact: false,
            rate_per_minute: 30,
            plan_table: None,
            max_query_cost: None,
            read_only_standby: false,
        }
    }
}

impl PreviewPolicy {
    pub(super) fn from_profile(profile: &oraclemcp_config::ConnectionProfile) -> Self {
        Self {
            require_impact: profile.require_impact(),
            rate_per_minute: profile.preview_rate_per_minute(),
            plan_table: profile.explain_plan_table.clone(),
            max_query_cost: profile.max_query_cost,
            read_only_standby: profile.read_only_standby(),
        }
    }
}

/// Counts use the ordinary guarded read executor. The mutation collector
/// supplies proof inputs, never execution permission.
pub(super) struct RowsImpactContext<'a> {
    pub dispatcher: &'a super::OracleDispatcher,
    pub state: &'a mut super::DispatcherState,
    pub context: super::DispatchContext<'a>,
    pub request_budget: super::RequestBudget,
    pub subject: &'a super::AuditSubject,
    pub level: &'a super::SessionLevelState,
    pub sql_policy: Option<&'a super::SqlPolicyConfig>,
    pub current_schema: Option<&'a str>,
}

/// A current, complete implicit-effect closure for this exact target and
/// operation. This is the single W7 collector/engine port, shared by estimates
/// and sandbox admission, not a parallel trigger or mutation analyzer.
async fn collect_statement_mutation(
    cx: &Cx,
    conn: &dyn OracleConnection,
    statement: &sqlparser::ast::Statement,
    target: &ResolvedObject,
) -> Result<oraclemcp_guard::mutation_closure::MutationEffectClosureV1, UnavailableReason> {
    use oraclemcp_db::mutation_closure::{MutationRequest, collect_mutation_effect_closure};
    use oraclemcp_guard::mutation_closure::{MutationColumns, MutationStatementKind};
    use sqlparser::ast::{AssignmentTarget, Statement};
    let (statement_kind, columns) = match statement {
        Statement::Update(update) => {
            let names = update
                .assignments
                .iter()
                .map(|assignment| {
                    let AssignmentTarget::ColumnName(name) = &assignment.target else {
                        return None;
                    };
                    let [part] = name.0.as_slice() else {
                        return None;
                    };
                    let ident = part.as_ident()?;
                    Some(if ident.quote_style.is_some() {
                        ident.value.clone()
                    } else {
                        ident.value.to_ascii_uppercase()
                    })
                })
                .collect::<Option<std::collections::BTreeSet<_>>>();
            (
                MutationStatementKind::Update,
                names.map_or(MutationColumns::All, MutationColumns::Named),
            )
        }
        Statement::Delete(_) => (MutationStatementKind::Delete, MutationColumns::All),
        Statement::Insert(_) => (MutationStatementKind::Insert, MutationColumns::All),
        Statement::Merge(_) => (MutationStatementKind::Merge, MutationColumns::All),
        _ => return Err(UnavailableReason::UnsupportedDmlShape),
    };
    #[cfg(feature = "plsql-intelligence")]
    let oracle = crate::mutation_closure::EngineMutationEffects;
    #[cfg(not(feature = "plsql-intelligence"))]
    let oracle = oraclemcp_db::mutation_closure::UnknownMutationEffects;
    Ok(collect_mutation_effect_closure(
        cx,
        conn,
        MutationRequest {
            target: target.clone(),
            statement_kind,
            columns,
        },
        &oracle,
    )
    .await)
}

fn one_dml_statement(sql: &str) -> Result<sqlparser::ast::Statement, UnavailableReason> {
    use sqlparser::{dialect::OracleDialect, parser::Parser};
    if sql.is_empty() || sql.len() > MAX_IMPACT_SQL_BYTES {
        return Err(UnavailableReason::UnsupportedDmlShape);
    }
    let mut statements = Parser::parse_sql(&OracleDialect {}, sql)
        .map_err(|_| UnavailableReason::UnsupportedDmlShape)?;
    if statements.len() != 1 {
        return Err(UnavailableReason::UnsupportedDmlShape);
    }
    Ok(statements.remove(0))
}

/// A user routine in the selection needs live name and statistics evidence.
/// A guarded COUNT cannot use that routine as a probe of its own safety.
fn count_predicate_needs_live_proof(statement: &sqlparser::ast::Statement) -> bool {
    use sqlparser::ast::Statement;
    let predicate = match statement {
        Statement::Update(update) => update.selection.as_ref(),
        Statement::Delete(delete) => delete.selection.as_ref(),
        _ => None,
    };
    predicate.is_some_and(|expr| {
        !matches!(oraclemcp_guard::hard_parse_user_calls(&expr.to_string()), Ok(calls) if calls.is_empty())
    })
}

pub(super) fn preflight_count_predicate(sql: &str) -> Result<(), oraclemcp_error::ErrorEnvelope> {
    use oraclemcp_guard::impact_binding::{DecisiveField, DecisiveRefusal, DecisiveRefusalReason};
    let count_candidate = SqlPrefix::new(sql)
        .word()
        .ok()
        .flatten()
        .is_some_and(|verb| {
            verb.eq_ignore_ascii_case("UPDATE") || verb.eq_ignore_ascii_case("DELETE")
        });
    if !count_candidate || sql.len() > MAX_IMPACT_SQL_BYTES {
        return Ok(());
    }
    // Use the guard's parser work budget before parsing caller text. A shape
    // its Oracle parser cannot read cannot produce a DmlImpactShapeV1 either.
    let unproven = match oraclemcp_guard::classifier::hard_parse_sql_routine_calls(sql) {
        Ok(calls) if calls.is_empty() => false,
        Ok(_) => one_dml_statement(sql).is_ok_and(|stmt| count_predicate_needs_live_proof(&stmt)),
        Err(oraclemcp_guard::PlanMismatch::ParserWorkBudgetExceeded) => true,
        Err(_) => false,
    };
    if unproven {
        return Err(DecisiveRefusal {
            field: DecisiveField::Rows,
            reason: DecisiveRefusalReason::Unavailable {
                reason: UnavailableReason::HardParseCallbacks,
            },
        }
        .into_envelope());
    }
    Ok(())
}

pub(super) fn mutation_is_reversible(
    closure: &oraclemcp_guard::mutation_closure::MutationEffectClosureV1,
    level: OperatingLevel,
) -> bool {
    use oraclemcp_guard::RoutineEffect;
    closure.admit().is_ok_and(|required| required <= level)
        && closure.mechanisms.iter().all(|fact| {
            fact.effects.iter().all(|effect| {
                matches!(
                    effect,
                    RoutineEffect::ReadDb | RoutineEffect::RowLock | RoutineEffect::Dml
                )
            })
        })
}

pub(super) fn attach_rows_impact(
    response: &mut Value,
    rows: FieldStatus<oraclemcp_guard::RowEstimate>,
) {
    let Some(fields) = response.as_object_mut() else {
        return;
    };
    let mut impact = fields
        .get("impact")
        .and_then(|value| serde_json::from_value::<ImpactV1>(value.clone()).ok())
        .unwrap_or_default();
    impact.rows = rows;
    if let Ok(value) = serde_json::to_value(impact) {
        fields.insert("impact".into(), value);
    }
}

pub(super) async fn rows_current_scn(
    cx: &Cx,
    conn: &dyn OracleConnection,
    use_as_of: bool,
) -> Result<u64, UnavailableReason> {
    use oraclemcp_db::{AsOf, ScnProbeOutcome};
    let probe = if use_as_of {
        AsOf::probe_current_system_change_number(cx, conn).await
    } else {
        AsOf::probe_dml_rows_scn(cx, conn).await
    };
    match probe {
        Ok(ScnProbeOutcome::Granted(scn)) => Ok(scn),
        Ok(ScnProbeOutcome::NotGranted(_)) => {
            Err(UnavailableReason::FlashbackCapabilityUnavailable)
        }
        Ok(ScnProbeOutcome::Desync) => Err(UnavailableReason::CatalogUnavailable),
        Err(error) => Err(UnavailableReason::from_error_class(
            error.into_envelope().error_class,
        )),
    }
}

/// An estimate is advisory and belongs to an SCN window and profile generation.
/// Neither an unknown mechanism nor a failed read can become a zero estimate.
#[derive(Clone)]
pub(super) struct PreparedDmlImpact {
    pub(super) statement_digest: [u8; 32],
    pub(super) bind_hmac: [u8; 32],
    pub(super) rows: FieldStatus<oraclemcp_guard::RowEstimate>,
    pub(super) masked_rows: Option<oraclemcp_guard::RowEstimate>,
    pub(super) rows_supported: bool,
    pub(super) mutation: Option<oraclemcp_guard::mutation_closure::MutationEffectClosureV1>,
}

pub(super) async fn compute_dml_approval_facts(
    cx: &Cx,
    ctx: RowsImpactContext<'_>,
    args: &super::PreviewSqlArgs,
    proof: &super::served_classifier::PreparedClassifier,
    binding: &super::ExecGrantBinding,
) -> PreparedDmlImpact {
    let statement_digest = oraclemcp_guard::ActionEnvelopeV1::statement_digest(&args.sql);
    let binds = args
        .binds
        .iter()
        .map(super::json_to_bind)
        .collect::<Result<Vec<_>, _>>();
    let bind_hmac = binds
        .as_ref()
        .map(|binds| {
            let views = binds
                .iter()
                .map(super::canonical_bind_view)
                .collect::<Vec<_>>();
            oraclemcp_guard::BindEnvelope::from_binds(&super::ACTION_BIND_HMAC_KEY, &views)
                .value_hmac
        })
        .unwrap_or([0; 32]);
    let mut masked_rows = None;
    let mut rows_supported = false;
    let mut mutation = None;
    let rows = async {
        use oraclemcp_guard::effective_dml_plan::{DmlImpactShapeV1, DmlPlanBindV1};
        let unavailable = |reason| FieldStatus::Unavailable { reason };
        if !is_dml_statement(&args.sql) {
            return FieldStatus::NotApplicable {
                reason: NotApplicableReason::NotDml,
            };
        }
        // The scoped-grant runtime is still refused by execution. Never estimate
        // its caller-only SQL while pretending to have applied a grant predicate.
        if args.scoped_grant.is_some() {
            return unavailable(UnavailableReason::UnsupportedDmlShape);
        }
        if let Err(error) = ctx.request_budget.enforce(cx) {
            return unavailable(UnavailableReason::from_error_class(
                error.into_envelope().error_class,
            ));
        }
        let base = proof.precheck.classify(&args.sql);
        let super::PolicyGate::Admitted(admission) = super::apply_preview_sql_policy(
            ctx.sql_policy,
            ctx.current_schema,
            binding,
            &proof.precheck,
            &base,
            &args.sql,
        ) else {
            return unavailable(UnavailableReason::PolicyDenied);
        };
        if admission.effective_decision.danger == super::DangerLevel::Forbidden {
            return unavailable(UnavailableReason::ForbiddenStatement);
        }
        if !matches!(
            admission.effective_decision.gate(ctx.level),
            super::LevelDecision::Allow
        ) && ctx.level.effective_level() > OperatingLevel::ReadOnly
        {
            return unavailable(UnavailableReason::LevelBelowRequired);
        }
        let sql = admission.effective_sql.as_deref().unwrap_or(&args.sql);
        let Ok(statement) = one_dml_statement(sql) else {
            return unavailable(UnavailableReason::UnsupportedDmlShape);
        };
        // The effective predicate can also contain policy-injected expressions.
        if count_predicate_needs_live_proof(&statement) {
            rows_supported = true;
            return unavailable(UnavailableReason::HardParseCallbacks);
        }
        if ctx.level.effective_level() == OperatingLevel::ReadOnly
            && match &statement {
                sqlparser::ast::Statement::Update(update) => update.selection.is_none(),
                sqlparser::ast::Statement::Delete(delete) => delete.selection.is_none(),
                _ => true,
            }
        {
            return unavailable(UnavailableReason::UnsupportedDmlShape);
        }
        // This resolver rejects unsupported/nonlocal target shapes before a count
        // plan exists. Keep that shape refusal distinct from executor read errors.
        let Ok(relations) = resolve_mutation_relations(
            cx,
            ctx.state.conn.as_ref(),
            &ctx.state.catalog_cache,
            &statement,
        )
        .await
        else {
            return unavailable(UnavailableReason::UnsupportedDmlShape);
        };
        let [target] = relations.as_slice() else {
            return unavailable(UnavailableReason::UnsupportedDmlShape);
        };
        let guarded_conn = super::read_executor::ReadUncertaintyConn {
            inner: ctx.state.conn.as_ref(),
            quarantine: Some(&ctx.dispatcher.quarantine),
            provenance: oraclemcp_db::ReadQueryProvenance::ServerRead,
        };
        let closure = match collect_statement_mutation(cx, &guarded_conn, &statement, target).await
        {
            Ok(closure) => closure,
            Err(reason) => return unavailable(reason),
        };
        let complete = closure.is_complete();
        mutation = Some(closure);
        if !complete {
            return unavailable(UnavailableReason::CatalogUnavailable);
        }
        let Ok(plan) = DmlImpactShapeV1::prove(&statement, target) else {
            rows_supported = false;
            return unavailable(UnavailableReason::UnsupportedDmlShape);
        };
        rows_supported = true;
        let count_binds = plan
            .binds()
            .iter()
            .map(|bind| match bind {
                DmlPlanBindV1::Caller { position } => position
                    .checked_sub(1)
                    .and_then(|index| args.binds.get(index))
                    .cloned(),
                DmlPlanBindV1::Grant { .. } => None,
            })
            .collect::<Option<Vec<_>>>();
        let (Some(binds), Ok(count_sql)) = (count_binds, plan.positional_sql()) else {
            return unavailable(UnavailableReason::UnsupportedDmlShape);
        };
        // A SELECT policy may differ from the effective DML policy. If the read
        // ladder would add another predicate, that count is not an equivalent
        // selection. Refuse the estimate rather than report an undercount.
        let count_base = proof.precheck.classify(&count_sql);
        let read_policy = match super::apply_sql_policy(
            ctx.sql_policy,
            ctx.current_schema,
            ctx.context.principal_key(),
            &proof.precheck,
            &count_base,
            &count_sql,
        ) {
            Ok(policy) => policy,
            Err(error) => {
                return unavailable(UnavailableReason::from_error_class(error.error_class));
            }
        };
        if read_policy.effective_sql.is_some() {
            return unavailable(UnavailableReason::UnsupportedDmlShape);
        }
        let guarded_conn = super::read_executor::ReadUncertaintyConn {
            inner: ctx.state.conn.as_ref(),
            quarantine: Some(&ctx.dispatcher.quarantine),
            provenance: oraclemcp_db::ReadQueryProvenance::ServerRead,
        };
        if let Err(error) = ctx.request_budget.enforce(cx) {
            return unavailable(UnavailableReason::from_error_class(
                error.into_envelope().error_class,
            ));
        }
        let use_as_of = ctx.level.effective_level() == OperatingLevel::ReadOnly
            && !ctx.state.checkpoints.is_open();
        // Prove the exact generated SELECT, including relations in subqueries.
        // Missing dictionary privileges are insufficient for a decisive count.
        let Ok(count_relations) = super::read_executor::resolve_hard_parse_relations(
            cx,
            &guarded_conn,
            &ctx.state.catalog_cache,
            &count_sql,
        )
        .await
        else {
            return unavailable(UnavailableReason::HardParseCallbacks);
        };
        if count_relations.is_empty()
            || !prove_hard_parse_effect_closure(cx, &guarded_conn, &count_sql, &count_relations)
                .await
                .is_proven()
        {
            return unavailable(UnavailableReason::HardParseCallbacks);
        }
        let scn_before = match rows_current_scn(cx, &guarded_conn, use_as_of).await {
            Ok(scn) => scn,
            Err(reason) => return unavailable(reason),
        };
        let profile_generation = ctx
            .state
            .profile_generation
            .as_ref()
            .map_or(0, |lease| lease.generation());
        let mut count_args = json!({"binds":binds, "max_rows":1});
        if use_as_of {
            count_args["as_of"] = json!({"scn":scn_before});
        }
        let count = std::sync::OnceLock::new();
        let result = super::GuardedReadExecutor::for_impact_count(ctx.dispatcher, &count)
            .run_server_read(
                cx,
                ctx.state,
                ctx.context,
                "impact_probe",
                count_args,
                super::read_executor::ServerSql::new(count_sql, relations),
                ctx.request_budget,
                ctx.subject,
                ctx.sql_policy.cloned(),
                ctx.current_schema.map(str::to_owned),
                ctx.level,
            )
            .await;
        let response = match result {
            Ok(response) => response,
            Err(error) => {
                return unavailable(UnavailableReason::from_error_class(error.error_class));
            }
        };
        let guarded_conn = super::read_executor::ReadUncertaintyConn {
            inner: ctx.state.conn.as_ref(),
            quarantine: Some(&ctx.dispatcher.quarantine),
            provenance: oraclemcp_db::ReadQueryProvenance::ServerRead,
        };
        let scn_after = match rows_current_scn(cx, &guarded_conn, use_as_of).await {
            Ok(scn) => scn,
            Err(reason) => return unavailable(reason),
        };
        if use_as_of && response.get("observed_scn").and_then(Value::as_u64) != Some(scn_before) {
            return unavailable(UnavailableReason::CatalogUnavailable);
        }
        if scn_after < scn_before
            || response.get("truncated").and_then(Value::as_bool) != Some(false)
        {
            return unavailable(UnavailableReason::CatalogUnavailable);
        }
        let Some(value) = count.into_inner() else {
            return unavailable(UnavailableReason::ProbeValueUnparseable);
        };
        let estimate = oraclemcp_guard::RowEstimate {
            kind: oraclemcp_guard::RowEstimateKind::SnapshotEstimate,
            value,
            scn: oraclemcp_guard::ScnBounds::Window {
                scn_before,
                scn_after,
            },
            profile_generation,
        };
        if response.get("mask_certificate").is_some() {
            masked_rows = Some(estimate);
            return unavailable(UnavailableReason::PolicyDenied);
        }
        FieldStatus::Estimated { value: estimate }
    }
    .await;
    PreparedDmlImpact {
        statement_digest,
        bind_hmac,
        rows,
        masked_rows,
        rows_supported,
        mutation,
    }
}

fn preview_dependency_root(response: &Value) -> Option<DependentObject> {
    let fields = response
        .get("detected_object")
        .filter(|value| value.is_object())
        .unwrap_or(response);
    Some(DependentObject {
        owner: fields.get("owner")?.as_str()?.to_owned(),
        name: fields.get("name")?.as_str()?.to_owned(),
        object_type: fields.get("object_type")?.as_str()?.to_owned(),
    })
}

pub(super) fn dependency_target_prefix(sql: &str) -> Option<(Option<String>, String, String)> {
    let root = ddl_dependency_target(sql)?.root;
    Some((
        (!root.owner.is_empty()).then_some(root.owner),
        root.name,
        root.object_type,
    ))
}

pub(super) struct DdlDependencyTarget {
    pub(super) root: DependentObject,
    pub(super) permits_absent_target: bool,
}

pub(super) fn ddl_dependency_target(sql: &str) -> Option<DdlDependencyTarget> {
    use sqlparser::{
        dialect::OracleDialect,
        tokenizer::{Token, Tokenizer},
    };
    if sql.is_empty() || sql.len() > MAX_IMPACT_SQL_BYTES {
        return None;
    }
    let analysis = oraclemcp_guard::classifier::conditional_ddl_analysis_sql(sql);
    let sql = analysis.as_deref().unwrap_or(sql);
    let tokens = Tokenizer::new(&OracleDialect {}, sql).tokenize().ok()?;
    // A second DDL verb cannot be silently reduced to the first target. String
    // literals and quoted identifiers never count as statement verbs.
    let ddl_verbs = tokens.iter().filter(|token| matches!(token, Token::Word(word)
        if word.quote_style.is_none() && ["CREATE", "ALTER", "DROP", "TRUNCATE", "RENAME", "GRANT", "REVOKE"]
            .iter().any(|verb| word.value.eq_ignore_ascii_case(verb)))).count();
    if ddl_verbs != 1 {
        return None;
    }
    let mut cursor = SqlPrefix::new(sql);
    let verb = cursor.word().ok()??.to_ascii_uppercase();
    if !matches!(verb.as_str(), "CREATE" | "ALTER" | "DROP" | "TRUNCATE") {
        return None;
    }
    if verb == "CREATE"
        && cursor.consume_word("OR").ok()?
        && !cursor.consume_word("REPLACE").ok()?
    {
        return None;
    }
    while cursor.consume_word("EDITIONABLE").ok()?
        || cursor.consume_word("NONEDITIONABLE").ok()?
        || cursor.consume_word("FORCE").ok()?
        || cursor.consume_word("NOFORCE").ok()?
    {}
    // Use the dictionary OBJECT_TYPE, which can differ from Oracle's DDL
    // spelling. Only schema objects with an object ID belong to this reader.
    let head = cursor.word().ok()??.to_ascii_uppercase();
    if verb == "TRUNCATE" && !matches!(head.as_str(), "TABLE" | "CLUSTER") {
        return None;
    }
    let kind = match head.as_str() {
        "UNIQUE" | "BITMAP" if verb == "CREATE" && cursor.consume_word("INDEX").ok()? => "INDEX",
        "EDITIONING" if verb == "CREATE" && cursor.consume_word("VIEW").ok()? => "VIEW",
        "PACKAGE" if cursor.consume_word("BODY").ok()? => "PACKAGE BODY",
        "TYPE" if cursor.consume_word("BODY").ok()? => "TYPE BODY",
        "MATERIALIZED" if cursor.consume_word("VIEW").ok()? => {
            if cursor.consume_word("LOG").ok()? {
                return None;
            }
            "MATERIALIZED VIEW"
        }
        "MATERIALIZED" if cursor.consume_word("ZONEMAP").ok()? => "MATERIALIZED ZONEMAP",
        "ANALYTIC" if cursor.consume_word("VIEW").ok()? => "ANALYTIC VIEW",
        "ATTRIBUTE" if cursor.consume_word("DIMENSION").ok()? => "ATTRIBUTE DIMENSION",
        "PROPERTY" if cursor.consume_word("GRAPH").ok()? => "PROPERTY GRAPH",
        "MLE" if cursor.consume_word("ENV").ok()? => "MLE ENVIRONMENT",
        "MLE" if cursor.consume_word("MODULE").ok()? => "MLE MODULE",
        "ASSEMBLY" | "CLUSTER" | "DOMAIN" | "FUNCTION" | "HIERARCHY" | "INDEX" | "INDEXTYPE"
        | "LIBRARY" | "OPERATOR" | "PACKAGE" | "PROCEDURE" | "SEQUENCE" | "SYNONYM" | "TABLE"
        | "TRIGGER" | "TYPE" | "VIEW" => head.as_str(),
        // Global names, database links and in-memory join groups require
        // other catalogs. An empty schema-object lookup cannot prove absence.
        _ => return None,
    };
    let canonical = |part: RawNamePart| match part.quoting {
        oraclemcp_guard::QuoteSemantics::Quoted => part.text,
        oraclemcp_guard::QuoteSemantics::Unquoted => part.text.to_ascii_uppercase(),
    };
    let first = cursor.ddl_target_identifier().ok()?;
    let first = canonical(first);
    let (owner, name) = if cursor.consume_punct(b'.').ok()? {
        (Some(first), canonical(cursor.identifier().ok()?))
    } else {
        (None, first)
    };
    if cursor.consume_punct(b'.').ok()? || cursor.consume_punct(b'@').ok()? {
        return None;
    }
    Some(DdlDependencyTarget {
        root: DependentObject {
            owner: owner.unwrap_or_default(),
            name,
            object_type: kind.to_owned(),
        },
        permits_absent_target: verb == "CREATE" || (verb == "DROP" && analysis.is_some()),
    })
}

pub(super) async fn compute_dependents_impact(
    cx: &Cx,
    conn: &dyn OracleConnection,
    quarantine: &std::sync::Mutex<Option<super::ConnectionQuarantine>>,
    roots: &[DependentObject],
) -> FieldStatus<Value> {
    #[cfg(not(feature = "plsql-intelligence"))]
    {
        let _ = (cx, conn, quarantine, roots);
        FieldStatus::Unavailable {
            reason: UnavailableReason::EngineNotWired,
        }
    }
    #[cfg(feature = "plsql-intelligence")]
    {
        let closure = match probe_dependents_transitive(cx, conn, roots, DepCaps::default()).await {
            Ok(closure) => closure,
            Err(DependentsError::NoPrivilege) => {
                return FieldStatus::Unavailable {
                    reason: UnavailableReason::NoPrivilege,
                };
            }
            Err(DependentsError::Database(error)) => {
                quarantine_dependency_observation(quarantine, &error);
                return FieldStatus::Unavailable {
                    reason: UnavailableReason::CatalogUnavailable,
                };
            }
            Err(_) => {
                return FieldStatus::Unavailable {
                    reason: UnavailableReason::CatalogUnavailable,
                };
            }
        };
        let prediction = match crate::plsql_tools::predict_invalid_set(&closure) {
            Ok(prediction) => prediction,
            Err(_) => {
                return FieldStatus::Unavailable {
                    reason: UnavailableReason::CatalogUnavailable,
                };
            }
        };
        let Ok(mut value) = serde_json::to_value(&closure) else {
            return FieldStatus::Unavailable {
                reason: UnavailableReason::CatalogUnavailable,
            };
        };
        if let Some(fields) = value.as_object_mut() {
            fields.insert("prediction_mode".into(), prediction["mode"].clone());
            fields.insert(
                "predicted_invalid_set".into(),
                prediction["objects"].clone(),
            );
            fields.insert(
                "predicted_invalid_count".into(),
                prediction["count"].clone(),
            );
            fields.insert("uncertainties".into(), prediction["uncertainties"].clone());
        }
        FieldStatus::Estimated { value }
    }
}

/// The stored side of a PL/SQL source change.
pub(super) enum StoredSource<'a> {
    /// The object does not exist yet.
    Absent,
    /// The stored source could not be read; the diff is then unknown.
    Unavailable,
    Text(&'a str),
}

/// The PL/SQL source an approval preview changes. `after` is the candidate,
/// None when the preview recompiles stored source without changing it.
pub(super) struct SourceChange<'a> {
    pub before: StoredSource<'a>,
    pub after: Option<&'a str>,
}

#[derive(Clone, Copy)]
pub(super) struct SourceImpactCatalog<'a> {
    pub cx: &'a Cx,
    pub conn: &'a dyn OracleConnection,
    pub owner: &'a str,
    pub name: &'a str,
    pub object_type: &'a str,
}

#[cfg(feature = "plsql-intelligence")]
impl SourceImpactCatalog<'_> {
    async fn columns(&self, source: &str) -> plsql_engine::SqlColumnEvidence {
        use oraclemcp_db::{
            CompileParseEffectOracle, OracleCatalogResolver, read_catalog_resolve_context,
        };
        use oraclemcp_guard::classifier::compile_static_sql_relations;
        let empty = plsql_engine::SqlColumnEvidence::default();
        let Ok(statements) = crate::mutation_closure::EngineMutationEffects.static_sql(source)
        else {
            return empty;
        };
        let mut names = Vec::new();
        for sql in statements {
            if let Ok(relations) = compile_static_sql_relations(&sql) {
                for relation in relations {
                    if !names.contains(&relation) {
                        names.push(relation);
                        if names.len() > oraclemcp_db::mutation_closure::MAX_MUTATION_SCOPES {
                            return empty;
                        }
                    }
                }
            }
        }
        if names.is_empty() {
            return empty;
        }
        let default_owner = if names.iter().any(|name| name.parts.len() == 1)
            && self.single_definer(source).await
        {
            Some(self.owner)
        } else {
            None
        };
        names.retain(|name| {
            name.db_link.is_none() && (name.parts.len() == 2 || default_owner.is_some())
        });
        if names.is_empty() {
            return empty;
        }
        let Ok(mut context) = read_catalog_resolve_context(
            self.cx,
            self.conn,
            Default::default(),
            Default::default(),
        )
        .await
        else {
            return empty;
        };
        let Ok(resolver) = OracleCatalogResolver::load_for_schema(
            self.cx, self.conn, &names, &context, self.owner,
        )
        .await
        else {
            return empty;
        };
        context.current_schema = self.owner.to_owned();
        let relations = names
            .iter()
            .filter_map(|name| {
                let Resolution::Resolved(object) = resolver.resolve(name, &context) else {
                    return None;
                };
                (matches!(
                    object.kind,
                    CatalogObjectKind::Table | CatalogObjectKind::View
                ) && object.identity.object_id != 0
                    && object.db_link.is_none())
                .then_some((object.owner, object.name))
            })
            .collect();
        crate::mutation_closure::sql_column_evidence(self.cx, self.conn, default_owner, relations)
            .await
    }

    async fn single_definer(&self, source: &str) -> bool {
        use oraclemcp_core::source_history::source_object_from_create_or_replace_sql;
        use sqlparser::{
            dialect::OracleDialect,
            tokenizer::{Token, Tokenizer},
        };
        let Some(unit) = source_object_from_create_or_replace_sql(source) else {
            return false;
        };
        if unit.name != self.name
            || unit.object_type != self.object_type
            || unit
                .owner
                .as_deref()
                .is_some_and(|owner| owner != self.owner)
        {
            return false;
        }
        let Ok(tokens) = Tokenizer::new(&OracleDialect {}, source).tokenize() else {
            return false;
        };
        let words: Vec<_> = tokens
            .iter()
            .filter(|t| !matches!(t, Token::Whitespace(_)))
            .collect();
        let keyword = |t: &Token, s: &str| matches!(t, Token::Word(w) if w.quote_style.is_none() && w.value.eq_ignore_ascii_case(s));
        if words.iter().filter(|t| keyword(t, "CREATE")).count() != 1
            || words
                .windows(2)
                .any(|w| keyword(w[0], "AUTHID") && !keyword(w[1], "DEFINER"))
        {
            return false;
        }
        // Bodies inherit their specification's AUTHID. A missing or ambiguous
        // spec leaves unqualified names unresolved even on a known owner.
        if matches!(self.object_type, "PACKAGE BODY" | "TYPE BODY") {
            let rows = run_catalog_query(
                self.cx,
                self.conn,
                CatalogQueryId::ClosureRoutineAuthid,
                &[
                    self.owner.into(),
                    self.name.into(),
                    OracleBind::Null,
                    OracleBind::Null,
                    2_i64.into(),
                ],
            )
            .await;
            return rows.is_ok_and(
                |rows| matches!(rows.as_slice(), [row] if row.text("AUTHID") == Some("DEFINER")),
            );
        }
        true
    }
}

/// The stored unit a preview would replace or recompile, normalized exactly
/// like a patched candidate so the engine compares like with like.
pub(super) enum StoredUnit {
    Absent,
    Unavailable,
    Ddl { text: String, raw_sha256: [u8; 32] },
}

impl StoredUnit {
    pub(super) fn source(&self) -> StoredSource<'_> {
        match self {
            Self::Absent => StoredSource::Absent,
            Self::Unavailable => StoredSource::Unavailable,
            Self::Ddl { text, .. } => StoredSource::Text(text),
        }
    }

    pub(super) fn evidence(&self) -> FieldStatus<[u8; 32]> {
        match self {
            Self::Ddl { raw_sha256, .. } => FieldStatus::Computed { value: *raw_sha256 },
            Self::Absent => FieldStatus::NotApplicable {
                reason: NotApplicableReason::NoSource,
            },
            Self::Unavailable => FieldStatus::Unavailable {
                reason: UnavailableReason::CatalogUnavailable,
            },
        }
    }
}

/// Units whose source the PL/SQL engine analyzes. Views and other DDL carry no
/// routine effects or PL/SQL findings.
pub(super) fn is_plsql_unit_type(object_type: &str) -> bool {
    matches!(
        object_type,
        "PACKAGE" | "PACKAGE BODY" | "PROCEDURE" | "FUNCTION" | "TRIGGER" | "TYPE" | "TYPE BODY"
    )
}

/// Read the stored unit with the same dictionary read `oracle_patch_source`
/// uses. A read failure is an unknown before-side, never an absent object.
pub(super) async fn read_stored_unit(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: &str,
    name: &str,
    object_type: &str,
    tool_name: &str,
) -> StoredUnit {
    // get_source uppercases its binds. A folded namesake cannot describe
    // the quoted object in the preview.
    if [owner, name]
        .iter()
        .any(|id| id.is_empty() || id.bytes().any(|b| b.is_ascii_lowercase()))
    {
        return StoredUnit::Unavailable;
    }
    match super::fetch_patch_source_document(
        cx,
        conn,
        owner,
        name,
        object_type,
        super::DEFAULT_SOURCE_MAX_CHARS,
    )
    .await
    {
        Ok(document) => {
            super::owner_qualified_patch_ddl(&document.text, owner, name, object_type, tool_name)
                .and_then(|ddl| super::create_or_replace_source_arg(tool_name, Some(ddl)))
                .map_or(StoredUnit::Unavailable, |text| StoredUnit::Ddl {
                    text,
                    raw_sha256: {
                        use sha2::{Digest, Sha256};
                        Sha256::digest(document.text.as_bytes()).into()
                    },
                })
        }
        Err(error) if error.error_class == oraclemcp_error::ErrorClass::ObjectNotFound => {
            StoredUnit::Absent
        }
        Err(_) => StoredUnit::Unavailable,
    }
}

impl SourceImpactCatalog<'_> {
    pub(super) async fn package_spec(self) -> Option<StoredUnit> {
        if cfg!(feature = "plsql-intelligence") && self.object_type == "PACKAGE BODY" {
            Some(
                read_stored_unit(
                    self.cx,
                    self.conn,
                    self.owner,
                    self.name,
                    "PACKAGE",
                    "impact_probe",
                )
                .await,
            )
        } else {
            None
        }
    }
}

/// Effects and SAST for a confirmation preview of one CREATE OR REPLACE text
/// (`oracle_preview_sql`, `deploy_ddl`, `oracle_create_or_replace`).
pub(super) async fn attach_ddl_source_impact(
    response: &mut Value,
    cx: &Cx,
    conn: &dyn OracleConnection,
    sql: &str,
    tool_name: &str,
) {
    if !is_confirmation_preview(response) {
        return;
    }
    let Some(object) = super::detect_create_or_replace_object(cx, conn, sql).await else {
        return;
    };
    let stored = read_stored_unit(
        cx,
        conn,
        &object.owner,
        &object.name,
        &object.object_type,
        tool_name,
    )
    .await;
    attach_source_impact(
        response,
        &object.object_type,
        &SourceChange {
            before: stored.source(),
            after: Some(sql),
        },
        Some(SourceImpactCatalog {
            cx,
            conn,
            owner: &object.owner,
            name: &object.name,
            object_type: &object.object_type,
        }),
    )
    .await;
}

/// Attach the engine's effect and SAST facts for one source change. This is
/// offline analysis of exact source text: nothing reaches Oracle, and the
/// preview's gate and confirmation are untouched.
pub(super) async fn attach_source_impact(
    response: &mut Value,
    object_type: &str,
    change: &SourceChange<'_>,
    catalog: Option<SourceImpactCatalog<'_>>,
) {
    let Some(fields) = response.as_object_mut() else {
        return;
    };
    let mut impact = fields
        .get("impact")
        .and_then(|value| serde_json::from_value::<ImpactV1>(value.clone()).ok())
        .unwrap_or_default();
    if is_plsql_unit_type(object_type) {
        impact.effects = compute_effects_impact(change, catalog).await;
        impact.sast = compute_sast_impact(change.after);
    } else {
        impact.effects = FieldStatus::NotApplicable {
            reason: NotApplicableReason::NoSource,
        };
        impact.sast = FieldStatus::NotApplicable {
            reason: NotApplicableReason::NoSource,
        };
    }
    if let Ok(value) = serde_json::to_value(impact) {
        fields.insert("impact".into(), value);
    }
}

/// W7 effect sets of the stored and the candidate unit, with their diff.
pub(super) async fn compute_effects_impact(
    change: &SourceChange<'_>,
    catalog: Option<SourceImpactCatalog<'_>>,
) -> FieldStatus<Value> {
    let spec = match catalog {
        Some(catalog) => catalog.package_spec().await,
        None => None,
    };
    compute_effects_with_spec(change, catalog, spec.as_ref()).await
}

pub(super) async fn compute_effects_with_spec(
    change: &SourceChange<'_>,
    catalog: Option<SourceImpactCatalog<'_>>,
    spec: Option<&StoredUnit>,
) -> FieldStatus<Value> {
    #[cfg(not(feature = "plsql-intelligence"))]
    {
        if let Some(catalog) = catalog {
            let _ = (
                catalog.cx,
                catalog.conn,
                catalog.owner,
                catalog.name,
                catalog.object_type,
            );
        }
        if let StoredSource::Text(source) = change.before {
            let _ = (source, change.after, spec);
        }
        FieldStatus::Unavailable {
            reason: UnavailableReason::EngineNotWired,
        }
    }
    #[cfg(feature = "plsql-intelligence")]
    {
        let analyze = async |source: &str| {
            use crate::plsql_tools::{analyze_source_impact, analyze_source_impact_with_columns};
            let analysis_sql = conditional_source_for_engine(source);
            let source = analysis_sql.as_deref().unwrap_or(source);
            let combined;
            let engine_input = if let Some(StoredUnit::Ddl { text, .. }) = spec {
                if text.len() + 3 + source.len() > MAX_IMPACT_SQL_BYTES {
                    return Err(UnavailableReason::Truncated);
                }
                combined = format!("{text}\n/\n{source}");
                combined.as_str()
            } else {
                source
            };
            let mut analysis =
                analyze_source_impact(engine_input).map_err(|e| engine_failure_reason(&e))?;
            if !analysis.observations.is_empty()
                && let Some(catalog) = catalog
            {
                let columns = catalog.columns(source).await;
                if !columns.relations.is_empty() {
                    analysis = analyze_source_impact_with_columns(engine_input, columns)
                        .map_err(|e| engine_failure_reason(&e))?;
                }
            }
            let missing = match spec {
                Some(StoredUnit::Absent) => Some("stored package specification not found"),
                Some(StoredUnit::Unavailable) => Some("stored package specification unavailable"),
                _ => None,
            };
            if let Some(reason) = missing {
                use oraclemcp_guard::{RoutineEffect, RoutineEffectsV1};
                analysis.effects = analysis
                    .effects
                    .union(&RoutineEffectsV1::new([RoutineEffect::Unknown]));
                analysis.unknown_reasons.push(reason.to_owned());
            }
            Ok(analysis)
        };
        use std::collections::BTreeSet;
        let stored = match change.before {
            StoredSource::Text(source) => Some(source),
            StoredSource::Absent | StoredSource::Unavailable => None,
        };
        let Some(after_source) = change.after.or(stored) else {
            return FieldStatus::NotApplicable {
                reason: NotApplicableReason::NoSource,
            };
        };
        let after = match analyze(after_source).await {
            Ok(after) => after,
            Err(reason) => return FieldStatus::Unavailable { reason },
        };
        let after_set: BTreeSet<_> = after.effects.iter().collect();
        let mut before_observations = Value::Null;
        let unknown_diff = || {
            (
                Value::Null,
                "unavailable",
                Value::Array(Vec::new()),
                Value::Null,
                Value::Null,
            )
        };
        let names = |set: &BTreeSet<oraclemcp_guard::RoutineEffect>| {
            Value::Array(
                set.iter()
                    .filter_map(|e| serde_json::to_value(e).ok())
                    .collect(),
            )
        };
        // A recompile compares the same source. Use one catalog snapshot for both sides.
        let before_report = match stored {
            Some(source) if source != after_source => Some(analyze(source).await),
            _ => None,
        };
        let (before, before_status, before_unknown, added, removed) = match change.before {
            StoredSource::Absent => {
                before_observations = json!([]);
                (
                    Value::Null,
                    "no_stored_source",
                    Value::Array(Vec::new()),
                    names(&after_set),
                    Value::Array(Vec::new()),
                )
            }
            StoredSource::Text(_) => {
                match before_report.as_ref().map_or(Ok(&after), Result::as_ref) {
                    Ok(before) => {
                        let before_set: BTreeSet<_> = before.effects.iter().collect();
                        before_observations = json!(before.observations);
                        (
                            names(&before_set),
                            "computed",
                            json!(before.unknown_reasons),
                            names(&after_set.difference(&before_set).copied().collect()),
                            names(&before_set.difference(&after_set).copied().collect()),
                        )
                    }
                    Err(_) => unknown_diff(),
                }
            }
            // The diff needs both sides. Without the stored side it is
            // unknown, not "everything was added".
            StoredSource::Unavailable => unknown_diff(),
        };
        let mut value = json!({
            "contract": "RoutineEffectsV1",
            "before": before,
            "before_status": before_status,
            "after": names(&after_set),
            "added": added,
            "removed": removed,
            "unknown_reasons": {"before": before_unknown, "after": after.unknown_reasons},
            "engine_version": crate::plsql_tools::ENGINE_VERSION,
            "ruleset_digest": hex_digest(&crate::plsql_tools::sast_ruleset_digest()),
        });
        if before_observations
            .as_array()
            .is_some_and(|items| !items.is_empty())
            || !after.observations.is_empty()
        {
            value["observations"] =
                json!({"before":before_observations, "after":after.observations});
        }
        FieldStatus::Computed { value }
    }
}

/// The engine reports byte spans in its input. Blank the recognized modifier
/// in place so those spans still address the caller's original definition.
#[cfg(feature = "plsql-intelligence")]
fn conditional_source_for_engine(source: &str) -> Option<String> {
    let analysis = oraclemcp_guard::classifier::conditional_ddl_analysis_sql(source)?;
    let omitted = source.len() - analysis.len();
    let mut prefix = SqlPrefix::new(source);
    while let Some(word) = prefix.word().ok()? {
        if word.eq_ignore_ascii_case("IF") {
            let start = prefix.position - word.len();
            let mut bytes = source.as_bytes().to_vec();
            for byte in bytes.get_mut(start..start + omitted)? {
                if !matches!(*byte, b'\n' | b'\r') {
                    *byte = b' ';
                }
            }
            return String::from_utf8(bytes).ok();
        }
    }
    None
}

/// SAST findings on the candidate source only. A recompile that changes no
/// source has no SAST field to compute.
pub(super) fn compute_sast_impact(changed: Option<&str>) -> FieldStatus<Value> {
    #[cfg(not(feature = "plsql-intelligence"))]
    {
        let _ = changed;
        FieldStatus::Unavailable {
            reason: UnavailableReason::EngineNotWired,
        }
    }
    #[cfg(feature = "plsql-intelligence")]
    {
        let Some(source) = changed else {
            return FieldStatus::NotApplicable {
                reason: NotApplicableReason::NoSource,
            };
        };
        let analysis_sql = conditional_source_for_engine(source);
        let source = analysis_sql.as_deref().unwrap_or(source);
        let analysis = match crate::plsql_tools::analyze_source_impact(source) {
            Ok(analysis) => analysis.sast,
            Err(error) => Err(error),
        };
        let analysis = match analysis {
            Ok(analysis) => analysis,
            Err(error) => {
                return FieldStatus::Unavailable {
                    reason: engine_failure_reason(&error),
                };
            }
        };
        let mut findings: Vec<_> = analysis
            .findings
            .iter()
            .map(|finding| {
                json!({
                    "severity": finding.severity,
                    "rule": finding.rule_id,
                    "location": {
                        "line": finding.location.line,
                        "byte_span": [finding.location.byte_span.0, finding.location.byte_span.1],
                    },
                    "message": finding.message,
                    "confidence": finding.confidence.level,
                })
            })
            .collect();
        findings.sort_by(|a, b| {
            let key = |v: &Value| {
                (
                    v["location"]["line"].as_u64(),
                    v["location"]["byte_span"][0].as_u64(),
                    v["rule"].as_str().map(str::to_owned),
                    v["message"].as_str().map(str::to_owned),
                )
            };
            key(a).cmp(&key(b))
        });
        let skipped: Vec<_> = analysis
            .skipped
            .iter()
            .map(|skip| json!({"rule": skip.rule_id, "reason": skip.reason, "detail": skip.detail}))
            .collect();
        let value = json!({
            "findings": findings,
            "skipped_rules": skipped,
            "complete": skipped.is_empty(),
            "engine_version": crate::plsql_tools::ENGINE_VERSION,
            "ruleset_digest": hex_digest(&crate::plsql_tools::sast_ruleset_digest()),
        });
        // A skipped rule did not look; its absence of findings is not a pass.
        if skipped.is_empty() {
            FieldStatus::Computed { value }
        } else {
            FieldStatus::Estimated { value }
        }
    }
}

/// Only the engine's admission limits are a truncation; a source the engine
/// cannot analyze (for example, one with syntax errors for SAST) is a failure.
#[cfg(feature = "plsql-intelligence")]
fn engine_failure_reason(error: &oraclemcp_error::ErrorEnvelope) -> UnavailableReason {
    if error
        .message
        .starts_with("PL/SQL analysis input limit exceeded")
    {
        UnavailableReason::Truncated
    } else {
        UnavailableReason::EngineFailed
    }
}

#[cfg(feature = "plsql-intelligence")]
fn hex_digest(digest: &[u8; 32]) -> String {
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub(super) fn quarantine_dependency_observation(
    quarantine: &std::sync::Mutex<Option<super::ConnectionQuarantine>>,
    error: &DbError,
) {
    if error.is_uncertain_session_state() {
        // R36 preserves the advisory preview, but a failed observation must
        // not silently put an unsynchronized wire back into circulation.
        let _ = super::mark_connection_quarantined(
            quarantine,
            oraclemcp_audit::AuditOutcome::UnknownDiscarded,
            "dependency observation lost a synchronized Oracle session".to_owned(),
        );
    }
}

/// Dependency observations never alter a preview's admission or confirmation.
pub(super) async fn enrich_dependents_preview(
    response: &mut Value,
    cx: &Cx,
    conn: &dyn OracleConnection,
    sql: &str,
    required_level: Option<OperatingLevel>,
    quarantine: &std::sync::Mutex<Option<super::ConnectionQuarantine>>,
) {
    // A minting preview already collected and committed this exact producer's
    // inputs. Do not replace its displayed proof with a later observation.
    if response
        .pointer("/impact/binding/decisive/action_fields/dependents")
        .is_some()
    {
        return;
    }
    if !is_confirmation_preview(response) {
        return;
    }
    let dependents = if !required_level.is_some_and(|level| level >= OperatingLevel::Ddl) {
        FieldStatus::NotApplicable {
            reason: NotApplicableReason::NoEffect,
        }
    } else if !response
        .as_object()
        .is_some_and(|fields| preview_admits_effect_probes(fields, required_level))
    {
        FieldStatus::Unavailable {
            reason: UnavailableReason::LevelBelowRequired,
        }
    } else {
        let root = if response.get("detected_object").is_none()
            && preview_dependency_root(response).is_some()
        {
            preview_dependency_root(response)
        } else if let Some((owner, name, kind)) = dependency_target_prefix(sql) {
            let owner = match owner {
                Some(owner) => Some(owner),
                None => match conn.describe(cx).await {
                    Ok(info) => info.current_schema.or(info.session_user),
                    Err(error) => {
                        quarantine_dependency_observation(quarantine, &error);
                        None
                    }
                },
            };
            owner.map(|owner| DependentObject {
                owner,
                name,
                object_type: kind,
            })
        } else {
            None
        };
        match root {
            Some(root) => compute_dependents_impact(cx, conn, quarantine, &[root]).await,
            // Nothing can depend on an edition that does not exist yet.
            None if creates_an_edition(sql) => FieldStatus::NotApplicable {
                reason: NotApplicableReason::NoObject,
            },
            None => FieldStatus::Unavailable {
                reason: UnavailableReason::UnresolvedDependency,
            },
        }
    };
    if let Some(fields) = response.as_object_mut() {
        let mut impact = fields
            .get("impact")
            .and_then(|value| serde_json::from_value::<ImpactV1>(value.clone()).ok())
            .unwrap_or_default();
        impact.dependents = dependents;
        if let Ok(value) = serde_json::to_value(impact) {
            fields.insert("impact".into(), value);
        }
    }
}

/// One object whose current locks an approval should show.
pub(super) struct LockTarget {
    owner: String,
    name: String,
}

/// A new edition starts without objects, users or sessions of its own.
fn creates_an_edition(sql: &str) -> bool {
    let mut cursor = SqlPrefix::new(sql);
    ["CREATE", "EDITION"]
        .into_iter()
        .all(|word| cursor.consume_word(word).unwrap_or(false))
}

/// Resolve the one local DML target for which this impact slice can make a
/// closed optimizer claim. Complex/multi-source DML remains explicitly
/// unavailable rather than guessing from a partial name.
pub(super) async fn resolve_dml_relations(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    sql: &str,
) -> Result<Vec<ResolvedObject>, UnavailableReason> {
    let name = parse_single_local_dml_target(sql)?;
    resolve_local_mutation_name(cx, conn, cache, name).await
}

async fn resolve_mutation_relations(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    statement: &sqlparser::ast::Statement,
) -> Result<Vec<ResolvedObject>, UnavailableReason> {
    resolve_local_mutation_name(cx, conn, cache, mutation_target_for_statement(statement)?).await
}

pub(super) fn mutation_target_name(sql: &str) -> Result<RawName, UnavailableReason> {
    mutation_target_for_statement(&one_dml_statement(sql)?)
}

fn mutation_target_for_statement(
    statement: &sqlparser::ast::Statement,
) -> Result<RawName, UnavailableReason> {
    use sqlparser::ast::{FromTable, Statement, TableFactor, TableObject};
    let name = match statement {
        Statement::Update(update) if update.table.joins.is_empty() => {
            let TableFactor::Table { name, .. } = &update.table.relation else {
                return Err(UnavailableReason::UnsupportedDmlShape);
            };
            name
        }
        Statement::Delete(delete) => {
            let (FromTable::WithFromKeyword(tables) | FromTable::WithoutKeyword(tables)) =
                &delete.from;
            let [table] = tables.as_slice() else {
                return Err(UnavailableReason::UnsupportedDmlShape);
            };
            let TableFactor::Table { name, .. } = &table.relation else {
                return Err(UnavailableReason::UnsupportedDmlShape);
            };
            if !table.joins.is_empty() {
                return Err(UnavailableReason::UnsupportedDmlShape);
            }
            name
        }
        Statement::Insert(insert) => {
            let TableObject::TableName(name) = &insert.table else {
                return Err(UnavailableReason::UnsupportedDmlShape);
            };
            name
        }
        Statement::Merge(merge) => {
            let TableFactor::Table {
                name,
                args: None,
                version: None,
                json_path: None,
                sample: None,
                with_ordinality: false,
                partitions,
                with_hints,
                index_hints,
                alias: _,
            } = &merge.table
            else {
                return Err(UnavailableReason::UnsupportedDmlShape);
            };
            if !partitions.is_empty() || !with_hints.is_empty() || !index_hints.is_empty() {
                return Err(UnavailableReason::UnsupportedDmlShape);
            }
            name
        }
        _ => return Err(UnavailableReason::UnsupportedDmlShape),
    };
    let parts = name
        .0
        .iter()
        .map(|part| {
            let ident = part
                .as_ident()
                .ok_or(UnavailableReason::UnsupportedDmlShape)?;
            Ok(RawNamePart {
                text: ident.value.clone(),
                quoting: if ident.quote_style.is_some() {
                    oraclemcp_guard::QuoteSemantics::Quoted
                } else {
                    oraclemcp_guard::QuoteSemantics::Unquoted
                },
            })
        })
        .collect::<Result<Vec<_>, UnavailableReason>>()?;
    if !(1..=2).contains(&parts.len()) {
        return Err(UnavailableReason::UnsupportedDmlShape);
    }
    Ok(RawName::new(parts, SyntacticRole::FromFactor))
}

pub(super) async fn resolve_local_mutation_name(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    name: RawName,
) -> Result<Vec<ResolvedObject>, UnavailableReason> {
    let context = cache
        .preload(
            cx,
            conn,
            std::slice::from_ref(&name),
            StatementScope::default(),
        )
        .await
        .map_err(|_| UnavailableReason::HardParseCallbacks)?;
    match cache.resolve(&name, &context) {
        Resolution::Resolved(object)
            if object.kind == CatalogObjectKind::Table && object.db_link.is_none() =>
        {
            Ok(vec![*object])
        }
        Resolution::Remote { .. }
        | Resolution::Ambiguous { .. }
        | Resolution::Unresolved
        | Resolution::Resolved(_) => Err(UnavailableReason::HardParseCallbacks),
    }
}

pub(super) async fn resolve_ddl_lock_targets(
    cx: &Cx,
    conn: &dyn OracleConnection,
    cache: &OracleCatalogResolverCache,
    sql: &str,
) -> Result<Vec<LockTarget>, UnavailableReason> {
    let name = match parse_single_ddl_target(sql) {
        Ok(name) => name,
        // CREATE and the forms that the first parser does not know, such as
        // DROP PACKAGE. The object need not exist, and DDL never follows a
        // synonym, so its own name is the whole answer.
        Err(reason) => {
            let root = ddl_dependency_target(sql).ok_or(reason)?.root;
            let owner = if root.owner.is_empty() {
                let info = conn.describe(cx).await.map_err(|_| reason)?;
                info.current_schema.or(info.session_user).ok_or(reason)?
            } else {
                root.owner
            };
            return Ok(vec![LockTarget {
                owner,
                name: root.name,
            }]);
        }
    };
    let context = cache
        .preload(
            cx,
            conn,
            std::slice::from_ref(&name),
            StatementScope::default(),
        )
        .await
        .map_err(|_| UnavailableReason::Truncated)?;
    match cache.resolve(&name, &context) {
        Resolution::Resolved(object) if object.db_link.is_none() => Ok(vec![LockTarget {
            owner: object.owner,
            name: object.name,
        }]),
        Resolution::Remote { .. }
        | Resolution::Ambiguous { .. }
        | Resolution::Unresolved
        | Resolution::Resolved(_) => Err(UnavailableReason::Truncated),
    }
}

fn parse_single_ddl_target(sql: &str) -> Result<RawName, UnavailableReason> {
    if sql.is_empty()
        || sql.len() > MAX_IMPACT_SQL_BYTES
        || sql.contains(';')
        || sql.contains('@')
        || sql.to_ascii_uppercase().contains("WITH")
    {
        return Err(UnavailableReason::Truncated);
    }
    let analysis = oraclemcp_guard::classifier::conditional_ddl_analysis_sql(sql);
    let sql = analysis.as_deref().unwrap_or(sql);
    let mut cursor = SqlPrefix::new(sql);
    let statement = cursor
        .word()
        .map_err(|_| UnavailableReason::Truncated)?
        .ok_or(UnavailableReason::Truncated)?;
    let object_type = if statement.eq_ignore_ascii_case("TRUNCATE") {
        let _ = cursor
            .consume_word("TABLE")
            .map_err(|_| UnavailableReason::Truncated)?;
        "TABLE".to_owned()
    } else if statement.eq_ignore_ascii_case("ALTER") || statement.eq_ignore_ascii_case("DROP") {
        cursor
            .word()
            .map_err(|_| UnavailableReason::Truncated)?
            .ok_or(UnavailableReason::Truncated)?
    } else {
        return Err(UnavailableReason::Truncated);
    };
    if !matches!(
        object_type.to_ascii_uppercase().as_str(),
        "TABLE" | "VIEW" | "INDEX" | "MATERIALIZED" | "SEQUENCE" | "TRIGGER"
    ) {
        return Err(UnavailableReason::Truncated);
    }
    if object_type.eq_ignore_ascii_case("MATERIALIZED")
        && !cursor
            .consume_word("VIEW")
            .map_err(|_| UnavailableReason::Truncated)?
    {
        return Err(UnavailableReason::Truncated);
    }
    let first = cursor
        .ddl_target_identifier()
        .map_err(|_| UnavailableReason::Truncated)?;
    let mut parts = vec![first];
    if cursor
        .consume_punct(b'.')
        .map_err(|_| UnavailableReason::Truncated)?
    {
        parts.push(
            cursor
                .identifier()
                .map_err(|_| UnavailableReason::Truncated)?,
        );
        if cursor
            .consume_punct(b'.')
            .map_err(|_| UnavailableReason::Truncated)?
        {
            return Err(UnavailableReason::Truncated);
        }
    }
    Ok(RawName::new(parts, SyntacticRole::FromFactor))
}

pub(super) fn parse_single_local_dml_target(sql: &str) -> Result<RawName, UnavailableReason> {
    if sql.is_empty() || sql.len() > MAX_IMPACT_SQL_BYTES || sql.contains(';') || sql.contains('@')
    {
        return Err(UnavailableReason::UnsupportedDmlShape);
    }
    // The closure currently accepts only a DML statement with one target and
    // no query blocks. This conservative marker rejection may refuse a string
    // literal containing these words; it cannot mistake one for proof.
    let uppercase = sql.to_ascii_uppercase();
    if uppercase.contains("SELECT") || uppercase.contains("WITH") {
        return Err(UnavailableReason::UnsupportedDmlShape);
    }

    let mut cursor = SqlPrefix::new(sql);
    let statement = cursor
        .word()?
        .ok_or(UnavailableReason::UnsupportedDmlShape)?;
    let delete = if statement.eq_ignore_ascii_case("UPDATE") {
        false
    } else if statement.eq_ignore_ascii_case("DELETE") {
        if !cursor.consume_word("FROM")? {
            return Err(UnavailableReason::UnsupportedDmlShape);
        }
        true
    } else {
        return Err(UnavailableReason::UnsupportedDmlShape);
    };

    let first = cursor.identifier()?;
    let mut parts = vec![first];
    if cursor.consume_punct(b'.')? {
        parts.push(cursor.identifier()?);
        if cursor.consume_punct(b'.')? {
            return Err(UnavailableReason::UnsupportedDmlShape);
        }
    }
    let next = cursor
        .word()?
        .ok_or(UnavailableReason::UnsupportedDmlShape)?;
    let expected = if delete { "WHERE" } else { "SET" };
    if !next.eq_ignore_ascii_case(expected) {
        return Err(UnavailableReason::UnsupportedDmlShape);
    }
    Ok(RawName::new(parts, SyntacticRole::FromFactor))
}

pub(super) fn is_dml_statement(sql: &str) -> bool {
    let mut cursor = SqlPrefix::new(sql);
    cursor.word().ok().flatten().is_some_and(|word| {
        ["UPDATE", "DELETE", "INSERT", "MERGE"]
            .iter()
            .any(|verb| word.eq_ignore_ascii_case(verb))
    })
}

/// Tiny fail-closed lexer for the DML target prefix. It does not parse or
/// rewrite the statement body; Oracle/classifier remain authoritative there.
struct SqlPrefix<'a> {
    source: &'a [u8],
    position: usize,
}

impl<'a> SqlPrefix<'a> {
    // At this point any supported modifier has already been consumed. An
    // incomplete modifier cannot stand in for the object in a catalog lookup.
    fn ddl_target_identifier(&mut self) -> Result<RawNamePart, UnavailableReason> {
        let part = self.identifier()?;
        if part.quoting == oraclemcp_guard::QuoteSemantics::Unquoted
            && part.text.eq_ignore_ascii_case("IF")
            && (self.consume_word("NOT")? || self.consume_word("EXISTS")?)
        {
            return Err(UnavailableReason::Truncated);
        }
        Ok(part)
    }

    const fn new(source: &'a str) -> Self {
        Self {
            source: source.as_bytes(),
            position: 0,
        }
    }

    fn skip_trivia(&mut self) -> Result<(), UnavailableReason> {
        loop {
            while self
                .source
                .get(self.position)
                .is_some_and(u8::is_ascii_whitespace)
            {
                self.position += 1;
            }
            if self.source.get(self.position..self.position + 2) == Some(b"--") {
                self.position += 2;
                while self
                    .source
                    .get(self.position)
                    .is_some_and(|byte| *byte != b'\n')
                {
                    self.position += 1;
                }
                continue;
            }
            if self.source.get(self.position..self.position + 2) == Some(b"/*") {
                self.position += 2;
                let Some(relative_end) = self.source[self.position..]
                    .windows(2)
                    .position(|window| window == b"*/")
                else {
                    return Err(UnavailableReason::UnsupportedDmlShape);
                };
                self.position += relative_end + 2;
                continue;
            }
            return Ok(());
        }
    }

    fn word(&mut self) -> Result<Option<String>, UnavailableReason> {
        self.skip_trivia()?;
        let start = self.position;
        let Some(first) = self.source.get(self.position).copied() else {
            return Ok(None);
        };
        if !first.is_ascii_alphabetic() {
            return Ok(None);
        }
        self.position += 1;
        while self
            .source
            .get(self.position)
            .is_some_and(|byte| byte.is_ascii_alphanumeric() || matches!(*byte, b'_' | b'$' | b'#'))
        {
            self.position += 1;
        }
        let text = std::str::from_utf8(&self.source[start..self.position])
            .map_err(|_| UnavailableReason::UnsupportedDmlShape)?;
        Ok(Some(text.to_owned()))
    }

    fn consume_word(&mut self, expected: &str) -> Result<bool, UnavailableReason> {
        let saved = self.position;
        match self.word()? {
            Some(word) if word.eq_ignore_ascii_case(expected) => Ok(true),
            _ => {
                self.position = saved;
                Ok(false)
            }
        }
    }

    fn consume_punct(&mut self, expected: u8) -> Result<bool, UnavailableReason> {
        self.skip_trivia()?;
        if self.source.get(self.position) == Some(&expected) {
            self.position += 1;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn identifier(&mut self) -> Result<RawNamePart, UnavailableReason> {
        self.skip_trivia()?;
        match self.source.get(self.position).copied() {
            Some(b'"') => self.quoted_identifier(),
            Some(first) if first.is_ascii_alphabetic() => {
                let word = self.word()?.ok_or(UnavailableReason::UnsupportedDmlShape)?;
                Ok(RawNamePart::unquoted(word))
            }
            _ => Err(UnavailableReason::UnsupportedDmlShape),
        }
    }

    fn quoted_identifier(&mut self) -> Result<RawNamePart, UnavailableReason> {
        self.position += 1;
        let mut value = Vec::new();
        loop {
            let Some(byte) = self.source.get(self.position).copied() else {
                return Err(UnavailableReason::UnsupportedDmlShape);
            };
            self.position += 1;
            match byte {
                b'"' if self.source.get(self.position) == Some(&b'"') => {
                    value.push(b'"');
                    self.position += 1;
                }
                b'"' => {
                    let name = String::from_utf8(value)
                        .map_err(|_| UnavailableReason::UnsupportedDmlShape)?;
                    return Ok(RawNamePart::quoted(name));
                }
                byte => value.push(byte),
            }
        }
    }
}

/// Project the execution envelope onto a stable reversibility classification.
/// This is pure: it does not alter the classification or authorization result.
pub(super) fn compute_reversibility(
    required_level: Option<OperatingLevel>,
    is_dml: bool,
    commit: bool,
    hold: bool,
    non_transactional_effect: bool,
) -> FieldStatus<Value> {
    let status = if commit
        || required_level.is_some_and(|level| level >= OperatingLevel::Ddl)
        || non_transactional_effect
    {
        "irreversible"
    } else if hold {
        "needs_checkpoint"
    } else if is_dml {
        "rolled_back_by_default"
    } else {
        return FieldStatus::NotApplicable {
            reason: NotApplicableReason::NoEffect,
        };
    };
    FieldStatus::Computed {
        value: json!(status),
    }
}

/// Compute optimizer estimates only after the caller has already classified
/// the statement and supplied exact resolved relation identities.  The
/// generated plan is isolated by statement id and its write is always rolled
/// back to this function's savepoint.
#[allow(clippy::too_many_arguments)]
pub(super) async fn compute_cost_impact(
    cx: &Cx,
    conn: &dyn OracleConnection,
    read_only_backstop: &super::ReadOnlyBackstop,
    quarantine: &std::sync::Mutex<Option<super::ConnectionQuarantine>>,
    sql: &str,
    relations: &[ResolvedObject],
    level: OperatingLevel,
    configured_plan_table: Option<&str>,
    max_query_cost: Option<u64>,
    read_only_standby: bool,
) -> Result<FieldStatus<Value>, DbError> {
    let unavailable = |reason| FieldStatus::Unavailable { reason };
    // The preview carries an explicit unavailable cost at READ_ONLY. Do not
    // probe catalogs or issue SAVEPOINT/ROLLBACK against the still-armed
    // database-side transaction backstop.
    if level == OperatingLevel::ReadOnly || read_only_backstop.is_armed() {
        return Ok(unavailable(UnavailableReason::ReadOnlyTxn));
    }
    if relations.is_empty()
        || relations
            .iter()
            .any(|relation| relation.kind != CatalogObjectKind::Table || relation.db_link.is_some())
    {
        return Ok(unavailable(UnavailableReason::HardParseCallbacks));
    }

    // A cost preview cannot write into a caller-controlled table. The resolver
    // rejects local objects/private synonyms and verifies the public SYS GTT.
    let table = match resolve_plan_table(cx, conn, configured_plan_table).await {
        Ok(table) if table.verification_observation().is_none() => table,
        Ok(_) | Err(_) => return Ok(unavailable(UnavailableReason::PlanTableUnverified)),
    };

    // Impact cost is stricter than the read-path's observed-admission mode:
    // any unreadable or truncated proof makes the estimate unavailable.
    let closure = prove_hard_parse_effect_closure(cx, conn, sql, relations).await;
    match closure {
        HardParseEffectClosureV1::Proven => {}
        HardParseEffectClosureV1::Refused { reason }
        | HardParseEffectClosureV1::Unavailable { reason }
        | HardParseEffectClosureV1::AdmittedWithObservation { reason } => {
            if reason == "policy_code"
                && has_visible_vpd_policy(cx, conn, relations)
                    .await
                    .unwrap_or(false)
            {
                return Ok(unavailable(UnavailableReason::Vpd));
            }
            return Ok(unavailable(UnavailableReason::HardParseCallbacks));
        }
    }

    let statement_id = PlanStatementId::generate()?;
    let savepoint_name = impact_savepoint_name(&statement_id);
    let savepoint_sql = format!("SAVEPOINT {savepoint_name}");
    let rollback_sql = format!("ROLLBACK TO {savepoint_name}");

    if let Err(error) = conn.execute(cx, &savepoint_sql, &[]).await {
        return if super::is_read_only_transaction_error(&error) {
            Ok(unavailable(UnavailableReason::ReadOnlyTxn))
        } else if error.is_uncertain_session_state() {
            Err(quarantined_impact_error(
                quarantine,
                format!("impact EXPLAIN savepoint outcome is uncertain: {error}"),
            ))
        } else {
            Ok(unavailable(UnavailableReason::PlanTableUnverified))
        };
    }

    let estimate = async {
        explain_plan(cx, conn, sql, &table, &statement_id, read_only_standby).await?;
        plan_cost_estimate(cx, conn, &table, &statement_id).await
    }
    .await;

    // Cleanup is mandatory on success and on every failed EXPLAIN/read path.
    // A failed rollback quarantines the session rather than reporting a clean
    // advisory result.
    if let Err(error) = conn.execute(cx, &rollback_sql, &[]).await {
        return Err(quarantined_impact_error(
            quarantine,
            format!("impact EXPLAIN savepoint rollback failed: {error}"),
        ));
    }

    let estimate = match estimate {
        Ok(Some(estimate)) => estimate,
        Ok(None) => return Ok(unavailable(UnavailableReason::PlanTableUnverified)),
        Err(error) if super::is_read_only_transaction_error(&error) => {
            return Ok(unavailable(UnavailableReason::ReadOnlyTxn));
        }
        Err(error) if error.is_uncertain_session_state() => {
            return Err(quarantined_impact_error(
                quarantine,
                format!("impact EXPLAIN result is uncertain: {error}"),
            ));
        }
        Err(_) => return Ok(unavailable(UnavailableReason::PlanTableUnverified)),
    };

    let remaining =
        super::read_executor::verified_plan_table_row_count(cx, conn, &table, &statement_id).await;
    let remaining = match remaining {
        Ok(rows) => rows,
        Err(error) if error.is_uncertain_session_state() => {
            return Err(quarantined_impact_error(
                quarantine,
                format!("impact PLAN_TABLE cleanup verification is uncertain: {error}"),
            ));
        }
        Err(_) => return Ok(unavailable(UnavailableReason::PlanTableUnverified)),
    };
    if remaining != Some(0) {
        return Ok(unavailable(UnavailableReason::PlanTableUnverified));
    }

    let total_cost = estimate
        .summary
        .total_cost
        .and_then(|cost| u64::try_from(cost).ok());
    let within_limit = total_cost
        .zip(max_query_cost)
        .map(|(cost, limit)| cost <= limit);
    Ok(FieldStatus::Estimated {
        value: json!({
            "statement_id": statement_id.as_str(),
            "total_cost": total_cost,
            "cardinality": estimate.summary.total_cardinality,
            "bytes": estimate.summary.total_bytes,
            "max_query_cost": max_query_cost,
            "within_max_query_cost": within_limit,
            "note": estimate.note,
        }),
    })
}

fn quarantined_impact_error(
    quarantine: &std::sync::Mutex<Option<super::ConnectionQuarantine>>,
    message: String,
) -> DbError {
    if let Err(error) = super::mark_connection_quarantined(
        quarantine,
        super::AuditOutcome::UnknownDiscarded,
        message.clone(),
    ) {
        return DbError::Refused(Box::new(error));
    }
    DbError::Quarantined {
        outcome: QuarantineOutcome::UnknownDiscarded,
        message,
    }
}

/// Predict the table locks a DML statement requests, or inspect current lock
/// and access holders for DDL when the caller can read both diagnostic views.
/// Lack of either privilege is reported explicitly; it is never rendered as
/// an empty lock list.
pub(super) async fn compute_locks_impact(
    cx: &Cx,
    conn: &dyn OracleConnection,
    required_level: Option<OperatingLevel>,
    is_dml: bool,
    targets: &[LockTarget],
) -> FieldStatus<Value> {
    let unavailable = |reason| FieldStatus::Unavailable { reason };
    let Some(required_level) = required_level else {
        return unavailable(UnavailableReason::HardParseCallbacks);
    };
    if targets.is_empty() {
        if !is_dml && required_level < OperatingLevel::Ddl {
            return FieldStatus::NotApplicable {
                reason: NotApplicableReason::NoEffect,
            };
        }
        return unavailable(UnavailableReason::HardParseCallbacks);
    }

    if is_dml {
        return FieldStatus::Estimated {
            value: json!({
                "kind": "dml_target_tables",
                "locks": targets.iter().map(|target| json!({
                    "owner": target.owner,
                    "object": target.name,
                    "mode": "row_exclusive",
                })).collect::<Vec<_>>(),
            }),
        };
    }
    if required_level < OperatingLevel::Ddl {
        return FieldStatus::NotApplicable {
            reason: NotApplicableReason::NoEffect,
        };
    }

    let mut locks = Vec::new();
    for target in targets {
        let binds = || {
            [
                OracleBind::String(target.owner.clone()),
                OracleBind::String(target.name.clone()),
                OracleBind::I64(65),
            ]
        };
        let ddl_locks = match run_catalog_query(
            cx,
            conn,
            CatalogQueryId::ImpactDbaDdlLocksForObject,
            &binds(),
        )
        .await
        {
            Ok(rows) if rows.len() <= 64 => rows,
            Ok(_) => return unavailable(UnavailableReason::Truncated),
            Err(error) if is_no_privilege(&error) => {
                return unavailable(UnavailableReason::NoPrivilege);
            }
            Err(_) => return unavailable(UnavailableReason::Truncated),
        };
        let accesses =
            match run_catalog_query(cx, conn, CatalogQueryId::ImpactVAccessForObject, &binds())
                .await
            {
                Ok(rows) if rows.len() <= 64 => rows,
                Ok(_) => return unavailable(UnavailableReason::Truncated),
                Err(error) if is_no_privilege(&error) => {
                    return unavailable(UnavailableReason::NoPrivilege);
                }
                Err(_) => return unavailable(UnavailableReason::Truncated),
            };
        locks.extend(ddl_locks.into_iter().map(|row| {
            json!({
                "source": "dba_ddl_locks",
                "owner": row.text("OWNER"),
                "object": row.text("NAME"),
                "object_type": row.text("TYPE"),
                "mode_held": row.text("MODE_HELD"),
            })
        }));
        locks.extend(accesses.into_iter().map(|row| {
            json!({
                "source": "v$access",
                "sid": row.parse_i64("SID"),
                "owner": row.text("OWNER"),
                "object": row.text("OBJECT"),
                "object_type": row.text("TYPE"),
            })
        }));
    }
    FieldStatus::Computed {
        value: json!({
            "kind": "current_ddl_locks_and_access",
            "locks": locks,
        }),
    }
}

/// Enrich a status-complete confirmation preview without changing its gate or
/// confirmation material. The caller must pass the exact decision already
/// used to construct the preview, plus the current connection/backstop state.
#[allow(clippy::too_many_arguments)]
pub(super) async fn enrich_preview_impact(
    response: &mut Value,
    cx: &Cx,
    conn: &dyn OracleConnection,
    read_only_backstop: &super::ReadOnlyBackstop,
    quarantine: &std::sync::Mutex<Option<super::ConnectionQuarantine>>,
    catalog_cache: &OracleCatalogResolverCache,
    sql: &str,
    required_level: Option<OperatingLevel>,
    is_dml: bool,
    commit: bool,
    hold: bool,
    non_transactional_effect: bool,
    current_level: OperatingLevel,
    configured_plan_table: Option<&str>,
    max_query_cost: Option<u64>,
    read_only_standby: bool,
) -> Result<(), DbError> {
    if !is_confirmation_preview(response) {
        return Ok(());
    }
    enrich_dependents_preview(response, cx, conn, sql, required_level, quarantine).await;
    let Some(fields) = response.as_object_mut() else {
        return Ok(());
    };

    let mut impact = fields
        .get("impact")
        .and_then(|value| serde_json::from_value::<ImpactV1>(value.clone()).ok())
        .unwrap_or_default();
    impact.reversibility = compute_reversibility(
        required_level,
        is_dml,
        commit,
        hold,
        non_transactional_effect,
    );

    if !preview_admits_effect_probes(fields, required_level) {
        impact.cost = FieldStatus::Unavailable {
            reason: if current_level == OperatingLevel::ReadOnly
                && required_level.is_some_and(|level| level > OperatingLevel::ReadOnly)
            {
                UnavailableReason::ReadOnlyTxn
            } else {
                UnavailableReason::LevelBelowRequired
            },
        };
        impact.locks = FieldStatus::Unavailable {
            reason: UnavailableReason::LevelBelowRequired,
        };
        fields.insert(
            "impact".to_owned(),
            serde_json::to_value(impact).map_err(|error| {
                DbError::Internal(format!("impact serialization failed: {error}"))
            })?,
        );
        return Ok(());
    }

    if is_dml {
        match resolve_dml_relations(cx, conn, catalog_cache, sql).await {
            Ok(relations) => {
                let targets: Vec<_> = relations
                    .iter()
                    .map(|relation| LockTarget {
                        owner: relation.owner.clone(),
                        name: relation.name.clone(),
                    })
                    .collect();
                impact.locks = compute_locks_impact(cx, conn, required_level, true, &targets).await;
                impact.cost = compute_cost_impact(
                    cx,
                    conn,
                    read_only_backstop,
                    quarantine,
                    sql,
                    &relations,
                    current_level,
                    configured_plan_table,
                    max_query_cost,
                    read_only_standby,
                )
                .await?;
            }
            Err(reason) => {
                impact.cost = FieldStatus::Unavailable { reason };
                impact.locks = FieldStatus::Unavailable { reason };
            }
        }
    } else {
        impact.cost = FieldStatus::NotApplicable {
            reason: NotApplicableReason::NoEffect,
        };
        if creates_an_edition(sql) {
            impact.locks = FieldStatus::NotApplicable {
                reason: NotApplicableReason::NoObject,
            };
        } else if required_level.is_some_and(|level| level >= OperatingLevel::Ddl) {
            match resolve_ddl_lock_targets(cx, conn, catalog_cache, sql).await {
                Ok(targets) => {
                    impact.locks =
                        compute_locks_impact(cx, conn, required_level, false, &targets).await;
                }
                Err(reason) => impact.locks = FieldStatus::Unavailable { reason },
            }
        } else {
            impact.locks = FieldStatus::NotApplicable {
                reason: NotApplicableReason::NoEffect,
            };
        }
    }

    fields.insert(
        "impact".to_owned(),
        serde_json::to_value(impact)
            .map_err(|error| DbError::Internal(format!("impact serialization failed: {error}")))?,
    );
    Ok(())
}

pub(super) fn is_confirmation_preview(response: &Value) -> bool {
    response.as_object().is_some_and(|fields| {
        fields.contains_key("execute_confirmation")
            || (fields.get("preview").and_then(Value::as_bool) == Some(true)
                && fields.contains_key("confirmation"))
    })
}

fn preview_admits_effect_probes(
    fields: &serde_json::Map<String, Value>,
    required_level: Option<OperatingLevel>,
) -> bool {
    required_level.is_some() && fields.get("gate_decision").and_then(Value::as_str) == Some("allow")
}

async fn has_visible_vpd_policy(
    cx: &Cx,
    conn: &dyn OracleConnection,
    relations: &[ResolvedObject],
) -> Result<bool, DbError> {
    for relation in relations {
        let rows = run_catalog_query(
            cx,
            conn,
            CatalogQueryId::HardParseVpdPolicies,
            &[
                OracleBind::String(relation.owner.clone()),
                OracleBind::String(relation.name.clone()),
                OracleBind::I64(2),
            ],
        )
        .await?;
        if !rows.is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
fn is_plan_table_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value.bytes().all(|byte| {
            byte.is_ascii_uppercase() || byte.is_ascii_digit() || b"_$#".contains(&byte)
        })
}

fn impact_savepoint_name(statement_id: &PlanStatementId) -> String {
    // Oracle limits savepoint identifiers to 30 bytes. The random 24-byte
    // statement-id suffix plus the fixed two-byte prefix stays within that
    // limit and prevents concurrent previews from replacing each other's
    // rollback marker on a shared connection.
    format!("I_{}", &statement_id.as_str()[5..])
}

fn is_no_privilege(error: &DbError) -> bool {
    let text = error.to_string();
    text.contains("ORA-00942") || text.contains("ORA-01031")
}

#[cfg(test)]
mod tests {
    use super::*;
    use asupersync::runtime::RuntimeBuilder;
    use oraclemcp_db::{OracleBackend, OracleConnectionInfo, OracleRow};
    use std::sync::Mutex;

    #[test]
    fn count_preflight_checks_only_the_selection() {
        for sql in [
            "UPDATE APP.T SET C=APP.SCORE(ID) WHERE ID=:1",
            "DELETE FROM APP.T WHERE ABS(ID)=:1",
            "UPDATE APP.T SET C=1 WHERE C='APP.SCORE(ID)'",
        ] {
            preflight_count_predicate(sql).unwrap();
        }
        for sql in [
            "UPDATE APP.T SET C=1 WHERE APP.SCORE(ID)=:1",
            "DELETE FROM APP.T WHERE SCORE(ID)=1",
        ] {
            let err = preflight_count_predicate(sql).unwrap_err();
            let detail = err.impact_decisive.unwrap();
            assert_eq!(detail.field, "rows");
            assert_eq!(detail.reason, "hard_parse_callbacks");
        }
    }
    #[cfg(feature = "live-xe")]
    fn live_test_log(message: std::fmt::Arguments<'_>) {
        use std::io::Write;
        writeln!(std::io::stderr().lock(), "{message}").expect("write live test diagnostics");
    }

    #[derive(Default)]
    struct CountingConnection {
        calls: Mutex<Vec<String>>,
        #[cfg(feature = "plsql-intelligence")]
        source_column_access: Option<bool>,
    }

    #[async_trait::async_trait(?Send)]
    impl OracleConnection for CountingConnection {
        fn backend(&self) -> OracleBackend {
            OracleBackend::RustOracle
        }

        async fn close(&self, _cx: &Cx) -> Result<(), DbError> {
            self.calls.lock().expect("calls").push("close".to_owned());
            Ok(())
        }

        async fn ping(&self, _cx: &Cx) -> Result<(), DbError> {
            self.calls.lock().expect("calls").push("ping".to_owned());
            Ok(())
        }

        async fn describe(&self, _cx: &Cx) -> Result<OracleConnectionInfo, DbError> {
            self.calls
                .lock()
                .expect("calls")
                .push("describe".to_owned());
            Ok(OracleConnectionInfo::default())
        }

        async fn query_rows(
            &self,
            _cx: &Cx,
            _sql: &str,
            _binds: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            self.calls.lock().expect("calls").push("query".to_owned());
            #[cfg(feature = "plsql-intelligence")]
            if let Some(access) = self.source_column_access {
                return source_impact::catalog_rows(_sql, _binds, access);
            }
            Ok(Vec::new())
        }

        async fn execute(
            &self,
            _cx: &Cx,
            sql: &str,
            _binds: &[OracleBind],
        ) -> Result<u64, DbError> {
            self.calls.lock().expect("calls").push(sql.to_owned());
            Ok(0)
        }

        async fn commit(&self, _cx: &Cx) -> Result<(), DbError> {
            self.calls.lock().expect("calls").push("commit".to_owned());
            Ok(())
        }

        async fn rollback(&self, _cx: &Cx) -> Result<(), DbError> {
            self.calls
                .lock()
                .expect("calls")
                .push("rollback".to_owned());
            Ok(())
        }
    }

    fn run_with_cx<F, Fut, T>(body: F) -> T
    where
        F: FnOnce(Cx) -> Fut,
        Fut: std::future::Future<Output = T>,
    {
        let runtime = RuntimeBuilder::current_thread()
            .build()
            .expect("current-thread runtime");
        runtime.block_on(async move {
            let cx = Cx::current().expect("block_on installs a current Cx");
            body(cx).await
        })
    }

    #[test]
    fn dependents_target_prefix_preserves_exact_quoted_identity() {
        assert_eq!(
            dependency_target_prefix(
                "/* CREATE */ CREATE OR REPLACE EDITIONABLE PACKAGE BODY \"MiX\".\"P.K\"\"G\" AS PROCEDURE p IS BEGIN NULL; END; END;"
            ),
            Some((Some("MiX".into()), "P.K\"G".into(), "PACKAGE BODY".into()))
        );
        assert_eq!(
            dependency_target_prefix(
                "CREATE OR REPLACE VIEW app.v AS SELECT 'CREATE TABLE' txt FROM dual"
            ),
            Some((Some("APP".into()), "V".into(), "VIEW".into()))
        );
        assert_eq!(
            dependency_target_prefix("ALTER TABLE t ADD x NUMBER"),
            Some((None, "T".into(), "TABLE".into()))
        );
        for sql in [
            "CREATE TABLE \"IF\" (N NUMBER)",
            "CREATE TABLE if (N NUMBER)",
        ] {
            assert_eq!(
                dependency_target_prefix(sql),
                Some((None, "IF".into(), "TABLE".into()))
            );
        }
    }

    #[test]
    fn conditional_ddl_drop_and_alter_bind_the_real_dependency_and_lock_target() {
        for (verb, tail) in [("DROP", ""), ("ALTER", " ADD n NUMBER")] {
            let plain = format!("{verb} TABLE \"MiX\".\"I.F\"{tail}");
            let sql = format!("{verb} TABLE if /* target */ EXISTS \"MiX\".\"I.F\"{tail}");
            assert_eq!(
                dependency_target_prefix(&sql),
                Some((Some("MiX".into()), "I.F".into(), "TABLE".into()))
            );
            assert_eq!(
                parse_single_ddl_target(&sql).unwrap(),
                parse_single_ddl_target(&plain).unwrap()
            );
            assert_eq!(
                ddl_dependency_target(&sql).unwrap().permits_absent_target,
                verb == "DROP"
            );
            assert!(!ddl_dependency_target(&plain).unwrap().permits_absent_target);
        }
        for sql in [
            "DROP TABLE IF EXISTS",
            "DROP TABLE IF NOT EXISTS t",
            "ALTER TABLE IF EXISTS a.b.c",
        ] {
            assert!(dependency_target_prefix(sql).is_none(), "{sql}");
            assert!(parse_single_ddl_target(sql).is_err(), "{sql}");
        }
        assert_eq!(
            dependency_target_prefix("DROP TABLE \"IF\""),
            Some((None, "IF".into(), "TABLE".into()))
        );
    }

    #[test]
    fn dependents_target_prefix_refuses_batches_remote_and_unknown_targets() {
        for sql in [
            "CREATE TABLE a(x NUMBER); DROP TABLE b",
            "ALTER TABLE app.t@remote ADD x NUMBER",
            "ALTER TABLE pdb.app.t ADD x NUMBER",
            "GRANT SELECT ON app.t TO other",
            "BEGIN NULL; END;",
            "CREATE OR REPLACE PACKAGE \"unterminated AS END;",
            "CREATE TABLE IF NOT other.inventory (N NUMBER)",
            "CREATE TABLE IF EXISTS other.inventory (N NUMBER)",
            "CREATE TABLE IF NOT EXISTS",
        ] {
            assert!(
                dependency_target_prefix(sql).is_none(),
                "partial target for {sql}"
            );
        }
    }

    #[test]
    fn impact_reversibility_matrix() {
        assert_eq!(
            compute_reversibility(Some(OperatingLevel::ReadWrite), true, false, false, false),
            FieldStatus::Computed {
                value: json!("rolled_back_by_default")
            }
        );
        assert_eq!(
            compute_reversibility(Some(OperatingLevel::ReadWrite), true, false, true, false),
            FieldStatus::Computed {
                value: json!("needs_checkpoint")
            }
        );
        for (level, commit, non_transactional) in [
            (OperatingLevel::Ddl, false, false),
            (OperatingLevel::ReadWrite, true, false),
            (OperatingLevel::ReadWrite, false, true),
        ] {
            assert_eq!(
                compute_reversibility(Some(level), true, commit, false, non_transactional),
                FieldStatus::Computed {
                    value: json!("irreversible")
                }
            );
        }
        assert_eq!(
            compute_reversibility(Some(OperatingLevel::ReadWrite), false, false, false, true,),
            FieldStatus::Computed {
                value: json!("irreversible")
            }
        );
    }

    #[test]
    fn impact_target_parser_preserves_quoted_identity_and_rejects_complex_dml() {
        let target = parse_single_local_dml_target(
            "/* preview */ UPDATE \"Mixed.Schema\".accounts SET active = 0 WHERE id = 1",
        )
        .expect("simple quoted target");
        assert_eq!(target.parts[0], RawNamePart::quoted("Mixed.Schema"));
        assert_eq!(target.parts[1], RawNamePart::unquoted("accounts"));

        for unsupported in [
            "UPDATE accounts a SET active = 0 WHERE id = 1",
            "UPDATE accounts SET active = (SELECT 0 FROM dual) WHERE id = 1",
            "DELETE FROM accounts@remote WHERE id = 1",
            "UPDATE accounts SET active = 0 WHERE id = 1; DELETE FROM accounts WHERE id = 2",
        ] {
            assert_eq!(
                parse_single_local_dml_target(unsupported),
                Err(UnavailableReason::UnsupportedDmlShape),
                "{unsupported}"
            );
        }
        assert!(is_dml_statement(
            "/* preview */ UPDATE accounts SET active = 0"
        ));
        assert!(is_dml_statement(
            "-- preview\nDELETE FROM accounts WHERE id = 1"
        ));
        assert!(is_dml_statement("INSERT INTO accounts (id) VALUES (1)"));
        assert!(is_dml_statement(
            "MERGE INTO accounts a USING source s ON (a.id=s.id)"
        ));
        assert!(!is_dml_statement("SELECT * FROM accounts"));
    }

    #[test]
    fn impact_cost_statement_id_alphabet_validated() {
        let id = PlanStatementId::generate().expect("OS random source");
        assert_eq!(id.as_str().len(), 29);
        assert!(id.as_str().starts_with("OMCP_"));
        assert!(
            id.as_str()[5..]
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        );
        let savepoint = impact_savepoint_name(&id);
        assert_eq!(savepoint.len(), 26);
        assert!(savepoint.starts_with("I_"));
        assert!(
            savepoint[2..]
                .bytes()
                .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        );
        let other_id = PlanStatementId::generate().expect("independent OS random source");
        assert_ne!(savepoint, impact_savepoint_name(&other_id));
    }

    #[test]
    fn impact_cleanup_uncertainty_quarantines_the_dispatcher_connection() {
        let quarantine = Mutex::new(None);
        let error = quarantined_impact_error(&quarantine, "synthetic cleanup failure".to_owned());
        assert!(matches!(
            error,
            DbError::Quarantined {
                outcome: QuarantineOutcome::UnknownDiscarded,
                ..
            }
        ));
        assert!(matches!(
            quarantine.lock().expect("quarantine").as_ref(),
            Some(super::super::ConnectionQuarantine {
                outcome: super::super::AuditOutcome::UnknownDiscarded,
                ..
            })
        ));
    }

    #[test]
    fn impact_plan_table_count_sql_accepts_only_verified_identifier_grammar() {
        assert!(is_plan_table_identifier("SYS"));
        assert!(is_plan_table_identifier("PLAN_TABLE$"));
        assert!(is_plan_table_identifier("OMCP_PLAN_01"));
        for invalid in [
            "",
            "sys",
            "SYS.PLAN_TABLE$",
            "PLAN\"TABLE",
            "PLAN TABLE",
            "X;DROP",
        ] {
            assert!(!is_plan_table_identifier(invalid), "{invalid}");
        }
    }

    #[test]
    fn impact_effect_probes_require_known_level_and_allow_gate() {
        for response in [
            json!({"gate_decision": "blocked"}),
            json!({"gate_decision": "require_step_up"}),
            json!({"gate_decision": "unknown"}),
            json!({}),
        ] {
            assert!(!preview_admits_effect_probes(
                response.as_object().expect("object"),
                Some(OperatingLevel::ReadWrite),
            ));
        }
        assert!(!preview_admits_effect_probes(
            json!({"gate_decision": "allow"})
                .as_object()
                .expect("object"),
            None,
        ));
        assert!(preview_admits_effect_probes(
            json!({"gate_decision": "allow"})
                .as_object()
                .expect("object"),
            Some(OperatingLevel::ReadWrite),
        ));
    }

    #[test]
    fn impact_blocked_preview_does_not_probe_oracle() {
        let conn = CountingConnection::default();
        let cache = OracleCatalogResolverCache::new();
        let backstop = super::super::ReadOnlyBackstop::new();
        let quarantine = Mutex::new(None);
        let mut response = json!({
            "execute_confirmation": null,
            "gate_decision": "require_step_up",
        });
        let conn_ref = &conn;
        let cache_ref = &cache;
        let backstop_ref = &backstop;
        let quarantine_ref = &quarantine;
        let response_ref = &mut response;
        run_with_cx(|cx| async move {
            enrich_preview_impact(
                response_ref,
                &cx,
                conn_ref,
                backstop_ref,
                quarantine_ref,
                cache_ref,
                "UPDATE ACCOUNTS SET ACTIVE = 0 WHERE ID = 1",
                Some(OperatingLevel::ReadWrite),
                true,
                false,
                false,
                false,
                OperatingLevel::ReadWrite,
                None,
                Some(100),
                false,
            )
            .await
            .expect("blocked preview impact is advisory");
        });
        assert!(
            conn.calls.lock().expect("calls").is_empty(),
            "a step-up preview must not run EXPLAIN or any catalog probe"
        );
        assert_eq!(
            response
                .pointer("/impact/cost/reason")
                .and_then(Value::as_str),
            Some("level_below_required")
        );
        assert_eq!(
            response
                .pointer("/impact/locks/reason")
                .and_then(Value::as_str),
            Some("level_below_required")
        );
    }

    #[test]
    fn impact_read_only_preview_reports_transaction_backstop_without_clearing_it() {
        let conn = CountingConnection::default();
        let cache = OracleCatalogResolverCache::new();
        let mut backstop = super::super::ReadOnlyBackstop::new();
        let quarantine = Mutex::new(None);
        let conn_ref = &conn;
        let backstop_ref = &mut backstop;
        run_with_cx(|cx| async move {
            backstop_ref
                .ensure_armed(
                    &cx,
                    conn_ref,
                    &oraclemcp_guard::SessionLevelState::new(OperatingLevel::ReadOnly, false),
                )
                .await
                .expect("read-only backstop arms");
        });
        conn.calls.lock().expect("calls").clear();
        let mut response = json!({
            "execute_confirmation": null,
            "gate_decision": "require_step_up",
        });
        let conn_ref = &conn;
        let cache_ref = &cache;
        let backstop_ref = &mut backstop;
        let quarantine_ref = &quarantine;
        let response_ref = &mut response;
        run_with_cx(|cx| async move {
            enrich_preview_impact(
                response_ref,
                &cx,
                conn_ref,
                backstop_ref,
                quarantine_ref,
                cache_ref,
                "UPDATE ACCOUNTS SET ACTIVE = 0 WHERE ID = 1",
                Some(OperatingLevel::ReadWrite),
                true,
                false,
                false,
                false,
                OperatingLevel::ReadOnly,
                None,
                Some(100),
                false,
            )
            .await
            .expect("READ_ONLY impact is advisory");
        });
        assert!(conn.calls.lock().expect("calls").is_empty());
        assert!(backstop.is_armed());
        assert_eq!(
            response
                .pointer("/impact/cost/reason")
                .and_then(Value::as_str),
            Some("read_only_txn")
        );
        assert_eq!(
            response
                .pointer("/impact/locks/reason")
                .and_then(Value::as_str),
            Some("level_below_required")
        );
    }

    #[test]
    fn impact_cost_read_only_unavailable_backstop_untouched() {
        let conn = CountingConnection::default();
        let mut backstop = super::super::ReadOnlyBackstop::new();
        let quarantine = Mutex::new(None);
        let conn_ref = &conn;
        let backstop_ref = &mut backstop;
        run_with_cx(|cx| async move {
            backstop_ref
                .ensure_armed(
                    &cx,
                    conn_ref,
                    &oraclemcp_guard::SessionLevelState::new(OperatingLevel::ReadOnly, false),
                )
                .await
                .expect("read-only backstop arms");
        });
        conn.calls.lock().expect("calls").clear();
        let conn_ref = &conn;
        let backstop_ref = &backstop;
        let quarantine_ref = &quarantine;
        let status = run_with_cx(|cx| async move {
            compute_cost_impact(
                &cx,
                conn_ref,
                backstop_ref,
                quarantine_ref,
                "UPDATE accounts SET active = 0 WHERE id = 1",
                &[],
                OperatingLevel::ReadOnly,
                None,
                Some(100),
                false,
            )
            .await
            .expect("advisory cost returns a field status")
        });
        assert_eq!(
            status,
            FieldStatus::Unavailable {
                reason: UnavailableReason::ReadOnlyTxn
            }
        );
        assert!(
            conn.calls.lock().expect("calls").is_empty(),
            "READ_ONLY impact cost must not read or clear the DB backstop"
        );
        assert!(
            backstop.is_armed(),
            "READ_ONLY impact cost preserves the backstop"
        );
    }
    #[test]
    fn impact_cost_armed_read_write_preview_does_not_touch_connection() {
        let conn = CountingConnection::default();
        let mut backstop = super::super::ReadOnlyBackstop::new();
        let quarantine = Mutex::new(None);
        let conn_ref = &conn;
        let backstop_ref = &mut backstop;
        run_with_cx(|cx| async move {
            backstop_ref
                .ensure_armed(
                    &cx,
                    conn_ref,
                    &oraclemcp_guard::SessionLevelState::new(OperatingLevel::ReadOnly, false),
                )
                .await
                .expect("read-only backstop arms");
        });
        conn.calls.lock().expect("calls").clear();
        let conn_ref = &conn;
        let backstop_ref = &backstop;
        let quarantine_ref = &quarantine;
        let status = run_with_cx(|cx| async move {
            compute_cost_impact(
                &cx,
                conn_ref,
                backstop_ref,
                quarantine_ref,
                "UPDATE accounts SET active=0 WHERE id=1",
                &[],
                OperatingLevel::ReadWrite,
                None,
                Some(100),
                false,
            )
            .await
            .expect("advisory cost")
        });
        assert_eq!(
            status,
            FieldStatus::Unavailable {
                reason: UnavailableReason::ReadOnlyTxn
            }
        );
        assert!(
            conn.calls.lock().expect("calls").is_empty(),
            "an elevated cost preview must not touch an armed connection"
        );
        assert!(
            backstop.is_armed(),
            "elevation does not disarm the preview backstop"
        );
    }

    /// Committed PL/SQL fixtures analyzed by the pinned engine, not stubs.
    #[cfg(feature = "plsql-intelligence")]
    mod source_impact {
        use super::*;

        pub(super) fn catalog_rows(
            sql: &str,
            binds: &[OracleBind],
            access: bool,
        ) -> Result<Vec<OracleRow>, DbError> {
            let row = |cells: &[(&str, &str, &str)]| OracleRow {
                columns: cells
                    .iter()
                    .map(|(key, ty, value)| {
                        (
                            (*key).to_owned(),
                            oraclemcp_db::OracleCell::new(*ty, Some((*value).to_owned())),
                        )
                    })
                    .collect(),
            };
            if sql == CatalogQueryId::SessionContext.spec().sql {
                return Ok(vec![row(&[
                    ("SESSION_USER", "VARCHAR2", "REVIEWER"),
                    ("CURRENT_SCHEMA", "VARCHAR2", "REVIEWER"),
                    ("EDITION_NAME", "VARCHAR2", "ORA$BASE"),
                ])]);
            }
            if sql == CatalogQueryId::SessionRoles.spec().sql {
                return Ok(vec![]);
            }
            assert_eq!(binds.first(), Some(&OracleBind::from("APP")));
            let Some(OracleBind::String(table)) = binds.get(1) else {
                panic!("table bind expected")
            };
            if sql == CatalogQueryId::Objects.spec().sql {
                return Ok(vec![row(&[
                    ("OWNER", "VARCHAR2", "APP"),
                    ("OBJECT_NAME", "VARCHAR2", table),
                    ("OBJECT_TYPE", "VARCHAR2", "TABLE"),
                    (
                        "OBJECT_ID",
                        "NUMBER",
                        if table == "T" { "55" } else { "56" },
                    ),
                    ("STATUS", "VARCHAR2", "VALID"),
                ])]);
            }
            if sql == CatalogQueryId::EffectRelationColumns.spec().sql {
                if !access {
                    return Err(DbError::Query("column catalog unavailable".into()));
                }
                return Ok(vec![row(&[
                    ("OWNER", "VARCHAR2", "APP"),
                    ("TABLE_NAME", "VARCHAR2", table),
                    (
                        "COLUMN_NAME",
                        "VARCHAR2",
                        if table == "T" { "ID" } else { "OTHER_ID" },
                    ),
                    ("COLUMN_ID", "NUMBER", "1"),
                ])]);
            }
            panic!("unexpected source impact catalog query {sql}")
        }

        fn catalog_effects(before: &str, after: &str, access: bool) -> Value {
            run_with_cx(|cx| async move {
                let conn = CountingConnection {
                    source_column_access: Some(access),
                    ..Default::default()
                };
                let change = SourceChange {
                    before: StoredSource::Text(before),
                    after: Some(after),
                };
                let catalog = SourceImpactCatalog {
                    cx: &cx,
                    conn: &conn,
                    owner: "APP",
                    name: "F",
                    object_type: "FUNCTION",
                };
                match compute_effects_impact(&change, Some(catalog)).await {
                    FieldStatus::Computed { value } => value,
                    other => panic!("missing effects {other:?}"),
                }
            })
        }

        #[test]
        fn live_source_columns_preserve_the_effects_golden_and_unbound_observations() {
            let golden: Value = serde_json::from_slice(
                &std::fs::read(
                    std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                        .join("../../tests/golden/w4/impact/effects.json"),
                )
                .unwrap(),
            )
            .unwrap();
            assert_eq!(catalog_effects(READ_ONLY_FN, DML_FN, true), golden["value"]);
            let different_table = DML_FN.replace("APP.T", "APP.U");
            let report = catalog_effects(READ_ONLY_FN, &different_table, true);
            assert_eq!(report["observations"]["before"], json!([]));
            assert_eq!(report["observations"]["after"], unbound_id());
            let unavailable = catalog_effects(READ_ONLY_FN, DML_FN, false);
            for side in ["before", "after"] {
                assert_eq!(unavailable["observations"][side], unbound_id());
            }
        }

        #[test]
        fn live_unqualified_source_columns_require_a_definer_for_each_side() {
            let definer = READ_ONLY_FN.replace("FROM APP.T", "FROM T");
            let invoker = definer.replace("NUMBER IS n", "NUMBER AUTHID CURRENT_USER IS n");
            let report = catalog_effects(&invoker, &definer, true);
            assert_eq!(report["observations"]["before"], unbound_id());
            assert_eq!(report["observations"]["after"], json!([]));
            let other = definer.replace("FUNCTION APP.F", "FUNCTION OTHER.F");
            let report = catalog_effects(&definer, &other, true);
            assert_eq!(report["observations"]["before"], json!([]));
            assert_eq!(
                report["observations"]["after"],
                json!([{
                    "kind": "unbound_sql_name", "routine": "OTHER.F", "identifier": "ID"
                }])
            );
        }

        const READ_ONLY_FN: &str = "CREATE OR REPLACE FUNCTION APP.F RETURN NUMBER IS n NUMBER; BEGIN SELECT ID INTO n FROM APP.T WHERE ID = 1; RETURN n; END;";
        const DML_FN: &str = "CREATE OR REPLACE FUNCTION APP.F RETURN NUMBER IS n NUMBER; BEGIN SELECT ID INTO n FROM APP.T WHERE ID = 1; INSERT INTO APP.T (ID) VALUES (2); RETURN n; END;";
        const AUTONOMOUS_FN: &str = "CREATE OR REPLACE FUNCTION APP.F RETURN NUMBER IS PRAGMA AUTONOMOUS_TRANSACTION; n NUMBER; BEGIN SELECT ID INTO n FROM APP.T WHERE ID = 1; INSERT INTO APP.T (ID) VALUES (2); COMMIT; RETURN n; END;";
        const DYNAMIC_FN: &str = "CREATE OR REPLACE FUNCTION APP.F(s VARCHAR2) RETURN NUMBER IS BEGIN EXECUTE IMMEDIATE s; RETURN 1; END;";
        const INJECTION_PROC: &str = "CREATE OR REPLACE PROCEDURE APP.P(s VARCHAR2) IS BEGIN EXECUTE IMMEDIATE 'DELETE FROM APP.T WHERE ID = ' || s; END;";
        const CLEAN_PROC: &str = "CREATE OR REPLACE PROCEDURE APP.P(s VARCHAR2) IS BEGIN DELETE FROM APP.T WHERE ID = s; END;";

        fn effects(before: StoredSource<'_>, after: Option<&str>) -> Value {
            match run_with_cx(|_| async {
                compute_effects_impact(&SourceChange { before, after }, None).await
            }) {
                FieldStatus::Computed { value } => value,
                other => panic!("effects not computed: {other:?}"),
            }
        }

        fn names(value: &Value) -> Vec<String> {
            value
                .as_array()
                .unwrap_or_else(|| panic!("effect list expected: {value}"))
                .iter()
                .map(|effect| {
                    effect
                        .as_str()
                        .map_or_else(|| effect.to_string(), str::to_owned)
                })
                .collect()
        }

        #[test]
        fn incomplete_package_context_preserves_uncertainty_and_the_engine_input_bound() {
            let body =
                "CREATE OR REPLACE PACKAGE BODY APP.PKG AS PROCEDURE P IS BEGIN NULL; END; END;";
            let change = SourceChange {
                before: StoredSource::Text(body),
                after: Some(body),
            };
            for (spec, reason) in [
                (StoredUnit::Absent, "stored package specification not found"),
                (
                    StoredUnit::Unavailable,
                    "stored package specification unavailable",
                ),
            ] {
                let report = run_with_cx(|_| compute_effects_with_spec(&change, None, Some(&spec)));
                let FieldStatus::Computed { value } = report else {
                    panic!("{report:?}")
                };
                for side in ["before", "after"] {
                    assert!(names(&value[side]).contains(&"Unknown".to_owned()));
                    assert!(names(&value["unknown_reasons"][side]).contains(&reason.to_owned()));
                }
            }
            let spec = StoredUnit::Ddl {
                text: " ".repeat(MAX_IMPACT_SQL_BYTES - body.len()),
                raw_sha256: [0; 32],
            };
            assert_eq!(
                run_with_cx(|_| compute_effects_with_spec(&change, None, Some(&spec))),
                FieldStatus::Unavailable {
                    reason: UnavailableReason::Truncated
                },
            );
        }

        #[test]
        fn impact_effects_before_after_dml_added() {
            let value = effects(StoredSource::Text(READ_ONLY_FN), Some(DML_FN));
            assert_eq!(names(&value["before"]), ["ReadDb", "Unknown"], "{value}");
            assert_eq!(
                names(&value["after"]),
                ["ReadDb", "Dml", "Unknown"],
                "{value}"
            );
            for side in ["before", "after"] {
                assert_eq!(value["observations"][side], unbound_id());
            }
            assert_eq!(names(&value["added"]), ["Dml"], "{value}");
            assert!(names(&value["removed"]).is_empty(), "{value}");
            assert_eq!(value["before_status"], "computed");
        }

        fn unbound_id() -> Value {
            json!([{"kind": "unbound_sql_name", "routine": "APP.F", "identifier": "ID"}])
        }

        #[test]
        fn conditional_ddl_routine_effects_match_the_unconditional_definition() {
            let plain = READ_ONLY_FN.replace("CREATE OR REPLACE", "CREATE");
            let conditional = plain.replace("FUNCTION APP.F", "FUNCTION IF NOT EXISTS APP.F");
            let known = effects(StoredSource::Absent, Some(&plain));
            assert!(names(&known["after"]).contains(&"ReadDb".to_owned()));
            assert_eq!(effects(StoredSource::Absent, Some(&conditional)), known);
            assert_eq!(
                compute_sast_impact(Some(&conditional)),
                compute_sast_impact(Some(&plain))
            );
        }

        #[test]
        fn conditional_ddl_sast_locations_point_into_the_submitted_definition() {
            let plain = INJECTION_PROC.replace("CREATE OR REPLACE", "CREATE");
            let conditional =
                plain.replace("PROCEDURE APP.P", "PROCEDURE IF /* λ */\nNOT EXISTS APP.P");
            let (
                FieldStatus::Estimated { value: original },
                FieldStatus::Estimated { value: changed },
            ) = (
                compute_sast_impact(Some(&plain)),
                compute_sast_impact(Some(&conditional)),
            )
            else {
                panic!("both offline scans must report partial coverage");
            };
            let before = original["findings"].as_array().unwrap();
            let after = changed["findings"].as_array().unwrap();
            assert!(!before.is_empty());
            assert_eq!(before.len(), after.len());
            let target = plain.find("APP.P").unwrap();
            let inserted = conditional.len() - plain.len();
            for (known, found) in before.iter().zip(after) {
                assert_eq!(known["rule"], found["rule"]);
                let offset = |f: &Value, end: usize| {
                    f["location"]["byte_span"][end].as_u64().unwrap() as usize
                };
                let start = offset(found, 0);
                for end in [0, 1] {
                    let old = offset(known, end);
                    let expected = if old >= target { old + inserted } else { old };
                    assert_eq!(offset(found, end), expected);
                }
                assert_eq!(
                    found["location"]["line"],
                    1 + conditional[..start].bytes().filter(|b| *b == b'\n').count()
                );
            }
        }

        #[test]
        fn candidate_bound_local_has_no_sql_name_uncertainty() {
            let source = "CREATE FUNCTION APP.F(p NUMBER) RETURN NUMBER IS n NUMBER; BEGIN SELECT p INTO n FROM APP.T; RETURN n; END;";
            let report = effects(StoredSource::Text(READ_ONLY_FN), Some(source));
            assert_eq!(report["observations"]["before"], unbound_id());
            assert_eq!(report["observations"]["after"], json!([]));
            assert_eq!(names(&report["after"]), ["ReadDb"]);
            assert_eq!(names(&report["removed"]), ["Unknown"]);
        }

        #[test]
        fn impact_effects_autonomous_added_flagged() {
            let value = effects(StoredSource::Text(DML_FN), Some(AUTONOMOUS_FN));
            let added = names(&value["added"]);
            assert!(added.iter().any(|effect| effect == "Autonomous"), "{value}");
            assert!(added.iter().any(|effect| effect == "TxnControl"), "{value}");
        }

        #[test]
        fn impact_effects_unknown_construct_reports_unknown() {
            let value = effects(StoredSource::Text(READ_ONLY_FN), Some(DYNAMIC_FN));
            assert!(
                names(&value["after"]).iter().any(|e| e == "Unknown"),
                "{value}"
            );
            assert_eq!(names(&value["added"]), ["DynamicSql"]);
            assert_eq!(value["observations"]["before"], unbound_id());
            assert_eq!(value["observations"]["after"], json!([]));
            assert!(
                !value["unknown_reasons"]["after"]
                    .as_array()
                    .unwrap()
                    .is_empty(),
                "{value}"
            );
            // A source in which the engine finds no routine is Unknown, not empty.
            let spec = effects(
                StoredSource::Absent,
                Some("CREATE OR REPLACE PACKAGE APP.PKG AS PROCEDURE P; END;"),
            );
            assert_eq!(names(&spec["after"]), ["Unknown"], "{spec}");
        }

        #[test]
        fn impact_effects_unreadable_stored_source_never_claims_everything_added() {
            let value = effects(StoredSource::Unavailable, Some(DML_FN));
            assert_eq!(value["before_status"], "unavailable");
            assert!(
                value["added"].is_null() && value["removed"].is_null(),
                "{value}"
            );
            let new = effects(StoredSource::Absent, Some(DML_FN));
            assert!(value["observations"]["before"].is_null());
            assert_eq!(value["observations"]["after"], unbound_id());
            assert_eq!(new["observations"]["before"], json!([]));
            assert_eq!(new["observations"]["after"], unbound_id());
            assert_eq!(names(&new["added"]), ["ReadDb", "Dml", "Unknown"], "{new}");
        }

        #[test]
        fn impact_effects_engine_version_and_ruleset_present() {
            let value = effects(StoredSource::Absent, Some(READ_ONLY_FN));
            assert_eq!(value["engine_version"], crate::plsql_tools::ENGINE_VERSION);
            assert!(!crate::plsql_tools::ENGINE_VERSION.is_empty());
            let digest = value["ruleset_digest"].as_str().unwrap();
            assert_eq!(digest.len(), 64, "{value}");
            assert_eq!(
                digest,
                hex_digest(&crate::plsql_tools::sast_ruleset_digest()),
                "the digest is a pure function of the enabled rules"
            );
        }

        #[test]
        fn impact_sast_findings_on_changed_source_only() {
            // A recompile changes no source: nothing to scan.
            assert!(matches!(
                compute_sast_impact(None),
                FieldStatus::NotApplicable {
                    reason: NotApplicableReason::NoSource
                }
            ));
            // Without a catalog most rules have no facts to run on. The scan
            // says so instead of presenting their silence as a pass.
            let status = compute_sast_impact(Some(INJECTION_PROC));
            let FieldStatus::Estimated { value } = status else {
                panic!("a partial scan must be estimated: {status:?}");
            };
            assert_eq!(value["complete"], false);
            assert!(!value["skipped_rules"].as_array().unwrap().is_empty());
            let findings = value["findings"].as_array().unwrap();
            assert!(
                findings
                    .iter()
                    .any(|f| f["rule"] == "SEC001" && f["severity"] == "critical"),
                "{value}"
            );
            // The stored side's finding is not reported for a clean candidate.
            let mut response = json!({"preview": true, "confirmation": {}});
            run_with_cx(|_| async {
                attach_source_impact(
                    &mut response,
                    "PROCEDURE",
                    &SourceChange {
                        before: StoredSource::Text(INJECTION_PROC),
                        after: Some(CLEAN_PROC),
                    },
                    None,
                )
                .await
            });
            let sast = &response["impact"]["sast"];
            assert_eq!(sast["status"], "estimated", "{sast}");
            assert_eq!(sast["value"]["complete"], false, "{sast}");
            assert!(
                sast["value"]["findings"].as_array().unwrap().is_empty(),
                "{sast}"
            );
        }

        #[test]
        fn impact_sast_deterministic_order() {
            let source = "CREATE OR REPLACE PACKAGE BODY APP.PKG AS PROCEDURE B(s VARCHAR2) IS BEGIN EXECUTE IMMEDIATE 'DELETE FROM APP.T WHERE ID = ' || s; END; PROCEDURE A(s VARCHAR2) IS BEGIN EXECUTE IMMEDIATE 'DELETE FROM APP.T WHERE ID = ' || s; END; END;";
            let first = compute_sast_impact(Some(source));
            assert_eq!(first, compute_sast_impact(Some(source)));
            let value = match &first {
                FieldStatus::Computed { value } | FieldStatus::Estimated { value } => value,
                other => panic!("scan not computed: {other:?}"),
            };
            let lines: Vec<_> = value["findings"]
                .as_array()
                .unwrap()
                .iter()
                .map(|f| {
                    (
                        f["location"]["line"].as_u64().unwrap(),
                        f["location"]["byte_span"][0].as_u64().unwrap(),
                    )
                })
                .collect();
            let mut sorted = lines.clone();
            sorted.sort_unstable();
            assert_eq!(lines, sorted, "{value}");
        }

        #[test]
        fn impact_malformed_candidate_keeps_unknown_effects_and_typed_sast() {
            let broken = "CREATE OR REPLACE PROCEDURE APP.P IS BEGIN 1; END;";
            let value = effects(StoredSource::Text(CLEAN_PROC), Some(broken));
            assert!(
                names(&value["after"]).iter().any(|e| e == "Unknown"),
                "{value}"
            );
            assert_eq!(
                compute_sast_impact(Some(broken)),
                FieldStatus::Unavailable {
                    reason: UnavailableReason::EngineFailed
                }
            );
            let oversized = format!(
                "CREATE OR REPLACE PROCEDURE APP.P IS BEGIN {} END;",
                "NULL; ".repeat(2100)
            );
            assert_eq!(
                compute_sast_impact(Some(&oversized)),
                FieldStatus::Unavailable {
                    reason: UnavailableReason::Truncated
                }
            );
        }

        #[test]
        fn impact_non_plsql_unit_has_no_source_fields() {
            let mut response = json!({"preview": true, "confirmation": {}});
            run_with_cx(|_| async {
                attach_source_impact(
                    &mut response,
                    "VIEW",
                    &SourceChange {
                        before: StoredSource::Absent,
                        after: Some("CREATE OR REPLACE VIEW APP.V AS SELECT 1 X FROM DUAL"),
                    },
                    None,
                )
                .await
            });
            for field in ["effects", "sast"] {
                assert_eq!(response["impact"][field]["status"], "not_applicable");
                assert_eq!(response["impact"][field]["reason"], "no_source");
            }
        }
    }

    #[cfg(feature = "live-xe")]
    mod live_tests {
        use super::*;
        use asupersync::runtime::RuntimeBuilder;
        use oraclemcp_db::{OracleConnectOptions, RustOracleConnection};
        use std::time::Duration;

        fn run_with_cx<F, Fut, T>(body: F) -> T
        where
            F: FnOnce(Cx) -> Fut,
            Fut: std::future::Future<Output = T>,
        {
            let reactor = asupersync::runtime::reactor::create_reactor().expect("native reactor");
            let runtime = RuntimeBuilder::current_thread()
                .with_reactor(reactor)
                .build()
                .expect("live-impact runtime");
            runtime.block_on(async move {
                body(Cx::current().expect("live-impact runtime installs Cx")).await
            })
        }

        fn options(lane: &str) -> OracleConnectOptions {
            let key = lane.to_ascii_uppercase();
            let lane_name = lane.to_ascii_lowercase();
            let env = |suffix: &str| std::env::var(format!("ORACLE_MATRIX_{key}_{suffix}"));
            OracleConnectOptions {
                connect_string: env("DSN").unwrap_or_else(|_| match lane_name.as_str() {
                    "xe18" => "localhost:1518/XEPDB1".to_owned(),
                    "xe21" => "localhost:1520/XEPDB1".to_owned(),
                    _ => "localhost:1522/FREEPDB1".to_owned(),
                }),
                username: Some(env("USER").expect("lane-specific least-privilege user configured")),
                password: Some(env("PASSWORD").expect("lane-specific password configured")),
                call_timeout: Some(Duration::from_secs(30)),
                ..Default::default()
            }
        }

        fn test_name(lane: &str) -> String {
            format!("impact_cost_live_{lane}")
        }

        #[cfg(feature = "plsql-intelligence")]
        fn rows_catalog_grants(schema: &str, connect: &OracleConnectOptions) -> Result<(), String> {
            let status = std::process::Command::new("python3")
                .args([
                    "-c",
                    r#"
import os, re, oracledb
schema = os.environ['OMCP_ROWS_SCHEMA']
assert re.fullmatch(r'OMCPR_[A-Z0-9]{8}_[1-4]', schema)
dsn = os.environ['OMCP_ROWS_DSN']
assert dsn == 'localhost:1523/FREEPDB1'
with oracledb.connect(user='sys', password=os.environ['OMCP_ROWS_PASSWORD'],
                      dsn=dsn, mode=oracledb.AUTH_MODE_SYSDBA,
                      tcp_connect_timeout=10, retry_count=0) as conn:
    conn.call_timeout = 10000
    cursor = conn.cursor()
    for view in ['V_$OPTION', 'DBA_CONSTRAINTS', 'DBA_CONS_COLUMNS',
                 'ALL_AUDIT_POLICIES', 'ALL_XS_APPLIED_POLICIES', 'REDACTION_POLICIES']:
        cursor.execute(f'GRANT SELECT ON SYS.{view} TO {schema}')
    cursor.execute(f'GRANT EXECUTE ON SYS.DBMS_FLASHBACK TO {schema}')
"#,
                ])
                .env("OMCP_ROWS_SCHEMA", schema)
                .env("OMCP_ROWS_DSN", &connect.connect_string)
                .env(
                    "OMCP_ROWS_PASSWORD",
                    connect.password.as_deref().ok_or("admin password absent")?,
                )
                .status()
                .map_err(|error| error.to_string())?;
            if !status.success() {
                return Err("SYS-owned fixture catalog grants failed".into());
            }
            Ok(())
        }

        #[cfg(feature = "plsql-intelligence")]
        async fn rows_flashback_ready(
            cx: &Cx,
            admin: &dyn OracleConnection,
            dispatcher: &super::super::super::OracleDispatcher,
            schema: &str,
            expected_rows: i64,
        ) -> Result<(), String> {
            use oraclemcp_error::ErrorClass;
            let started = std::time::Instant::now();
            let mut attempts = 0;
            // Fixture readiness only: freshly created tables can refuse AS-OF
            // reads. Production estimates keep the original typed refusal.
            asupersync::time::timeout(cx.now(), Duration::from_secs(60), async {
                loop {
                    attempts += 1;
                    let scn = rows_current_scn(cx, admin, true)
                        .await
                        .map_err(|reason| format!("readiness SCN probe: {reason:?}"))?;
                    let result = Box::pin(dispatcher.dispatch_with_cx_inner(
                        cx,
                        super::super::super::DispatchContext::default(),
                        "oracle_query",
                        json!({
                            "sql":format!("SELECT COUNT(*) AS N FROM {schema}.ROWS_T WHERE ID BETWEEN :1 AND :2"),
                            "binds":[1,10], "max_rows":1, "timeout_seconds":5,
                            "as_of":{"scn":scn}
                        }),
                        &std::cell::Cell::new(false),
                    ))
                    .await;
                    match result {
                        Ok(value) => {
                            let count = value["rows"][0]["N"].as_i64().or_else(|| {
                                value["rows"][0]["N"].as_str()?.parse().ok()
                            });
                            if count != Some(expected_rows)
                                || value["observed_scn"].as_u64() != Some(scn)
                                || value["truncated"] != false
                            {
                                return Err(format!("flashback readiness mismatch: {value}"));
                            }
                            live_test_log(format_args!("{}", json!({
                                "flashback_ready":true,"attempts":attempts,
                                "elapsed_ms":started.elapsed().as_millis(),"scn":scn
                            })));
                            return Ok(());
                        }
                        Err(error) if error.error_class == ErrorClass::FlashbackDefinitionChanged => {
                            asupersync::time::sleep(cx.now(), Duration::from_millis(100)).await;
                        }
                        Err(error) => return Err(format!(
                            "flashback readiness refused: {:?}: {}", error.error_class, error.message
                        )),
                    }
                }
            })
            .await
            .map_err(|_| format!("flashback readiness timed out after 60s and {attempts} attempts"))?
        }

        #[cfg(feature = "plsql-intelligence")]
        async fn rows_live_fixture(cx: Cx, case: u8) -> Result<(), String> {
            use super::super::super::{DispatchContext, OracleDispatcher};
            use oraclemcp_audit::{
                AuditError, AuditRecord, AuditSink, Auditor, MemoryAuditSink, SigningKey,
            };
            use std::sync::Arc;
            struct SharedRowsSink(Arc<MemoryAuditSink>);
            impl AuditSink for SharedRowsSink {
                fn append(&self, record: &AuditRecord) -> Result<(), AuditError> {
                    self.0.append(record)
                }
                fn append_with_verdict_certificate(
                    &self,
                    record: &AuditRecord,
                    certificate: &oraclemcp_audit::BoundAuditVerdictCertificate,
                ) -> Result<(), AuditError> {
                    self.0.append_with_verdict_certificate(record, certificate)
                }
                fn flush(&self) -> Result<(), AuditError> {
                    self.0.flush()
                }
            }
            async fn sql(cx: &Cx, conn: &dyn OracleConnection, text: &str) -> Result<(), String> {
                conn.execute(cx, text, &[])
                    .await
                    .map(|_| ())
                    .map_err(|error| error.to_string())
            }
            async fn number(
                cx: &Cx,
                conn: &dyn OracleConnection,
                text: &str,
                binds: &[OracleBind],
            ) -> Result<i64, String> {
                let rows = conn
                    .query_rows(cx, text, binds)
                    .await
                    .map_err(|error| error.to_string())?;
                rows.first()
                    .and_then(|row| row.parse_i64("N"))
                    .ok_or_else(|| "fixture count missing".into())
            }
            async fn call(
                cx: &Cx,
                dispatcher: &OracleDispatcher,
                tool: &str,
                args: Value,
            ) -> Result<Value, String> {
                Box::pin(dispatcher.dispatch_with_cx_inner(
                    cx,
                    DispatchContext::default(),
                    tool,
                    args,
                    &std::cell::Cell::new(false),
                ))
                .await
                .map_err(|error| format!("{tool}: {}", error.message))
            }
            let connect = options("FREE23");
            if connect.connect_string != "localhost:1523/FREEPDB1" {
                return Err("rows fixture requires local FREE23".into());
            }
            let admin = RustOracleConnection::connect(&cx, connect.clone())
                .await
                .map_err(|error| error.to_string())?;
            let id = PlanStatementId::generate().map_err(|error| error.to_string())?;
            let suffix = id.as_str()[5..13].to_ascii_uppercase();
            let schema = format!("OMCPR_{suffix}_{case}");
            let password = format!("Rows{suffix}Aa9");
            sql(&cx, &admin, &format!("CREATE USER {schema} IDENTIFIED BY \"{password}\" DEFAULT TABLESPACE USERS QUOTA 8M ON USERS")).await?;
            let outcome = async {
                sql(&cx,&admin,&format!("GRANT CREATE SESSION, CREATE TABLE, CREATE TRIGGER, CREATE PROCEDURE TO {schema}")).await?;
                rows_catalog_grants(&schema,&connect)?;
                sql(&cx,&admin,&format!("CREATE TABLE {schema}.ROWS_T (ID NUMBER PRIMARY KEY, V NUMBER)")).await?;
                sql(&cx,&admin,&format!("CREATE TABLE {schema}.CANARY (N NUMBER)")).await?;
                let seed_rows = if case==1 {9} else {10};
                sql(&cx,&admin,&format!("INSERT INTO {schema}.ROWS_T SELECT LEVEL,0 FROM SYS.DUAL CONNECT BY LEVEL<={seed_rows}")).await?;
                // Rows outside the predicate make a dropped-WHERE fault
                // observable against Oracle, not just in a rendered SQL test.
                sql(&cx,&admin,&format!("INSERT INTO {schema}.ROWS_T VALUES (1001,0)")).await?;
                sql(&cx,&admin,&format!("INSERT INTO {schema}.ROWS_T VALUES (1002,0)")).await?;
                admin.commit(&cx).await.map_err(|error|error.to_string())?;
                if case == 2 {
                    sql(&cx,&admin,&format!("CREATE OR REPLACE TRIGGER {schema}.TR_AUTO BEFORE UPDATE ON {schema}.ROWS_T FOR EACH ROW DECLARE PRAGMA AUTONOMOUS_TRANSACTION; BEGIN INSERT INTO {schema}.CANARY VALUES (1); COMMIT; END;")).await?;
                }
                if case == 4 {
                    sql(&cx,&admin,&format!("CREATE OR REPLACE PROCEDURE {schema}.FGA_HANDLER(S VARCHAR2,O VARCHAR2,P VARCHAR2) AUTHID DEFINER IS PRAGMA AUTONOMOUS_TRANSACTION; BEGIN INSERT INTO {schema}.CANARY VALUES (1); COMMIT; END;")).await?;
                    sql(&cx,&admin,&format!("BEGIN SYS.DBMS_FGA.ADD_POLICY(object_schema=>'{schema}',object_name=>'ROWS_T',policy_name=>'ROWS_FGA',handler_schema=>'{schema}',handler_module=>'FGA_HANDLER',statement_types=>'SELECT',enable=>TRUE); END;")).await?;
                }
                let reader_options = OracleConnectOptions {username:Some(schema.clone()),password:Some(password),..connect.clone()};
                let conn = RustOracleConnection::connect(&cx,reader_options.clone()).await.map_err(|error|error.to_string())?;
                let level = if case==1 || case==4 { OperatingLevel::ReadOnly } else { OperatingLevel::ReadWrite };
                let mut session = oraclemcp_guard::SessionLevelState::new(level,false);
                session.set_current_level(level).map_err(|error|error.to_string())?;
                let sink = Arc::new(MemoryAuditSink::new());
                let auditor = Arc::new(Auditor::new(Box::new(SharedRowsSink(Arc::clone(&sink))),
                    SigningKey::new("rows-test",b"rows-test-key-with-sufficient-length".to_vec()).map_err(|error|error.to_string())?));
                let dispatcher = OracleDispatcher::new_with_profile_level(Box::new(conn),Some("live-rows".into()),session)
                    .with_fga_evidence_policy(oraclemcp_db::FgaEvidencePolicy::AdmitUnavailable).with_auditor(auditor);
                let marker = format!("rows_candidate_{suffix}_case{case}");
                let candidate = format!("/* {marker} */ UPDATE {schema}.ROWS_T SET V=:1 WHERE ID BETWEEN :2 AND :3");
                let args = json!({"sql":candidate,"binds":[901,1,10]});
                let result = async {
                    if case == 1 || case == 3 {
                        // Probe before arming case 1's older read-only snapshot;
                        // probing later would reset that transaction and weaken it.
                        rows_flashback_ready(&cx,&admin,&dispatcher,&schema,seed_rows).await?;
                    }
                    if case == 1 {
                        // Reuse an older read-only transaction, then prove that
                        // the estimate reads its own newly recorded SCN.
                        call(&cx,&dispatcher,"oracle_query",json!({"sql":format!("SELECT ID FROM {schema}.ROWS_T WHERE ID=1")})).await?;
                        sql(&cx,&admin,&format!("INSERT INTO {schema}.ROWS_T VALUES (10,0)")).await?;
                        admin.commit(&cx).await.map_err(|error|error.to_string())?;
                    }

                    if case == 2 {
                        let preview = call(&cx,&dispatcher,"oracle_preview_dml",args).await?;
                        let canary = number(&cx,&admin,&format!("SELECT COUNT(*) AS N FROM {schema}.CANARY"),&[]).await?;
                        if canary!=0 { return Err(format!("autonomous sandbox persisted {canary} canary rows")); }
                        if preview["sandbox"] != json!({"status":"not_applicable","reason":"untrusted_triggers"}) {
                            return Err(format!("autonomous trigger sandbox was not refused: {preview}"));
                        }
                    } else {
                        let preview = call(&cx,&dispatcher,"oracle_preview_sql",args.clone()).await?;
                        let rows = &preview["impact"]["rows"];
                        if case == 4 {
                            if rows["status"] != "unavailable" || rows.get("value").is_some() {
                                return Err(format!("unproven SELECT FGA count must be unavailable: {preview}"));
                            }
                        } else {
                            if rows["status"]!="estimated" || rows["value"]["kind"]!="snapshot_estimate" || rows["value"]["value"]!=10 {
                                return Err(format!("snapshot estimate mismatch: {preview}"));
                            }
                            let value = &rows["value"];
                            let before = value["scn"]["scn_before"].as_u64().ok_or("SCN before absent")?;
                            let after = value["scn"]["scn_after"].as_u64().ok_or("SCN after absent")?;
                            let expected_generation = dispatcher.state.lock(&cx).await.map_err(|_|"generation state lock")?.profile_generation.as_ref().map_or(0,|lease|lease.generation());
                            if before>after || value["profile_generation"].as_u64()!=Some(expected_generation) { return Err(format!("snapshot provenance mismatch: {value}, expected generation {expected_generation}")); }
                            if !sink.records().iter().any(|record|record.tool=="impact_probe" && record.outcome==oraclemcp_audit::AuditOutcome::Succeeded) {
                                return Err("count has no distinct successful impact_probe audit record".into());
                            }
                        }
                        if case == 3 {
                            let execution = call(&cx,&dispatcher,"oracle_execute",args).await?;
                            if execution["observed_rows"]!=10 || execution["observed_rows"]!=rows["value"]["value"] || execution["rolled_back"]!=true || execution["committed"]!=false {
                                return Err(format!("isolated observed count/rollback mismatch: {execution}"));
                            }
                            if number(&cx,&admin,&format!("SELECT COUNT(*) AS N FROM {schema}.ROWS_T WHERE V<>0"),&[]).await?!=0 { return Err("default rollback did not restore isolated fixture".into()); }
                        }
                    }
                    if case != 3 {
                        if sink.records().iter().any(|record| matches!(record.tool.as_str(),"oracle_execute"|"oracle_preview_dml")) {
                            return Err("a refused/nonexecuting preview has candidate execution audit records".into());
                        }
                        if number(&cx,&admin,"SELECT COUNT(*) AS N FROM SYS.V_$SQL WHERE INSTR(sql_text,:1)>0",&[marker.clone().into()]).await?!=0 {
                            return Err("candidate marker reached V$SQL".into());
                        }
                    }
                    if number(&cx,&admin,&format!("SELECT COUNT(*) AS N FROM {schema}.CANARY"),&[]).await?!=0 {
                        return Err("preview executed an autonomous canary".into());
                    }
                    if case == 2 {
                        sql(&cx,&admin,&format!("UPDATE {schema}.ROWS_T SET V=1 WHERE ID=1")).await?;
                        admin.rollback(&cx).await.map_err(|error|error.to_string())?;
                        if number(&cx,&admin,&format!("SELECT COUNT(*) AS N FROM {schema}.CANARY"),&[]).await?!=1 { return Err("autonomous trigger positive control did not commit".into()); }
                    }
                    if case == 4 {
                        let control = RustOracleConnection::connect(&cx,reader_options).await.map_err(|error|error.to_string())?;
                        let count = number(&cx,&control,&format!("SELECT COUNT(*) AS N FROM {schema}.ROWS_T"),&[]).await;
                        control.close(&cx).await.map_err(|error|error.to_string())?;
                        if count?!=12 || number(&cx,&admin,&format!("SELECT COUNT(*) AS N FROM {schema}.CANARY"),&[]).await?!=1 { return Err("FGA positive control did not fire".into()); }
                    }
                    live_test_log(format_args!("{}", json!({"case":case,"lane":"FREE23","rows_fixture":"isolated","candidate_executions":if case==3 {1}else{0},"verified":true})));
                    Ok(())
                }.await;
                let closed = dispatcher.state.lock(&cx).await.map_err(|_|"fixture state lock")?.conn.close(&cx).await.map_err(|error|error.to_string());
                result?;
                closed
            }.await;
            let cleanup = sql(&cx, &admin, &format!("DROP USER {schema} CASCADE")).await;
            let closed = admin.close(&cx).await.map_err(|error| error.to_string());
            outcome?;
            cleanup?;
            closed
        }

        #[cfg(feature = "plsql-intelligence")]
        fn run_rows_native_case(case: u8) {
            use asupersync::Outcome;
            use oraclemcp_core::lane::{
                DEFAULT_LANE_MAILBOX_CAPACITY, LaneContext, LaneDispatchFactory, LaneRuntime,
                block_on_lane_bridge,
            };
            use oraclemcp_core::server::{DispatchFuture, ToolDispatch};
            use std::sync::Arc;
            struct NativeRowsFixture(u8);
            impl ToolDispatch for NativeRowsFixture {
                fn dispatch<'a>(
                    &'a self,
                    cx: &'a Cx,
                    _context: super::super::super::DispatchContext<'a>,
                    _name: &'a str,
                    _args: Value,
                ) -> DispatchFuture<'a> {
                    Box::pin(async move {
                        match rows_live_fixture(cx.clone(), self.0).await {
                            Ok(()) => Outcome::Ok(json!({"verified":true})),
                            Err(message) => Outcome::Err(oraclemcp_error::ErrorEnvelope::new(
                                oraclemcp_error::ErrorClass::Internal,
                                message,
                            )),
                        }
                    })
                }
            }
            let name = format!("rows-native-{case}");
            let factory: Arc<LaneDispatchFactory> = Arc::new(move |_, _| {
                Box::pin(
                    async move { Ok(Arc::new(NativeRowsFixture(case)) as Arc<dyn ToolDispatch>) },
                )
            });
            // The fixture's 60-second readiness deadline has its own room in
            // the ordinary configurable lane; individual tools retain 30s.
            let lane = LaneRuntime::spawn_with_dispatch_factory(
                name.clone(),
                LaneContext::new(name, "process", "process", 1),
                factory,
                Duration::from_secs(120),
                DEFAULT_LANE_MAILBOX_CAPACITY,
                None,
            );
            let outcome = block_on_lane_bridge(async {
                let cx = Cx::current().expect("lane bridge installs Cx");
                lane.dispatch(
                    &cx,
                    super::super::super::DispatchContext::default(),
                    "rows_fixture",
                    json!({}),
                )
                .await
            });
            lane.close();
            match outcome {
                Outcome::Ok(value) => assert_eq!(value["verified"], true),
                Outcome::Err(error) => panic!("native rows fixture: {}", error.message),
                other => panic!("native rows fixture did not complete: {other:?}"),
            }
        }

        #[cfg(feature = "plsql-intelligence")]
        #[test]
        #[ignore = "requires administrative access to local FREE23"]
        fn impact_rows_live_read_only_update_estimate_zero_candidate_executions() {
            run_rows_native_case(1);
        }
        #[cfg(feature = "plsql-intelligence")]
        #[test]
        #[ignore = "requires administrative access to local FREE23"]
        fn impact_rows_live_autonomous_trigger_preview_executes_nothing() {
            run_rows_native_case(2);
        }
        #[cfg(feature = "plsql-intelligence")]
        #[test]
        #[ignore = "requires administrative access to local FREE23"]
        fn impact_rows_live_estimate_equals_observed_isolated_fixture() {
            run_rows_native_case(3);
        }
        #[cfg(feature = "plsql-intelligence")]
        #[test]
        #[ignore = "requires administrative access to local FREE23"]
        fn impact_rows_live_select_fga_handler_never_runs() {
            run_rows_native_case(4);
        }

        #[cfg(feature = "plsql-intelligence")]
        async fn live_dependency_preview(
            cx: &Cx,
            connect: OracleConnectOptions,
            source: &str,
        ) -> Result<Value, String> {
            live_preview(
                cx,
                connect,
                "oracle_create_or_replace",
                json!({"source_code":source}),
            )
            .await
        }

        /// One real DDL-level preview through the dispatcher on a fresh session.
        #[cfg(feature = "plsql-intelligence")]
        async fn live_preview(
            cx: &Cx,
            connect: OracleConnectOptions,
            tool: &str,
            args: Value,
        ) -> Result<Value, String> {
            use super::super::super::{DispatchContext, OracleDispatcher};
            let conn = RustOracleConnection::connect(cx, connect)
                .await
                .map_err(|error| format!("dependency preview connection: {error}"))?;
            let mut level = oraclemcp_guard::SessionLevelState::new(OperatingLevel::Ddl, false);
            level
                .set_current_level(OperatingLevel::Ddl)
                .map_err(|error| error.to_string())?;
            let dispatcher = OracleDispatcher::new_with_profile_level(
                Box::new(conn),
                Some("live-dependents".into()),
                level,
            );
            let refusal_recorded = std::cell::Cell::new(false);
            let result = dispatcher
                .dispatch_with_cx_inner(
                    cx,
                    DispatchContext::default(),
                    tool,
                    args,
                    &refusal_recorded,
                )
                .await
                .map_err(|error| format!("{tool} preview: {}", error.message));
            let state = dispatcher
                .state
                .lock(cx)
                .await
                .map_err(|_| "dependency state lock".to_owned())?;
            state
                .conn
                .close(cx)
                .await
                .map_err(|error| format!("preview connection close: {error}"))?;
            result
        }

        /// A native Oracle observation, not a mocked invalidation oracle. The
        /// three expected dependents are declared before the spec is changed.
        #[cfg(feature = "plsql-intelligence")]
        #[test]
        fn impact_dependents_live_three_dependents_predicted_equals_observed() {
            if std::env::var("ORACLEMCP_LIVE_XE").as_deref() != Ok("1") {
                live_test_log(format_args!(
                    "live FREE23 dependents disabled; set ORACLEMCP_LIVE_XE=1"
                ));
                return;
            }
            run_with_cx(|cx| async move {
                let connect = options("FREE23");
                let conn = RustOracleConnection::connect(&cx, connect.clone()).await
                    .map_err(|error| format!("fixture connection: {error}"))?;
                let rows = conn.query_rows(&cx, "SELECT USER AS OWNER FROM DUAL", &[]).await
                    .map_err(|error| error.to_string())?;
                let owner = rows.first().and_then(|row| row.text("OWNER"))
                    .filter(|owner| is_plan_table_identifier(owner)).ok_or("fixture owner missing")?.to_owned();
                let id = PlanStatementId::generate().map_err(|error| error.to_string())?;
                let suffix = &id.as_str()[5..13];
                let package = format!("OMCPI_{suffix}_PKG");
                let p1 = format!("OMCPI_{suffix}_P1");
                let p2 = format!("OMCPI_{suffix}_P2");
                let qualified = |name: &str| format!("\"{owner}\".\"{name}\"");
                let spec = format!("CREATE OR REPLACE PACKAGE {} AS PROCEDURE p(x NUMBER); END;",qualified(&package));
                let replacement = format!("CREATE OR REPLACE PACKAGE {} AS PROCEDURE p(x VARCHAR2); END;",qualified(&package));
                conn.execute(&cx,&spec,&[]).await.map_err(|error| error.to_string())?;
                let outcome = async {
                    let fixtures = [
                        format!("CREATE OR REPLACE PACKAGE BODY {} AS PROCEDURE p(x NUMBER) IS BEGIN NULL; END; END;",qualified(&package)),
                        format!("CREATE OR REPLACE PROCEDURE {} AS BEGIN {}.p(1); END;",qualified(&p1),qualified(&package)),
                        // Both direct and transitive edges are present by
                        // design. Unit tests separately prove a pure chain.
                        format!("CREATE OR REPLACE PROCEDURE {} AS BEGIN {}; {}.p(2); END;",qualified(&p2),qualified(&p1),qualified(&package)),
                    ];
                    for sql in fixtures { conn.execute(&cx,&sql,&[]).await.map_err(|error| error.to_string())?; }
                    let status_sql = "SELECT OBJECT_NAME, OBJECT_TYPE, STATUS FROM SYS.ALL_OBJECTS WHERE OWNER=:1 AND OBJECT_NAME IN (:2,:3,:4) AND SUBOBJECT_NAME IS NULL";
                    let binds = [OracleBind::String(owner.clone()),OracleBind::String(package.clone()),
                        OracleBind::String(p1.clone()),OracleBind::String(p2.clone())];
                    let initial = conn.query_rows(&cx,status_sql,&binds).await.map_err(|error| error.to_string())?;
                    if initial.len()!=4 || initial.iter().any(|row| row.text("STATUS")!=Some("VALID")) {
                        return Err(format!("fixture was not four VALID objects: {initial:?}"));
                    }
                    let expected = std::collections::BTreeSet::from([
                        (owner.clone(),package.clone(),"PACKAGE BODY".to_owned()),
                        (owner.clone(),p1.clone(),"PROCEDURE".to_owned()),
                        (owner.clone(),p2.clone(),"PROCEDURE".to_owned()),
                    ]);
                    let preview = live_dependency_preview(&cx,connect,&replacement).await?;
                    let value = &preview["impact"]["dependents"]["value"];
                    if preview["impact"]["dependents"]["status"]!="estimated" {
                        return Err(format!("privileged closure unavailable: {}",preview["impact"]["dependents"]));
                    }
                    if value["truncated"]!=false || value["prediction_mode"]!="LiveSnapshot"
                        || !preview["confirmation"]["confirm"].is_string() {
                        return Err(format!("incomplete native dependency preview: {value}"));
                    }
                    let gaps=value["uncertainties"].as_array().ok_or("uncertainties absent")?;
                    // FREE23 can expose SYS_STUB_FOR_PURITY_ANALYSIS edges
                    // without a local object ID, even to SYSTEM. Keep that
                    // observation unknown; it must never turn into a total.
                    if gaps.is_empty() {
                        if value["predicted_invalid_count"]!=3 { return Err("complete native prediction omitted its exact total".into()); }
                    } else if !value["predicted_invalid_count"].is_null() {
                        return Err("unresolved native dependency became a numeric total".into());
                    }
                    let predicted = value["predicted_invalid_set"].as_array().ok_or("predicted set absent")?
                        .iter().map(|item| Ok((item["owner"].as_str().ok_or("predicted owner")?.to_owned(),
                            item["name"].as_str().ok_or("predicted name")?.to_owned(),
                            item["object_type"].as_str().ok_or("predicted type")?.to_owned())))
                        .collect::<Result<std::collections::BTreeSet<_>,String>>()?;
                    if predicted!=expected { return Err(format!("prediction differs from predeclared set: {predicted:?}")); }
                    // Applying through the fixture connection tests Oracle's
                    // invalidation, not token drift/revalidation (.16.7).
                    conn.execute(&cx,&replacement,&[]).await.map_err(|error| error.to_string())?;
                    let after = conn.query_rows(&cx,status_sql,&binds).await.map_err(|error| error.to_string())?;
                    let observed = after.iter().filter(|row| row.text("STATUS")==Some("INVALID"))
                        .map(|row| Ok((owner.clone(),row.text("OBJECT_NAME").ok_or("observed name")?.to_owned(),
                            row.text("OBJECT_TYPE").ok_or("observed type")?.to_owned())))
                        .collect::<Result<std::collections::BTreeSet<_>,String>>()?;
                    if predicted!=observed { return Err(format!("predicted {predicted:?}, Oracle INVALID {observed:?}")); }
                    live_test_log(format_args!("FREE23 native prediction equals observed INVALID set: 3 dependents; bounded closure; LiveSnapshot; {} explicit uncertainties",gaps.len()));
                    Ok::<(),String>(())
                }.await;
                let cleanup = async {
                    for (kind,name) in [("PROCEDURE",&p2),("PROCEDURE",&p1),("PACKAGE",&package)] {
                        let result = conn.execute(&cx,&format!("DROP {kind} {}",qualified(name)),&[]).await;
                        if let Err(error)=result && !error.to_string().contains("ORA-04043") { return Err(format!("fixture cleanup: {error}")); }
                    }
                    conn.close(&cx).await.map_err(|error| error.to_string())
                }.await;
                cleanup?;
                outcome
            }).unwrap();
        }

        /// The candidate is a real patch of a real stored function; the engine
        /// reads the stored side through the dictionary, as the preview does.
        #[cfg(feature = "plsql-intelligence")]
        #[test]
        fn impact_effects_live_patch_source_diff() {
            if std::env::var("ORACLEMCP_LIVE_XE").as_deref() != Ok("1") {
                live_test_log(format_args!(
                    "live FREE23 effects disabled; set ORACLEMCP_LIVE_XE=1"
                ));
                return;
            }
            run_with_cx(|cx| async move {
                let connect = options("FREE23");
                let conn = RustOracleConnection::connect(&cx, connect.clone()).await
                    .map_err(|error| format!("fixture connection: {error}"))?;
                let rows = conn.query_rows(&cx, "SELECT USER AS OWNER FROM DUAL", &[]).await
                    .map_err(|error| error.to_string())?;
                let owner = rows.first().and_then(|row| row.text("OWNER"))
                    .filter(|owner| is_plan_table_identifier(owner)).ok_or("fixture owner missing")?.to_owned();
                let id = PlanStatementId::generate().map_err(|error| error.to_string())?;
                let suffix = &id.as_str()[5..13];
                let table = format!("OMCPE_{suffix}_T");
                let function = format!("OMCPE_{suffix}_F");
                conn.execute(&cx, &format!("CREATE TABLE \"{owner}\".\"{table}\" (ID NUMBER)"), &[]).await
                    .map_err(|error| error.to_string())?;
                let outcome = async {
                    conn.execute(&cx, &format!(
                        "CREATE OR REPLACE FUNCTION \"{owner}\".\"{function}\" RETURN NUMBER IS n NUMBER; BEGIN SELECT ID INTO n FROM {owner}.{table} WHERE ID = 1; RETURN n; END;"
                    ), &[]).await.map_err(|error| error.to_string())?;
                    let preview = live_preview(&cx, connect, "oracle_patch_source", json!({
                        "owner": owner, "name": function, "object_type": "FUNCTION",
                        "old_text": "RETURN n; END;",
                        "new_text": format!("INSERT INTO {owner}.{table} (ID) VALUES (2); RETURN n; END;"),
                    })).await?;
                    let effects = &preview["impact"]["effects"];
                    let names = |key: &str| effects["value"][key].as_array().map(|items| {
                        items.iter().filter_map(Value::as_str).map(str::to_owned).collect::<Vec<_>>()
                    });
                    if effects["status"] != "computed"
                        || names("before") != Some(vec!["ReadDb".into()])
                        || names("after") != Some(vec!["ReadDb".into(), "Dml".into()])
                        || names("added") != Some(vec!["Dml".into()])
                        || !effects["value"]["engine_version"].is_string()
                        || effects["value"]["ruleset_digest"].as_str().map(str::len) != Some(64)
                    {
                        return Err(format!("live effect diff: {effects}"));
                    }
                    if !preview["confirmation"]["confirm"].is_string() || preview["gate_decision"] != "allow" {
                        return Err(format!("effects changed the preview's admission: {preview}"));
                    }
                    let source_rows = conn.query_rows(&cx,
                        "SELECT COUNT(*) AS N FROM SYS.ALL_SOURCE WHERE OWNER = :1 AND NAME = :2 AND TEXT LIKE '%INSERT%'",
                        &[OracleBind::String(owner.clone()), OracleBind::String(function.clone())]).await
                        .map_err(|error| error.to_string())?;
                    if source_rows.first().and_then(|row| row.text("N")) != Some("0") {
                        return Err("the preview applied the patch".into());
                    }
                    live_test_log(format_args!("FREE23 patch_source effects: before [ReadDb] after [ReadDb, Dml] added [Dml]; sast {}", preview["impact"]["sast"]["status"]));
                    Ok::<(), String>(())
                }.await;
                for (kind, name) in [("FUNCTION", &function), ("TABLE", &table)] {
                    let result = conn.execute(&cx, &format!("DROP {kind} \"{owner}\".\"{name}\""), &[]).await;
                    if let Err(error) = result && !error.to_string().contains("ORA-04043") && !error.to_string().contains("ORA-00942") {
                        return Err(format!("fixture cleanup: {error}"));
                    }
                }
                conn.close(&cx).await.map_err(|error| error.to_string())?;
                outcome
            }).unwrap();
        }

        #[cfg(feature = "plsql-intelligence")]
        #[test]
        fn impact_dependents_live_no_privilege_preserves_confirmation() {
            if std::env::var("ORACLEMCP_LIVE_XE").as_deref() != Ok("1") {
                live_test_log(format_args!(
                    "live FREE23 privilege boundary disabled; set ORACLEMCP_LIVE_XE=1"
                ));
                return;
            }
            run_with_cx(|cx| async move {
                let admin_options=options("FREE23");
                let admin=RustOracleConnection::connect(&cx,admin_options.clone()).await.map_err(|error|error.to_string())?;
                let id=PlanStatementId::generate().map_err(|error|error.to_string())?;
                let suffix=&id.as_str()[5..13];
                let user=format!("OMCPI_{suffix}");
                let password=format!("D{suffix}a9Zq");
                admin.execute(&cx,&format!("CREATE USER {user} IDENTIFIED BY \"{password}\""),&[]).await.map_err(|error|error.to_string())?;
                let outcome=async {
                    // These are fixture-only grants. The product performs no
                    // privilege provisioning for its observation query.
                    admin.execute(&cx,&format!("GRANT CREATE SESSION, CREATE PROCEDURE TO {user}"),&[]).await.map_err(|error|error.to_string())?;
                    let connect=OracleConnectOptions{username:Some(user.clone()),password:Some(password),..admin_options};
                    let conn=RustOracleConnection::connect(&cx,connect.clone()).await.map_err(|error|error.to_string())?;
                    let source=format!("CREATE OR REPLACE PACKAGE {user}.PKG AS PROCEDURE p; END;");
                    conn.execute(&cx,&source,&[]).await.map_err(|error|error.to_string())?;
                    conn.execute(&cx,&format!("CREATE PROCEDURE {user}.P1 AS BEGIN {user}.PKG.p; END;"),&[]).await.map_err(|error|error.to_string())?;
                    conn.execute(&cx,&format!("CREATE PROCEDURE {user}.P2 AS BEGIN {user}.P1; END;"),&[]).await.map_err(|error|error.to_string())?;
                    match conn.query_rows(&cx,"SELECT OWNER FROM SYS.DBA_DEPENDENCIES WHERE 1=0",&[]).await {
                        Err(error) if matches!(oraclemcp_error::parse_ora_code(&error.to_string()),Some(942|1031)) => (),
                        result => return Err(format!("low-privilege fixture must lack DBA_DEPENDENCIES: {result:?}")),
                    }
                    let valid=conn.query_rows(&cx,"SELECT OBJECT_NAME FROM USER_OBJECTS WHERE OBJECT_NAME IN ('PKG','P1','P2') AND STATUS='VALID'",&[]).await.map_err(|error|error.to_string())?;
                    if valid.len()!=3 {return Err(format!("low-privilege dependency fixture is not valid: {valid:?}"));}
                    conn.close(&cx).await.map_err(|error|error.to_string())?;
                    let preview=live_dependency_preview(&cx,connect,&source).await?;
                    let dependents=&preview["impact"]["dependents"];
                    let value=&dependents["value"];
                    if dependents["status"]!="estimated"
                        || value.get("predicted_invalid_count")!=Some(&Value::Null)
                        || !value["uncertainties"].as_array().is_some_and(|gaps|gaps.iter().any(|gap|gap["reason"]=="visibility_unverified"))
                        || preview["gate_decision"]!="allow" || !preview["confirmation"]["confirm"].is_string() {
                        return Err(format!("session-visible closure must be uncertain and preserve confirmation: {preview}"));
                    }
                    let predicted=value["predicted_invalid_set"].as_array().ok_or("visible predicted set absent")?;
                    let actual=predicted.iter().map(|item|Ok((item["owner"].as_str().ok_or("visible owner")?.to_owned(),item["name"].as_str().ok_or("visible name")?.to_owned(),item["object_type"].as_str().ok_or("visible type")?.to_owned())))
                        .collect::<Result<std::collections::BTreeSet<_>,String>>()?;
                    let expected=std::collections::BTreeSet::from([(user.clone(),"P1".to_owned(),"PROCEDURE".to_owned()),(user.clone(),"P2".to_owned(),"PROCEDURE".to_owned())]);
                    if actual!=expected {return Err(format!("own transitive dependents: expected {expected:?}, got {actual:?}"));}
                    if value["truncated"]!=false {return Err(format!("small visible closure truncated: {value}"));}
                    live_test_log(format_args!("FREE23 native low-privilege preview: own P1/P2 transitive dependents, count=null, visibility_unverified, confirmation preserved"));
                    Ok::<(),String>(())
                }.await;
                admin.execute(&cx,&format!("DROP USER {user} CASCADE"),&[]).await.map_err(|error|format!("fixture user cleanup: {error}"))?;
                admin.close(&cx).await.map_err(|error|error.to_string())?;
                outcome
            }).unwrap();
        }

        async fn assert_live_cost(lane: &str) -> Result<(), String> {
            let name = test_name(lane);
            let cx = Cx::current().ok_or_else(|| "live test Cx missing".to_owned())?;
            let conn = RustOracleConnection::connect(&cx, options(lane))
                .await
                .map_err(|error| format!("{name}: live connection failed: {error}"))?;
            let owner_rows = conn
                .query_rows(&cx, "SELECT USER AS CURRENT_USER FROM DUAL", &[])
                .await
                .map_err(|error| format!("{name}: current-user query failed: {error}"))?;
            let owner = owner_rows
                .first()
                .and_then(|row| row.text("CURRENT_USER"))
                .ok_or_else(|| format!("{name}: current schema was not returned"))?;
            if !is_plan_table_identifier(owner) {
                return Err(format!(
                    "{name}: current schema has invalid identifier grammar"
                ));
            }
            let statement_id = PlanStatementId::generate()
                .map_err(|error| format!("{name}: OS randomness failed: {error}"))?;
            let suffix = &statement_id.as_str()[5..13];
            let table = format!("OMCP_IMPACT_{suffix}");
            let qualified = format!("\"{owner}\".\"{table}\"");
            conn.execute(
                &cx,
                &format!("CREATE TABLE {qualified} (ID NUMBER PRIMARY KEY)"),
                &[],
            )
            .await
            .map_err(|error| format!("{name}: fixture create failed: {error}"))?;
            let outcome = async {
                conn.execute(
                    &cx,
                    &format!("INSERT INTO {qualified} (ID) VALUES (1)"),
                    &[],
                )
                .await
                .map_err(|error| format!("{name}: fixture insert failed: {error}"))?;
                conn.commit(&cx)
                    .await
                    .map_err(|error| format!("{name}: fixture commit failed: {error}"))?;

                let cache = OracleCatalogResolverCache::new();
                let mut backstop = super::super::super::ReadOnlyBackstop::new();
                let quarantine = std::sync::Mutex::new(None);
                let mut response = json!({
                    "execute_confirmation": {},
                    "gate_decision": "allow",
                    "required_level": "read_write",
                });
                enrich_preview_impact(
                    &mut response,
                    &cx,
                    &conn,
                    &backstop,
                    &quarantine,
                    &cache,
                    &format!("UPDATE {qualified} SET ID = ID WHERE ID = 1"),
                    Some(OperatingLevel::ReadWrite),
                    true,
                    false,
                    false,
                    false,
                    OperatingLevel::ReadWrite,
                    None,
                    Some(u64::MAX),
                    false,
                )
                .await
                .map_err(|error| format!("{name}: impact preview failed: {error}"))?;
                let cost = response
                    .pointer("/impact/cost")
                    .ok_or_else(|| format!("{name}: preview omitted impact.cost"))?;
                if cost.get("status").and_then(Value::as_str) != Some("estimated") {
                    return Err(format!("{name}: impact.cost was not estimated: {cost}"));
                }
                let value = cost
                    .get("value")
                    .ok_or_else(|| format!("{name}: estimated cost omitted its value"))?;
                if !value.get("total_cost").is_some_and(Value::is_number)
                    || !value.get("cardinality").is_some_and(Value::is_number)
                    || !value.get("max_query_cost").is_some_and(Value::is_number)
                    || value.get("within_max_query_cost").and_then(Value::as_bool) != Some(true)
                    || value
                        .get("statement_id")
                        .and_then(Value::as_str)
                        .is_none_or(str::is_empty)
                {
                    return Err(format!(
                        "{name}: cost/cardinality/budget/id incomplete: {value}"
                    ));
                }
                let rows = conn
                    .query_rows(
                        &cx,
                        &format!("SELECT COUNT(*) AS ROW_COUNT FROM {qualified} WHERE ID = 1"),
                        &[],
                    )
                    .await
                    .map_err(|error| format!("{name}: fixture reread failed: {error}"))?;
                let count = rows.first().and_then(|row| row.parse_i64("ROW_COUNT"));
                if count != Some(1) {
                    return Err(format!("{name}: preview changed the DML target: {count:?}"));
                }
                let mut limited = json!({"execute_confirmation": {}, "gate_decision": "allow"});
                enrich_preview_impact(&mut limited, &cx, &conn, &backstop,
                    &quarantine, &cache, &format!("UPDATE {qualified} SET ID=ID WHERE ID=1"),
                    Some(OperatingLevel::ReadWrite), true, false, false, false,
                    OperatingLevel::ReadWrite, None, Some(0), false)
                    .await.map_err(|error| format!("{name}: zero-budget preview: {error}"))?;
                let limited_value = &limited["impact"]["cost"]["value"];
                let cost = limited_value["total_cost"].as_u64()
                    .ok_or_else(|| format!("{name}: zero-budget cost missing"))?;
                if limited_value["max_query_cost"] != json!(0)
                    || limited_value["within_max_query_cost"] != json!(cost == 0) {
                    return Err(format!("{name}: cost was not compared with zero budget: {limited_value}"));
                }
                // Elevation does not authorize a preview to end an existing
                // Oracle READ ONLY transaction merely to obtain an estimate.
                backstop.ensure_armed(&cx, &conn,
                    &oraclemcp_guard::SessionLevelState::new(OperatingLevel::ReadOnly, false))
                    .await.map_err(|error| format!("{name}: arm backstop: {}", error.message))?;
                let mut armed = json!({"execute_confirmation": {}, "gate_decision": "allow"});
                enrich_preview_impact(&mut armed, &cx, &conn, &backstop,
                    &quarantine, &cache, &format!("UPDATE {qualified} SET ID = ID WHERE ID = 1"),
                    Some(OperatingLevel::ReadWrite), true, false, false, false,
                    OperatingLevel::ReadWrite, None, Some(u64::MAX), false)
                    .await.map_err(|error| format!("{name}: armed preview: {error}"))?;
                // Check Oracle itself before the client flag: a rollback that
                // accidentally leaves the flag set must also fail this test.
                let refused = conn.execute(&cx,
                    &format!("UPDATE {qualified} SET ID=ID WHERE ID=1"), &[]).await
                    .err().ok_or_else(|| format!("{name}: Oracle accepted UPDATE after armed elevated preview"))?;
                if !super::super::super::is_read_only_transaction_error(&refused) {
                    return Err(format!("{name}: armed UPDATE failed without ORA-01456: {refused}"));
                }
                if armed.pointer("/impact/cost/reason").and_then(Value::as_str) != Some("read_only_txn")
                    || !backstop.is_armed() {
                    return Err(format!("{name}: elevated preview disarmed backstop or wrote PLAN_TABLE: {} armed={}",
                        armed["impact"]["cost"], backstop.is_armed()));
                }
                Ok::<(), String>(())
            }
            .await;
            conn.rollback(&cx)
                .await
                .map_err(|error| format!("{name}: fixture rollback: {error}"))?;
            let cleanup = conn
                .execute(&cx, &format!("DROP TABLE {qualified} PURGE"), &[])
                .await
                .map_err(|error| format!("{name}: fixture cleanup failed: {error}"));
            cleanup?;
            outcome
        }

        async fn assert_live_ddl_lock_no_privilege(lane: &str) -> Result<(), String> {
            let name = format!("impact_locks_live_ddl_no_privilege_unavailable_{lane}");
            let cx = Cx::current().ok_or_else(|| "live test Cx missing".to_owned())?;
            let conn = RustOracleConnection::connect(&cx, options(lane))
                .await
                .map_err(|error| format!("{name}: live connection failed: {error}"))?;
            let cache = OracleCatalogResolverCache::new();
            let dual = RawName::new([RawNamePart::unquoted("DUAL")], SyntacticRole::FromFactor);
            let context = cache
                .preload(
                    &cx,
                    &conn,
                    std::slice::from_ref(&dual),
                    StatementScope::default(),
                )
                .await
                .map_err(|error| {
                    format!("{name}: could not resolve the live lock target: {error}")
                })?;
            let Resolution::Resolved(target) = cache.resolve(&dual, &context) else {
                return Err(format!("{name}: DUAL did not resolve to a live object"));
            };
            let target = LockTarget {
                owner: target.owner.clone(),
                name: target.name.clone(),
            };
            let locks = compute_locks_impact(
                &cx,
                &conn,
                Some(OperatingLevel::Ddl),
                false,
                std::slice::from_ref(&target),
            )
            .await;
            match locks {
                FieldStatus::Unavailable {
                    reason: UnavailableReason::NoPrivilege,
                } => Ok(()),
                other => Err(format!(
                    "{name}: expected unavailable(no_privilege) for the live account, got {other:?}"
                )),
            }
        }

        async fn live_preview_cost(
            cx: &Cx,
            conn: &dyn OracleConnection,
            sql: &str,
        ) -> Result<Value, DbError> {
            let decision = super::super::super::DEFAULT_CLASSIFIER.classify(sql);
            let mut session =
                oraclemcp_guard::SessionLevelState::new(OperatingLevel::ReadWrite, false);
            session
                .set_current_level(OperatingLevel::ReadWrite)
                .unwrap();
            let (gate, _, _) = super::super::super::gate_decision_json(&decision.gate(&session));
            assert_eq!(
                gate,
                json!("allow"),
                "fixture SQL must be admitted before impact probes"
            );
            let mut response = json!({"execute_confirmation": {}, "gate_decision": gate});
            enrich_preview_impact(
                &mut response,
                cx,
                conn,
                &super::super::super::ReadOnlyBackstop::new(),
                &std::sync::Mutex::new(None),
                &OracleCatalogResolverCache::new(),
                sql,
                decision.required_level,
                true,
                false,
                false,
                false,
                OperatingLevel::ReadWrite,
                None,
                Some(u64::MAX),
                false,
            )
            .await?;
            Ok(response["impact"]["cost"].clone())
        }

        async fn live_count(
            cx: &Cx,
            conn: &dyn OracleConnection,
            table: &str,
        ) -> Result<i64, DbError> {
            let rows = conn
                .query_rows(cx, &format!("SELECT COUNT(*) AS N FROM {table}"), &[])
                .await?;
            rows.first()
                .and_then(|row| row.parse_i64("N"))
                .ok_or_else(|| DbError::Internal("live canary count missing".to_owned()))
        }

        async fn assert_live_impact_safety(lane: &str) -> Result<(), DbError> {
            let schema = std::env::var(format!("ORACLE_MATRIX_{lane}_SCHEMA"))
                .expect("run-owned fixture schema required; outer fixture owns teardown");
            assert!(is_plan_table_identifier(&schema));
            let cx = Cx::current().unwrap();
            let conn = RustOracleConnection::connect(&cx, options(lane)).await?;
            conn.execute(
                &cx,
                &format!("ALTER SESSION SET CURRENT_SCHEMA={schema}"),
                &[],
            )
            .await?;
            let id = PlanStatementId::generate()?;
            let suffix = &id.as_str()[5..13];
            let a = format!("{schema}.T16A_{suffix}");
            let b = format!("{schema}.T16B_{suffix}");
            let canary = format!("{schema}.C16_{suffix}");
            for table in [&a, &b, &canary] {
                conn.execute(&cx, &format!("CREATE TABLE {table} (ID NUMBER)"), &[])
                    .await?;
            }
            conn.execute(&cx, &format!("INSERT INTO {a} VALUES (1)"), &[])
                .await?;
            conn.execute(&cx, &format!("INSERT INTO {b} VALUES (2)"), &[])
                .await?;
            conn.commit(&cx).await?;
            let sql_a = format!("UPDATE {a} SET ID=ID WHERE ID=1");
            let sql_b = format!("UPDATE {b} SET ID=ID WHERE ID=2");

            // Copy the real plan-column types, including LONG, rather than an
            // ID-only fake that would reject EXPLAIN before its trigger fires.
            let columns = conn.query_rows(&cx, "SELECT COLUMN_NAME, DATA_TYPE, DATA_LENGTH FROM SYS.ALL_TAB_COLUMNS WHERE OWNER='SYS' AND TABLE_NAME='PLAN_TABLE$' ORDER BY COLUMN_ID", &[]).await?;
            assert!(!columns.is_empty());
            let definitions: Vec<String> = columns
                .iter()
                .map(|row| {
                    let name = row.text("COLUMN_NAME").unwrap();
                    assert!(is_plan_table_identifier(name));
                    let kind = match row.text("DATA_TYPE").unwrap() {
                        "VARCHAR2" => {
                            format!("VARCHAR2({} BYTE)", row.parse_i64("DATA_LENGTH").unwrap())
                        }
                        "NUMBER" | "DATE" | "LONG" | "CLOB" => {
                            row.text("DATA_TYPE").unwrap().to_owned()
                        }
                        other => panic!("unsupported real PLAN_TABLE fixture column type {other}"),
                    };
                    format!("\"{name}\" {kind}")
                })
                .collect();
            conn.execute(
                &cx,
                &format!(
                    "CREATE TABLE {schema}.PLAN_TABLE ({})",
                    definitions.join(",")
                ),
                &[],
            )
            .await?;
            conn.execute(&cx, &format!("CREATE OR REPLACE TRIGGER {schema}.TR16_{suffix} BEFORE INSERT ON {schema}.PLAN_TABLE FOR EACH ROW DECLARE PRAGMA AUTONOMOUS_TRANSACTION; BEGIN INSERT INTO {canary} VALUES (1); COMMIT; END;"), &[]).await?;
            conn.execute(
                &cx,
                &format!("INSERT INTO {schema}.PLAN_TABLE (STATEMENT_ID) VALUES ('CONTROL')"),
                &[],
            )
            .await?;
            conn.rollback(&cx).await?;
            assert_eq!(
                live_count(&cx, &conn, &canary).await?,
                1,
                "autonomous trigger positive control"
            );
            conn.execute(&cx, &format!("DELETE FROM {canary}"), &[])
                .await?;
            conn.commit(&cx).await?;
            assert_eq!(
                live_preview_cost(&cx, &conn, &sql_a).await?,
                json!({"status":"unavailable","reason":"plan_table_unverified"})
            );
            assert_eq!(
                live_count(&cx, &conn, &canary).await?,
                0,
                "preview fired local PLAN_TABLE trigger"
            );
            conn.execute(&cx, &format!("DROP TABLE {schema}.PLAN_TABLE PURGE"), &[])
                .await?;
            live_test_log(format_args!(
                "{lane}: impact_cost_live_local_plan_table_autonomous_trigger_never_fires PASS"
            ));

            conn.execute(
                &cx,
                &format!("CREATE SYNONYM {schema}.PLAN_TABLE FOR {a}"),
                &[],
            )
            .await?;
            assert_eq!(
                live_preview_cost(&cx, &conn, &sql_a).await?,
                json!({"status":"unavailable","reason":"plan_table_unverified"})
            );
            conn.execute(&cx, &format!("DROP SYNONYM {schema}.PLAN_TABLE"), &[])
                .await?;
            live_test_log(format_args!(
                "{lane}: impact_cost_live_private_synonym_plan_table_refused PASS"
            ));

            let table = resolve_plan_table(&cx, &conn, None)
                .await
                .expect("verified standard plan table");
            let cache = OracleCatalogResolverCache::new();
            for sql in [&sql_a, &sql_b] {
                let relations = resolve_dml_relations(&cx, &conn, &cache, sql)
                    .await
                    .unwrap();
                assert!(
                    prove_hard_parse_effect_closure(&cx, &conn, sql, &relations)
                        .await
                        .is_proven()
                );
            }
            let id_a = PlanStatementId::generate()?;
            let id_b = PlanStatementId::generate()?;
            conn.execute(&cx, "SAVEPOINT I166_INTERLEAVED", &[]).await?;
            explain_plan(&cx, &conn, &sql_a, &table, &id_a, false).await?;
            explain_plan(&cx, &conn, &sql_b, &table, &id_b, false).await?;
            // A is read again AFTER B was inserted on the same physical session.
            // A MAX(plan_id) implementation now returns the wrong object.
            for (id, own, other) in [
                (&id_a, format!("T16A_{suffix}"), format!("T16B_{suffix}")),
                (&id_b, format!("T16B_{suffix}"), format!("T16A_{suffix}")),
            ] {
                let plan = plan_cost_estimate(&cx, &conn, &table, id).await?.unwrap();
                assert!(
                    plan.rows
                        .iter()
                        .any(|row| row.object_name.as_deref() == Some(&own))
                );
                assert!(
                    !plan
                        .rows
                        .iter()
                        .any(|row| row.object_name.as_deref() == Some(&other))
                );
            }
            conn.execute(&cx, "ROLLBACK TO I166_INTERLEAVED", &[])
                .await?;
            for id in [&id_a, &id_b] {
                assert!(plan_cost_estimate(&cx, &conn, &table, id).await?.is_none());
            }
            live_test_log(format_args!(
                "{lane}: impact_cost_live_interleaved_statement_ids_isolated PASS"
            ));

            conn.execute(&cx, &format!("CREATE OR REPLACE FUNCTION {schema}.VP16_{suffix}(s VARCHAR2,o VARCHAR2) RETURN VARCHAR2 AS PRAGMA AUTONOMOUS_TRANSACTION; BEGIN INSERT INTO {canary} VALUES (1); COMMIT; RETURN '1=1'; END;"), &[]).await?;
            conn.execute(&cx, &format!("BEGIN DBMS_RLS.ADD_POLICY(object_schema=>'{schema}',object_name=>'T16A_{suffix}',policy_name=>'VP16_{suffix}',function_schema=>'{schema}',policy_function=>'VP16_{suffix}',statement_types=>'SELECT,UPDATE'); END;"), &[]).await?;
            conn.execute(&cx, &format!("DELETE FROM {canary}"), &[])
                .await?;
            conn.commit(&cx).await?;
            assert_eq!(
                live_preview_cost(&cx, &conn, &sql_a).await?,
                json!({"status":"unavailable","reason":"vpd"})
            );
            assert_eq!(
                live_count(&cx, &conn, &canary).await?,
                0,
                "preview invoked VPD policy code"
            );
            conn.execute(
                &cx,
                &format!(
                    "DECLARE p VARCHAR2(4000); BEGIN p := {schema}.VP16_{suffix}(NULL,NULL); END;"
                ),
                &[],
            )
            .await?;
            assert_eq!(
                live_count(&cx, &conn, &canary).await?,
                1,
                "VPD callback positive control did not fire"
            );
            conn.execute(
                &cx,
                &format!(
                    "BEGIN DBMS_RLS.DROP_POLICY('{schema}','T16A_{suffix}','VP16_{suffix}'); END;"
                ),
                &[],
            )
            .await?;
            live_test_log(format_args!(
                "{lane}: impact_cost_live_vpd_unavailable PASS"
            ));

            // Reuse the live W4 optimizer callback fixture, including its real
            // compilation check, rather than manufacturing catalog rows.
            let cases: Value = serde_json::from_str(include_str!(
                "../../../../scripts/e2e/w4/cases/explain-plan.json"
            ))
            .unwrap();
            let case = cases
                .as_array()
                .unwrap()
                .iter()
                .find(|case| case["case_id"] == "w4_explain_plan_odci_canary_not_invoked")
                .unwrap();
            for step in case["setup"].as_array().unwrap() {
                let sql = step["sql"].as_str().unwrap();
                if sql.starts_with("GRANT ") {
                    continue;
                }
                let sql = sql
                    .replace("${owner}", &schema)
                    .replace("${run_id}", suffix);
                conn.execute(&cx, &sql, &[]).await?;
            }
            let odci_canary = format!("{schema}.T_ODCI_CANARY_{suffix}");
            let odci_sql = format!("UPDATE {a} SET ID=ID WHERE {schema}.FN_ODCI_{suffix}(ID)=1");
            assert_eq!(
                live_preview_cost(&cx, &conn, &odci_sql).await?,
                json!({"status":"unavailable","reason":"hard_parse_callbacks"})
            );
            assert_eq!(
                live_count(&cx, &conn, &odci_canary).await?,
                0,
                "preview invoked ODCIStatsSelectivity"
            );
            conn.execute(&cx, &format!("DECLARE s NUMBER; r NUMBER; BEGIN r := {schema}.TY_ODCI_{suffix}.ODCIStatsSelectivity(NULL,s,NULL,NULL,NULL,1,NULL); END;"), &[]).await?;
            assert_eq!(
                live_count(&cx, &conn, &odci_canary).await?,
                1,
                "ODCI callback positive control did not fire"
            );
            live_test_log(format_args!(
                "{lane}: impact_cost_live_odci_canary_never_invoked PASS"
            ));
            conn.rollback(&cx).await?;
            conn.close(&cx).await?;
            Ok(())
        }

        macro_rules! live_safety_test {
            ($test:ident, $lane:literal) => {
                #[test]
                #[ignore = "requires a run-owned fixture schema and live matrix credentials"]
                fn $test() {
                    run_with_cx(|_| async { assert_live_impact_safety($lane).await }).unwrap();
                }
            };
        }
        live_safety_test!(impact_cost_live_safety_free23, "FREE23");
        live_safety_test!(impact_cost_live_safety_xe21, "XE21");
        live_safety_test!(impact_cost_live_safety_xe18, "XE18");

        macro_rules! live_lane_test {
        ($test:ident, $lane:literal) => {
            #[test]
            #[ignore = "requires an explicitly configured live Oracle lane"]
            fn $test() {
                assert!(
                    std::env::var("ORACLEMCP_LIVE_XE").is_ok_and(|value| value == "1"),
                    "set ORACLEMCP_LIVE_XE=1 and lane credentials before running ignored live tests"
                );
                let result = run_with_cx(|_| async { assert_live_cost($lane).await });
                result.unwrap_or_else(|error| panic!("{error}"));
            }
        };
    }

        live_lane_test!(impact_cost_live_free23, "FREE23");
        live_lane_test!(impact_cost_live_xe21, "XE21");
        live_lane_test!(impact_cost_live_xe18, "XE18");

        macro_rules! live_lock_lane_test {
            ($test:ident, $lane:literal) => {
                #[test]
                #[ignore = "requires an explicitly configured least-privilege live Oracle lane"]
                fn $test() {
                    assert!(
                        std::env::var("ORACLEMCP_LIVE_XE").is_ok_and(|value| value == "1"),
                        "set ORACLEMCP_LIVE_XE=1 and lane credentials before running ignored live tests"
                    );
                    let result = run_with_cx(|_| async {
                        assert_live_ddl_lock_no_privilege($lane).await
                    });
                    result.unwrap_or_else(|error| panic!("{error}"));
                }
            };
        }

        live_lock_lane_test!(
            impact_locks_live_ddl_no_privilege_unavailable_free23,
            "FREE23"
        );
        live_lock_lane_test!(impact_locks_live_ddl_no_privilege_unavailable_xe21, "XE21");
        live_lock_lane_test!(impact_locks_live_ddl_no_privilege_unavailable_xe18, "XE18");
    }
}
