//! Per-use authorization and isolated execution of a signed scoped DML grant.

use super::*;
use oraclemcp_audit::AuditGrantUse;
use oraclemcp_db::mutation_closure::{
    MutationRequest, collect_mutation_effect_closure, read_grant_target_facts,
};
use oraclemcp_guard::effective_dml_plan::{
    DmlCallerStatementV1, DmlPlanBindV1, EffectiveDmlPlanV1,
};
use oraclemcp_guard::impact_binding::{DecisiveRefusal, DecisiveRefusalReason};
use oraclemcp_guard::mutation_closure::{MutationColumns, MutationStatementKind};
use oraclemcp_guard::scoped_grant::SuspendReason;
use oraclemcp_guard::scoped_grant::admission::{
    AdmittedGrantTarget, GrantAdmissionRefusal, GrantDrift, recheck_grant_closure,
};
use oraclemcp_guard::{
    ColumnIdent, GrantContainer, GrantTargetIdentity, GrantValueKind, GrantVerb, ScopedGrant,
    SynonymIdentity, UnavailableReason,
};
use std::collections::BTreeSet;

pub(super) fn unavailable(field: DecisiveField, reason: UnavailableReason) -> ErrorEnvelope {
    write_not_started(
        DecisiveRefusal {
            field,
            reason: DecisiveRefusalReason::Unavailable { reason },
        }
        .into_envelope(),
    )
}

fn mismatch() -> ErrorEnvelope {
    write_auth_error(WriteAuthRefusal::GrantMismatch)
}

/// A grant-shape refusal the caller can act on keeps the matcher's specific
/// code in front of the GRANT_MISMATCH class it has always had. Every other
/// plan error stays the generic mismatch. Only the reported reason differs;
/// the statement is refused either way.
fn plan_refusal(error: oraclemcp_guard::effective_dml_plan::DmlPlanError) -> ErrorEnvelope {
    use oraclemcp_guard::effective_dml_plan::DmlPlanError;
    let code = match error {
        DmlPlanError::InsertRefused
        | DmlPlanError::MergeRefused
        | DmlPlanError::ColumnNotGranted
        | DmlPlanError::SetPredicateColumn => error.code(),
        DmlPlanError::ReservedBindName => {
            oraclemcp_guard::scoped_grant::GrantMismatch::ReservedBindName.code()
        }
        _ => return mismatch(),
    };
    ErrorEnvelope::new(
        ErrorClass::InvalidArguments,
        format!(
            "{code}: the scoped grant does not cover this statement ({})",
            WriteAuthRefusal::GrantMismatch.code()
        ),
    )
    .with_statement_outcome(StatementOutcome::NotStarted)
}

fn envelope<'a>(
    args: &'a ExecuteArgs,
    binds: &'a [OracleBind],
    kind: ActionKind,
) -> ActionEnvelopeInput<'a> {
    ActionEnvelopeInput {
        sql: &args.sql,
        binds,
        kind,
        commit: args.commit,
        hold: args.hold,
        capture_dbms_output: args.capture_dbms_output,
        max_lines: args.dbms_output_max_lines,
        max_chars: args.dbms_output_max_chars,
        timeout_seconds: args.timeout_seconds,
        scoped_grant: args.scoped_grant.as_deref(),
    }
}

async fn columns(
    cx: &Cx,
    conn: &dyn OracleConnection,
    target: &GrantTargetIdentity,
) -> Result<BTreeSet<ColumnIdent>, ErrorEnvelope> {
    // Includes extended-column tables. Hitting the bound is incomplete evidence.
    const LIMIT: i64 = 4097;
    let field = DecisiveField::ScopeDigest;
    let rows = run_catalog_query(
        cx,
        conn,
        CatalogQueryId::EffectRelationColumns,
        &[
            target.owner.as_str().into(),
            target.object_name.as_str().into(),
            LIMIT.into(),
        ],
    )
    .await
    .map_err(|_| unavailable(field, UnavailableReason::CatalogUnavailable))?;
    if rows.len() >= LIMIT as usize {
        return Err(unavailable(field, UnavailableReason::Truncated));
    }
    let mut result = BTreeSet::new();
    for row in rows {
        if row.text("OWNER") != Some(target.owner.as_str())
            || row.text("TABLE_NAME") != Some(target.object_name.as_str())
        {
            return Err(unavailable(field, UnavailableReason::CatalogUnavailable));
        }
        let name = row
            .text("COLUMN_NAME")
            .and_then(|n| ColumnIdent::new(n).ok())
            .ok_or_else(|| unavailable(field, UnavailableReason::CatalogUnavailable))?;
        if !result.insert(name) {
            return Err(unavailable(field, UnavailableReason::CatalogUnavailable));
        }
    }
    if result.is_empty() {
        return Err(unavailable(field, UnavailableReason::CatalogUnavailable));
    }
    Ok(result)
}

pub(super) async fn identity(
    cx: &Cx,
    conn: &dyn OracleConnection,
    target: &ResolvedObject,
    generation: oraclemcp_guard::CatalogGeneration,
) -> Result<GrantTargetIdentity, ErrorEnvelope> {
    let absent = || {
        unavailable(
            DecisiveField::ScopeDigest,
            UnavailableReason::CatalogUnavailable,
        )
    };
    if generation.0 == u64::MAX {
        return Err(absent());
    }
    let params = [
        target.owner.as_str().into(),
        target.name.as_str().into(),
        2_i64.into(),
    ];
    let objects = run_catalog_query(cx, conn, CatalogQueryId::MutationTarget, &params)
        .await
        .map_err(|_| absent())?;
    let pdb = run_catalog_query(cx, conn, CatalogQueryId::PdbIdentity, &[])
        .await
        .map_err(|_| absent())?;
    let ([obj], [container]) = (objects.as_slice(), pdb.as_slice()) else {
        return Err(absent());
    };
    let object_id = obj
        .text("OBJECT_ID")
        .and_then(|s| s.parse::<u64>().ok())
        .ok_or_else(absent)?;
    if obj.text("OWNER") != Some(&target.owner)
        || obj.text("OBJECT_NAME") != Some(&target.name)
        || obj.text("STATUS") != Some("VALID")
        || target.identity.object_id != object_id
    {
        return Err(absent());
    }
    let data_object_id = obj
        .cell("DATA_OBJECT_ID")
        .ok_or_else(absent)?
        .text()
        .map(str::parse::<u64>)
        .transpose()
        .map_err(|_| absent())?;
    let edition = obj
        .cell("EDITION_NAME")
        .ok_or_else(absent)?
        .text()
        .map(str::to_owned);
    if edition != target.identity.edition {
        return Err(absent());
    }
    let resolved_via = match target.synonym_chain.as_slice() {
        [] => None,
        [hop] => Some(SynonymIdentity {
            owner: hop.owner.clone(),
            name: hop.name.clone(),
            object_id: hop.identity.object_id,
        }),
        _ => return Err(absent()),
    };
    Ok(GrantTargetIdentity {
        owner: target.owner.clone(),
        object_name: target.name.clone(),
        object_id,
        data_object_id,
        container: GrantContainer {
            con_id: container
                .text("CON_ID")
                .and_then(|s| s.parse().ok())
                .ok_or_else(absent)?,
            con_uid: container
                .text("CON_UID")
                .and_then(|s| s.parse().ok())
                .ok_or_else(absent)?,
        },
        edition,
        catalog_generation: generation,
        resolved_via,
    })
}

async fn fresh_target(
    cx: &Cx,
    state: &DispatcherState,
    grant: &ScopedGrant,
    sql: &str,
) -> Result<ResolvedObject, ErrorEnvelope> {
    let conn = state.conn.as_ref();
    // Resolve the submitted name again against the new snapshot, including its
    // synonym chain. A generation-scoped cache may predate an external DDL.
    let fresh = OracleCatalogResolverCache::new();
    let targets = impact::resolve_dml_relations(cx, conn, &fresh, sql)
        .await
        .map_err(|reason| unavailable(DecisiveField::ScopeDigest, reason))?;
    let [target]: [ResolvedObject; 1] = targets.try_into().map_err(|_| mismatch())?;
    if identity(
        cx,
        conn,
        &target,
        state.catalog_cache.catalog_change_generation(),
    )
    .await?
        != *grant.target()
    {
        return Err(repreview_required());
    }
    Ok(target)
}

pub(super) async fn collect_target(
    cx: &Cx,
    conn: &dyn OracleConnection,
    target: &ResolvedObject,
    verbs: &oraclemcp_guard::GrantVerbs,
    columns: &BTreeSet<ColumnIdent>,
) -> Result<
    (
        oraclemcp_guard::scoped_grant::admission::GrantTargetFacts,
        Vec<oraclemcp_guard::mutation_closure::MutationEffectClosureV1>,
    ),
    ErrorEnvelope,
> {
    let facts = read_grant_target_facts(cx, conn, &target.owner, &target.name)
        .await
        .map_err(|failure| {
            failure
                .into_envelope()
                .with_statement_outcome(StatementOutcome::NotStarted)
        })?;
    if facts.target.object_id != target.identity.object_id
        || facts.target.object_edition != target.identity.edition
    {
        return Err(repreview_required());
    }
    #[cfg(feature = "plsql-intelligence")]
    let oracle = crate::mutation_closure::EngineMutationEffects;
    #[cfg(not(feature = "plsql-intelligence"))]
    let oracle = oraclemcp_db::mutation_closure::UnknownMutationEffects;
    let mut closures = Vec::new();
    for verb in verbs.iter() {
        let (statement_kind, columns) = match verb {
            GrantVerb::Delete => (MutationStatementKind::Delete, MutationColumns::All),
            GrantVerb::Update => (
                MutationStatementKind::Update,
                MutationColumns::Named(columns.iter().map(|c| c.as_str().to_owned()).collect()),
            ),
        };
        let closure = collect_mutation_effect_closure(
            cx,
            conn,
            MutationRequest {
                target: target.clone(),
                statement_kind,
                columns,
            },
            &oracle,
        )
        .await;
        closures.push(closure);
    }
    Ok((facts, closures))
}

async fn recheck(
    cx: &Cx,
    state: &DispatcherState,
    grant: &ScopedGrant,
    sql: &str,
) -> Result<[u8; 32], ErrorEnvelope> {
    let target = fresh_target(cx, state, grant, sql).await?;
    let (facts, closures) = collect_target(
        cx,
        state.conn.as_ref(),
        &target,
        grant.verbs(),
        grant.columns(),
    )
    .await?;
    let admitted = AdmittedGrantTarget {
        target: facts.target.clone(),
        closure: grant.closure().clone(),
        last_ddl_time: grant.last_ddl_time().clone(),
        required_level: grant.required_level(),
    };
    closure_drift(&admitted, &facts, &closures, grant.verbs(), grant.columns())?;
    if !grant.recheck_digests(&SCOPED_GRANT_KEY) {
        return Err(repreview_required());
    }
    Ok(facts.execution_identity)
}

/// The use-time drift verdict over a fresh closure. A user DML trigger the
/// collector found on this exact target is named first (ggnf5): it is a real
/// trigger whatever else the closure could not prove, and preview refuses it
/// with the same code. Every other incompleteness stays the generic
/// fail-closed answer, and any other drift requires a new preview. Only the
/// reported reason differs; each branch refuses.
fn closure_drift(
    admitted: &AdmittedGrantTarget,
    facts: &oraclemcp_guard::scoped_grant::admission::GrantTargetFacts,
    closures: &[oraclemcp_guard::mutation_closure::MutationEffectClosureV1],
    verbs: &oraclemcp_guard::GrantVerbs,
    columns: &BTreeSet<ColumnIdent>,
) -> Result<(), ErrorEnvelope> {
    let drift = recheck_grant_closure(admitted, facts, closures, verbs, columns);
    if let Err(GrantDrift::Refused(GrantAdmissionRefusal::UserDmlTrigger { trigger })) = &drift {
        return Err(write_not_started(ErrorEnvelope::new(
            ErrorClass::PolicyDenied,
            format!(
                "GRANT_USER_DML_TRIGGER: DML trigger {trigger} now fires on the grant target; \
                 the grant is suspended"
            ),
        )));
    }
    if closures.iter().any(|closure| !closure.is_complete()) {
        return Err(unavailable(
            DecisiveField::MutationEffectClosure,
            UnavailableReason::CatalogUnavailable,
        ));
    }
    drift.map_err(|_| repreview_required())
}

fn bind_values(
    grant_binds: &[oraclemcp_guard::scoped_grant::predicate::GrantBind],
    layout: &[DmlPlanBindV1],
    caller: &[Value],
) -> Result<Vec<Value>, ErrorEnvelope> {
    layout
        .iter()
        .map(|slot| match slot {
            DmlPlanBindV1::Caller { position } => position
                .checked_sub(1)
                .and_then(|i| caller.get(i))
                .cloned()
                .ok_or_else(mismatch),
            DmlPlanBindV1::Grant { index } => {
                let value = grant_binds.get(*index).ok_or_else(mismatch)?.value();
                match value.kind() {
                    GrantValueKind::Number => number_bind(value.expose_canonical()),
                    GrantValueKind::Text | GrantValueKind::Date => {
                        Ok(Value::from(value.expose_canonical()))
                    }
                    GrantValueKind::Timestamp => {
                        let (whole, fraction) = value
                            .expose_canonical()
                            .split_once('.')
                            .unwrap_or((value.expose_canonical(), ""));
                        Ok(Value::from(format!("{whole}.{fraction:0<9}")))
                    }
                }
            }
        })
        .collect()
}

// Oracle NUMBER has 38 decimal digits of precision. Keep its mantissa in
// decimal throughout the conversion to the fixed, NLS-independent SQL mask.
fn number_bind(text: &str) -> Result<Value, ErrorEnvelope> {
    if let Ok(n) = text.parse::<i64>() {
        return Ok(n.into());
    }
    let unsigned = text.trim_start_matches('-');
    let integral = unsigned.find('.').unwrap_or(unsigned.len());
    let digits = unsigned.replace('.', "");
    let first = digits.find(|c| c != '0').ok_or_else(mismatch)?;
    let mantissa = digits[first..].trim_end_matches('0');
    let exp = integral as i64 - first as i64 - 1;
    if mantissa.len() > 38 || !(-130..=125).contains(&exp) {
        return Err(mismatch());
    }
    let sign = if text.starts_with('-') { '-' } else { '+' };
    Ok(Value::from(format!(
        "{sign}{}.{:0<37}E{exp:+03}",
        &mantissa[..1],
        &mantissa[1..]
    )))
}

pub(super) async fn precount(
    cx: &Cx,
    ctx: &mut impact::RowsImpactContext<'_>,
    query: &oraclemcp_guard::effective_dml_plan::CountQueryPlan,
    grant_binds: &[oraclemcp_guard::scoped_grant::predicate::GrantBind],
    caller_binds: &[Value],
    target: &ResolvedObject,
) -> Result<u64, ErrorEnvelope> {
    let field = DecisiveField::Rows;
    let sql = query.positional_sql().map_err(|_| mismatch())?;
    let binds = bind_values(grant_binds, query.binds(), caller_binds)?;
    let base = READ_PRECHECK_CLASSIFIER.classify(&sql);
    let policy = apply_sql_policy(
        ctx.sql_policy,
        ctx.current_schema,
        ctx.context.principal_key(),
        &READ_PRECHECK_CLASSIFIER,
        &base,
        &sql,
    )?;
    if policy.effective_sql.is_some() {
        return Err(unavailable(field, UnavailableReason::PolicyDenied));
    }
    let conn = read_executor::ReadUncertaintyConn {
        inner: ctx.state.conn.as_ref(),
        quarantine: Some(&ctx.dispatcher.quarantine),
        provenance: ReadQueryProvenance::ServerRead,
    };
    let relations =
        read_executor::resolve_hard_parse_relations(cx, &conn, &ctx.state.catalog_cache, &sql)
            .await
            .map_err(|_| unavailable(field, UnavailableReason::HardParseCallbacks))?;
    if !matches!(relations.as_slice(), [object] if object.owner==target.owner && object.name==target.name && object.identity==target.identity && object.kind==CatalogObjectKind::Table && object.db_link.is_none())
        || !prove_hard_parse_effect_closure(cx, &conn, &sql, &relations)
            .await
            .is_proven()
    {
        return Err(unavailable(field, UnavailableReason::HardParseCallbacks));
    }
    let capture = std::sync::OnceLock::new();
    let response = GuardedReadExecutor::for_impact_count(ctx.dispatcher, &capture)
        .run_server_read(
            cx,
            ctx.state,
            ctx.context,
            "impact_probe",
            json!({"binds":binds,"max_rows":1}),
            read_executor::ServerSql::new(sql, relations),
            ctx.request_budget.clone(),
            ctx.subject,
            ctx.sql_policy.cloned(),
            ctx.current_schema.map(str::to_owned),
            ctx.level,
        )
        .await?;
    if response.get("truncated").and_then(Value::as_bool) != Some(false) {
        return Err(unavailable(field, UnavailableReason::Truncated));
    }
    if response.get("mask_certificate").is_some() {
        return Err(unavailable(field, UnavailableReason::PolicyDenied));
    }
    capture
        .into_inner()
        .ok_or_else(|| unavailable(field, UnavailableReason::ProbeValueUnparseable))
}

fn digest_text(bytes: &[u8; 32]) -> String {
    use std::fmt::Write as _;
    let mut result = String::from("sha256:");
    for byte in bytes {
        write!(result, "{byte:02x}").expect("write to string");
    }
    result
}

struct Attempt<'a> {
    auditor: &'a Auditor,
    subject: &'a AuditSubject,
    tool: &'a str,
    usage: AuditGrantUse,
    store: Arc<ScopedGrantStore>,
    id: String,
    binding: ExecGrantBinding,
    impact: Option<oraclemcp_audit::AuditImpactBinding>,
    terminal: bool,
}

impl<'a> Attempt<'a> {
    fn new(
        auditor: &'a Auditor,
        subject: &'a AuditSubject,
        tool: &'a str,
        request: &ValidatedUse<'_>,
        store: Arc<ScopedGrantStore>,
    ) -> Self {
        Self {
            auditor,
            subject,
            tool,
            store,
            id: request.id.clone(),
            binding: request.binding.clone(),
            usage: AuditGrantUse {
                scope_digest: digest_text(&request.grant.scope_digest()),
                statement_digest: digest_text(&ActionEnvelopeV1::statement_digest(
                    &request.args.sql,
                )),
                pre_count: None,
                reserved_rows: None,
                rows_affected: Some(0),
                outcome: StatementOutcome::NotStarted,
                breach: false,
            },
            impact: None,
            terminal: false,
        }
    }

    fn record(&self, outcome: AuditOutcome, decision: AuditDecision) -> Result<(), ErrorEnvelope> {
        self.record_with_failure(outcome, decision, None)
    }

    fn record_with_failure(
        &self,
        outcome: AuditOutcome,
        decision: AuditDecision,
        failure: Option<oraclemcp_audit::AuditFailureCause>,
    ) -> Result<(), ErrorEnvelope> {
        let evidence = DbEvidence {
            grant_request: (self.terminal
                && matches!(
                    self.store.get(&self.id, &self.binding),
                    Err(ScopedGrantLookupError::Suspended { .. })
                ))
            .then(|| oraclemcp_audit::AuditGrantRequest {
                action: "suspend".into(),
                approval_mode: super::request_grant::MODE.into(),
                scope_digest: self
                    .usage
                    .scope_digest
                    .trim_start_matches("sha256:")
                    .to_owned(),
            }),
            grant_use: Some(self.usage.clone()),
            ..DbEvidence::default()
        };
        let mut draft = audit_draft(
            AuditEntryCtx {
                auditor: Some(self.auditor),
                subject: self.subject,
                db_evidence: Some(&evidence),
                impact: self.impact.as_ref(),
            },
            self.tool,
            "scoped DML grant",
            "GUARDED",
            self.usage.rows_affected,
            outcome,
        );
        draft.decision = decision;
        let result = if let Some(impact) = &self.impact {
            self.auditor.append_with_impact(
                &draft,
                audit_timestamp(),
                true,
                impact.clone(),
                None,
                failure,
            )
        } else if let Some(failure) = failure {
            self.auditor
                .append_correlated_with_observed_scn_and_verdict_certificate_and_failure(
                    &draft,
                    audit_timestamp(),
                    true,
                    None,
                    None,
                    None,
                    failure,
                )
        } else {
            self.auditor.append_correlated_with_observed_scn(
                &draft,
                audit_timestamp(),
                true,
                None,
                None,
            )
        };
        result.map(|_| ()).map_err(audit_error_to_envelope)
    }
    /// Sign the terminal grant-use record. A refused use that never changed
    /// data (`Failed`) carries the refusal's typed cause, and `Ok(true)` says
    /// so: that record is then the refusal's one signed record (z6286).
    fn finish(
        &mut self,
        allowed: bool,
        refusal: Option<&ErrorEnvelope>,
    ) -> Result<bool, ErrorEnvelope> {
        let outcome = match self.usage.outcome {
            StatementOutcome::Committed => AuditOutcome::Succeeded,
            StatementOutcome::CommitUnknown => AuditOutcome::CommitInDoubt,
            StatementOutcome::RolledBack => AuditOutcome::RolledBack,
            StatementOutcome::ProtocolUnsynchronized => AuditOutcome::UnknownDiscarded,
            _ => AuditOutcome::Failed,
        };
        self.terminal = true;
        // The audit chain admits a typed cause only on a FAILED record. A
        // refusal after execution (rolled back, in doubt) keeps its own
        // observer record instead, so its cause is never lost.
        let failure = refusal
            .filter(|_| outcome == AuditOutcome::Failed)
            .and_then(|error| audit_failure_cause(error).ok());
        let carried = failure.is_some();
        self.record_with_failure(
            outcome,
            if allowed {
                AuditDecision::Allowed
            } else {
                AuditDecision::Blocked
            },
            failure,
        )?;
        Ok(carried)
    }
}
impl Drop for Attempt<'_> {
    fn drop(&mut self) {
        if !self.terminal
            && let Err(error) = self.finish(false, None)
        {
            tracing::error!(error=%error.message,"interrupted scoped grant audit failed");
        }
    }
}

/// Dropping the dispatched future at an Oracle boundary leaves the physical
/// session quarantined. Only a settled transaction and restored backstop clear it.
struct GrantTransaction<'a> {
    quarantine: &'a SyncMutex<Option<ConnectionQuarantine>>,
    settled: bool,
    committing: bool,
}

impl Drop for GrantTransaction<'_> {
    fn drop(&mut self) {
        if !self.settled {
            let outcome = if self.committing {
                AuditOutcome::CommitInDoubt
            } else {
                AuditOutcome::UnknownDiscarded
            };
            let _ = mark_connection_quarantined(
                self.quarantine,
                outcome,
                "scoped grant transaction finalization was interrupted",
            );
        }
    }
}

fn lookup_error(error: ScopedGrantLookupError) -> ErrorEnvelope {
    write_auth_error(scoped_lookup_refusal(error))
}

struct Candidate<'a> {
    dispatcher: &'a OracleDispatcher,
    conn: &'a dyn OracleConnection,
    backstop: &'a mut ReadOnlyBackstop,
    session: &'a SessionLevelState,
    policy: Option<&'a SqlPolicyConfig>,
    floor: OperatingLevel,
    generation: Option<&'a ProfileGenerationLease>,
    commit_allowed: bool,
    budget: RequestBudget,
    sql: String,
    binds: Vec<OracleBind>,
}

impl Candidate<'_> {
    async fn execute(
        &mut self,
        cx: &Cx,
        args: &ExecuteArgs,
        reservation: oraclemcp_guard::scoped_grant::GrantReservation<'_>,
        attempt: &mut Attempt<'_>,
    ) -> Result<Value, ErrorEnvelope> {
        let mut tx = GrantTransaction {
            quarantine: &self.dispatcher.quarantine,
            settled: false,
            committing: false,
        };
        self.backstop
            .clear_before_write(cx, self.conn)
            .await
            .map_err(|e| write_not_started(e.into_envelope()))?;
        let commit = args.commit && self.commit_allowed;
        let mut running = None;
        let mut result = async {
            execute_conn(cx, self.conn, "SAVEPOINT OMCP_GRANT_EXEC", &[])
                .await
                .map_err(DbError::into_envelope)?;
            if args.capture_dbms_output {
                let (_, _, bytes) = dbms_output_limits(args);
                enable_dbms_output_conn(cx, self.conn, Some(bytes))
                    .await
                    .map_err(DbError::into_envelope)?;
            }
            self.budget.enforce(cx).map_err(DbError::into_envelope)?;
            if self.dispatcher.sql_policy()?.as_ref() != self.policy
                || self.session.effective_level() < self.floor
                || self
                    .generation
                    .is_some_and(ProfileGenerationLease::is_draining)
            {
                return Err(repreview_required());
            }
            let started = running.insert(reservation.start().map_err(lookup_error)?);
            attempt.usage.rows_affected = None;
            attempt.usage.outcome = StatementOutcome::ProtocolUnsynchronized;
            let affected = execute_conn(cx, self.conn, &self.sql, &self.binds)
                .await
                .map_err(|error| {
                    if !error.is_uncertain_session_state() {
                        attempt.usage.rows_affected = Some(0);
                    }
                    error.into_envelope()
                })?;
            attempt.usage.rows_affected = Some(affected);
            if let Err(limit) = started.check_affected_rows(affected) {
                attempt.usage.breach = true;
                return Err(lookup_error(limit));
            }
            let mut response = json!({
                "executed": true,
                "rows_affected": affected,
                "committed": commit,
                "rolled_back": !commit,
            });
            if args.capture_dbms_output {
                let (lines, chars, _) = dbms_output_limits(args);
                let out = read_dbms_output_conn(cx, self.conn, lines, chars)
                    .await
                    .map_err(DbError::into_envelope)?;
                response["dbms_output"] = dbms_output_json(&out, lines, chars);
            }
            Ok(response)
        }
        .await;
        let submitted = running.is_some();
        if submitted && result.is_err() && attempt.usage.rows_affected.is_none() {
            // The transport cannot establish the candidate's fate. Dropping
            // the running reservation suspends it and the session is discarded.
            return result.map_err(|error| {
                error.with_statement_outcome(StatementOutcome::ProtocolUnsynchronized)
            });
        }
        let scope_violation = result
            .as_ref()
            .is_err_and(|e| e.ora_code.is_some_and(|code| code.unsigned_abs() == 1402));
        if scope_violation {
            result = Err(write_auth_error(WriteAuthRefusal::GrantScopeViolation));
        }
        if attempt.usage.breach || scope_violation {
            let budget = RequestBudget::fresh_cleanup(cx.now());
            run_cleanup_with_budget(
                cx,
                &budget,
                execute_conn(cx, self.conn, "ROLLBACK TO SAVEPOINT OMCP_GRANT_EXEC", &[]),
            )
            .await
            .map_err(|e| {
                e.into_envelope()
                    .with_statement_outcome(StatementOutcome::ProtocolUnsynchronized)
            })?;
        }
        if result.is_ok() && commit {
            // The durable intent predates submission. A spent budget can
            // still roll back the isolated work before sending COMMIT.
            result = result.and_then(|v| {
                self.budget.enforce(cx).map_err(DbError::into_envelope)?;
                Ok(v)
            });
        }
        if result.is_ok() && commit {
            tx.committing = true;
            attempt.usage.outcome = StatementOutcome::CommitUnknown;
            commit_conn(cx, self.conn).await.map_err(|e| {
                e.into_envelope()
                    .with_statement_outcome(StatementOutcome::CommitUnknown)
            })?;
            attempt.usage.outcome = StatementOutcome::Committed;
            tx.committing = false;
        } else {
            rollback_conn_cleanup(cx, self.conn).await.map_err(|e| {
                e.into_envelope()
                    .with_statement_outcome(attempt.usage.outcome)
            })?;
            if submitted {
                attempt.usage.outcome = StatementOutcome::RolledBack;
            }
        }
        if let Some(lease) = running
            && let Some(n) = attempt.usage.rows_affected
        {
            match lease.finalize(n) {
                Ok(()) => {}
                Err(ScopedGrantLookupError::RowLimit) if attempt.usage.breach => {}
                Err(e) => return Err(lookup_error(e).with_statement_outcome(attempt.usage.outcome)),
            }
        }
        let cleanup = RequestBudget::fresh_cleanup(cx.now());
        let mut read_level = self.session.clone();
        read_level.apply_scope_ceiling(OperatingLevel::ReadOnly);
        // Restoration uses its own quota even if the request expired during execution.
        run_cleanup_with_budget(cx, &cleanup, async {
            self.backstop
                .ensure_armed(cx, self.conn, &read_level)
                .await
                .map_err(|e| DbError::Refused(Box::new(e)))
        })
        .await
        .map_err(|e| {
            e.into_envelope()
                .with_statement_outcome(attempt.usage.outcome)
        })?;
        tx.settled = true;
        result.map_err(|e| e.with_statement_outcome(attempt.usage.outcome))
    }
}

struct ValidatedUse<'a> {
    args: &'a ExecuteArgs,
    id: String,
    binding: ExecGrantBinding,
    grant: Arc<ScopedGrant>,
}

impl<'a> ValidatedUse<'a> {
    fn resolve(
        state: &DispatcherState,
        context: DispatchContext<'_>,
        args: &'a ExecuteArgs,
    ) -> Result<Self, ErrorEnvelope> {
        let binding = grant_binding_for_context(state, context);
        let reference = args.scoped_grant.as_deref().ok_or_else(mismatch)?;
        let grant = resolve_scoped_grant_reference(
            &state.scoped_grants,
            &binding,
            state.active_profile.as_deref(),
            reference,
        )
        .map_err(write_auth_error)?;
        let signed = SignedGrantRef::from_client(reference);
        let id = signed
            .verify(&SCOPED_GRANT_KEY, &binding, &grant.scope_digest())
            .ok_or_else(mismatch)?;
        Ok(Self {
            args,
            id,
            binding,
            grant,
        })
    }
}

struct PreparedUse<'a> {
    request: ValidatedUse<'a>,
    use_envelope: String,
    plan: EffectiveDmlPlanV1,
    count: u64,
    binds: Vec<OracleBind>,
    policy: Option<SqlPolicyConfig>,
    floor: OperatingLevel,
    proof: served_classifier::PreparedClassifier,
    read_level: SessionLevelState,
}

fn suspend(store: &ScopedGrantStore, id: &str, error: ErrorEnvelope) -> ErrorEnvelope {
    match store.suspend(id, SuspendReason::ClosureDrift) {
        Ok(()) => error,
        Err(e) => lookup_error(e),
    }
}

pub(super) fn policy_filter(
    policy: Option<&SqlPolicyConfig>,
    admission: &PolicyGateAdmission,
) -> Result<(Vec<String>, Option<sqlparser::ast::Expr>), ErrorEnvelope> {
    Ok(match &admission.attachment {
        None if policy.is_none() => (Vec::new(), None),
        Some(value) => {
            let oraclemcp_guard::policy::PolicyTightening::Narrow(narrow) =
                serde_json::from_value(value.clone()).map_err(|_| mismatch())?
            else {
                return Err(mismatch());
            };
            let expr = narrow.predicate_expression().map_err(|_| mismatch())?;
            (narrow.matched_rule_ids, expr)
        }
        _ => return Err(mismatch()),
    })
}

fn verified_plan(
    args: &ExecuteArgs,
    binds: &[OracleBind],
    grant: &ScopedGrant,
    schema: &str,
    cols: &BTreeSet<ColumnIdent>,
    policy: Option<&SqlPolicyConfig>,
    admission: &PolicyGateAdmission,
) -> Result<EffectiveDmlPlanV1, ErrorEnvelope> {
    let (rule_ids, predicate) = policy_filter(policy, admission)?;
    let env = action_envelope(envelope(args, binds, ActionKind::ExecuteDml));
    let caller = DmlCallerStatementV1::parse_for_grant(
        &args.sql,
        grant.target().clone(),
        schema,
        cols,
        &env.binds,
    )
    .map_err(plan_refusal)?;
    EffectiveDmlPlanV1::from_verified_rewrite(
        caller,
        &env,
        digest_json(&policy.as_ref().map_or(1, |p| p.version)),
        digest_json(&policy),
        rule_ids,
        digest_json(&predicate.as_ref().map(ToString::to_string)),
        predicate,
        grant,
        grant.limits().max_rows_per_statement,
    )
    .map_err(plan_refusal)
}

async fn prepare<'a>(
    cx: &Cx,
    dispatcher: &OracleDispatcher,
    state: &mut DispatcherState,
    context: DispatchContext<'_>,
    budget: &RequestBudget,
    subject: &AuditSubject,
    request: ValidatedUse<'a>,
) -> Result<PreparedUse<'a>, ErrorEnvelope> {
    let args = request.args;
    let grant = request.grant.as_ref();
    let binding = &request.binding;
    let id = request.id.as_str();
    let identity = read_execution_identity(cx, state.conn.as_ref()).await?;
    if !grant.closure().iter().any(|digest| *digest == identity) {
        return Err(suspend(&state.scoped_grants, id, repreview_required()));
    }
    let mut read_level = scoped_session_level(&state.level, context);
    let session = read_level.clone();
    read_level.apply_scope_ceiling(OperatingLevel::ReadOnly);
    ensure_read_only_backstop_bounded(
        cx,
        state.conn.as_ref(),
        &mut state.read_only_backstop,
        &state.checkpoints,
        &read_level,
        budget,
        &dispatcher.quarantine,
    )
    .await?;
    let schemas = run_catalog_query(cx, state.conn.as_ref(), CatalogQueryId::SessionContext, &[])
        .await
        .map_err(DbError::into_envelope)?;
    let [row] = schemas.as_slice() else {
        return Err(unavailable(
            DecisiveField::ScopeDigest,
            UnavailableReason::CatalogUnavailable,
        ));
    };
    let schema = row
        .text("CURRENT_SCHEMA")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| {
            unavailable(
                DecisiveField::ScopeDigest,
                UnavailableReason::CatalogUnavailable,
            )
        })?;
    let policy = dispatcher.sql_policy()?;
    let proof = state
        .profile_classifier
        .prepare(cx, state.conn.as_ref(), &state.catalog_cache, &args.sql)
        .await;
    proof.require_readonly_routine_closures(&args.sql)?;
    let classifier = &proof.classifier;
    let decision = classifier.classify(&args.sql);
    let admission = apply_sql_policy(
        policy.as_ref(),
        Some(schema),
        Some(&binding.subject_id),
        classifier,
        &decision,
        &args.sql,
    )?;
    let floor = sql_policy_level_floor(policy.as_ref(), &admission)?;
    let required = admission
        .effective_decision
        .required_level
        .ok_or_else(mismatch)?;
    authorize_level(
        required,
        floor,
        &session,
        session.effective_ceiling(),
        Some(grant),
    )
    .map_err(write_auth_error)?;
    let binds = args
        .binds
        .iter()
        .map(json_to_bind)
        .collect::<Result<Vec<_>, _>>()?;
    let cols = columns(cx, state.conn.as_ref(), grant.target())
        .await
        .map_err(|error| suspend(&state.scoped_grants, id, error))?;
    if !grant.columns().is_subset(&cols) {
        return Err(suspend(&state.scoped_grants, id, repreview_required()));
    }
    let plan = verified_plan(
        args,
        &binds,
        grant,
        schema,
        &cols,
        policy.as_ref(),
        &admission,
    )?;
    let target = match fresh_target(cx, state, grant, &args.sql).await {
        Ok(target) => target,
        Err(e) => return Err(suspend(&state.scoped_grants, id, e)),
    };
    let policy_scope = policy_scope::PolicyScope {
        policy: policy.as_ref(),
        current_schema: Some(schema),
        principal: Some(&binding.subject_id),
    };
    policy_scope.ensure_seen(&args.sql, std::slice::from_ref(&target), &[])?;
    policy_scope.ensure_routine_reads_seen(&proof)?;
    let count = precount(
        cx,
        &mut impact::RowsImpactContext {
            dispatcher,
            state,
            context,
            request_budget: budget.clone(),
            subject,
            level: &read_level,
            sql_policy: policy.as_ref(),
            current_schema: Some(schema),
        },
        &plan.grant_precount().map_err(|_| mismatch())?,
        plan.grant_binds(),
        &args.binds,
        &target,
    )
    .await?;
    let use_envelope = action_envelope_material(envelope(args, &binds, ActionKind::GrantUse));
    let execution_binds = bind_values(
        plan.grant_binds(),
        plan.execution_bind_layout(),
        &args.binds,
    )?
    .iter()
    .map(json_to_bind)
    .collect::<Result<Vec<_>, _>>()?;
    Ok(PreparedUse {
        request,
        use_envelope,
        plan,
        count,
        binds: execution_binds,
        policy,
        floor,
        proof,
        read_level,
    })
}

async fn apply(
    cx: &Cx,
    dispatcher: &OracleDispatcher,
    state: &mut DispatcherState,
    context: DispatchContext<'_>,
    budget: RequestBudget,
    prepared: PreparedUse<'_>,
    attempt: &mut Attempt<'_>,
) -> Result<Value, ErrorEnvelope> {
    let PreparedUse {
        request,
        use_envelope,
        plan,
        count,
        binds,
        policy,
        floor,
        proof,
        read_level,
    } = prepared;
    let ValidatedUse {
        args,
        id,
        binding,
        grant,
    } = request;
    attempt.usage.pre_count = Some(count);
    ensure_read_only_backstop_bounded(
        cx,
        state.conn.as_ref(),
        &mut state.read_only_backstop,
        &state.checkpoints,
        &read_level,
        &budget,
        &dispatcher.quarantine,
    )
    .await?;
    let identity = recheck(cx, state, &grant, &args.sql)
        .await
        .map_err(|error| suspend(&state.scoped_grants, &id, error))?;
    proof.revalidate(cx, state.conn.as_ref()).await?;
    if dispatcher.sql_policy()? != policy
        || state
            .profile_generation
            .as_ref()
            .is_some_and(|g| g.is_draining())
    {
        return Err(repreview_required());
    }
    let mut evidence = local_impact(&use_envelope, impact_generations(state, context));
    evidence.decisive.statement_digest = FieldStatus::Computed {
        value: ActionEnvelopeV1::statement_digest(&args.sql),
    };
    evidence.decisive.bind_effective_plan(&plan);
    evidence.decisive.scope_digest = FieldStatus::Computed {
        value: Some(grant.scope_digest()),
    };
    for (field, digest) in [
        (DecisiveField::ExecutionIdentity, identity),
        (
            DecisiveField::MutationEffectClosure,
            digest_json(&grant.closure().iter().collect::<Vec<_>>()),
        ),
        (DecisiveField::Rows, digest_json(&(plan.digest(), count))),
        (
            DecisiveField::PolicyFloor,
            digest_json(&(plan.policy_ruleset_digest(), plan.matched_rule_ids(), floor)),
        ),
    ] {
        evidence
            .decisive
            .action_fields
            .insert(field, FieldStatus::Computed { value: digest });
    }
    let material = oraclemcp_guard::GrantMaterial::new(&args.sql, &evidence)
        .map_err(|_| repreview_required())?;
    DecisiveApproval::check(
        &material,
        &evidence,
        &ActionKind::GrantUse,
        DecisiveMatrixContext::default(),
    )?;
    attempt.impact = Some(oraclemcp_audit::AuditImpactBinding {
        statement_digest: attempt.usage.statement_digest.clone(),
        decisive_digest: digest_text(&material.decisive_digest),
        revalidated_at: oraclemcp_audit::AuditRevalidationStage::BeforeExecute,
    });
    let reservation = state
        .scoped_grants
        .reserve(&id, &binding, count)
        .map_err(lookup_error)?;
    let sql = plan
        .reserved_execution_sql(&reservation)
        .map_err(|_| mismatch())?;
    attempt.usage.reserved_rows = Some(reservation.rows());
    attempt.record(AuditOutcome::Pending, AuditDecision::Allowed)?;
    let conn = state.conn.as_ref();
    let session = scoped_session_level(&state.level, context);
    let mut candidate = Candidate {
        dispatcher,
        conn,
        backstop: &mut state.read_only_backstop,
        session: &session,
        policy: policy.as_ref(),
        floor,
        generation: state.profile_generation.as_ref(),
        commit_allowed: grant.commit_allowed(),
        budget: budget.clone(),
        sql,
        binds,
    };
    with_call_timeout(
        cx,
        conn,
        &dispatcher.quarantine,
        budget,
        args.timeout_seconds,
        CompletionPolicy::PreserveSuccessfulEffect,
        || candidate.execute(cx, args, reservation, attempt),
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn execute(
    cx: &Cx,
    dispatcher: &OracleDispatcher,
    state: &mut DispatcherState,
    context: DispatchContext<'_>,
    budget: RequestBudget,
    subject: &AuditSubject,
    tool: &str,
    args: ExecuteArgs,
    refusal_recorded: &std::cell::Cell<bool>,
) -> Result<Value, ErrorEnvelope> {
    let request = ValidatedUse::resolve(state, context, &args)?;
    let auditor = dispatcher.auditor.as_deref().ok_or_else(|| {
        write_not_started(ErrorEnvelope::new(
            ErrorClass::RuntimeStateRequired,
            "scoped grants require a durable audit sink",
        ))
    })?;
    let mut attempt = Attempt::new(
        auditor,
        subject,
        tool,
        &request,
        state.scoped_grants.clone(),
    );
    let result = async {
        if args.hold || state.checkpoints.is_open() || state.checkpoints.held_statements() != 0 {
            return Err(write_auth_error(WriteAuthRefusal::GrantWorkspaceNotEmpty));
        }
        if args.confirm.is_some() {
            return Err(write_auth_error(WriteAuthRefusal::GrantTokenKindMismatch));
        }
        let budget = match call_timeout_duration(args.timeout_seconds)? {
            Some(d) => budget.tighten_timeout(d),
            None => budget,
        };
        let prepared = prepare(cx, dispatcher, state, context, &budget, subject, request).await?;
        apply(
            cx,
            dispatcher,
            state,
            context,
            budget,
            prepared,
            &mut attempt,
        )
        .await
    }
    .await;
    let cause_recorded = attempt
        .finish(result.is_ok(), result.as_ref().err())
        .map_err(|e| e.with_statement_outcome(attempt.usage.outcome))?;
    // z6286: the signed grant-use record just written carries this refusal's
    // typed cause beside the grant and scope evidence, so it is the refusal's
    // one audit record. The post-dispatch observer must not sign a second.
    if cause_recorded && let Err(error) = &result {
        dispatcher.observe_refusal(context, tool, &json!({ "sql": args.sql }), error, false);
        refusal_recorded.set(true);
    }
    result.map_err(|e| e.with_statement_outcome(attempt.usage.outcome))
}

#[cfg(test)]
#[path = "tests/scoped_grant_exec.rs"]
mod tests;
