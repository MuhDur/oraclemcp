//! Preview and install least-privilege DML grants on the pinned dispatch lane.
use super::*;
use oraclemcp_guard::scoped_grant::admission::{GrantAdmissionRefusal, admit_grant_target};
use oraclemcp_guard::scoped_grant::predicate::{
    GrantPredicateBuilder, PredicateColumnType, PredicateConjunctRequest, PredicateInputValue,
    ResolvedColumns,
};
use oraclemcp_guard::{
    ColumnIdent, EffectiveCeiling, GrantLimits, GrantMaterial, GrantState, GrantVerb, GrantVerbs,
    ImpactV1, MonotonicDeadline, RowEstimate, RowEstimateKind, ScnBounds, ScopedGrant,
    ScopedGrantError, ScopedGrantRequest, UnavailableReason,
};
use std::collections::{BTreeMap, BTreeSet};

const TOOL: &str = "oracle_request_grant";
pub(super) const MODE: &str = "self_confirmation";

#[derive(Clone, serde::Serialize)]
pub(super) struct Scope {
    target: GrantTargetArgs,
    verbs: Vec<String>,
    columns: Vec<String>,
    predicate: Vec<GrantConjunctArgs>,
    limits: GrantLimits,
    ttl_seconds: u64,
    commit_allowed: bool,
}

pub(super) type PendingScopes = BTreeMap<String, (MonotonicDeadline, Scope)>;

fn invalid(message: &'static str) -> ErrorEnvelope {
    ErrorEnvelope::new(ErrorClass::InvalidArguments, message)
}

fn challenge() -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::ChallengeRequired,
        "a live grant preview confirmation is required",
    )
    .with_suggested_tool(TOOL)
}

fn unknown(field: DecisiveField) -> ErrorEnvelope {
    scoped_grant_exec::unavailable(field, UnavailableReason::CatalogUnavailable)
}

fn scope_error(e: ScopedGrantError) -> ErrorEnvelope {
    ErrorEnvelope::new(ErrorClass::PolicyDenied, e.code())
}

impl RequestGrantArgs {
    fn has_shape(&self) -> bool {
        self.target.is_some()
            || self.verbs.is_some()
            || self.columns.is_some()
            || self.predicate.is_some()
            || self.max_rows_per_statement.is_some()
            || self.max_statements.is_some()
            || self.max_total_rows.is_some()
            || self.ttl_seconds.is_some()
            || self.commit_allowed.is_some()
    }

    fn scope(self) -> Result<Scope, ErrorEnvelope> {
        let missing =
            || invalid("target, verbs, predicate, all three budgets and ttl_seconds are required");
        let scope = Scope {
            target: self.target.ok_or_else(missing)?,
            verbs: self.verbs.ok_or_else(missing)?,
            columns: self.columns.unwrap_or_default(),
            predicate: self.predicate.ok_or_else(missing)?,
            ttl_seconds: self.ttl_seconds.ok_or_else(missing)?,
            commit_allowed: self.commit_allowed.unwrap_or(false),
            limits: GrantLimits {
                max_rows_per_statement: self.max_rows_per_statement.ok_or_else(missing)?,
                max_statements: self.max_statements.ok_or_else(missing)?,
                max_total_rows: self.max_total_rows.ok_or_else(missing)?,
            },
        };
        Ok(scope)
    }
}

impl Scope {
    fn envelope(&self) -> String {
        // A client cannot enumerate low-entropy predicate values from a public digest.
        let bytes = serde_json::to_vec(self).expect("serializable grant request");
        format!(
            "grant:request-apply:{}",
            oraclemcp_audit::hmac_sha256_hex(&*SCOPED_GRANT_KEY, &bytes)
        )
    }
}

fn ceiling(
    state: &DispatcherState,
    context: DispatchContext<'_>,
) -> Result<EffectiveCeiling, ErrorEnvelope> {
    let level = scoped_session_level(&state.level, context);
    if level.is_protected() {
        return Err(scope_error(ScopedGrantError::ProtectedProfile));
    }
    let ceiling = EffectiveCeiling {
        profile_max_level: level.max_level(),
        oauth_ceiling: Some(level.effective_ceiling()),
    };
    if ceiling.effective() < OperatingLevel::ReadWrite {
        return Err(scope_error(ScopedGrantError::AboveCeiling {
            required: OperatingLevel::ReadWrite,
            ceiling: ceiling.effective(),
        }));
    }
    Ok(ceiling)
}

fn quote(name: &str) -> Result<String, ErrorEnvelope> {
    ColumnIdent::new(name).map_err(scope_error)?;
    Ok(format!("\"{}\"", name.replace('"', "\"\"")))
}

fn operand(value: &Value, ty: Option<&PredicateColumnType>) -> PredicateInputValue {
    match value {
        Value::Null => PredicateInputValue::Null,
        Value::Number(n) if n.is_i64() || n.is_u64() => PredicateInputValue::Number(n.to_string()),
        // JSON floating-point decoding can lose Oracle NUMBER digits. Decimal strings are exact.
        Value::String(s) if matches!(ty, Some(PredicateColumnType::Number { .. })) => {
            PredicateInputValue::Number(s.clone())
        }
        Value::String(s) => PredicateInputValue::String(s.clone()),
        _ => PredicateInputValue::Unsupported,
    }
}

async fn catalog_columns(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: &str,
    table: &str,
    predicate: &[GrantConjunctArgs],
) -> Result<(BTreeSet<ColumnIdent>, ResolvedColumns), ErrorEnvelope> {
    let bad = || unknown(DecisiveField::ScopeDigest);
    let rows = run_catalog_query(
        cx,
        conn,
        CatalogQueryId::EffectRelationColumns,
        &[owner.into(), table.into(), 4097_i64.into()],
    )
    .await
    .map_err(|_| bad())?;
    if rows.len() >= 4097 || rows.is_empty() {
        return Err(bad());
    }
    let mut names = BTreeSet::new();
    let mut types = Vec::new();
    let predicate_names = predicate
        .iter()
        .map(|p| p.column.as_str())
        .collect::<BTreeSet<_>>();
    for row in rows {
        if row.text("OWNER") != Some(owner) || row.text("TABLE_NAME") != Some(table) {
            return Err(bad());
        }
        let name = row.text("COLUMN_NAME").ok_or_else(bad)?;
        if !names.insert(ColumnIdent::new(name).map_err(scope_error)?) {
            return Err(bad());
        }
        if !predicate_names.contains(name) {
            continue;
        }
        let len = |key| {
            row.text(key)
                .and_then(|s| s.parse::<u32>().ok())
                .ok_or_else(bad)
        };
        let optional = |key| row.cell(key).map(|c| c.text()).ok_or_else(bad);
        let ty = match row.text("DATA_TYPE").ok_or_else(bad)? {
            "NUMBER" => PredicateColumnType::Number {
                precision: optional("DATA_PRECISION")?
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| bad())?,
                scale: optional("DATA_SCALE")?
                    .map(str::parse)
                    .transpose()
                    .map_err(|_| bad())?,
            },
            "VARCHAR2" => PredicateColumnType::Varchar2 {
                max_bytes: len("DATA_LENGTH")?,
                max_chars: len("CHAR_LENGTH")?,
            },
            "NVARCHAR2" => PredicateColumnType::Nvarchar2 {
                max_chars: len("CHAR_LENGTH")?,
            },
            "CHAR" => PredicateColumnType::Char {
                max_bytes: len("DATA_LENGTH")?,
                max_chars: len("CHAR_LENGTH")?,
            },
            "DATE" => PredicateColumnType::Date,
            s if s == "TIMESTAMP" || (s.starts_with("TIMESTAMP(") && s.ends_with(')')) => {
                PredicateColumnType::Timestamp {
                    fractional_precision: row
                        .text("DATA_SCALE")
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(bad)?,
                }
            }
            _ => return Err(invalid("GRANT_PREDICATE_TYPE_MISMATCH")),
        };
        types.push((name.to_owned(), ty));
    }
    Ok((
        names,
        ResolvedColumns::new(types).map_err(|e| invalid(e.code()))?,
    ))
}

fn audit(
    auditor: &Auditor,
    subject: &AuditSubject,
    action: &str,
    scope_digest: &str,
) -> Result<(), ErrorEnvelope> {
    let evidence = DbEvidence {
        grant_request: Some(oraclemcp_audit::AuditGrantRequest {
            action: action.into(),
            approval_mode: MODE.into(),
            scope_digest: scope_digest.into(),
        }),
        ..Default::default()
    };
    let draft = audit_draft(
        AuditEntryCtx {
            auditor: Some(auditor),
            subject,
            db_evidence: Some(&evidence),
            impact: None,
        },
        TOOL,
        "scoped grant management",
        "GUARDED",
        None,
        AuditOutcome::Succeeded,
    );
    auditor
        .append_correlated_with_observed_scn(&draft, audit_timestamp(), true, None, None)
        .map(|_| ())
        .map_err(audit_error_to_envelope)
}

fn approval_error(e: GrantAdmissionRefusal) -> ErrorEnvelope {
    let reason = match e {
        GrantAdmissionRefusal::NotOrdinaryHeapTable { .. } => "GRANT_TARGET_NOT_HEAP_TABLE",
        GrantAdmissionRefusal::UserDmlTrigger { .. } => "GRANT_USER_DML_TRIGGER",
        GrantAdmissionRefusal::FkDeleteAction { .. } => "GRANT_FK_DELETE_ACTION",
        GrantAdmissionRefusal::DomainIndex { .. } => "GRANT_DOMAIN_INDEX",
        GrantAdmissionRefusal::UnprovenCallback { .. } => "GRANT_CALLBACK_UNPROVEN",
        GrantAdmissionRefusal::EffectRefused { .. } => "GRANT_EFFECT_REFUSED",
        GrantAdmissionRefusal::ClosureUnknown { .. } => {
            return unknown(DecisiveField::MutationEffectClosure);
        }
    };
    ErrorEnvelope::new(ErrorClass::PolicyDenied, reason)
}

struct Candidate {
    grant: ScopedGrant,
    impact: ImpactV1,
    policy_digest: [u8; 32],
}

#[allow(clippy::too_many_arguments)]
async fn prepare(
    cx: &Cx,
    dispatcher: &OracleDispatcher,
    state: &mut DispatcherState,
    ctx: DispatchContext<'_>,
    budget: &RequestBudget,
    subject: &AuditSubject,
    scope: &Scope,
    binding: &ExecGrantBinding,
    ceiling: EffectiveCeiling,
    approved: Option<&GrantMaterial>,
) -> Result<Candidate, ErrorEnvelope> {
    let verbs =
        GrantVerbs::parse(&scope.verbs).map_err(|e| scope_error(ScopedGrantError::Verb(e)))?;
    let columns = scope
        .columns
        .iter()
        .map(|s| ColumnIdent::new(s.as_str()).map_err(scope_error))
        .collect::<Result<BTreeSet<_>, _>>()?;
    let qualified = format!(
        "{}.{}",
        quote(&scope.target.owner)?,
        quote(&scope.target.table)?
    );
    let mut read_level = scoped_session_level(&state.level, ctx);
    read_level.apply_scope_ceiling(OperatingLevel::ReadOnly);
    if state.checkpoints.is_open() || state.checkpoints.held_statements() != 0 {
        return Err(write_auth_error(WriteAuthRefusal::GrantWorkspaceNotEmpty));
    }
    let execution_identity = read_execution_identity(cx, state.conn.as_ref()).await?;
    if approved.is_some_and(|material| !material.matches_execution_identity(execution_identity)) {
        return Err(
            oraclemcp_guard::impact_binding::DecisiveRevalidationRefusal::Changed {
                field: DecisiveField::ExecutionIdentity,
            }
            .into_envelope(),
        );
    }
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
    let conn = state.conn.as_ref();
    let cache = OracleCatalogResolverCache::new();
    let name = oraclemcp_guard::RawName::new(
        [
            oraclemcp_guard::RawNamePart::quoted(&scope.target.owner),
            oraclemcp_guard::RawNamePart::quoted(&scope.target.table),
        ],
        oraclemcp_guard::SyntacticRole::FromFactor,
    );
    let relations = impact::resolve_local_mutation_name(cx, conn, &cache, name)
        .await
        .map_err(|r| scoped_grant_exec::unavailable(DecisiveField::ScopeDigest, r))?;
    let [resolved] = relations.as_slice() else {
        return Err(unknown(DecisiveField::ScopeDigest));
    };
    if resolved.db_link.is_some() || resolved.kind != CatalogObjectKind::Table {
        return Err(invalid("GRANT_TARGET_NOT_HEAP_TABLE"));
    }
    let target = scoped_grant_exec::identity(
        cx,
        conn,
        resolved,
        state.catalog_cache.catalog_change_generation(),
    )
    .await?;
    let (all_columns, types) = catalog_columns(
        cx,
        conn,
        &target.owner,
        &target.object_name,
        &scope.predicate,
    )
    .await?;
    if !columns.is_subset(&all_columns) {
        return Err(invalid("GRANT_SET_COLUMN_UNKNOWN"));
    }
    let filters = scope
        .predicate
        .iter()
        .map(|p| {
            let cv = |v: &Value| operand(v, types.get(&p.column));
            PredicateConjunctRequest {
                column: p.column.clone(),
                op: p.op.clone(),
                value: p.value.as_ref().map(cv),
                values: p.values.as_ref().map(|vs| vs.iter().map(cv).collect()),
                low: p.low.as_ref().map(cv),
                high: p.high.as_ref().map(cv),
            }
        })
        .collect::<Vec<_>>();
    let row_predicate =
        GrantPredicateBuilder::from_request(&filters, &types).map_err(|e| invalid(e.code()))?;
    let (facts, closures) =
        scoped_grant_exec::collect_target(cx, conn, resolved, &verbs, &columns).await?;
    if facts.execution_identity != execution_identity {
        return Err(repreview_required());
    }
    let admitted =
        admit_grant_target(&facts, &closures, &verbs, &columns).map_err(approval_error)?;
    let grant = ScopedGrant::new(
        ScopedGrantRequest {
            profile: state
                .active_profile
                .clone()
                .unwrap_or_else(|| "process".into()),
            binding: binding.clone(),
            verbs: scope.verbs.clone(),
            target,
            columns,
            row_predicate,
            limits: scope.limits,
            ttl: Duration::from_secs(scope.ttl_seconds),
            commit_allowed: scope.commit_allowed,
            closure: admitted.closure,
            last_ddl_time: admitted.last_ddl_time,
        },
        ceiling,
        false,
        &SCOPED_GRANT_KEY,
    )
    .map_err(scope_error)?;
    let schema_rows = run_catalog_query(cx, conn, CatalogQueryId::SessionContext, &[])
        .await
        .map_err(|_| unknown(DecisiveField::PolicyFloor))?;
    let [row] = schema_rows.as_slice() else {
        return Err(unknown(DecisiveField::PolicyFloor));
    };
    let schema = row
        .text("CURRENT_SCHEMA")
        .filter(|s| !s.is_empty())
        .ok_or_else(|| unknown(DecisiveField::PolicyFloor))?;
    let policy = dispatcher.sql_policy()?;
    let mut counts = Vec::new();
    let mut policies = Vec::new();
    let row_observation_error =
        |reason| scoped_grant_exec::unavailable(DecisiveField::Rows, reason);
    let scn_before = impact::rows_current_scn(cx, conn, false)
        .await
        .map_err(row_observation_error)?;
    for verb in verbs.iter() {
        let sql = match verb {
            GrantVerb::Delete => format!("DELETE FROM {qualified}"),
            GrantVerb::Update => {
                let set = grant
                    .columns()
                    .iter()
                    .map(|c| quote(c.as_str()).map(|name| format!("{name} = NULL")))
                    .collect::<Result<Vec<_>, _>>()?;
                format!("UPDATE {qualified} SET {}", set.join(", "))
            }
        };
        let proof = state
            .profile_classifier
            .prepare(cx, state.conn.as_ref(), &cache, &sql)
            .await;
        let base = proof.classifier.classify(&sql);
        let policy_gate = apply_sql_policy(
            policy.as_ref(),
            Some(schema),
            Some(&binding.subject_id),
            &proof.classifier,
            &base,
            &sql,
        )?;
        let floor = sql_policy_level_floor(policy.as_ref(), &policy_gate)?;
        let required = policy_gate
            .effective_decision
            .required_level
            .ok_or_else(|| invalid("GRANT_STATEMENT_FORBIDDEN"))?;
        let session = scoped_session_level(&state.level, ctx);
        authorize_level(
            required,
            floor,
            &session,
            session.effective_ceiling(),
            Some(&grant),
        )
        .map_err(write_auth_error)?;
        let (rules, filter) = scoped_grant_exec::policy_filter(policy.as_ref(), &policy_gate)?;
        let (plan, grant_binds) =
            oraclemcp_guard::effective_dml_plan::CountQueryPlan::for_grant_creation(
                &grant,
                &all_columns,
                filter,
            )
            .map_err(|_| unknown(DecisiveField::PolicyFloor))?;
        let count = Box::pin(scoped_grant_exec::precount(
            cx,
            &mut impact::RowsImpactContext {
                dispatcher,
                state,
                context: ctx,
                request_budget: budget.clone(),
                subject,
                level: &read_level,
                sql_policy: policy.as_ref(),
                current_schema: Some(schema),
            },
            &plan,
            &grant_binds,
            &[],
            resolved,
        ))
        .await
        .map_err(|error| {
            if error.impact_decisive.is_some() || operational_error(&error) {
                error
            } else {
                scoped_grant_exec::unavailable(
                    DecisiveField::Rows,
                    UnavailableReason::from_error_class(error.error_class),
                )
            }
        })?;
        counts.push((verb.as_str(), digest_json(&plan.sql()), count));
        policies.push((verb.as_str(), digest_json(&policy), rules, floor));
    }
    let scn_after = impact::rows_current_scn(cx, state.conn.as_ref(), false)
        .await
        .map_err(row_observation_error)?;
    if scn_after < scn_before {
        return Err(unknown(DecisiveField::Rows));
    }
    if read_execution_identity(cx, state.conn.as_ref()).await? != execution_identity {
        return Err(repreview_required());
    }
    let generations = impact_generations(state, ctx);
    let mut impact = ImpactV1 {
        binding: local_impact(&scope.envelope(), generations),
        ..Default::default()
    };
    let computed = |v| FieldStatus::Computed { value: v };
    let decisive = &mut impact.binding.decisive;
    decisive.scope_digest = FieldStatus::Computed {
        value: Some(grant.scope_digest()),
    };
    for (field, digest) in [
        (DecisiveField::ExecutionIdentity, facts.execution_identity),
        (DecisiveField::Rows, digest_json(&counts)),
        (
            DecisiveField::MutationEffectClosure,
            digest_json(&grant.closure().iter().collect::<Vec<_>>()),
        ),
        (DecisiveField::PolicyFloor, digest_json(&(schema, policies))),
    ] {
        decisive.action_fields.insert(field, computed(digest));
    }
    let max_count = counts
        .iter()
        .map(|(_, _, n)| *n)
        .max()
        .ok_or_else(|| unknown(DecisiveField::Rows))?;
    impact.rows = FieldStatus::Estimated {
        value: RowEstimate {
            kind: RowEstimateKind::Estimated,
            value: max_count,
            scn: ScnBounds::Window {
                scn_before,
                scn_after,
            },
            profile_generation: generations.profile,
        },
    };
    impact.effects = FieldStatus::Computed {
        value: json!({"verbs":grant.verbs(),"closure_fingerprints":grant.closure().iter().count()}),
    };
    impact.locks = FieldStatus::Estimated {
        value: json!({"owner":grant.target().owner,"table":grant.target().object_name,"kind":"row_locks_on_use"}),
    };
    impact.reversibility = FieldStatus::Computed {
        value: json!({"rollback_by_default":true,"commit_allowed":scope.commit_allowed}),
    };
    Ok(Candidate {
        grant,
        impact,
        policy_digest: digest_json(&policy),
    })
}

fn operational_error(error: &ErrorEnvelope) -> bool {
    matches!(
        error.error_class,
        ErrorClass::SessionBusy | ErrorClass::RequestCancelled | ErrorClass::Timeout
    ) || error.statement_outcome == Some(StatementOutcome::ProtocolUnsynchronized)
}

const CONFIRM_SCOPE: &str = "grant:request-apply";

struct GrantChangeError(ErrorEnvelope);

impl From<ScopedGrantLookupError> for GrantChangeError {
    fn from(error: ScopedGrantLookupError) -> Self {
        Self(store_error(error))
    }
}

fn store_error(error: ScopedGrantLookupError) -> ErrorEnvelope {
    write_auth_error(scoped_lookup_refusal(error))
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn dispatch(
    cx: &Cx,
    dispatcher: &OracleDispatcher,
    state: &mut DispatcherState,
    ctx: DispatchContext<'_>,
    budget: &RequestBudget,
    subject: &AuditSubject,
    args: RequestGrantArgs,
) -> Result<Value, ErrorEnvelope> {
    let ceiling = ceiling(state, ctx)?;
    budget.enforce(cx).map_err(DbError::into_envelope)?;
    if let Some(profile) = state.active_profile.as_deref() {
        let lease = state
            .profile_generation
            .as_ref()
            .ok_or_else(|| profile_generation_inactive_error(profile))?;
        if lease.is_draining() {
            return Err(profile_draining_error(profile));
        }
    }
    let binding = grant_binding_for_context(state, ctx);
    let action = args.action;
    if matches!(action, GrantAction::Status | GrantAction::Drop) {
        if args.has_shape()
            || args.confirm.is_some()
            || (action == GrantAction::Status && args.grant.is_some())
        {
            return Err(invalid("unexpected arguments for grant status or drop"));
        }
        let entries = state.scoped_grants.list_for_binding(&binding);
        let mut list = Vec::new();
        let wanted = args.grant.as_deref();
        if action == GrantAction::Drop && wanted.is_none() {
            return Err(invalid("drop requires a signed grant reference"));
        }
        for entry in entries
            .into_iter()
            .filter(|e| e.generation == binding.generation)
        {
            let digest = parse_digest(&entry.scope_digest).ok_or_else(|| {
                ErrorEnvelope::new(ErrorClass::Internal, "invalid stored scope commitment")
            })?;
            let reference = SignedGrantRef::sign(&SCOPED_GRANT_KEY, &entry.id, &binding, &digest);
            if action == GrantAction::Drop {
                let supplied = SignedGrantRef::from_client(wanted.unwrap_or_default());
                if supplied
                    .verify(&SCOPED_GRANT_KEY, &binding, &digest)
                    .as_deref()
                    != Some(&entry.id)
                {
                    continue;
                }
                let auditor = dispatcher.auditor.as_deref().ok_or_else(|| {
                    ErrorEnvelope::new(
                        ErrorClass::RuntimeStateRequired,
                        "grant changes require an audit sink",
                    )
                })?;
                state
                    .scoped_grants
                    .drop_grant_after(&entry.id, &binding, || {
                        audit(auditor, subject, "drop", &entry.scope_digest)
                            .map_err(GrantChangeError)
                    })
                    .await
                    .map_err(|error| error.0)?;
                return Ok(
                    json!({"action":"drop","approval_mode":MODE,"changed":true,"revoked":true}),
                );
            }
            let lifecycle = match entry.state {
                GrantState::Active => "active",
                GrantState::Suspended { .. } => "suspended",
                GrantState::Revoked => "revoked",
                GrantState::Expired => "expired",
            };
            list.push(json!({"grant":reference.as_str(),"state":lifecycle,"scope":entry.scope,"scope_digest":entry.scope_digest,
                "remaining_ttl_ms":entry.remaining.as_millis() as u64,"remaining_rows":entry.rows_left,"remaining_statements":entry.statements_left}));
        }
        return if action == GrantAction::Drop {
            Err(store_error(ScopedGrantLookupError::Unknown))
        } else {
            Ok(json!({"action":"status","approval_mode":MODE,"grants":list}))
        };
    }
    if args.grant.is_some() || (action == GrantAction::Preview && args.confirm.is_some()) {
        return Err(invalid("unexpected grant or confirmation field"));
    }
    let applying = action == GrantAction::Apply;
    let active_profile = state.active_profile.clone();
    let profile = active_profile.as_deref();
    state
        .pending_scopes
        .retain(|_, (expiry, _)| !expiry.is_expired());
    let inner = if applying {
        let token = args.confirm.as_deref().ok_or_else(challenge)?;
        let (inner, signature) = token.rsplit_once('!').ok_or_else(challenge)?;
        verify_token(CONFIRM_SCOPE, signature, &[inner])
            .filter(|payload| payload == "apply")
            .ok_or_else(challenge)?;
        Some(inner.to_owned())
    } else {
        None
    };
    let (scope, approved) = if let Some(token) = inner.as_deref() {
        let verified =
            verify_execute_grant_reference(token, &binding, profile, OperatingLevel::ReadWrite)
                .ok_or_else(challenge)?;
        let (_, original) = state.pending_scopes.get(token).ok_or_else(challenge)?;
        let scope = if args.has_shape() {
            args.scope()?
        } else {
            original.clone()
        };
        let material = scope.envelope();
        let approved = verified
            .approved_material(
                &state.execute_grants,
                &binding,
                OperatingLevel::ReadWrite,
                &ActionEnvelopeV1::statement_digest(&material),
            )
            .map_err(|e| confirmation_grant_error(e, TOOL, "preview the grant again"))?;
        (scope, Some(approved))
    } else {
        (args.scope()?, None)
    };
    let auditor = dispatcher.auditor.as_deref().ok_or_else(|| {
        ErrorEnvelope::new(
            ErrorClass::RuntimeStateRequired,
            "grant requests require an audit sink",
        )
    })?;
    if let Some(quarantine) = dispatcher.connection_quarantine()? {
        return Err(dispatcher.quarantined_connection_error(&quarantine));
    }
    let session = scoped_session_level(&state.level, ctx);
    let _metadata_scope =
        GuardedReadExecutor::new(dispatcher).metadata_scope(cx, state, &session)?;
    let candidate = Box::pin(prepare(
        cx,
        dispatcher,
        state,
        ctx,
        budget,
        subject,
        &scope,
        &binding,
        ceiling,
        approved.as_ref(),
    ))
    .await
    .map_err(|error| {
        if applying
            && !operational_error(&error)
            && !matches!(
                error.error_class,
                ErrorClass::RepreviewRequired | ErrorClass::ImpactDecisiveUnavailable
            )
        {
            repreview_required()
        } else {
            error
        }
    })?;
    budget.enforce(cx).map_err(DbError::into_envelope)?;
    if candidate.policy_digest != digest_json(&dispatcher.sql_policy()?) {
        return Err(repreview_required());
    }
    if state
        .profile_generation
        .as_ref()
        .is_some_and(ProfileGenerationLease::is_draining)
    {
        return Err(repreview_required());
    }
    let envelope = scope.envelope();
    let material = GrantMaterial::new(&envelope, &candidate.impact.binding)
        .map_err(|_| repreview_required())?;
    let approval = DecisiveApproval::check(
        &material,
        &candidate.impact.binding,
        &ActionKind::GrantCreate,
        DecisiveMatrixContext::default(),
    )?
    .with_advisory(
        state.profile_classifier.preview_policy().require_impact,
        &candidate.impact,
    )?;
    let digest = candidate.grant.scope_digest();
    let digest_text = oraclemcp_guard::scoped_grant::hex(&digest);
    if let Some(token) = inner {
        consume_confirmation_grant(ConfirmationGrantRequest {
            approval: &approval,
            required_level: OperatingLevel::ReadWrite,
            active_profile: profile,
            grants: &state.execute_grants,
            binding: &binding,
            confirm: Some(&token),
            challenge_message: "grant preview confirmation required",
            suggested_tool: TOOL,
            next_step: "preview this grant again",
        })?;
        state.pending_scopes.remove(&token);
        let id = state
            .scoped_grants
            .issue_after(candidate.grant, || {
                audit(auditor, subject, "apply", &digest_text).map_err(GrantChangeError)
            })
            .map_err(|error| error.0)?;
        let reference = SignedGrantRef::sign(&SCOPED_GRANT_KEY, &id, &binding, &digest);
        Ok(
            json!({"action":"apply","approval_mode":MODE,"approved_by":"agent_self_confirmation","changed":true,
            "grant":reference.as_str(),"scope_digest":digest_text,"ttl_seconds":scope.ttl_seconds,
            "expires_at_unix_seconds":unix_now_seconds().saturating_add(scope.ttl_seconds),"limits":scope.limits}),
        )
    } else {
        if state.pending_scopes.len() >= oraclemcp_guard::exec_grant::MAX_LIVE_GRANTS {
            return Err(store_error(ScopedGrantLookupError::StoreFull));
        }
        audit(auditor, subject, "preview", &digest_text)?;
        let token = issue_confirmation_grant(
            &state.execute_grants,
            &binding,
            profile,
            &approval,
            OperatingLevel::ReadWrite,
        );
        let signature = sign_token(CONFIRM_SCOPE, "apply", &[&token]);
        let confirm = format!("{token}!{signature}");
        state.pending_scopes.insert(
            token,
            (
                MonotonicDeadline::after(Duration::from_secs(EXECUTE_APPROVED_TOKEN_TTL_SECONDS)),
                scope,
            ),
        );
        let mut response = json!({"action":"preview","approval_mode":MODE,"changed":false,"scope_digest":digest_text,"impact":candidate.impact,"confirm":confirm});
        if let Some(coverage) = &approval.strict_impact {
            response["strict_impact"] = json!(coverage);
        }
        Ok(response)
    }
}
