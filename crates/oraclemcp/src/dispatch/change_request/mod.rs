//! Agent edition requests on the opted-in, generation-bound profile.
pub mod ddl_closure;
mod reconcile;
mod source;
mod stage;
pub use stage::StageOptions;
pub(super) use stage::StagingAccess;

use super::*;
use oraclemcp_config::ConnectionProfile;
use oraclemcp_core::{
    ChangeProposalStore,
    change_proposal::{ChangeProposalError, DatabaseIdentity, EditionProposalCreateRequest},
    edition_journal::{
        EditionJournalError, EditionOperationIntent, EditionOperationJournal, EditionOperationKind,
        EditionStateObservation, EditionStateProbe, EditionStateSnapshot, PriorExecutionEvidence,
    },
};
use oraclemcp_db::{
    EditionConnectionState, EditionSession, read_edition_branch, read_edition_connection_state,
    read_edition_operation_session,
};
use oraclemcp_guard::GrantMaterial;

const TOOL: &str = "oracle_change_request";
const OPEN_FIELDS: &[DecisiveField] = &[
    DecisiveField::Envelope,
    DecisiveField::ExecutionIdentity,
    DecisiveField::DbIdentity,
    DecisiveField::DefaultEqualsBase,
    DecisiveField::EditionParentage,
    DecisiveField::ServiceEditions,
    DecisiveField::EditionExposure,
    DecisiveField::DdlEffectClosure,
    DecisiveField::CurrentSchema,
    DecisiveField::Edition,
    DecisiveField::ProfileGeneration,
    DecisiveField::LaneGeneration,
];

#[derive(Deserialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum Request {
    Open {
        base_edition: String,
        child_edition: String,
        confirm: Option<String>,
    },
    Stage {
        #[serde(deserialize_with = "request_id")]
        change_request_id: oraclemcp_core::StoreId,
        source_code: String,
        confirm: Option<String>,
    },
    Status {
        #[serde(deserialize_with = "request_id")]
        change_request_id: oraclemcp_core::StoreId,
    },
}

fn request_id<'de, D: serde::Deserializer<'de>>(
    input: D,
) -> Result<oraclemcp_core::StoreId, D::Error> {
    let value = String::deserialize(input)?;
    oraclemcp_core::StoreId::from_safe_segment(value.trim())
        .map_err(|_| serde::de::Error::custom("change_request_id must be one valid request ID"))
}

fn refused(category: ReasonCategory) -> ErrorEnvelope {
    ErrorEnvelope::new(ErrorClass::PolicyDenied, category.meaning())
        .with_structured_reason(StructuredReason::new(category))
        .with_statement_outcome(StatementOutcome::NotStarted)
}

fn changed_destination() -> ErrorEnvelope {
    oraclemcp_guard::impact_binding::DecisiveRevalidationRefusal::Changed {
        field: DecisiveField::ExecutionIdentity,
    }
    .into_envelope()
}

fn authenticated_material(
    ctx: &DbToolCtx<'_>,
    action: &str,
    confirm: Option<&str>,
) -> Result<Option<GrantMaterial>, ErrorEnvelope> {
    confirm
        .map(|token| {
            let level = OperatingLevel::Ddl;
            let reference =
                verify_execute_grant_reference(token, ctx.grant_binding, ctx.active_profile, level)
                    .ok_or_else(|| {
                        confirmation_grant_error(
                            ExecGrantError::Unknown,
                            TOOL,
                            "preview the change request again",
                        )
                    })?;
            reference
                .approved_material(
                    ctx.execute_grants,
                    ctx.grant_binding,
                    level,
                    &ActionEnvelopeV1::statement_digest(action),
                )
                .map_err(|e| confirmation_grant_error(e, TOOL, "preview the change request again"))
        })
        .transpose()
        .map_err(|error| error.with_statement_outcome(StatementOutcome::NotStarted))
}

async fn preflight_destination(
    ctx: &DbToolCtx<'_>,
    approved: Option<&GrantMaterial>,
) -> Result<[u8; 32], ErrorEnvelope> {
    let identity = impact_grants::read_execution_identity(ctx.cx, ctx.conn).await?;
    if approved.is_some_and(|grant| !grant.matches_execution_identity(identity)) {
        return Err(changed_destination());
    }
    Ok(identity)
}

fn require_same_destination(
    binding: &oraclemcp_guard::ImpactBindingV1,
    identity: [u8; 32],
) -> Result<(), ErrorEnvelope> {
    match binding
        .decisive
        .action_fields
        .get(&DecisiveField::ExecutionIdentity)
    {
        Some(FieldStatus::Computed { value }) if *value == identity => Ok(()),
        Some(FieldStatus::Computed { .. }) => Err(changed_destination()),
        _ => Err(impact_grants::execution_identity_unavailable()),
    }
}

fn unavailable(message: impl std::fmt::Display) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::ImpactDecisiveUnavailable,
        format!("edition evidence unavailable: {message}"),
    )
    .with_statement_outcome(StatementOutcome::NotStarted)
}

fn catalog_error(error: DbError) -> ErrorEnvelope {
    if matches!(error, DbError::Refused(_)) || error.is_uncertain_session_state() {
        return error.into_envelope();
    }
    unavailable(error)
}

fn journal_error(error: EditionJournalError) -> ErrorEnvelope {
    if matches!(error, EditionJournalError::ReconciliationRequired) {
        return reconcile::blocked("its result is unknown");
    }
    unavailable(error)
}

/// The confirmation an agent receives covers the ordinary DDL and the edition
/// request around it, so the profile's impact policy applies to both.
fn approve<'a>(
    require_impact: bool,
    material: &'a GrantMaterial,
    impact: &'a oraclemcp_guard::ImpactV1,
) -> Result<DecisiveApproval<'a>, ErrorEnvelope> {
    DecisiveApproval::check_fields(material, &impact.binding, OPEN_FIELDS)?
        .with_advisory(require_impact, impact)
}

/// Tell the caller the same outcome that the journal records.
fn failed_as(
    error: ErrorEnvelope,
    outcome: StatementOutcome,
) -> (Result<Value, ErrorEnvelope>, StatementOutcome) {
    (Err(error.with_statement_outcome(outcome)), outcome)
}

/// Every path that sent a statement names its outcome, so an error without
/// one comes from before that.
fn name_outcome(error: ErrorEnvelope) -> ErrorEnvelope {
    let outcome = error
        .statement_outcome
        .unwrap_or(StatementOutcome::NotStarted);
    error.with_statement_outcome(outcome)
}

fn disclose_coverage(mut preview: Value, approval: &DecisiveApproval<'_>) -> Value {
    if let Some(coverage) = &approval.strict_impact {
        preview["strict_impact"] = json!(coverage);
    }
    preview
}

fn record_open(
    store: &ChangeProposalStore,
    profile: &ConnectionProfile,
    intent: &EditionOperationIntent,
    lane: &EditionConnectionState,
) -> Result<oraclemcp_core::change_proposal::EditionProposalView, ErrorEnvelope> {
    let after = &intent.expected_postcondition;
    let request = EditionProposalCreateRequest {
        profile: profile.name.clone(),
        base_edition: format!("\"{}\"", after.parent_edition),
        child_edition: format!("\"{}\"", after.child_edition),
        objects: Vec::new(),
        coordination_scope: after.database.coordination_scope(),
    };
    store
        .finish_edition_open(request, profile, intent, lane.clone())
        .map_err(store_error)
}

fn store_error(error: ChangeProposalError) -> ErrorEnvelope {
    match error {
        ChangeProposalError::OpenRequestConflict { .. } => {
            let mut err = refused(ReasonCategory::EditionCrConflict);
            err.message = error.to_string();
            err
        }
        ChangeProposalError::UnknownEditionProposal => ErrorEnvelope::new(
            ErrorClass::ObjectNotFound,
            "unknown change request on the active profile",
        ),
        _ => unavailable(error),
    }
}

fn check_open_conflict(
    store: &ChangeProposalStore,
    before: &EditionStateSnapshot,
) -> Result<(), ErrorEnvelope> {
    if let Some(conflict) = store
        .open_conflict(&before.database, &before.parent_edition)
        .map_err(store_error)?
    {
        return Err(store_error(ChangeProposalError::OpenRequestConflict {
            proposal_id: conflict.proposal_id,
            rule: conflict.rule,
        }));
    }
    Ok(())
}

fn check_open_profile(
    profile: &ConnectionProfile,
    level: &SessionLevelState,
) -> Result<(), ErrorEnvelope> {
    if profile.protected() || level.is_protected() {
        return Err(refused(ReasonCategory::EditionCrProtected));
    }
    if !profile.edition_change_requests() {
        return Err(refused(ReasonCategory::EditionCrNotEnabled));
    }
    if profile.max_level() < OperatingLevel::Ddl || level.effective_level() < OperatingLevel::Ddl {
        return Err(refused(ReasonCategory::EditionCrLevel));
    }
    Ok(())
}

pub(super) async fn handle(
    ctx: DbToolCtx<'_>,
    lease: Option<&ProfileGenerationLease>,
    owner: Option<&oraclemcp_core::ServiceOwner>,
    staging: Option<&StagingAccess>,
    args: Value,
) -> Result<Value, ErrorEnvelope> {
    let request = parse_args::<Request>(TOOL, args)?;
    let lease = lease.ok_or_else(|| refused(ReasonCategory::EditionCrNotEnabled))?;
    let profile = lease
        .config()
        .and_then(|cfg| cfg.profile(lease.profile()))
        .ok_or_else(|| refused(ReasonCategory::EditionCrNotEnabled))?;
    if matches!(request, Request::Open { .. } | Request::Stage { .. }) {
        check_open_profile(profile, ctx.session)?;
    }
    if !lease.edition_change_requests_enabled() {
        return Err(refused(ReasonCategory::EditionCrNotEnabled));
    }
    let owner = owner.ok_or_else(|| unavailable("no service state owner"))?;
    let store = ChangeProposalStore::open_with_owner(owner.clone()).map_err(store_error)?;
    match request {
        Request::Status { change_request_id } => {
            let proposal = store
                .edition_proposal(change_request_id.as_str())
                .map_err(store_error)?;
            if proposal.profile != profile.name || proposal.opened_on.is_none() {
                return Err(store_error(ChangeProposalError::UnknownEditionProposal));
            }
            Ok(
                json!({"change_request_id": proposal.proposal_id, "request": proposal.view(), "opened_on": proposal.opened_on,
                       "staged_objects":proposal.staged_objects,
                       "changed_objects":proposal.staged_objects.iter().filter(|o|o.changed()).collect::<Vec<_>>()}),
            )
        }
        Request::Stage {
            change_request_id,
            source_code,
            confirm,
        } => {
            let staging = staging.ok_or_else(|| refused(ReasonCategory::StagingLaneUnavailable))?;
            Box::pin(staging.stage(
                ctx,
                lease,
                profile,
                owner,
                &store,
                change_request_id.as_str(),
                &source_code,
                confirm.as_deref(),
            ))
            .await
            .map_err(name_outcome)
        }
        Request::Open {
            base_edition,
            child_edition,
            confirm,
        } => {
            let journal =
                EditionOperationJournal::open_with_owner(owner.clone()).map_err(unavailable)?;
            Box::pin(open(
                ctx,
                lease,
                profile,
                &store,
                &journal,
                &base_edition,
                &child_edition,
                confirm.as_deref(),
            ))
            .await
            .map_err(name_outcome)
        }
    }
}

fn edition_argument(input: &str, field: &str) -> Result<String, ErrorEnvelope> {
    let input = input.trim();
    let name = normalize_dictionary_identifier(input, field)?;
    if name.len() > 128 || name.contains('"') || name.chars().any(char::is_control) {
        return Err(invalid_args(format!(
            "{field} is not a valid edition identifier"
        )));
    }
    if !input.starts_with('"') {
        let mut chars = name.chars();
        if !chars.next().is_some_and(char::is_alphabetic)
            || !chars.all(|c| c.is_alphanumeric() || matches!(c, '_' | '$' | '#'))
        {
            return Err(invalid_args(format!(
                "{field} must be one Oracle identifier"
            )));
        }
    }
    Ok(name)
}

fn lifecycle_names(base: &str, child: &str) -> Result<(String, String, String), ErrorEnvelope> {
    let parent = edition_argument(base, "base_edition")?;
    let child = edition_argument(child, "child_edition")?;
    if parent == child {
        return Err(invalid_args("parent and child editions must be distinct"));
    }
    let sql = format!("CREATE EDITION \"{child}\" AS CHILD OF \"{parent}\"");
    Ok((parent, child, sql))
}

async fn observe_branch(
    cx: &Cx,
    conn: &dyn OracleConnection,
    state: &EditionConnectionState,
    parent: &str,
    child: &str,
) -> Result<(EditionStateSnapshot, Option<String>), ErrorEnvelope> {
    let rows = read_edition_branch(cx, conn, parent, child)
        .await
        .map_err(catalog_error)?;
    let base = rows.iter().find(|r| r.edition_name == parent);
    let actual = rows.iter().find(|r| r.edition_name == child);
    let sibling = rows
        .iter()
        .find(|r| r.parent_edition.as_deref() == Some(parent) && r.edition_name != child);
    let snapshot = EditionStateSnapshot {
        database: DatabaseIdentity::from(state),
        parent_edition: parent.into(),
        parent_exists: base.is_some(),
        parent_usable: base.is_some_and(|r| r.usable),
        default_edition: state.database_default.clone(),
        child_edition: child.into(),
        child_exists: actual.is_some(),
        child_usable: actual.is_some_and(|r| r.usable),
        child_parent: actual.and_then(|r| r.parent_edition.clone()),
        object_hashes: Default::default(),
    };
    Ok((snapshot, sibling.map(|r| r.edition_name.clone())))
}

fn commitment<T: serde::Serialize>(value: &T) -> Result<FieldStatus<[u8; 32]>, ErrorEnvelope> {
    let bytes = serde_json::to_vec(value).map_err(unavailable)?;
    use sha2::Digest;
    Ok(FieldStatus::Computed {
        value: sha2::Sha256::digest(bytes).into(),
    })
}

/// Read before each lifecycle check. SQL is asynchronous, while the journal
/// consumes an observation synchronously under its reconciliation lock.
struct LifecycleProbe {
    lane: EditionConnectionState,
    snapshot: EditionStateSnapshot,
    prior_execution: PriorExecutionEvidence,
}

impl LifecycleProbe {
    async fn read(
        cx: &Cx,
        conn: &dyn OracleConnection,
        parent: &str,
        child: &str,
    ) -> Result<Self, ErrorEnvelope> {
        let lane = read_edition_connection_state(cx, conn)
            .await
            .map_err(catalog_error)?;
        let (snapshot, sibling) = observe_branch(cx, conn, &lane, parent, child).await?;
        if sibling.is_some() {
            return Err(refused(ReasonCategory::EditionCrConflict));
        }
        Ok(Self {
            lane,
            snapshot,
            prior_execution: PriorExecutionEvidence::MayStillBeExecuting,
        })
    }
}

impl EditionStateProbe for LifecycleProbe {
    fn observe(
        &self,
        intent: &EditionOperationIntent,
    ) -> Result<EditionStateObservation, EditionJournalError> {
        let expected = &intent.expected_postcondition;
        // Once the edition is gone, so is every object staged in it.
        let whole_edition = matches!(
            intent.kind,
            EditionOperationKind::Open | EditionOperationKind::Retire
        ) && expected.object_hashes.is_empty()
            || intent.kind == EditionOperationKind::Stage && !self.snapshot.child_exists;
        if !whole_edition
            || expected.database != self.snapshot.database
            || expected.parent_edition != self.snapshot.parent_edition
            || expected.child_edition != self.snapshot.child_edition
        {
            return Err(EditionJournalError::Invalid(
                "catalog observation is for a different operation scope".into(),
            ));
        }
        Ok(EditionStateObservation {
            snapshot: self.snapshot.clone(),
            prior_execution: self.prior_execution,
        })
    }
}

// An empty request is legal. Establish that at least one admitted code kind is
// enabled for this owner. Stage separately proves the precise target owner/type.
#[derive(Debug, PartialEq, Eq, serde::Serialize)]
struct EnabledEditionType {
    owner: String,
    object_type: String,
}

async fn open_editions_proof(
    cx: &Cx,
    conn: &dyn OracleConnection,
    owner: &str,
) -> Result<EnabledEditionType, ErrorEnvelope> {
    let caps = oraclemcp_db::probe_editions_catalog(cx, conn).await;
    for kind in [
        "PROCEDURE",
        "FUNCTION",
        "PACKAGE",
        "SYNONYM",
        "TRIGGER",
        "TYPE",
        "VIEW",
    ] {
        let proof = oraclemcp_db::probe_editions_enabled(cx, conn, &caps, owner, kind).await;
        if proof.is_proven() {
            return Ok(EnabledEditionType {
                owner: proof.owner,
                object_type: proof.object_type,
            });
        }
        if proof.owner_enabled != oraclemcp_db::EditionsProofStatus::Proven || kind == "VIEW" {
            return Err(proof.refusal_envelope());
        }
    }
    Err(refused(ReasonCategory::EditionsNotEnabled))
}

#[allow(clippy::too_many_arguments)]
async fn open(
    ctx: DbToolCtx<'_>,
    lease: &ProfileGenerationLease,
    profile: &ConnectionProfile,
    store: &ChangeProposalStore,
    journal: &EditionOperationJournal,
    base: &str,
    child: &str,
    confirm: Option<&str>,
) -> Result<Value, ErrorEnvelope> {
    let (parent, child, sql) = lifecycle_names(base, child)?;
    let action = format!("oracle_change_request/open/{sql}");
    let approved = authenticated_material(&ctx, &action, confirm)?;
    let destination = preflight_destination(&ctx, approved.as_ref()).await?;
    let lane = read_edition_connection_state(ctx.cx, ctx.conn)
        .await
        .map_err(catalog_error)?;
    let settled =
        reconcile::settle_opens(ctx.cx, ctx.conn, ctx.audit, &lane, profile, store, journal)
            .await?;
    if let Some(request) = settled
        .into_iter()
        .find(|r| r.child_edition == child && r.parent_edition == parent)
    {
        return Ok(json!({
            "action": "open", "applied": true, "status": "open", "reconciled": true,
            "change_request_id": request.proposal_id, "request": request, "opened_on": lane,
        }));
    }
    if lane.database_default != parent {
        return Err(refused(ReasonCategory::DefaultNotBase));
    }
    let (before, sibling) = observe_branch(ctx.cx, ctx.conn, &lane, &parent, &child).await?;
    check_open_conflict(store, &before)?;
    if before.child_exists || sibling.is_some() {
        let mut err = refused(ReasonCategory::EditionCrConflict);
        err.message = "Oracle edition name is occupied or the parent already has a child".into();
        return Err(err);
    }
    if !before.parent_usable {
        return Err(unavailable(
            "base edition does not have a usable catalog row",
        ));
    }
    let enabled = open_editions_proof(ctx.cx, ctx.conn, &lane.current_schema).await?;
    let request = ddl_closure::W12DdlTriggerRequest::new(
        ddl_closure::W12DdlEvent::CreateEdition,
        "SYS",
        &child,
        &lane.container_name,
    )
    .map_err(ddl_closure::W12DdlTriggerRefusal::into_envelope)?;
    let trigger = ddl_closure::collect_ddl_trigger_proof(ctx.cx, ctx.conn, &request)
        .await
        .map_err(ddl_closure::W12DdlTriggerRefusal::into_envelope)?;
    // The ordinary SQL confirmation stays inside this call. Agents only receive
    // the outer confirmation that also binds the edition request and its scope.
    let sql_grants = ExecGrantStore::new();
    let inner = DbToolCtx {
        execute_grants: &sql_grants,
        registered_action: crate::registry::approval_action(TOOL),
        ..ctx.clone()
    };
    let mut execute = ddl_execute_args(sql.clone(), None, None);
    let proof = compile_parse_closure::prepare(
        ctx.profile_classifier,
        ctx.cx,
        ctx.conn,
        ctx.catalog_cache,
        ctx.session,
        &sql,
    )
    .await;
    let ordinary = Box::pin(preview_sql(
        &PreviewSqlArgs::from(&execute),
        ctx.session,
        &sql_grants,
        inner.fact_probe(),
        &proof,
        None,
    ))
    .await?;
    let Some(sql_token) = ordinary
        .pointer("/execute_confirmation/confirm")
        .and_then(Value::as_str)
    else {
        return Err(refused(ReasonCategory::PolicyDenied));
    };
    let mut impact: oraclemcp_guard::ImpactV1 =
        serde_json::from_value(ordinary["impact"].clone()).map_err(unavailable)?;
    let binding = &mut impact.binding;
    require_same_destination(binding, destination)?;
    binding.decisive.envelope_digest = commitment(&(&action, &binding.decisive.envelope_digest))?;
    binding.decisive.db_identity = FieldStatus::Computed {
        value: oraclemcp_guard::impact_binding::DbIdentity {
            dbid: lane.pdb.dbid.parse().map_err(unavailable)?,
            con_uid: lane.pdb.con_uid.parse().map_err(unavailable)?,
        },
    };
    binding.decisive.action_fields.insert(
        DecisiveField::DefaultEqualsBase,
        commitment(&(&parent, &lane.database_default))?,
    );
    binding
        .decisive
        .action_fields
        .insert(DecisiveField::ServiceEditions, commitment(&lane)?);
    binding
        .decisive
        .action_fields
        .insert(DecisiveField::EditionParentage, commitment(&before)?);
    binding
        .decisive
        .action_fields
        .insert(DecisiveField::EditionExposure, commitment(&enabled)?);
    trigger.bind_into(binding);
    let binding = &impact.binding;
    let material = GrantMaterial::new(&action, binding).map_err(unavailable)?;
    let approval = approve(
        ctx.profile_classifier.preview_policy().require_impact,
        &material,
        &impact,
    )?;
    let Some(confirm) = confirm else {
        let token = issue_confirmation_grant(
            ctx.execute_grants,
            ctx.grant_binding,
            ctx.active_profile,
            &approval,
            OperatingLevel::Ddl,
        );
        let response = json!({"action":"open","status":"preview","base_edition":parent,"child_edition":child,
            "database":before.database,"editions":lane,"service_initial_edition":lane.service_initial_edition(),"impact":impact,"confirm":token});
        return Ok(disclose_coverage(response, &approval));
    };
    consume_confirmation_grant(ConfirmationGrantRequest {
        approval: &approval,
        required_level: OperatingLevel::Ddl,
        active_profile: ctx.active_profile,
        grants: ctx.execute_grants,
        binding: ctx.grant_binding,
        confirm: Some(confirm),
        challenge_message: "a current edition preview is required",
        suggested_tool: TOOL,
        next_step: "preview this change request again",
    })?;
    let operation =
        oraclemcp_core::StoreId::content_hashed("open", &[confirm]).map_err(unavailable)?;
    let proposal =
        oraclemcp_core::StoreId::content_hashed("edition", &[confirm]).map_err(unavailable)?;
    let mut after = before.clone();
    after.child_exists = true;
    after.child_usable = true;
    after.child_parent = Some(parent.clone());
    let intent = EditionOperationIntent {
        operation_id: operation.as_str().to_owned(),
        kind: EditionOperationKind::Open,
        proposal_id: proposal.as_str().to_owned(),
        proposal_revision: 0,
        precondition_digest: before.digest().map_err(unavailable)?,
        expected_postcondition: after.clone(),
        started_at: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(unavailable)?
            .as_secs(),
        profile: profile.name.clone(),
        session: read_edition_operation_session(ctx.cx, ctx.conn)
            .await
            .map_err(catalog_error)?,
        staged_object: None,
    };
    let prepared = journal.prepare(intent.clone()).map_err(journal_error)?;
    execute.confirm = Some(sql_token.to_owned());
    let (result, _) = journal
        .execute(prepared, || async {
            let ready = async {
                if !lease.edition_change_requests_enabled() {
                    return Err(refused(ReasonCategory::EditionCrNotEnabled));
                }
                if impact_grants::read_execution_identity(ctx.cx, ctx.conn).await? != destination {
                    return Err(changed_destination());
                }
                let probe = LifecycleProbe::read(ctx.cx, ctx.conn, &parent, &child).await?;
                if probe.lane != lane
                    || probe.observe(&intent).map_err(unavailable)?.snapshot != before
                    || open_editions_proof(ctx.cx, ctx.conn, &lane.current_schema).await? != enabled
                {
                    return Err(repreview_required());
                }
                check_open_conflict(store, &before)?;
                ddl_closure::recheck_before_execute(ctx.cx, ctx.conn, binding, &request)
                    .await
                    .map_err(ddl_closure::W12DdlTriggerRecheckFailure::into_envelope)?;
                ctx.request_budget
                    .enforce(ctx.cx)
                    .map_err(DbError::into_envelope)
            }
            .await;

            if let Err(error) = ready {
                return failed_as(error, StatementOutcome::NotStarted);
            }
            if let Err(error) = Box::pin(execute_sql(inner, TOOL, execute)).await {
                let unchanged = async {
                    let probe = LifecycleProbe::read(ctx.cx, ctx.conn, &parent, &child).await?;
                    Ok(probe.lane == lane && probe.snapshot == before)
                };
                let (error, outcome) = reconcile::settle_error(
                    ctx.cx,
                    ctx.conn,
                    ctx.quarantine,
                    error,
                    intent.session.as_ref(),
                    unchanged,
                )
                .await;
                return failed_as(error, outcome);
            }

            let finalized = async {
                let probe = LifecycleProbe::read(ctx.cx, ctx.conn, &parent, &child).await?;
                if probe.lane != lane
                    || probe.observe(&intent).map_err(unavailable)?.snapshot != after
                {
                    return Err(unavailable(
                        "the acknowledged CREATE has a different catalog postcondition",
                    ));
                }
                let created = record_open(store, profile, &intent, &lane)?;
                Ok(json!({
                    "action": "open", "applied": true, "status": "open",
                    "change_request_id": created.proposal_id, "request": created, "opened_on": lane,
                }))
            }
            .await;
            match finalized {
                Ok(value) => (Ok(value), StatementOutcome::Committed),
                Err(error) => failed_as(error, StatementOutcome::DdlOutcomeUnknown),
            }
        })
        .await
        .map_err(|error| {
            ErrorEnvelope::new(
                ErrorClass::Internal,
                format!("edition journal requires reconciliation: {error}"),
            )
            .with_statement_outcome(StatementOutcome::DdlOutcomeUnknown)
        })?;
    result
}

#[cfg(test)]
mod tests;
