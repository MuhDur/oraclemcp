use super::source::{MAX_SOURCE_LINES, StageTarget, stage_target};
use super::*;
use std::collections::BTreeMap;

use oraclemcp_core::change_proposal::{
    EditionObjectKindV1, EditionObjectName, EditionObjectState, EditionProposal, EditionStageObject,
};
use oraclemcp_core::lane::{
    EditionStagingLanes, EditionStagingPurpose, EditionStagingRequest,
    assert_pinned_edition_unchanged,
};

pub type StageOptions = dyn Fn(&ProfileGenerationLease) -> Result<oraclemcp_db::OracleConnectOptions, DbError>
    + Send
    + Sync;

pub(in crate::dispatch) struct StagingAccess {
    lanes: EditionStagingLanes,
    options: Arc<StageOptions>,
}

impl StagingAccess {
    pub(in crate::dispatch) async fn close(&self, cx: &Cx) {
        self.lanes.dispose_quarantined_transports(cx).await;
    }

    pub(in crate::dispatch) fn new(
        admission: Arc<oraclemcp_core::AdmissionController>,
        options: Arc<StageOptions>,
    ) -> Self {
        Self {
            lanes: EditionStagingLanes::new(admission),
            options,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) async fn stage(
        &self,
        ctx: DbToolCtx<'_>,
        lease: &ProfileGenerationLease,
        profile: &ConnectionProfile,
        owner: &oraclemcp_core::ServiceOwner,
        store: &ChangeProposalStore,
        id: &str,
        source: &str,
        confirm: Option<&str>,
    ) -> Result<Value, ErrorEnvelope> {
        let proposal = store.edition_proposal(id).map_err(store_error)?;
        if proposal.profile != profile.name || proposal.opened_on.is_none() {
            return Err(store_error(ChangeProposalError::UnknownEditionProposal));
        }
        if !proposal
            .status
            .permits(oraclemcp_core::change_proposal::ChangeRequestState::Staged)
        {
            return Err(refused(ReasonCategory::EditionCrConflict));
        }
        let source_digest = oraclemcp_audit::sha256_hex(source.as_bytes());
        let action = format!(
            "oracle_change_request/stage/{}/{}/{}",
            proposal.proposal_id, proposal.proposal_revision, source_digest
        );
        let approved = authenticated_material(&ctx, &action, confirm)?;
        // An earlier session that is still connected cannot be proven over.
        if self.lanes.quarantined_connections() > 0 {
            self.lanes.dispose_quarantined_transports(ctx.cx).await;
        }
        let submission = StageSubmission {
            source,
            source_digest,
            action,
            confirm,
            approved,
        };
        let pinned = read_edition_connection_state(ctx.cx, ctx.conn)
            .await
            .map_err(catalog_error)?;
        if proposal.database_identity.as_ref() != Some(&DatabaseIdentity::from(&pinned))
            || pinned.database_default != proposal.parent_edition
        {
            return Err(repreview_required());
        }
        let target = stage_target(source, &pinned.current_schema)?;
        proposal
            .check_stage_target(&target.owner, &target.name, target.kind)
            .map_err(store_error)?;
        let options = (self.options)(lease).map_err(DbError::into_envelope)?;
        let request = EditionStagingRequest {
            change_request_id: id,
            child_edition: &proposal.child_edition,
            purpose: EditionStagingPurpose::Stage,
            profile,
            resolved_options: &options,
            subject: &ctx.grant_binding.subject_id,
        };
        let parent = ParentSession {
            conn: ctx.conn,
            edition: &pinned.current_edition,
        };
        let result = self
            .lanes
            .run(ctx.cx, request, async |cx, cap, conn| {
                let backstop = ReadOnlyBackstop::new();
                let checkpoints = CheckpointWorkspace::new();
                let catalog = OracleCatalogResolverCache::default();
                let (outcome, uncertain) = observe_session(conn, async |conn, quarantine| {
                    let child = DbToolCtx {
                        cx,
                        conn,
                        quarantine,
                        read_only_backstop: &backstop,
                        checkpoints: &checkpoints,
                        catalog_cache: &catalog,
                        current_schema: Some(&pinned.current_schema),
                        ..ctx.clone()
                    };
                    target
                        .stage_on_child(
                            child,
                            lease,
                            owner,
                            store,
                            &proposal,
                            cap.child_edition(),
                            &parent,
                            submission,
                        )
                        .await
                })
                .await;
                if uncertain {
                    cap.retain_in_quarantine();
                }
                outcome.map_err(|error| DbError::Refused(Box::new(error)))
            })
            .await;
        if let Err(error) =
            assert_pinned_edition_unchanged(ctx.cx, ctx.conn, &pinned.current_edition).await
        {
            return Err(error.with_statement_outcome(stage_outcome(&result)));
        }
        result
    }
}

/// What is known about the staged DDL when a later check replaces its result.
fn stage_outcome(result: &Result<Value, ErrorEnvelope>) -> StatementOutcome {
    match result {
        Ok(response) if response["applied"] == true => StatementOutcome::Committed,
        Ok(_) => StatementOutcome::NotStarted,
        // A lane that never opened reports no outcome and sent nothing.
        Err(error) => error
            .statement_outcome
            .unwrap_or(StatementOutcome::NotStarted),
    }
}

/// Run `body` on one session and report whether that session is still usable.
/// Many readers turn a lost connection into a plain refusal, so its state has
/// to be observed where the error arises.
async fn observe_session<T>(
    conn: &dyn OracleConnection,
    body: impl AsyncFnOnce(&dyn OracleConnection, &SyncMutex<Option<ConnectionQuarantine>>) -> T,
) -> (T, bool) {
    let quarantine = SyncMutex::new(None);
    let observed = ReadUncertaintyConn {
        inner: conn,
        quarantine: Some(&quarantine),
        provenance: ReadQueryProvenance::ServerRead,
    };
    let result = body(&observed, &quarantine).await;
    let uncertain = quarantine.lock().map_or(true, |state| state.is_some());
    (result, uncertain)
}

/// The session outside the lane. It shows what the child edition inherits.
struct ParentSession<'a> {
    conn: &'a dyn OracleConnection,
    edition: &'a str,
}

struct StageSubmission<'a> {
    source: &'a str,
    source_digest: String,
    action: String,
    confirm: Option<&'a str>,
    approved: Option<GrantMaterial>,
}

fn dictionary_row<'a>(
    rows: &'a [OracleRow],
    purpose: &str,
) -> Result<&'a OracleRow, ErrorEnvelope> {
    match rows {
        [row] => Ok(row),
        _ => Err(unavailable(format!(
            "expected one {purpose} row, observed {}",
            rows.len()
        ))),
    }
}

/// Keep column names and NULL distinct from empty strings. The version-specific
/// setting names are part of the digest, so a newly added column is bound too.
fn row_values(rows: &[OracleRow]) -> Result<Vec<BTreeMap<String, Option<String>>>, ErrorEnvelope> {
    rows.iter()
        .map(|row| {
            let mut values = BTreeMap::new();
            for (name, cell) in &row.columns {
                if cell.bytes.is_some()
                    || cell.structured.is_some()
                    || cell.nested_result.is_some()
                    || cell
                        .source_length
                        .is_some_and(|n| cell.value.as_ref().is_none_or(|v| v.len() < n))
                {
                    return Err(unavailable(
                        "stage catalog returned a truncated or unsupported scalar",
                    ));
                }
                if values
                    .insert(name.to_ascii_uppercase(), cell.value.clone())
                    .is_some()
                {
                    return Err(unavailable("ambiguous stage catalog column"));
                }
            }
            Ok(values)
        })
        .collect()
}

impl StageTarget {
    fn journal_key(&self) -> Result<String, ErrorEnvelope> {
        let scope =
            serde_json::to_vec(&(&self.owner, &self.name, self.kind)).map_err(unavailable)?;
        Ok(oraclemcp_audit::sha256_hex(&scope))
    }

    /// Settle the one stage whose answer never arrived. Its object is read in
    /// this child edition, whichever object the current request concerns.
    async fn settle_stage(
        ctx: &DbToolCtx<'_>,
        journal: &EditionOperationJournal,
        record: &oraclemcp_core::edition_journal::EditionOperationRecord,
        proposal: &EditionProposal,
        branch: &EditionStateSnapshot,
    ) -> Result<(), ErrorEnvelope> {
        reconcile::require_idle(record)?;
        if reconcile::release_unsent(ctx.audit, journal, record)? {
            return Ok(());
        }
        let intent = &record.intent;
        let Some(object) = intent
            .staged_object
            .as_ref()
            .filter(|_| intent.proposal_id == proposal.proposal_id)
        else {
            return Err(reconcile::blocked(&format!(
                "it belongs to change request {}",
                intent.proposal_id
            )));
        };
        let ended = reconcile::call_has_ended(ctx.cx, ctx.conn, record).await?;
        let target = Self {
            kind: object.kind,
            owner: object.owner.clone(),
            name: object.name.clone(),
            synonym_for: None,
        };
        let live = target.effective(ctx.cx, ctx.conn).await.map_err(|error| {
            reconcile::blocked(&format!("{object} cannot be read: {}", error.message))
        })?;
        // Only acknowledged DDL leaves a receipt.
        let receipt = proposal
            .staged_objects
            .iter()
            .find(|e| e.applied_operation == intent.operation_id);
        let probe = StageStateProbe {
            branch,
            object_key: &target.journal_key()?,
            live: live.as_ref(),
            receipt,
            prior_execution: if ended || receipt.is_some() {
                PriorExecutionEvidence::ProvenQuiescent
            } else {
                PriorExecutionEvidence::MayStillBeExecuting
            },
        };
        let evidence = collect_read_audit_db_evidence(ctx.cx, ctx.audit.auditor, ctx.conn).await?;
        reconcile::settle(
            ctx.audit,
            evidence.as_ref(),
            journal,
            record,
            &object.to_string(),
            &probe,
        )
        .map(drop)
    }

    async fn prove_enabled(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
    ) -> Result<(), ErrorEnvelope> {
        let caps = oraclemcp_db::probe_editions_catalog(cx, conn).await;
        let kind = self
            .kind
            .dictionary_type()
            .strip_suffix(" BODY")
            .unwrap_or(self.kind.dictionary_type());
        let proof = oraclemcp_db::probe_editions_enabled(cx, conn, &caps, &self.owner, kind).await;
        if !proof.is_proven() {
            return Err(proof.refusal_envelope());
        }
        self.assert_no_table_dependents(cx, conn).await
    }

    #[allow(clippy::too_many_arguments)]
    async fn stage_on_child(
        &self,
        ctx: DbToolCtx<'_>,
        lease: &ProfileGenerationLease,
        owner: &oraclemcp_core::ServiceOwner,
        store: &ChangeProposalStore,
        proposal: &EditionProposal,
        child: &str,
        parent: &ParentSession<'_>,
        submission: StageSubmission<'_>,
    ) -> Result<Value, ErrorEnvelope> {
        let StageSubmission {
            source,
            source_digest,
            action,
            confirm,
            approved,
        } = submission;
        let destination = preflight_destination(&ctx, approved.as_ref()).await?;
        let lane = read_edition_connection_state(ctx.cx, ctx.conn)
            .await
            .map_err(catalog_error)?;
        let (branch, sibling) =
            observe_branch(ctx.cx, ctx.conn, &lane, &proposal.parent_edition, child).await?;
        if proposal.database_identity.as_ref() != Some(&branch.database)
            || lane.database_default != proposal.parent_edition
            || lane.current_edition != child
            || lane.session_edition != child
            || Some(lane.current_schema.as_str()) != ctx.current_schema
            || !branch.child_usable
            || !branch.parent_usable
            || branch.child_parent.as_ref() != Some(&proposal.parent_edition)
            || sibling.is_some()
        {
            return Err(repreview_required());
        }
        let key = self.journal_key()?;
        let journal =
            EditionOperationJournal::open_with_owner(owner.clone()).map_err(unavailable)?;
        let unsettled = journal
            .unresolved()
            .map_err(unavailable)?
            .into_iter()
            .find(|r| r.intent.expected_postcondition.database == branch.database);
        if let Some(record) = &unsettled {
            Self::settle_stage(&ctx, &journal, record, proposal, &branch).await?;
        }
        self.prove_enabled(ctx.cx, ctx.conn).await?;
        if self.kind == EditionObjectKindV1::PrivateSynonym {
            let (owner, name) = self
                .synonym_for
                .as_ref()
                .ok_or_else(|| invalid_args("the synonym names no target"))?;
            // The same chain has to be readable once the synonym exists.
            let chain =
                oraclemcp_db::catalog_facts::planned_synonym_chain(ctx.cx, ctx.conn, owner, name)
                    .await
                    .map_err(|why| {
                        unavailable(format!("synonym target {owner}.{name}: {why:?}"))
                    })?;
            if chain
                .iter()
                .any(|(owner, name, _)| (owner, name) == (&self.owner, &self.name))
            {
                return Err(invalid_args("the synonym would name itself"));
            }
        }
        let prior = self.effective(ctx.cx, ctx.conn).await?;
        let previous = proposal
            .staged_objects
            .iter()
            .find(|e| e.owner == self.owner && e.name == self.name && e.kind == self.kind);
        // The child may hold an object that no recorded stage put there: Oracle
        // copies an invalidated dependent when it compiles it, and an earlier
        // stage may have lost its answer. The approval below names that object;
        // what it replaces for good is still the one in the parent edition.
        let base = match previous {
            Some(entry) => entry.base.clone(),
            None if parent.edition == proposal.parent_edition => {
                self.effective(ctx.cx, parent.conn).await?
            }
            None => {
                return Err(unavailable(format!(
                    "this profile's session works in edition \"{}\", not in the parent edition \"{}\"",
                    parent.edition, proposal.parent_edition
                ))
                .with_next_step(
                    "remove session_identity.edition from the profile, or set it to the parent edition",
                ));
            }
        };
        let trigger_request = ddl_closure::W12DdlTriggerRequest::new(
            ddl_closure::W12DdlEvent::CreateOrReplace {
                kind: self.kind.dictionary_type().into(),
            },
            &self.owner,
            &self.name,
            &lane.container_name,
        )
        .map_err(ddl_closure::W12DdlTriggerRefusal::into_envelope)?;
        let trigger = ddl_closure::collect_ddl_trigger_proof(ctx.cx, ctx.conn, &trigger_request)
            .await
            .map_err(ddl_closure::W12DdlTriggerRefusal::into_envelope)?;
        let private_grants = ExecGrantStore::new();
        let inner = DbToolCtx {
            execute_grants: &private_grants,
            ..ctx.clone()
        };
        let ddl = |confirm: Option<String>| CreateOrReplaceArgs {
            source_code: Some(source.to_owned()),
            execute: confirm.is_some(),
            confirm,
            include_errors: Some(true),
            timeout_seconds: None,
        };
        let ordinary = Box::pin(create_or_replace(
            inner.clone(),
            "oracle_create_or_replace",
            ddl(None),
        ))
        .await?;
        let token = ordinary
            .pointer("/confirmation/confirm")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                let mut error = refused(ReasonCategory::PolicyDenied);
                if let Some(reason) = ordinary["reason"].as_str() {
                    error.message = format!("the definition is not admissible: {reason}");
                }
                error
            })?;
        let mut impact: oraclemcp_guard::ImpactV1 =
            serde_json::from_value(ordinary["impact"].clone()).map_err(unavailable)?;
        let binding = &mut impact.binding;
        require_same_destination(binding, destination)?;
        binding.decisive.envelope_digest = commitment(&(
            &action,
            &binding.decisive.envelope_digest,
            &prior,
            &previous,
            &base,
        ))?;
        binding.decisive.db_identity = FieldStatus::Computed {
            value: oraclemcp_guard::impact_binding::DbIdentity {
                dbid: lane.pdb.dbid.parse().map_err(unavailable)?,
                con_uid: lane.pdb.con_uid.parse().map_err(unavailable)?,
            },
        };
        for (field, observation) in [
            (
                DecisiveField::DefaultEqualsBase,
                commitment(&(&proposal.parent_edition, &lane.database_default))?,
            ),
            (DecisiveField::ServiceEditions, commitment(&lane)?),
            (DecisiveField::EditionParentage, commitment(&branch)?),
            (
                DecisiveField::EditionExposure,
                commitment(&(&self.owner, &self.name, self.kind, &prior))?,
            ),
        ] {
            binding.decisive.action_fields.insert(field, observation);
        }
        trigger.bind_into(binding);
        let binding = &impact.binding;
        let material = GrantMaterial::new(&action, binding).map_err(unavailable)?;
        let approval = approve(
            ctx.profile_classifier.preview_policy().require_impact,
            &material,
            &impact,
        )?;
        let Some(confirm) = confirm else {
            let confirm = issue_confirmation_grant(
                ctx.execute_grants,
                ctx.grant_binding,
                ctx.active_profile,
                &approval,
                OperatingLevel::Ddl,
            );
            let response = json!({"action":"stage","status":"preview","change_request_id":proposal.proposal_id,"revision":proposal.proposal_revision,
                "owner":self.owner,"name":self.name,"kind":self.kind,"child_edition":child,"base":base,"effective_before":prior,"impact":impact,"confirm":confirm});
            return Ok(disclose_coverage(response, &approval));
        };
        consume_confirmation_grant(ConfirmationGrantRequest {
            approval: &approval,
            required_level: OperatingLevel::Ddl,
            active_profile: ctx.active_profile,
            grants: ctx.execute_grants,
            binding: ctx.grant_binding,
            confirm: Some(confirm),
            challenge_message: "a current stage preview is required",
            suggested_tool: TOOL,
            next_step: "preview this stage again",
        })?;
        let mut before = branch.clone();
        observe_stage_object(&mut before, &key, prior.as_ref(), None, None)?;
        let mut after = branch;
        after
            .object_hashes
            .insert(key.clone(), source_digest.clone());
        let intent = EditionOperationIntent {
            operation_id: oraclemcp_core::StoreId::content_hashed("stage", &[confirm])
                .map_err(unavailable)?
                .as_str()
                .to_owned(),
            kind: EditionOperationKind::Stage,
            proposal_id: proposal.proposal_id.clone(),
            proposal_revision: proposal.proposal_revision,
            precondition_digest: before.digest().map_err(unavailable)?,
            expected_postcondition: after,
            started_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(unavailable)?
                .as_secs(),
            profile: proposal.profile.clone(),
            session: read_edition_operation_session(ctx.cx, ctx.conn)
                .await
                .map_err(catalog_error)?,
            staged_object: Some(EditionObjectName {
                owner: self.owner.clone(),
                name: self.name.clone(),
                kind: self.kind,
            }),
        };
        let prepared = journal.prepare(intent.clone()).map_err(journal_error)?;
        let (result, _) = journal
            .execute(prepared, || async {
                let ready = async {
                    if !lease.edition_change_requests_enabled() {
                        return Err(refused(ReasonCategory::EditionCrNotEnabled));
                    }
                    if impact_grants::read_execution_identity(ctx.cx, ctx.conn).await?
                        != destination
                    {
                        return Err(changed_destination());
                    }
                    let current = store
                        .edition_proposal(&proposal.proposal_id)
                        .map_err(store_error)?;
                    if current.proposal_revision != proposal.proposal_revision
                        || read_edition_connection_state(ctx.cx, ctx.conn)
                            .await
                            .map_err(catalog_error)?
                            != lane
                        || self.effective(ctx.cx, ctx.conn).await? != prior
                    {
                        return Err(repreview_required());
                    }
                    self.prove_enabled(ctx.cx, ctx.conn).await?;
                    ddl_closure::recheck_before_execute(
                        ctx.cx,
                        ctx.conn,
                        binding,
                        &trigger_request,
                    )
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
                match Box::pin(create_or_replace(
                    inner,
                    "oracle_create_or_replace",
                    ddl(Some(token.into())),
                ))
                .await
                {
                    Ok(result)
                        if response_reports_terminal_effect(
                            "oracle_create_or_replace",
                            &result,
                        ) => {}
                    Ok(_) => {
                        let error = unavailable(
                            "CREATE OR REPLACE returned without an apply acknowledgement",
                        );
                        return failed_as(error, StatementOutcome::DdlOutcomeUnknown);
                    }
                    Err(error) => {
                        let unchanged = async {
                            let state = read_edition_connection_state(ctx.cx, ctx.conn)
                                .await
                                .map_err(catalog_error)?;
                            Ok(state == lane && self.effective(ctx.cx, ctx.conn).await? == prior)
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
                }

                let final_state = async {
                    self.prove_enabled(ctx.cx, ctx.conn).await?;
                    let state = self.effective(ctx.cx, ctx.conn).await?.ok_or_else(|| {
                        unavailable("staged object absent after acknowledged DDL")
                    })?;
                    if state.actual_edition == child {
                        self.assert_child_actual(ctx.cx, ctx.conn, child, &state)
                            .await?;
                    } else if Some(&state) != prior.as_ref() {
                        return Err(refused(ReasonCategory::BecameNoneditioned));
                    }
                    let post_lane = read_edition_connection_state(ctx.cx, ctx.conn)
                        .await
                        .map_err(catalog_error)?;
                    let (post_branch, sibling) = observe_branch(
                        ctx.cx,
                        ctx.conn,
                        &post_lane,
                        &proposal.parent_edition,
                        child,
                    )
                    .await?;
                    let mut expected_branch = intent.expected_postcondition.clone();
                    expected_branch.object_hashes.clear();
                    if sibling.is_some() || post_lane != lane || post_branch != expected_branch {
                        return Err(unavailable(
                            "stage destination or edition branch changed after DDL",
                        ));
                    }
                    let entry = EditionStageObject {
                        applied_operation: intent.operation_id.clone(),
                        owner: self.owner.clone(),
                        name: self.name.clone(),
                        kind: self.kind,
                        base,
                        current: state,
                        requested_digest: source_digest,
                    };
                    let view = store
                        .finish_edition_stage(&intent, entry.clone(), prior.as_ref())
                        .map_err(store_error)?;
                    let recorded = store
                        .edition_proposal(&proposal.proposal_id)
                        .map_err(store_error)?;
                    let receipt = recorded.staged_objects.iter().find(|e| {
                        e.owner == self.owner && e.name == self.name && e.kind == self.kind
                    });
                    let current = self.effective(ctx.cx, ctx.conn).await?;
                    let probe = StageStateProbe {
                        branch: &post_branch,
                        object_key: &key,
                        live: current.as_ref(),
                        receipt,
                        prior_execution: PriorExecutionEvidence::MayStillBeExecuting,
                    };
                    if probe.observe(&intent).map_err(unavailable)?.snapshot
                        != intent.expected_postcondition
                    {
                        return Err(unavailable(
                            "stage receipt does not match the live child postcondition",
                        ));
                    }
                    Ok(json!({
                        "action": "stage",
                        "status": "staged",
                        "applied": true,
                        "outcome": if entry.changed() { "changed" } else { "no_change" },
                        "request": view,
                        "object": entry,
                    }))
                }
                .await;
                match final_state {
                    Ok(value) => (Ok(value), StatementOutcome::Committed),
                    Err(error) => failed_as(error, StatementOutcome::DdlOutcomeUnknown),
                }
            })
            .await
            .map_err(|error| {
                unavailable(error).with_statement_outcome(StatementOutcome::DdlOutcomeUnknown)
            })?;
        result
    }

    async fn assert_no_table_dependents(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
    ) -> Result<(), ErrorEnvelope> {
        if !matches!(
            self.kind,
            EditionObjectKindV1::Type | EditionObjectKindV1::TypeBody
        ) {
            return Ok(());
        }
        let rows = self
            .read(
                cx,
                conn,
                CatalogQueryId::EditionStageTypeDependents,
                &[
                    self.owner.as_str().into(),
                    self.name.as_str().into(),
                    1025.into(),
                ],
            )
            .await?;
        if rows.iter().any(|r| r.text("TYPE") == Some("TABLE")) {
            let category = ReasonCategory::BecameNoneditioned;
            return Err(refused(category).with_structured_reason(
                StructuredReason::new(category).with_offending_construct("table-dependent type"),
            ));
        }
        if rows.len() > 1024
            || rows.iter().any(|r| {
                r.text("TYPE") != Some("TYPE")
                    || r.text("OWNER").is_none()
                    || r.text("NAME").is_none()
                    || !matches!(r.parse_i64("DEPENDENCY_DEPTH"), Some(1..=16))
                    || r.parse_i64("IS_CYCLE") != Some(0)
            })
        {
            return Err(unavailable("type/table dependency census incomplete"));
        }
        Ok(())
    }

    async fn effective(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
    ) -> Result<Option<EditionObjectState>, ErrorEnvelope> {
        let kind = self.kind.dictionary_type();
        let rows = self
            .read(
                cx,
                conn,
                CatalogQueryId::EditionStageEffectiveObject,
                &[
                    self.owner.as_str().into(),
                    self.name.as_str().into(),
                    kind.into(),
                ],
            )
            .await?;
        if rows.is_empty() {
            return Ok(None);
        }
        let row = dictionary_row(&rows, "effective object identity")?;
        if row.text("OWNER") != Some(&self.owner)
            || row.text("OBJECT_NAME") != Some(&self.name)
            || row.text("OBJECT_TYPE") != Some(kind)
        {
            return Err(unavailable(
                "effective object identity does not match the requested target",
            ));
        }
        if row.text("EDITIONABLE") != Some("Y") {
            return Err(refused(ReasonCategory::BecameNoneditioned));
        }
        if self.kind == EditionObjectKindV1::Trigger {
            self.assert_trigger_stays_on_one_object(cx, conn).await?;
        }
        let object_id = row
            .parse_i64("OBJECT_ID")
            .filter(|id| *id > 0)
            .ok_or_else(|| unavailable("effective object ID unavailable"))?;
        let actual_edition = row
            .text("EDITION_NAME")
            .filter(|e| !e.is_empty())
            .ok_or_else(|| unavailable("effective object has no actual edition"))?
            .to_owned();
        let status = row
            .text("STATUS")
            .filter(|s| matches!(*s, "VALID" | "INVALID"))
            .ok_or_else(|| unavailable("effective object status unavailable"))?
            .to_owned();
        Ok(Some(EditionObjectState {
            object_id,
            actual_edition,
            definition_digest: self
                .definition_digest(cx, conn, object_id, status == "VALID")
                .await?,
            status,
        }))
    }

    /// The submitted text was checked too, but only Oracle knows how it read it.
    async fn assert_trigger_stays_on_one_object(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
    ) -> Result<(), ErrorEnvelope> {
        let binds = [self.owner.as_str().into(), self.name.as_str().into()];
        let rows = self
            .read(cx, conn, CatalogQueryId::EditionStageTrigger, &binds)
            .await?;
        let row = dictionary_row(&rows, "trigger scope")?;
        match (row.text("CROSSEDITION"), row.text("BASE_OBJECT_TYPE")) {
            (Some("NO"), Some("TABLE" | "VIEW")) => Ok(()),
            (Some("FORWARD" | "REVERSE"), _) => Err(refused(ReasonCategory::CrosseditionRefused)
                .with_next_step(
                    "ask the database administrator to drop or replace this crossedition trigger",
                )),
            (Some("NO"), Some("SCHEMA" | "DATABASE" | "PLUGGABLE DATABASE")) => {
                Err(refused(ReasonCategory::DbSchemaTriggerRefused))
            }
            _ => Err(unavailable("trigger scope is not a known catalog value")),
        }
    }

    async fn assert_child_actual(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        child: &str,
        state: &EditionObjectState,
    ) -> Result<(), ErrorEnvelope> {
        let kind = self.kind.dictionary_type();
        let rows = self
            .read(
                cx,
                conn,
                CatalogQueryId::EditionStageActualObject,
                &[
                    self.owner.as_str().into(),
                    self.name.as_str().into(),
                    kind.into(),
                    child.into(),
                ],
            )
            .await?;
        let row = dictionary_row(&rows, "actual child object")?;
        if state.actual_edition != child
            || row.text("EDITION_NAME") != Some(child)
            || row.text("OWNER") != Some(&self.owner)
            || row.text("OBJECT_NAME") != Some(&self.name)
            || row.text("OBJECT_TYPE") != Some(kind)
            || row.parse_i64("OBJECT_ID") != Some(state.object_id)
            || row.text("STATUS") != Some(&state.status)
            || row.text("EDITIONABLE") != Some("Y")
        {
            return Err(refused(ReasonCategory::BecameNoneditioned));
        }
        Ok(())
    }

    async fn read(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        id: CatalogQueryId,
        binds: &[OracleBind],
    ) -> Result<Vec<OracleRow>, ErrorEnvelope> {
        run_catalog_query(cx, conn, id, binds)
            .await
            .map_err(catalog_error)
    }

    async fn definition_digest(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
        object_id: i64,
        valid: bool,
    ) -> Result<String, ErrorEnvelope> {
        let pair = [
            OracleBind::from(self.owner.as_str()),
            OracleBind::from(self.name.as_str()),
        ];
        let kind = self.kind.dictionary_type();
        let exact = [pair[0].clone(), pair[1].clone(), kind.into()];
        let mut sections = BTreeMap::new();
        let mut synonym_targets = None;
        match self.kind {
            EditionObjectKindV1::View => {
                let view = self
                    .read(cx, conn, CatalogQueryId::EditionStageView, &pair)
                    .await?;
                let row = dictionary_row(&view, "view definition")?;
                let text = row
                    .text("TEXT")
                    .ok_or_else(|| unavailable("view text unavailable"))?;
                if !view_text_is_complete(text, row.parse_i64("TEXT_LENGTH")) {
                    return Err(unavailable("view text length differs from the dictionary"));
                }
                sections.insert("view", row_values(&view)?);
                let columns = self
                    .read(
                        cx,
                        conn,
                        CatalogQueryId::EditionStageViewColumns,
                        &[pair[0].clone(), pair[1].clone(), 1025.into()],
                    )
                    .await?;
                if columns.is_empty() || columns.len() > 1024 {
                    return Err(unavailable("incomplete or over-limit view column list"));
                }
                sections.insert("columns", row_values(&columns)?);
                let checks = self
                    .read(cx, conn, CatalogQueryId::EditionStageViewConstraints, &pair)
                    .await?;
                sections.insert("view_constraints", row_values(&checks)?);
            }
            EditionObjectKindV1::PrivateSynonym => {
                let chain = oraclemcp_db::catalog_facts::private_object_synonym_chain(
                    cx,
                    conn,
                    &self.owner,
                    &self.name,
                    object_id.try_into().map_err(unavailable)?,
                )
                .await
                .map_err(|why| unavailable(format!("private synonym target: {why:?}")))?;
                // The object a name leads to depends on the edition; the synonym
                // itself is only the name.
                let names: Vec<_> = chain
                    .into_iter()
                    .map(|(owner, name, _)| (owner, name))
                    .collect();
                synonym_targets = Some(names);
            }
            _ => {
                let source = self
                    .read(
                        cx,
                        conn,
                        CatalogQueryId::ClosureSource,
                        &[
                            exact[0].clone(),
                            exact[1].clone(),
                            exact[2].clone(),
                            (MAX_SOURCE_LINES as i64 + 1).into(),
                        ],
                    )
                    .await?;
                if source.is_empty()
                    || source.len() > MAX_SOURCE_LINES
                    || source.iter().enumerate().any(|(i, r)| {
                        r.parse_i64("LINE") != Some(i as i64 + 1) || r.text("TEXT").is_none()
                    })
                {
                    return Err(unavailable("incomplete or over-limit ordered source"));
                }
                sections.insert("source", row_values(&source)?);
                let settings = self
                    .read(
                        cx,
                        conn,
                        CatalogQueryId::EditionStageCompilerSettings,
                        &exact,
                    )
                    .await?;
                dictionary_row(&settings, "compiler settings")?;
                sections.insert("settings", row_values(&settings)?);
                if self.kind != EditionObjectKindV1::Trigger {
                    let declaration_type = kind.strip_suffix(" BODY").unwrap_or(kind);
                    let auth = self
                        .read(
                            cx,
                            conn,
                            CatalogQueryId::EditionStageAuthid,
                            &[exact[0].clone(), exact[1].clone(), declaration_type.into()],
                        )
                        .await?;
                    // The source above contains the clause. The catalog has to
                    // agree that it was read, but lists nothing for a
                    // declaration that does not compile, so its row is not
                    // part of the digest: the same definition keeps the same
                    // digest while it is invalid.
                    let authid = auth.first().and_then(|row| row.text("AUTHID"));
                    if auth.len() > 1
                        || (valid || !auth.is_empty())
                            && !matches!(authid, Some("CURRENT_USER" | "DEFINER"))
                    {
                        return Err(unavailable("stored declaration AUTHID is unavailable"));
                    }
                }
            }
        }
        let bytes = serde_json::to_vec(&(
            &self.owner,
            &self.name,
            self.kind,
            sections,
            synonym_targets,
        ))
        .map_err(unavailable)?;
        Ok(oraclemcp_audit::sha256_hex(&bytes))
    }
}

/// TEXT_LENGTH counts bytes in the database's own character set. That equals
/// the UTF-8 length in a Unicode database and the number of characters in a
/// single-byte one. The driver reports a truncated value on its own.
fn view_text_is_complete(text: &str, length: Option<i64>) -> bool {
    length.is_some_and(|length| {
        [text.len(), text.chars().count()]
            .into_iter()
            .any(|known| i64::try_from(known) == Ok(length))
    })
}

struct StageStateProbe<'a> {
    branch: &'a EditionStateSnapshot,
    object_key: &'a str,
    live: Option<&'a EditionObjectState>,
    receipt: Option<&'a EditionStageObject>,
    prior_execution: PriorExecutionEvidence,
}

impl EditionStateProbe for StageStateProbe<'_> {
    fn observe(
        &self,
        intent: &EditionOperationIntent,
    ) -> Result<EditionStateObservation, EditionJournalError> {
        let expected = &intent.expected_postcondition;
        if intent.kind != EditionOperationKind::Stage
            || self.branch.database != expected.database
            || self.branch.parent_edition != expected.parent_edition
            || self.branch.child_edition != expected.child_edition
            || expected.object_hashes.len() != 1
            || !expected.object_hashes.contains_key(self.object_key)
            || !self.branch.object_hashes.is_empty()
        {
            return Err(EditionJournalError::Invalid(
                "catalog observation is for a different stage".into(),
            ));
        }
        let mut snapshot = self.branch.clone();
        observe_stage_object(
            &mut snapshot,
            self.object_key,
            self.live,
            Some(&intent.operation_id),
            self.receipt,
        )
        .map_err(|error| EditionJournalError::Invalid(error.message))?;
        Ok(EditionStateObservation {
            snapshot,
            prior_execution: self.prior_execution,
        })
    }
}

// A submitted SQL digest can only be observed after acknowledged DDL, a
// durable receipt for this operation, and an independent catalog reread. A
// connection loss before that receipt leaves the real catalog fingerprint
// available for precondition checks, never a manufactured success.
fn observe_stage_object(
    branch: &mut EditionStateSnapshot,
    key: &str,
    live: Option<&EditionObjectState>,
    operation: Option<&str>,
    recorded: Option<&EditionStageObject>,
) -> Result<(), ErrorEnvelope> {
    if let Some(entry) = recorded
        && Some(entry.applied_operation.as_str()) == operation
        && entry.journal_key().map_err(store_error)? == key
        && live == Some(&entry.current)
    {
        branch
            .object_hashes
            .insert(key.to_owned(), entry.requested_digest.clone());
    } else if let Some(live) = live {
        let bytes = serde_json::to_vec(live).map_err(unavailable)?;
        branch.object_hashes.insert(
            format!("catalog-{key}"),
            oraclemcp_audit::sha256_hex(&bytes),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stage_postcondition_needs_the_same_operation_and_catalog_object() {
        let current = EditionObjectState {
            object_id: 17,
            actual_edition: "CHILD".into(),
            status: "VALID".into(),
            definition_digest: oraclemcp_audit::sha256_hex(b"observed definition"),
        };
        let recorded = EditionStageObject {
            applied_operation: "stage-1".into(),
            owner: "APP".into(),
            name: "PROC".into(),
            kind: EditionObjectKindV1::Procedure,
            base: None,
            current: current.clone(),
            requested_digest: oraclemcp_audit::sha256_hex(b"requested SQL"),
        };
        let branch = EditionStateSnapshot {
            database: DatabaseIdentity {
                db_unique_name: "DB".into(),
                dbid: "1".into(),
                container_uid: "2".into(),
            },
            parent_edition: "BASE".into(),
            child_edition: "CHILD".into(),
            default_edition: "BASE".into(),
            child_parent: Some("BASE".into()),
            parent_exists: true,
            parent_usable: true,
            child_exists: true,
            child_usable: true,
            object_hashes: Default::default(),
        };
        let key = recorded.journal_key().unwrap();
        let hashes = |id: &str, live: &EditionObjectState, receipt: Option<&EditionStageObject>| {
            let mut observed = branch.clone();
            observe_stage_object(&mut observed, &key, Some(live), Some(id), receipt).unwrap();
            observed.object_hashes
        };
        let actual = hashes("stage-1", &current, Some(&recorded));
        assert_eq!(actual.get(&key), Some(&recorded.requested_digest));
        let mut postcondition = branch.clone();
        postcondition.object_hashes = actual;
        let mut intent = EditionOperationIntent {
            operation_id: "stage-1".into(),
            kind: EditionOperationKind::Stage,
            proposal_id: "edition-1".into(),
            proposal_revision: 2,
            precondition_digest: branch.digest().unwrap(),
            expected_postcondition: postcondition.clone(),
            started_at: 1,
            profile: "synthetic".into(),
            session: None,
            staged_object: None,
        };
        let probe = StageStateProbe {
            branch: &branch,
            object_key: &key,
            live: Some(&current),
            receipt: Some(&recorded),
            prior_execution: PriorExecutionEvidence::MayStillBeExecuting,
        };
        let observed = probe.observe(&intent).unwrap();
        assert_eq!(observed.snapshot, postcondition);
        assert_eq!(
            observed.prior_execution,
            PriorExecutionEvidence::MayStillBeExecuting
        );
        intent.expected_postcondition.database.dbid = "99".into();
        assert!(probe.observe(&intent).is_err());
        let mut other_target = recorded.clone();
        other_target.name = "OTHER".into();
        assert!(!hashes("stage-1", &current, Some(&other_target)).contains_key(&key));
        let foreign = hashes("stage-2", &current, Some(&recorded));
        assert_eq!(foreign, hashes("stage-1", &current, None));
        assert!(!foreign.contains_key(&key));
        let replaced = EditionObjectState {
            object_id: 18,
            ..current
        };
        let drifted = hashes("stage-1", &replaced, Some(&recorded));
        assert!(!drifted.contains_key(&key));
        assert_ne!(drifted, foreign);
    }

    #[test]
    fn edition_object_kind_allowlist_closed() {
        use EditionObjectKindV1::*;
        for (spelling, kind) in [
            ("FUNCTION", Function),
            ("PACKAGE", Package),
            ("PACKAGE BODY", PackageBody),
            ("PROCEDURE", Procedure),
            ("SYNONYM", PrivateSynonym),
            ("TRIGGER", Trigger),
            ("TYPE", Type),
            ("TYPE BODY", TypeBody),
            ("VIEW", View),
            ("EDITIONING VIEW", View),
        ] {
            let sql = format!("CREATE OR REPLACE EDITIONABLE {spelling} \"Mixed Owner\".unit");
            let target = stage_target(&sql, "SESSION_SCHEMA").unwrap();
            assert_eq!(target.kind, kind);
            assert_eq!(target.owner, "Mixed Owner");
            assert_eq!(target.name, "UNIT");
        }
        for kind in [
            "LIBRARY",
            "SQL TRANSLATION PROFILE",
            "INDEX",
            "MATERIALIZED VIEW",
            "EDITION",
        ] {
            let err = stage_target(&format!("CREATE OR REPLACE {kind} X"), "OWNER")
                .err()
                .unwrap();
            assert_eq!(
                err.structured_reason.unwrap().category,
                ReasonCategory::UnsupportedEditionObjectKind
            );
        }
        let target = stage_target(
            "CREATE OR REPLACE FUNCTION \"Mixed Name\" RETURN NUMBER AS BEGIN RETURN 1; END;",
            "SESSION_SCHEMA",
        )
        .unwrap();
        assert_eq!(
            (target.owner.as_str(), target.name.as_str()),
            ("SESSION_SCHEMA", "Mixed Name")
        );
    }

    #[test]
    fn stage_refusals_identify_the_restricted_construct_before_dispatch() {
        for (sql, category) in [
            (
                "CREATE OR REPLACE NONEDITIONABLE PROCEDURE P AS BEGIN NULL; END;",
                ReasonCategory::NoneditionableRefused,
            ),
            (
                "CREATE OR REPLACE PUBLIC SYNONYM S FOR T",
                ReasonCategory::NoneditionableRefused,
            ),
            ("CREATE TABLE T (C NUMBER)", ReasonCategory::NotEditionable),
            ("UPDATE T SET C = 1", ReasonCategory::DataChangeRefused),
            (
                "CREATE OR REPLACE TRIGGER TR AFTER UPDATE ON T FORWARD CROSSEDITION BEGIN NULL; END;",
                ReasonCategory::CrosseditionRefused,
            ),
            (
                "CREATE OR REPLACE TRIGGER TR AFTER LOGON ON DATABASE BEGIN NULL; END;",
                ReasonCategory::DbSchemaTriggerRefused,
            ),
            (
                "CREATE OR REPLACE TRIGGER TR BEFORE CREATE ON SCHEMA BEGIN NULL; END;",
                ReasonCategory::DbSchemaTriggerRefused,
            ),
            (
                "CREATE OR REPLACE TRIGGER TR BEFORE CREATE ON \"Mixed Owner\".SCHEMA BEGIN NULL; END;",
                ReasonCategory::DbSchemaTriggerRefused,
            ),
        ] {
            let error = stage_target(sql, "OWNER").err().unwrap();
            assert_eq!(error.structured_reason.unwrap().category, category, "{sql}");
        }
        let ordinary = "CREATE OR REPLACE TRIGGER T BEFORE UPDATE ON \"SCHEMA\" BEGIN NULL; END;";
        assert_eq!(
            stage_target(ordinary, "OWNER").unwrap().kind,
            EditionObjectKindV1::Trigger
        );
    }

    /// One canned answer for every read.
    struct Answer(Box<dyn Fn() -> Result<Vec<OracleRow>, DbError> + Send + Sync>);
    #[async_trait::async_trait(?Send)]
    impl OracleConnection for Answer {
        fn backend(&self) -> oraclemcp_db::OracleBackend {
            oraclemcp_db::OracleBackend::RustOracle
        }
        async fn query_rows(
            &self,
            _: &Cx,
            _: &str,
            _: &[OracleBind],
        ) -> Result<Vec<OracleRow>, DbError> {
            (self.0)()
        }
        async fn execute(&self, _: &Cx, _: &str, _: &[OracleBind]) -> Result<u64, DbError> {
            unreachable!()
        }
        async fn ping(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn describe(&self, _: &Cx) -> Result<oraclemcp_db::OracleConnectionInfo, DbError> {
            unreachable!()
        }
        async fn commit(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn rollback(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
        async fn close(&self, _: &Cx) -> Result<(), DbError> {
            unreachable!()
        }
    }

    fn run<T>(test: impl std::future::Future<Output = T>) -> T {
        asupersync::runtime::RuntimeBuilder::current_thread()
            .build()
            .unwrap()
            .block_on(test)
    }

    fn trigger() -> StageTarget {
        StageTarget {
            kind: EditionObjectKindV1::Trigger,
            owner: "APP".into(),
            name: "TR".into(),
            synonym_for: None,
        }
    }

    #[test]
    fn staged_trigger_scope_is_taken_from_the_catalog() {
        use ReasonCategory::{CrosseditionRefused, DbSchemaTriggerRefused};
        run(async {
            let cx = Cx::current().unwrap();
            for (crossedition, base, expected) in [
                ("NO", "TABLE", None),
                ("NO", "VIEW", None),
                ("FORWARD", "TABLE", Some(CrosseditionRefused)),
                ("REVERSE", "TABLE", Some(CrosseditionRefused)),
                ("NO", "SCHEMA", Some(DbSchemaTriggerRefused)),
                ("NO", "PLUGGABLE DATABASE", Some(DbSchemaTriggerRefused)),
            ] {
                let cell =
                    |value: &str| oraclemcp_db::OracleCell::new("VARCHAR2", Some(value.into()));
                let conn = Answer(Box::new(move || {
                    Ok(vec![OracleRow {
                        columns: vec![
                            ("CROSSEDITION".into(), cell(crossedition)),
                            ("BASE_OBJECT_TYPE".into(), cell(base)),
                        ],
                    }])
                }));
                let refusal = trigger()
                    .assert_trigger_stays_on_one_object(&cx, &conn)
                    .await
                    .err()
                    .map(|error| error.structured_reason.unwrap().category);
                assert_eq!(refusal, expected, "{crossedition} {base}");
            }
            for rows in [0, 1, 2] {
                let conn = Answer(Box::new(move || Ok(vec![OracleRow::default(); rows])));
                assert!(
                    trigger()
                        .assert_trigger_stays_on_one_object(&cx, &conn)
                        .await
                        .is_err()
                );
            }
        });
    }

    /// The probes behind these reads report a lost connection as a missing
    /// privilege or an unproven fact, so the returned error cannot tell.
    #[test]
    fn a_session_lost_inside_any_catalog_read_is_reported_as_uncertain() {
        use oraclemcp_error::OracleRetryAction;
        type Failure = fn() -> DbError;
        // The driver decides after a timeout whether the session recovered.
        fn timeout(retry_action: OracleRetryAction) -> DbError {
            DbError::CallTimeout {
                operation: "query".into(),
                retry_action,
            }
        }
        let failures: [(Failure, bool); 5] = [
            (|| DbError::ConnectionLost("lost".into()), true),
            (|| DbError::Cancelled("cancelled".into()), true),
            (|| timeout(OracleRetryAction::ReconnectThenRetry), true),
            (|| timeout(OracleRetryAction::RetrySameConnection), false),
            (
                || DbError::ServerQuery("ORA-00942: table or view does not exist".into()),
                false,
            ),
        ];
        run(async {
            let cx = Cx::current().unwrap();
            for (failure, expected) in failures {
                let label = format!("{:?}", failure());
                let conn = Answer(Box::new(move || Err(failure())));
                let (result, uncertain) = observe_session(&conn, async |conn, _| {
                    trigger().prove_enabled(&cx, conn).await
                })
                .await;
                assert!(result.is_err(), "{label}");
                assert_eq!(uncertain, expected, "{label}");
                let (_, uncertain) = observe_session(&conn, async |conn, _| {
                    let _ = oraclemcp_db::probe_editions_catalog(&cx, conn).await;
                })
                .await;
                assert_eq!(uncertain, expected, "swallowed {label}");
            }
        });
    }

    #[test]
    fn a_later_check_keeps_what_is_known_about_the_staged_ddl() {
        use StatementOutcome::{Committed, DdlOutcomeUnknown, NotStarted};
        let unknown = unavailable("catalog").with_statement_outcome(DdlOutcomeUnknown);
        let connect = ErrorEnvelope::new(ErrorClass::ConnectionFailed, "connect");
        for (result, expected) in [
            (Ok(json!({"applied":true})), Committed),
            (Ok(json!({"status":"preview"})), NotStarted),
            (Err(unknown), DdlOutcomeUnknown),
            (Err(unavailable("catalog")), NotStarted),
            (Err(connect), NotStarted),
        ] {
            assert_eq!(stage_outcome(&result), expected);
        }
    }

    #[test]
    fn a_synonym_for_a_missing_object_is_refused_before_it_exists() {
        run(async {
            let cx = Cx::current().unwrap();
            let nothing = Answer(Box::new(|| Ok(vec![])));
            let missing =
                oraclemcp_db::catalog_facts::planned_synonym_chain(&cx, &nothing, "APP", "T").await;
            assert!(missing.is_err());
            let table = Answer(Box::new(|| {
                let cell =
                    |value: &str| oraclemcp_db::OracleCell::new("VARCHAR2", Some(value.to_owned()));
                Ok(vec![OracleRow {
                    columns: vec![
                        ("OWNER".into(), cell("APP")),
                        ("OBJECT_NAME".into(), cell("T")),
                        ("OBJECT_TYPE".into(), cell("TABLE")),
                        ("STATUS".into(), cell("VALID")),
                        ("OBJECT_ID".into(), cell("17")),
                    ],
                }])
            }));
            let found =
                oraclemcp_db::catalog_facts::planned_synonym_chain(&cx, &table, "APP", "T").await;
            assert_eq!(found.unwrap(), [("APP".to_owned(), "T".to_owned(), 17)]);
        });
    }

    #[test]
    fn view_text_length_is_accepted_in_both_kinds_of_database() {
        let text = "SELECT 'größe' s FROM dual";
        let characters = i64::try_from(text.chars().count()).unwrap();
        assert!(view_text_is_complete(text, Some(characters)));
        assert!(view_text_is_complete(text, Some(characters + 2)));
        for wrong in [None, Some(characters + 1), Some(characters - 1), Some(-1)] {
            assert!(!view_text_is_complete(text, wrong), "{wrong:?}");
        }
    }
}
