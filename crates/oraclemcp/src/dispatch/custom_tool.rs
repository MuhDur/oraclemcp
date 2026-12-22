//! Operator-defined SQL and signed package tools. Package activation and each
//! call share the source-backed plan, typed wrapper and confirmation binding.

use std::collections::HashMap;

use oraclemcp_core::ToolBody;
use oraclemcp_core::custom_tools::PackageRunGate;
use oraclemcp_core::doctor::CustomToolReason;
use oraclemcp_db::OracleBind;
use oraclemcp_error::{
    ClosureComponent, ClosureDriftReason, CustomToolQuarantine, ErrorClass, ErrorEnvelope,
};
use oraclemcp_guard::{FieldStatus, named_bind_placeholders};
use serde_json::{Value, json};

use super::*;
use oraclemcp_core::{PackageArgDirection, PackageCallWrapper, SignedPackageDefinition};
#[cfg(any(feature = "plsql-intelligence", test))]
use oraclemcp_db::{CatalogQueryId, run_catalog_query};
use sha2::{Digest, Sha256};

mod output;
use output::package_result;

#[derive(Clone, Debug)]
pub(super) struct PackageCallPlan {
    pub(super) approval_action: oraclemcp_core::tools::ApprovalAction,
    pub(super) signed: SignedPackageDefinition,
    pub(super) wrapper: PackageCallWrapper,
    pub(super) required_level: OperatingLevel,
    pub(super) effects: oraclemcp_guard::RoutineEffectsV1,
    pub(super) literal_sql: Vec<String>,
    pub(super) facts_digest: [u8; 32],
    catalog_facts: Option<(oraclemcp_db::RoutineClosure, oraclemcp_db::ClosureFacts)>,
    pub(super) callback_digests: Vec<String>,
    pub(super) ddl_closures: Vec<[u8; 32]>,
    pub(super) compile_observation: bool,
}

pub(super) fn package_unavailable(message: impl Into<String>) -> ErrorEnvelope {
    ErrorEnvelope::new(ErrorClass::RuntimeStateRequired, message)
        .with_statement_outcome(StatementOutcome::NotStarted)
}

pub(super) fn quarantined(detail: CustomToolQuarantine) -> ErrorEnvelope {
    let mut error = ErrorEnvelope::new(
        ErrorClass::CustomToolQuarantined,
        "The activated package closure is no longer available for execution.",
    )
    .with_statement_outcome(StatementOutcome::NotStarted);
    error.custom_tool_quarantine = Some(detail);
    error
}

fn package_audit(
    plan: &PackageCallPlan,
    reason: Option<CustomToolQuarantine>,
) -> oraclemcp_audit::AuditCustomTool {
    let def = plan.signed.definition();
    oraclemcp_audit::AuditCustomTool {
        name: def.name.clone(),
        closure_sha256: def.closure_sha256.clone().expect("signed package closure"),
        quarantine: reason,
    }
}

fn quarantine_package(
    ctx: &DbToolCtx<'_>,
    plan: &PackageCallPlan,
    gate: &PackageRunGate,
    generation: u64,
    detail: CustomToolQuarantine,
) -> ErrorEnvelope {
    gate.refuse(generation, detail);
    if let Some(auditor) = ctx.audit.auditor {
        let evidence = DbEvidence {
            custom_tool: Some(package_audit(plan, Some(detail))),
            ..Default::default()
        };
        let mut draft = audit_draft(
            AuditEntryCtx {
                db_evidence: Some(&evidence),
                auditor: ctx.audit.auditor,
                subject: ctx.audit.subject,
                impact: None,
            },
            "custom_tool_quarantine",
            "",
            "GUARDED",
            None,
            AuditOutcome::Failed,
        );
        draft.decision = AuditDecision::Blocked;
        if let Err(error) = auditor.append(&draft, audit_timestamp(), true) {
            tracing::error!(%error,"failed to persist package quarantine audit");
        }
    }
    quarantined(detail)
}

fn package_unknown(reason: impl std::fmt::Debug) -> ErrorEnvelope {
    ErrorEnvelope::new(
        ErrorClass::ForbiddenStatement,
        format!("CUSTOM_TOOL_CLOSURE_UNPROVEN: {reason:?}"),
    )
    .with_statement_outcome(StatementOutcome::NotStarted)
}

#[cfg(any(feature = "plsql-intelligence", test))]
async fn check_package_name_capture(
    cx: &Cx,
    conn: &dyn OracleConnection,
    schema: &str,
    owner: &str,
) -> Result<(), ErrorEnvelope> {
    for (query, namespace) in [
        (CatalogQueryId::Objects, schema),
        (CatalogQueryId::Synonyms, schema),
        (CatalogQueryId::Synonyms, "PUBLIC"),
    ] {
        let rows = run_catalog_query(
            cx,
            conn,
            query,
            &[namespace.into(), owner.into(), 2_i64.into()],
        )
        .await
        .map_err(|_| package_unknown("name-capture evidence unreadable"))?;
        if !rows.is_empty() {
            return Err(ErrorEnvelope::new(ErrorClass::PolicyDenied, "CUSTOM_TOOL_NAME_CAPTURE: an object or synonym captures the routine's schema qualifier")
                .with_statement_outcome(StatementOutcome::NotStarted));
        }
    }
    Ok(())
}

fn package_digest(value: &impl serde::Serialize) -> [u8; 32] {
    Sha256::digest(serde_json::to_vec(value).expect("typed package facts serialize")).into()
}

#[derive(Debug)]
struct ActivationFailure {
    reason: CustomToolReason,
    envelope: ErrorEnvelope,
}

impl From<ErrorEnvelope> for ActivationFailure {
    fn from(envelope: ErrorEnvelope) -> Self {
        Self {
            reason: CustomToolReason::ClosureUnproven,
            envelope,
        }
    }
}

impl OracleDispatcher {
    /// Run the same bounded read-only activation proof as the serving dispatcher.
    /// No descriptor is registered and the package wrapper is never called.
    pub async fn diagnose_packages(
        cx: &Cx,
        conn: &dyn OracleConnection,
        definitions: &[SignedPackageDefinition],
        ceiling: OperatingLevel,
        masked: bool,
        strict: bool,
        timeout: Option<Duration>,
    ) -> Result<Vec<oraclemcp_core::doctor::CustomToolFinding>, DbError> {
        let budget = RequestBudget::from_call_timeout(cx.now(), timeout);
        let limits = ConnectionLimitGuard::install(
            cx,
            conn,
            None,
            None,
            budget.deadline(),
            Some(budget.db_quota()),
        )?;
        let mut findings = Vec::new();
        for signed in definitions {
            let reason = if budget.enforce(cx).is_err() {
                Some(CustomToolReason::ActivationBudgetExhausted)
            } else {
                Box::pin(prove_package_activation(
                    cx, conn, signed, ceiling, masked, strict,
                ))
                .await
                .err()
                .map(|error| error.reason)
            };
            if let Some(reason) = reason {
                findings.push(oraclemcp_core::doctor::CustomToolFinding::new(
                    &signed.definition().name,
                    reason,
                ));
            }
        }
        limits.restore()?;
        Ok(findings)
    }
}

impl OracleDispatcher {
    /// Pending definitions never enter a registry. This transition belongs to
    /// one pinned profile generation and publishes only completed live proofs.
    pub(super) async fn activate_package_catalog(
        &self,
        cx: &Cx,
        state: &mut DispatcherState,
        budget: &RequestBudget,
    ) -> Result<(), ErrorEnvelope> {
        if state.custom_catalog.activation_complete {
            return Ok(());
        }
        if let Some(profile) = state.active_profile.as_deref() {
            let lease = state
                .profile_generation
                .as_ref()
                .ok_or_else(|| profile_generation_inactive_error(profile))?;
            if lease.is_draining() {
                return Err(profile_draining_error(profile));
            }
        }
        let masked = self
            .result_masking
            .lock()
            .map_err(|_| package_unavailable("masking state is unavailable"))?
            .is_some();
        let pending = state.custom_catalog.catalog.pending().to_vec();
        let limits = ConnectionLimitGuard::install(
            cx,
            state.conn.as_ref(),
            Some(&self.quarantine),
            None,
            budget.deadline(),
            Some(budget.db_quota()),
        )
        .map_err(DbError::into_envelope)?;
        let mut packages = Vec::new();
        let mut plans = HashMap::new();
        let mut gates = HashMap::new();
        let generation = state
            .profile_generation
            .as_ref()
            .map_or(0, ProfileGenerationLease::generation);
        let scope = state.active_profile.as_deref().unwrap_or("");
        for signed in pending {
            budget.enforce(cx).map_err(DbError::into_envelope)?;
            let name = &signed.definition().name;
            let gate = self.profile_drain.package_runs.gate(scope, name);
            gates.insert(name.clone(), Arc::clone(&gate));
            let _guard = match budget.deadline() {
                Some(deadline) => gate.run.lock_until(cx, deadline).await,
                None => gate.run.lock(cx).await,
            }
            .map_err(|_| package_unavailable("package activation interrupted"))?;
            if let Some((blocked, detail)) = gate.quarantine()
                && generation <= blocked
            {
                plans.insert(name.clone(), Err(quarantined(detail)));
                continue;
            }
            let plan = Box::pin(collect_package_plan(
                cx,
                state.conn.as_ref(),
                &signed,
                state.level.effective_ceiling(),
                masked,
                state
                    .profile_classifier
                    .requires_security_feature_evidence(),
            ))
            .await;
            if let Ok(plan) = &plan {
                packages.push(oraclemcp_core::LoadedTool {
                    def: signed.definition().clone(),
                    required_level: plan.required_level,
                });
            }
            plans.insert(signed.definition().name.clone(), plan);
        }
        limits.restore().map_err(DbError::into_envelope)?;
        // A failed activation, including failure to restore the limits, must
        // preserve the tombstone. A same-generation refusal always wins.
        for package in &packages {
            gates[&package.def.name].activated(generation);
        }
        let catalog = state.custom_catalog.catalog.activated(packages);
        let mut registry = ToolRegistry::new();
        catalog.register_first_class(&mut registry);
        state.custom_catalog.catalog = Arc::new(catalog);
        for descriptor in &mut registry.tools {
            descriptor.approval_action = Some(
                plans
                    .get(&descriptor.name)
                    .and_then(|plan| plan.as_ref().ok())
                    .map_or(
                        oraclemcp_core::tools::ApprovalAction::ExecuteStatement,
                        |plan| plan.approval_action,
                    ),
            );
        }
        state.custom_catalog.descriptors = registry.tools.into();
        state.custom_catalog.package_plans = plans;
        state.custom_catalog.package_gates = gates;
        state.custom_catalog.activation_complete = true;
        Ok(())
    }
}

#[cfg(feature = "plsql-intelligence")]
fn name_capture_failure(envelope: ErrorEnvelope) -> ActivationFailure {
    // The name check returns PolicyDenied only for a positively observed collision.
    let reason = if envelope.error_class == ErrorClass::PolicyDenied {
        CustomToolReason::NameCapture
    } else {
        CustomToolReason::ClosureUnproven
    };
    ActivationFailure { reason, envelope }
}

async fn collect_package_plan(
    cx: &Cx,
    conn: &dyn OracleConnection,
    signed: &SignedPackageDefinition,
    max_level: OperatingLevel,
    masked: bool,
    strict_security: bool,
) -> Result<PackageCallPlan, ErrorEnvelope> {
    Box::pin(prove_package_activation(
        cx,
        conn,
        signed,
        max_level,
        masked,
        strict_security,
    ))
    .await
    .map_err(|error| error.envelope)
}

async fn prove_package_activation(
    cx: &Cx,
    conn: &dyn OracleConnection,
    signed: &SignedPackageDefinition,
    max_level: OperatingLevel,
    masked: bool,
    strict_security: bool,
) -> Result<PackageCallPlan, ActivationFailure> {
    let def = signed.definition();
    output::guard_masked_output(def, masked).map_err(|envelope| ActivationFailure {
        reason: CustomToolReason::MaskedOutput,
        envelope,
    })?;
    output::guard_backend_output(def, conn.backend()).map_err(|envelope| ActivationFailure {
        reason: CustomToolReason::OutputUnavailable,
        envelope,
    })?;
    #[cfg(not(feature = "plsql-intelligence"))]
    {
        let _ = (cx, conn, max_level, strict_security);
        Err(ActivationFailure {
            reason: CustomToolReason::EngineUnavailable,
            envelope: package_unavailable("package-call activation requires the PL/SQL engine"),
        })
    }
    #[cfg(feature = "plsql-intelligence")]
    {
        use oraclemcp_db::mutation_closure::{
            MutationRoutineUse, read_pinned_mutation_routine_source,
        };
        let routine = def
            .routine
            .as_ref()
            .ok_or_else(|| package_unknown("structured routine missing"))?;
        let context = oraclemcp_db::read_catalog_resolve_context(
            cx,
            conn,
            Default::default(),
            Default::default(),
        )
        .await
        .map_err(|_| package_unknown("session visibility unreadable"))?;
        check_package_name_capture(cx, conn, &context.current_schema, &routine.owner)
            .await
            .map_err(name_capture_failure)?;
        if def.output.dbms_output.enabled
            || def.args.iter().any(|arg| {
                matches!(
                    arg.oracle_type,
                    oraclemcp_core::PackageOracleType::Date
                        | oraclemcp_core::PackageOracleType::Timestamp
                        | oraclemcp_core::PackageOracleType::Raw
                        | oraclemcp_core::PackageOracleType::RefCursor
                )
            })
        {
            check_package_name_capture(cx, conn, &context.current_schema, "SYS")
                .await
                .map_err(name_capture_failure)?;
        }
        let identities = run_catalog_query(
            cx,
            conn,
            CatalogQueryId::ClosureRoutineAuthid,
            &[
                routine.owner.as_str().into(),
                routine.package.as_str().into(),
                routine.member.as_str().into(),
                routine.member.as_str().into(),
                33_i64.into(),
            ],
        )
        .await
        .map_err(|_| package_unknown("routine identity unreadable"))?;
        if identities.len() >= 33 {
            return Err(package_unknown("routine identity projection truncated").into());
        }
        let selected: Vec<_> = identities
            .iter()
            .filter(|row| row.parse_i64("SUBPROGRAM_ID") == Some(i64::from(routine.subprogram_id)))
            .collect();
        let [identity] = selected.as_slice() else {
            return Err(ActivationFailure {
                reason: if selected.is_empty() {
                    CustomToolReason::UnresolvedOverload
                } else {
                    CustomToolReason::AmbiguousOverload
                },
                envelope: package_unknown("pinned subprogram is absent or ambiguous"),
            });
        };
        if identity.text("OVERLOAD") != routine.overload.as_deref()
            || identity.text("AUTHID") != Some("DEFINER")
        {
            return Err(ActivationFailure {
                reason: if identity.text("OVERLOAD") != routine.overload.as_deref() {
                    CustomToolReason::UnresolvedOverload
                } else if identity.text("AUTHID").is_none() {
                    CustomToolReason::ClosureUnproven
                } else {
                    CustomToolReason::InvalidMember
                },
                envelope: package_unknown("overload or definer-rights identity differs"),
            });
        }
        let rows = run_catalog_query(
            cx,
            conn,
            CatalogQueryId::MemberArguments,
            &[
                routine.owner.as_str().into(),
                routine.package.as_str().into(),
                routine.member.as_str().into(),
                257_i64.into(),
            ],
        )
        .await
        .map_err(|_| package_unknown("argument metadata unreadable"))?;
        let wrapper = oraclemcp_core::package_call_wrapper(def, &rows).map_err(|error| match error {
            oraclemcp_core::LoadError::OutputUnavailable { channel, .. } => ActivationFailure { reason: CustomToolReason::OutputUnavailable, envelope: package_unavailable(format!("CUSTOM_TOOL_OUTPUT_UNAVAILABLE: {channel} is outside the supported bounded executor"))
                .with_next_step("Use explicit OUT parameters or a capped REF_CURSOR; implicit results remain unsupported") },
            other => ActivationFailure::from(package_unknown(other)),
        })?;
        let source = read_pinned_mutation_routine_source(
            cx,
            conn,
            &routine.owner,
            &routine.package,
            "PACKAGE BODY",
            Some(&routine.member),
            Some(routine.subprogram_id),
        )
        .await;
        let mut source = match source {
            Ok(source) => source,
            Err(error) => {
                use oraclemcp_guard::mutation_closure::MutationUnavailableReason::SourceUnavailable;
                let invalid = error == SourceUnavailable && run_catalog_query(
                    cx, conn, CatalogQueryId::ClosureMemberObject,
                    &[routine.owner.as_str().into(), routine.package.as_str().into(),
                      "PACKAGE BODY".into(), 2_i64.into()],
                ).await.is_ok_and(|rows| {
                    matches!(rows.as_slice(), [row] if row.text("STATUS") == Some("INVALID"))
                });
                let reason = if invalid {
                    CustomToolReason::InvalidMember
                } else {
                    CustomToolReason::ClosureUnproven
                };
                return Err(ActivationFailure {
                    reason,
                    envelope: package_unknown(error),
                });
            }
        };
        source.use_context = MutationRoutineUse::CustomToolCall;
        let proof = crate::mutation_closure::EngineMutationEffects
            .prove_package_call(cx, conn, &source, &def.args)
            .await
            .map_err(|error| ActivationFailure {
                reason: error.reason(),
                envelope: package_unknown(error),
            })?;
        if def.closure_sha256.as_deref() != Some(proof.proof.closure_fingerprint.as_str()) {
            return Err(ActivationFailure {
                reason: CustomToolReason::ClosureHashMismatch {
                    observed_sha256: proof.proof.closure_fingerprint.clone(),
                },
                envelope: ErrorEnvelope::new(
                    ErrorClass::ForbiddenStatement,
                    format!(
                        "CUSTOM_TOOL_CLOSURE_PIN_MISMATCH: observed closure_sha256={}",
                        proof.proof.closure_fingerprint
                    ),
                )
                .with_statement_outcome(StatementOutcome::NotStarted),
            });
        }
        let mut effects = proof.proof.effects.clone();
        if def.output.dbms_output.enabled {
            // Capture itself mutates session state even when the routine is
            // pure. Bind this effect before either level/ceiling decision.
            effects = effects.union(&oraclemcp_guard::RoutineEffectsV1::new([
                oraclemcp_guard::RoutineEffect::SessionState,
            ]));
        }
        let derived =
            oraclemcp_guard::admit(&effects, oraclemcp_guard::AdmissionContext::CustomToolCall)
                .map_err(package_unknown)?;
        let required_level = def
            .declared_level
            .as_deref()
            .and_then(OperatingLevel::parse)
            .map_or(derived, |floor| floor.max(derived));
        if required_level > max_level {
            return Err(ActivationFailure {
                reason: CustomToolReason::AboveMaxLevel,
                envelope: ErrorEnvelope::new(
                    ErrorClass::PolicyDenied,
                    "custom routine exceeds the profile ceiling",
                )
                .with_statement_outcome(StatementOutcome::NotStarted),
            });
        }
        let fresh = oraclemcp_db::read_catalog_resolve_context(
            cx,
            conn,
            Default::default(),
            Default::default(),
        )
        .await
        .map_err(|_| package_unknown("session visibility unreadable"))?;
        if fresh != context {
            return Err(package_unknown("session visibility changed during activation").into());
        }
        check_package_name_capture(cx, conn, &context.current_schema, &routine.owner)
            .await
            .map_err(name_capture_failure)?;
        let database = oraclemcp_db::read_closure_database_identity(cx, conn)
            .await
            .map_err(|_| package_unknown("database identity unreadable"))?;
        let mut callback_digests = Vec::new();
        let mut ddl_closures = Vec::new();
        let mut compile_observation = false;
        for request in &proof.proof.mutations {
            let closure = oraclemcp_db::mutation_closure::collect_mutation_effect_closure(
                cx,
                conn,
                request.clone(),
                &crate::mutation_closure::EngineMutationEffects,
            )
            .await;
            let callback_level = closure.admit().map_err(package_unknown)?;
            if callback_level >= OperatingLevel::Ddl {
                return Err(ActivationFailure {
                    reason: if callback_level == OperatingLevel::Ddl {
                        CustomToolReason::MixedDmlDdl
                    } else {
                        CustomToolReason::RefusedEffect {
                            effect: oraclemcp_guard::RoutineEffect::Admin,
                        }
                    },
                    envelope: package_unknown(
                        "implicit mutation introduces DDL/Admin into a DML call",
                    ),
                });
            }
            for mechanism in &closure.mechanisms {
                effects = effects.union(&mechanism.effects);
            }
            callback_digests.push(closure.fingerprint());
        }
        if proof
            .proof
            .effects
            .iter()
            .any(|effect| effect == oraclemcp_guard::RoutineEffect::Ddl)
        {
            // The DDL collector models the executing identity. A different
            // definer cannot be substituted for that identity by an assertion.
            if context.connected_schema != routine.owner {
                return Err(package_unknown(
                    "DDL definer differs from the connected trigger context",
                )
                .into());
            }
            for sql in &proof.literal_sql {
                let event = oraclemcp_guard::ddl_closure::ddl_event_for_statement(sql)
                    .map_err(package_unknown)?
                    .ok_or_else(|| package_unknown("literal DDL event is unavailable"))?;
                let (owner, name, object_type) = super::impact::dependency_target_prefix(sql)
                    .ok_or_else(|| package_unknown("literal DDL target is unavailable"))?;
                if owner.as_deref().is_some_and(|owner| owner != routine.owner) {
                    return Err(package_unknown(
                        "DDL target schema differs from the proven trigger context",
                    )
                    .into());
                }
                let closure = crate::ddl_closure::collect_ddl_effect_closure(
                    cx,
                    conn,
                    event,
                    oraclemcp_guard::ddl_closure::DdlObject {
                        owner: owner.unwrap_or_else(|| routine.owner.clone()),
                        name,
                        object_type,
                    },
                    &database.container,
                )
                .await;
                closure.admit().map_err(package_unknown)?;
                for trigger in &closure.triggers {
                    effects = effects.union(&trigger.effects);
                }
                ddl_closures.push(decode_package_digest(&closure.fingerprint())?);
                callback_digests.push(closure.fingerprint());
                let compile = super::compile_parse_closure::prepare_compile_for_schema(
                    cx,
                    conn,
                    sql,
                    Some(&routine.owner),
                    strict_security,
                )
                .await?;
                if let Some(compile) = compile {
                    compile_observation |= compile.closures.iter().any(compile_has_observations);
                    callback_digests.push(hex_bytes(&compile.digest()));
                } else {
                    // CTAS and other non-unit DDL can still hard-parse SQL
                    // with policy/optimizer callbacks. Use the same complete
                    // static-SQL projection and callback collector.
                    let compile =
                        super::compile_parse_closure::collect_compile_parse_effect_closure(
                            cx,
                            conn,
                            sql,
                            &routine.owner,
                            strict_security,
                        )
                        .await?;
                    compile_observation |= compile_has_observations(&compile);
                    callback_digests.push(hex_bytes(&compile.digest()));
                    // Statements outside the compile family still need a
                    // complete SQL expression projection. Any callback remains
                    // unknown rather than being hidden inside literal DDL.
                    let calls = oraclemcp_guard::classifier::hard_parse_sql_routine_calls(sql)
                        .map_err(package_unknown)?;
                    if !calls.is_empty() {
                        return Err(package_unknown(
                            "literal DDL contains an unproven runtime callback",
                        )
                        .into());
                    }
                }
            }
        }
        if !proof
            .proof
            .effects
            .iter()
            .any(|effect| effect == oraclemcp_guard::RoutineEffect::Ddl)
        {
            for sql in &proof.literal_sql {
                crate::mutation_closure::check_package_query(sql).map_err(package_unknown)?;
                // Parse-only carrier for the existing SQL/callback collector;
                // no synthetic view or candidate SQL is executed.
                let carrier = format!(
                    "CREATE VIEW \"{}\".\"OMCP_LITERAL_PROOF\" AS {sql}",
                    routine.owner
                );
                let compile = super::compile_parse_closure::collect_compile_parse_effect_closure(
                    cx,
                    conn,
                    &carrier,
                    &routine.owner,
                    strict_security,
                )
                .await?;
                compile_observation |= compile_has_observations(&compile);
                callback_digests.push(hex_bytes(&compile.digest()));
            }
        }
        for sql in &proof.static_sql {
            crate::mutation_closure::check_package_query(sql).map_err(package_unknown)?;
            let carrier = format!(
                "CREATE VIEW \"{}\".\"OMCP_STATIC_PROOF\" AS {sql}",
                routine.owner
            );
            let compile = super::compile_parse_closure::collect_compile_parse_effect_closure(
                cx,
                conn,
                &carrier,
                &routine.owner,
                strict_security,
            )
            .await?;
            compile_observation |= compile_has_observations(&compile);
            callback_digests.push(hex_bytes(&compile.digest()));
        }
        let signature: Vec<_> = rows
            .iter()
            .map(|row| {
                [
                    "SUBPROGRAM_ID",
                    "OVERLOAD",
                    "POSITION",
                    "DATA_LEVEL",
                    "ARGUMENT_NAME",
                    "IN_OUT",
                    "DATA_TYPE",
                    "DEFAULTED",
                ]
                .map(|column| row.text(column).map(str::to_owned))
            })
            .collect();
        let required_level = required_level.max(
            oraclemcp_guard::admit(&effects, oraclemcp_guard::AdmissionContext::CustomToolCall)
                .map_err(package_unknown)?,
        );
        // Source Admin effects refuse; DML callbacks at DDL or above refuse;
        // DDL triggers admit only ReadDb/SessionState. Implicit additions cannot
        // currently exceed a passing source's ceiling. Retain this final check
        // for future effect-port expansion.
        if required_level > max_level {
            return Err(ActivationFailure {
                reason: CustomToolReason::AboveMaxLevel,
                envelope: package_unknown("implicit effects exceed the profile ceiling"),
            });
        }
        let facts_digest = package_digest(&(
            "custom-package-activation/v1",
            &proof.fact_key,
            signature,
            &context.connected_schema,
            &context.current_schema,
            &context.edition,
            &context.enabled_roles,
            &callback_digests,
        ));
        let catalog_facts =
            oraclemcp_db::extract_closure_facts(cx, conn, &proof.catalog_closure, None)
                .await
                .map_err(package_unknown)?;
        Ok(PackageCallPlan {
            catalog_facts: Some((proof.catalog_closure, catalog_facts)),
            approval_action: oraclemcp_core::tools::ApprovalAction::CustomToolCall,
            signed: signed.clone(),
            wrapper,
            required_level,
            effects,
            literal_sql: proof.literal_sql,
            facts_digest,
            callback_digests,
            ddl_closures,
            compile_observation,
        })
    }
}

#[cfg(feature = "plsql-intelligence")]
fn compile_has_observations(closure: &oraclemcp_db::CompileParseEffectClosureV1) -> bool {
    !closure.is_complete()
        || closure
            .statements
            .iter()
            .any(|statement| !statement.unresolved_local_names.is_empty())
}

fn attach_package_observation(value: &mut Value, plan: &PackageCallPlan) {
    value["routine_effects"] = json!(plan.effects);
    if plan.compile_observation {
        value["compile_parse_observations"] = json!({"status":"admitted_with_observation","reason":"optional security evidence is unavailable or local compile references are unresolved"});
    }
}

struct PackageCallArgs {
    inputs: Vec<OracleBind>,
    wire: Vec<oraclemcp_db::OracleRoutineArg>,
    commit: bool,
    confirm: Option<String>,
}

fn package_call_args(
    plan: &PackageCallPlan,
    args: &Value,
) -> Result<PackageCallArgs, ErrorEnvelope> {
    use oraclemcp_core::PackageOracleType as Ty;
    use oraclemcp_db::OracleRoutineArg;
    let def = plan.signed.definition();
    let mut object = args
        .as_object()
        .cloned()
        .ok_or_else(|| invalid_args("package arguments must be an object"))?;
    if object.contains_key("scoped_grant") {
        return Err(write_auth_error(WriteAuthRefusal::GrantLevelNotGrantable));
    }
    let commit = consume_custom_tool_control_bool(&mut object, &def.name, &["commit"])?;
    let confirm = consume_custom_tool_control_string(
        &mut object,
        &def.name,
        &["confirm", "token", "confirmation_token"],
    )?;
    if confirm
        .as_deref()
        .is_some_and(|token| token.starts_with("sgr1."))
    {
        return Err(write_auth_error(WriteAuthRefusal::GrantTokenKindMismatch));
    }
    let values: HashMap<_, _> = bind_params(def, &Value::Object(object))?
        .into_iter()
        .collect();
    let mut inputs = Vec::new();
    let mut wire = Vec::new();
    for slot in &plan.wrapper.bindings {
        if slot.direction == PackageArgDirection::In {
            let value = values
                .get(&slot.bind_name)
                .cloned()
                .ok_or_else(|| invalid_args("package input bind is missing"))?;
            if let OracleBind::String(value) = &value {
                let byte_length = if slot.oracle_type == Ty::Raw {
                    value.len() / 2
                } else {
                    value.len()
                };
                if byte_length > slot.max_bytes as usize {
                    return Err(invalid_args(format!(
                        "package argument {} exceeds its signed byte limit",
                        slot.bind_name
                    )));
                }
                if slot.oracle_type == Ty::Raw
                    && (value.len() % 2 != 0 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()))
                {
                    return Err(invalid_args(
                        "RAW package input must be an even-length hexadecimal string",
                    ));
                }
            }
            wire.push(OracleRoutineArg::input(value.clone()).map_err(DbError::into_envelope)?);
            inputs.push(value);
        } else {
            let (kind, charset, bytes) = match slot.oracle_type {
                Ty::Number => (2, 1, 22),
                Ty::Varchar2 => (1, 1, 32_767),
                Ty::Nvarchar2 => (1, 2, 32_767),
                Ty::Boolean => (252, 1, 1),
                Ty::BinaryFloat => (100, 1, 4),
                Ty::BinaryDouble => (101, 1, 8),
                Ty::Date => (12, 1, 7),
                Ty::Timestamp => (180, 1, 11),
                Ty::Raw => (23, 1, 32_767),
                Ty::RefCursor => {
                    wire.push(
                        OracleRoutineArg::ref_cursor(oraclemcp_db::QueryCaps {
                            max_rows: def.output.max_rows,
                            max_result_bytes: def.output.max_bytes,
                        })
                        .map_err(DbError::into_envelope)?,
                    );
                    continue;
                }
            };
            wire.push(OracleRoutineArg::output(kind, charset, bytes));
        }
    }
    Ok(PackageCallArgs {
        inputs,
        wire,
        commit,
        confirm,
    })
}

fn package_approval_envelope(plan: &PackageCallPlan, args: &PackageCallArgs) -> String {
    let def = plan.signed.definition();
    let envelope = action_envelope_material(ActionEnvelopeInput {
        sql: &plan.wrapper.sql,
        binds: &args.inputs,
        kind: plan.approval_action.resolve(plan.required_level, 0),
        commit: args.commit,
        hold: false,
        capture_dbms_output: def.output.dbms_output.enabled,
        max_lines: def
            .output
            .dbms_output
            .enabled
            .then_some(def.output.dbms_output.max_lines as usize),
        max_chars: def
            .output
            .dbms_output
            .enabled
            .then_some(def.output.dbms_output.max_bytes as usize),
        timeout_seconds: None,
        scoped_grant: None,
    });
    format!(
        "{envelope}:package-definition:{}",
        hex_bytes(&package_digest(&(&def.name, &def.signature)))
    )
}

fn package_approval(
    plan: &PackageCallPlan,
    args: &PackageCallArgs,
    generations: ImpactGenerations,
    masked: bool,
    execution_identity: Option<[u8; 32]>,
) -> Result<
    (
        oraclemcp_guard::ImpactBindingV1,
        oraclemcp_guard::GrantMaterial,
    ),
    ErrorEnvelope,
> {
    use oraclemcp_guard::impact_binding::DecisiveField;
    let def = plan.signed.definition();
    let envelope = package_approval_envelope(plan, args);
    let mut binding = local_impact(&envelope, generations);
    if plan.required_level > OperatingLevel::ReadOnly {
        binding.decisive.action_fields.insert(
            DecisiveField::ExecutionIdentity,
            FieldStatus::Computed {
                value: execution_identity.ok_or_else(execution_identity_unavailable)?,
            },
        );
    }
    binding.decisive.statement_digest = FieldStatus::Computed {
        value: ActionEnvelopeV1::statement_digest(&plan.wrapper.sql),
    };
    let bind_views: Vec<_> = args.inputs.iter().map(canonical_bind_view).collect();
    binding.decisive.bind_hmac = FieldStatus::Computed {
        value: BindEnvelope::from_binds(&ACTION_BIND_HMAC_KEY, &bind_views).value_hmac,
    };
    for (field, value) in [
        (
            DecisiveField::ClosureFactKey,
            package_digest(&(&plan.facts_digest, &plan.callback_digests)),
        ),
        (DecisiveField::RoutineEffects, package_digest(&plan.effects)),
        (
            DecisiveField::MaskingProfileOutput,
            package_digest(&(masked, &def.signature)),
        ),
    ] {
        binding
            .decisive
            .action_fields
            .insert(field, FieldStatus::Computed { value });
    }
    if plan
        .effects
        .iter()
        .any(|effect| effect == oraclemcp_guard::RoutineEffect::Ddl)
    {
        let value = match plan.ddl_closures.as_slice() {
            [] => return Err(package_unknown("DDL closure commitment is missing")),
            [value] => *value,
            values => {
                let mut hash = Sha256::new();
                hash.update(b"omcp/custom-package/ddl-closures/v1\0");
                hash.update((values.len() as u64).to_be_bytes());
                for value in values {
                    hash.update((value.len() as u64).to_be_bytes());
                    hash.update(value);
                }
                hash.finalize().into()
            }
        };
        binding.decisive.action_fields.insert(
            DecisiveField::DdlEffectClosure,
            FieldStatus::Computed { value },
        );
    }
    let material = oraclemcp_guard::GrantMaterial::new(&envelope, &binding)
        .map_err(|_| package_unknown("impact binding version is unsupported"))?;
    Ok((binding, material))
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

#[cfg(any(feature = "plsql-intelligence", test))]
fn decode_package_digest(value: &str) -> Result<[u8; 32], ErrorEnvelope> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(package_unknown("producer fingerprint is invalid"));
    }
    let mut output = [0; 32];
    for (index, byte) in output.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16)
            .map_err(|_| package_unknown("producer fingerprint is invalid"))?;
    }
    Ok(output)
}

async fn package_execution_identity(
    ctx: &DbToolCtx<'_>,
    plan: &PackageCallPlan,
    args: &PackageCallArgs,
) -> Result<Option<[u8; 32]>, ErrorEnvelope> {
    if plan.required_level == OperatingLevel::ReadOnly {
        return Ok(None);
    }
    let approved = if let Some(token) = &args.confirm {
        let reference = verify_execute_grant_reference(token, ctx.grant_binding, ctx.active_profile, plan.required_level)
            .ok_or_else(|| write_not_started(ErrorEnvelope::new(ErrorClass::ChallengeRequired,
                "package confirmation is invalid for this profile, lane, principal, generation or level")))?;
        Some(reference.approved_material(ctx.execute_grants, ctx.grant_binding, plan.required_level,
            &ActionEnvelopeV1::statement_digest(&package_approval_envelope(plan, args)))
            .map_err(|error| write_not_started(confirmation_grant_error(error, &plan.signed.definition().name,
                "preview this package call again, then submit its single-use confirmation token")))?)
    } else {
        None
    };
    let identity = read_execution_identity(ctx.cx, ctx.conn).await?;
    if approved.is_some_and(|approved| !approved.matches_execution_identity(identity)) {
        return Err(repreview_required());
    }
    Ok(Some(identity))
}

async fn recheck_package_plan(
    ctx: &DbToolCtx<'_>,
    conn: &dyn OracleConnection,
    activated: &PackageCallPlan,
    gate: &PackageRunGate,
    generation: u64,
    masked: bool,
    strict: bool,
) -> Result<PackageCallPlan, ErrorEnvelope> {
    let refuse = |detail| quarantine_package(ctx, activated, gate, generation, detail);
    let missing_catalog = || {
        refuse(CustomToolQuarantine {
            reason: ClosureDriftReason::Unknown,
            component: ClosureComponent::Catalog,
        })
    };
    let (closure, facts) = activated
        .catalog_facts
        .as_ref()
        .ok_or_else(missing_catalog)?;
    output::guard_masked_output(activated.signed.definition(), masked)?;
    output::guard_backend_output(activated.signed.definition(), conn.backend())?;
    facts.recheck(ctx.cx, conn, closure).await.map_err(refuse)?;
    let checked = Box::pin(prove_package_activation(
        ctx.cx,
        conn,
        &activated.signed,
        ctx.session.max_level(),
        masked,
        strict,
    ))
    .await
    .map_err(|error| {
        let (reason, component) = match error.reason {
            CustomToolReason::NameCapture => {
                (ClosureDriftReason::Stale, ClosureComponent::NameCapture)
            }
            CustomToolReason::ClosureHashMismatch { .. } => {
                (ClosureDriftReason::Stale, ClosureComponent::Member)
            }
            _ => (ClosureDriftReason::Unknown, ClosureComponent::ExecutionPlan),
        };
        refuse(CustomToolQuarantine { reason, component })
    })?;
    let (_, current) = checked.catalog_facts.as_ref().ok_or_else(missing_catalog)?;
    facts.compare(current).map_err(refuse)?;
    if checked.facts_digest != activated.facts_digest {
        return Err(refuse(CustomToolQuarantine {
            reason: ClosureDriftReason::Stale,
            component: ClosureComponent::ExecutionPlan,
        }));
    }
    Ok(checked)
}

impl OracleDispatcher {
    pub(super) async fn execute_package_call(
        &self,
        ctx: DbToolCtx<'_>,
        plan: &PackageCallPlan,
        args: &Value,
        profile: Option<&ProfileGenerationLease>,
        gate: &PackageRunGate,
    ) -> Result<Value, ErrorEnvelope> {
        let _guard = match ctx.request_budget.deadline() {
            Some(deadline) => gate.run.lock_until(ctx.cx, deadline).await,
            None => gate.run.lock(ctx.cx).await,
        }
        .map_err(|_| package_unavailable("package run gate deadline or cancellation"))?;
        if let Some((_, detail)) = gate.quarantine() {
            return Err(quarantined(detail));
        }
        let generation = profile.map_or(0, ProfileGenerationLease::generation);
        // cwpir: a grant reference passed as the confirmation token is
        // refused before any database I/O. Record it; only the wrapper
        // statement and the typed class enter the chain.
        let grant_as_confirm = ["confirm", "token", "confirmation_token"]
            .iter()
            .any(|field| is_grant_reference(args.get(*field).and_then(Value::as_str)));
        let parsed = package_call_args(plan, args).map_err(|error| {
            if !grant_as_confirm {
                return error;
            }
            audit_unobserved_write_auth_refusal(
                ctx.audit.auditor,
                ctx.audit.subject,
                &plan.signed.definition().name,
                Some(&plan.wrapper.sql),
                error,
            )
        })?;
        if let Some(profile) = profile
            && profile.is_draining()
        {
            return Err(profile_draining_error(profile.profile()));
        }
        if !matches!(
            ctx.session.evaluate(Some(plan.required_level)),
            LevelDecision::Allow
        ) {
            return Err(write_not_started(session_level_gate_error(
                ctx.session,
                plan.required_level,
            )));
        }
        if ctx.sql_policy.is_some() {
            return Err(ErrorEnvelope::new(
                ErrorClass::PolicyDenied,
                "custom routine SQL policy narrowing is unavailable; the package is not executed",
            )
            .with_statement_outcome(StatementOutcome::NotStarted));
        }
        let ddl = plan
            .effects
            .iter()
            .any(|effect| effect == oraclemcp_guard::RoutineEffect::Ddl);
        let isolated = ddl
            || plan.signed.definition().output.dbms_output.enabled
            || plan.effects.iter().any(|effect| {
                matches!(
                    effect,
                    oraclemcp_guard::RoutineEffect::SessionState
                        | oraclemcp_guard::RoutineEffect::Admin
                )
            });
        if profile.is_some_and(ProfileGenerationLease::edition_change_requests_enabled)
            && plan
                .literal_sql
                .iter()
                .any(|sql| oraclemcp_guard::requires_change_request(sql, true))
        {
            return Err(ErrorEnvelope::new(
                ErrorClass::ForbiddenStatement,
                "editionable package DDL requires oracle_change_request on this profile",
            )
            .with_structured_reason(StructuredReason::new(ReasonCategory::UseChangeRequest))
            .with_statement_outcome(StatementOutcome::NotStarted));
        }
        let write = plan.required_level > OperatingLevel::ReadOnly;
        if ddl && !parsed.commit {
            return Err(invalid_args(
                "package DDL is irreversible and requires commit=true for both preview and apply",
            )
            .with_statement_outcome(StatementOutcome::NotStarted));
        }
        if write && ctx.audit.auditor.is_none() {
            return Err(package_unavailable(
                "write-capable package calls require the durable audit sink",
            ));
        }
        if write {
            ensure_workspace_closed(ctx.checkpoints, "package call transaction boundary")?;
        }
        let masked = self
            .result_masking
            .lock()
            .map_err(|_| package_unavailable("masking state is unavailable"))?
            .is_some();
        let strict = ctx.profile_classifier.requires_security_feature_evidence();
        let execution_identity = package_execution_identity(&ctx, plan, &parsed).await?;
        let fresh = Box::pin(recheck_package_plan(
            &ctx, ctx.conn, plan, gate, generation, masked, strict,
        ))
        .await?;
        let (binding, mut material) = package_approval(
            &fresh,
            &parsed,
            ctx.impact_generations,
            masked,
            execution_identity,
        )?;
        let package_impact = oraclemcp_guard::ImpactV1 {
            effects: FieldStatus::Computed {
                value: json!({
                    "kind": "routine_calls", "effects": fresh.effects,
                }),
            },
            reversibility: impact::compute_reversibility(
                Some(fresh.required_level),
                write,
                parsed.commit,
                false,
                isolated,
            ),
            binding: binding.clone(),
            ..Default::default()
        };
        let approval = DecisiveApproval::check(
            &material,
            &binding,
            &fresh.approval_action.resolve(fresh.required_level, 0),
            DecisiveMatrixContext {
                dml_rows_supported: false,
                has_ddl_event: ddl,
                read_only_package: !write,
                ..Default::default()
            },
        )?
        .with_advisory(
            write && ctx.profile_classifier.preview_policy().require_impact,
            &package_impact,
        )?;
        if write && parsed.confirm.is_none() {
            let token = issue_confirmation_grant(
                ctx.execute_grants,
                ctx.grant_binding,
                ctx.active_profile,
                &approval,
                fresh.required_level,
            );
            let mut preview = json!({"status":"confirmation_required", "tool":plan.signed.definition().name,
                "required_level":fresh.required_level.as_str(), "confirmation_token":token,
                "commit":parsed.commit, "irreversible":ddl, "impact":{"binding":binding}});
            attach_package_observation(&mut preview, &fresh);
            if let Some(coverage) = &approval.strict_impact {
                preview["impact"] =
                    serde_json::to_value(&package_impact).expect("impact serializes");
                preview["strict_impact"] =
                    serde_json::to_value(coverage).expect("coverage serializes");
            }
            return Ok(preview);
        }
        let confirmation = if write {
            let consumed=consume_confirmation_grant(ConfirmationGrantRequest {
                approval:&approval, required_level:fresh.required_level, active_profile:ctx.active_profile,
                grants:ctx.execute_grants, binding:ctx.grant_binding, confirm:parsed.confirm.as_deref(),
                challenge_message:"package call needs the exact preview confirmation", suggested_tool:&plan.signed.definition().name,
                next_step:"preview this package call again, then submit its single-use confirmation token",
            }).map_err(write_not_started)?;
            material = consumed.material;
            Some(ConfirmedPackageCall {
                reference: consumed.confirmation,
                execution_identity: execution_identity
                    .ok_or_else(execution_identity_unavailable)?,
            })
        } else {
            None
        };
        if isolated {
            let connector = self.connector.as_ref().ok_or_else(|| {
                package_unavailable("literal package DDL requires a fresh-connection factory")
            })?;
            let profile = profile.ok_or_else(|| {
                package_unavailable("literal package DDL requires an active profile generation")
            })?;
            if profile.is_draining() {
                return Err(profile_draining_error(profile.profile()));
            }
            let (connection, stateless) = connector(ctx.cx, profile)
                .await
                .map_err(DbError::into_envelope)?
                .into_parts();
            // Keep the one-shot connection/proof/call state off the dispatch
            // poll stack, including while the native connector is polled.
            let result = Box::pin(async {
                let limits = ConnectionLimitGuard::install(
                    ctx.cx,
                    connection.as_ref(),
                    None,
                    None,
                    ctx.request_budget.deadline(),
                    Some(ctx.request_budget.db_quota()),
                )
                .map_err(DbError::into_envelope)?;
                if let Some(approval) = &confirmation {
                    approval
                        .check_destination(ctx.cx, connection.as_ref())
                        .await?;
                }
                let primary = describe_conn(ctx.cx, ctx.conn)
                    .await
                    .map_err(DbError::into_envelope)?;
                let isolated = describe_conn(ctx.cx, connection.as_ref())
                    .await
                    .map_err(DbError::into_envelope)?;
                match (
                    &primary.sid,
                    &primary.serial_number,
                    &isolated.sid,
                    &isolated.serial_number,
                ) {
                    (Some(a), Some(b), Some(c), Some(d))
                        if !a.is_empty()
                            && !b.is_empty()
                            && !c.is_empty()
                            && !d.is_empty()
                            && (a, b) != (c, d) => {}
                    _ => return Err(package_unknown("fresh DDL session identity is unproven")),
                }
                // Discard any prior pool transaction before the one-shot call;
                // the dispatch workspace is never transplanted onto this wire.
                rollback_conn_cleanup(ctx.cx, connection.as_ref())
                    .await
                    .map_err(DbError::into_envelope)?;
                let checked = Box::pin(recheck_package_plan(
                    &ctx,
                    connection.as_ref(),
                    plan,
                    gate,
                    generation,
                    masked,
                    strict,
                ))
                .await?;
                if profile.is_draining() {
                    return Err(profile_draining_error(profile.profile()));
                }
                let outcome = Box::pin(run_package_wire(
                    &ctx,
                    connection.as_ref(),
                    &checked,
                    &parsed,
                    &material,
                    confirmation.as_ref(),
                    masked,
                ))
                .await;
                let restored = limits.restore().map_err(DbError::into_envelope);
                match (outcome, restored) {
                    (Err(error), _) => Err(error),
                    (Ok(_), Err(error)) => {
                        Err(error.with_statement_outcome(if ddl || parsed.commit {
                            StatementOutcome::Committed
                        } else {
                            StatementOutcome::RolledBack
                        }))
                    }
                    (Ok(value), Ok(())) => Ok(value),
                }
            })
            .await;
            let close = close_conn_cleanup(ctx.cx, connection.as_ref()).await;
            let other_close = match stateless {
                Some(stateless) => close_conn_cleanup(ctx.cx, stateless.as_ref()).await,
                None => Ok(()),
            };
            let close = close.and(other_close);
            match (result, close) {
                (Err(error), _) => Err(error),
                (Ok(_), Err(error)) => {
                    Err(error
                        .into_envelope()
                        .with_statement_outcome(if ddl || parsed.commit {
                            StatementOutcome::Committed
                        } else {
                            StatementOutcome::RolledBack
                        }))
                }
                (Ok(mut value), Ok(())) => {
                    value["session_discarded"] = json!(true);
                    Ok(value)
                }
            }
        } else {
            if let Some(approval) = &confirmation {
                approval.check_destination(ctx.cx, ctx.conn).await?;
            }
            if write {
                clear_read_only_transaction_before_write(&ctx).await?;
            }
            // A consumed token is never enough on its own: reread the complete
            // producer after token consumption and before candidate execution.
            let checked = Box::pin(recheck_package_plan(
                &ctx, ctx.conn, plan, gate, generation, masked, strict,
            ))
            .await?;
            if let Some(profile) = profile
                && profile.is_draining()
            {
                return Err(profile_draining_error(profile.profile()));
            }
            Box::pin(run_package_wire(
                &ctx,
                ctx.conn,
                &checked,
                &parsed,
                &material,
                confirmation.as_ref(),
                masked,
            ))
            .await
        }
    }
}

struct ConfirmedPackageCall {
    reference: String,
    execution_identity: [u8; 32],
}

impl ConfirmedPackageCall {
    async fn check_destination(
        &self,
        cx: &Cx,
        conn: &dyn OracleConnection,
    ) -> Result<(), ErrorEnvelope> {
        if read_execution_identity(cx, conn).await? != self.execution_identity {
            return Err(repreview_required());
        }
        Ok(())
    }
}

async fn run_package_wire(
    ctx: &DbToolCtx<'_>,
    conn: &dyn OracleConnection,
    plan: &PackageCallPlan,
    args: &PackageCallArgs,
    material: &oraclemcp_guard::GrantMaterial,
    confirmation: Option<&ConfirmedPackageCall>,
    masked: bool,
) -> Result<Value, ErrorEnvelope> {
    output::guard_masked_output(plan.signed.definition(), masked)?;
    output::guard_backend_output(plan.signed.definition(), conn.backend())?;
    if let Some(approval) = confirmation {
        approval.check_destination(ctx.cx, conn).await?;
    }
    let ddl = plan
        .effects
        .iter()
        .any(|effect| effect == oraclemcp_guard::RoutineEffect::Ddl);
    let tool = &plan.signed.definition().name;
    let sql = &plan.wrapper.sql;
    let write = plan.required_level > OperatingLevel::ReadOnly;
    let danger = if ddl {
        "DESTRUCTIVE"
    } else if write {
        "GUARDED"
    } else {
        "SAFE"
    };
    let evidence = collect_effect_audit_db_evidence_bounded(
        ctx.cx,
        ctx.audit.auditor,
        conn,
        &ctx.request_budget,
        ctx.quarantine,
    )
    .await?;
    let impact = oraclemcp_audit::AuditImpactBinding {
        statement_digest: format!(
            "sha256:{}",
            hex_bytes(&ActionEnvelopeV1::statement_digest(sql))
        ),
        decisive_digest: format!("sha256:{}", hex_bytes(&material.decisive_digest)),
        revalidated_at: oraclemcp_audit::AuditRevalidationStage::BeforeExecute,
    };
    let mut evidence = evidence.unwrap_or_default();
    evidence.custom_tool = Some(package_audit(plan, None));
    let entry = AuditEntryCtx {
        auditor: ctx.audit.auditor,
        subject: ctx.audit.subject,
        db_evidence: Some(&evidence),
        impact: Some(&impact),
    };
    let intent = match confirmation {
        Some(approval) => {
            append_write_intent(ctx, tool, sql, plan.required_level, &approval.reference)?
        }
        None => None,
    };
    if let Err(error) = append_audit(entry, tool, sql, danger, None, AuditOutcome::Pending) {
        resolve_write_intent(
            ctx,
            intent.as_deref(),
            WriteIntentOutcome::AbortedBeforeExecute,
        )?;
        return Err(write_not_started(error));
    }
    let preflight = ctx
        .request_budget
        .enforce(ctx.cx)
        .map_err(DbError::into_envelope)
        .and_then(|()| {
            if !matches!(
                ctx.session.evaluate(Some(plan.required_level)),
                LevelDecision::Allow
            ) {
                Err(session_level_gate_error(ctx.session, plan.required_level))
            } else if write && confirmation.is_none() {
                Err(repreview_required())
            } else {
                Ok(())
            }
        });
    if let Err(error) = preflight {
        append_terminal_audit(ctx, entry, tool, sql, danger, None, AuditOutcome::Failed)?;
        resolve_write_intent(
            ctx,
            intent.as_deref(),
            WriteIntentOutcome::AbortedBeforeExecute,
        )?;
        return Err(write_not_started(error));
    }
    let mut captured = (None, None);
    let mut candidate_started = false;
    let mut capture_enabled = false;
    let executed = match output::enable_output(ctx.cx, conn, plan.signed.definition()).await {
        Ok(capture) => {
            capture_enabled = capture.enabled;
            candidate_started = true;
            match conn.call_routine(ctx.cx, sql, &args.wire).await {
                Ok(result) => {
                    match output::read_output(ctx.cx, conn, plan.signed.definition(), capture).await
                    {
                        Ok(output) => {
                            captured = output;
                            Ok(result)
                        }
                        Err(error) => Err(error),
                    }
                }
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    };
    let mut output = None;
    let (outcome, terminal, failure) = match executed {
        Ok(result) => {
            output = Some(package_result(plan, &result));
            if ddl {
                (
                    AuditOutcome::Succeeded,
                    Some(WriteIntentOutcome::Succeeded),
                    None,
                )
            } else if write && args.commit {
                match commit_conn(ctx.cx, conn).await {
                    Ok(()) => (
                        AuditOutcome::Succeeded,
                        Some(WriteIntentOutcome::Succeeded),
                        None,
                    ),
                    Err(error) => (
                        AuditOutcome::CommitInDoubt,
                        None,
                        Some(
                            error
                                .into_envelope()
                                .with_statement_outcome(StatementOutcome::CommitUnknown),
                        ),
                    ),
                }
            } else if write {
                match rollback_conn_cleanup(ctx.cx, conn).await {
                    Ok(()) => (
                        AuditOutcome::RolledBack,
                        Some(WriteIntentOutcome::RolledBack),
                        None,
                    ),
                    Err(error) => (
                        AuditOutcome::UnknownDiscarded,
                        None,
                        Some(
                            error
                                .into_envelope()
                                .with_statement_outcome(StatementOutcome::ProtocolUnsynchronized),
                        ),
                    ),
                }
            } else {
                (AuditOutcome::Succeeded, None, None)
            }
        }
        Err(error) => {
            let rollback = rollback_conn_cleanup(ctx.cx, conn).await;
            if ddl || rollback.is_err() || error.is_uncertain_session_state() {
                (
                    AuditOutcome::UnknownDiscarded,
                    None,
                    Some(error.into_envelope().with_statement_outcome(if ddl {
                        StatementOutcome::DdlOutcomeUnknown
                    } else {
                        StatementOutcome::ProtocolUnsynchronized
                    })),
                )
            } else {
                (
                    AuditOutcome::RolledBack,
                    Some(WriteIntentOutcome::RolledBack),
                    Some(
                        error
                            .into_envelope()
                            .with_statement_outcome(if candidate_started {
                                StatementOutcome::RolledBack
                            } else {
                                StatementOutcome::NotStarted
                            }),
                    ),
                )
            }
        }
    };
    if write && !ddl {
        ctx.checkpoints.clear();
    }
    if matches!(
        outcome,
        AuditOutcome::CommitInDoubt | AuditOutcome::UnknownDiscarded
    ) {
        mark_connection_quarantined(
            ctx.quarantine,
            outcome,
            "package call crossed an uncertain execution boundary",
        )?;
    }
    append_terminal_audit(ctx, entry, tool, sql, danger, None, outcome)?;
    if let Some(terminal) = terminal {
        resolve_write_intent_after_db(
            ctx,
            intent.as_deref(),
            terminal,
            outcome,
            "native package call completed",
        )?;
    }
    if let Some(error) = failure {
        return Err(output::annotate_output_error(
            error,
            plan.signed.definition(),
            capture_enabled,
        ));
    }
    let mut value = output
        .expect("successful call has outputs")
        .map_err(|error| {
            error.with_statement_outcome(if ddl || (write && args.commit) {
                StatementOutcome::Committed
            } else if write {
                StatementOutcome::RolledBack
            } else {
                StatementOutcome::CompletedRead
            })
        })?;
    output::attach_output(&mut value, captured.0, captured.1);
    value["status"] = json!(audit_outcome_label(outcome));
    value["package_call"] = json!(true);
    value["executed"] = json!(true);
    value["committed"] = json!(ddl || (write && args.commit));
    value["non_transactional_effect"] = json!(ddl);
    value["required_level"] = json!(plan.required_level.as_str());
    value["irreversible"] = json!(ddl);
    attach_package_observation(&mut value, plan);
    Ok(value)
}

fn consume_custom_tool_control_string(
    args: &mut serde_json::Map<String, Value>,
    canonical: &str,
    keys: &[&str],
) -> Result<Option<String>, ErrorEnvelope> {
    let mut raw = None;
    for key in keys {
        if let Some(value) = args.remove(*key) {
            if raw.is_some() {
                return Err(invalid_args(format!(
                    "invalid arguments for {canonical}: {key} and its aliases are mutually exclusive"
                )));
            }
            let Some(value) = value.as_str().map(str::to_owned) else {
                return Err(invalid_args(format!(
                    "invalid arguments for {canonical}: {key} must be a string"
                )));
            };
            raw = Some(value);
        }
    }
    Ok(raw)
}

fn consume_custom_tool_control_bool(
    args: &mut serde_json::Map<String, Value>,
    canonical: &str,
    keys: &[&str],
) -> Result<bool, ErrorEnvelope> {
    let mut value = None;
    for key in keys {
        if let Some(raw) = args.remove(*key) {
            if value.is_some() {
                return Err(invalid_args(format!(
                    "invalid arguments for {canonical}: {key} and its aliases are mutually exclusive"
                )));
            }
            let Some(raw) = raw.as_bool() else {
                return Err(invalid_args(format!(
                    "invalid arguments for {canonical}: {key} must be true/false"
                )));
            };
            value = Some(raw);
        }
    }
    Ok(value.unwrap_or(false))
}

fn consume_custom_tool_control_usize(
    args: &mut serde_json::Map<String, Value>,
    canonical: &str,
    keys: &[&str],
) -> Result<Option<usize>, ErrorEnvelope> {
    let mut value = None;
    for key in keys {
        if let Some(raw) = args.remove(*key) {
            if value.is_some() {
                return Err(invalid_args(format!(
                    "invalid arguments for {canonical}: {key} and its aliases are mutually exclusive"
                )));
            }
            let Some(raw) = raw.as_u64() else {
                return Err(invalid_args(format!(
                    "invalid arguments for {canonical}: {key} must be a non-negative integer"
                )));
            };
            let converted = usize::try_from(raw).map_err(|_| {
                invalid_args(format!(
                    "invalid arguments for {canonical}: {key} exceeds supported range"
                ))
            })?;
            value = Some(converted);
        }
    }
    Ok(value)
}

fn consume_custom_tool_control_u64(
    args: &mut serde_json::Map<String, Value>,
    canonical: &str,
    keys: &[&str],
) -> Result<Option<u64>, ErrorEnvelope> {
    let mut value = None;
    for key in keys {
        if let Some(raw) = args.remove(*key) {
            if value.is_some() {
                return Err(invalid_args(format!(
                    "invalid arguments for {canonical}: {key} and its aliases are mutually exclusive"
                )));
            }
            let Some(raw) = raw.as_u64() else {
                return Err(invalid_args(format!(
                    "invalid arguments for {canonical}: {key} must be a non-negative integer"
                )));
            };
            value = Some(raw);
        }
    }
    Ok(value)
}

pub(super) fn ordered_custom_tool_binds(
    sql: &str,
    bind_values: Vec<(String, OracleBind)>,
) -> Result<Vec<Value>, ErrorEnvelope> {
    let mut values = HashMap::new();
    for (name, value) in bind_values {
        values.insert(name.to_ascii_uppercase(), value);
    }
    named_bind_placeholders(sql)
        .into_iter()
        .map(|name| {
            values.remove(&name).map(bind_to_json).ok_or_else(|| {
                invalid_args(format!("custom tool body references missing bind :{name}"))
            })
        })
        .collect()
}

fn bind_to_json(bind: OracleBind) -> Value {
    match bind {
        OracleBind::Null => Value::Null,
        OracleBind::String(v) => Value::String(v),
        OracleBind::I64(v) => Value::Number(v.into()),
        OracleBind::F64(v) => serde_json::Number::from_f64(v).map_or(Value::Null, Value::Number),
        OracleBind::Bool(v) => Value::Bool(v),
        OracleBind::TimestampTz {
            year,
            month,
            day,
            hour,
            minute,
            second,
            nanosecond,
            offset_minutes,
        } => json!({
            "year": year,
            "month": month,
            "day": day,
            "hour": hour,
            "minute": minute,
            "second": second,
            "nanosecond": nanosecond,
            "offset_minutes": offset_minutes
        }),
    }
}

pub(super) fn custom_tool_execute_args(
    canonical: &str,
    tool: &oraclemcp_core::LoadedTool,
    args: &Value,
) -> Result<ExecuteArgs, ErrorEnvelope> {
    let Some(args) = args.as_object() else {
        return Err(invalid_args(format!(
            "invalid arguments for {canonical}: expected an object"
        )));
    };
    let mut args = args.clone();

    let commit = consume_custom_tool_control_bool(&mut args, canonical, &["commit"])?;
    let hold = consume_custom_tool_control_bool(&mut args, canonical, &["hold"])?;
    let capture_dbms_output = consume_custom_tool_control_bool(
        &mut args,
        canonical,
        &["capture_dbms_output", "dbms_output"],
    )?;
    let dbms_output_max_lines =
        consume_custom_tool_control_usize(&mut args, canonical, &["max_dbms_output_lines"])?;
    let dbms_output_max_chars =
        consume_custom_tool_control_usize(&mut args, canonical, &["max_dbms_output_chars"])?;
    let timeout_seconds =
        consume_custom_tool_control_u64(&mut args, canonical, &["timeout_seconds"])?;
    let confirm = consume_custom_tool_control_string(
        &mut args,
        canonical,
        &["confirm", "token", "confirmation_token"],
    )?;
    let ToolBody::InlineSql(sql) = tool.def.body().map_err(|error| {
        ErrorEnvelope::new(
            ErrorClass::InvalidArguments,
            format!("invalid tool body: {error}"),
        )
    })?;
    let binds = oraclemcp_core::bind_params(&tool.def, &Value::Object(args))?;
    let ordered_binds = ordered_custom_tool_binds(sql, binds)?;
    Ok(ExecuteArgs {
        rollback_from_commit_preview: false,
        sql: sql.to_owned(),
        binds: ordered_binds,
        commit,
        hold,
        confirm,
        scoped_grant: None,
        capture_dbms_output,
        dbms_output_max_lines,
        dbms_output_max_chars,
        timeout_seconds,
    })
}

#[cfg(test)]
#[path = "tests/custom_tool/tests.rs"]
mod tests;
